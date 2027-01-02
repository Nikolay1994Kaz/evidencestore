package main

// Установщик чата, который не доделал своего дела или сделал чужое (P-1176…P-1190): чьи
// правила он пишет, что остаётся от оборванного запуска, кому открываются записи чата и
// что странице чата можно. Программы внутри deploy/linux/install-chat.sh спрашивает
// chatBench (installchat_test.go).

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// ⭐ Первый администратор: файл с его почтой и паролем — только для root, пароль
// оборванной установки остаётся (с ним чат уже мог запуститься), и в настройках чата его
// нет. Открывает ли он запись, говорит сам чат.
func TestInstallChatFirstAdministrator(t *testing.T) {
	b := newChatBench(t)
	env := func() map[string]string {
		m := map[string]string{}
		for line := range strings.Lines(b.read("first-admin.env")) {
			if k, v, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "="); ok && !strings.HasPrefix(line, "#") {
				m[k] = v
			}
		}
		return m
	}
	b.must("first-admin", "@first-admin.env", "admin@office.example")
	first := env()
	password := first["WEBUI_ADMIN_PASSWORD"]
	if len(password) < 16 || first["WEBUI_ADMIN_EMAIL"] != "admin@office.example" || first["WEBUI_ADMIN_NAME"] == "" || len(first) != 3 {
		t.Errorf("the first administrator: %v", first)
	}
	if st, err := os.Stat(b.path("first-admin.env")); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("the file with the password: %v, %v", st.Mode(), err)
	}
	b.file("first-admin.env", b.read("first-admin.env")+"# shown\n")
	b.must("first-admin", "@first-admin.env", "chief@office.example")
	if again := env(); again["WEBUI_ADMIN_PASSWORD"] != password || again["WEBUI_ADMIN_EMAIL"] != "chief@office.example" || strings.Contains(b.read("first-admin.env"), "# shown") {
		t.Errorf("nobody has an account yet, so the same password goes to whoever is named now, and is shown anew: %v", again)
	}
	b.file("first-admin.env", "WEBUI_ADMIN_EMAIL=admin@office.example\n")
	b.must("first-admin", "@first-admin.env", "admin@office.example")
	if other := env()["WEBUI_ADMIN_PASSWORD"]; len(other) < 16 || other == password {
		t.Errorf("a file without a password: %q", other)
	}

	b.planned(plainChat...)
	for k := range b.env("https://gate.office.example") {
		if strings.HasPrefix(k, "WEBUI_ADMIN") {
			t.Errorf("the chat's settings have %s", k)
		}
	}

	status := 200
	srv := httptest.NewTLSServer(b.guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var v struct{ Email, Password string }
		json.NewDecoder(r.Body).Decode(&v)
		if r.URL.Path != "/api/v1/auths/signin" || v.Email != "admin@office.example" || v.Password != "the password" {
			t.Errorf("%s: %+v", r.URL.Path, v)
		}
		w.WriteHeader(status)
		fmt.Fprint(w, `{"token": "t"}`)
	})))
	u, _ := url.Parse(srv.URL)
	t.Setenv("ES_CHAT_PASSWORD", "the password")
	for _, c := range []struct{ status, code int }{{200, 0}, {400, 3}, {401, 3}, {403, 2}, {500, 2}} { // 403 — пароли закрыты, а не сменены
		status = c.status
		if out, errs, code := b.run("opens", u.Port(), "admin@office.example"); code != c.code {
			t.Errorf("the chat answers %d: exit %d, want %d, %s%s", c.status, code, c.code, out, errs)
		}
	}
	srv.Close()
	if _, _, code := b.run("opens", u.Port(), "admin@office.example"); code != 2 {
		t.Errorf("a chat that does not answer: exit %d, want 2", code)
	}
}

// ⭐ Правила шлюза, которые писал установщик, он пишет и дальше, и после запуска, который
// оборвался, едва их записав: отпечаток лежит отдельно и раньше самих правил. Правленые
// руками — не его.
func TestInstallChatRulesOfItsOwn(t *testing.T) {
	b := newChatBench(t)
	b.planned(append([]string{"cloud=https://api.openai.com/v1", "private_model=qwen3:8b", "cloud_group=Staff", "cloud_limit=5"}, plainChat...)...)
	b.file("gate.json", `{}`)
	b.file("rules.json", `{"groups": [{"name": "sales", "departments": ["Sales"]}], "rules": [{"service": "pg-shop", "who": "sales", "access": "write", "row_limit": 5}]}`)
	ours := func(what string, want bool) {
		t.Helper()
		if _, errs, code := b.run("rules-ours", "@rules.json", "@chat.json", "@rules.sha256"); (code == 0) != want {
			t.Errorf("%s: exit %d, %s, want ours: %v", what, code, errs, want)
		}
	}
	ours("rules of a server alone", true)
	b.must("rules", "@rules.json", "@chat.json", "@gate.json")
	mark := strings.TrimSpace(b.must("rules-sha", "@rules.json"))
	ours("written, and not noted anywhere", false)
	b.file("rules.sha256", "0000\n"+mark+"\n")
	ours("noted beside them, the run broke off before chat.json", true)
	was := b.read("rules.json")
	b.file("rules.json", strings.Replace(was, `"row_limit": 5`, `"row_limit": 7`, 1))
	ours("another service's rule is changed by hand", true)
	b.file("rules.json", strings.Replace(was, `"5/day"`, `"50/day"`, 1))
	ours("the cloud's rule is changed by hand", false)
	os.Remove(b.path("rules.sha256"))
	b.must("set", "@chat.json", "rules_llm_sha256", mark)
	ours("changed by hand, noted in chat.json", false)
	b.file("rules.json", was)
	ours("noted in chat.json, as earlier releases did", true)
	b.must("set", "@chat.json", "rules_llm_sha256", "")
	b.must("set", "@chat.json", "rules_sha256", strings.TrimSpace(b.must("sha", "@rules.json")))
	ours("noted as a whole file, as the first release did", true)
	os.Remove(b.path("rules.json"))
	ours("no rules yet", true)
}

// ⭐ Правила правлены руками: в итоге сказано, как они пускают в облако на самом деле, а о
// другой группе и другом пределе, которых они не дадут, — что просили зря. О маршруте,
// которого у шлюза ещё нет, правила и быть не могло.
func TestInstallChatCloudRule(t *testing.T) {
	b := newChatBench(t)
	b.planned(append([]string{"cloud=https://api.openai.com/v1", "private_model=qwen3:8b", "cloud_group=Staff", "cloud_limit=5"}, plainChat...)...)
	const groups = `"groups": [{"name": "cloud", "service_groups": ["Staff", "Chiefs"]}, {"name": "sales", "departments": ["Sales"]}], `
	for _, c := range []struct {
		name, rules string
		code        int
	}{
		{"as the plan says", `{"service": "llm", "who": "cloud", "route": "/cloud", "limit": "5/day"}`, 0},
		{"on every route", `{"service": "llm", "who": "cloud", "route": "*", "limit": "5/day"}`, 0},
		{"another limit", `{"service": "llm", "who": "cloud", "route": "/cloud", "limit": "50/day"}`, 3},
		{"no limit", `{"service": "llm", "who": "cloud", "route": "/cloud"}`, 3},
		{"a limit in tokens that nobody asked for", `{"service": "llm", "who": "cloud", "route": "/cloud", "limit": "5/day", "tokens": "9000/day"}`, 3},
		{"another group", `{"service": "llm", "who": "sales", "route": "/cloud", "limit": "5/day"}`, 3},
		{"everybody", `{"service": "llm", "who": "*", "route": "/cloud", "limit": "5/day"}`, 3},
		{"the second of two", `{"service": "llm", "who": "sales", "route": "/cloud", "limit": "9/day"}, {"service": "llm", "who": "cloud", "route": "/cloud", "limit": "5/day"}`, 0},
		{"nobody", `{"service": "llm", "who": "*", "route": "/local"}, {"service": "pg-shop", "who": "cloud", "access": "read"}`, 4},
		{"another service's rule says nothing of the cloud", `{"service": "pg-shop", "who": "cloud", "route": "/cloud", "limit": "5/day"}`, 4},
	} {
		b.file("rules.json", `{`+groups+`"rules": [`+c.rules+`]}`)
		if out, errs, code := b.run("cloud-rule", "@rules.json", "@chat.json"); code != c.code {
			t.Errorf("%s: exit %d, want %d, %s%s", c.name, code, c.code, out, errs)
		}
	}

	b.file("was.json", b.read("chat.json"))
	b.file("gate.json", `{"routes": [{"path": "/local"}, {"path": "/cloud"}]}`)
	b.file("new.json", `{"routes": [{"path": "/local"}]}`)
	for _, c := range []struct {
		pairs []string
		gate  string
		want  string
	}{
		{nil, "@gate.json", ""},
		{[]string{"cloud_limit=7"}, "@gate.json", "--cloud-limit"},
		{[]string{"cloud_tokens=9000"}, "@gate.json", "--cloud-tokens"},
		{[]string{"cloud_tokens=0"}, "@gate.json", ""},
		{[]string{"cloud_group=Directors", "cloud_limit=2"}, "@gate.json", "--cloud-group and --cloud-limit"},
		{[]string{"cloud_group=Directors"}, "@new.json", ""},
		{[]string{"cloud=https://proxy.office.example/v1"}, "@gate.json", ""},
	} {
		b.file("chat.json", b.read("was.json"))
		b.planned(c.pairs...)
		if out := strings.TrimSpace(b.must("cloud-asked", "@chat.json", "@was.json", c.gate)); out != c.want {
			t.Errorf("%q with %s: asked for %q, want %q", c.pairs, c.gate, out, c.want)
		}
	}
	b.file("chat.json", b.read("was.json"))
	if out := strings.TrimSpace(b.must("cloud-asked", "@chat.json", b.path("no.json"), "@gate.json")); out != "--cloud-group and --cloud-limit" {
		t.Errorf("a first run over rules of one's own: %q", out)
	}
}

// ⭐ Запись службы чата меняется разом и с прежним токеном: с ним работающий чат ходит к
// шлюзу до самого своего перезапуска. Правка ждёт своей очереди, как esgate users.
func TestInstallChatServiceRecord(t *testing.T) {
	b := newChatBench(t)
	token := strings.TrimSpace(b.read("token"))
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(token)))
	list := func(domain, from, access string) string {
		return `{"users": [{"name": "ivanov", "token_sha256": "` + strings.Repeat("b", 64) + `", "access": ["llm"], "email": "ivanov@office.example", "department": "Отдел продаж"},
 {"name": "webui", "token_sha256": "` + sum + `", "access": ` + access + `, "vouches": "X-OpenWebUI-User-Email", "from": ` + from + domain + `, "groups": "X-OpenWebUI-User-Groups", "group_ids": "X-OpenWebUI-User-Group-Ids"}]}`
	}
	const both = `["127.0.0.1", "::1"]`
	for _, c := range []struct {
		name                 string
		domain, from, access string // как записано
		want                 [3]string
		says                 []string
		code                 int
	}{
		{"nothing to change", `, "domain": "office.example"`, both, `["llm"]`, [3]string{"127.0.0.1,::1", "office.example", "llm"}, nil, 3},
		{"the case of letters is no change", `, "domain": "Office.Example"`, both, `["llm"]`, [3]string{"127.0.0.1,::1", "office.example", "llm"}, nil, 3},
		{"another domain", `, "domain": "old.example"`, both, `["llm"]`, [3]string{"127.0.0.1,::1", "office.example", "llm"}, []string{"names people by an email of office.example now"}, 0},
		{"no domain any more", `, "domain": "old.example"`, both, `["llm"]`, [3]string{"127.0.0.1,::1", "", "llm"}, []string{"names people by their email on that file now"}, 0},
		{"all at once", ``, `["10.9.9.9"]`, `["llm"]`, [3]string{"127.0.0.1,::1", "office.example", "llm,pg-shop"},
			[]string{"comes from 127.0.0.1,::1 now, in place of 10.9.9.9", "names people by an email of office.example now", "may use llm,pg-shop now"}, 0},
		{"addresses widened by hand", `, "domain": "office.example"`, `["127.0.0.0/8", "::1"]`, `["llm"]`, [3]string{"127.0.0.1,::1", "office.example", "llm"}, nil, 3},
	} {
		was := b.file("users.json", list(c.domain, c.from, c.access))
		before := b.read("users.json")
		out, errs, code := b.run("service-record", "@users.json", "webui", c.want[0], c.want[1], c.want[2])
		if lines := strings.Split(strings.TrimSpace(out), "\n"); code != c.code || out == "" && c.says != nil || out != "" && len(lines) != len(c.says) {
			t.Errorf("%s: exit %d, %s%s", c.name, code, out, errs)
			continue
		} else {
			for i, s := range c.says {
				if !strings.Contains(lines[i], s) {
					t.Errorf("%s: %q, want %q", c.name, lines[i], s)
				}
			}
		}
		if code == 3 {
			if b.read("users.json") != before {
				t.Errorf("%s: the file is written anew", c.name)
			}
			continue
		}
		if _, err := users.Load(was, users.Options{Service: "llm"}); err != nil {
			t.Fatalf("%s: the list is not read any more: %v\n%s", c.name, err, b.read("users.json"))
		}
		var v struct {
			Users []map[string]any `json:"users"`
		}
		json.Unmarshal([]byte(b.read("users.json")), &v)
		domain, _ := v.Users[1]["domain"].(string)
		if v.Users[0]["department"] != "Отдел продаж" || v.Users[1]["token_sha256"] != sum || domain != c.want[1] || fmt.Sprint(v.Users[1]["from"]) != "[127.0.0.1 ::1]" || fmt.Sprint(v.Users[1]["access"]) != "["+strings.ReplaceAll(c.want[2], ",", " ")+"]" {
			t.Errorf("%s: %v", c.name, v.Users)
		}
	}
	if _, errs, code := b.run("service-record", "@users.json", "other", "127.0.0.1", "", "llm"); code == 0 || !strings.Contains(errs, "no service other") {
		t.Errorf("a service that is not there: exit %d, %s", code, errs)
	}

	fits := func(what string, want bool) {
		t.Helper()
		if _, errs, code := b.run("token-fits", "@users.json", "webui", "@token"); (code == 0) != want {
			t.Errorf("%s: exit %d, %s, want fits: %v", what, code, errs, want)
		}
	}
	b.file("users.json", list("", both, `["llm"]`))
	fits("the token of the list", true)
	b.file("token", "estk_"+strings.Repeat("B", 43)+"\n")
	fits("another one", false)
	b.file("token", "")
	fits("an empty file", false)
	os.Remove(b.path("token"))
	fits("no file", false)
	b.file("token", token)
	b.file("users.json", `{"users": []}`)
	fits("no service on the list", false)
	b.file("users.json", strings.Replace(list("", both, `["llm"]`), `"name": "webui"`, `"name": "kim"`, 1))
	fits("the token is somebody else's", false)

	// Замок держит другая команда: правка ждёт её, а не пишет поверх.
	b.file("users.json", list("", both, `["llm"]`))
	unlock, err := users.Lock(b.path("users.json"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	go func() {
		_, _, code := b.run("service-record", "@users.json", "webui", "127.0.0.1,::1", "office.example", "llm")
		done <- code
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	select {
	case code := <-done:
		unlock()
		t.Fatalf("the list is changed under another command's lock: exit %d", code)
	case <-ctx.Done():
	}
	if strings.Contains(b.read("users.json"), "office.example\"\n") || strings.Contains(b.read("users.json"), `"domain"`) {
		t.Error("the list is written under another command's lock")
	}
	unlock()
	if code := <-done; code != 0 || !strings.Contains(b.read("users.json"), `"domain": "office.example"`) {
		t.Errorf("after the lock is given back: exit %d", code)
	}
}

// ⭐ Файл, который установщик меняет, встаёт на место целиком: места на диске не осталось —
// цел прежний, а не пустой. Права остаются, и рядом ничего не лежит.
func TestInstallChatWritesFilesWhole(t *testing.T) {
	b := newChatBench(t)
	path := b.file("chat.json", `{"admin": "admin@office.example"}`)
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	b.must("set", "@chat.json", "sso_ended", "1")
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o640 || b.json("chat.json")["sso_ended"] != "1" || b.json("chat.json")["admin"] != "admin@office.example" {
		t.Errorf("after a change: %v, %v, %s", st.Mode(), err, b.read("chat.json"))
	}
	was := b.read("chat.json")
	full := exec.Command("bash", "-c", `ulimit -f 0; exec python3 -I "$@"`, "bash", b.helper, "set", path, "sso_ended", "2")
	full.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	if out, err := full.CombinedOutput(); err == nil || b.read("chat.json") != was {
		t.Errorf("there is no room for the new file: %v, %s\nthe file: %q", err, out, b.read("chat.json"))
	}
	if left, _ := filepath.Glob(b.path(".new-*")); len(left) != 0 {
		t.Errorf("left beside it: %q", left)
	}
}

// ⭐ Вход компании, который не прошёл проверку, остаётся, только если этот запуск ничего в
// нём не поменял: тогда он замолчал. Иначе это опечатка, и записать её — закрыть чат всем.
func TestInstallChatSameSignIn(t *testing.T) {
	const tenant = "11111111-2222-3333-4444-555555555555"
	for _, sign := range []struct {
		first []string
		slips [][]string
	}{
		{[]string{"sso=oidc", "sso_client_id=chat", "sso_url=https://login.office.example/office"},
			[][]string{{"sso_client_id=chta"}, {"sso_url=https://login.office.example/ofice"}, {"domain=ofice.example"}, {"no_domain=1"}, {"name=other.office.example"}, {"port=9444"}, {"sso=google", "sso_client_id=chat"}}},
		{[]string{"sso=microsoft", "sso_client_id=chat", "sso_tenant=" + tenant}, [][]string{{"sso_tenant=22222222-2222-3333-4444-555555555555"}}},
	} {
		b := newChatBench(t)
		b.planned(append(append([]string{}, plainChat...), append(sign.first, "name=chat.office.example")...)...)
		b.must("set", "@chat.json", "sso_back", strings.TrimSpace(b.must("way-back", "@chat.json")))
		b.file("was.json", b.read("chat.json"))
		same := func(want bool, pairs ...string) {
			t.Helper()
			b.file("chat.json", b.read("was.json"))
			b.planned(pairs...)
			if _, errs, code := b.run("sso-same", "@chat.json", "@was.json"); (code == 0) != want {
				t.Errorf("%q: exit %d, %s, want the same: %v", pairs, code, errs, want)
			}
		}
		same(true)
		same(true, sign.first...)
		same(true, "agent_steps=5", "contact=IT")
		for _, slip := range sign.slips {
			same(false, slip...)
		}
		b.file("chat.json", b.read("was.json"))
		if _, _, code := b.run("sso-same", "@chat.json", b.path("no.json")); code == 0 {
			t.Error("a first run has no sign-in to keep")
		}
	}
}

// ⭐ Пароли открываются снова, и записи, которые кто-то мог завести на чужую почту, своим
// прежним паролем не открываются. Кого не трогать: первую запись — её завёл установщик, — и
// тех, кто учётной записью компании не входил.
func TestInstallChatForgetsPasswords(t *testing.T) {
	b := newChatBench(t)
	b.chatDB("id-first admin 1 company", "id-user user 2", "id-came user 3 company", "id-chief admin 4 company", "id-waits pending 5")
	given := map[string]string{}
	broken := false
	srv := httptest.NewTLSServer(b.guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if err := sessionOf(token, "the key of sessions", "id-first"); err != nil {
			t.Errorf("%s: %v", r.URL.Path, err)
		}
		id, ok := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/users/"), "/update")
		var v map[string]string
		json.NewDecoder(r.Body).Decode(&v)
		if !ok || r.Method != http.MethodPost || len(v) != 1 || broken {
			http.Error(w, "{}", http.StatusInternalServerError)
			return
		}
		given[id] = v["password"]
		fmt.Fprint(w, "{}")
	})))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	out := b.must("forget-passwords", u.Port(), "@webui.db", "@session.key")
	if len(given) != 2 || len(given["id-came"]) < 24 || len(given["id-chief"]) < 24 || given["id-came"] == given["id-chief"] {
		t.Errorf("new passwords: %v", given)
	}
	if strings.TrimSpace(out) != "id-came@office.example, id-chief@office.example" || strings.Contains(out, given["id-came"]) {
		t.Errorf("the people named: %q", out)
	}
	broken = true
	if out, errs, code := b.run("forget-passwords", u.Port(), "@webui.db", "@session.key"); code != 1 || out != "" || !strings.Contains(errs, "500") {
		t.Errorf("a chat that refuses: exit %d, %q, %q", code, out, errs)
	}
	b.chatDB("id-first admin 1 company", "id-user user 2")
	if out := b.must("forget-passwords", u.Port(), "@webui.db", "@session.key"); out != "" {
		t.Errorf("nobody came by the company's account: %q", out)
	}

	// Помнит ли план, что люди когда-то заводили записи сами: и после --no-signup, и у
	// чата прежней версии, которая этого не писала.
	for _, c := range []struct {
		name  string
		old   string
		pairs [][]string
		want  string
	}{
		{"nobody ever registered", "", [][]string{plainChat, nil}, "0"},
		{"they did, and it is closed now", "", [][]string{plainChat, {"signup=1"}, {"signup=0"}, nil}, "1"},
		{"a chat of an earlier release", `{"admin": "admin@office.example", "local_model": "http://127.0.0.1:11434"}`, [][]string{nil, nil}, "1"},
	} {
		os.Remove(b.path("chat.json"))
		if c.old != "" {
			b.file("chat.json", c.old)
		}
		for _, p := range c.pairs {
			b.planned(p...)
		}
		if got := strings.TrimSpace(b.must("get", "@chat.json", "registered")); got != c.want {
			t.Errorf("%s: registered is %q, want %q", c.name, got, c.want)
		}
	}
}

// ⭐ Что странице чата можно: адреса — только свои, скрипты — только те, что в ней были, и
// два скрипта рамки, в которой браузер выполняет Python. Страница, у которой политика не
// впустит её же скрипта, — предупреждение: у людей она была бы пустой.
func TestInstallChatPagePolicy(t *testing.T) {
	b := newChatBench(t)
	prog := b.file("page.py", b.part("$page_policy"))
	mark := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	}
	const page = "<!doctype html><html><head><script src=\"/static/loader.js\" defer></script><script>\n\tlet a = '<b>';\n</script>" +
		"<SCRIPT type=\"module\">import('/x.js')</SCRIPT></head><body></body></html>"
	const frame = "\n(function () {\n\tconst at = self.__PYODIDE_INDEX_URL__ || '\\n';\n})();\n"
	write := func(name, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(b.path(name)), 0o700); err != nil {
			t.Fatal(err)
		}
		b.file(name, body)
	}
	write("build/index.html", page)
	write("build/_app/immutable/chunks/a.js", "const q=String.raw`\\d+`;const f=String.raw`"+frame+"`,u=`${location.origin}/pyodide/`;")
	write("build/_app/immutable/chunks/b.js", "const q=String.raw`nothing of it`;")
	t.Setenv("WEBUI_URL", "https://chat.office.example:9443/")
	policy := func(build string) (map[string][]string, string) {
		t.Helper()
		out, errs, code := b.python("-I", prog, build)
		if code != 0 || strings.Count(out, "\n") != 1 {
			t.Fatalf("exit %d, %q, %s", code, out, errs)
		}
		m := map[string][]string{}
		for part := range strings.SplitSeq(strings.TrimSpace(out), ";") {
			if f := strings.Fields(part); m[f[0]] == nil {
				m[f[0]] = f[1:]
			} else {
				t.Errorf("%s is there twice: %s", f[0], out)
			}
		}
		return m, errs
	}
	own := []string{"'self'", "'unsafe-eval'", mark("\n\tlet a = '<b>';\n"), mark("import('/x.js')"), mark(`window.__PYODIDE_INDEX_URL__="https://chat.office.example:9443/pyodide/"`), mark(frame)}
	got, errs := policy(b.path("build"))
	if !slices.Equal(got["script-src"], own) || errs != "" {
		t.Errorf("the scripts:\n got %q\nwant %q\n%s", got["script-src"], own, errs)
	}
	for k, want := range map[string]string{"default-src": "'self' data: blob:", "style-src": "'self' data: blob: 'unsafe-inline'", "worker-src": "'self' blob:",
		"connect-src": "'self' data: blob: wss://chat.office.example:9443", "object-src": "'none'", "base-uri": "'self'", "form-action": "'self'"} {
		if s := strings.Join(got[k], " "); s != want {
			t.Errorf("%s is %q, want %q", k, s, want)
		}
	}
	os.RemoveAll(b.path("build/_app"))
	if got, _ := policy(b.path("build")); !slices.Equal(got["script-src"], own[:4]) {
		t.Errorf("a page without Python: %q", got["script-src"])
	}
	// Страницы на её месте нет: пустой чат хуже чужого скрипта, но адреса остаются своими.
	got, errs = policy(b.path("nowhere"))
	if !slices.Equal(got["script-src"], []string{"'self'", "'unsafe-eval'", "'unsafe-inline'"}) || !slices.Equal(got["default-src"], []string{"'self'", "data:", "blob:"}) || !strings.Contains(errs, "are not told from those an answer brings") {
		t.Errorf("no page: %q, %s", got, errs)
	}

	// Та же политика — в примере для чата, поставленного руками: отпечатков там взять неоткуда.
	raw, err := os.ReadFile("../../configs/open-webui.chat.env.example")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("WEBUI_URL", "https://chat.office.example")
	if out, _, _ := b.python("-I", prog, b.path("nowhere")); !strings.Contains(string(raw), "\nCONTENT_SECURITY_POLICY="+out) {
		t.Errorf("the example has another policy than %s", out)
	}

	// А установщик сверяет отданную страницу с отданной политикой.
	header := ""
	srv := httptest.NewTLSServer(b.guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			t.Errorf("the script asks for %s", r.URL)
		}
		if header != "" {
			w.Header().Set("Content-Security-Policy", header)
		}
		fmt.Fprint(w, page)
	})))
	u, _ := url.Parse(srv.URL)
	for _, c := range []struct{ header, says string }{
		{"default-src 'self'; script-src " + strings.Join(own, " "), ""},
		{"script-src 'self' 'unsafe-inline'", ""},
		{"script-src " + strings.Join(own[:3], " "), "WARNING: the chat's page has a script its own policy does not let in"},
		{"", "WARNING: the chat's page comes without a policy"},
		{"default-src 'self'", "WARNING: the chat's page comes without a policy"},
	} {
		header = c.header
		if out := b.must("page", u.Port()); (out == "") != (c.says == "") || !strings.Contains(out, c.says) {
			t.Errorf("%s: %q, want %q", c.header, out, c.says)
		}
	}
	srv.Close()
	if out := b.must("page", u.Port()); !strings.Contains(out, "is not read") {
		t.Errorf("a chat that is not there: %q", out)
	}
}

// Настройки шлюза для проверки до записи: новые файлы названы там, где они лежат, а
// прочее — как есть. Настройки с правилами в своём файле их и сохраняют.
func TestInstallChatTriesTheGatewayFirst(t *testing.T) {
	b := newChatBench(t)
	const rest = `"listen": "127.0.0.1:0", "users_file": "users.json"`
	b.file("gate.json", `{`+rest+`, "policy": "/etc/evidencestore/rules.json", "private": {"key": "/etc/evidencestore/esgate/local-model.key", "terms": ["Falcon"]}}`)
	b.must("gate-try", "@gate.json", "@try.json", "/etc/evidencestore/esgate/local-model.key", "/tmp/.key.1", "/etc/evidencestore/rules.json", "/tmp/.rules.1")
	v := b.json("try.json")
	if v["policy"] != "/tmp/.rules.1" || fmt.Sprint(v["private"]) != "map[key:/tmp/.key.1 terms:[Falcon]]" || v["users_file"] != "users.json" || len(v) != 4 {
		t.Errorf("the settings to try: %v", v)
	}
	b.file("gate.json", `{`+rest+`, "policy": "own.json"}`)
	b.must("gate-try", "@gate.json", "@try.json", "/etc/evidencestore/esgate/local-model.key", "/tmp/.key.1")
	if v := b.json("try.json"); v["policy"] != "own.json" || v["private"] != nil {
		t.Errorf("rules in a file of one's own: %v", v)
	}
	// Слово с опечаткой в самом скрипте — отказ: «удалось» остановило бы проверку молча.
	if _, errs, code := b.run("gate-tyr", "@gate.json"); code == 0 || !strings.Contains(errs, "no command gate-tyr") {
		t.Errorf("a command that is not there: exit %d, %s", code, errs)
	}
}

// ⭐ Ключ модели не уходит тому, на кого её адрес перенаправил: запрос с ключом за
// ответом «иди туда» не идёт.
func TestInstallChatKeyStaysWithTheModel(t *testing.T) {
	b := newChatBench(t)
	asked := 0
	other := httptest.NewServer(b.guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		fmt.Fprint(w, `{"data": [{"id": "qwen3:8b"}]}`)
	})))
	defer other.Close()
	local := httptest.NewServer(b.guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusFound)
	})))
	defer local.Close()
	b.planned("admin=admin@office.example", "local_model="+local.URL, "models+=qwen3:8b")
	b.file("local.key", "sk-local\n")
	if out, errs, _ := b.run("models-check", "@chat.json", "@local.key"); asked != 0 {
		t.Errorf("the key went where the model sent it: %s%s", out, errs)
	}
	if out, errs, code := b.run("models-check", "@chat.json", ""); code != 0 || asked != 1 {
		t.Errorf("without a key there is nothing to lose: exit %d, asked %d, %s%s", code, asked, out, errs)
	}
}

// certificate — сертификат сервера с именами names; имя-адрес — в виде IP.
func (b *chatBench) certificate(names ...string) {
	b.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.t.Fatal(err)
	}
	c := x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			c.IPAddresses = append(c.IPAddresses, ip)
		} else {
			c.DNSNames = append(c.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, &c, &c, key.Public(), key)
	if err != nil {
		b.t.Fatal(err)
	}
	b.file("tls.crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
}

// ⭐ Чат отвечает за вошедшего человека только своим страницам (P-1197): адресу, который
// назвали людям, и остальным именам сертификата, по которым браузер откроет его тоже.
// Имя со звёздочкой адресом не бывает, а нечитаемый сертификат — не причина стоять.
func TestInstallChatAnswersItsOwnPagesOnly(t *testing.T) {
	b := newChatBench(t)
	b.planned(append([]string{"port=8447"}, plainChat...)...)
	for _, c := range []struct {
		names []string
		want  string
	}{
		{nil, "https://gate.office.example:8447"},
		{[]string{"gate.office.example"}, "https://gate.office.example:8447"},
		{[]string{"*.office.example", "GATE", "gate.office.example", "10.0.0.5", "::1"}, "https://gate.office.example:8447;https://gate:8447;https://10.0.0.5:8447;https://[::1]:8447"},
	} {
		if c.names != nil {
			b.certificate(c.names...)
		}
		if got := b.env("https://gate.office.example:8447")["CORS_ALLOW_ORIGIN"]; got != c.want {
			t.Errorf("a certificate for %q: the chat answers to the pages of %s, want %s", c.names, got, c.want)
		}
	}
	b.planned("port=443")
	if got := b.env("https://gate.office.example")["CORS_ALLOW_ORIGIN"]; !strings.HasPrefix(got, "https://gate.office.example;https://gate;") {
		t.Errorf("on the port 443 a browser names no port: %s", got)
	}
	b.file("tls.crt", "not a certificate")
	if got := b.env("https://gate.office.example")["CORS_ALLOW_ORIGIN"]; got != "https://gate.office.example" {
		t.Errorf("a certificate that is not read: %s", got)
	}
}

// ⭐ Что в Open WebUI пускает мимо шлюза и его журнала, выключено (P-1196): страницы,
// написанные моделью, со своей политикой вместо политики чата, и модели человека через
// программу на его машине.
func TestInstallChatKeepsNoPagesOfTheModel(t *testing.T) {
	b := newChatBench(t)
	b.planned(plainChat...)
	env := b.env("https://gate.office.example")
	for _, k := range []string{"ENABLE_ARTIFACTS", "ENABLE_TETHER"} {
		if env[k] != "False" {
			t.Errorf("%s is %q", k, env[k])
		}
	}
}

// ⭐ Чат остаётся на образе прошлого запуска, и установщик говорит об этом; об Open WebUI с
// известными дырами — прямо (P-1198). Названный образ — без слов; свой образ без номера
// версии дырявым не называется.
func TestInstallChatSaysAnOldChat(t *testing.T) {
	const holes, stays = "has known security holes: move it", "NOTE: the chat stays at the image of the last run, "
	for image, known := range map[string]bool{
		"ghcr.io/open-webui/open-webui:v0.14.0":               true,
		"ghcr.io/open-webui/open-webui:v0.14.2-slim":          true,
		"registry.office.example:5000/open-webui:0.9.10":      true,
		"ghcr.io/open-webui/open-webui:v0.14.4":               false,
		"ghcr.io/open-webui/open-webui:v1.0.0":                false,
		"ghcr.io/open-webui/open-webui:main":                  false,
		"registry.office.example/chat:0.14.0":                 false,
		"ghcr.io/open-webui/open-webui@sha256:0123456789abcd": false,
	} {
		b := newChatBench(t)
		if errs, code := b.plan(append([]string{"image=" + image}, plainChat...)...); code != 0 || errs != "" {
			t.Errorf("--image %s: exit %d, %s", image, code, errs)
		}
		errs, code := b.plan()
		if code != 0 || !strings.Contains(errs, stays+image+";") || strings.Contains(errs, holes) != known {
			t.Errorf("a chat that stays at %s: exit %d, %s", image, code, errs)
		}
	}
	b := newChatBench(t)
	b.planned(plainChat...)
	if errs, code := b.plan(); code != 0 || errs != "" {
		t.Errorf("a chat of the version the script was checked with: exit %d, %s", code, errs)
	}
}
