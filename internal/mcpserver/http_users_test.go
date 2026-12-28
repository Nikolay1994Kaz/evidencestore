package mcpserver

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// Человек из списка сотрудников входит своим личным токеном, и агент в
// квитанциях — его имя; без этого сервера в access и с токеном не из списка —
// 401, как с чужим токеном. Агенты из настроек работают, как прежде (п. 71).
func TestHTTPUsersFromTheList(t *testing.T) {
	aigerim, sumA := users.NewToken()
	kim, sumK := users.NewToken()
	old, sumO := users.NewToken()
	path := filepath.Join(t.TempDir(), "users.json")
	body := `{"users": [{"name": "aigerim", "token_sha256": "` + sumA + `", "access": ["llm", "pg-shop"]},` +
		`{"name": "kim", "token_sha256": "` + sumK + `", "access": ["llm"]},` +
		`{"name": "ermek", "token_sha256": "` + sumO + `", "access": ["pg-shop"], "expires": "2020-01-01T00:00:00Z"}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := users.Load(path, users.Options{Service: "pg-shop"})
	if err != nil {
		t.Fatal(err)
	}
	th := newTestHTTPWith(t, func(c *mcpcore.HTTPConfig) { c.Users = list }, "bot-a")

	call, hdr := modernCall("execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"}`)
	with := func(token string) []string {
		return append(append([]string{}, hdr...), "Authorization: Bearer "+token)
	}
	for name, token := range map[string]string{"no access to this server": kim, "not on the list": users.TokenPrefix + "nope", "a token past its term": old} {
		if w := th.post(call, with(token)...); w.Code != http.StatusUnauthorized {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}
	for _, token := range []string{aigerim, "tok-bot-a"} {
		if w := th.post(call, with(token)...); w.Code != http.StatusOK {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
	}
	var agents []string
	for _, r := range chain(t, th.receipts) {
		var b Receipt
		json.Unmarshal(r.Body, &b)
		agents = append(agents, b.Agent)
	}
	if len(agents) != 4 || agents[0] != "aigerim" || agents[1] != "aigerim" || agents[2] != "bot-a" || agents[3] != "bot-a" {
		t.Fatalf("receipts name the agents %v; want aigerim twice, then bot-a twice", agents)
	}
	if th.session("kim") {
		t.Fatal("a session for a person this server does not let in")
	}
}

// ⭐ Доверенная служба списка (vouches, Open WebUI) приходит в esmcp только с
// адресов своего from (P-866): копия её токена с другой машины — 401, как чужой
// токен, кого бы она ни назвала. И сама она не агент ни с какого адреса: без
// человека в заголовке — 403, а не вызовы под именем «webui» (п. 156).
func TestHTTPServiceTokenOnlyFromItsAddresses(t *testing.T) {
	webui, sumW := users.NewToken()
	near, sumN := users.NewToken()
	_, sumI := users.NewToken()
	path := filepath.Join(t.TempDir(), "users.json")
	body := `{"users": [{"name": "webui", "token_sha256": "` + sumW + `", "access": ["llm", "pg-shop"], "vouches": "X-OpenWebUI-User-Email", "from": ["10.0.0.5"]},` +
		`{"name": "webui-near", "token_sha256": "` + sumN + `", "access": ["llm", "pg-shop"], "vouches": "X-OpenWebUI-User-Email", "from": ["192.0.2.0/24"]},` +
		`{"name": "ivanov", "token_sha256": "` + sumI + `", "access": ["pg-shop"], "email": "ivanov@office.example"}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := users.Load(path, users.Options{Service: "pg-shop"})
	if err != nil {
		t.Fatal(err)
	}
	th := newTestHTTPWith(t, func(c *mcpcore.HTTPConfig) { c.Users = list })
	call, hdr := modernCall("execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"}`)
	with := func(token string, more ...string) []string {
		return append(append(append([]string{}, hdr...), "Authorization: Bearer "+token), more...)
	}
	const ivanov = "X-OpenWebUI-User-Email: ivanov@office.example"
	// httptest: запрос идёт с 192.0.2.1.
	for _, more := range [][]string{nil, {ivanov}} {
		if w := th.post(call, with(webui, more...)...); w.Code != http.StatusUnauthorized {
			t.Fatalf("the service's token from 192.0.2.1, its from is 10.0.0.5: %d %s", w.Code, w.Body.String())
		}
	}
	if w := th.post(call, with(near)...); w.Code != http.StatusForbidden {
		t.Fatalf("the service's token from its own subnet, without a person: %d %s", w.Code, w.Body.String())
	}
	if th.session("webui") || th.session("webui-near") || th.session("ivanov") {
		t.Fatal("a session for the token of a service that named nobody it may name")
	}
	if w := th.post(call, with(near, ivanov)...); w.Code != http.StatusOK {
		t.Fatalf("the service's token from its own subnet, with a person: %d %s", w.Code, w.Body.String())
	}
	var agents []string
	for _, r := range chain(t, th.receipts) {
		var b Receipt
		json.Unmarshal(r.Body, &b)
		agents = append(agents, b.Agent+" "+b.Via)
	}
	if len(agents) != 2 || agents[0] != "ivanov webui-near" || agents[1] != agents[0] || th.session("webui-near") {
		t.Fatalf("receipts name %q; want ivanov through webui-near twice", agents)
	}
}

// ⭐ Двое сотрудников и один токен чата (п. 156): у каждого своё имя, свои права
// и свои пределы. Служба названа во всех квитанциях, которые вызов оставляет, — и
// у чтения, и у отказа по правилам. У того же человека со своим токеном предел
// тот же, а службы в квитанции нет.
func TestHTTPTwoPeopleOfOneChat(t *testing.T) {
	webui, sumW := users.NewToken()
	own, sumI := users.NewToken()
	_, sumP := users.NewToken()
	path := filepath.Join(t.TempDir(), "users.json")
	body := `{"users": [{"name": "webui", "token_sha256": "` + sumW + `", "access": ["pg-shop"], "vouches": "X-OpenWebUI-User-Email", "from": ["192.0.2.1"]},` +
		`{"name": "ivanov", "token_sha256": "` + sumI + `", "access": ["pg-shop"], "email": "ivanov@office.example", "department": "Склад"},` +
		`{"name": "petrova", "token_sha256": "` + sumP + `", "access": ["pg-shop"], "email": "petrova@office.example", "department": "Продажи"}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := users.Load(path, users.Options{Service: "pg-shop"})
	if err != nil {
		t.Fatal(err)
	}
	receipts := filepath.Join(t.TempDir(), "receipts.jsonl")
	h := mcpcore.NewHTTP(mcpcore.HTTPConfig{Users: list, Core: func(agent string) *mcpcore.Core {
		cfg := Config{Agent: agent, Version: "test", Dial: func(map[string]string) (DB, error) { return &fakeDB{}, nil }, Rules: func() mcpcore.Grant {
			// ivanov меняет шесть строк в час (подставная база — по три), petrova только читает.
			if agent == "ivanov" {
				return mcpcore.Grant{Version: "v", Rule: 1, Write: true, Limits: mcpcore.Limits{MaxRows: 100, RowLimit: 3, WindowRows: 6, Window: time.Hour, LogReads: true}}
			}
			return mcpcore.Grant{Version: "v", Rule: 2, Limits: mcpcore.Limits{MaxRows: 100, LogReads: true}}
		}}
		gatewayOn(&cfg, receipts)
		return New(cfg, nil).Core()
	}})
	defer h.Close()
	th := &testHTTP{h: h, receipts: receipts}
	const change, read = `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1","reason":"r"}`, `{"sql":"SELECT id FROM accounts"}`
	for _, x := range []struct {
		who, tool, args string // who — почта из чата; "" — свой токен ivanov
		fails           string // "" — прошло; иначе слова ответа
		want            string // квитанции: агент, служба, исход
	}{
		{"ivanov@office.example", "execute", change, "", "ivanov/webui/pending ivanov/webui/committed"},
		{"petrova@office.example", "execute", change, "rule 2 lets petrova only read here", "petrova/webui/refused read-only"},
		{"petrova@office.example", "query", read, "", "petrova/webui/read"},
		{"", "execute", change, "", "ivanov//pending ivanov//committed"},
		{"Ivanov@office.example", "execute", change, "changed 9 rows in the last 1h0m0s, and the limit is 6", "ivanov/webui/pending ivanov/webui/refused window-rows"},
		{"", "execute", change, "changed 9 rows in the last 1h0m0s, and the limit is 6", "ivanov//pending ivanov//refused window-rows"},
		{"ivanov@office.example", "query", read, "", "ivanov/webui/read"},
	} {
		before := 0
		if _, err := os.Stat(receipts); err == nil {
			before = len(chain(t, receipts))
		}
		call, hdr := modernCall(x.tool, x.args)
		if x.who == "" {
			hdr = append(hdr, "Authorization: Bearer "+own)
		} else {
			hdr = append(hdr, "Authorization: Bearer "+webui, "X-OpenWebUI-User-Email: "+x.who)
		}
		w := th.post(call, hdr...)
		res, _ := rpc(t, w)["result"].(map[string]any)
		if w.Code != http.StatusOK || res["isError"] != (x.fails != "") || !strings.Contains(w.Body.String(), x.fails) {
			t.Fatalf("%q %s: %d %s", x.who, x.tool, w.Code, w.Body.String())
		}
		var got []string
		for _, r := range chain(t, receipts)[before:] {
			var b Receipt
			json.Unmarshal(r.Body, &b)
			got = append(got, strings.TrimSpace(b.Agent+"/"+b.Via+"/"+b.Outcome+" "+b.Cause))
			// Без службы поля нет вовсе: квитанция — та же, что раньше.
			if strings.Contains(string(r.Body), `"via"`) != (x.who != "") {
				t.Errorf("%q %s: the body %s", x.who, x.tool, r.Body)
			}
		}
		if strings.Join(got, " ") != x.want {
			t.Errorf("%q %s: receipts %q, want %q", x.who, x.tool, got, x.want)
		}
	}
}
