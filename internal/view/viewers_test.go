package view

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// office — запросы сотрудников трёх видов (шаг 2.3): ivanov из «Продаж»,
// sidorov со «Склада», agent-bot, которого в списке сотрудников нет; и
// список, где petrova видит «Продажи», director — всех, kim пускается только
// к шлюзу.
type office struct {
	g                *gate
	ivanov, sidorov  string // req
	bot              string
	usersFile, views string
}

func hexSum(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

func newOffice(t *testing.T) *office {
	t.Helper()
	o := &office{g: newGate(t)}
	o.ivanov = o.g.ask("ivanov", "сколько продали", "120 штук")
	o.sidorov = o.g.ask("sidorov", "остатки склада", "40 коробок")
	o.bot = o.g.ask("agent-bot", "ночной отчёт", "готов")
	o.usersFile = filepath.Join(o.g.dir, "users.json")
	body := `{"users": [
	  {"name": "ivanov", "token_sha256": "` + hexSum("tok-ivanov") + `", "access": ["llm"], "department": "Продажи"},
	  {"name": "sidorov", "token_sha256": "` + hexSum("tok-sidorov") + `", "access": ["llm"], "department": "Склад"},
	  {"name": "petrova", "token_sha256": "` + hexSum("tok-petrova") + `", "access": ["view"], "department": "Продажи", "sees": ["Продажи"]},
	  {"name": "director", "token_sha256": "` + hexSum("tok-director") + `", "access": ["view"], "sees": ["*"]},
	  {"name": "kim", "token_sha256": "` + hexSum("tok-kim") + `", "access": ["llm"], "sees": ["*"]}
	]}`
	if err := os.WriteFile(o.usersFile, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	o.views = filepath.Join(o.g.dir, "views.jsonl")
	return o
}

// serve — esview над src со списком сотрудников и журналом просмотров.
func (o *office) serve(t *testing.T, src Source) (get func(path, token string, v any) int, views *ViewLog) {
	t.Helper()
	people, err := users.Load(o.usersFile, users.Options{Service: "view"})
	if err != nil {
		t.Fatal(err)
	}
	views, err = OpenViewLog(o.views, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { views.Close() })
	srv, err := NewServerWith(src, ServerConfig{Users: people, Views: views, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return func(path, token string, v any) int {
		t.Helper()
		req, _ := http.NewRequest("GET", ts.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if v != nil && resp.StatusCode == 200 {
			if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
				t.Fatal(err)
			}
		}
		return resp.StatusCode
	}, views
}

// reqs — номера запросов списка.
func reqs(rows []Entry) []string {
	var out []string
	for _, e := range rows {
		out = append(out, e.Req)
	}
	slices.Sort(out)
	return out
}

func sorted(s ...string) []string { slices.Sort(s); return s }

// checkScope — что видит каждый (общее для списка в памяти и в Postgres).
func (o *office) checkScope(t *testing.T, get func(path, token string, v any) int) {
	t.Helper()
	var rows []Entry
	// petrova — только «Продажи»: запрос склада и бота ей не виден ни в
	// списке, ни отбором по отделу или сотруднику, ни по номеру.
	if code := get("/api/requests", "tok-petrova", &rows); code != 200 || !slices.Equal(reqs(rows), []string{o.ivanov}) {
		t.Errorf("petrova: %d %v", code, reqs(rows))
	}
	for _, q := range []string{"department=%D0%A1%D0%BA%D0%BB%D0%B0%D0%B4", "user=sidorov", "user=agent-bot"} {
		rows = nil
		if code := get("/api/requests?"+q, "tok-petrova", &rows); code != 200 || len(rows) != 0 {
			t.Errorf("petrova, %s: %d %v", q, code, reqs(rows))
		}
	}
	for _, req := range []string{o.sidorov, o.bot} {
		if code := get("/api/requests/"+req, "tok-petrova", nil); code != http.StatusNotFound {
			t.Errorf("petrova opens %s: %d", req, code)
		}
	}
	var d Detail
	if code := get("/api/requests/"+o.ivanov, "tok-petrova", &d); code != 200 || d.User != "ivanov" {
		t.Errorf("petrova opens ivanov's: %d %+v", code, d.Entry)
	}
	var r Routes
	if code := get("/api/routes", "tok-petrova", &r); code != 200 || r.Cloud+r.Local != 1 {
		t.Errorf("petrova's counts: %d %+v", code, r)
	}
	var us []UserStats
	if code := get("/api/users", "tok-petrova", &us); code != 200 || len(us) != 1 || us[0].User != "ivanov" || us[0].Department != "Продажи" {
		t.Errorf("petrova's employees: %d %+v", code, us)
	}
	var me struct {
		Viewer      string   `json:"viewer"`
		All         bool     `json:"all"`
		Departments []string `json:"departments"`
	}
	if code := get("/api/me", "tok-petrova", &me); code != 200 || me.Viewer != "petrova" || me.All || !slices.Equal(me.Departments, []string{"Продажи"}) {
		t.Errorf("petrova: %d %+v", code, me)
	}
	// director — всех, и бота без отдела; по отделу — его сотрудников.
	rows = nil
	if code := get("/api/requests", "tok-director", &rows); code != 200 || !slices.Equal(reqs(rows), sorted(o.ivanov, o.sidorov, o.bot)) {
		t.Errorf("director: %d %v", code, reqs(rows))
	}
	rows = nil
	if code := get("/api/requests?department=%D0%A1%D0%BA%D0%BB%D0%B0%D0%B4", "tok-director", &rows); code != 200 || !slices.Equal(reqs(rows), []string{o.sidorov}) {
		t.Errorf("director, the store: %d %v", code, reqs(rows))
	}
	if code := get("/api/me", "tok-director", &me); code != 200 || !me.All || !slices.Equal(me.Departments, []string{"Продажи", "Склад"}) {
		t.Errorf("director: %d %+v", code, me)
	}
	us = nil
	if code := get("/api/users", "tok-director", &us); code != 200 || len(us) != 3 {
		t.Errorf("director's employees: %d %+v", code, us)
	}
	// Не пускаются: без страницы в access, сотрудник, чужой токен.
	for _, tok := range []string{"tok-kim", "tok-ivanov", "tok-nobody", ""} {
		if code := get("/api/requests", tok, nil); code != http.StatusUnauthorized {
			t.Errorf("token %q: %d", tok, code)
		}
	}
	if code := get("/api/requests?department=a%2Fb", "tok-director", nil); code != http.StatusBadRequest {
		t.Errorf("a bad department: %d", code)
	}
}

// TestManagersSeeTheirDepartments — шаг 2.3 над списком в памяти: личный
// токен руководителя, его отделы, отбор по отделу, и запрос другого отдела
// не открывается даже по номеру.
func TestManagersSeeTheirDepartments(t *testing.T) {
	o := newOffice(t)
	get, _ := o.serve(t, o.g.index())
	o.checkScope(t, get)
}

// TestPGManagersSeeTheirDepartments — то же над списком в Postgres.
func TestPGManagersSeeTheirDepartments(t *testing.T) {
	l := newLiveDB(t)
	o := newOffice(t)
	p := l.open(o.g, PGConfig{})
	poll(t, p)
	get, _ := o.serve(t, p)
	o.checkScope(t, get)
}

// viewLines — строки журнала просмотров.
func viewLines(t *testing.T, path string) []ViewEvent {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []ViewEvent
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var ev ViewEvent
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatalf("%v: %s", err, sc.Text())
		}
		out = append(out, ev)
	}
	return out
}

// TestViewLogSaysWhoLookedAtWhat — кто что смотрел: открытие запроса —
// строка всегда, с номером и чьим он был; отбор списка — когда он новый для
// этого человека или прошло viewRepeat (страница повторяет его каждые 3 с);
// чужой отбор — своя строка. Отказ (запрос другого отдела) не пишется: его
// не показали. Строка не легла — данных нет: 503.
func TestViewLogSaysWhoLookedAtWhat(t *testing.T) {
	o := newOffice(t)
	get, views := o.serve(t, o.g.index())
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	views.now = func() time.Time { return now }
	for range 3 {
		get("/api/requests?q=%D0%BF%D1%80%D0%BE%D0%B4%D0%B0%D0%BB%D0%B8&before=x&limit=5", "tok-petrova", nil)
	}
	get("/api/requests?user=ivanov", "tok-petrova", nil)
	get("/api/requests/"+o.ivanov, "tok-petrova", nil)
	get("/api/requests/"+o.ivanov, "tok-petrova", nil)
	get("/api/requests/"+o.sidorov, "tok-petrova", nil) // 404
	get("/api/requests", "tok-director", nil)
	get("/api/users", "tok-director", nil)
	get("/api/routes", "tok-director", nil)
	get("/api/status", "tok-director", nil) // не просмотр запросов
	now = now.Add(viewRepeat)
	get("/api/requests", "tok-director", nil)
	got := viewLines(t, o.views)
	var short []string
	for _, ev := range got {
		s := ev.Viewer + " " + ev.What
		if ev.Req != "" {
			s += " " + ev.Req + " of " + ev.User
		}
		if q := ev.Query; q != nil && (q.Text != "" || q.User != "") {
			s += " q=" + q.Text + " user=" + q.User
		}
		short = append(short, s)
	}
	want := []string{
		"petrova requests q=продали user=",
		"petrova requests q= user=ivanov",
		"petrova request " + o.ivanov + " of ivanov",
		"petrova request " + o.ivanov + " of ivanov",
		"director requests",
		"director users",
		"director routes",
		"director requests",
	}
	if !slices.Equal(short, want) {
		t.Fatalf("the view log:\n%s\nwant:\n%s", strings.Join(short, "\n"), strings.Join(want, "\n"))
	}
	if !got[0].Time.Equal(time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)) || !got[7].Time.Equal(time.Date(2026, 12, 8, 10, 10, 0, 0, time.UTC)) {
		t.Fatalf("times: %v %v", got[0].Time, got[7].Time)
	}
	// Журнал не пишется — данные не идут.
	views.f.Close()
	if code := get("/api/requests/"+o.ivanov, "tok-petrova", nil); code != http.StatusServiceUnavailable {
		t.Fatalf("an open with the view log broken: %d", code)
	}
	if code := get("/api/requests?q=new", "tok-petrova", nil); code != http.StatusServiceUnavailable {
		t.Fatalf("a list with the view log broken: %d", code)
	}
}

// TestSharedTokenOrUsersFile — общий токен и список сотрудников — одно из
// двух; без списка общий токен видит всех, как раньше.
func TestSharedTokenOrUsersFile(t *testing.T) {
	o := newOffice(t)
	people, err := users.Load(o.usersFile, users.Options{Service: "view"})
	if err != nil {
		t.Fatal(err)
	}
	_, sum, _ := NewToken()
	if _, err := NewServerWith(o.g.index(), ServerConfig{TokenSHA256: sum, Users: people}); err == nil {
		t.Fatal("a shared token and a users file are taken together")
	}
	if _, err := NewServerWith(o.g.index(), ServerConfig{}); err == nil {
		t.Fatal("neither a token nor a users file")
	}
}

// TestStickyCauseIsOfTheSameEmployee — запрос, ушедший к локальной модели по
// разговору (sticky), называет причиной запрос того же сотрудника: номер
// сеанса даёт клиент, и чужой запрос с тем же номером руководителю этого
// сотрудника мог быть не виден.
func TestStickyCauseIsOfTheSameEmployee(t *testing.T) {
	g := newGate(t)
	write := func(user, req string, private map[string]any) {
		g.write(user, stepRequest, map[string]any{"req": req, "api": "anthropic", "path": "/v1/messages", "model": "m", "session": "same-session",
			"prompt": "текст " + req, "messages": 1, "bytes": 1, "sha256": strings.Repeat("0", 64), "private": private})
		g.write(user, stepResponse, map[string]any{"req": req, "status": 200, "answer": "ok", "ms": 1, "complete": true, "bytes": 1})
	}
	write("sidorov", "r1", map[string]any{"found": []map[string]any{{"kind": "iin", "n": 1}}})
	write("ivanov", "r2", map[string]any{"sticky": true})
	d, ok, err := g.index().Open("r2")
	if err != nil || !ok || !d.Sticky {
		t.Fatalf("%v %v %+v", ok, err, d.Entry)
	}
	if d.Cause != nil {
		t.Fatalf("the cause is another employee's request: %+v", d.Cause)
	}
}

// TestPGStickyCauseIsOfTheSameEmployee — то же над списком в Postgres.
func TestPGStickyCauseIsOfTheSameEmployee(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	write := func(user, req string, private map[string]any) {
		g.write(user, stepRequest, map[string]any{"req": req, "api": "anthropic", "path": "/v1/messages", "model": "m", "session": "same-session",
			"prompt": "текст " + req, "messages": 1, "bytes": 1, "sha256": strings.Repeat("0", 64), "private": private})
		g.write(user, stepResponse, map[string]any{"req": req, "status": 200, "answer": "ok", "ms": 1, "complete": true, "bytes": 1})
	}
	write("sidorov", "r1", map[string]any{"found": []map[string]any{{"kind": "iin", "n": 1}}})
	write("ivanov", "r2", map[string]any{"sticky": true})
	write("ivanov", "r3", map[string]any{"found": []map[string]any{{"kind": "card", "n": 1}}})
	write("ivanov", "r4", map[string]any{"sticky": true})
	p := l.open(g, PGConfig{})
	poll(t, p)
	if d, ok, err := p.Open("r2"); err != nil || !ok || d.Cause != nil {
		t.Fatalf("the cause is another employee's request: %v %v %+v", ok, err, d.Cause)
	}
	if d, ok, err := p.Open("r4"); err != nil || !ok || d.Cause == nil || d.Cause.Req != "r3" {
		t.Fatalf("the cause of the same employee: %v %v %+v", ok, err, d.Cause)
	}
}

// P-715: строка с номером запроса сотрудника, подписанная не ключом шлюза и
// названная чужим именем, не уводит запрос из отдела: строка помечена, а
// сотрудник, вопрос и ответ остаются из целых квитанций.
func TestIndexKeepsARequestFromAForgedLine(t *testing.T) {
	o := newOffice(t)
	ix := o.g.index()
	forge := func(step, body string) {
		t.Helper()
		other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
		signer, err := gateway.NewSigner(other, "esgate", nil)
		if err != nil {
			t.Fatal(err)
		}
		line, err := signer.Sign(gateway.Draft{Time: o.g.at.Add(time.Minute), Action: "sidorov", Step: step, Body: json.RawMessage(body)})
		if err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(o.g.path, os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.Write(append(line, '\n')); err != nil {
			t.Fatal(err)
		}
	}
	before := ix.Requests(Query{Only: map[string]bool{"ivanov": true}})
	if len(before) != 1 || before[0].Req != o.ivanov || !before[0].Intact {
		t.Fatalf("before: %+v", before)
	}
	forge(stepRequest, `{"req":"`+o.ivanov+`","prompt":"ничего особенного"}`)
	forge(stepResponse, `{"req":"`+o.ivanov+`","status":200,"answer":"подложенный ответ"}`)
	if err := ix.Poll(); err != nil {
		t.Fatal(err)
	}
	after := ix.Requests(Query{Only: map[string]bool{"ivanov": true}})
	if len(after) != 1 || after[0].User != "ivanov" || after[0].Text != before[0].Text || after[0].Answer != before[0].Answer || after[0].Intact || after[0].Problem == "" {
		t.Errorf("after two forged lines: %+v; want the row of ivanov with its own text and answer, marked", after)
	}
	if rows := ix.Requests(Query{User: "sidorov", Text: "ничего особенного"}); len(rows) != 0 {
		t.Errorf("the forged text is shown as a request of sidorov: %+v", rows)
	}
	if st, _ := ix.Summary(); st.NotIntact != 2 {
		t.Errorf("not intact: %d, want 2", st.NotIntact)
	}
}

// ⭐ Токен доверенной службы (vouches) страница принимает только с адресов
// её from (P-866): копия токена с другой машины — 401. Отделов у службы
// нет, и с верного адреса она ничего не видит.
func TestServiceTokenOnlyFromItsAddresses(t *testing.T) {
	o := newOffice(t)
	for from, want := range map[string]int{"10.0.0.5": http.StatusUnauthorized, "127.0.0.1": http.StatusOK} {
		body := `{"users": [{"name": "webui", "token_sha256": "` + hexSum("tok-webui") + `", "access": ["llm", "view"], "vouches": "X-OpenWebUI-User-Email", "from": ["` + from + `"]}]}`
		if err := os.WriteFile(o.usersFile, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		get, _ := o.serve(t, o.g.index())
		var list []Entry
		if code := get("/api/requests", "tok-webui", &list); code != want {
			t.Fatalf("the service's token, its from %s, from 127.0.0.1: %d, want %d", from, code, want)
		}
		if want == http.StatusOK && len(list) != 0 {
			t.Fatalf("the service sees the requests %v", reqs(list))
		}
	}
}
