package view

// Чат на странице (п. 108): запрос, пришедший через доверенную службу,
// несёт via — страница подписывает его «через чат»; служебный запрос чата,
// который шлюз отправил к локальной модели маршрута (task), — «Локально» с
// причиной task, и причиной «того же разговора» он не бывает; отбор
// «Отказано» и счёт отказов. В памяти и в Postgres одинаково.

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// chat — запрос Open WebUI через службу webui в разговоре session: class —
// класс служебного запроса ("" — вопрос сотрудника), toLocal — шлюз отправил
// его к локальной модели маршрута (task), pol — решение правил, refused —
// правила не пустили. Возвращает req.
func (g *gate) chat(user, session, class string, toLocal bool, pol map[string]any, refused bool) string {
	g.t.Helper()
	g.n++
	req := fmt.Sprintf("%sreq%04d", g.prefix, g.n)
	body := map[string]any{"req": req, "token_id": "0123456789ab", "via": "webui", "route": "/cloud", "api": "openai", "upstream": "api.openai.com",
		"path": "/chat/completions", "model": "gpt-cloud", "session": session, "prompt": "вопрос " + req, "messages": 1, "bytes": 100,
		"sha256": strings.Repeat("0", 64), "policy": pol}
	if !refused {
		body["checked"] = true
	}
	if class != "" {
		body["class"] = class
	}
	if toLocal {
		body["task"], body["upstream"] = true, "127.0.0.1:4000"
	}
	g.write(user, stepRequest, body)
	if refused {
		g.write(user, stepResponse, map[string]any{"req": req, "status": 0, "error": "refused", "ms": 0, "bytes": 0})
	} else {
		g.write(user, stepResponse, map[string]any{"req": req, "status": 200, "answer": "ответ", "ms": 80, "complete": true, "bytes": 40})
	}
	return req
}

type chatData struct{ q1, title, tags, q2, over, sticky, own string }

func writeChat(g *gate) chatData {
	var d chatData
	v := strings.Repeat("ef", 32)
	rule := func(n int) map[string]any { return map[string]any{"version": v, "rule": 1, "count": n, "limit": 50} }
	d.q1 = g.chat("friend", "chat-7", "", false, rule(1), false)
	d.title = g.chat("friend", "chat-7", "title_generation", true, map[string]any{"version": v, "rule": 1, "limit": 50}, false)
	d.tags = g.chat("friend", "chat-7", "tags_generation", true, map[string]any{"version": v, "rule": 1, "limit": 50}, false)
	d.q2 = g.chat("friend", "chat-7", "", false, rule(2), false)
	d.over = g.chat("friend", "chat-8", "", false, map[string]any{"version": v, "rule": 1, "limit": 50, "refused": "limit"}, true)
	// Запрос того же разговора, что ушёл по сеансу: служебные запросы чата у
	// локальной модели причиной не будут — личного в них не находили.
	d.sticky = g.route("friend", "chat-7", "ещё вопрос", "127.0.0.1:4000", nil, true)
	// Запрос с личным токеном — не через чат.
	d.own = g.ask("nikolay", "вопрос из Claude Code", "ответ")
	return d
}

func checkChat(t *testing.T, src Source, d chatData) {
	t.Helper()
	reqs := func(q Query) []string {
		t.Helper()
		rows, err := src.ListRequests(q)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, e := range rows {
			out = append(out, e.Req)
		}
		return out
	}
	for _, c := range []struct {
		q    Query
		want []string
	}{
		{Query{Route: "refused"}, []string{d.over}},
		{Query{Route: "local"}, []string{d.sticky, d.tags, d.title}},
		{Query{Route: "local", Why: "task"}, []string{d.tags, d.title}},
		{Query{Route: "cloud"}, []string{d.own, d.q2, d.q1}},
		{Query{Route: "refused", User: "nikolay"}, nil},
	} {
		if got := reqs(c.q); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%+v: %v, want %v", c.q, got, c.want)
		}
	}
	r, err := src.ListRoutes(Query{})
	if err != nil {
		t.Fatal(err)
	}
	if want := (Routes{Cloud: 3, Local: 3, Refused: 1, Why: []Find{{"task", 2}, {"sticky", 1}}, ExposedWhy: []Find{}}); !reflect.DeepEqual(r, want) {
		t.Errorf("routes: %+v, want %+v", r, want)
	}
	rows, err := src.ListRequests(Query{})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range rows {
		want := "webui"
		if e.Req == d.own || e.Req == d.sticky {
			want = ""
		}
		if e.Via != want || !e.Intact {
			t.Errorf("%s: via %q intact %v, want %q", e.Req, e.Via, e.Intact, want)
		}
	}
	open := func(req string) Detail {
		t.Helper()
		dt, ok, err := src.Open(req)
		if err != nil || !ok {
			t.Fatalf("open %s: %v %v", req, ok, err)
		}
		return dt
	}
	if dt := open(d.title); dt.RouteOf() != "local" || dt.Local != "task" || dt.Class != "title_generation" || dt.Via != "webui" || dt.Upstream != "127.0.0.1:4000" || !dt.Checked {
		t.Errorf("the title: %+v", dt.Entry)
	}
	if dt := open(d.q1); dt.RouteOf() != "cloud" || dt.Via != "webui" || dt.Policy == nil || dt.Policy.Count != 1 {
		t.Errorf("the question: %+v", dt.Entry)
	}
	if dt := open(d.sticky); dt.Cause != nil {
		t.Errorf("a service request of the chat is the cause of a sticky one: %+v", dt.Cause)
	}
	checkErrors(t, src, map[string]int{"friend": 0, "nikolay": 0})
}

func TestChatInMemory(t *testing.T) {
	g := newGate(t)
	d := writeChat(g)
	checkChat(t, g.index(), d)
}

func TestChatInPostgres(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	d := writeChat(g)
	p := l.open(g, PGConfig{})
	poll(t, p)
	checkChat(t, p, d)
	// Столбец local служебного запроса, правленый в базе, расходится с
	// квитанцией: строка не цела.
	l.exec(fmt.Sprintf("UPDATE %s.requests SET local = '' WHERE req = '%s'", pgwire.Ident(l.schema), d.title))
	for _, e := range list(t, p, Query{User: "friend"}) {
		if (e.Req == d.title) == e.Intact {
			t.Errorf("%s: intact %v (%s)", e.Req, e.Intact, e.Problem)
		}
	}
	// Отказ, чьей квитанции запроса в базе нет (её файла уже нет): в отборе
	// «Отказано» и в счёте он — по исходу (в памяти такой строки нет вовсе:
	// ответ без запроса список не держит).
	g.write("noreq", stepResponse, map[string]any{"req": "noreq0001", "status": 0, "error": "refused", "bytes": 0})
	poll(t, p)
	if rows := list(t, p, Query{User: "noreq", Route: "refused"}); len(rows) != 1 {
		t.Errorf("a refusal without its request: %+v", rows)
	}
	if r, err := p.ListRoutes(Query{User: "noreq"}); err != nil || r.Refused != 1 || r.Cloud != 0 || r.Local != 0 {
		t.Errorf("a refusal without its request is counted as %+v (%v)", r, err)
	}
}

// Таблицы версии 3: строки служебных запросов чата, которые прежний esview
// прочёл из квитанций нового шлюза, — с пустым local. Перенос при запуске
// заполняет их из квитанций; отказы версия 3 ошибками уже не считала —
// ошибки сотрудников не трогаются.
func TestPGMovesVersion3Tables(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	d := writeChat(g)
	p := l.open(g, PGConfig{})
	poll(t, p)
	p.Close()
	s := pgwire.Ident(l.schema)
	l.exec(fmt.Sprintf("UPDATE %[1]s.requests SET local = '' WHERE local = 'task'; UPDATE %[1]s.users SET errors = 5 WHERE user_name = 'friend'; UPDATE %[1]s.state SET version = 3", s))
	p = l.open(g, PGConfig{})
	poll(t, p)
	if v := l.exec(fmt.Sprintf("SELECT version FROM %s.state", s)); *v[0].Rows[0][0] != fmt.Sprint(pgSchemaVersion) {
		t.Fatalf("version %s", *v[0].Rows[0][0])
	}
	checkErrors(t, p, map[string]int{"friend": 5})
	for _, e := range list(t, p, Query{}) {
		if !e.Intact {
			t.Errorf("after the move: %+v", e)
		}
	}
	if rows := list(t, p, Query{Route: "local", Why: "task"}); len(rows) != 2 || rows[0].Req != d.tags || rows[1].Req != d.title {
		t.Errorf("the service requests after the move: %+v", rows)
	}
}

// API: отбор route=refused, счёт отказов в /api/routes, via в строке.
func TestServerChat(t *testing.T) {
	g := newGate(t)
	d := writeChat(g)
	token, sum, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(g.index(), sum, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	get := func(path string, v any) int {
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
	}
	var rows []struct{ Req, Route, Via, Local string }
	if code := get("/api/requests?route=refused", &rows); code != 200 || len(rows) != 1 || rows[0].Req != d.over || rows[0].Route != "refused" || rows[0].Via != "webui" {
		t.Errorf("route=refused: %d %+v", code, rows)
	}
	if code := get("/api/requests?route=local&why=task", &rows); code != 200 || len(rows) != 2 || rows[0].Local != "task" {
		t.Errorf("route=local&why=task: %d %+v", code, rows)
	}
	var r Routes
	if code := get("/api/routes?route=refused", &r); code != 200 || r.Refused != 1 || r.Cloud != 3 || r.Local != 3 {
		t.Errorf("routes: %d %+v", code, r)
	}
	if code := get("/api/requests?route=denied", nil); code != http.StatusBadRequest {
		t.Errorf("route=denied: %d", code)
	}
}
