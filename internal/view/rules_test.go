package view

// Правила шлюза на странице (п. 106): запрос по маршруту к модели на своём
// сервере — «Локально» с причиной route, а не «Облако»; запрос, который
// правила не пустили, — «Отказ»: не в облако и не к локальной модели, ни в
// отборе, ни в счёте, и не ошибка сотрудника. В памяти и в Postgres
// одинаково.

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

// ruled — запрос сотрудника через шлюз с правилами: маршрут шлюза gateRoute,
// local — его модель на своём сервере, checked — проверен на личное и
// ничего не нашлось; pol — решение правил. refused — правила не пустили:
// исход refused, ответа модели нет. Возвращает req.
func (g *gate) ruled(user, session, gateRoute, upstream string, local, checked bool, pol map[string]any, refused bool) string {
	g.t.Helper()
	g.n++
	req := fmt.Sprintf("%sreq%04d", g.prefix, g.n)
	body := map[string]any{"req": req, "route": gateRoute, "api": "openai", "upstream": upstream, "path": "/chat/completions", "model": "qwen",
		"session": session, "prompt": "вопрос " + req, "messages": 1, "bytes": 100, "sha256": strings.Repeat("0", 64), "policy": pol}
	if local {
		body["local"] = true
	}
	if checked {
		body["checked"] = true
	}
	g.write(user, stepRequest, body)
	if refused {
		g.write(user, stepResponse, map[string]any{"req": req, "status": 0, "error": "refused", "ms": 0, "bytes": 0})
	} else {
		g.write(user, stepResponse, map[string]any{"req": req, "status": 200, "answer": "ответ", "ms": 120, "complete": true, "bytes": 50})
	}
	return req
}

type rulesData struct{ local, cloud, noRule, limit, sticky, lost string }

func writeRules(g *gate) rulesData {
	var d rulesData
	v := strings.Repeat("ab", 32)
	d.local = g.ruled("tkp", "chat-1", "/local", "127.0.0.1:11434", true, false, map[string]any{"version": v, "rule": 3}, false)
	d.cloud = g.ruled("nikolay", "chat-2", "/cloud", "api.openai.com", false, true, map[string]any{"version": v, "rule": 1, "count": 1, "limit": 50}, false)
	d.noRule = g.ruled("tkp", "chat-1", "/cloud", "api.openai.com", false, false, map[string]any{"version": v, "refused": "no-rule"}, true)
	d.limit = g.ruled("nikolay", "chat-2", "/cloud", "api.openai.com", false, true, map[string]any{"version": v, "rule": 1, "limit": 50, "refused": "limit"}, true)
	// Запрос того же разговора, что ушёл по сеансу: причиной не будет
	// запрос маршрута к своей модели — личного в нём никто не находил.
	d.sticky = g.route("tkp", "chat-1", "ещё вопрос", "localhost:4000", nil, true)
	// Отказ, чья квитанция ответа не легла: отказ узнаётся по квитанции
	// запроса.
	g.n++
	d.lost = fmt.Sprintf("%sreq%04d", g.prefix, g.n)
	g.write("ivan", stepRequest, map[string]any{"req": d.lost, "route": "/cloud", "api": "openai", "upstream": "api.openai.com", "path": "/chat/completions",
		"prompt": "вопрос", "messages": 1, "bytes": 100, "sha256": strings.Repeat("0", 64), "policy": map[string]any{"version": v, "refused": "no-rule"}})
	return d
}

func checkRules(t *testing.T, src Source, d rulesData) {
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
		{Query{Route: "local"}, []string{d.sticky, d.local}},
		{Query{Route: "local", Why: "route"}, []string{d.local}},
		{Query{Route: "cloud"}, []string{d.cloud}},
		{Query{}, []string{d.lost, d.sticky, d.limit, d.noRule, d.cloud, d.local}},
	} {
		if got := reqs(c.q); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%+v: %v, want %v", c.q, got, c.want)
		}
	}
	r, err := src.ListRoutes(Query{})
	if err != nil {
		t.Fatal(err)
	}
	if want := (Routes{Cloud: 1, Local: 2, Refused: 3, Why: []Find{{"route", 1}, {"sticky", 1}}, ExposedWhy: []Find{}}); !reflect.DeepEqual(r, want) {
		t.Errorf("routes: %+v, want %+v", r, want)
	}
	open := func(req string) Detail {
		t.Helper()
		dt, ok, err := src.Open(req)
		if err != nil || !ok {
			t.Fatalf("open %s: %v %v", req, ok, err)
		}
		return dt
	}
	if dt := open(d.local); dt.RouteOf() != "local" || dt.Local != "route" || dt.GateRoute != "/local" || dt.Policy == nil || dt.Policy.Rule != 3 || !dt.Intact {
		t.Errorf("the local route: %+v", dt.Entry)
	}
	if dt := open(d.cloud); dt.RouteOf() != "cloud" || !dt.Checked || dt.Policy == nil || *dt.Policy != (Policy{Version: strings.Repeat("ab", 32), Rule: 1, Count: 1, Limit: 50}) {
		t.Errorf("the cloud: %+v", dt.Entry)
	}
	for _, req := range []string{d.noRule, d.limit} {
		if dt := open(req); dt.RouteOf() != "refused" || dt.Error != "refused" || dt.Policy == nil || dt.Policy.Refused == "" || !dt.Intact {
			t.Errorf("refused %s: %+v", req, dt.Entry)
		}
	}
	if dt := open(d.lost); dt.RouteOf() != "refused" || dt.Answered {
		t.Errorf("a refusal without its answer receipt: %+v", dt.Entry)
	}
	if dt := open(d.sticky); dt.Cause != nil {
		t.Errorf("a request to the office's own model is the cause of a sticky one: %+v", dt.Cause)
	}
	checkErrors(t, src, map[string]int{"tkp": 0, "nikolay": 0})
}

// checkErrors — «ошибок N» сводки по сотрудникам: отказ по правилам — не
// ошибка.
func checkErrors(t *testing.T, src Source, want map[string]int) {
	t.Helper()
	users, err := src.ListUsers()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, u := range users {
		if _, ok := want[u.User]; ok {
			got[u.User] = u.Errors
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("errors of the employees: %v, want %v", got, want)
	}
}

// Отказ по правилам — не ошибка сотрудника, а сбой модели — ошибка, как
// прежде: и в памяти, и в Postgres.
func writeRefusalAndFailure(g *gate) {
	v := strings.Repeat("cd", 32)
	g.ruled("tkp", "chat-9", "/cloud", "api.openai.com", false, false, map[string]any{"version": v, "refused": "no-rule"}, true)
	g.n++
	req := fmt.Sprintf("%sreq%04d", g.prefix, g.n)
	g.write("nikolay", stepRequest, map[string]any{"req": req, "route": "/cloud", "api": "openai", "upstream": "api.openai.com", "path": "/chat/completions",
		"prompt": "вопрос", "messages": 1, "bytes": 100, "sha256": strings.Repeat("0", 64), "policy": map[string]any{"version": v, "rule": 1, "count": 1, "limit": 50}})
	g.write("nikolay", stepResponse, map[string]any{"req": req, "status": 529, "error": "overloaded_error", "ms": 10, "bytes": 40})
}

func TestRefusalIsNoErrorInMemory(t *testing.T) {
	g := newGate(t)
	writeRefusalAndFailure(g)
	checkErrors(t, g.index(), map[string]int{"tkp": 0, "nikolay": 1})
}

func TestRefusalIsNoErrorInPostgres(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	writeRefusalAndFailure(g)
	p := l.open(g, PGConfig{})
	poll(t, p)
	checkErrors(t, p, map[string]int{"tkp": 0, "nikolay": 1})
}

func TestRulesInMemory(t *testing.T) {
	g := newGate(t)
	d := writeRules(g)
	checkRules(t, g.index(), d)
}

// API страницы называет отказ отказом: route в списке и в открытом запросе —
// refused, а не cloud (Route в памяти — куда смотрела квитанция запроса).
func TestServerSaysRefused(t *testing.T) {
	g := newGate(t)
	d := writeRules(g)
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
	get := func(path string) []byte {
		t.Helper()
		req, _ := http.NewRequest("GET", ts.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 {
			t.Fatalf("%s: %d %s", path, resp.StatusCode, b)
		}
		return b
	}
	var rows []struct{ Req, Route string }
	if err := json.Unmarshal(get("/api/requests"), &rows); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range rows {
		got[r.Req] = r.Route
	}
	want := map[string]string{d.local: "local", d.cloud: "cloud", d.noRule: "refused", d.limit: "refused", d.lost: "refused", d.sticky: "local"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("routes in the list: %v, want %v", got, want)
	}
	for req, route := range map[string]string{d.limit: "refused", d.cloud: "cloud"} {
		var one struct{ Route string }
		if err := json.Unmarshal(get("/api/requests/"+req), &one); err != nil || one.Route != route {
			t.Errorf("opened %s: %q %v, want %q", req, one.Route, err, route)
		}
	}
}

func TestRulesInPostgres(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	d := writeRules(g)
	p := l.open(g, PGConfig{})
	poll(t, p)
	checkRules(t, p, d)
	// Отказ, чьей квитанции запроса в базе нет (её файла уже нет): отказ
	// узнаётся по исходу — и в строке, и в отборе, и в счёте.
	g.write("noreq", stepResponse, map[string]any{"req": "noreq0001", "status": 0, "error": "refused", "bytes": 0})
	poll(t, p)
	if rows := list(t, p, Query{User: "noreq"}); len(rows) != 1 || rows[0].RouteOf() != "refused" {
		t.Errorf("a refusal without its request: %+v", rows)
	}
	if rows := list(t, p, Query{User: "noreq", Route: "cloud"}); len(rows) != 0 {
		t.Errorf("a refusal went to the cloud: %+v", rows)
	}
	checkErrors(t, p, map[string]int{"noreq": 0})
}

// Таблицы версии 2: строки квитанций шлюза с правилами, прочитанные прежним
// esview, — без local маршрута и без столбца refused. Перенос при запуске
// заполняет их из квитанций в базе: строки целы, отбор и счёт верны, а
// отказы, которые прежний esview считал ошибками сотрудника, вычтены.
func TestPGMovesVersion2Tables(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	d := writeRules(g)
	p := l.open(g, PGConfig{})
	poll(t, p)
	p.Close()
	s := pgwire.Ident(l.schema)
	// Прежний esview считал отказ ошибкой сотрудника.
	l.exec(fmt.Sprintf(`UPDATE %[1]s.users AS u SET errors = u.errors + r.n
	FROM (SELECT user_name, count(*) AS n FROM %[1]s.requests WHERE error = 'refused' GROUP BY user_name) AS r WHERE u.user_name = r.user_name`, s))
	if v := l.exec(fmt.Sprintf("SELECT sum(errors) FROM %s.users", s)); *v[0].Rows[0][0] != "2" {
		t.Fatalf("the errors the earlier esview counted: %s, want 2", *v[0].Rows[0][0])
	}
	l.exec(fmt.Sprintf("UPDATE %[1]s.requests SET local = '' WHERE local = 'route'; ALTER TABLE %[1]s.requests DROP COLUMN refused; UPDATE %[1]s.state SET version = 2", s))
	p = l.open(g, PGConfig{})
	poll(t, p)
	if v := l.exec(fmt.Sprintf("SELECT version FROM %s.state", s)); *v[0].Rows[0][0] != fmt.Sprint(pgSchemaVersion) {
		t.Fatalf("version %s", *v[0].Rows[0][0])
	}
	checkRules(t, p, d)
	for _, e := range list(t, p, Query{}) {
		if !e.Intact {
			t.Errorf("after the move: %+v", e)
		}
	}
	// Столбец refused, правленый в базе, расходится с квитанцией: строка не
	// цела.
	l.exec(fmt.Sprintf("UPDATE %s.requests SET refused = '' WHERE req = '%s'", s, d.noRule))
	found := false
	for _, e := range list(t, p, Query{User: "tkp"}) {
		if e.Req == d.noRule {
			found = true
			if e.Intact || !strings.Contains(e.Problem, "(refused)") {
				t.Errorf("a changed refusal: %+v", e)
			}
		}
	}
	if !found {
		t.Error("the changed row is not listed")
	}
}
