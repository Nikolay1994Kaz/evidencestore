package view

// Куда ушёл запрос — в облако или к локальной модели — и почему: строка
// списка, отбор, счёт, причина сеанса; в памяти, в Postgres и через API.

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

// route — запрос сотрудника в сеансе session, ушедший на upstream; found и
// sticky — что о нём сказала проверка личного (nil и false — ничего: в
// облако). upstream "" — квитанция шлюза до 01.12: поля нет. Возвращает req.
func (g *gate) route(user, session, text, upstream string, found []Find, sticky bool) string {
	g.t.Helper()
	g.n++
	req := fmt.Sprintf("%sreq%04d", g.prefix, g.n)
	body := map[string]any{"req": req, "api": "anthropic", "path": "/v1/messages", "model": "claude-test", "session": session,
		"prompt": text, "messages": 1, "bytes": 100, "sha256": strings.Repeat("0", 64)}
	if upstream != "" {
		body["upstream"] = upstream
	}
	if found != nil || sticky {
		body["private"] = map[string]any{"found": found, "sticky": sticky}
	}
	g.write(user, stepRequest, body)
	g.write(user, stepResponse, map[string]any{"req": req, "status": 200, "answer": "ответ", "usage": map[string]int{"in": 10, "out": 5},
		"ms": 120, "complete": true, "bytes": 50})
	return req
}

// routeData — семь запросов: три в облако (один — из квитанции без
// upstream), четыре к локальной модели (две находки сразу, сеанс дважды,
// пометка).
type routeData struct{ cloud1, iinCard, sticky, marker, cloud2, old, sticky2 string }

func writeRoutes(g *gate) routeData {
	var d routeData
	d.cloud1 = g.route("ivanov", "s0", "отчёт за ноябрь", "api.anthropic.com", nil, false)
	d.iinCard = g.route("aigerim", "s1", "клиент ИИН [iin], ИИН [iin], карта [card]", "localhost:4000", []Find{{"iin", 2}, {"card", 1}}, false)
	d.sticky = g.route("aigerim", "s1", "а что по второму пункту?", "localhost:4000", nil, true)
	d.marker = g.route("petrov", "s2", "договор, [marker]", "localhost:4000", []Find{{"marker", 1}}, false)
	d.cloud2 = g.route("ivanov", "s0", "напиши SQL", "api.anthropic.com", nil, false)
	d.old = g.route("sidorov", "", "вопрос до 01.12", "", nil, false)
	d.sticky2 = g.route("aigerim", "s1", "и третий пункт", "localhost:4000", nil, true)
	return d
}

// source — то, что API берёт у списка: в памяти и в Postgres одно и то же.
func checkRoutes(t *testing.T, src Source, d routeData) {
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
		{Query{Route: "local"}, []string{d.sticky2, d.marker, d.sticky, d.iinCard}},
		{Query{Route: "cloud"}, []string{d.old, d.cloud2, d.cloud1}},
		{Query{Route: "local", Why: "iin"}, []string{d.iinCard}},
		{Query{Why: "card"}, []string{d.iinCard}},
		{Query{Why: "sticky"}, []string{d.sticky2, d.sticky}},
		{Query{Why: "phone"}, nil},
		{Query{Route: "local", User: "aigerim"}, []string{d.sticky2, d.sticky, d.iinCard}},
		{Query{Route: "cloud", User: "aigerim"}, nil},
	} {
		if got := reqs(c.q); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%+v: %v, want %v", c.q, got, c.want)
		}
	}
	rows, err := src.ListRequests(Query{Route: "local", Why: "iin"})
	if err != nil || len(rows) != 1 {
		t.Fatalf("%v %v", rows, err)
	}
	if e := rows[0]; e.RouteOf() != "local" || e.Local != "iin,card" || e.Upstream != "localhost:4000" || e.Sticky ||
		!reflect.DeepEqual(e.Found, []Find{{"iin", 2}, {"card", 1}}) || !e.Intact {
		t.Errorf("a local request: %+v", e)
	}
	r, err := src.ListRoutes(Query{})
	if err != nil {
		t.Fatal(err)
	}
	want := Routes{Cloud: 3, Local: 4, Why: []Find{{"sticky", 2}, {"card", 1}, {"iin", 1}, {"marker", 1}}, ExposedWhy: []Find{}}
	if !reflect.DeepEqual(r, want) {
		t.Errorf("routes: %+v, want %+v", r, want)
	}
	if r, _ := src.ListRoutes(Query{User: "aigerim"}); r.Cloud != 0 || r.Local != 3 || len(r.Why) != 3 {
		t.Errorf("routes of one employee: %+v", r)
	}
	// Квитанция без upstream (шлюз до 01.12): запрос ушёл по маршруту — в
	// облако, и в памяти, и в базе.
	if rows, err := src.ListRequests(Query{User: "sidorov"}); err != nil || len(rows) != 1 || rows[0].RouteOf() != "cloud" || rows[0].Upstream != "" {
		t.Errorf("a receipt without upstream: %+v %v", rows, err)
	}
	// Запрос, ушедший по сеансу: причина — запрос того же сеанса до него,
	// где личное нашлось.
	dt, ok, err := src.Open(d.sticky)
	if err != nil || !ok {
		t.Fatalf("open: %v %v", ok, err)
	}
	if !dt.Sticky || dt.Local != "sticky" || dt.Cause == nil || dt.Cause.Req != d.iinCard || dt.Cause.Local != "iin,card" ||
		!strings.Contains(dt.Cause.Text, "[iin]") {
		t.Errorf("the cause of a sticky request: %+v", dt.Cause)
	}
	// Второй запрос по сеансу: причина — всё тот же запрос с находками, не
	// первый запрос по сеансу.
	if dt, _, _ := src.Open(d.sticky2); dt.Cause == nil || dt.Cause.Req != d.iinCard {
		t.Errorf("the cause of the second sticky request: %+v", dt.Cause)
	}
	if dt, _, _ := src.Open(d.iinCard); dt.Cause != nil {
		t.Errorf("a request that found something has no cause: %+v", dt.Cause)
	}
}

func TestRoutesInMemory(t *testing.T) {
	g := newGate(t)
	d := writeRoutes(g)
	checkRoutes(t, g.index(), d)
}

func TestRoutesInPostgres(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	d := writeRoutes(g)
	p := l.open(g, PGConfig{})
	poll(t, p)
	checkRoutes(t, p, d)
	// Столбец local, правленый в базе, расходится с квитанцией: строка не
	// цела, как при правке любого другого столбца.
	l.exec(fmt.Sprintf("UPDATE %s.requests SET local = '' WHERE req = '%s'", pgwire.Ident(l.schema), d.marker))
	rows := list(t, p, Query{User: "petrov"})
	if len(rows) != 1 || rows[0].Intact || !strings.Contains(rows[0].Problem, "(local)") {
		t.Errorf("a changed route: %+v", rows)
	}
	// Ответ без квитанции запроса (она в файле, которого уже нет): строка в
	// базе есть, маршрута у неё нет — ни в облако, ни к локальной модели.
	g.write("noreq", stepResponse, map[string]any{"req": "noreq0001", "status": 200, "answer": "ответ", "complete": true, "bytes": 5})
	poll(t, p)
	if rows := list(t, p, Query{User: "noreq"}); len(rows) != 1 || rows[0].RouteOf() != "" {
		t.Errorf("an answer without its request: %+v", rows)
	}
	if rows := list(t, p, Query{User: "noreq", Route: "cloud"}); len(rows) != 0 {
		t.Errorf("an answer without its request went to the cloud: %+v", rows)
	}
	if r, _ := p.ListRoutes(Query{User: "noreq"}); r.Cloud != 0 || r.Local != 0 {
		t.Errorf("an answer without its request is counted: %+v", r)
	}
}

// Таблицы версии 1 (без столбца local) переносятся при запуске: local
// заполняется из квитанций в базе, строки целы, версия — последняя.
func TestPGMovesVersion1Tables(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	d := writeRoutes(g)
	p := l.open(g, PGConfig{})
	poll(t, p)
	p.Close()
	s := pgwire.Ident(l.schema)
	l.exec(fmt.Sprintf("DROP INDEX %[1]s.requests_local; ALTER TABLE %[1]s.requests DROP COLUMN local; UPDATE %[1]s.state SET version = 1", s))
	p = l.open(g, PGConfig{})
	poll(t, p)
	if v := l.exec(fmt.Sprintf("SELECT version FROM %s.state", s)); *v[0].Rows[0][0] != fmt.Sprint(pgSchemaVersion) {
		t.Fatalf("version %s", *v[0].Rows[0][0])
	}
	checkRoutes(t, p, d)
	for _, e := range list(t, p, Query{}) {
		if !e.Intact {
			t.Errorf("after the move: %+v", e)
		}
	}
}

// API: отбор route и why, счёт /api/routes; неверный отбор — 400.
func TestServerRoutes(t *testing.T) {
	g := newGate(t)
	d := writeRoutes(g)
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
	var rows []Entry
	if code := get("/api/requests?route=local&why=iin", &rows); code != 200 || len(rows) != 1 || rows[0].Req != d.iinCard {
		t.Errorf("route=local&why=iin: %d %+v", code, rows)
	}
	var r Routes
	if code := get("/api/routes?user=aigerim&route=cloud&why=iin", &r); code != 200 || r.Local != 3 || r.Cloud != 0 {
		t.Errorf("routes ignore route and why: %d %+v", code, r)
	}
	for _, bad := range []string{"route=all", "why=IIN", "why=i%27n", "why=" + strings.Repeat("a", 33)} {
		if code := get("/api/requests?"+bad, nil); code != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, code)
		}
		if code := get("/api/routes?"+bad, nil); code != http.StatusBadRequest {
			t.Errorf("routes, %s: %d", bad, code)
		}
	}
}
