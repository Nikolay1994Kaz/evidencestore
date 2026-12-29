package view

// Личное, ушедшее в облако (DECISIONS, п. 132): отбор, счёт и перенос таблиц
// Postgres.

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// exposedReqs — запросы writeExposed.
type exposedReqs struct{ gate, clean, tel, browser, unreachable, unsent, broke, gone, local string }

// writeExposed — все пути личного: через шлюз по маршруту без своей модели (в
// вопросе — ИИН, во всём теле — ещё и телефон), мимо шлюза (телефон нашёлся
// только в прочитанном файле), из браузера; запрос, на котором связь оборвалась, — он
// мог дойти (P-1068), — и тот, чей ответ клиент не дождался; и что личным в облаке не
// считается: проверенный чистый запрос, запросы, которые не ушли, — без соединения с
// моделью и не отправленный — и уведённый к своей модели.
func writeExposed(g *gate) exposedReqs {
	g.t.Helper()
	find := func(kv ...any) []map[string]any {
		var out []map[string]any
		for i := 0; i < len(kv); i += 2 {
			out = append(out, map[string]any{"kind": kv[i], "n": kv[i+1]})
		}
		return out
	}
	d := exposedReqs{g.prefix + "gate", g.prefix + "clean", g.prefix + "tel", g.prefix + "browser", g.prefix + "unreach", g.prefix + "unsent", g.prefix + "broke", g.prefix + "gone", g.prefix + "local"}
	write := func(user, req string, ask, answer map[string]any) {
		a := map[string]any{"req": req, "route": "/anthropic", "api": "anthropic", "upstream": "api.example", "prompt": "вопрос [iin]", "bytes": 10, "sha256": strings.Repeat("0", 64)}
		for k, v := range ask {
			a[k] = v
		}
		g.write(user, stepRequest, a)
		b := map[string]any{"req": req, "status": 200, "answer": "ответ", "ms": 5, "complete": true, "bytes": 10}
		for k, v := range answer {
			b[k] = v
		}
		g.write(user, stepResponse, b)
	}
	seen := func(by, client string, found []map[string]any) map[string]any {
		return map[string]any{"by": by, "client": client, "version": "1", "found": found}
	}
	write("ivanov", d.gate, map[string]any{"exposed": find("iin", 1)}, map[string]any{"exposed": find("iin", 2, "phone", 1)})
	write("ivanov", d.clean, nil, map[string]any{"checked": true})
	write("petrova", d.tel, map[string]any{"route": "/otel", "upstream": "", "seen": seen("telemetry", "claude-code", nil)},
		map[string]any{"seen": seen("telemetry", "claude-code", find("phone", 3))})
	write("petrova", d.browser, map[string]any{"route": "/browser", "upstream": "", "seen": seen("browser", "chatgpt.com", find("card", 1))},
		map[string]any{"seen": seen("browser", "chatgpt.com", find("card", 1))})
	for _, x := range []struct{ req, why string }{{d.unreachable, "upstream-unreachable"}, {d.unsent, "not-forwarded"}, {d.broke, "upstream-broke-off"}, {d.gone, "client-gone"}} {
		write("ivanov", x.req, map[string]any{"exposed": find("iin", 1)}, map[string]any{"status": 0, "error": x.why, "answer": "", "exposed": find("iin", 1)})
	}
	write("ivanov", d.local, map[string]any{"upstream": "127.0.0.1:4000", "private": map[string]any{"found": find("iin", 1)}}, nil)
	return d
}

// checkExposed — отбор и счёт над любым хранилищем списка.
func checkExposed(t *testing.T, src Source, d exposedReqs) {
	t.Helper()
	byReq := map[string]Entry{}
	reqs := func(q Query) []string {
		t.Helper()
		rows, err := src.ListRequests(q)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, e := range rows {
			out = append(out, e.Req)
			byReq[e.Req] = e
		}
		slices.Sort(out)
		return out
	}
	want := func(what string, got []string, reqs ...string) {
		t.Helper()
		slices.Sort(reqs)
		if !reflect.DeepEqual(got, reqs) && !(len(got) == 0 && len(reqs) == 0) {
			t.Errorf("%s: %v, want %v", what, got, reqs)
		}
	}
	want("all", reqs(Query{}), d.gate, d.clean, d.tel, d.browser, d.unreachable, d.unsent, d.broke, d.gone, d.local)
	want("exposed", reqs(Query{Route: "exposed"}), d.gate, d.tel, d.browser, d.broke, d.gone)
	want("exposed, phone", reqs(Query{Route: "exposed", Why: "phone"}), d.gate, d.tel)
	want("exposed, iin", reqs(Query{Route: "exposed", Why: "iin"}), d.gate, d.broke, d.gone)
	want("exposed, term", reqs(Query{Route: "exposed", Why: "term"}))
	want("exposed of petrova", reqs(Query{Route: "exposed", User: "petrova"}), d.tel, d.browser)
	want("cloud", reqs(Query{Route: "cloud"}), d.gate, d.clean, d.tel, d.browser, d.unreachable, d.unsent, d.broke, d.gone)
	want("why without a route: sent to the local model", reqs(Query{Why: "iin"}), d.local)
	r, err := src.ListRoutes(Query{})
	if err != nil {
		t.Fatal(err)
	}
	if w := (Routes{Cloud: 8, Local: 1, Why: []Find{{"iin", 1}}, Exposed: 5, ExposedWhy: []Find{{"iin", 3}, {"phone", 2}, {"card", 1}}}); !reflect.DeepEqual(r, w) {
		t.Errorf("routes: %+v, want %+v", r, w)
	}
	if r, _ := src.ListRoutes(Query{User: "ivanov"}); r.Exposed != 3 || len(r.ExposedWhy) != 2 {
		t.Errorf("routes of ivanov: %+v", r)
	}
	e := byReq[d.gate]
	if e.Exposed != "iin,phone" || !reflect.DeepEqual(e.Found, []Find{{"iin", 1}}) || !reflect.DeepEqual(e.SeenFound, []Find{{"iin", 2}, {"phone", 1}}) || e.Checked || !e.Intact {
		t.Errorf("through the gateway: %+v", e)
	}
	if e := byReq[d.clean]; !e.Checked || e.Exposed != "" {
		t.Errorf("checked, nothing private: %+v", e)
	}
	if e := byReq[d.tel]; e.Exposed != "phone" || !e.Intact {
		t.Errorf("past the gateway: %+v", e)
	}
	if e := byReq[d.local]; e.Exposed != "" || e.Local != "iin" {
		t.Errorf("sent to the local model: %+v", e)
	}
}

func TestExposedInMemory(t *testing.T) {
	g := newGate(t)
	d := writeExposed(g)
	checkExposed(t, g.index(), d)
}

func TestExposedInPostgres(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	d := writeExposed(g)
	p := l.open(g, PGConfig{})
	poll(t, p)
	checkExposed(t, p, d)
	// Столбец, правленый в базе, расходится с квитанцией: строка не цела.
	for _, c := range []struct{ column, req string }{{"exposed", d.browser}, {"exposed_after", d.tel}} {
		l.exec(fmt.Sprintf("UPDATE %s.requests SET %s = '' WHERE req = '%s'", pgwire.Ident(l.schema), c.column, c.req))
		for _, e := range list(t, p, Query{User: "petrova"}) {
			if e.Req == c.req && (e.Intact || !strings.Contains(e.Problem, "("+c.column+")")) {
				t.Errorf("a changed %s: %+v", c.column, e)
			}
		}
	}
}

// serve — страница над квитанциями g с общим токеном: get читает адрес API.
func serve(t *testing.T, g *gate) (get func(path string, v any) int) {
	t.Helper()
	token, sum, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(g.index(), sum, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return func(path string, v any) int {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if v != nil && resp.StatusCode == http.StatusOK {
			if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
				t.Fatal(err)
			}
		}
		return resp.StatusCode
	}
}

// API: route=exposed — отбор, счёт — в /api/routes, у строки — exposed.
func TestServerExposed(t *testing.T) {
	g := newGate(t)
	d := writeExposed(g)
	get := serve(t, g)
	var rows []Entry
	if code := get("/api/requests?route=exposed&why=card", &rows); code != http.StatusOK || len(rows) != 1 || rows[0].Req != d.browser || rows[0].Route != "cloud" || rows[0].Exposed != "card" {
		t.Errorf("route=exposed&why=card: %d %+v", code, rows)
	}
	var r Routes
	if code := get("/api/routes", &r); code != http.StatusOK || r.Exposed != 5 {
		t.Errorf("routes: %d %+v", code, r)
	}
}

// Страница и сервер одинаково считают, какой запрос не ушёл, а у каждого исхода без
// ответа есть слова: незнакомый страница показала бы как записан.
func TestPageKnowsTheOutcomesWithoutAnAnswer(t *testing.T) {
	js, err := ui.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{"upstream-unreachable", "upstream-broke-off", "upstream-redirected", "client-gone", "not-forwarded", "no-response", "refused"} {
		if !regexp.MustCompile(`(?m)^  "` + out + `": "[а-яё ]+",$`).Match(js) {
			t.Errorf("app.js has no words for %s", out)
		}
	}
	for fn, want := range map[string][]string{"neverLeft": neverLeft, "mayHaveLeft": {"upstream-broke-off"}} {
		var got []string
		if m := regexp.MustCompile(`(?m)^const ` + fn + ` = \(e\) => (.*);$`).FindSubmatch(js); m != nil {
			for _, x := range regexp.MustCompile(`e\.error === "([^"]+)"`).FindAllSubmatch(m[1], -1) {
				got = append(got, string(x[1]))
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("app.js, %s: %v, want %v", fn, got, want)
		}
	}
}
