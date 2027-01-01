package view

// Личное, ушедшее в облако метками, и запрос, которому с личным некуда идти (DECISIONS,
// п. 163): отбор, счёт и перенос таблиц Postgres.

import (
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// labelledReqs — запросы writeLabelled.
type labelledReqs struct{ iin, both, clean, unsent, withheld, alone, noRule string }

// writeLabelled — маршрут с метками: с одним видом личного, с двумя, без личного, не
// дошедший до облака, с грифом — никуда (и тот же отказ, чья вторая квитанция не легла);
// и отказ по правилам.
func writeLabelled(g *gate) labelledReqs {
	g.t.Helper()
	g.at = time.Date(2027, 1, 2, 9, 0, 0, 0, time.UTC) // раньше firstLabels меток не было
	d := labelledReqs{g.prefix + "iin", g.prefix + "both", g.prefix + "clean", g.prefix + "unsent", g.prefix + "withheld", g.prefix + "alone", g.prefix + "norule"}
	type m = map[string]any
	find := func(kv ...any) (out []m) {
		for i := 0; i < len(kv); i += 2 {
			out = append(out, m{"kind": kv[i], "n": kv[i+1]})
		}
		return out
	}
	write := func(user, req string, ask, answer m) {
		a := m{"req": req, "route": "/cloud", "api": "openai", "upstream": "api.example", "prompt": "вопрос", "bytes": 10, "sha256": strings.Repeat("0", 64)}
		for k, v := range ask {
			a[k] = v
		}
		b := m{"req": req, "status": 200, "answer": "ответ", "ms": 5, "complete": true, "bytes": 10}
		for k, v := range answer {
			b[k] = v
		}
		if req == d.both { // файл с ответом прочли раньше
			g.write(user, stepResponse, b)
		}
		g.write(user, stepRequest, a)
		if req != d.both && req != d.alone {
			g.write(user, stepResponse, b)
		}
	}
	refused := m{"status": 0, "error": "refused", "answer": "", "complete": false}
	write("ivanov", d.iin, m{"prompt": "ИИН [ИИН-1]", "labelled": find("iin", 3)}, m{"answer": "Проверил [ИИН-1]", "restored": 1})
	write("petrova", d.both, m{"labelled": find("iin", 1, "phone", 2)}, nil)
	write("ivanov", d.clean, m{"checked": true}, nil)
	write("ivanov", d.unsent, m{"labelled": find("card", 1)}, m{"status": 0, "error": "upstream-unreachable", "answer": ""})
	write("petrova", d.withheld, m{"prompt": "[marker]. ИИН [iin]", "private": m{"found": find("iin", 1, "marker", 1), "refused": true}}, refused)
	write("ivanov", d.alone, m{"private": m{"found": find("marker", 1), "refused": true}}, nil)
	write("petrova", d.noRule, m{"policy": m{"version": "v", "refused": "no-rule"}}, refused)
	return d
}

// checkLabelled — отбор и счёт над любым хранилищем списка.
func checkLabelled(t *testing.T, src Source, d labelledReqs) {
	t.Helper()
	byReq := map[string]Entry{}
	want := func(what string, q Query, reqs ...string) {
		t.Helper()
		rows, err := src.ListRequests(q)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, e := range rows {
			got = append(got, e.Req)
			byReq[e.Req] = e
		}
		slices.Sort(got)
		slices.Sort(reqs)
		if !slices.Equal(got, reqs) {
			t.Errorf("%s: %v, want %v", what, got, reqs)
		}
	}
	want("all", Query{}, d.iin, d.both, d.clean, d.unsent, d.withheld, d.alone, d.noRule)
	want("with labels", Query{Route: "labelled"}, d.iin, d.both)
	want("with labels, phone", Query{Route: "labelled", Why: "phone"}, d.both)
	want("with labels, card", Query{Route: "labelled", Why: "card"})
	want("with labels, ivanov", Query{Route: "labelled", User: "ivanov"}, d.iin)
	want("with private data", Query{Route: "exposed"})
	want("the cloud", Query{Route: "cloud"}, d.iin, d.both, d.clean, d.unsent)
	want("the own model", Query{Route: "local"})
	want("refused", Query{Route: "refused"}, d.withheld, d.alone, d.noRule)
	r, err := src.ListRoutes(Query{})
	if err != nil {
		t.Fatal(err)
	}
	if w := (Routes{Cloud: 4, Refused: 3, Why: []Find{}, ExposedWhy: []Find{}, Labelled: 2, LabelledWhy: []Find{{"iin", 2}, {"phone", 1}}}); !reflect.DeepEqual(r, w) {
		t.Errorf("routes: %+v, want %+v", r, w)
	}
	if e := byReq[d.iin]; e.Labelled != "iin" || e.Restored != 1 || e.Exposed != "" || !reflect.DeepEqual(e.Found, []Find{{"iin", 3}}) || !e.Intact || e.Text != "ИИН [ИИН-1]" {
		t.Errorf("with labels: %+v", e)
	}
	if e := byReq[d.withheld]; !e.Withheld || e.Labelled != "" || e.Local != "" || e.RouteOf() != "refused" || !reflect.DeepEqual(e.Found, []Find{{"iin", 1}, {"marker", 1}}) || !e.Intact {
		t.Errorf("nowhere to go: %+v", e)
	}
	if e := byReq[d.noRule]; e.Withheld || e.refusedBy() != "no-rule" {
		t.Errorf("no rule: %+v", e)
	}
}

func TestLabelledInMemory(t *testing.T) {
	g := newGate(t)
	d := writeLabelled(g)
	checkLabelled(t, g.index(), d)
}

func TestLabelledInPostgres(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	d := writeLabelled(g)
	p := l.open(g, PGConfig{})
	poll(t, p)
	checkLabelled(t, p, d)
	p.Close()
	s := pgwire.Ident(l.schema)
	// Таблицы прежних версий: столбца не было, а квитанции нового шлюза прежний esview
	// уже прочёл.
	for _, from := range []int{5, 6, 7} {
		l.exec(fmt.Sprintf("DROP INDEX %[1]s.requests_labelled; ALTER TABLE %[1]s.requests DROP COLUMN labelled; UPDATE %[1]s.requests SET refused = '' WHERE refused = 'private'; UPDATE %[1]s.state SET version = %[2]d", s, from))
		p = l.open(g, PGConfig{})
		poll(t, p)
		if v := l.exec(fmt.Sprintf("SELECT version FROM %s.state", s)); *v[0].Rows[0][0] != fmt.Sprint(pgSchemaVersion) {
			t.Errorf("from %d: version %s", from, *v[0].Rows[0][0])
		}
		checkLabelled(t, p, d)
		p.Close()
	}
	// Столбец, правленый в базе, расходится с квитанцией: строка не цела.
	l.exec(fmt.Sprintf("UPDATE %[1]s.requests SET labelled = '' WHERE req = '%[2]s'; UPDATE %[1]s.requests SET labelled = 'iin' WHERE req = '%[3]s'; UPDATE %[1]s.requests SET request = 'не квитанция' WHERE req = '%[4]s'",
		s, d.both, d.clean, d.withheld))
	p = l.open(g, PGConfig{})
	defer p.Close()
	for _, e := range list(t, p, Query{}) {
		if e.Req == d.withheld { // квитанции не прочесть: что с запросом, говорят столбцы
			if !e.Withheld || e.Intact || e.RouteOf() != "refused" {
				t.Errorf("nowhere to go, and the receipt is spoiled: %+v", e)
			}
			continue
		}
		if changed := e.Req == d.both || e.Req == d.clean; changed == e.Intact || changed && !strings.Contains(e.Problem, "(labelled)") {
			t.Errorf("a changed labelled: %+v", e)
		}
	}
}

// Одно имя запроса у двух квитанций: верна последняя целая. Меток в ней нет — прежние не
// остаются ни в списке, ни в столбце, по которому ищут; отказа — тоже.
func TestLabelledOfTheLastReceipt(t *testing.T) {
	g := newGate(t)
	g.at = time.Date(2027, 1, 2, 9, 0, 0, 0, time.UTC)
	type m = map[string]any
	ask := func(req string, more m) {
		a := m{"req": req, "route": "/cloud", "api": "openai", "upstream": "api.example", "prompt": "вопрос"}
		for k, v := range more {
			a[k] = v
		}
		g.write("ivanov", stepRequest, a)
	}
	l := newLiveDB(t)
	p := l.open(g, PGConfig{})
	defer p.Close()
	ask("one", m{"labelled": []m{{"kind": "iin", "n": 1}}})
	ask("two", m{"private": m{"found": []m{{"kind": "marker", "n": 1}}, "refused": true}})
	ask("three", nil)
	poll(t, p) // строки уже в базе, когда приходят вторые квитанции
	ask("one", nil)
	ask("two", m{"labelled": []m{{"kind": "phone", "n": 1}}})
	ask("three", m{"labelled": []m{{"kind": "card", "n": 1}}})
	poll(t, p)
	for name, src := range map[string]Source{"memory": g.index(), "postgres": p} {
		rows, err := src.ListRequests(Query{})
		if err != nil || len(rows) != 3 {
			t.Fatalf("%s: %d rows, %v", name, len(rows), err)
		}
		for _, e := range rows {
			if want := map[string]string{"one": "", "two": "phone", "three": "card"}[e.Req]; e.Labelled != want || e.Withheld || !e.Intact {
				t.Errorf("%s: %s: labelled %q, refused %v, %s", name, e.Req, e.Labelled, e.Withheld, e.Problem)
			}
		}
		if rows, err = src.ListRequests(Query{Route: "labelled"}); err != nil || len(rows) != 2 {
			t.Errorf("%s: with labels: %d rows, %v", name, len(rows), err)
		}
	}
}

// API: route=labelled — отбор, счёт — в /api/routes.
func TestServerLabelled(t *testing.T) {
	g := newGate(t)
	d := writeLabelled(g)
	get := serve(t, g)
	var rows []Entry
	if code := get("/api/requests?route=labelled&why=phone", &rows); code != http.StatusOK || len(rows) != 1 || rows[0].Req != d.both || rows[0].Labelled != "iin,phone" {
		t.Errorf("route=labelled&why=phone: %d %+v", code, rows)
	}
	var r Routes
	if code := get("/api/routes", &r); code != http.StatusOK || r.Labelled != 2 {
		t.Errorf("routes: %d %+v", code, r)
	}
}
