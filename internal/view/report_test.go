package view

// Отчёт для директора (DECISIONS, п. 166).

import (
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/setlog"
)

func december(day int) time.Time { return time.Date(2026, 12, day, 9, 0, 0, 0, time.UTC) }

// month — отбор отчёта за декабрь 2026.
var month = Query{From: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), To: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}

// ⭐ Счёт по людям — в памяти и в базе один, складывается в счёт страницы (ListRoutes), а
// запросы до и после месяца в него не идут.
func TestReportCountsPeople(t *testing.T) {
	g := newGate(t)
	g.at = time.Date(2026, 11, 30, 23, 59, 50, 0, time.UTC)
	g.ask("ivanov", "ещё ноябрь", "ответ")
	g.write("ivanov", stepRequest, map[string]any{"req": "november", "route": "/a", "api": "openai", "upstream": "api.example", "prompt": "[email]", "exposed": []Find{{"email", 1}}})
	g.write("ivanov", stepResponse, map[string]any{"req": "november", "status": 200, "answer": "ответ", "complete": true})
	g.at = december(3)
	g.ask("sidorov", "остатки", "40")
	d := writeExposed(g)
	g.ruled("petrova", "s", "/cloud", "api.example", false, true, map[string]any{"version": "v", "refused": "no-rule"}, true)
	g.prefix = "l-"
	writeLabelled(g) // 2 января: после месяца
	both(t, g, func(t *testing.T, src Source) {
		got, err := src.ListPeople(month)
		if err != nil {
			t.Fatal(err)
		}
		want := []PersonSum{
			{User: "ivanov", Requests: 7, Cloud: 6, Local: 1, Exposed: 3, Uncounted: 3, Kinds: []Find{{"iin", 3}, {"phone", 1}}},
			{User: "petrova", Requests: 3, Cloud: 2, Refused: 1, Exposed: 2, Kinds: []Find{{"card", 1}, {"phone", 1}}},
			{User: "sidorov", Requests: 1, Cloud: 1, Unchecked: 1, TokensCloud: 15, TokensDay: 15}, // шлюз newGate о проверке не пишет
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("December:\n%+v\nwant\n%+v", got, want)
		}
		r, err := src.ListRoutes(month)
		if err != nil {
			t.Fatal(err)
		}
		var sum Routes
		for _, p := range got {
			sum.Cloud += p.Cloud
			sum.Local += p.Local
			sum.Refused += p.Refused
			sum.Exposed += p.Exposed
			sum.Labelled += p.Labelled
		}
		if sum.Cloud != r.Cloud || sum.Local != r.Local || sum.Refused != r.Refused || sum.Exposed != r.Exposed || sum.Labelled != r.Labelled {
			t.Errorf("the people add up to %+v, and the page counts %+v", sum, r)
		}
		jan := Query{From: month.To, To: month.To.AddDate(0, 1, 0)}
		if got, err = src.ListPeople(jan); err != nil || len(got) != 2 || got[0].User != "ivanov" || got[0].Labelled != 1 || got[1].Labelled != 1 || got[1].Refused != 2 {
			t.Errorf("January: %+v, %v", got, err)
		}
		if got, err = src.ListPeople(Query{From: month.From, To: month.To, Only: map[string]bool{"sidorov": true}}); err != nil || len(got) != 1 || got[0].User != "sidorov" {
			t.Errorf("one person: %+v, %v", got, err)
		}
		if got, err = src.ListPeople(Query{Only: map[string]bool{}}); err != nil || got == nil || len(got) != 0 {
			t.Errorf("nobody: %+v, %v", got, err)
		}
	})
	_ = d
}

// ⭐ «Не нашли» и «не смотрели» — разное: запрос в облако без проверки на личное сосчитан, а
// проверенный, с находкой, с метками, не ушедший, у своей модели и ещё без ответа — нет. Слова
// человека о проверке проверкой не становятся.
func TestReportCountsWhatNobodyChecked(t *testing.T) {
	g := newGate(t)
	g.at = december(4)
	cloud := map[string]any{"route": "/a", "api": "openai", "upstream": "api.example", "prompt": "вопрос"}
	done := map[string]any{"status": 200, "answer": "ответ", "complete": true}
	ask := func(user string, req, resp map[string]any) {
		g.n++
		a, b := map[string]any{"req": fmt.Sprintf("check%03d", g.n)}, map[string]any{"req": fmt.Sprintf("check%03d", g.n)}
		for _, x := range []map[string]any{cloud, req} {
			for k, v := range x {
				a[k] = v
			}
		}
		g.write(user, stepRequest, a)
		if resp == nil {
			return
		}
		for _, x := range []map[string]any{done, resp} {
			for k, v := range x {
				b[k] = v
			}
		}
		g.write(user, stepResponse, b)
	}
	none := map[string]any{}
	ask("nobody-looked", none, none)
	ask("nobody-looked", map[string]any{"prompt": `{"checked":true}`}, map[string]any{"answer": `вот: "checked":true`})
	ask("looked", map[string]any{"checked": true}, none)
	ask("looked", none, map[string]any{"checked": true})
	ask("found", none, map[string]any{"exposed": []Find{{"iin", 1}}})
	ask("found", map[string]any{"exposed": []Find{{"iin", 1}}}, none)
	ask("labelled", map[string]any{"labelled": []Find{{"iin", 1}}}, none)
	ask("own", map[string]any{"local": true}, none)
	ask("waits", none, nil)
	ask("never-left", none, map[string]any{"status": 502, "error": "upstream-unreachable"})
	ask("refused", none, map[string]any{"status": 0, "error": "refused"}) // шлюз, который о правиле в запросе ещё не писал
	both(t, g, func(t *testing.T, src Source) {
		got, err := src.ListPeople(month)
		if err != nil || len(got) != 8 {
			t.Fatalf("%+v %v", got, err)
		}
		for _, p := range got {
			if want := map[string]int{"nobody-looked": 2}[p.User]; p.Unchecked != want {
				t.Errorf("%s: %d requests that nobody checked, want %d", p.User, p.Unchecked, want)
			}
			if want := map[string]int{"refused": 1}[p.User]; p.Refused != want {
				t.Errorf("%s: %d refused, want %d", p.User, p.Refused, want)
			}
		}
	})
}

// reportActions — действия одного сервера за месяц: сделанное, отменённое, разрешённое,
// запрещённое, остановленное и то, что кончилось ничем.
func reportActions(t *testing.T) (*mcp, *mcp, *Actions) {
	t.Helper()
	dir := t.TempDir()
	pg, crm := newMCP(t, dir, "Склад", "esmcp", 3), newMCP(t, dir, "CRM", "esmcp-crm", 4)
	pg.at = time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	pg.act("ivanov", "execute", "ноябрь", "update t set a = 0", map[string]any{"outcome": "committed", "rows": 900})
	pg.at = december(2)
	pg.act("ivanov", "execute", "скидки", "update t set a = 1", map[string]any{"outcome": "committed", "rows": 40})
	gone := pg.act("ivanov", "execute", "ошибка", "update t set a = 2", map[string]any{"outcome": "committed", "rows": 7})
	u, b := pg.intent("ivanov", "undo_apply", "верни", "", map[string]any{"undoes": gone})
	pg.settle(u, b, map[string]any{"outcome": "committed", "rows": 7})
	pg.act("kozlov-agent", "execute", "одна", "update t set a = 3", map[string]any{"outcome": "committed", "rows": 1})
	pg.act("kozlov-agent", "execute", "строк не сосчитали", "update t set a = 4", map[string]any{"outcome": "committed", "rows_unknown": true})
	pg.act("ivanov", "execute", "спросил", "update t set a = 5", map[string]any{"outcome": "refused", "cause": "needs-approval", "ask": map[string]any{"sum": "s", "rows": 120, "over": 50}})
	pg.act("ivanov", "execute", "разрешили", "update t set a = 5", map[string]any{"outcome": "committed", "rows": 120, "approved": map[string]any{"id": "x", "by": "petrova"}})
	pg.act("ivanov", "execute", "запретили", "update t set a = 6", map[string]any{"outcome": "refused", "cause": causeDenied, "by": "sidorova"})
	pg.act("ivanov", "execute", "запретили раньше, чем это стали писать", "update t set a = 6", map[string]any{"outcome": "refused", "cause": causeDenied})
	pg.act("ivanov", "execute", "много", "update t set a = 7", map[string]any{"outcome": "refused", "cause": "row-limit"})
	pg.act("ivanov", "execute", "не вышло", "update t set a = 8", map[string]any{"outcome": "failed"})
	pg.act("ivanov", "execute", "обрыв", "update t set a = 9", map[string]any{"outcome": "unknown"})
	pg.intent("ivanov", "execute", "идёт", "update t set a = 10", nil)
	crm.at = december(10)
	for _, at := range []time.Duration{0, time.Hour, 2 * time.Hour, 30 * time.Hour} {
		crm.at = december(10).Add(at)
		crm.write(fmt.Sprint("stop-", at), stepOutcome, map[string]any{"agent": "ivanov", "tool": "query", "outcome": "refused", "cause": causeStopped, "by": "petrova"})
	}
	return pg, crm, actionsOf(t, pg.source(), crm.source())
}

// ⭐ Действия: сделанное и записи, отменённое — у того, что вернули, а не новым изменением;
// кто разрешил и кто запретил; остановки — по отказам; крупнейшие — без мелочи.
func TestReportOfActions(t *testing.T) {
	_, _, a := reportActions(t)
	r := a.Report(ActionQuery{From: month.From, To: month.To})
	if want := []SystemSum{
		{Name: "Склад", Done: 5, Rows: 168, NoCount: 1, Undone: 1, Refused: 3, Failed: 1, Unknown: 2, Asked: 1, Allowed: 1, Denied: 2},
		{Name: "CRM", Refused: 4},
	}; !reflect.DeepEqual(r.Systems, want) {
		t.Errorf("systems:\n%+v\nwant\n%+v", r.Systems, want)
	}
	if want := []DeciderSum{{Name: "petrova", Allowed: 1, Rows: 120}, {Name: "sidorova", Denied: 1}}; !reflect.DeepEqual(r.Deciders, want) {
		t.Errorf("deciders: %+v, want %+v", r.Deciders, want)
	}
	if len(r.Stops) != 2 || r.Stops[0].By != "petrova" || r.Stops[0].Calls != 3 || r.Stops[0].Last.Sub(r.Stops[0].First) != 2*time.Hour || r.Stops[1].Calls != 1 {
		t.Errorf("stops: %+v", r.Stops)
	}
	var largest []string
	for _, e := range r.Largest {
		largest = append(largest, fmt.Sprint(e.Reason, " ", e.Rows))
	}
	if got := strings.Join(largest, ", "); got != "разрешили 120, скидки 40, ошибка 7" || r.Largest[0].Approved.By != "petrova" || r.Largest[2].Undo == nil {
		t.Errorf("the largest: %s", got)
	}
	if r.Agents != 2 || !r.Since.Equal(time.Date(2026, 11, 20, 9, 0, 0, 5e8, time.UTC)) {
		t.Errorf("%d agents since %s", r.Agents, r.Since)
	}
	// Чужие действия в отчёт руководителя отдела не идут, а пустой месяц — пустые списки.
	if r = a.Report(ActionQuery{From: month.From, To: month.To, Only: map[string]bool{"kozlov-agent": true}}); len(r.Systems) != 1 || r.Systems[0].Done != 2 || r.Agents != 1 || len(r.Stops)+len(r.Deciders)+len(r.Largest) != 0 {
		t.Errorf("one agent: %+v", r)
	}
	if r = a.Report(ActionQuery{From: month.To}); r.Systems == nil || r.Deciders == nil || r.Largest == nil || r.Stops == nil || len(r.Systems) != 0 || r.Since.IsZero() {
		t.Errorf("an empty month: %+v", r)
	}
}

// Откат программой esundo исхода не пишет, но это откат; крупных — не больше пяти.
func TestReportUndoByAPerson(t *testing.T) {
	dir := t.TempDir()
	pg, undo := newMCP(t, dir, "pg", "esmcp", 3), newMCP(t, dir, "Откаты", "esundo", 4)
	for i := range 7 {
		pg.act("ivanov", "execute", fmt.Sprint("правка ", i), "update t set a = 1", map[string]any{"outcome": "committed", "rows": 10 + i})
	}
	undo.write("undo-1", stepUndo, map[string]any{"agent": "akhmetov", "tool": toolUndo, "reason": "рукам", "undoes": "esmcp-a003", "outcome": "pending"})
	undo.write("undo-2", stepUndo, map[string]any{"agent": "ivanov", "tool": "undo_apply", "undoes": "esmcp-a004", "outcome": "pending"})
	r := actionsOf(t, pg.source(), undo.source()).Report(ActionQuery{})
	if len(r.Systems) != 1 || r.Systems[0].Done != 7 || r.Systems[0].Undone != 1 || len(r.Largest) != maxReportLargest || r.Largest[0].Rows != 16 {
		t.Errorf("%+v", r)
	}
}

// reportServer — страница с отчётом: список людей офиса, запросы, действия и смены правил.
func reportServer(t *testing.T) (ask func(token, query string, v any) int, o *office) {
	t.Helper()
	o = newOffice(t)
	o.g.at = december(20)
	o.g.changed(setlog.Rules, 2)
	o.g.write(setlog.ActionRules, setlog.Step, setlog.Body{What: setlog.Rules, First: true, Now: "c", Count: 7}) // первый взгляд — не смена
	for i := range maxReportSettings + 3 {
		o.g.at = december(21).Add(time.Duration(i) * time.Second)
		o.g.changed(setlog.People, i)
	}
	o.g.at = time.Date(2027, 1, 5, 0, 0, 0, 0, time.UTC)
	o.g.changed(setlog.People, 99)
	_, _, a := reportActions(t)
	views, err := OpenViewLog(o.views, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { views.Close() })
	srv := quietServer(t, o.g.index(), o.usersFile, december(31), ServerConfig{Actions: a, Views: views, GatewayService: "llm", OwnJournal: true})
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return func(token, query string, v any) int {
		t.Helper()
		return apiGet(t, ts.URL+"/api/report?"+query, token, v)
	}, o
}

const monthQuery = "from=2026-12-01T00:00:00Z&to=2027-01-01T00:00:00Z"

// ⭐ Кому какой отчёт: директору — весь офис и смены правил, руководителю отдела — его отдел,
// своему журналу — никакого.
func TestReportForWhom(t *testing.T) {
	ask, o := reportServer(t)
	var r Report
	if code := ask("tok-director", monthQuery, &r); code != http.StatusOK {
		t.Fatalf("the director: %d", code)
	}
	teams := []TeamSum{{Name: "", People: 1, Requests: 1, Cloud: 1, TokensCloud: 15}, {Name: "Продажи", People: 1, Requests: 1, Cloud: 1, TokensCloud: 15}, {Name: "Склад", People: 1, Requests: 1, Cloud: 1, TokensCloud: 15}}
	if !r.All || r.Requests != 3 || r.People != 3 || r.Routes.Cloud != 3 || r.Unchecked != 3 || !reflect.DeepEqual(r.Teams, teams) || r.Actions == nil || len(r.Actions.Systems) != 2 || r.Since.IsZero() {
		t.Errorf("the director: %+v", r)
	}
	if len(r.Settings) != maxReportSettings || r.SettingsMore != 4 || r.Settings[0].Count != maxReportSettings+2 {
		t.Errorf("%d changes and %d more, the newest %+v", len(r.Settings), r.SettingsMore, r.Settings[0])
	}
	if r.NotIntact != 0 || r.Receipts < 50 {
		t.Errorf("%d receipts, %d not intact", r.Receipts, r.NotIntact)
	}
	r = Report{}
	if code := ask("tok-petrova", monthQuery, &r); code != http.StatusOK || r.All || !reflect.DeepEqual(r.Departments, []string{"Продажи"}) || r.Requests != 1 || len(r.Teams) != 1 || len(r.Settings) != 0 || r.SettingsMore != 0 ||
		r.Actions == nil || len(r.Actions.Systems) != 2 { // ivanov — из её отдела
		t.Errorf("a manager: %d %+v", code, r)
	}
	r = Report{}
	if code := ask("tok-director", monthQuery+"&department=%D0%A1%D0%BA%D0%BB%D0%B0%D0%B4", &r); code != http.StatusOK || r.All || !reflect.DeepEqual(r.Departments, []string{"Склад"}) || r.Requests != 1 || r.Teams[0].Name != "Склад" || len(r.Actions.Systems) != 0 || len(r.Settings) != 0 {
		t.Errorf("one department: %d %+v", code, r)
	}
	if code := ask("tok-petrova", monthQuery+"&department=%D0%A1%D0%BA%D0%BB%D0%B0%D0%B4", &r); code != http.StatusOK || r.Requests != 0 {
		t.Errorf("another department: %d %+v", code, r)
	}
	if code := ask("tok-ivanov", monthQuery, nil); code != http.StatusForbidden {
		t.Errorf("a journal of one's own: %d", code)
	}
	for _, q := range []string{"", "from=2026-12-01", "to=2026-12-01", "from=2026-12-02T00:00:00Z&to=2026-12-02T00:00:00Z", "from=x&to=2026-12-01"} {
		if code := ask("tok-director", q, nil); code != http.StatusBadRequest {
			t.Errorf("%q: %d", q, code)
		}
	}
	n := 0
	for _, v := range viewLines(t, o.views) {
		if v.What == "report" {
			if n++; v.Query == nil || v.Query.From != "2026-12-01T00:00:00Z" {
				t.Errorf("the log of views: %+v", v)
			}
		}
	}
	if n != 4 { // повтор того же отбора за десять минут — одна строка
		t.Errorf("%d reports in the log of views", n)
	}
}

// ⭐ Токены (п. 173): облако и своя модель — отдельно; взятое из кэша — в счёте один раз, как бы его ни
// звала модель; самые большие сутки — от полуночи смотрящего. Прикидка и неизвестное названы, отказ,
// вопрос мимо шлюза и слова человека о токенах ими не становятся.
func TestReportCountsTokens(t *testing.T) {
	g := newGate(t)
	ask := func(at time.Time, user string, req, resp map[string]any) {
		g.n++
		g.at = at
		a, b := map[string]any{"req": fmt.Sprintf("tok%04d", g.n), "route": "/a", "api": "openai", "upstream": "api.example", "prompt": "вопрос", "checked": true},
			map[string]any{"req": fmt.Sprintf("tok%04d", g.n), "status": 200, "answer": "ответ", "complete": true}
		maps.Copy(a, req)
		maps.Copy(b, resp)
		g.write(user, stepRequest, a)
		if resp != nil {
			g.write(user, stepResponse, b)
		}
	}
	used := func(in, out int, more ...any) map[string]any {
		u := map[string]any{"in": in, "out": out}
		for i := 0; i < len(more); i += 2 {
			u[more[i].(string)] = more[i+1]
		}
		return map[string]any{"usage": u}
	}
	none, own := map[string]any{}, map[string]any{"local": true}
	late := time.Date(2026, 12, 3, 18, 59, 50, 0, time.UTC) // в Алматы — без десяти секунд полночь
	ask(late, "ivanov", none, used(1000, 100, "cache_read", 600))
	ask(late.Add(20*time.Second), "ivanov", none, used(2000, 0))
	ask(december(4), "ivanov", map[string]any{"api": "anthropic"}, used(10, 20, "cache_read", 3000, "cache_write", 70))
	ask(december(4), "ivanov", own, used(500, 50))
	ask(december(4), "ivanov", map[string]any{"local": true, "policy": map[string]any{"version": "v", "rule": 1, "tokens": 9, "tokens_limit": 9, "refused": "tokens"}}, map[string]any{"status": 0, "error": "refused"})
	ask(december(5), "petrova", none, used(15, 12, "estimated", true))
	ask(december(5), "petrova", map[string]any{"prompt": `"usage":{`}, map[string]any{"answer": `вот: {"usage":{"in":1},"estimated":true,"seen":{}}`})
	ask(december(5), "petrova", none, used(0, 0)) // сколько в тексте токенов — считают даром
	ask(december(5), "petrova", none, nil)
	ask(december(5), "petrova", none, map[string]any{"status": 429, "error": "rate_limit_error"})
	ask(december(5), "petrova", none, map[string]any{"error": "overloaded_error"})
	seen := map[string]any{"by": "telemetry", "client": "codex"}
	ask(december(5), "petrova", map[string]any{"seen": seen}, map[string]any{"seen": seen})
	both(t, g, func(t *testing.T, src Source) {
		for name, c := range map[string]struct {
			q   Query
			day int64
		}{
			"in Greenwich": {month, 3100},
			"in Almaty":    {Query{From: month.From.Add(-5 * time.Hour), To: month.To.Add(-5 * time.Hour)}, 5100},
			"ever":         {Query{}, 3100},
		} {
			got, err := src.ListPeople(c.q)
			if err != nil {
				t.Fatal(err)
			}
			want := []PersonSum{
				{User: "ivanov", Requests: 5, Cloud: 3, Local: 1, Refused: 1, TokensCloud: 6200, TokensLocal: 550, TokensDay: c.day},
				{User: "petrova", Requests: 7, Cloud: 7, TokensCloud: 27, TokensDay: 27, Estimated: 1, Uncounted: 1},
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s:\n%+v\nwant\n%+v", name, got, want)
			}
		}
		// Отказ на маршруте к своей модели — отказ, а не её ответ (P-1210).
		r, err := src.ListRoutes(Query{User: "ivanov"})
		if err != nil || r.Cloud != 3 || r.Local != 1 || r.Refused != 1 || !reflect.DeepEqual(r.Why, []Find{{"route", 1}}) {
			t.Errorf("the routes: %+v, %v", r, err)
		}
		if list, err := src.ListRequests(Query{User: "ivanov", Route: "local"}); err != nil || len(list) != 1 || list[0].TokensIn != 500 {
			t.Errorf("the own model's: %+v, %v", list, err)
		}
	})
}

// Кто сколько израсходовал: больше в облаке — раньше, потом — у своей модели, не больше десяти имён; отделы и весь офис сходятся с
// людьми.
func TestReportNamesSpenders(t *testing.T) {
	g := newGate(t)
	g.at = december(5)
	total := int64(0)
	for i := range maxReportSpenders + 3 {
		req := fmt.Sprintf("spent%04d", i)
		g.write(fmt.Sprintf("person%02d", i), stepRequest, map[string]any{"req": req, "route": "/a", "api": "openai", "upstream": "api.example", "prompt": "вопрос", "local": i%4 == 3})
		body := map[string]any{"req": req, "status": 200, "answer": "ответ", "complete": true}
		if i > 0 { // первый не потратил ничего, и его ответ не сосчитан
			body["usage"], total = map[string]any{"in": 100 * i, "out": 1}, total+int64(100*i+1)
		}
		g.write(fmt.Sprintf("person%02d", i), stepResponse, body)
	}
	var r Report
	if code := serve(t, g)("/api/report?"+monthQuery, &r); code != http.StatusOK || len(r.Spenders) != maxReportSpenders || r.SpendersMore != 2 || r.Spenders[0].User != "person12" || r.Spenders[0].TokensCloud != 1201 ||
		r.Spenders[1].User != "person10" || r.Spenders[8].User != "person01" || r.Spenders[9].User != "person11" || r.Spenders[9].TokensLocal != 1101 {
		t.Errorf("%d %+v", code, r)
	}
	if r.Tokens.Cloud+r.Tokens.Local != total || r.Tokens.Local != 301+701+1101 || r.Tokens.Uncounted != 1 || r.Tokens.Estimated != 0 || len(r.Teams) != 1 || r.Teams[0].TokensCloud != r.Tokens.Cloud || r.Teams[0].TokensLocal != r.Tokens.Local {
		t.Errorf("%+v, %+v, want %d in all", r.Tokens, r.Teams, total)
	}
}

// Чьё личное ушло в облако: чаще — раньше, с отделом, и не больше десяти имён.
func TestReportNamesLeaks(t *testing.T) {
	g := newGate(t)
	g.at = december(5)
	for i := range maxReportLeaks + 2 {
		for range 1 + i%3 {
			g.n++
			req := fmt.Sprintf("leak%04d", g.n)
			g.write(fmt.Sprintf("person%02d", i), stepRequest, map[string]any{"req": req, "route": "/a", "api": "openai", "upstream": "api.example", "prompt": "[iin]", "exposed": []Find{{"iin", 1}}})
			g.write(fmt.Sprintf("person%02d", i), stepResponse, map[string]any{"req": req, "status": 200, "answer": "ответ", "complete": true})
		}
	}
	var r Report
	if code := serve(t, g)("/api/report?"+monthQuery, &r); code != http.StatusOK || len(r.Leaks) != maxReportLeaks || r.LeaksMore != 2 || r.Leaks[0].Exposed != 3 || r.Leaks[0].User != "person02" || r.Leaks[9].Exposed != 1 || !reflect.DeepEqual(r.Leaks[0].Kinds, []Find{{"iin", 3}}) || r.Actions != nil {
		t.Errorf("%d %+v", code, r)
	}
	if len(r.Teams) != 1 || r.Teams[0].People != maxReportLeaks+2 || r.Teams[0].Exposed != r.Requests {
		t.Errorf("people without a department: %+v", r.Teams)
	}
}

// Журнал действий, который не цел, отчёт целым не называет.
func TestReportSaysTheActionsAreNotIntact(t *testing.T) {
	g := newGate(t)
	g.at = december(5)
	g.ask("ivanov", "вопрос", "ответ")
	pg, other := newMCP(t, t.TempDir(), "Склад", "esmcp", 3), newMCP(t, t.TempDir(), "CRM", "esmcp-crm", 4)
	pg.at = december(6)
	pg.act("ivanov", "execute", "скидки", "update t set a = 1", map[string]any{"outcome": "committed", "rows": 40})
	src := pg.source()
	src.Keys = other.source().Keys
	token, sum, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewServerWith(g.index(), ServerConfig{TokenSHA256: sum, Actions: actionsOf(t, src), Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s)
	defer ts.Close()
	var r Report
	if code := apiGet(t, ts.URL+"/api/report?"+monthQuery, token, &r); code != http.StatusOK || r.Receipts != 4 || r.NotIntact != 2 {
		t.Errorf("%d: %d receipts, %d not intact, want 4 and 2", code, r.Receipts, r.NotIntact)
	}
}
