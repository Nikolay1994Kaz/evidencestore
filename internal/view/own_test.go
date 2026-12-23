package view

// Свой журнал (п. 134): кто открывает страницу, видит и свои запросы; с
// OwnJournal её открывает и тот, кому можно только к шлюзу, — и видит только
// себя. Вход — одноразовым билетом.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// ownOffice — запросы четырёх сотрудников и список: ivanov и sidorov — только к
// шлюзу, boss видит «Продажи», а сам из «Дирекции», petrova — со страницей, но
// без отделов, lee — без шлюза, kim — срок токена вышел, webui — служба,
// nightly — агент без человека, orphan — такой же, но за него никто не отвечает.
func ownOffice(t *testing.T) (g *gate, people string, req map[string]string) {
	t.Helper()
	g = newGate(t)
	req = map[string]string{}
	for _, u := range []string{"ivanov", "sidorov", "boss", "petrova"} {
		req[u] = g.ask(u, "вопрос "+u, "ответ "+u)
	}
	g.ask("ivanov", "ещё вопрос", "ещё ответ")
	people = g.dir + "/users.json"
	line := func(name, rest string) string {
		return fmt.Sprintf(`{"name": %q, "token_sha256": %q, %s}`, name, hexSum("tok-"+name), rest)
	}
	body := `{"users": [` + strings.Join([]string{
		line("ivanov", `"access": ["llm"], "department": "Продажи"`),
		line("sidorov", `"access": ["llm"], "department": "Склад", "sees": ["Продажи"]`),
		line("boss", `"access": ["llm", "view"], "department": "Дирекция", "sees": ["Продажи"]`),
		line("petrova", `"access": ["view", "llm"], "department": "Продажи"`),
		line("lee", `"access": ["pg-shop"], "department": "Продажи"`),
		line("kim", `"access": ["llm"], "expires": "2026-12-01"`),
		line("webui", `"access": ["llm"], "vouches": "X-Named-By", "from": ["127.0.0.1"]`),
		line("nightly", `"access": ["llm"], "owner": "ivanov"`),
		line("orphan", `"access": ["llm"], "owner": "gone"`),
	}, ",") + `]}`
	if err := os.WriteFile(people, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return g, people, req
}

var ownNow = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

// checkOwn — над любым хранилищем списка.
func checkOwn(t *testing.T, src Source, people string, req map[string]string) {
	t.Helper()
	open := httptest.NewServer(quietServer(t, src, people, ownNow, ServerConfig{GatewayService: "llm", OwnJournal: true}))
	defer open.Close()
	shut := httptest.NewServer(quietServer(t, src, people, ownNow, ServerConfig{GatewayService: "llm"}))
	defer shut.Close()
	who := func(ts *httptest.Server, name string) []string {
		var rows []Entry
		if code := apiGet(t, ts.URL+"/api/requests", "tok-"+name, nil); code != http.StatusOK {
			return []string{fmt.Sprint(code)}
		}
		apiGet(t, ts.URL+"/api/requests", "tok-"+name, &rows)
		var out []string
		for _, e := range rows {
			if !slices.Contains(out, e.User) {
				out = append(out, e.User)
			}
		}
		slices.Sort(out)
		return out
	}
	for _, c := range []struct {
		name       string
		shut, open []string
	}{
		// Своё видит каждый, кому открыта страница: и руководитель другого
		// отдела, и тот, у кого отделов нет.
		{"boss", []string{"boss", "ivanov", "petrova"}, []string{"boss", "ivanov", "petrova"}},
		{"petrova", []string{"petrova"}, []string{"petrova"}},
		// Кому можно только к шлюзу — с настройкой, и видит только себя, хотя
		// бы в sees и был отдел: sees — для страницы, а её у него нет.
		{"ivanov", []string{"401"}, []string{"ivanov"}},
		{"sidorov", []string{"401"}, []string{"sidorov"}},
		// Без шлюза, с вышедшим сроком, служба и агент без человека — никогда:
		// токен ночного скрипта открывал бы его журнал любому, кто прочёл
		// скрипт, а сироту не пускает ни одна служба.
		{"lee", []string{"401"}, []string{"401"}},
		{"kim", []string{"401"}, []string{"401"}},
		{"webui", []string{"401"}, []string{"401"}},
		{"nightly", []string{"401"}, []string{"401"}},
		{"orphan", []string{"401"}, []string{"401"}},
		{"nobody", []string{"401"}, []string{"401"}},
	} {
		if got := who(shut, c.name); !slices.Equal(got, c.shut) {
			t.Errorf("%s, own_journal off: %v, want %v", c.name, got, c.shut)
		}
		if got := who(open, c.name); !slices.Equal(got, c.open) {
			t.Errorf("%s, own_journal on: %v, want %v", c.name, got, c.open)
		}
	}
	// Чужое не видно ничем: ни по номеру, ни отбором, ни счётом.
	if code := apiGet(t, open.URL+"/api/requests/"+req["sidorov"], "tok-ivanov", nil); code != http.StatusNotFound {
		t.Errorf("another's request by its number: %d", code)
	}
	var d Detail
	if apiGet(t, open.URL+"/api/requests/"+req["ivanov"], "tok-ivanov", &d); d.User != "ivanov" {
		t.Errorf("one's own request: %+v", d.Entry)
	}
	var rows []Entry
	for _, q := range []string{"user=sidorov", "department=%D0%A1%D0%BA%D0%BB%D0%B0%D0%B4", "department=%D0%9F%D1%80%D0%BE%D0%B4%D0%B0%D0%B6%D0%B8", "q=sidorov"} {
		if apiGet(t, open.URL+"/api/requests?"+q, "tok-ivanov", &rows); len(rows) != 0 {
			t.Errorf("%s: %+v", q, rows)
		}
	}
	var r Routes
	if apiGet(t, open.URL+"/api/routes", "tok-ivanov", &r); r.Cloud+r.Local != 2 {
		t.Errorf("one's own counts: %+v", r)
	}
	var list []UserStats
	if apiGet(t, open.URL+"/api/users", "tok-ivanov", &list); len(list) != 1 || list[0].User != "ivanov" {
		t.Errorf("the employees: %+v", list)
	}
	// Сводка своего журнала — о своём: ни файлов сервера, ни чужого счёта.
	var st Status
	apiGet(t, open.URL+"/api/status", "tok-ivanov", &st)
	if st.Requests != 2 || st.Receipts != 0 || len(st.Files) != 0 || st.Since.IsZero() || !st.Last.After(st.Since) {
		t.Errorf("one's own status: %+v", st)
	}
	if apiGet(t, open.URL+"/api/status", "tok-boss", &st); st.Requests != 5 || st.Receipts != 10 || len(st.Files) == 0 {
		t.Errorf("a manager's status: %+v", st)
	}
	var me struct {
		Viewer string `json:"viewer"`
		Own    bool   `json:"own"`
		All    bool   `json:"all"`
	}
	for name, own := range map[string]bool{"ivanov": true, "petrova": true, "boss": false} {
		if apiGet(t, open.URL+"/api/me", "tok-"+name, &me); me.Viewer != name || me.Own != own || me.All {
			t.Errorf("%s: %+v", name, me)
		}
	}
}

func TestOwnJournalInMemory(t *testing.T) {
	g, people, req := ownOffice(t)
	checkOwn(t, g.index(), people, req)
}

func TestOwnJournalInPostgres(t *testing.T) {
	l := newLiveDB(t)
	g, people, req := ownOffice(t)
	p := l.open(g, PGConfig{})
	poll(t, p)
	checkOwn(t, p, people, req)
}

// Источники действий своему журналу — по именам: ни файлов сервера, ни счёта,
// ни сбоев.
func TestOwnJournalActions(t *testing.T) {
	g, people, _ := ownOffice(t)
	pg := newMCP(t, t.TempDir(), "Склад", "esmcp", 3)
	pg.act("ivanov", "execute", "сверка", "SELECT 1", map[string]any{"outcome": "committed"})
	pg.act("sidorov", "execute", "остатки", "SELECT 2", map[string]any{"outcome": "committed"})
	acts := actionsOf(t, pg.source())
	ts := httptest.NewServer(quietServer(t, g.index(), people, ownNow, ServerConfig{GatewayService: "llm", OwnJournal: true, Actions: acts}))
	defer ts.Close()
	var page struct {
		Status  ActionsStatus `json:"status"`
		Actions []Action      `json:"actions"`
	}
	apiGet(t, ts.URL+"/api/actions", "tok-ivanov", &page)
	if len(page.Actions) != 1 || page.Actions[0].Agent != "ivanov" {
		t.Errorf("one's own actions: %+v", page.Actions)
	}
	if s := page.Status; len(s.Sources) != 1 || s.Sources[0].Name == "" || len(s.Sources[0].Files) != 0 || s.Sources[0].Receipts != 0 || s.Receipts != 0 || s.Actions != 0 {
		t.Errorf("the sources: %+v", s)
	}
	if apiGet(t, ts.URL+"/api/actions", "tok-boss", &page); page.Status.Actions != 2 || len(page.Status.Sources[0].Files) == 0 {
		t.Errorf("the sources a manager sees: %+v", page.Status)
	}
}

// Задачи в своём журнале — только свои: в общей задаче видны свои запросы,
// сеансы и действия, а чужая — как неизвестная.
func TestOwnJournalTickets(t *testing.T) {
	g, people, _ := ownOffice(t)
	k := writeTask(g)
	pg := newMCP(t, t.TempDir(), "Склад", "esmcp", 3)
	pg.real = true
	for id, agent := range map[string]string{k.a1: "ivanov", k.a2: "sidorov"} {
		body := map[string]any{"action_id": id, "agent": agent, "tool": "execute", "reason": "возврат", "sql": "SELECT 1", "outcome": "pending"}
		pg.write(id, stepIntent, body)
		pg.settle(id, body, map[string]any{"outcome": "committed", "rows": 1})
	}
	both(t, g, func(t *testing.T, src Source) {
		ts := httptest.NewServer(quietServer(t, src, people, ownNow, ServerConfig{GatewayService: "llm", OwnJournal: true, Actions: actionsOf(t, pg.source())}))
		defer ts.Close()
		for name, want := range map[string]struct {
			requests, sessions int
			action             string
			tasks              []string
		}{"ivanov": {5, 2, k.a1, []string{"CRM-8", "PAY-142"}}, "sidorov": {4, 1, k.a2, []string{"PAY-142"}}} {
			var st Status
			if apiGet(t, ts.URL+"/api/status", "tok-"+name, &st); !st.Tickets || st.Receipts != 0 {
				t.Errorf("%s, the status: %+v", name, st)
			}
			var rows []TicketRow
			apiGet(t, ts.URL+"/api/tickets", "tok-"+name, &rows)
			var tasks []string
			for _, r := range rows {
				if tasks = append(tasks, r.Ticket); !slices.Equal(r.People, []string{name}) {
					t.Errorf("%s, the people of %s: %v", name, r.Ticket, r.People)
				}
			}
			if slices.Sort(tasks); !slices.Equal(tasks, want.tasks) {
				t.Errorf("%s, the tasks: %v, want %v", name, tasks, want.tasks)
			}
			var p TicketPage
			apiGet(t, ts.URL+"/api/tickets/PAY-142", "tok-"+name, &p)
			if p.Requests != want.requests || len(p.People) != 1 || p.People[0].User != name || p.People[0].Sessions != want.sessions || len(p.Actions) != 1 || p.Actions[0].ID != want.action {
				t.Errorf("%s, the task: %+v", name, p)
			}
		}
		if code := apiGet(t, ts.URL+"/api/tickets/CRM-8", "tok-sidorov", nil); code != http.StatusNotFound {
			t.Errorf("another's task: %d", code)
		}
	})
}

// post — POST на адрес с токеном token и телом body: код и ответ.
func post(t *testing.T, url, token, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("%s: the answer may be cached", url)
	}
	return resp.StatusCode, string(raw)
}

// Билет входа: берётся с токеном, меняется на него один раз и в течение минуты;
// в самом билете токена нет.
func TestPasses(t *testing.T) {
	g, people, _ := ownOffice(t)
	now := ownNow
	srv := quietServer(t, g.index(), people, now, ServerConfig{GatewayService: "llm", OwnJournal: true})
	srv.now = func() time.Time { return now }
	ts := httptest.NewServer(srv)
	defer ts.Close()
	issue := func() string {
		t.Helper()
		code, body := post(t, ts.URL+"/api/passes", "tok-ivanov", "")
		var v struct {
			Pass    string `json:"pass"`
			Seconds int    `json:"seconds"`
		}
		if err := json.Unmarshal([]byte(body), &v); code != http.StatusOK || err != nil || len(v.Pass) < 40 || v.Seconds != 60 || strings.Contains(body, "tok-ivanov") {
			t.Fatalf("a pass: %d %s", code, body)
		}
		return v.Pass
	}
	redeem := func(pass string) (int, string) {
		t.Helper()
		return post(t, ts.URL+"/api/passes/redeem", "", fmt.Sprintf(`{"pass": %q}`, pass))
	}
	first := issue()
	if code, body := redeem(first); code != http.StatusOK || !strings.Contains(body, `"token":"tok-ivanov"`) {
		t.Fatalf("the pass: %d %s", code, body)
	}
	if code, body := redeem(first); code != http.StatusGone || strings.Contains(body, "tok-") {
		t.Errorf("the pass a second time: %d %s", code, body)
	}
	late := issue()
	now = now.Add(passTTL)
	if code, _ := redeem(late); code != http.StatusGone {
		t.Errorf("a pass after its minute: %d", code)
	}
	for _, x := range []string{"", "unknown"} {
		if code, _ := redeem(x); code != http.StatusGone {
			t.Errorf("pass %q: %d", x, code)
		}
	}
	for name, token := range map[string]string{"no token": "", "a token not let in": "tok-lee"} {
		if code, _ := post(t, ts.URL+"/api/passes", token, ""); code != http.StatusUnauthorized {
			t.Errorf("%s: %d", name, code)
		}
	}
	if code, _ := post(t, ts.URL+"/api/passes/redeem", "", "no JSON"); code != http.StatusBadRequest {
		t.Errorf("no JSON: %d", code)
	}
	if m := srv.Metrics(); metricOf(m, "esview_refused_total", "why", "pass") != 4 {
		t.Errorf("refused passes: %v", metricOf(m, "esview_refused_total", "why", "pass"))
	}
}

// Билеты, за которыми никто не пришёл, памяти не занимают.
func TestPassesAreBounded(t *testing.T) {
	var x passes
	now := ownNow
	for range 5 {
		x.issue("t", now)
	}
	now = now.Add(passTTL)
	if x.issue("t", now); len(x.m) != 1 {
		t.Errorf("%d passes after the old ones ended", len(x.m))
	}
	for range 3 * maxPasses {
		x.issue("t", now)
	}
	if len(x.m) > maxPasses {
		t.Errorf("%d passes at once", len(x.m))
	}
}

// Свой журнал — для людей из списка с доступом к шлюзу: без списка или без имени
// шлюза настройка — ошибка.
func TestOwnJournalSettings(t *testing.T) {
	g, people, _ := ownOffice(t)
	_, sum, _ := NewToken()
	l, err := users.Load(people, users.Options{Service: "view"})
	if err != nil {
		t.Fatal(err)
	}
	for name, cfg := range map[string]ServerConfig{
		"a shared token":                       {TokenSHA256: sum, OwnJournal: true},
		"a shared token, the gateway is named": {TokenSHA256: sum, OwnJournal: true, GatewayService: "llm"},
		"the gateway is not named":             {Users: l, OwnJournal: true},
	} {
		if _, err := NewServerWith(g.index(), cfg); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
}
