package view

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// task — запросы двух задач: PAY-142 — Иванов (сеанс s1: вопрос, шаги,
// субагент, служебный запрос; s3: отказ по правилам) и Сидоров (s2 и сайт без
// сеанса), CRM-8 — Иванов дальше в s1 и Петров; один запрос без задачи. a1–a3 —
// номера действий в базах, которые принесли шаги.
type task struct {
	g                     *gate
	a1, a2, a3            string
	question, step, retry string
}

func writeTask(g *gate) *task {
	k := &task{g: g, a1: "20261201T090003Z-0000000000a1", a2: "20261201T090010Z-0000000000a2", a3: "20261201T090020Z-0000000000a3"}
	n := 0
	ask := func(user string, req, resp map[string]any) string {
		n++
		id := fmt.Sprintf("task%04d", n)
		body := map[string]any{"req": id, "route": "/anthropic", "api": "anthropic", "path": "/v1/messages", "model": "opus", "messages": 1, "bytes": 1, "sha256": strings.Repeat("0", 64),
			"client": map[string]string{"name": "claude-cli", "version": "2.1.355"}}
		for k, v := range req {
			body[k] = v
		}
		g.write(user, stepRequest, body)
		if resp == nil {
			resp = map[string]any{}
		}
		answer := map[string]any{"req": id, "status": 200, "answer": "готово", "usage": map[string]int{"in": 10, "out": 5}, "complete": true, "bytes": 1}
		for k, v := range resp {
			answer[k] = v
		}
		g.write(user, stepResponse, answer)
		return id
	}
	type m = map[string]any
	named := m{"id": "PAY-142", "by": "text"}
	k.question = ask("ivanov", m{"session": "s1", "class": "main", "prompt": "почини возврат, PAY-142", "ticket": named}, m{"usage": m{"in": 10, "out": 5, "cache_read": 1000, "cache_write": 200}})
	held := m{"id": "PAY-142", "by": "session", "req": k.question}
	k.step = ask("ivanov", m{"session": "s1", "class": "main", "tool_results": m{"n": 1, "bytes": 10, "actions": []string{k.a1, "не номер", k.a1}}, "ticket": held}, nil)
	ask("ivanov", m{"session": "s1", "class": "auxiliary", "model": "haiku", "prompt": "заголовок", "ticket": held}, m{"status": 429, "error": "rate_limit_error"})
	ask("ivanov", m{"session": "s1", "class": "subagent", "agent_id": "x1", "prompt": "поищи в коде", "ticket": held}, m{"status": 529, "error": "overloaded_error"})
	sid := m{"id": "PAY-142", "by": "text"}
	ask("sidorov", m{"session": "s2", "route": "/openai", "api": "openai", "model": "gpt", "prompt": "PAY-142: проверь остатки", "ticket": sid, "client": m{"name": "codex_exec", "version": "0.172.0"}},
		m{"usage": m{"in": 100, "out": 10, "cache_read": 80}})
	step2 := m{"session": "s2", "route": "/openai", "api": "openai", "model": "gpt", "tool_results": m{"n": 1, "bytes": 10, "actions": []string{k.a2}}, "ticket": m{"id": "PAY-142", "by": "session", "req": "task0005"}}
	k.retry = ask("sidorov", step2, m{"status": 503, "error": "overloaded"})
	ask("sidorov", step2, nil) // повтор: номер тот же, а принёс его первый
	ask("sidorov", m{"route": "/browser", "api": "", "model": "", "client": nil, "prompt": "что значит PAY-142?", "ticket": sid, "seen": m{"by": "browser", "client": "chatgpt.com", "version": "0.1.0"}}, m{"answer": "", "usage": nil})
	ask("ivanov", m{"session": "s3", "class": "main", "prompt": "PAY-142 через облако", "ticket": named, "policy": m{"version": strings.Repeat("ab", 32), "refused": "no-rule"}}, m{"status": 0, "error": "refused", "answer": "", "usage": nil})
	crm := ask("ivanov", m{"session": "s1", "class": "main", "prompt": "теперь CRM-8", "ticket": m{"id": "CRM-8", "by": "text"}}, nil)
	ask("ivanov", m{"session": "s1", "class": "main", "prompt": "Tool loaded.", "tool_results": m{"n": 1, "bytes": 10, "actions": []string{k.a3}}, "ticket": m{"id": "CRM-8", "by": "session", "req": crm}}, nil)
	ask("petrov", m{"session": "s9", "class": "main", "prompt": "CRM-8?", "ticket": m{"id": "CRM-8", "by": "text"}, "local": true}, nil)
	ask("petrov", m{"session": "s9", "class": "main", "prompt": "без задачи"}, nil)
	return k
}

// both — один и тот же список в памяти и в базе.
func both(t *testing.T, g *gate, check func(t *testing.T, src Source)) {
	t.Run("memory", func(t *testing.T) { check(t, g.index()) })
	t.Run("postgres", func(t *testing.T) { check(t, pgList(t, g)) })
}

// ⭐ Страница задачи: люди, модели с токенами, сеансы, отказы и сбои — по
// запросам с этим номером; номер действия — у запроса, который принёс его
// первым. Список в памяти и в базе считают одинаково.
func TestTicketPage(t *testing.T) {
	g := newGate(t)
	k := writeTask(g)
	at := func(sec int) time.Time { return time.Date(2026, 12, 1, 9, 0, sec, 0, time.UTC) } // квитанция — раз в секунду
	want := TicketPage{Ticket: "PAY-142", TicketSum: TicketSum{Requests: 9, TokensIn: 10 + 10 + 10 + 10 + 100 + 10 + 10, TokensCache: 1200, TokensOut: 5*4 + 10 + 5*2, Errors: 2, Refused: 1, First: at(1), Last: at(17)},
		Cloud: 8,
		People: []TicketPerson{
			{User: "ivanov", Sessions: 2, TicketSum: TicketSum{Requests: 5, TokensIn: 40, TokensCache: 1200, TokensOut: 20, Errors: 1, Refused: 1, First: at(1), Last: at(17)}},
			{User: "sidorov", Sessions: 1, TicketSum: TicketSum{Requests: 4, TokensIn: 120, TokensOut: 20, Errors: 1, First: at(9), Last: at(15)}}},
		Models: []TicketModel{
			{Model: "opus", TicketSum: TicketSum{Requests: 4, TokensIn: 30, TokensCache: 1200, TokensOut: 15, Errors: 1, Refused: 1, First: at(1), Last: at(17)}},
			{Model: "gpt", TicketSum: TicketSum{Requests: 3, TokensIn: 120, TokensOut: 20, Errors: 1, First: at(9), Last: at(13)}},
			{Model: "haiku", TicketSum: TicketSum{Requests: 1, TokensIn: 10, TokensOut: 5, First: at(5), Last: at(5)}}},
		Sessions: []TicketSession{
			{User: "ivanov", Session: "s3", Client: "claude-cli", Questions: 1, Req: "task0009", Text: "PAY-142 через облако", TicketSum: TicketSum{Requests: 1, Refused: 1, First: at(17), Last: at(17)}},
			{User: "sidorov", Questions: 1, Req: "task0008", Text: "что значит PAY-142?", TicketSum: TicketSum{Requests: 1, First: at(15), Last: at(15)}},
			{User: "sidorov", Session: "s2", Client: "codex_exec", Questions: 1, Req: "task0005", Text: "PAY-142: проверь остатки", TicketSum: TicketSum{Requests: 3, TokensIn: 120, TokensOut: 20, Errors: 1, First: at(9), Last: at(13)}},
			{User: "ivanov", Session: "s1", Client: "claude-cli", Questions: 1, Req: k.question, Text: "почини возврат, PAY-142", TicketSum: TicketSum{Requests: 4, TokensIn: 40, TokensCache: 1200, TokensOut: 20, Errors: 1, First: at(1), Last: at(7)}}},
		Actions: []Action{}, carried: []string{k.a2, k.a1}}
	both(t, g, func(t *testing.T, src Source) {
		p, ok, err := src.OpenTicket(Query{Ticket: "PAY-142"})
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
		if !reflect.DeepEqual(p, want) {
			got, _ := json.MarshalIndent(p, "", " ")
			exp, _ := json.MarshalIndent(want, "", " ")
			t.Errorf("the page:\n%s\n%v\nwant:\n%s\n%v", got, p.carried, exp, want.carried)
		}
		// Чего смотрящему не видно, того на странице нет: ни людей, ни счёта, ни
		// номеров действий.
		p, ok, _ = src.OpenTicket(Query{Ticket: "PAY-142", Only: map[string]bool{"sidorov": true}})
		if !ok || p.Requests != 4 || len(p.People) != 1 || len(p.Sessions) != 2 || !slices.Equal(p.carried, []string{k.a2}) || p.TokensCache != 0 {
			t.Errorf("the part of sidorov: %+v", p)
		}
		if p, ok, _ := src.OpenTicket(Query{Ticket: "PAY-142", From: at(15)}); !ok || p.Requests != 2 || len(p.carried) != 0 {
			t.Errorf("since 09:00:15: %+v", p)
		}
		for name, q := range map[string]Query{"unknown": {Ticket: "PAY-1"}, "a part": {Ticket: "PAY-14"}, "another case": {Ticket: "pay-142"}, "none": {}, "not seen": {Ticket: "CRM-8", Only: map[string]bool{"sidorov": true}}, "nobody": {Ticket: "CRM-8", Only: map[string]bool{}}} {
			if p, ok, err := src.OpenTicket(q); ok || err != nil {
				t.Errorf("%s: %+v %v", name, p, err)
			}
		}
	})
}

// Список задач: последние по времени первыми, счёт — тех, кого видно; поиск —
// по части номера.
func TestTicketList(t *testing.T) {
	g := newGate(t)
	writeTask(g)
	brief := func(src Source, q Query) string {
		t.Helper()
		rows, err := src.ListTickets(q)
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, r := range rows {
			out = append(out, fmt.Sprintf("%s %d/%d %s", r.Ticket, r.Requests, r.Sessions, strings.Join(r.People, "+")))
		}
		return strings.Join(out, ", ")
	}
	both(t, g, func(t *testing.T, src Source) {
		for name, c := range map[string]struct {
			q    Query
			want string
		}{
			"all":                  {Query{}, "CRM-8 3/2 ivanov+petrov, PAY-142 9/3 ivanov+sidorov"},
			"a part of the number": {Query{Text: " pay-14 "}, "PAY-142 9/3 ivanov+sidorov"},
			"a person":             {Query{User: "ivanov"}, "CRM-8 2/1 ivanov, PAY-142 5/2 ivanov"},
			"seen":                 {Query{Only: map[string]bool{"petrov": true}}, "CRM-8 1/1 petrov"},
			"nobody seen":          {Query{Only: map[string]bool{}}, ""},
			"dates":                {Query{To: time.Date(2026, 12, 1, 9, 0, 4, 0, time.UTC)}, "PAY-142 2/1 ivanov"},
			"not a number":         {Query{Text: "%"}, ""},
			// Отбор списка запросов — не её: сеанс, маршрут и сама задача списку
			// задач ни к чему.
			"the filters of the requests": {Query{Session: "s2", Ticket: "CRM-8", Route: "refused"}, "CRM-8 3/2 ivanov+petrov, PAY-142 9/3 ivanov+sidorov"},
		} {
			if got := brief(src, c.q); got != c.want {
				t.Errorf("%s: %q, want %q", name, got, c.want)
			}
		}
		if st, err := src.Summary(); err != nil || !st.Tickets {
			t.Errorf("the summary does not say there are tasks: %+v %v", st, err)
		}
	})
	none := newGate(t)
	none.ask("ivanov", "вопрос", "ответ")
	both(t, none, func(t *testing.T, src Source) {
		if st, err := src.Summary(); err != nil || st.Tickets {
			t.Errorf("tasks where there are none: %+v %v", st, err)
		}
	})
}

// Лента одной задачи и одного сеанса — отбор на сервере: и списка, и счёта
// маршрутов, вместе с прочими отборами.
func TestRequestsOfATicketAndASession(t *testing.T) {
	g := newGate(t)
	writeTask(g)
	both(t, g, func(t *testing.T, src Source) {
		for name, c := range map[string]struct {
			q    Query
			want string
		}{
			"a task":                      {Query{Ticket: "PAY-142"}, "1 2 3 4 5 6 7 8 9"},
			"a session":                   {Query{Session: "s1"}, "1 2 3 4 10 11"},
			"a session of a task":         {Query{Session: "s1", Ticket: "CRM-8"}, "10 11"},
			"a person's session":          {Query{Session: "s1", User: "sidorov"}, ""},
			"the refused ones of a task":  {Query{Ticket: "PAY-142", Route: "refused"}, "9"},
			"a word in a task":            {Query{Ticket: "PAY-142", Text: "остатки"}, "5"},
			"an unknown task":             {Query{Ticket: "PAY-1"}, ""},
			"the task as the seen people": {Query{Ticket: "CRM-8", Only: map[string]bool{"petrov": true}}, "12"},
		} {
			rows, err := src.ListRequests(c.q)
			if err != nil {
				t.Fatal(err)
			}
			got := []string{}
			for _, id := range reqs(rows) {
				got = append(got, strings.TrimLeft(strings.TrimPrefix(id, "task"), "0"))
			}
			if s := strings.Join(got, " "); s != c.want {
				t.Errorf("%s: %q, want %q", name, s, c.want)
			}
		}
		if r, err := src.ListRoutes(Query{Ticket: "CRM-8"}); err != nil || r.Cloud != 2 || r.Local != 1 || r.Refused != 0 {
			t.Errorf("the routes of a task: %+v %v", r, err)
		}
	})
}

// ⭐ Действие в базе и запрос связывает номер: запрос — тот, что принёс его
// модели первым, а не повтор; вопрос — последний, который задал человек в этом
// сеансе до него, а не слова клиента, субагента или другого сеанса.
func TestCarriers(t *testing.T) {
	g := newGate(t)
	k := writeTask(g)
	both(t, g, func(t *testing.T, src Source) {
		got, err := src.ListCarriers([]string{k.a1, k.a2, k.a3, "20261201T090000Z-ffffffffffff"})
		if err != nil {
			t.Fatal(err)
		}
		for id, want := range map[string][5]string{ // запрос, человек, сеанс, задача, вопрос
			k.a1: {k.step, "ivanov", "s1", "PAY-142", "почини возврат, PAY-142"},
			k.a2: {k.retry, "sidorov", "s2", "PAY-142", "PAY-142: проверь остатки"},
			k.a3: {"task0011", "ivanov", "s1", "CRM-8", "теперь CRM-8"},
		} {
			c := got[id]
			q, err := src.Question(c)
			if err != nil || q == nil {
				t.Fatalf("%s: %+v %v", id, c, err)
			}
			if [5]string{c.Req, c.User, c.Session, c.Ticket, q.Text} != want || q.Time.After(c.Time) {
				t.Errorf("%s: %+v, question %+v, want %q", id, c, q, want)
			}
		}
		if len(got) != 3 {
			t.Errorf("carriers: %+v", got)
		}
		if none, err := src.ListCarriers(nil); err != nil || len(none) != 0 {
			t.Errorf("no numbers: %+v %v", none, err)
		}
		for name, c := range map[string]Carrier{"no session": {Req: "x", User: "sidorov", Time: g.at}, "another person's session": {Req: "x", User: "petrov", Session: "s1", Time: g.at},
			"before any question": {Req: "x", User: "ivanov", Session: "s1", Time: g.at.Add(-time.Hour)}} {
			if q, err := src.Question(c); q != nil || err != nil {
				t.Errorf("%s: %+v %v", name, q, err)
			}
		}
		// В строке — номера, как их записал шлюз: не номер и повтор отброшены.
		rows, _ := src.ListRequests(Query{Session: "s1"})
		if i := slices.IndexFunc(rows, func(e Entry) bool { return e.Req == k.step }); i < 0 || !slices.Equal(rows[i].Actions, []string{k.a1}) || !rows[i].Intact {
			t.Errorf("the row of the step: %+v", rows)
		}
	})
}

// Действие, которое раньше принёс запрос другой задачи (продолженный сеанс
// повторил его результат), — той задачи, а не этой. Вопрос субагента —
// не вопрос человека и тогда, когда клиент не назвал класс запроса.
func TestTaskTakesOnlyItsOwn(t *testing.T) {
	g := newGate(t)
	const act = "20261201T090003Z-0000000000a1"
	type m = map[string]any
	ask := func(id, ticket string, more m) {
		body := m{"req": id, "session": "s1", "class": "main", "ticket": m{"id": ticket, "by": "text"}}
		for k, v := range more {
			body[k] = v
		}
		g.write("ivanov", stepRequest, body)
	}
	ask("own1", "PAY-1", m{"prompt": "PAY-1"})
	ask("own2", "PAY-1", m{"tool_results": m{"n": 1, "bytes": 1, "actions": []string{act}}})
	ask("own3", "PAY-2", m{"prompt": "PAY-2", "tool_results": m{"n": 1, "bytes": 1, "actions": []string{act}}})
	ask("own4", "PAY-2", m{"prompt": "поищи в коде", "class": "", "agent_id": "x1"})
	both(t, g, func(t *testing.T, src Source) {
		for ticket, want := range map[string]struct {
			carried   []string
			questions int
		}{"PAY-1": {[]string{act}, 1}, "PAY-2": {nil, 1}} {
			p, ok, err := src.OpenTicket(Query{Ticket: ticket})
			if err != nil || !ok || !slices.Equal(p.carried, want.carried) || p.Sessions[0].Questions != want.questions {
				t.Errorf("%s: %v %v, actions %v, sessions %+v", ticket, ok, err, p.carried, p.Sessions)
			}
		}
		if q, err := src.Question(Carrier{Req: "none", User: "ivanov", Session: "s1", Time: g.at}); err != nil || q == nil || q.Text != "PAY-2" {
			t.Errorf("the question before an action: %+v %v", q, err)
		}
	})
}

// Вопрос, на который вместо облака ответила локальная модель, — в журнале два
// запроса, а спросили один раз (P-1102). Действие, которое она попросила, ведёт
// к её ответу, а не к попытке в облако.
func TestAReplacedQuestionIsOne(t *testing.T) {
	g := newGate(t)
	type m = map[string]any
	ask := func(id, text string, down m) {
		body := m{"req": id, "route": "/cloud", "session": "s1", "class": "main", "prompt": text, "ticket": m{"id": "PAY-1", "by": "text"}}
		answer := m{"req": id, "status": 529, "error": "overloaded_error"}
		if down != nil {
			body["down"] = down
			answer = m{"req": id, "status": 200, "answer": "готово", "complete": true}
		}
		g.write("ivanov", stepRequest, body)
		g.write("ivanov", stepResponse, answer)
	}
	ask("one1", "PAY-1, почини", nil)
	ask("one2", "PAY-1, почини", m{"why": "status 529", "of": "one1"})
	ask("two", "PAY-1, а теперь тест", m{"why": "status 529"})
	ask("three", "PAY-1, скажи \"of\":\"что\"", m{"sticky": true})
	both(t, g, func(t *testing.T, src Source) {
		p, ok, err := src.OpenTicket(Query{Ticket: "PAY-1"})
		if err != nil || !ok || len(p.Sessions) != 1 || p.Sessions[0].Questions != 3 || p.Sessions[0].Req != "one1" || p.Requests != 4 || p.Errors != 1 || p.Local != 3 || p.Cloud != 1 {
			t.Errorf("the task: %v %v %+v", ok, err, p)
		}
		if q, err := src.Question(Carrier{Req: "two", User: "ivanov", Session: "s1", Time: g.at.Add(-time.Hour)}); err != nil || q != nil {
			t.Errorf("a question before the first: %+v %v", q, err)
		}
		e, ok, err := src.Open("one2")
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
		if q, err := src.Question(Carrier{Req: "act", User: "ivanov", Session: "s1", Time: e.Time}); err != nil || q == nil || q.Req != "one2" {
			t.Errorf("the question of an action: %+v %v", q, err)
		}
	})
}

// Запрос, ушедший из списка в памяти, уносит и свои номера: ни действия на
// него не ссылаются, ни вкладки задач без задач нет.
func TestTicketsLeaveWithTheirRequests(t *testing.T) {
	g := newGate(t)
	k := writeTask(g)
	ix, err := New(Config{Files: []string{g.path}, Keys: g.keys(), MaxEntries: 3})
	if err != nil {
		t.Fatal(err)
	}
	if err := ix.Poll(); err != nil {
		t.Fatal(err)
	}
	if c, _ := ix.ListCarriers([]string{k.a1, k.a2, k.a3}); len(c) != 1 || c[k.a3].Req != "task0011" {
		t.Errorf("carriers of a short list: %+v", c)
	}
	g.write("petrov", stepRequest, map[string]any{"req": "last1", "prompt": "без задачи"})
	g.write("petrov", stepRequest, map[string]any{"req": "last2", "prompt": "без задачи"})
	if err := ix.Poll(); err != nil {
		t.Fatal(err)
	}
	if st := ix.Status(); st.Tickets || len(ix.carried) != 0 || ix.ticketed != 0 {
		t.Errorf("after the last task left the list: %v, %d numbers, %d requests", st.Tickets, len(ix.carried), ix.ticketed)
	}
}

// ⭐ Таблицы версий 4 и 5: новых столбцов в них нет, а квитанции нового шлюза
// прежний esview уже мог прочесть. Пятых версий две — страница задачи и личное,
// ушедшее в облако, появились в разных ветках, и каждая звала себя пятой: у
// одной нет столбцов другой. Перенос заполняет, чего нет, из квитанций: всё,
// что показывает страница, — то же, что до него.
func TestPGMovesVersions4And5Tables(t *testing.T) {
	const (
		noTask = `DROP INDEX %[1]s.requests_ticket, %[1]s.requests_session, %[1]s.requests_actions;
ALTER TABLE %[1]s.requests DROP COLUMN client, DROP COLUMN agent_id, DROP COLUMN ticket, DROP COLUMN actions, DROP COLUMN tokens_cache;
`
		noExposed = `DROP INDEX %[1]s.requests_exposed; ALTER TABLE %[1]s.requests DROP COLUMN exposed, DROP COLUMN exposed_after;
`
	)
	for name, c := range map[string]struct {
		version int
		drop    string
	}{
		"version 4":                       {4, noTask + noExposed},
		"version 5 of the page of a task": {5, noExposed},
		"version 5 of what went out":      {5, noTask},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLiveDB(t)
			g := newGate(t)
			k, d := writeTask(g), writeExposed(g)
			writeSeenTask(g, "PAY-142")
			shown := func(p *PG) map[string]any {
				t.Helper()
				out := map[string]any{"rows": list(t, p, Query{}), "exposed": list(t, p, Query{Route: "exposed"})}
				var errs [3]error
				out["routes"], errs[0] = p.ListRoutes(Query{})
				out["task"], _, errs[1] = p.OpenTicket(Query{Ticket: "PAY-142"})
				out["carriers"], errs[2] = p.ListCarriers([]string{k.a1, k.a2, k.a3})
				if err := errors.Join(errs[:]...); err != nil {
					t.Fatal(err)
				}
				return out
			}
			p := l.open(g, PGConfig{})
			poll(t, p)
			before := shown(p)
			if rows := before["exposed"].([]Entry); len(rows) != 5 || rows[4].Req != d.gate {
				t.Fatalf("exposed before the move: %+v", rows)
			}
			p.Close()
			s := pgwire.Ident(l.schema)
			l.exec(fmt.Sprintf(c.drop+`ALTER TABLE %[1]s.requests DROP COLUMN seen_model; UPDATE %[1]s.users SET errors = 7 WHERE user_name = 'ivanov'; UPDATE %[1]s.state SET version = %[2]d`, s, c.version))
			p = l.open(g, PGConfig{})
			poll(t, p)
			if v := l.exec(fmt.Sprintf("SELECT version FROM %s.state", s)); *v[0].Rows[0][0] != fmt.Sprint(pgSchemaVersion) {
				t.Fatalf("version %s", *v[0].Rows[0][0])
			}
			checkErrors(t, p, map[string]int{"ivanov": 7}) // отказы версия 4 ошибками не считала: вычитать нечего
			after := shown(p)
			for _, e := range after["rows"].([]Entry) {
				if !e.Intact {
					t.Errorf("after the move: %+v", e)
				}
			}
			for what := range before {
				if !reflect.DeepEqual(after[what], before[what]) {
					t.Errorf("%s after the move: %+v\nwant %+v", what, after[what], before[what])
				}
			}
		})
	}
}

// writeSeenTask — вопрос Claude Code мимо шлюза по задаче id: модель клиент
// назвал только в конце.
func writeSeenTask(g *gate, id string) {
	seen := map[string]any{"by": "telemetry", "client": "claude-code", "version": "2.1.355"}
	g.write("ivanov", stepRequest, map[string]any{"req": "seen0001", "route": "/otel", "api": "anthropic", "session": "s4", "prompt": id + ": проверь", "ticket": map[string]any{"id": id, "by": "text"}, "seen": seen, "bytes": 1, "sha256": ""})
	after := map[string]any{"model": "claude-opus", "calls": 2}
	for k, v := range seen {
		after[k] = v
	}
	g.write("ivanov", stepResponse, map[string]any{"req": "seen0001", "status": 200, "answer": "готово", "usage": map[string]int{"in": 7, "out": 3}, "complete": true, "bytes": 1, "seen": after})
}

// Модель вопроса мимо шлюза — в счёте моделей задачи, как и та, что названа в
// запросе; поправленная в базе — видна.
func TestTicketModelsPastTheGateway(t *testing.T) {
	g := newGate(t)
	writeSeenTask(g, "PAY-9")
	g.write("ivanov", stepRequest, map[string]any{"req": "r2", "api": "anthropic", "model": "claude-opus", "prompt": "PAY-9 ещё", "ticket": map[string]any{"id": "PAY-9", "by": "text"}, "bytes": 1, "sha256": ""})
	g.write("ivanov", stepRequest, map[string]any{"req": "r3", "api": "anthropic", "prompt": "PAY-9 без модели", "ticket": map[string]any{"id": "PAY-9", "by": "text"}, "bytes": 1, "sha256": ""})
	both(t, g, func(t *testing.T, src Source) {
		p, ok, err := src.OpenTicket(Query{Ticket: "PAY-9"})
		if err != nil || !ok || p.Requests != 3 || len(p.Models) != 1 || p.Models[0].Model != "claude-opus" || p.Models[0].Requests != 2 || p.Models[0].TokensIn != 7 {
			t.Errorf("%v %v: %+v", ok, err, p)
		}
	})
	l := newLiveDB(t)
	p := l.open(g, PGConfig{})
	poll(t, p)
	l.exec(fmt.Sprintf("UPDATE %s.requests SET seen_model = 'haiku' WHERE req = 'seen0001'", pgwire.Ident(l.schema)))
	if d, ok, err := p.Open("seen0001"); err != nil || !ok || d.Intact || !strings.Contains(d.Problem, "(seen_model)") || d.SeenModel != "claude-opus" {
		t.Errorf("a changed model: %v %v %q %q", ok, err, d.Problem, d.SeenModel)
	}
}

// Номер задачи, действия или субагент, поправленные в базе, видно: строка не
// цела.
func TestPGSeesAChangedTicket(t *testing.T) {
	for col, set := range map[string]string{"ticket": "ticket = 'PAY-1'", "actions": "actions = '{}'", "agent_id": "agent_id = 'x'", "client": "client = ''", "tokens_cache": "tokens_cache = 7"} {
		l := newLiveDB(t)
		g := newGate(t)
		k := writeTask(g)
		p := l.open(g, PGConfig{})
		poll(t, p)
		l.exec(fmt.Sprintf("UPDATE %s.requests SET %s WHERE req = '%s'", pgwire.Ident(l.schema), set, k.step))
		d, ok, err := p.Open(k.step)
		if err != nil || !ok || d.Intact || !strings.Contains(d.Problem, "("+col+")") {
			t.Errorf("%s: %v %v %q", col, ok, err, d.Problem)
		}
	}
}

// Отборы задачи, сеанса и номера действия идут по индексам, а не перебором
// таблицы.
func TestPGTicketIndexes(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	writeTask(g)
	p := l.open(g, PGConfig{})
	poll(t, p)
	s := pgwire.Ident(l.schema)
	for index, cond := range map[string]string{
		"requests_ticket":  strings.Join(p.where(Query{Ticket: "PAY-142"}, true), " AND "),
		"requests_session": strings.Join(p.where(Query{Session: "s1"}, true), " AND "),
		"requests_actions": "actions <> '{}' AND actions && ARRAY['20261201T090003Z-0000000000a1']",
	} {
		res := l.exec(fmt.Sprintf("SET enable_seqscan = off; EXPLAIN SELECT req FROM %s.requests WHERE %s", s, cond))
		plan := ""
		for _, r := range res[len(res)-1].Rows {
			plan += *r[0] + "\n"
		}
		if !strings.Contains(plan, index) {
			t.Errorf("%s is not used:\n%s", index, plan)
		}
	}
}

// ⭐ По сети: страница задачи показывает смотрящему только его отделы, а с ней —
// действия в базах; действие называет запрос и вопрос, запрос — свои
// действия. Задача, где ему ничего не видно, — как неизвестная. Кто открывал
// задачу, пишется.
func TestServerTickets(t *testing.T) {
	o := newOffice(t)
	k := writeTask(o.g)
	pg := newMCP(t, o.g.dir, "Склад (PostgreSQL)", "esmcp", 3)
	pg.real = true
	fake := func(id, agent string) { // действие с номером, который принёс запрос
		body := map[string]any{"action_id": id, "agent": agent, "tool": "execute", "reason": "возврат", "sql": "UPDATE orders SET paid = false", "outcome": "pending"}
		pg.write(id, stepIntent, body)
		pg.settle(id, body, map[string]any{"outcome": "committed", "rows": 1})
	}
	fake(k.a1, "ivanov")
	fake(k.a3, "ivanov") // a2 — действие Сидорова — сервер ещё не прочитан
	people, err := users.Load(o.usersFile, users.Options{Service: "view"})
	if err != nil {
		t.Fatal(err)
	}
	views, err := OpenViewLog(o.views, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer views.Close()
	srv, err := NewServerWith(o.g.index(), ServerConfig{Users: people, Views: views, Actions: actionsOf(t, pg.source()), Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	get := func(path, token string, v any) int {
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

	var all, part TicketPage
	if code := get("/api/tickets/PAY-142", "tok-director", &all); code != 200 || len(all.People) != 2 || all.Requests != 9 || len(all.Actions) != 1 || all.Actions[0].ID != k.a1 || all.Unread != 1 {
		t.Errorf("the director: %d %+v", code, all)
	}
	if code := get("/api/tickets/PAY-142", "tok-petrova", &part); code != 200 || len(part.People) != 1 || part.People[0].User != "ivanov" || part.People[0].Department != "Продажи" ||
		part.Requests != 5 || part.TokensOut != 20 || len(part.Sessions) != 2 || len(part.Actions) != 1 || part.Unread != 0 {
		t.Errorf("petrova: %d %+v", code, part)
	}
	var rows []TicketRow
	if get("/api/tickets", "tok-petrova", &rows); len(rows) != 2 || rows[0].Ticket != "CRM-8" || !slices.Equal(rows[0].People, []string{"ivanov"}) {
		t.Errorf("the tasks petrova sees: %+v", rows)
	}
	rows = nil
	if get("/api/tickets?department=%D0%A1%D0%BA%D0%BB%D0%B0%D0%B4", "tok-director", &rows); len(rows) != 1 || rows[0].Requests != 4 {
		t.Errorf("the tasks of the stock: %+v", rows)
	}
	for path, want := range map[string]int{
		"/api/tickets/PAY-1": 404,
		"/api/tickets?department=%D0%A1%D0%BA%D0%BB%D0%B0%D0%B4":         200, // чужой отдел — пусто, а не отказ
		"/api/tickets/PAY-142?department=%D0%A1%D0%BA%D0%BB%D0%B0%D0%B4": 404,
		"/api/requests?ticket=" + strings.Repeat("9", 300):               400,
		"/api/requests?session=" + strings.Repeat("9", 2000):             400,
	} {
		if code := get(path, "tok-petrova", nil); code != want {
			t.Errorf("%s: %d, want %d", path, code, want)
		}
	}

	// Действие — с запросом и вопросом; запрос — с действиями.
	var page struct {
		Actions []Action `json:"actions"`
	}
	if get("/api/actions", "tok-petrova", &page); len(page.Actions) != 2 || page.Actions[1].From == nil || page.Actions[1].From.Req != k.step || page.Actions[1].From.Ticket != "PAY-142" || page.Actions[1].From.Question != nil {
		t.Errorf("the actions: %+v", page.Actions)
	}
	var d ActionDetail
	if get("/api/actions/0."+k.a1, "tok-petrova", &d); d.From == nil || d.From.Question == nil || d.From.Question.Req != k.question || d.From.Question.Text != "почини возврат, PAY-142" {
		t.Errorf("the action: %+v", d.From)
	}
	var r Detail
	if get("/api/requests/"+k.step, "tok-petrova", &r); len(r.Acts) != 1 || r.Acts[0].ID != k.a1 || r.Acts[0].Outcome != "committed" {
		t.Errorf("the request: %+v", r.Acts)
	}
	r = Detail{}
	if get("/api/requests/"+k.retry, "tok-director", &r); len(r.Actions) != 1 || len(r.Acts) != 0 {
		t.Errorf("a request with an action nobody read: %v %+v", r.Actions, r.Acts)
	}

	seen := map[string]bool{}
	for _, ev := range viewLines(t, o.views) {
		line := ev.Viewer + " " + ev.What
		if ev.Query != nil && ev.Query.Ticket != "" {
			line += " " + ev.Query.Ticket
		}
		seen[line] = true
	}
	for _, want := range []string{"director ticket PAY-142", "petrova ticket PAY-142", "petrova tickets", "director tickets"} {
		if !seen[want] {
			t.Errorf("the view log has no %q: %v", want, seen)
		}
	}
	if seen["petrova ticket PAY-1"] {
		t.Error("a task that is not there is in the view log")
	}
}

// Действие агента, которого смотрящему не видно, в карточке запроса и на
// странице задачи не показано, а запрос человека, которого ему не видно, — у
// действия.
func TestTicketLinksKeepTheScope(t *testing.T) {
	o := newOffice(t)
	k := writeTask(o.g)
	pg := newMCP(t, o.g.dir, "Склад (PostgreSQL)", "esmcp", 3)
	for id, agent := range map[string]string{k.a1: "warehouse-bot", k.a2: "ivanov"} { // a1 принёс Иванов, a2 — Сидоров
		body := map[string]any{"action_id": id, "agent": agent, "tool": "execute", "sql": "UPDATE x", "outcome": "pending"}
		pg.write(id, stepIntent, body)
	}
	people, err := users.Load(o.usersFile, users.Options{Service: "view"})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServerWith(o.g.index(), ServerConfig{Users: people, Actions: actionsOf(t, pg.source())})
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string, v any) {
		t.Helper()
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("Authorization", "Bearer tok-petrova")
		srv.ServeHTTP(w, req)
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), v) != nil {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	var p TicketPage
	if get("/api/tickets/PAY-142", &p); len(p.Actions) != 0 || p.Unread != 1 {
		t.Errorf("the task: %+v", p)
	}
	var r Detail
	if get("/api/requests/"+k.step, &r); len(r.Actions) != 1 || len(r.Acts) != 0 {
		t.Errorf("the request: %+v", r.Acts)
	}
	var page struct {
		Actions []Action `json:"actions"`
	}
	if get("/api/actions", &page); len(page.Actions) != 1 || page.Actions[0].ID != k.a2 || page.Actions[0].From != nil {
		t.Errorf("the actions: %+v", page.Actions)
	}
	var d ActionDetail
	if get("/api/actions/0."+k.a2, &d); d.From != nil {
		t.Errorf("the action names a request petrova does not see: %+v", d.From)
	}
}
