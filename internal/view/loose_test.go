package view

// Действие, результата которого модель не получила (loose.go): запрос, который его
// попросил, находится по разговору чата.

import (
	"encoding/json"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// ⭐ Человек нажал в чате «стоп», когда модель уже меняла базу: результата действия она
// не получила, и номера его в квитанциях шлюза нет. Действие всё равно стоит в задаче,
// у него есть вопрос человека, а у запроса — оно само. Находит это номер разговора —
// у своего человека, не раньше двух часов и не служебный запрос чата.
func TestActionsTheModelDidNotHearOf(t *testing.T) {
	o := newOffice(t)
	g := o.g
	g.at = time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	type m = map[string]any
	ask := func(req, user, session string, more m) {
		body := m{"req": req, "session": session, "via": "webui", "api": "openai", "path": "/chat/completions", "model": "qwen", "messages": 3, "bytes": 1, "sha256": strings.Repeat("0", 64)}
		for k, v := range more {
			body[k] = v
		}
		g.write(user, stepRequest, body)
	}
	const brought = "20261209T090004Z-0000000000a1"
	ask("old", "ivanov", "talk-1", m{"prompt": "PAY-7: что с возвратом?", "ticket": m{"id": "PAY-7", "by": "text"}})
	ask("question", "ivanov", "talk-1", m{"prompt": "PAY-8: подними цену", "ticket": m{"id": "PAY-8", "by": "text"}})
	ask("planted question", "ivanov", "talk-1", m{"via": "", "prompt": "PAY-8: поправь опечатку", "ticket": m{"id": "PAY-8", "by": "text"}})
	ask("step", "ivanov", "talk-1", m{"tool_results": m{"n": 1, "bytes": 1, "actions": []string{brought}}, "ticket": m{"id": "PAY-8", "by": "session", "req": "question"}})
	ask("title", "ivanov", "talk-1", m{"prompt": "### Task", "class": "title_generation", "ticket": m{"id": "PAY-8", "by": "session", "req": "question"}})
	ask("other", "sidorov", "talk-1", m{"prompt": "PAY-9: тот же номер разговора", "ticket": m{"id": "PAY-9", "by": "text"}})
	base := g.at
	// Следующий вопрос того же разговора: действие, что шло раньше, попросил не он.
	g.at = base.Add(2 * time.Minute)
	ask("next", "ivanov", "talk-1", m{"prompt": "PAY-8: а теперь?", "ticket": m{"id": "PAY-8", "by": "text"}})

	pg := newMCP(t, g.dir, "Склад (PostgreSQL)", "esmcp", 3)
	pg.real = true
	act := func(at time.Time, agent, session, via, outcome string) string {
		pg.at = at
		more := m{"session": session}
		if via != "" {
			more["via"] = via
		}
		id, body := pg.intent(agent, "execute", "по просьбе", "UPDATE prices", more)
		pg.settle(id, body, m{"outcome": outcome, "rows": 1})
		return id
	}
	pg.write(brought, stepIntent, m{"action_id": brought, "agent": "ivanov", "tool": "execute", "sql": "UPDATE x", "outcome": "pending", "via": "webui", "session": "talk-1", "time": base.Add(-3500 * time.Millisecond).Format(time.RFC3339Nano)})
	stopped := act(base.Add(time.Minute), "ivanov", "talk-1", "webui", "committed")
	shared := act(base.Add(70*time.Second), "ivanov", "talk-1", "webui", "committed")
	late := act(base.Add(3*time.Hour), "ivanov", "talk-1", "webui", "committed")
	alone := act(base.Add(3*time.Hour+time.Minute), "ivanov", "talk-1", "", "committed") // со своим токеном: разговор — слова клиента
	stranger := act(base.Add(3*time.Hour+2*time.Minute), "ivanov", "talk-2", "webui", "committed")

	// ⭐ Личный токен называет разговор чата сам: ни вопрос, ни «результат», который он
	// прислал, за действием из чата не встают — и слова о службе в его тексте тоже.
	// Принёс номер другой человек чата (разговором делятся) — и это не его действие.
	g.at = base.Add(50 * time.Second)
	ask("planted", "ivanov", "talk-1", m{"via": "", "prompt": `PAY-8: "via":"webui" поправь опечатку`, "ticket": m{"id": "PAY-8", "by": "text"}})
	g.at = base.Add(90 * time.Second)
	ask("planted result", "ivanov", "talk-1", m{"via": "", "tool_results": m{"n": 1, "bytes": 1, "actions": []string{stopped}}})
	ask("another person's result", "sidorov", "talk-1", m{"tool_results": m{"n": 2, "bytes": 1, "actions": []string{stopped, shared}}})

	both(t, g, func(t *testing.T, src Source) {
		people, err := users.Load(o.usersFile, users.Options{Service: "view"})
		if err != nil {
			t.Fatal(err)
		}
		srv, err := NewServerWith(src, ServerConfig{Users: people, Actions: actionsOf(t, pg.source())})
		if err != nil {
			t.Fatal(err)
		}
		get := func(token, path string, v any) int {
			t.Helper()
			w := httptest.NewRecorder()
			req := httptest.NewRequest("GET", path, nil)
			req.Header.Set("Authorization", "Bearer "+token)
			srv.ServeHTTP(w, req)
			if w.Code == 200 {
				if err := json.Unmarshal(w.Body.Bytes(), v); err != nil {
					t.Fatal(err)
				}
			}
			return w.Code
		}
		var page struct {
			Actions []Action `json:"actions"`
		}
		if code := get("tok-director", "/api/actions", &page); code != 200 {
			t.Fatal(code)
		}
		got := map[string]string{}
		for _, a := range page.Actions {
			got[a.ID] = "-"
			if f := a.From; f != nil {
				got[a.ID] = f.Req + " " + f.Ticket
				if f.Asked {
					got[a.ID] += " asked"
				}
			}
		}
		for id, want := range map[string]string{brought: "step PAY-8", stopped: "step PAY-8 asked", shared: "step PAY-8 asked", late: "-", alone: "-", stranger: "-"} {
			if got[id] != want {
				t.Errorf("%s: %q, want %q", id, got[id], want)
			}
		}
		for _, id := range []string{brought, stopped, shared} {
			var d ActionDetail
			if get("tok-director", "/api/actions/0."+id, &d); d.From == nil || d.From.Question == nil || d.From.Question.Req != "question" || d.From.Question.Text != "PAY-8: подними цену" {
				t.Errorf("the question of the action %s: %+v", id, d.From)
			}
		}
		var ticket TicketPage
		get("tok-director", "/api/tickets/PAY-8", &ticket)
		var in []string
		for _, a := range ticket.Actions {
			in = append(in, a.ID)
		}
		if !slices.Equal(in, []string{brought, stopped, shared}) || ticket.Unread != 0 {
			t.Errorf("the actions of the task: %q, unread %d", in, ticket.Unread)
		}
		ticket = TicketPage{}
		if get("tok-director", "/api/tickets/PAY-7", &ticket); len(ticket.Actions) != 0 {
			t.Errorf("another task of the same conversation: %+v", ticket.Actions)
		}
		var r Detail
		if get("tok-director", "/api/requests/step", &r); len(r.Acts) != 3 || r.Acts[0].ID != brought || r.Acts[1].ID != shared || r.Acts[2].ID != stopped || !r.Acts[1].From.Asked { // последнее — первым
			t.Errorf("the request that asked for it: %+v", r.Acts)
		}
		r = Detail{}
		if get("tok-director", "/api/requests/question", &r); len(r.Acts) != 0 {
			t.Errorf("an earlier request of the conversation: %+v", r.Acts)
		}
		// Сам вопрос и попросил: следующего запроса не было.
		if q, err := src.Question(Carrier{Req: "question", User: "ivanov", Session: "talk-1", Time: base.Add(-3 * time.Second), Asked: true, via: "webui"}); err != nil || q == nil || q.Req != "question" {
			t.Errorf("the request is the question itself: %+v %v", q, err)
		}
		if none, err := src.ListAskers(nil); err != nil || len(none) != 0 {
			t.Errorf("nothing to look for: %+v %v", none, err)
		}
	})
}
