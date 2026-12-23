package view

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// ⭐ Одобрение человеком (п. 127) — два действия, и из каждого видно другое:
// остановленное до решения и пошедшее по нему, с именем того, кто разрешил.
// Откаченное по одобрению им не считается, повтор той же просьбы — не запрос.
func TestActionsShowApprovals(t *testing.T) {
	dir := t.TempDir()
	pg := newMCP(t, dir, "Магазин (PostgreSQL)", "esmcp", 6)
	const sql = "update goods set price = price * 2"
	ask := func(same string) map[string]any {
		return map[string]any{"outcome": "refused", "cause": "needs-approval", "rows": 120, "ask": map[string]any{"sum": strings.Repeat("a", 64), "rows": 120, "over": 50, "same": same}}
	}
	stopped := pg.act("petrova", "execute", "новые цены", sql, ask(""))
	repeated := pg.act("petrova", "execute", "новые цены", sql, ask(stopped))
	a := actionsOf(t, pg.source())
	get := func(id string) Action {
		t.Helper()
		if err := a.Poll(); err != nil {
			t.Fatal(err)
		}
		for _, e := range a.List(ActionQuery{}) {
			if e.ID == id {
				return e
			}
		}
		t.Fatalf("no action %s", id)
		return Action{}
	}
	if e := get(stopped); e.Ask == nil || e.Ask.Rows != 120 || e.Ask.Over != 50 || e.Ask.Same != "" || e.Ran != nil || e.Cause != "needs-approval" {
		t.Fatalf("the stopped action: %+v %+v", e, e.Ask)
	}
	if e := get(repeated); e.Ask == nil || e.Ask.Same != stopped {
		t.Fatalf("the repeated one: %+v", e.Ask)
	}
	if list := a.List(ActionQuery{Asks: true}); ids(list) != stopped {
		t.Fatalf("the requests: %s, want %s", ids(list), stopped)
	}

	by := map[string]any{"approved": map[string]any{"id": stopped, "by": "director"}}
	ran, body := pg.intent("petrova", "execute", "новые цены", sql, by)
	if e := get(stopped); e.Ran == nil || e.Ran.ID != ran || e.Ran.Outcome != "pending" {
		t.Fatalf("the approved action runs: %+v", e.Ran)
	}
	pg.settle(ran, body, map[string]any{"outcome": "failed", "error": "deadlock detected"})
	if e := get(stopped); e.Ran != nil {
		t.Fatalf("the approved action was rolled back: %+v", e.Ran)
	}
	again, body := pg.intent("petrova", "execute", "новые цены", sql, by)
	pg.settle(again, body, map[string]any{"outcome": "committed", "rows": 120})
	if e := get(stopped); e.Ran == nil || e.Ran.ID != again || e.Ran.Outcome != "committed" {
		t.Fatalf("the approved action went: %+v", e.Ran)
	}
	e := get(again)
	if e.Approved == nil || e.Approved.By != "director" || e.Approved.ID != stopped || e.ApprovedRef != get(stopped).Ref || e.Ask != nil {
		t.Fatalf("the approved action: %+v %q", e.Approved, e.ApprovedRef)
	}
}

// ⭐ Строка, дописанная в файл без ключа сервера, запроса со страницы одобрений
// не снимает, а текст по не целой квитанции не отдаётся: решать по нему нельзя.
func TestApprovalsOfForgedReceipts(t *testing.T) {
	dir := t.TempDir()
	pg := newMCP(t, dir, "Магазин (PostgreSQL)", "esmcp", 6)
	stopped := pg.act("petrova", "execute", "новые цены", "delete from goods", map[string]any{"outcome": "refused", "cause": "needs-approval", "ask": map[string]any{"sum": "s", "rows": 9, "over": 1}})
	forge := *pg
	forge.key, forge.head = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize)), pg.head+".forged"
	forge.write("esmcp-x1", stepIntent, map[string]any{"action_id": "esmcp-x1", "agent": "petrova", "tool": "execute", "sql": "x", "approved": map[string]any{"id": stopped, "by": "nobody"}})
	forge.write("esmcp-x2", stepOutcome, map[string]any{"action_id": "esmcp-x2", "agent": "petrova", "tool": "execute", "sql": "drop", "outcome": "refused", "ask": map[string]any{"sum": "s", "rows": 1, "over": 0}})
	a := actionsOf(t, pg.source())
	refs := map[string]string{}
	for _, e := range a.List(ActionQuery{}) {
		refs[e.ID] = e.Ref
		if e.ID == stopped && e.Ran != nil {
			t.Errorf("a line without the key took the request off: %+v", e.Ran)
		}
	}
	raw, err := a.Asked(refs[stopped])
	var b struct{ SQL, Agent, Outcome string }
	if json.Unmarshal(raw, &b); err != nil || b.SQL != "delete from goods" || b.Agent != "petrova" || b.Outcome != "pending" {
		t.Errorf("the text of the request: %s, %v; want the intent's", raw, err)
	}
	if raw, err := a.Asked(refs["esmcp-x2"]); err == nil || !strings.Contains(err.Error(), "not intact") {
		t.Errorf("the text of a forged request: %s, %v", raw, err)
	}
	if _, err := a.Asked("0.none"); err == nil {
		t.Error("the text of an unknown request")
	}
	// Намерения не было (отказ до транзакции: откат по числу шагов) — текст из исхода.
	pg.write("esmcp-u1", stepOutcome, map[string]any{"action_id": "esmcp-u1", "agent": "petrova", "tool": "undo_apply", "undoes": stopped, "outcome": "refused", "ask": map[string]any{"sum": "s", "rows": 9, "over": 1}})
	if err := a.Poll(); err != nil {
		t.Fatal(err)
	}
	if raw, err := a.Asked("0.esmcp-u1"); err != nil || !strings.Contains(string(raw), `"undoes"`) {
		t.Errorf("a request without an intent: %s, %v", raw, err)
	}
}

// Действия, ушедшие из окна списка, своих одобрений в памяти не держат.
func TestApprovalsLeaveWithTheirActions(t *testing.T) {
	pg := newMCP(t, t.TempDir(), "Магазин", "esmcp", 6)
	for i := range 6 {
		pg.act("petrova", "execute", "", "delete from goods", map[string]any{"outcome": "committed", "approved": map[string]any{"id": string(rune('a' + i)), "by": "director"}})
	}
	a, err := NewActions(ActionsConfig{Sources: []ActionSource{pg.source()}, MaxEntries: 2})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Poll(); err != nil || len(a.sources[0].ran) != 2 {
		t.Errorf("%d approvals kept for 2 actions (%v)", len(a.sources[0].ran), err)
	}
}

// Sees — как на странице руководителя: свои отделы, агенты своих людей и
// никто больше; «*» — все.
func TestSees(t *testing.T) {
	people := []users.Entry{{Name: "ivanov", Department: "Разработка"}, {Name: "nightly", Owner: "ivanov"}, {Name: "kim", Department: "Склад"}}
	some, all := Sees(users.Entry{Name: "petrova", Sees: []string{"Разработка"}}, people), Sees(users.Entry{Name: "director", Sees: []string{"*"}}, people)
	for name, want := range map[string]bool{"ivanov": true, "nightly": true, "kim": false, "unknown": false} {
		if some(name) != want || !all(name) {
			t.Errorf("%s: %v, and by * %v", name, some(name), all(name))
		}
	}
}
