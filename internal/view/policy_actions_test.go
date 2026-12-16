package view

import (
	"strings"
	"testing"
)

// Действие в базе несёт правила, по которым сервер его пустил (п. 118):
// версию файла и номер правила. Отказ по правилам — одна квитанция исхода,
// без намерения: SQL не шёл; у «ни одно не подошло» номера нет.
func TestActionsShowTheRules(t *testing.T) {
	dir := t.TempDir()
	pg := newMCP(t, dir, "Магазин (PostgreSQL)", "esmcp", 5)
	version := strings.Repeat("ab", 32)
	done, body := pg.intent("petrova", "execute", "исправить цену", "update goods set price = 10 where id = 1",
		map[string]any{"policy": map[string]any{"version": version, "rule": 2}})
	pg.settle(done, body, map[string]any{"outcome": "committed", "rows": 1})
	pg.write("esmcp-r1", stepOutcome, map[string]any{"action_id": "esmcp-r1", "agent": "kim", "tool": "execute", "reason": "почистить",
		"sql": "delete from goods", "outcome": "refused", "cause": "read-only", "policy": map[string]any{"version": version, "rule": 3}})
	pg.write("esmcp-r2", stepOutcome, map[string]any{"action_id": "esmcp-r2", "agent": "guest", "tool": "query",
		"sql": "select 1", "outcome": "refused", "cause": "no-rule", "policy": map[string]any{"version": version}})
	// Номер меньше нуля — не номер правила: страница его не повторяет.
	pg.write("esmcp-r3", stepOutcome, map[string]any{"action_id": "esmcp-r3", "agent": "guest", "tool": "query",
		"sql": "select 2", "outcome": "refused", "cause": "no-rule", "policy": map[string]any{"version": version, "rule": -4}})
	a := actionsOf(t, pg.source())
	by := map[string]Action{}
	for _, e := range a.List(ActionQuery{}) {
		by[e.ID] = e
	}
	if e := by[done]; e.Policy == nil || e.Policy.Version != version || e.Policy.Rule != 2 || e.Outcome != "committed" {
		t.Errorf("a committed action: %+v %+v", e, e.Policy)
	}
	if e := by["esmcp-r1"]; e.Policy == nil || e.Policy.Rule != 3 || e.Cause != "read-only" || e.Outcome != "refused" || e.Kind != "sql" {
		t.Errorf("a refusal by a rule to read: %+v %+v", e, e.Policy)
	}
	if e := by["esmcp-r2"]; e.Policy == nil || e.Policy.Rule != 0 || e.Policy.Version != version || e.Cause != "no-rule" {
		t.Errorf("a refusal without a rule: %+v %+v", e, e.Policy)
	}
	if e := by["esmcp-r3"]; e.Policy == nil || e.Policy.Rule != 0 {
		t.Errorf("a rule number below zero: %+v %+v", e, e.Policy)
	}
	// Сервер без правил: поля нет.
	plain := pg.act("ivanov", "execute", "без правил", "update goods set price = 11 where id = 2", map[string]any{"outcome": "committed", "rows": 1})
	if err := a.Poll(); err != nil {
		t.Fatal(err)
	}
	for _, e := range a.List(ActionQuery{}) {
		if e.ID == plain && e.Policy != nil {
			t.Errorf("an action without rules: %+v", e.Policy)
		}
	}
}
