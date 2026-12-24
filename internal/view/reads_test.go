package view

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// ⭐ П. 141: чтения агентов — сводкой за неделю, а не строками среди действий:
// иначе сотня чтений вытеснила бы действие. Чтение, которое остановил предел,
// — строка. Старше недели, копия строки и строка чужим ключом — не в счёт.
func TestReadsOfAgents(t *testing.T) {
	dir := t.TempDir()
	pg := newMCP(t, dir, "Склад", "esmcp", 3)
	read := func(agent, outcome string, rows, bytes int) {
		pg.n++
		body := map[string]any{"action_id": "r", "agent": agent, "tool": "query", "outcome": outcome, "sql": "select 1",
			"time": pg.at.Add(time.Second).Format(time.RFC3339Nano), "read": map[string]int{"rows": rows, "bytes": bytes}}
		if outcome == "refused" {
			body["cause"] = "read-limit"
		}
		pg.write("r-"+time.Duration(pg.n).String(), stepOutcome, body)
	}
	now := pg.at.Add(8 * 24 * time.Hour)
	read("ivanov", "read", 5000, 5000) // восемь дней назад
	pg.at = now.Add(-30 * time.Hour)
	for range 3 {
		read("ivanov", "read", 200, 1000)
		pg.at = pg.at.Add(15 * time.Minute) // три чтения за полчаса
	}
	pg.at = now.Add(-10 * time.Hour)
	read("ivanov", "read", 100, 9000)
	read("ivanov", "failed", 0, 50)
	read("sidorov", "read", 1, 10)
	read("sidorov", "refused", 700, 7000)
	act := pg.act("ivanov", "execute", "r", "update t set a = 1", map[string]any{"outcome": "committed", "rows": 1})

	// Копия последнего чтения, дописанная в файл, и чтение чужим ключом.
	data, err := os.ReadFile(pg.path)
	if err != nil {
		t.Fatal(err)
	}
	f, _ := os.OpenFile(pg.path, os.O_APPEND|os.O_WRONLY, 0)
	f.Write(data)
	f.Close()

	a, err := NewActions(ActionsConfig{Sources: []ActionSource{pg.source()}, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Poll(); err != nil {
		t.Fatal(err)
	}
	forge := *pg
	forge.forge("r-x", stepOutcome, map[string]any{"action_id": "r-x", "agent": "ivanov", "tool": "query", "outcome": "read",
		"time": now.Add(-time.Hour).Format(time.RFC3339Nano), "read": map[string]int{"rows": 999, "bytes": 999}})
	a.Poll()

	got := a.Reads(ActionQuery{})
	if len(got) != 2 || got[0].Agent != "ivanov" || got[1].Agent != "sidorov" {
		t.Fatalf("%+v", got)
	}
	if r := got[0]; r.Reads != 5 || r.Failed != 1 || r.Rows != 700 || r.Bytes != 12050 || r.HourRows != 600 || r.HourBytes != 9050 || r.Source != "Склад" || !r.Last.Equal(now.Add(-10*time.Hour+2*time.Second)) {
		t.Errorf("ivanov: %+v", r)
	}
	if r := got[1]; r.Reads != 1 || r.Rows != 1 {
		t.Errorf("sidorov: the refused read is counted as given: %+v", r)
	}
	list := a.List(ActionQuery{})
	if len(list) != 2 || list[0].ID != act || list[1].Agent != "sidorov" || list[1].Outcome != "refused" || list[1].Cause != "read-limit" {
		t.Errorf("the list of actions: %+v", list)
	}
	for _, c := range []struct {
		q    ActionQuery
		want int
	}{
		{ActionQuery{User: "sidorov"}, 1}, {ActionQuery{Only: map[string]bool{"ivanov": true}}, 1}, {ActionQuery{Only: map[string]bool{}}, 0},
		{ActionQuery{Source: "Склад"}, 2}, {ActionQuery{Source: "nope"}, 0},
	} {
		if got := a.Reads(c.q); len(got) != c.want {
			t.Errorf("%+v: %+v", c.q, got)
		}
	}
	if raw, _ := json.Marshal(a.Reads(ActionQuery{Source: "nope"})); string(raw) != "[]" {
		t.Errorf("no reads: %s", raw)
	}
}

// Сводка чтений: час, который начался и кончился посреди отрезков, виден весь;
// прочитанное неделю назад уходит и без новых чтений; память не растёт с
// числом имён агентов.
func TestReadsSummaryBounds(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	a, err := NewActions(ActionsConfig{Sources: []ActionSource{newMCP(t, t.TempDir(), "Склад", "esmcp", 3).source()}, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	s, start := a.sources[0], now.Truncate(time.Hour).Add(-5*time.Hour)
	read := func(agent string, at time.Time) {
		a.tookRead(s, agent, at, gateway.ReadSize{Rows: 100, Bytes: 10}, false)
	}
	read("ivanov", start.Add(9*time.Minute))
	read("ivanov", start.Add(65*time.Minute)) // через 56 минут, в седьмом отрезке
	if r := a.Reads(ActionQuery{}); len(r) != 1 || r[0].HourRows != 200 || r[0].HourBytes != 20 {
		t.Fatalf("two reads within an hour: %+v", r)
	}
	now = now.Add(readsKeep)
	if r := a.Reads(ActionQuery{}); len(r) != 0 {
		t.Fatalf("a week later: %+v", r)
	}
	for i := range maxReaders + 10 {
		read(fmt.Sprint("agent", i), now)
	}
	if n := len(s.reads); n != maxReaders {
		t.Fatalf("%d agents are kept, want %d", n, maxReaders)
	}
}
