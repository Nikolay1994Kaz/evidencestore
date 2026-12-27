package view

// Сервер, поднятый из копии (п. 149): на странице — когда и из какой копии, а
// не сбой целости; запросы на одобрение из копии больше не действуют.

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

var copied = time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)

// restore пишет в файл path метку, как это делает esreceipt restored.
func restore(t *testing.T, path, head string, key ed25519.PrivateKey, name string, copied time.Time) []byte {
	t.Helper()
	a, done, err := (&gateway.Chain{Path: path, Head: head, Key: key, Name: name}).Restart(copied)
	if err != nil || done {
		t.Fatalf("restart: %v, %v", done, err)
	}
	return append(a.Line, '\n')
}

func (g *gate) restore(copied time.Time) []byte {
	return restore(g.t, g.path, g.head, g.key, "gate-test", copied)
}

func (m *mcp) restore(copied time.Time) []byte {
	return restore(m.t, m.path, m.head, m.key, m.gateway, copied)
}

// checkRestored — одно и то же для списка в памяти и в базе: open — esview над
// файлами шлюза, как после запуска службы.
func checkRestored(t *testing.T, open func(g *gate) Source) {
	g := newGate(t)
	g.ask("ivanov", "первый", "1")
	g.ask("ivanov", "второй", "2")
	if st, err := open(g).Summary(); err != nil || st.Restored != nil {
		t.Fatalf("a server that was never restored: %+v, %v", st.Restored, err)
	}
	mark := g.restore(copied)
	g.ask("petrov", "третий", "3")
	see := func(what string, notIntact int) Status {
		t.Helper()
		st, err := open(g).Summary()
		if err != nil {
			t.Fatal(err)
		}
		r := st.Restored
		if r == nil || r.Gateway != "gate-test" || r.LastSeq != 4 || !r.Copied.Equal(copied) || r.At.IsZero() || st.NotIntact != notIntact {
			t.Fatalf("%s: restored %+v, %d not intact (%+v); want %d", what, r, st.NotIntact, st.Problems, notIntact)
		}
		return st
	}
	if st := see("the restored server", 0); st.Requests != 3 || st.Receipts != 7 {
		t.Errorf("the list: %+v", st)
	}
	rows, err := open(g).ListRequests(Query{})
	if err != nil || len(rows) != 3 || !rows[0].Intact || !rows[2].Intact {
		t.Errorf("rows: %+v, %v", rows, err)
	}
	if p := (*Restore)(nil).plain(); p != nil {
		t.Errorf("nothing to tell, and one's own journal says %+v", p)
	}
	if p := see("again", 0).Restored.plain(); p.Gateway != "" || p.LastSeq != 0 || !p.Copied.Equal(copied) || p.At.IsZero() {
		t.Errorf("one's own journal: %+v", p)
	}
	appendRaw(t, g.path, mark)
	see("a copy of the mark", 1)
}

func TestRestoredInMemory(t *testing.T) {
	checkRestored(t, func(g *gate) Source { return g.index() })
}

func TestRestoredInPostgres(t *testing.T) {
	l := newLiveDB(t)
	checkRestored(t, func(g *gate) Source {
		p := l.open(g, PGConfig{})
		poll(t, p)
		return p
	})
}

// Метка не прячет вынутых квитанций: перед ней недостаёт строк — сбой есть, и в
// нём сказано, каких. Прежний сервер ушёл дальше копии, и его строки здесь
// тоже, — сбоя нет.
func TestRestoredWithReceiptsMissing(t *testing.T) {
	g := newGate(t)
	g.ask("ivanov", "первый", "1")
	g.ask("ivanov", "второй", "2")
	kept, err := os.ReadFile(g.path)
	if err != nil {
		t.Fatal(err)
	}
	mark := g.restore(copied)
	lines := bytes.SplitAfter(kept, []byte("\n"))
	if err := os.WriteFile(g.path, append(bytes.Join(lines[:3], nil), mark...), 0o600); err != nil {
		t.Fatal(err)
	}
	st := g.index().Status()
	if st.NotIntact != 1 || len(st.Problems) != 1 || !strings.HasPrefix(st.Problems[0].What, gateway.RestoredText+"2026-12-01T03:00:00Z") ||
		!strings.Contains(st.Problems[0].What, "receipts 4 to 4 have not come here") || st.Restored == nil {
		t.Errorf("a receipt before the mark is missing: %+v, %+v", st.Problems, st.Restored)
	}

	was := newGate(t) // прежний сервер: копия снята после первого вопроса
	was.ask("ivanov", "первый", "1")
	data, err := os.ReadFile(was.path)
	if err != nil {
		t.Fatal(err)
	}
	was.ask("ivanov", "после копии", "2")
	more, err := os.ReadFile(was.path)
	if err != nil {
		t.Fatal(err)
	}
	now := newGate(t)
	if err := os.WriteFile(now.path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	appendRaw(t, was.path, now.restore(copied))
	if st := was.index().Status(); st.NotIntact != 0 || st.Restored == nil || st.Restored.LastSeq != 2 || st.Receipts != 5 {
		t.Errorf("the lost server's receipts are here too (%d bytes of %d in the copy): %+v", len(data), len(more), st)
	}
}

// ⭐ Запрос на одобрение из копии больше не действует: сервер его забыл. Новый —
// действует, и чужой источник ни при чём. Метка без ключа сервера и копия
// настоящей запросов не снимают.
func TestActionsAfterARestore(t *testing.T) {
	dir := t.TempDir()
	pg, one := newMCP(t, dir, "Магазин", "esmcp", 6), newMCP(t, dir, "Склад", "esmcp-1c", 5)
	ask := map[string]any{"outcome": "refused", "cause": "needs-approval", "ask": map[string]any{"sum": strings.Repeat("a", 64), "rows": 120, "over": 50}}
	first := pg.act("petrova", "execute", "новые цены", "update goods", ask)
	pg.act("petrova", "execute", "остатки", "update stock", map[string]any{"outcome": "committed", "rows": 1})
	other := one.act("petrova", "execute", "новые цены", "update goods", ask)

	forged := *pg
	forged.path, forged.head = pg.path+".x", pg.head+".x"
	forged.key = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	forged.write("a1", stepIntent, map[string]any{"action_id": "a1"})
	line := forged.restore(copied)
	if err := os.Remove(forged.path); err != nil {
		t.Fatal(err)
	}
	appendRaw(t, pg.path, line)

	a := actionsOf(t, pg.source(), one.source())
	void := func(want ...string) {
		t.Helper()
		if err := a.Poll(); err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, e := range a.List(ActionQuery{}) {
			if e.Void {
				got = append(got, e.ID)
			}
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("void: %v, want %v", got, want)
		}
	}
	void()
	if st := a.Status(); st.Restored != nil || st.NotIntact != 1 {
		t.Errorf("a mark without the server's key: %+v", st)
	}
	mark := pg.restore(copied)
	void(first)
	pg.act("petrova", "execute", "новые цены", "update goods", ask)
	appendRaw(t, pg.path, mark)
	void(first)
	st := a.Status()
	if st.NotIntact != 2 || st.Restored == nil || st.Restored.Gateway != "esmcp" || st.Restored.LastSeq != 4 || !st.Restored.Copied.Equal(copied) ||
		st.Sources[0].Restored == nil || st.Sources[1].Restored != nil {
		t.Errorf("the summary: %+v, %+v", st, st.Restored)
	}
	// Второй источник подняли позже: в сводке — он.
	time.Sleep(2 * time.Millisecond)
	one.restore(copied.Add(time.Hour))
	void(first, other)
	if st := a.Status(); st.Restored.Gateway != "esmcp-1c" || !st.Restored.Copied.Equal(copied.Add(time.Hour)) {
		t.Errorf("the last restore: %+v", st.Restored)
	}
}
