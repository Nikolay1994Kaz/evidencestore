package pginput

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

var copiedAt = time.Date(2026, 12, 27, 3, 0, 0, 0, time.UTC)

// restart — метка шлюза о сервере, поднятом из копии, в файл квитанций file.
func (g *rig) restart(file string) gateway.Receipt {
	g.t.Helper()
	path := filepath.Join(g.dir, file)
	c := gateway.Chain{Path: path, Head: path + ".head", Key: g.keys[path], Name: strings.TrimSuffix(file, ".jsonl")}
	a, _, err := c.Restart(copiedAt)
	if err != nil {
		g.t.Fatal(err)
	}
	return a.Receipt
}

// Метка шлюза, поднятого из копии: номера ушли далеко вперёд, но из файла
// ничего не вынуто — тревоги нет, и дальше цепочка сверяется от метки. Квитанции
// перед меткой вынули — тревога, как о любом пропуске.
func TestLinkAfterARestore(t *testing.T) {
	g := newRig(t, "esmcp.jsonl")
	now := time.Now()
	g.sign("esmcp.jsonl", intent("a-1", now, "701"))
	g.open()
	if m := g.restart("esmcp.jsonl"); m.Seq < 1_000_000_000 {
		t.Fatalf("метка с номером %d", m.Seq)
	}
	g.sign("esmcp.jsonl", intent("a-2", now.Add(time.Second), "702"))
	if in, ok, err := g.r.Intent(702, now, 0); err != nil || !ok || in.ID != "a-2" || g.kinds() != "" {
		t.Fatalf("после метки: %+v, %v, %v, тревоги %q", in, ok, err, g.kinds())
	}

	// Одну квитанцию до метки вынули.
	path := filepath.Join(g.dir, "esmcp.jsonl")
	h := newRig(t, "esmcp.jsonl")
	h.sign("esmcp.jsonl", intent("b-1", now, "711"))
	h.open()
	h.sign("esmcp.jsonl", intent("b-2", now.Add(time.Second), "712"))
	h.restart("esmcp.jsonl")
	path = filepath.Join(h.dir, "esmcp.jsonl")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(string(data), "\n")
	if err := os.WriteFile(path, []byte(lines[0]+lines[2]), 0o600); err != nil {
		t.Fatal(err)
	}
	h.open()
	if h.kinds() != alert.KindReceiptsGap {
		t.Fatalf("квитанцию перед меткой вынули, тревоги %q", h.kinds())
	}
}

// Каталог входа из копии: файлы квитанций — те же, а номера у них другие. Вход
// продолжает с места тревог, а не поднимает прежние заново.
func TestRestoredKeepsThePlaceOfAlerts(t *testing.T) {
	g := newRig(t, "esmcp.jsonl")
	path := filepath.Join(g.dir, "esmcp.jsonl")
	g.sign("esmcp.jsonl", intent("a-1", time.Now(), "701"))
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("a line no gateway signed\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	g.open()
	if g.kinds() != alert.KindForgedReceipt {
		t.Fatalf("тревоги %q", g.kinds())
	}
	g.r.close()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".lost"); err != nil { // номер прежнего файла занят
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(filepath.Join(g.dir, SlotFile), slotState{Slot: "es", Confirmed: "0/10", XID8: 7}); err != nil {
		t.Fatal(err)
	}
	s := &Source{cfg: Config{Dir: g.dir}}
	if err := s.Restored(copiedAt); err != nil {
		t.Fatal(err)
	}
	g.alerts = nil
	g.open()
	if g.kinds() != "" {
		t.Fatalf("о прежней строке тревога второй раз: %q", g.kinds())
	}
	var known slotState
	raw, err := os.ReadFile(filepath.Join(g.dir, SlotFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &known); err != nil || known != (slotState{Slot: "es", Confirmed: "0/10", XID8: 7, Restored: "2026-12-27T03:00:00Z"}) {
		t.Fatalf("slot.json: %+v, %v", known, err)
	}

	// Вход, который к базе ещё не подключался: отмечать нечего.
	empty := &Source{cfg: Config{Dir: t.TempDir()}}
	if err := empty.Restored(copiedAt); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(empty.cfg.Dir); len(left) != 0 {
		t.Fatalf("в пустом каталоге завелось: %v", left)
	}
}

// На живой базе: прежний сборщик после копии читал дальше, и слот стоит за местом
// из копии. Пропуск назван, но не взломом: сдвинул слот не чужой, а потерянный
// сборщик. Отметка — на один раз: слот, сдвинутый потом, — снова чужая рука.
func TestRestoredSlotReadOnByTheLostCollector(t *testing.T) {
	r := newReviewRig(t)
	owner := r.dial("rv_owner")
	s := r.open()
	r.xact(owner, "UPDATE public.rv_acc SET note = 'before' WHERE id = 1")
	if _, err := s.ReadAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.Close()
	copied := t.TempDir()
	if err := os.CopyFS(copied, os.DirFS(r.cfg.Dir)); err != nil {
		t.Fatal(err)
	}
	cursor := r.sink.cursor

	s = r.open() // прежний сборщик после копии
	r.xact(owner, "UPDATE public.rv_acc SET note = 'after the copy' WHERE id = 2")
	if _, err := s.ReadAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.Close()

	r.cfg.Dir, r.sink.cursor = copied, cursor
	src, err := New(r.cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := src.Restored(copiedAt); err != nil {
		t.Fatal(err)
	}
	src.Close()
	s = r.open()
	if len(r.sink.gaps) != 1 || !strings.Contains(r.sink.gaps[0], "restored from a copy of 2026-12-27T03:00:00Z") || strings.Contains(r.sink.gaps[0], "REPLICATION") {
		t.Fatalf("пропуски %q", r.sink.gaps)
	}
	r.xact(owner, "UPDATE public.rv_acc SET note = 'on the new server' WHERE id = 3")
	if _, err := s.ReadAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.Close()
	r.xact(owner, "UPDATE public.rv_acc SET note = 'while it is away' WHERE id = 4")
	r.released()
	r.exec(r.admin, "SELECT pg_replication_slot_advance('rv_slot', pg_current_wal_lsn())")
	s = r.open()
	defer s.Close()
	if len(r.sink.gaps) != 2 || !strings.Contains(r.sink.gaps[1], "a role with REPLICATION advanced or re-created it") {
		t.Fatalf("слот сдвинула чужая рука, пропуски %q", r.sink.gaps)
	}
}
