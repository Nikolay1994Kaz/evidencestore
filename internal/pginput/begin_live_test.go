package pginput

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgtap"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// ⭐ P-1132: хранилища ещё нет, а отсчёт уже идёт. Begin заводит слот, и всё, что
// база запишет дальше, вход прочтёт, когда до чтения дойдёт дело, — и после
// перезапуска посреди ожидания. Потока до того нет, места Begin не двигает, а о
// журнале, который растёт на диске базы, говорит тревога. Запуск — как у TestLive
// (PGINPUT_TEST_DSN); всё своё — с приставкой pgbeg_.
func TestLiveBeginHoldsTheLog(t *testing.T) {
	base := os.Getenv("PGINPUT_TEST_DSN")
	if base == "" {
		t.Skip("PGINPUT_TEST_DSN is not set")
	}
	super := os.Getenv("PGINPUT_TEST_SUPERUSER")
	if super == "" {
		super = "postgres"
	}
	ctx := t.Context()
	dsn, err := pgwire.ParseDSN(base + " user=" + super)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := pgwire.Dial(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	exec := func(sql string) {
		t.Helper()
		if _, err := admin.Query(sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	slot := func() string { // «потока нет, место»
		t.Helper()
		row, ok, err := admin.QueryRow("SELECT active::text || ' ' || confirmed_flush_lsn FROM pg_replication_slots WHERE slot_name = 'pgbeg_slot'")
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			return ""
		}
		return *row[0]
	}
	drop := func() { // процесс, отдававший поток, уходит не сразу, а занятый слот не удалить
		t.Helper()
		for i := 0; strings.HasPrefix(slot(), "true"); i++ {
			if i == 250 {
				t.Fatal("the slot stays active after the input closed")
			}
			time.Sleep(20 * time.Millisecond)
		}
		exec("SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE slot_name = 'pgbeg_slot'")
	}
	drop()
	t.Cleanup(drop)
	exec("SET client_min_messages = warning")
	exec("DROP TABLE IF EXISTS public.pgbeg_orders, public.pgbeg_churn")
	exec("CREATE TABLE public.pgbeg_orders (id int PRIMARY KEY, note text)")
	exec("CREATE TABLE public.pgbeg_churn (pad text)")

	cfg := Config{DSN: base + " user=pgbeg_tap", Slot: "pgbeg_slot", Publication: "pgbeg_pub", Dir: t.TempDir(),
		MCPRoles: []string{"pgbeg_agent"}, Tables: []string{"public.pgbeg_orders"}, SlotAlertMB: 2}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	saved := slotEvery
	slotEvery = 0
	t.Cleanup(func() { slotEvery = saved })
	sink := &memSink{}
	open := func() *Source {
		t.Helper()
		s, err := New(cfg, slog.New(slog.NewTextHandler(logTo{t}, nil)))
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Open(sink.cursor, sink); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}

	// База ещё не готова: публикации нет. Слот не заведён — на диске базы ничего
	// не копится.
	setup, err := SetupSQL(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	exec(setup)
	exec("DROP PUBLICATION pgbeg_pub")
	s := open()
	if err := s.Begin(ctx); err == nil || !strings.Contains(err.Error(), "publication pgbeg_pub does not exist") || slot() != "" {
		t.Fatalf("a database that is not prepared: %v, the slot %q", err, slot())
	}
	exec(setup)

	exec("INSERT INTO public.pgbeg_orders VALUES (1, 'before the start')")
	if err := s.Begin(ctx); err != nil {
		t.Fatal(err)
	}
	place := slot()
	if !strings.HasPrefix(place, "false ") {
		t.Fatalf("after Begin the slot is %q: want it there, and no stream", place)
	}
	exec("INSERT INTO public.pgbeg_orders VALUES (2, 'the first one meanwhile')")
	if err := s.Begin(ctx); err != nil || slot() != place {
		t.Fatalf("the second Begin: %v, the slot %q, was %q", err, slot(), place)
	}
	s.Close()

	// Перезапуск посреди ожидания; журнал тем временем дорос до порога тревоги.
	s = open()
	exec("INSERT INTO public.pgbeg_churn SELECT string_agg(md5((g * k)::text), '') FROM generate_series(1, 400) g, generate_series(1, 300) k GROUP BY g")
	if err := s.Begin(ctx); err != nil || slot() != place {
		t.Fatalf("Begin after a restart: %v, the slot %q, was %q", err, slot(), place)
	}
	if raw, err := os.ReadFile(filepath.Join(cfg.Dir, "alerts.jsonl")); err != nil || !strings.Contains(string(raw), alert.KindSlotLag) || !strings.Contains(string(raw), "it waits for the evidence store") {
		t.Fatalf("no alert about the log held for the slot (%d bytes): %v %s", s.Slot().Retained, err, raw)
	}
	exec("INSERT INTO public.pgbeg_orders VALUES (3, 'the second one meanwhile')")
	if len(sink.bodies) != 0 || len(sink.gaps) != 0 {
		t.Fatalf("Begin put %d records and %d gaps into the spool: there are no numbers yet", len(sink.bodies), len(sink.gaps))
	}

	// Хранилище ответило: вход читает с места, занятого при первом запуске.
	if n, err := s.ReadAll(ctx); err != nil || n != 2 || len(sink.gaps) != 0 {
		t.Fatalf("read %d records (%v), gaps %v; want the two written meanwhile", n, err, sink.gaps)
	}
	for i, want := range []string{"the first one meanwhile", "the second one meanwhile"} {
		var head struct {
			XID uint32 `json:"xid"`
		}
		if err := json.Unmarshal(sink.bodies[i], &head); err != nil {
			t.Fatal(err)
		}
		rows, err := pgtap.ReadTransaction(head.XID, [][]byte{sink.bodies[i]})
		if err != nil || !strings.Contains(fmt.Sprint(rows), want) {
			t.Errorf("record %d: %v, %v; want %q", i+1, rows, err, want)
		}
	}
	s.Close()

	// Слот, который пропал, пока сборщик ждал, — потеря, и она названа.
	cfg.Dir, sink = t.TempDir(), &memSink{}
	drop()
	s = open()
	if err := s.Begin(ctx); err != nil {
		t.Fatal(err)
	}
	drop()
	exec("INSERT INTO public.pgbeg_orders VALUES (4, 'lost with the slot')")
	if _, err := s.ReadAll(ctx); err != nil || len(sink.gaps) != 1 || !strings.Contains(sink.gaps[0], "is gone from the server") {
		t.Fatalf("a slot that went away while the collector waited: %v, gaps %v", err, sink.gaps)
	}
	s.Close()

	// Хранилище отказало насовсем: слот, который завёл этот же запуск, удаляется —
	// журнал для него рос бы на диске базы, — и следующий запуск заводит его снова, без
	// ложного пропуска.
	cfg.Dir, sink = t.TempDir(), &memSink{}
	drop()
	s = open()
	if err := s.Begin(ctx); err != nil || slot() == "" {
		t.Fatalf("Begin: %v, the slot %q", err, slot())
	}
	if err := s.GiveUp(ctx); err != nil || slot() != "" {
		t.Fatalf("the store refused for good: %v, the slot %q is still there", err, slot())
	}
	if err := s.GiveUp(ctx); err != nil {
		t.Fatalf("GiveUp with nothing to give up: %v", err)
	}
	s.Close()
	s = open()
	if err := s.Begin(ctx); err != nil || slot() == "" || len(sink.bodies) != 0 {
		t.Fatalf("Begin after GiveUp: %v, the slot %q, %d records", err, slot(), len(sink.bodies))
	}
	// А у этого уже ждали: в нём изменения, и он остаётся. Как и заведённый до сборщика.
	if err := s.Begin(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.GiveUp(ctx); err != nil || slot() == "" {
		t.Fatalf("a slot the collector has waited at: %v, the slot %q", err, slot())
	}
	s.Close()
	cfg.Dir = t.TempDir()
	s = open()
	if err := s.Begin(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.GiveUp(ctx); err != nil || slot() == "" {
		t.Fatalf("a slot that was there before the collector: %v, the slot %q", err, slot())
	}
	s.Close()

	// Слот, чей журнал база уже стёрла: Begin молчит — номеров ещё нет, — а потерю
	// называет первое чтение.
	cfg.Dir, sink = t.TempDir(), &memSink{}
	lose(t, admin, "pgbeg_slot")
	s = open()
	if err := s.Begin(ctx); err != nil || len(sink.bodies) != 0 {
		t.Fatalf("Begin over a lost slot: %v, %d records", err, len(sink.bodies))
	}
	if _, err := s.ReadAll(ctx); err != nil || len(sink.gaps) != 1 || !strings.Contains(sink.gaps[0], "removed the log") {
		t.Fatalf("a slot whose log is gone: %v, gaps %v", err, sink.gaps)
	}
}

// lose — база стирает журнал, который держит слот: предел мал, журнала много.
func lose(t *testing.T, admin *pgwire.Conn, slot string) {
	t.Helper()
	exec := func(sql string) {
		t.Helper()
		if _, err := admin.Query(sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	reset := func() {
		admin.Query("ALTER SYSTEM RESET max_slot_wal_keep_size")
		admin.Query("SELECT pg_reload_conf()")
	}
	defer reset()
	exec("ALTER SYSTEM SET max_slot_wal_keep_size = '1MB'")
	exec("SELECT pg_reload_conf()")
	for end := time.Now().Add(60 * time.Second); ; {
		row, ok, err := admin.QueryRow(fmt.Sprintf("SELECT wal_status FROM pg_replication_slots WHERE slot_name = %s", pgwire.Literal(slot)))
		if err != nil || !ok {
			t.Fatalf("the slot %s: %v", slot, err)
		}
		if row[0] != nil && *row[0] == "lost" {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("the slot is still %v", *row[0])
		}
		exec("INSERT INTO public.pgbeg_churn SELECT repeat('x', 1000) FROM generate_series(1, 20000)")
		exec("SELECT pg_switch_wal()")
		exec("CHECKPOINT")
	}
}
