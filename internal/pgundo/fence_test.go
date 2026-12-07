package pgundo

import (
	"errors"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// fenceOK — ответ базы на забор: его транзакция — номер f.
func fenceOK(f string) []pgwire.Result {
	lsn := "0/1000000"
	return []pgwire.Result{{Tag: "BEGIN"}, {Tag: "SET"}, {Columns: []string{"pg_current_xact_id", "pg_logical_emit_message"},
		Rows: [][]*string{{&f, &lsn}}, Tag: "SELECT 1"}, {Tag: "COMMIT"}}
}

// Забор (P-626) — одна своя транзакция по другому соединению: чтение-запись
// при любом умолчании роли, свои настройки шлюза, synchronous_commit = local
// (ждать диска, но не синхронной реплики), номер своей транзакции и запись в
// журнал — без неё фиксация шла бы без ожидания диска. Номер забора больше
// номера транзакции, которую он стережёт; иначе соединения ведут в разные
// базы, и забор ничего не стережёт.
func TestFence(t *testing.T) {
	db := &fakeDB{answer: func(string) ([]pgwire.Result, error) { return fenceOK("4294968197"), nil }}
	if err := Fence(db, []string{"SET LOCAL search_path = pg_catalog, pg_temp"}, "4294968196"); err != nil {
		t.Fatal(err)
	}
	want := "BEGIN READ WRITE; SET LOCAL search_path = pg_catalog, pg_temp; SET LOCAL synchronous_commit = local; " + FenceMark +
		"SELECT pg_catalog.pg_current_xact_id()::text, pg_catalog.pg_logical_emit_message(false, 'evidencestore', '')::text; COMMIT"
	if len(db.log) != 1 || db.log[0] != want {
		t.Fatalf("%q", db.log)
	}
	for _, tc := range []struct {
		name, xid8 string
		answer     []pgwire.Result
		err        error
		want       string
	}{
		{"the same id", "4294968197", fenceOK("4294968197"), nil, "the fence transaction 4294968197 is not after transaction 4294968197"},
		{"an older id", "4294968198", fenceOK("4294968197"), nil, "is not after transaction 4294968198"},
		{"not a number", "4294968196", fenceOK("x"), nil, "the fence transaction x is not after"},
		{"no answer", "4294968196", []pgwire.Result{{Tag: "BEGIN"}, {Tag: "COMMIT"}}, nil, "the database gave no answer"},
		{"an error of the database", "4294968196", nil, &pgwire.PgError{Severity: "ERROR", Code: "42501", Message: "permission denied for function pg_logical_emit_message"}, "permission denied"},
		{"the action's id is not a number", "", fenceOK("1"), nil, `the transaction id "" is not a number`},
	} {
		db := &fakeDB{answer: func(string) ([]pgwire.Result, error) { return tc.answer, tc.err }}
		err := Fence(db, nil, tc.xid8)
		if !errors.Is(err, ErrFence) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}
