package mcpserver

import (
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgundo"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// steps — шаги квитанций файла по порядку (intent, outcome, undo…).
func steps(t *testing.T, path string) []string {
	t.Helper()
	var out []string
	for _, r := range chain(t, path) {
		out = append(out, r.Step)
	}
	return out
}

// Забор номера транзакции (P-626) — после того, как номер выдан, и до
// намерения: своя транзакция сервера по второму соединению, с записью в
// журнал и ожиданием её на диске. Без него база после падения отдавала номер
// оборванной транзакции следующей, и намерение называло действием агента
// чужую транзакцию.
func TestFenceComesAfterTheTransactionIdAndBeforeTheIntent(t *testing.T) {
	db := &fakeDB{}
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	s := serverOn(t, db, path, nil)
	var fence string
	var stepsAtFence []string
	var logAtFence []string
	db.fence = func(sql string) ([]pgwire.Result, error) {
		fence, stepsAtFence, logAtFence = sql, steps(t, path), slices.Clone(db.log)
		return fenceAnswer("752"), nil
	}
	if text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"}`); isErr || !strings.Contains(text, `"outcome":"committed"`) {
		t.Fatalf("%v %s", isErr, text)
	}
	if db.fences != 1 || len(stepsAtFence) != 0 || !strings.Contains(logAtFence[len(logAtFence)-1], "pg_current_xact_id()::xid::text") {
		t.Fatalf("%d fences; receipts at the fence %v; the last query before it %q", db.fences, stepsAtFence, logAtFence)
	}
	for _, want := range []string{"BEGIN READ WRITE; SET LOCAL search_path = pg_catalog, pg_temp; ", "; SET LOCAL synchronous_commit = local; ",
		pgundo.FenceMark + "SELECT pg_catalog.pg_current_xact_id()::text, pg_catalog.pg_logical_emit_message(false, 'evidencestore', '')::text; COMMIT"} {
		if !strings.Contains(fence, want) {
			t.Fatalf("the fence lacks %q:\n%s", want, fence)
		}
	}
	if got := steps(t, path); !slices.Equal(got, []string{alert.StepIntent, alert.StepOutcome}) {
		t.Fatalf("receipts %v", got)
	}
	// Второе соединение держится: следующее действие — тот же забор по нему.
	fdb := s.fdb
	if text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'y' WHERE id = 1"}`); isErr || db.fences != 2 || s.fdb != fdb {
		t.Fatalf("%v %s, %d fences", isErr, text, db.fences)
	}
}

// Забор не вышел — действия нет: намерения нет, SQL агента в базу не шёл,
// транзакция откатилась, а номера нет и в исходе — исход с номером без
// намерения сборщик принял бы за вынутое из файла намерение. Второе
// соединение брошено: следующее действие откроет новое.
func TestFenceThatFailsStopsTheActionBeforeItsIntent(t *testing.T) {
	db := &fakeDB{}
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	s := serverOn(t, db, path, nil)
	db.fence = func(string) ([]pgwire.Result, error) {
		return nil, &pgwire.PgError{Severity: "ERROR", Code: "42501", Message: "permission denied for function pg_logical_emit_message"}
	}
	text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'never' WHERE id = 1"}`)
	if !isErr || !strings.Contains(text, "action a-1 failed and was rolled back: the transaction id could not be fenced") || !strings.Contains(text, "permission denied for function pg_logical_emit_message") {
		t.Fatalf("%v %s", isErr, text)
	}
	if slices.ContainsFunc(db.log, func(q string) bool { return strings.Contains(q, "never") }) || db.log[len(db.log)-1] != "ROLLBACK" {
		t.Fatalf("%q", db.log)
	}
	if got := steps(t, path); !slices.Equal(got, []string{alert.StepOutcome}) {
		t.Fatalf("receipts %v", got)
	}
	if o := outcomes(t, path)[0]; o["outcome"] != "failed" || o["xid"] != nil || o["xid8"] != nil || o["db_started"] != nil {
		t.Fatalf("the outcome: %v", o)
	}
	if s.fdb != nil || db.fences != 1 {
		t.Fatalf("the fence connection is kept after its error; %d fences", db.fences)
	}
	db.fence = nil
	if text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"}`); isErr || db.fences != 2 {
		t.Fatalf("the next action: %v %s, %d fences", isErr, text, db.fences)
	}
}

// Транзакция забора — не после транзакции действия: соединения ведут в разные
// базы, и забор ничего не стережёт. Действия нет.
func TestFenceNotAfterTheActionStopsIt(t *testing.T) {
	for _, f := range []string{"751", "700", "x"} {
		db := &fakeDB{}
		path := filepath.Join(t.TempDir(), "receipts.jsonl")
		s := serverOn(t, db, path, nil)
		db.fence = func(string) ([]pgwire.Result, error) { return fenceAnswer(f), nil }
		text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"}`)
		if !isErr || !strings.Contains(text, "the fence transaction "+f+" is not after transaction 751") {
			t.Fatalf("%s: %v %s", f, isErr, text)
		}
		if got := steps(t, path); !slices.Equal(got, []string{alert.StepOutcome}) {
			t.Fatalf("%s: receipts %v", f, got)
		}
	}
}

// Второе соединение, умершее в простое (idle_session_timeout, обрыв сети), —
// не отказ: забор идёт по новому. Умерло и новое — отказ.
func TestFenceConnectionThatDiedIsOpenedAgainOnce(t *testing.T) {
	db := &fakeDB{}
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	s := serverOn(t, db, path, nil)
	dials := 0
	s.cfg.Dial = func(map[string]string) (DB, error) { dials++; return db, nil }
	if text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"}`); isErr || dials != 2 {
		t.Fatalf("%v %s, dials %d", isErr, text, dials)
	}
	broken := 1
	db.fence = func(string) ([]pgwire.Result, error) {
		if broken > 0 {
			broken--
			return nil, io.ErrUnexpectedEOF
		}
		return fenceAnswer("9000000000000000000"), nil
	}
	if text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'y' WHERE id = 1"}`); isErr || dials != 3 || db.fences != 3 {
		t.Fatalf("%v %s, dials %d, %d fences", isErr, text, dials, db.fences)
	}
	broken = 2
	text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'z' WHERE id = 1"}`)
	if !isErr || !strings.Contains(text, "the transaction id could not be fenced") || db.fences != 5 {
		t.Fatalf("%v %s, %d fences", isErr, text, db.fences)
	}
}

// База молчит на заборе: ответа ждут ReplyTimeout, второе соединение
// закрывается, и второй попытки нет — действие не идёт.
func TestFenceThatIsNeverAnsweredStopsTheAction(t *testing.T) {
	db := newSlowDB(pgundo.FenceMark)
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	s := serverOn(t, db, path, func(c *Config) { c.ReplyTimeout = 40 * time.Millisecond })
	start := time.Now()
	text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"}`)
	if !isErr || !strings.Contains(text, "the transaction id could not be fenced") || !strings.Contains(text, "did not answer within 40ms") {
		t.Fatalf("%v %s", isErr, text)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("the call hung on the fence for %v", took)
	}
	if n := len(slices.DeleteFunc(slices.Clone(db.log), func(q string) bool { return !strings.Contains(q, pgundo.FenceMark) })); n != 1 {
		t.Fatalf("%d fences", n)
	}
	if got := steps(t, path); !slices.Equal(got, []string{alert.StepOutcome}) {
		t.Fatalf("receipts %v", got)
	}
}

// У отката — тот же забор: после номера транзакции отката и до его намерения.
// Не вышел — отката нет, и намерения тоже.
func TestUndoFencesItsTransactionBeforeItsIntent(t *testing.T) {
	db := &fakeDB{answers: undoAnswers}
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	s := serverOn(t, db, path, nil)
	s.cfg.Fetch = func(uint32) ([][]byte, error) { return [][]byte{journalLine()}, nil }
	appendReceipt(t, path, Receipt{Action: gateway.Action{ActionID: "a-1", Time: time.Now().UTC().Format(time.RFC3339Nano), Agent: "support-bot", Tool: "execute", Outcome: "committed"},
		SQL: "UPDATE accounts SET note = 'b'", XID: "751"})
	s.newID = func() string { return "u-1" }
	db.fence = func(string) ([]pgwire.Result, error) {
		return nil, &pgwire.PgError{Severity: "ERROR", Code: "53300", Message: "too many connections for role"}
	}
	out, isErr := callText(t, s, "undo_apply", `{"action_id":"a-1"}`)
	if !isErr || !strings.Contains(out, "the undo did not run: the transaction id could not be fenced") || !strings.Contains(out, "too many connections") {
		t.Fatalf("%v %s", isErr, out)
	}
	if got := steps(t, path); !slices.Equal(got, []string{alert.StepOutcome, alert.StepOutcome}) {
		t.Fatalf("receipts %v", got)
	}
	if slices.ContainsFunc(db.log, func(q string) bool { return strings.HasPrefix(q, `UPDATE "public"."accounts"`) }) {
		t.Fatalf("the undo changed rows without its fence: %q", db.log)
	}
	var stepsAtFence []string
	db.fence = func(string) ([]pgwire.Result, error) {
		stepsAtFence = steps(t, path)
		return fenceAnswer("9000000000000000000"), nil
	}
	s.newID = func() string { return "u-2" }
	if out, isErr := callText(t, s, "undo_apply", `{"action_id":"a-1"}`); isErr {
		t.Fatalf("%s", out)
	}
	if got := steps(t, path); len(stepsAtFence) != 2 || !slices.Equal(got, []string{alert.StepOutcome, alert.StepOutcome, alert.StepUndo, alert.StepOutcome}) {
		t.Fatalf("receipts at the fence %v, after %v", stepsAtFence, got)
	}
}

// closingDB — соединение, которое помнит, что его закрыли.
type closingDB struct {
	*fakeDB
	closed bool
}

func (d *closingDB) Close() error { d.closed = true; return nil }

// Второе соединение — тоже соединение сервера: пока оно открыто, сервер не
// простаивает, и Close (дверь сети по простою, паника в выяснении исхода)
// закрывает и его.
func TestCloseClosesTheFenceConnectionToo(t *testing.T) {
	db := &fakeDB{}
	s, _ := newServer(t, db)
	fdb := &closingDB{fakeDB: db}
	dials := 0
	s.cfg.Dial = func(map[string]string) (DB, error) {
		if dials++; dials == 2 {
			return fdb, nil
		}
		return db, nil
	}
	if text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"}`); isErr || s.fdb != DB(fdb) {
		t.Fatalf("%v %s", isErr, text)
	}
	s.drop()
	if s.Idle() {
		t.Fatal("the server is idle while its fence connection is open")
	}
	s.Close()
	if !s.Idle() || !fdb.closed || s.fdb != nil {
		t.Fatalf("idle %v, the fence connection closed %v", s.Idle(), fdb.closed)
	}
}
