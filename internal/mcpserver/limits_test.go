package mcpserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// slowDB — база, в которой запрос со словом slow висит, пока его не отменят
// (Cancel) или не закроют соединение (Close).
type slowDB struct {
	fakeDB
	slow      string
	cancelErr error
	// deaf — просьба об отмене уходит, а запрос не возвращается: база замерла,
	// не закрыв соединений. exact — висит только запрос, равный slow целиком
	// (COMMIT есть и в тексте проверки роли).
	deaf, exact bool
	// in — сюда сообщается, что медленный запрос пришёл и висит (nil — не
	// сообщать).
	in chan struct{}

	mu               sync.Mutex
	cancels, closes  int
	cancelled, close chan struct{}
}

func newSlowDB(slow string) *slowDB {
	return &slowDB{slow: slow, cancelled: make(chan struct{}), close: make(chan struct{})}
}

func (d *slowDB) Query(sql string) ([]pgwire.Result, error) {
	if !strings.Contains(sql, d.slow) || d.exact && sql != d.slow {
		return d.fakeDB.Query(sql)
	}
	d.log = append(d.log, sql)
	return d.hang()
}

// hang ждёт отмены или закрытия соединения.
func (d *slowDB) hang() ([]pgwire.Result, error) {
	d.mu.Lock()
	cancelled, closed := d.cancelled, d.close
	d.mu.Unlock()
	if d.in != nil {
		d.in <- struct{}{}
	}
	select {
	case <-cancelled:
		return nil, &pgwire.PgError{Severity: "ERROR", Code: "57014", Message: "canceling statement due to user request"}
	case <-closed:
		return nil, io.ErrUnexpectedEOF
	case <-time.After(10 * time.Second):
		return nil, errors.New("the test never stopped the slow query")
	}
}

// Pipeline: пачка, где есть медленная команда, висит так же.
func (d *slowDB) Pipeline(sqls []string, keep []pgwire.Keep) ([]pgwire.Result, error) {
	if !slices.ContainsFunc(sqls, func(sql string) bool { return strings.Contains(sql, d.slow) }) {
		return d.fakeDB.Pipeline(sqls, keep)
	}
	d.log = append(d.log, sqls...)
	return d.hang()
}

func (d *slowDB) Cancel() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cancels++
	if d.cancelErr != nil {
		return d.cancelErr
	}
	if d.deaf {
		return nil
	}
	close(d.cancelled)
	d.cancelled = make(chan struct{})
	return nil
}

func (d *slowDB) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closes++
	close(d.close)
	d.close = make(chan struct{})
	return nil
}

func (d *slowDB) counts() (cancels, closes int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cancels, d.closes
}

// serverOn — сервер над базой db с файлом квитанций path (общим для
// «сеансов»): каждый вызов — новый сеанс агента.
func serverOn(t *testing.T, db DB, path string, mod func(*Config)) *Server {
	t.Helper()
	cfg := Config{Agent: "support-bot", Version: "test", Dial: func(map[string]string) (DB, error) { return db, nil }}
	gatewayOn(&cfg, path)
	if mod != nil {
		mod(&cfg)
	}
	s := New(cfg, nil)
	n := 0
	s.newID = func() string { n++; return fmt.Sprintf("a-%d", n) }
	return s
}

// Запрос агента идёт дольше предела: он отменяется на сервере базы,
// соединение закрывается, действие откатывается. В квитанции — причина, в
// журнале базы — отметка для тревоги. Таймер — у сервера, а не в сессии базы:
// SET в запросе агента его не снимает.
func TestStatementTimeoutCancelsAndDropsTheConnection(t *testing.T) {
	db := newSlowDB("pg_sleep")
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	s := serverOn(t, db, path, func(c *Config) { c.StatementTimeout = 30 * time.Millisecond })
	start := time.Now()
	// SET агенту не дают, но set_config — обычный SELECT: таймаут базы он
	// себе снимет. Таймер сервера ему недоступен.
	text, isErr := callText(t, s, "execute", `{"statements":["SELECT set_config('statement_timeout', '0', true)","UPDATE accounts SET note = pg_sleep(3600)::text"],"reason":"slow"}`)
	if !isErr || !strings.Contains(text, "action a-1 failed and was rolled back") || !strings.Contains(text, "ran longer than 30ms and was cancelled") {
		t.Fatalf("%v %s", isErr, text)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("the timeout took %v", took)
	}
	if cancels, closes := db.counts(); cancels != 1 || closes != 1 {
		t.Fatalf("cancels %d, closes %d", cancels, closes)
	}
	// После зависшей пачки в закрытое соединение ничего не шло: ни ROLLBACK,
	// ни COMMIT, ни что-то ещё. Тревога — по квитанции исхода.
	sleep := slices.IndexFunc(db.log, func(q string) bool { return strings.Contains(q, "pg_sleep") })
	if sleep < 0 || slices.Contains(db.log[sleep:], "ROLLBACK") || slices.Contains(db.log[sleep:], "COMMIT") {
		t.Fatalf("%q", db.log)
	}
	rc := receipts(t, path)
	if len(rc) != 1 || rc[0].Outcome != "failed" || rc[0].Cause != CauseTimeout || !strings.Contains(rc[0].Error, "cancelled") {
		t.Fatalf("receipt %+v", rc)
	}
	if o := outcomes(t, path); o[0]["timeout"] != "30ms" {
		t.Fatalf("the outcome lacks what the alert says: %v", o[0])
	}
	// Сервер жив: следующее действие идёт по новому соединению.
	if text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"}`); isErr {
		t.Fatal(text)
	}
	// Чтение — под тем же таймером.
	text, isErr = callText(t, s, "query", `{"sql":"SELECT pg_sleep(3600)"}`)
	if !isErr || !strings.Contains(text, "was cancelled") || db.log[len(db.log)-1] == "ROLLBACK" {
		t.Fatalf("%v %s %q", isErr, text, db.log[len(db.log)-3:])
	}
}

// Отмена не дошла до базы: соединение закрывается, и сервер агента не висит.
func TestStatementTimeoutWhenTheCancelFails(t *testing.T) {
	db := newSlowDB("pg_sleep")
	db.cancelErr = errors.New("connection refused")
	s := serverOn(t, db, filepath.Join(t.TempDir(), "receipts.jsonl"), func(c *Config) { c.StatementTimeout = 30 * time.Millisecond })
	text, isErr := callText(t, s, "execute", `{"sql":"SELECT pg_sleep(3600)"}`)
	if !isErr || !strings.Contains(text, "was cancelled") {
		t.Fatalf("%v %s", isErr, text)
	}
	if cancels, closes := db.counts(); cancels != 1 || closes < 1 {
		t.Fatalf("cancels %d, closes %d", cancels, closes)
	}
}

// База замерла, не закрыв соединений (P-394): просьбу об отмене она принимает
// — новое соединение открывает ядро, — а на запрос не отвечает. После отмены
// сервер ждёт ответа ещё немного и закрывает соединение сам: раньше вызов
// висел, пока обрыв не заметит TCP.
func TestStatementTimeoutWhenTheDatabaseIsFrozen(t *testing.T) {
	db := newSlowDB("pg_sleep")
	db.deaf = true
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	s := serverOn(t, db, path, func(c *Config) { c.StatementTimeout = 30 * time.Millisecond })
	s.cancelGrace = 40 * time.Millisecond
	start := time.Now()
	text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = pg_sleep(3600)::text"}`)
	if !isErr || !strings.Contains(text, "ran longer than 30ms and was cancelled") {
		t.Fatalf("%v %s", isErr, text)
	}
	if took := time.Since(start); took < 70*time.Millisecond || took > 3*time.Second {
		t.Fatalf("the call returned after %v: the cancel was sent at 30ms and the connection is closed 40ms later", took)
	}
	if cancels, closes := db.counts(); cancels != 1 || closes < 1 {
		t.Fatalf("cancels %d, closes %d", cancels, closes)
	}
	if rc := receipts(t, path); len(rc) != 1 || rc[0].Outcome != "failed" || rc[0].Cause != CauseTimeout {
		t.Fatalf("receipt %+v", rc)
	}
}

// База не отвечает на COMMIT (P-394): замерла, не закрыв соединения, или ждёт
// синхронную реплику, которой нет. Таймер запроса агента COMMIT не стерёг, и
// вызов висел, пока обрыв не заметит TCP (на стенде — 268 с). Теперь ответа
// ждут ReplyTimeout, соединение закрывается, а исход — «неизвестно», как при
// обрыве: зафиксирует ли база, отсюда не узнать.
func TestCommitThatIsNeverAnsweredIsUnknown(t *testing.T) {
	db := newSlowDB("COMMIT")
	db.exact = true
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	s := serverOn(t, db, path, func(c *Config) { c.StatementTimeout, c.ReplyTimeout = time.Minute, 40*time.Millisecond })
	start := time.Now()
	text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"}`)
	if !isErr || !strings.Contains(text, "the database did not answer the COMMIT within 40ms: the action may have been committed (transaction 751)") ||
		!strings.Contains(text, "Do not repeat it") || strings.Contains(text, "rolled back") {
		t.Fatalf("%v %s", isErr, text)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("the call hung on COMMIT for %v", took)
	}
	if cancels, closes := db.counts(); cancels != 0 || closes < 1 {
		t.Fatalf("cancels %d, closes %d: the connection is closed, and a COMMIT is not cancelled", cancels, closes)
	}
	if rc := receipts(t, path); len(rc) != 1 || rc[0].Outcome != "unknown" || rc[0].Cause != CauseUnknown {
		t.Fatalf("receipt %+v", rc)
	}
	// Людям — та же тревога, что при обрыве на COMMIT.
	if o := outcomes(t, path); o[0]["cause"] != CauseUnknown || o[0]["xid"] != "751" {
		t.Fatalf("no alert about the COMMIT that was not answered: %v", o[0])
	}
	// В закрытое соединение после COMMIT не шло ничего, а следующий вызов идёт
	// по новому.
	if db.log[len(db.log)-1] != "COMMIT" {
		t.Fatalf("%q", db.log[len(db.log)-3:])
	}
	db.slow = "pg_sleep"
	if text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'y' WHERE id = 1"}`); isErr || !strings.Contains(text, `"outcome":"committed"`) {
		t.Fatalf("the next action: %v %s", isErr, text)
	}
}

// База молчит на другом своём запросе сервера — номере транзакции: до SQL
// агента дело не дошло, намерения нет, действие не шло. Соединение закрыто,
// транзакция откатится вместе с ним.
func TestOwnQueryThatIsNeverAnsweredFailsTheAction(t *testing.T) {
	db := newSlowDB("pg_current_xact_id")
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	s := serverOn(t, db, path, func(c *Config) { c.ReplyTimeout = 40 * time.Millisecond })
	start := time.Now()
	text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"}`)
	if !isErr || !strings.Contains(text, "action a-1 failed and was rolled back") || !strings.Contains(text, "the database did not answer within 40ms") {
		t.Fatalf("%v %s", isErr, text)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("the call hung for %v", took)
	}
	if _, closes := db.counts(); closes < 1 {
		t.Fatalf("closes %d", closes)
	}
	if slices.ContainsFunc(db.log, func(q string) bool { return strings.Contains(q, "UPDATE accounts") }) || db.log[len(db.log)-1] == "ROLLBACK" {
		t.Fatalf("the agent's SQL or a ROLLBACK went into the closed connection: %q", db.log)
	}
	if rc := receipts(t, path); len(rc) != 1 || rc[0].Outcome != "failed" || rc[0].XID != "" {
		t.Fatalf("receipt %+v", rc)
	}
}

// База приняла вход и замолчала на проверке роли: «недоступна», а не вечное
// ожидание первого же вызова.
func TestRoleCheckThatIsNeverAnswered(t *testing.T) {
	db := newSlowDB(RoleCheck)
	s := serverOn(t, db, filepath.Join(t.TempDir(), "receipts.jsonl"), func(c *Config) { c.ReplyTimeout = 40 * time.Millisecond })
	start := time.Now()
	text, isErr := callText(t, s, "query", `{"sql":"SELECT 1"}`)
	if !isErr || !strings.Contains(text, "the database is unreachable: the database did not answer within 40ms") {
		t.Fatalf("%v %s", isErr, text)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("the call hung for %v", took)
	}
	if _, closes := db.counts(); closes != 1 {
		t.Fatalf("closes %d", closes)
	}
}

// Роль сервера стала не своей, пока он работал (функция SECURITY DEFINER,
// которую по умолчанию может звать PUBLIC): отказ — каждому вызову, и чтению
// тоже, но не молча (P-522). В журнал сервера — строка, когда отказ начался
// или сменил причину и когда кончился, а не на каждый вызов; в квитанции
// исхода — причина role, и у чтения тоже; тревога людям — на первый отказ и
// потом не чаще раза в минуту. В счёт частоты такие отказы не идут: в базу они
// не ходили. Проверка при запуске (CheckRole) в журнал не пишет: отказ при
// запуске esmcp говорит сам.
func TestRoleRefusalIsLoggedAndAlerted(t *testing.T) {
	str := func(v string) *string { return &v }
	const definer = "esmcp_bot can call public.add_supplier(text,text), a SECURITY DEFINER function of postgres"
	rights := str(definer) // nil — роль своя
	db := &fakeDB{answers: undoAnswers, roleCheck: func(string) ([]pgwire.Result, error) {
		return []pgwire.Result{{Tag: "BEGIN"}, {Tag: "SET"}, {Columns: []string{"a", "b", "c", "d", "e"},
			Rows: [][]*string{{str("esmcp_bot"), str("false"), nil, rights, str("140000")}}, Tag: "SELECT 1"}, {Tag: "COMMIT"}}, nil
	}}
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	now := time.Now()
	appendReceipt(t, path, Receipt{Action: gateway.Action{ActionID: "a-1", Time: now.Add(-2 * time.Minute).UTC().Format(time.RFC3339Nano), Agent: "support-bot", Tool: "execute", Outcome: "committed"},
		SQL: "UPDATE accounts SET note = 'b'", XID: "751"})
	s := serverOn(t, db, path, func(c *Config) { c.ActionsPerMinute = 2 })
	s.cfg.Fetch = func(uint32) ([][]byte, error) { return [][]byte{journalLine()}, nil }
	n := 0
	s.newID = func() string { n++; return fmt.Sprintf("r-%d", n) }
	s.now = func() time.Time { return now }
	var journal bytes.Buffer
	s.log = slog.New(slog.NewTextHandler(&journal, nil))
	lines := func(what string) int { return strings.Count(journal.String(), what) }
	const refused, back = "the role of the MCP server is not its own: every call", "the role of the MCP server is its own again"
	// last — квитанция исхода последнего вызова; alerted — сколько их с тревогой.
	last := func() map[string]any { o := outcomes(t, path); return o[len(o)-1] }
	alerted := func() (n int) {
		for _, o := range outcomes(t, path) {
			if o["cause"] == CauseRole && o["alerted"] == true {
				n++
			}
		}
		return n
	}

	if err := s.CheckRole(); !errors.Is(err, ErrSharedRole) || journal.Len() != 0 {
		t.Fatalf("at start: %v, journal %q", err, journal.String())
	}
	text, isErr := callText(t, s, "query", `{"sql":"SELECT 1"}`)
	o := last()
	if !isErr || !strings.Contains(text, definer) || len(db.log) != 0 {
		t.Fatalf("query: %v %s; queries %q", isErr, text, db.log)
	}
	if o["tool"] != "query" || o["sql"] != "SELECT 1" || o["outcome"] != "failed" || o["cause"] != CauseRole || o["alerted"] != true ||
		!strings.Contains(o["error"].(string), definer) {
		t.Fatalf("the receipt of the refused read: %v", o)
	}
	if lines(refused) != 1 || !strings.Contains(journal.String(), "level=WARN") || !strings.Contains(journal.String(), "add_supplier") {
		t.Fatalf("journal %q", journal.String())
	}
	text, isErr = callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1","reason":"r"}`)
	if o := last(); !isErr || !strings.Contains(text, "action r-2 did not run: the role of the MCP server is not its own") ||
		o["tool"] != "execute" || o["cause"] != CauseRole || o["alerted"] != nil {
		t.Fatalf("execute: %v %s; receipt %v", isErr, text, o)
	}
	for _, tool := range []string{"undo_preview", "undo_apply"} {
		text, isErr = callText(t, s, tool, `{"action_id":"a-1"}`)
		if o := last(); !isErr || !strings.Contains(text, definer) || o["tool"] != tool || o["undoes"] != "a-1" || o["cause"] != CauseRole {
			t.Fatalf("%s: %v %s; receipt %v", tool, isErr, text, o)
		}
	}
	for i := 0; i < 2; i++ { // агент в цикле: отказы есть, новых тревог и строк в журнале нет
		now = now.Add(time.Second)
		if _, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1","reason":"r"}`); !isErr {
			t.Fatal("an action went with a role that is not its own")
		}
	}
	if len(db.log) != 0 || alerted() != 1 || lines(refused) != 1 {
		t.Fatalf("queries %q, %d alerts, journal %q", db.log, alerted(), journal.String())
	}
	// Права убрали: следующий вызов идёт без перезапуска, и в журнале — что
	// роль снова своя. Четыре отказанных действия за минуту при пределе 2 в
	// счёт не пошли.
	rights = nil
	if text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1","reason":"r"}`); isErr {
		t.Fatalf("after the rights were revoked: %s", text)
	}
	if lines(back) != 1 || !strings.Contains(journal.String(), "level=INFO") {
		t.Fatalf("journal %q", journal.String())
	}
	// Новая причина — новая строка в журнале; тревога — не раньше, чем через
	// минуту после прежней.
	rights = str("esmcp_bot is a member of dba")
	s.Close()
	if _, isErr := callText(t, s, "query", `{"sql":"SELECT 1"}`); !isErr || lines(refused) != 2 || alerted() != 1 {
		t.Fatalf("another reason: %v, journal %q, %d alerts", isErr, journal.String(), alerted())
	}
	now = now.Add(time.Minute)
	if _, isErr := callText(t, s, "query", `{"sql":"SELECT 1"}`); !isErr || alerted() != 2 || lines(refused) != 2 {
		t.Fatalf("a minute later: %d alerts, journal %q", alerted(), journal.String())
	}
	// Длинный SQL отказа в квитанции — его SHA-256: агент в цикле не дописывает
	// в файл квитанций свой текст на каждый отказ.
	long := "SELECT '" + strings.Repeat("x", 5000) + "'"
	if _, isErr := callText(t, s, "query", `{"sql":"`+long+`"}`); !isErr {
		t.Fatal("a long read went")
	}
	if o := last(); o["sql"] != "" || o["sql_sha256"] == nil || alerted() != 2 {
		t.Fatalf("the receipt of a long refused read: %d alerts, %v", alerted(), o["sql_sha256"])
	}
}

// То же у отката (P-394): его запросы идут под тем же пределом ожидания, а
// COMMIT, на который база не ответила, — исход «неизвестно», как при обрыве.
func TestCommitOfAnUndoThatIsNeverAnsweredIsUnknown(t *testing.T) {
	db := newSlowDB("COMMIT")
	db.exact = true
	db.answers = undoAnswers
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	s := serverOn(t, db, path, func(c *Config) { c.ReplyTimeout = 40 * time.Millisecond })
	s.cfg.Fetch = func(uint32) ([][]byte, error) { return [][]byte{journalLine()}, nil }
	appendReceipt(t, path, Receipt{Action: gateway.Action{ActionID: "a-1", Time: time.Now().UTC().Format(time.RFC3339Nano), Agent: "support-bot", Tool: "execute", Outcome: "committed"},
		SQL: "UPDATE accounts SET note = 'b'", XID: "751"})
	s.newID = func() string { return "u-1" }
	start := time.Now()
	out, isErr := callText(t, s, "undo_apply", `{"action_id":"a-1"}`)
	if !isErr || !strings.Contains(out, "the undo may have been committed") || !strings.Contains(out, "Do not repeat it") {
		t.Fatalf("%v %s", isErr, out)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("the undo hung on COMMIT for %v", took)
	}
	got := receipts(t, path)
	if last := got[len(got)-1]; last.Tool != "undo_apply" || last.Outcome != "unknown" || !strings.Contains(last.Error, "did not answer within 40ms") {
		t.Fatalf("receipt %+v", last)
	}
	if _, closes := db.counts(); closes < 1 || db.log[len(db.log)-1] != "COMMIT" {
		t.Fatalf("closes %d, the last query %q", closes, db.log[len(db.log)-1])
	}
	// Сверка, на которую база не ответила: откат не шёл, а соединение брошено
	// — следующий вызов откроет новое, а не пойдёт в закрытое.
	db.slow, db.exact = "SELECT w.step", false
	if out, isErr := callText(t, s, "undo_preview", `{"action_id":"a-1"}`); !isErr || !strings.Contains(out, "did not answer within 40ms") {
		t.Fatalf("%v %s", isErr, out)
	}
	if s.db != nil {
		t.Fatal("the server keeps the connection that the timeout closed")
	}
	db.slow = "pg_sleep"
	if out, isErr := callText(t, s, "undo_preview", `{"action_id":"a-1"}`); isErr {
		t.Fatalf("the preview after the timeout: %s", out)
	}
}

// Предел ожидания быстрым запросам не мешает и без настройки не действует.
func TestReplyTimeoutLeavesAnsweredQueriesAlone(t *testing.T) {
	for _, limit := range []time.Duration{0, time.Minute} {
		db := newSlowDB("pg_sleep")
		path := filepath.Join(t.TempDir(), "receipts.jsonl")
		s := serverOn(t, db, path, func(c *Config) { c.ReplyTimeout = limit })
		if text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"}`); isErr || !strings.Contains(text, `"outcome":"committed"`) {
			t.Fatalf("reply timeout %v: %v %s", limit, isErr, text)
		}
		if cancels, closes := db.counts(); cancels != 0 || closes != 0 {
			t.Fatalf("reply timeout %v: cancels %d, closes %d", limit, cancels, closes)
		}
	}
}

// Быстрому запросу таймер не мешает, а lock_timeout ставится в начале
// транзакции — раньше номера транзакции и SQL агента.
func TestTimeoutsLeaveFastActionsAlone(t *testing.T) {
	db := newSlowDB("pg_sleep")
	s := serverOn(t, db, filepath.Join(t.TempDir(), "receipts.jsonl"), func(c *Config) {
		c.StatementTimeout, c.LockTimeout = time.Minute, 5*time.Second
	})
	text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"}`)
	if isErr || !strings.Contains(text, `"outcome":"committed"`) {
		t.Fatalf("%v %s", isErr, text)
	}
	if db.log[1] != "BEGIN" || !strings.HasSuffix(db.log[2], "; SET LOCAL statement_timeout = 65000; SET LOCAL lock_timeout = 5000") ||
		!strings.Contains(db.log[3], "pg_current_xact_id") || db.log[len(db.log)-1] != "COMMIT" {
		t.Fatalf("%q", db.log)
	}
	if cancels, closes := db.counts(); cancels != 0 || closes != 0 {
		t.Fatalf("cancels %d, closes %d", cancels, closes)
	}
	raw, _ := json.Marshal(ask(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`))
	if !strings.Contains(string(raw), "runs longer than 1m0s is cancelled") {
		t.Fatalf("the tool description does not name the timeout: %s", raw)
	}
}

// Предел действий в минуту считается по файлу квитанций, общему для сеансов:
// новый сеанс агента счёт не обнуляет. Отказ — раньше, чем действие пойдёт в
// базу; тревога — на первый отказ, а не на каждый; отказы в счёт не идут.
func TestActionsPerMinuteAcrossSessions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	limit := func(c *Config) { c.ActionsPerMinute = 3 }
	clock := func(s *Server) *Server { s.now = func() time.Time { return now }; return s }
	exec := func(s *Server) (string, bool) {
		return callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1","reason":"loop"}`)
	}
	db := &fakeDB{}
	first := clock(serverOn(t, db, path, limit))
	for i := 0; i < 2; i++ {
		if text, isErr := exec(first); isErr {
			t.Fatal(text)
		}
		now = now.Add(time.Second)
	}
	// Чужой агент пишет в тот же файл: его действия — не в счёт.
	other := clock(serverOn(t, &fakeDB{}, path, func(c *Config) { c.Agent = "other-bot"; c.ActionsPerMinute = 3 }))
	for i := 0; i < 5; i++ {
		exec(other)
	}
	// Новый сеанс того же агента.
	second := clock(serverOn(t, db, path, limit))
	if text, isErr := exec(second); isErr {
		t.Fatal(text)
	}
	// alerted — отказы за частоту, о которых ушла тревога людям: сборщик
	// поднимает её по квитанции исхода с alerted (pginput, receipts.go).
	alerted := func() (n int) {
		for _, o := range outcomes(t, path) {
			if o["agent"] == "support-bot" && o["cause"] == CauseRate && o["alerted"] == true {
				n++
			}
		}
		return n
	}
	before := len(db.log)
	text, isErr := exec(second)
	if !isErr || !strings.Contains(text, "was refused: 3 actions in the last minute, and the limit is 3") || !strings.Contains(text, "do not retry in a loop") {
		t.Fatalf("the fourth action in a minute: %v %s", isErr, text)
	}
	// В базу не ушло ничего; в квитанции исхода — тревога и её подробности.
	o := outcomes(t, path)
	if last := o[len(o)-1]; len(db.log) != before || alerted() != 1 || last["actions"] != float64(3) || last["limit"] != float64(3) {
		t.Fatalf("%q %v", db.log[before:], last)
	}
	for i := 0; i < 5; i++ { // агент в цикле: отказы есть, новых тревог нет
		now = now.Add(time.Second)
		if _, isErr := exec(second); !isErr {
			t.Fatal("a looping agent got through")
		}
	}
	if len(db.log) != before || alerted() != 1 {
		t.Fatalf("each refusal raised an alert: %d alerts, %q", alerted(), db.log[before:])
	}
	// И новый сеанс в ту же минуту тревогу не повторяет: когда она была, видно
	// по квитанциям. Минута с неё прошла, а агент всё в цикле — тревога снова.
	third := clock(serverOn(t, db, path, limit))
	if _, isErr := exec(third); !isErr || alerted() != 1 {
		t.Fatalf("a new session raised the alert again: %d alerts", alerted())
	}
	now = now.Add(56 * time.Second) // с первой тревоги — 62 с; действия первой минуты уже не в счёт
	for i := 0; i < 3; i++ {
		if text, isErr := exec(third); isErr {
			t.Fatalf("the window moved on, but action %d is refused: %s", i+1, text)
		}
		now = now.Add(time.Second)
	}
	if _, isErr := exec(third); !isErr || alerted() != 2 {
		t.Fatalf("a minute after the alert the agent loops again, and nobody is told: %d alerts", alerted())
	}
	// Счёт минуты — от последней тревоги, а не от первой.
	now = now.Add(time.Second)
	if _, isErr := exec(third); !isErr || alerted() != 2 {
		t.Fatalf("an alert a second after the previous one: %d alerts", alerted())
	}
	if _, isErr := exec(clock(serverOn(t, db, path, limit))); !isErr || alerted() != 2 {
		t.Fatalf("an alert a second after the previous one, from a new session: %d alerts", alerted())
	}
	var refused int
	for _, rc := range receipts(t, path) {
		if rc.Agent == "support-bot" && rc.Outcome == "refused" && rc.Cause == CauseRate {
			refused++
		}
	}
	if refused != 10 {
		t.Fatalf("%d refusals in the receipts, expected every one of 10", refused)
	}
	// Минута прошла: отказы в счёт не шли, действие проходит.
	now = now.Add(61 * time.Second)
	if text, isErr := exec(second); isErr {
		t.Fatalf("after a minute: %s", text)
	}
}

// Предел строк за окно: каждое действие мало, вместе — больше, чем можно.
// Агент, который дробит изменение на части, упирается в него.
func TestWindowRowsStopsAnAgentThatSplitsItsChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	stat := "400"
	db := &fakeDB{answers: func(sql string) ([]pgwire.Result, bool) {
		if strings.Contains(sql, "pg_stat_get_xact_tuples") && !strings.Contains(sql, "pg_current_xact_id") {
			return []pgwire.Result{{Columns: []string{"sum"}, Rows: [][]*string{{&stat}}, Tag: "SELECT 1"}}, true
		}
		return nil, false
	}}
	session := func() *Server {
		s := serverOn(t, db, path, func(c *Config) { c.RowLimit, c.WindowRows, c.Window = 500, 1000, 10*time.Minute })
		s.now = func() time.Time { return now }
		return s
	}
	exec := func(s *Server) (string, bool) {
		return callText(t, s, "execute", `{"sql":"UPDATE accounts SET balance = 0 WHERE id % 5 = 0","reason":"part of a big change"}`)
	}
	for i := 0; i < 2; i++ { // каждое — в новом сеансе
		if text, isErr := exec(session()); isErr {
			t.Fatal(text)
		}
		now = now.Add(time.Minute)
	}
	s := session()
	text, isErr := exec(s)
	if !isErr || !strings.Contains(text, "was refused and rolled back, nothing changed") ||
		!strings.Contains(text, "with its 400 rows the agent would have changed 1200 rows in the last 10m0s, and the limit is 1000") {
		t.Fatalf("%v %s", isErr, text)
	}
	o := outcomes(t, path)
	if n := len(db.log); db.log[n-1] != "ROLLBACK" || o[2]["cause"] != CauseWindowRows || o[2]["window_rows"] != float64(800) ||
		o[2]["rows"] != float64(400) || o[2]["window"] != "10m0s" || o[2]["limit"] != float64(1000) {
		t.Fatalf("%q %v", db.log[n-3:], o[2])
	}
	if rc := receipts(t, path); rc[2].Outcome != "refused" || rc[2].Cause != CauseWindowRows || rc[2].Rows != 400 {
		t.Fatalf("receipt %+v", rc[2])
	}
	// Действие поменьше в остаток окна влезает.
	stat = "200"
	if text, isErr := exec(s); isErr {
		t.Fatal(text)
	}
	// Окно ушло: первые действия старше десяти минут.
	stat = "400"
	now = now.Add(9 * time.Minute)
	if text, isErr := exec(session()); isErr {
		t.Fatalf("after the window: %s", text)
	}
	raw, _ := json.Marshal(ask(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`))
	if !strings.Contains(string(raw), "at most 1000 rows in 10m0s") {
		t.Fatalf("the tool description does not name the window limit: %s", raw)
	}
}

// Файл квитанций большой и старый: читается только хвост, покрывающий окно,
// потом — только дописанное. Обрывок последней строки и замена файла счёт не
// ломают.
func TestLedgerReadsOnlyWhatTheWindowNeeds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	var buf bytes.Buffer
	signer, _ := gateway.NewSigner(testKey, "esmcp", nil)
	line := func(at time.Time, agent, outcome, cause string, rows int) {
		buf.Write(signedLine(t, signer, Receipt{Action: gateway.Action{ActionID: "x", Time: at.Format(time.RFC3339Nano), Agent: agent, Tool: "execute", Outcome: outcome, Cause: cause, Rows: rows},
			SQL: strings.Repeat("update t set v = 1; ", 20)}))
	}
	for i := 0; i < 3000; i++ { // больше мегабайта старых квитанций
		line(now.Add(-48*time.Hour).Add(time.Duration(i)*time.Second), "support-bot", "committed", "", 1000)
	}
	line(now.Add(-9*time.Minute), "support-bot", "committed", "", 70)
	line(now.Add(-8*time.Minute), "support-bot", "failed", "", 50)         // не зафиксировано: строк нет
	line(now.Add(-30*time.Second), "support-bot", "refused", CauseRate, 0) // отказ за частоту — не действие
	line(now.Add(-20*time.Second), "other-bot", "committed", "", 500)
	line(now.Add(-10*time.Second), "support-bot", "committed", "", 30)
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	s := serverOn(t, &fakeDB{}, path, func(c *Config) { c.ActionsPerMinute, c.WindowRows, c.Window = 10, 1000, 10*time.Minute })
	actions, rows, _, err := s.usage(now, "")
	if err != nil || actions != 1 || rows != 100 {
		t.Fatalf("usage: %d actions, %d rows, %v", actions, rows, err)
	}
	if len(s.ledger.items) != 3 {
		t.Fatalf("the ledger keeps %d items", len(s.ledger.items))
	}
	// Другой сеанс дописал квитанцию и не дописал следующую.
	buf.Reset()
	line(now, "support-bot", "committed", "", 5)
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	f.Write(buf.Bytes())
	f.WriteString(`{"action_id":"torn","time":"` + now.Format(time.RFC3339Nano) + `","agent":"support-bot","tool":"exe`)
	f.Close()
	if actions, rows, _, _ := s.usage(now, ""); actions != 2 || rows != 105 {
		t.Fatalf("after an append: %d actions, %d rows", actions, rows)
	}
	// Файл переписали коротким (copytruncate): в нём всё новое, а счёт до
	// ротации остаётся в окне (R2-9 второго захода).
	buf.Reset()
	signer, _ = gateway.NewSigner(testKey, "esmcp", nil)
	line(now, "support-bot", "committed", "", 7)
	os.WriteFile(path, buf.Bytes(), 0o600)
	if actions, rows, _, _ := s.usage(now.Add(time.Second), ""); actions != 3 || rows != 112 {
		t.Fatalf("after the file was replaced: %d actions, %d rows", actions, rows)
	}
}

// Файл квитанций не прочитать: предел частоты не проверить — действие не
// идёт в базу.
func TestRateLimitDoesNotFailOpen(t *testing.T) {
	dir := t.TempDir()
	db := &fakeDB{}
	s := serverOn(t, db, filepath.Join(dir, "receipts.jsonl"), func(c *Config) { c.ActionsPerMinute = 3 })
	s.cfg.ReceiptsPath = dir // каталог вместо файла: чтение не удастся
	text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x'"}`)
	if !isErr || !strings.Contains(text, "cannot be checked") || len(db.log) != 0 {
		t.Fatalf("%v %s %q", isErr, text, db.log)
	}
}

// Квитанция другого сеанса, застигнутая недописанной, входит в счёт, когда её
// допишут. До исправления P-244 чтение продолжалось с конца файла, и остаток
// строки не разбирался: квитанция пропадала из счёта сеанса насовсем, а
// предел за окно пропускал действие сверх себя.
func TestLedgerCountsAReceiptCaughtMidWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	stat := "40"
	db := &fakeDB{answers: func(sql string) ([]pgwire.Result, bool) {
		if strings.Contains(sql, "pg_stat_get_xact_tuples") && !strings.Contains(sql, "pg_current_xact_id") {
			return []pgwire.Result{{Columns: []string{"sum"}, Rows: [][]*string{{&stat}}, Tag: "SELECT 1"}}, true
		}
		return nil, false
	}}
	b := serverOn(t, db, path, func(c *Config) { c.WindowRows, c.Window = 50, 10*time.Minute })
	b.now = func() time.Time { return now }
	if _, rows, _, err := b.usage(now, ""); err != nil || rows != 0 {
		t.Fatal(rows, err)
	}
	// Другой сеанс этого агента дописывает квитанцию о действии в 40 строк;
	// этот читает, когда в файле лишь её начало.
	signer, _ := gateway.NewSigner(testKey, "esmcp", nil)
	line := signedLine(t, signer, Receipt{Action: gateway.Action{ActionID: "a-x", Time: now.Add(-time.Second).Format(time.RFC3339Nano), Agent: "support-bot", Tool: "execute", Outcome: "committed", Rows: 40},
		SQL: "UPDATE accounts SET note = 'x' WHERE id <= 40", XID: "900"})
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Write(line[:len(line)/2])
	if _, rows, _, err := b.usage(now, ""); err != nil || rows != 0 {
		t.Fatalf("half a receipt counted: %d rows, %v", rows, err)
	}
	f.Write(line[len(line)/2:])
	if _, rows, _, err := b.usage(now, ""); err != nil || rows != 40 {
		t.Fatalf("the receipt completed after a read: %d rows counted, want 40 (%v)", rows, err)
	}
	// И предел за окно держит: ещё 40 строк при пределе 50 — отказ.
	if text, isErr := callText(t, b, "execute", `{"sql":"UPDATE accounts SET note = 'y' WHERE id > 40"}`); !isErr || !strings.Contains(text, "would have changed 80 rows") {
		t.Fatalf("%v %s", isErr, text)
	}
}

// Писатель файла квитанций без ключа дописывает копии прежних строк
// (намерения и исхода): действие одно, и в счёте пределов оно одно — иначе
// копиями он держал бы агента под отказом.
func TestLedgerCountsACopyOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	s := serverOn(t, &fakeDB{}, path, func(c *Config) { c.ActionsPerMinute, c.WindowRows, c.Window = 3, 1000, 10*time.Minute })
	if _, err := s.execute([]string{"UPDATE accounts SET note = 'x' WHERE id = 1"}, "one"); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	for range 5 {
		f.Write(data)
	}
	f.Close()
	actions, _, _, err := s.usage(time.Now(), "")
	if err != nil || actions != 1 {
		t.Fatalf("copies of one action: %d actions, %v", actions, err)
	}
	for i := 0; i < 2; i++ {
		if _, err := s.execute([]string{"UPDATE accounts SET note = 'x' WHERE id = 1"}, ""); err != nil {
			t.Fatalf("action %d of 3 a minute refused after copies of the first: %v", i+2, err)
		}
	}
}

// Замок действий агента — файл в каталоге квитанций, а его пишет и тот, у
// кого ключа нет. Ссылка на месте файла — отказ, а не замок на чужом файле.
// Файл подменили, пока сеанс ждал замка: отпущенный прежний файл сеанс не
// берёт, пока другой держит новый, — иначе они шли бы разом мимо счёта
// пределов (P-382).
func TestActionLockFollowsTheFileAtItsPath(t *testing.T) {
	old := lockWait
	lockWait = 5 * time.Second
	t.Cleanup(func() { lockWait = old })
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	first := serverOn(t, &fakeDB{}, path, nil)
	unlock, err := first.actionLock()
	if err != nil {
		t.Fatal(err)
	}
	locks, _ := filepath.Glob(path + ".*.lock")
	if len(locks) != 1 {
		t.Fatalf("lock files %v", locks)
	}
	lock := locks[0]
	unlock()

	// Ссылка на месте файла замка.
	elsewhere := filepath.Join(t.TempDir(), "elsewhere.lock")
	os.Remove(lock)
	if err := os.Symlink(elsewhere, lock); err != nil {
		t.Fatal(err)
	}
	if _, err := first.actionLock(); err == nil || !strings.Contains(err.Error(), "could not be opened") {
		t.Fatalf("a link in place of the lock: %v", err)
	}
	if _, err := os.Lstat(elsewhere); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the lock followed the link: %v", err)
	}
	os.Remove(lock)

	// Подмена файла, пока второй сеанс ждёт.
	if unlock, err = first.actionLock(); err != nil {
		t.Fatal(err)
	}
	waiting := serverOn(t, &fakeDB{}, path, nil)
	got := make(chan func(), 1)
	go func() {
		u, err := waiting.actionLock()
		if err != nil {
			t.Error(err)
			u = func() {}
		}
		got <- u
	}()
	time.Sleep(100 * time.Millisecond) // второй открыл прежний файл и ждёт
	if err := os.WriteFile(lock+".new", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(lock+".new", lock); err != nil {
		t.Fatal(err)
	}
	third := serverOn(t, &fakeDB{}, path, nil)
	unlockThird, err := third.actionLock() // новый файл свободен
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	select {
	case u := <-got:
		u()
		t.Fatal("the waiting session took the lock of the replaced file while another one held the new file")
	case <-time.After(300 * time.Millisecond):
	}
	unlockThird()
	select {
	case u := <-got:
		u()
	case <-time.After(2 * time.Second):
		t.Fatal("the waiting session did not take the lock once it was free")
	}
}

// Новый сеанс после ротации, когда новый файл уже начат другим сеансом:
// файл по пути не покрывает окна, и начало окна — в повёрнутом рядом
// (P-376). Своя квитанция сеанса — в счёт сразу, даже если её вынули из
// файла раньше, чем сеанс её прочёл (copytruncate со сжатием копии).
// Файл обрезан и дорос за место сеанса — читается с начала.
func TestLimitsAcrossRotation(t *testing.T) {
	sql := []string{"UPDATE accounts SET note = 'x' WHERE id = 1"}
	limit := func(n int) func(*Config) { return func(c *Config) { c.ActionsPerMinute = n } }
	refused := func(t *testing.T, s *Server, n int) {
		t.Helper()
		if _, err := s.execute(sql, ""); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("%d actions in the last minute", n)) {
			t.Fatalf("want a refusal at %d actions: %v", n, err)
		}
	}
	t.Run("a new session after the file was started again", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "receipts.jsonl")
		a := serverOn(t, &fakeDB{}, path, limit(3))
		for i := 0; i < 2; i++ {
			if _, err := a.execute(sql, ""); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Rename(path, path+".1"); err != nil {
			t.Fatal(err)
		}
		if _, err := serverOn(t, &fakeDB{}, path, limit(3)).execute(sql, ""); err != nil {
			t.Fatal(err) // третье — уже в новом файле
		}
		refused(t, serverOn(t, &fakeDB{}, path, limit(3)), 3)
	})
	t.Run("own receipts gone before they were read", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "receipts.jsonl")
		a := serverOn(t, &fakeDB{}, path, limit(2))
		for i := 0; i < 2; i++ {
			if _, err := a.execute(sql, ""); err != nil {
				t.Fatal(err)
			}
			if err := os.Truncate(path, 0); err != nil { // копия ушла в .1.gz
				t.Fatal(err)
			}
		}
		refused(t, a, 2)
	})
	t.Run("cut and grown past the place", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "receipts.jsonl")
		a := serverOn(t, &fakeDB{}, path, limit(5))
		for i := 0; i < 2; i++ {
			if _, err := a.execute(sql, ""); err != nil {
				t.Fatal(err)
			}
		}
		data, _ := os.ReadFile(path)
		os.WriteFile(path+".1", data, 0o600)
		if err := os.Truncate(path, 0); err != nil { // copytruncate
			t.Fatal(err)
		}
		b := serverOn(t, &fakeDB{}, path, limit(5))
		b.newID = func() func() string { n := 0; return func() string { n++; return fmt.Sprint("b-", n) } }()
		for i := 0; i < 3; i++ {
			if _, err := b.execute(sql, ""); err != nil {
				t.Fatal(err)
			}
		}
		refused(t, a, 5)
	})
}
