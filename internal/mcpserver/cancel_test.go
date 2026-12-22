package mcpserver

// Отмена вызова клиентом (HandleContext, п. 68): запрос агента отменяется в
// базе, транзакция откатывается, ответа нет; COMMIT, уже посланный, отказ не
// останавливает.

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// hookDB — база, которая зовёт hook на своём запросе, подходящем под on, до
// ответа на него.
type hookDB struct {
	*fakeDB
	on   func(sql string) bool
	hook func()
}

func (d *hookDB) Query(sql string) ([]pgwire.Result, error) {
	if d.on(sql) {
		d.hook()
	}
	return d.fakeDB.Query(sql)
}

// toolCall — вызов инструмента современной ревизии.
func toolCall(name, args string) []byte {
	return []byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"` + name + `","arguments":` + args + `,` + meta + `}}`)
}

// within — ответ HandleContext, пришедший не позже чем через 5 с.
func within(t *testing.T, done <-chan []byte) []byte {
	t.Helper()
	select {
	case out := <-done:
		return out
	case <-time.After(5 * time.Second):
		t.Fatal("the cancelled call did not stop")
		return nil
	}
}

// Отказ клиента посреди SQL агента: запрос отменяется в базе, соединение
// закрывается (просьба об отмене не догонит следующий запрос), действие
// откатывается. Ответа нет; в квитанции исхода — cancelled и как клиент
// отказался; тревоги нет. Таймаут здесь долгий: остановить может только отказ.
func TestCancelStopsTheAgentsStatement(t *testing.T) {
	db := newSlowDB("pg_sleep")
	db.in = make(chan struct{}, 1)
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	s := serverOn(t, db, path, func(c *Config) { c.StatementTimeout = time.Hour })
	ctx, cancel := context.WithCancelCause(context.Background())
	done := make(chan []byte, 1)
	go func() {
		done <- s.HandleContext(ctx, toolCall("execute", `{"sql":"UPDATE accounts SET note = pg_sleep(3600)::text","reason":"slow"}`))
	}()
	<-db.in
	cancel(errors.New("the client closed the connection"))
	if out := within(t, done); out != nil {
		t.Fatalf("a cancelled call was answered: %s", out)
	}
	if cancels, closes := db.counts(); cancels != 1 || closes != 1 {
		t.Fatalf("cancels %d, closes %d", cancels, closes)
	}
	sleep := slices.IndexFunc(db.log, func(q string) bool { return strings.Contains(q, "pg_sleep") })
	if sleep < 0 || slices.Contains(db.log[sleep:], "COMMIT") || slices.Contains(db.log[sleep:], "ROLLBACK") {
		t.Fatalf("%q", db.log)
	}
	rc := receipts(t, path)
	if len(rc) != 1 || rc[0].Outcome != "failed" || rc[0].Cause != CauseCancelled ||
		rc[0].Error != "the call was cancelled: the client closed the connection" {
		t.Fatalf("receipt %+v", rc)
	}
	if o := outcomes(t, path)[0]; o["timeout"] != nil || o["alerted"] != nil {
		t.Fatalf("the outcome carries an alert: %v", o)
	}
	if n := len(chain(t, path)); n != 2 {
		t.Fatalf("%d receipts: the intent and the outcome are expected", n)
	}
	// Сервер жив: следующее действие — по новому соединению.
	if text, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"}`); isErr {
		t.Fatal(text)
	}
}

// Чтение отменяется так же — и без таймаута сервера вовсе.
func TestCancelStopsAQuery(t *testing.T) {
	db := newSlowDB("pg_sleep")
	db.in = make(chan struct{}, 1)
	s := serverOn(t, db, filepath.Join(t.TempDir(), "receipts.jsonl"), nil)
	ctx, cancel := context.WithCancelCause(context.Background())
	done := make(chan []byte, 1)
	go func() { done <- s.HandleContext(ctx, toolCall("query", `{"sql":"SELECT pg_sleep(3600)"}`)) }()
	<-db.in
	cancel(errors.New("gone"))
	if out := within(t, done); out != nil {
		t.Fatalf("a cancelled call was answered: %s", out)
	}
	if cancels, closes := db.counts(); cancels != 1 || closes != 1 {
		t.Fatalf("cancels %d, closes %d", cancels, closes)
	}
	if text, isErr := callText(t, s, "query", `{"sql":"SELECT id FROM accounts"}`); isErr {
		t.Fatal(text)
	}
}

// База, которая замерла, на отмену не отвечает: соединение закрывается через
// cancelGrace, вызов не висит.
func TestCancelWhenTheDatabaseIgnoresIt(t *testing.T) {
	db := newSlowDB("pg_sleep")
	db.deaf, db.in = true, make(chan struct{}, 1)
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	s := serverOn(t, db, path, nil)
	s.cancelGrace = 40 * time.Millisecond
	ctx, cancel := context.WithCancelCause(context.Background())
	done := make(chan []byte, 1)
	go func() {
		done <- s.HandleContext(ctx, toolCall("execute", `{"sql":"UPDATE accounts SET note = pg_sleep(3600)::text"}`))
	}()
	<-db.in
	start := time.Now()
	cancel(errors.New("gone"))
	if out := within(t, done); out != nil {
		t.Fatalf("a cancelled call was answered: %s", out)
	}
	if took := time.Since(start); took < 40*time.Millisecond {
		t.Fatalf("the connection was closed %v after the cancel, before the grace of 40ms", took)
	}
	if cancels, closes := db.counts(); cancels != 1 || closes < 1 {
		t.Fatalf("cancels %d, closes %d", cancels, closes)
	}
	if rc := receipts(t, path); len(rc) != 1 || rc[0].Cause != CauseCancelled {
		t.Fatalf("receipt %+v", rc)
	}
}

// Отказ пришёл, когда SQL агента уже исполнен, а COMMIT ещё не послан:
// действие не фиксируется — ROLLBACK, исход cancelled.
func TestCancelBeforeCommitRollsBack(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	fake := &fakeDB{}
	// Счёт строк после SQL агента — последний запрос перед COMMIT.
	db := &hookDB{fakeDB: fake, on: func(sql string) bool { return sql == "SELECT "+xactRows },
		hook: func() { cancel(errors.New("gone")) }}
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	s := serverOn(t, db, path, func(c *Config) { c.RowLimit = 1000 })
	if out := s.HandleContext(ctx, toolCall("execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"}`)); out != nil {
		t.Fatalf("a cancelled call was answered: %s", out)
	}
	if slices.Contains(fake.log, "COMMIT") || fake.log[len(fake.log)-1] != "ROLLBACK" {
		t.Fatalf("%q", fake.log)
	}
	if rc := receipts(t, path); len(rc) != 1 || rc[0].Outcome != "failed" || rc[0].Cause != CauseCancelled {
		t.Fatalf("receipt %+v", rc)
	}
}

// Отказ на COMMIT ничего не меняет: COMMIT идёт до конца, исход —
// committed, и ответ — как обычно: зафиксированное надо назвать.
func TestCancelDuringCommitGoesThrough(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	fake := &fakeDB{}
	db := &hookDB{fakeDB: fake, on: func(sql string) bool { return sql == "COMMIT" }, hook: func() { cancel(errors.New("gone")) }}
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	s := serverOn(t, db, path, nil)
	out := s.HandleContext(ctx, toolCall("execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"}`))
	var m struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if json.Unmarshal(out, &m) != nil || m.Result.IsError || len(m.Result.Content) != 1 || !strings.Contains(m.Result.Content[0].Text, `"outcome":"committed"`) {
		t.Fatalf("%s", out)
	}
	if rc := receipts(t, path); len(rc) != 1 || rc[0].Outcome != "committed" {
		t.Fatalf("receipt %+v", rc)
	}
}

// Отказ, пока действие ждёт замка агента (его держит другой сеанс): действия
// нет — ни запроса в базу, ни квитанции.
func TestCancelWhileWaitingForTheActionLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	unlock, err := serverOn(t, &fakeDB{}, path, nil).actionLock()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	fake := &fakeDB{}
	s := serverOn(t, fake, path, nil)
	ctx, cancel := context.WithCancelCause(context.Background())
	done := make(chan []byte, 1)
	go func() {
		done <- s.HandleContext(ctx, toolCall("execute", `{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"}`))
	}()
	time.Sleep(100 * time.Millisecond) // вызов ждёт замка
	cancel(errors.New("gone"))
	if out := within(t, done); out != nil {
		t.Fatalf("a cancelled call was answered: %s", out)
	}
	if len(fake.log) != 0 || len(chain(t, path)) != 0 {
		t.Fatalf("the cancelled action went on: %q", fake.log)
	}
}

// Вызов, от которого клиент отказался до начала, не идёт в базу вовсе. Не
// вызов (tools/list) отвечается как обычно; Handle — без отмены, как по stdio.
func TestCancelledBeforeTheCallStarts(t *testing.T) {
	dials := 0
	cfg := Config{Agent: "support-bot", Version: "test", Dial: func(map[string]string) (DB, error) { dials++; return &fakeDB{}, nil }}
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	gatewayOn(&cfg, path)
	s := New(cfg, nil)
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(errors.New("gone"))
	for _, c := range [][2]string{{"query", `{"sql":"SELECT id FROM accounts"}`}, {"execute", `{"sql":"UPDATE accounts SET note = 'x'"}`}, {"actions", `{}`}} {
		if out := s.HandleContext(ctx, toolCall(c[0], c[1])); out != nil {
			t.Fatalf("%s: a cancelled call was answered: %s", c[0], out)
		}
	}
	if dials != 0 || len(chain(t, path)) != 0 {
		t.Fatalf("dials %d, receipts %d", dials, len(chain(t, path)))
	}
	if out := s.HandleContext(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{`+meta+`}}`)); out == nil {
		t.Fatal("tools/list was not answered")
	}
	if text, isErr := callText(t, s, "query", `{"sql":"SELECT id FROM accounts"}`); isErr {
		t.Fatal(text)
	}
}

// Отказ пришёл, когда транзакция уже открыта, а SQL агента ещё не ушёл: он и
// не уходит в базу — ROLLBACK, исход cancelled (намерение уже записано).
func TestCancelBeforeTheStatementsRollsBack(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	fake := &fakeDB{}
	db := &hookDB{fakeDB: fake, on: func(sql string) bool { return strings.Contains(sql, "pg_current_xact_id()::xid::text") },
		hook: func() { cancel(errors.New("gone")) }}
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	s := serverOn(t, db, path, nil)
	if out := s.HandleContext(ctx, toolCall("execute", `{"sql":"UPDATE accounts SET note = 'never' WHERE id = 1"}`)); out != nil {
		t.Fatalf("a cancelled call was answered: %s", out)
	}
	if slices.ContainsFunc(fake.log, func(q string) bool { return strings.Contains(q, "never") }) || fake.log[len(fake.log)-1] != "ROLLBACK" {
		t.Fatalf("%q", fake.log)
	}
	if rc := receipts(t, path); len(rc) != 1 || rc[0].Cause != CauseCancelled || len(chain(t, path)) != 2 {
		t.Fatalf("receipt %+v", rc)
	}
}

// Замок взят, а клиент уже отказался: действия нет — ни запроса в базу, ни
// квитанции (как у отказа, пока вызов ждал замка).
func TestCancelAfterTheLockIsTaken(t *testing.T) {
	fake := &fakeDB{}
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	s := serverOn(t, fake, path, nil)
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(errors.New("gone"))
	s.ctx = ctx // вызов идёт: так его видит execute
	if _, err := s.execute([]string{"UPDATE accounts SET note = 'x'"}, "", ""); !errors.Is(err, errCancelled) {
		t.Fatal(err)
	}
	if len(fake.log) != 0 || len(chain(t, path)) != 0 {
		t.Fatalf("the cancelled action went on: %q", fake.log)
	}
}

// Откат: клиент отказался, пока шла сверка, — откат не применяется: ни его
// изменений, ни квитанций. Начатый откат (Apply) идёт до конца.
func TestCancelBeforeAnUndoIsApplied(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	ctx, cancel := context.WithCancelCause(context.Background())
	fake := &fakeDB{answers: undoAnswers}
	armed := false
	db := &hookDB{fakeDB: fake, on: func(sql string) bool { return armed && strings.Contains(sql, "pg_attribute") },
		hook: func() { cancel(errors.New("gone")) }}
	s := serverOn(t, db, path, nil)
	s.cfg.Fetch = func(uint32) ([][]byte, error) { return [][]byte{journalLine()}, nil }
	if out, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'b'"}`); isErr {
		t.Fatal(out)
	}
	before, armed := len(chain(t, path)), true
	if out := s.HandleContext(ctx, toolCall("undo_apply", `{"action_id":"a-1"}`)); out != nil {
		t.Fatalf("a cancelled undo was answered: %s", out)
	}
	if slices.ContainsFunc(fake.log, func(q string) bool { return strings.HasPrefix(q, `UPDATE "public"."accounts"`) }) || len(chain(t, path)) != before {
		t.Fatalf("the cancelled undo went on: %q", fake.log)
	}
}
