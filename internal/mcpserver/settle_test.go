package mcpserver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// Запуск фальшивой базы и её линия времени — те, что она дала намерению
// (fakeDB.answer).
const (
	fakeStarted  = "1795400000000000"
	fakeTimeline = "3"
)

// cut — действие a-1 сервера s обрывается посреди SQL агента (паника — как
// сервер, убитый между намерением и исходом): агенту — ошибка JSON-RPC, в
// квитанциях — намерение без исхода.
func cut(t *testing.T, s *Server, db *fakeDB) {
	t.Helper()
	db.answers = func(sql string) ([]pgwire.Result, bool) {
		if strings.HasPrefix(sql, "UPDATE accounts") {
			panic("the server stops in the middle of the action")
		}
		return nil, false
	}
	m := ask(t, s, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"execute","arguments":{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"},`+meta+`}}`)
	if e, _ := m["error"].(map[string]any); e["code"] != float64(-32603) {
		t.Fatalf("the answer to an action cut off by a panic: %v", m)
	}
	if c := chain(t, s.cfg.ReceiptsPath); len(c) != 1 || c[0].Step != alert.StepIntent || c[0].Action != "a-1" {
		t.Fatalf("receipts: %+v", c)
	}
}

// xactStatus — база отвечает на вопрос о транзакции оборванного действия:
// статус (nil — база её не знает), запуск и линия времени.
func xactStatus(status *string, started, timeline string) func(string) ([]pgwire.Result, bool) {
	return func(sql string) ([]pgwire.Result, bool) {
		if !strings.Contains(sql, "pg_xact_status") {
			return nil, false
		}
		return []pgwire.Result{{Columns: []string{"pg_xact_status", "started", "timeline"},
			Rows: [][]*string{{status, &started, &timeline}}, Tag: "SELECT 1"}}, true
	}
}

func strp(s string) *string { return &s }

// loggedServer — сервер, как у serverOn, с журналом сервера в logs.
func loggedServer(t *testing.T, db DB, path string, logs *bytes.Buffer) *Server {
	t.Helper()
	cfg := Config{Agent: "support-bot", Version: "test", Dial: func(map[string]string) (DB, error) { return db, nil }}
	gatewayOn(&cfg, path)
	s := New(cfg, slog.New(slog.NewTextHandler(logs, nil)))
	n := 0
	s.newID = func() string { n++; return fmt.Sprintf("a-%d", n) }
	return s
}

// asked — сколько раз сервер спросил базу о транзакции оборванного действия.
func asked(db *fakeDB) int {
	n := 0
	for _, q := range db.log {
		if strings.Contains(q, "pg_xact_status") {
			n++
		}
	}
	return n
}

// TestCutOffActionGetsItsOutcomeFromTheDatabase — сервер остановился посреди
// действия: новый запуск спрашивает базу о транзакции из намерения
// (pg_xact_status) и дописывает исход (P-621). Зафиксирована — committed, а
// сколько строк, база не помнит: rows_unknown, и в счёте окна — предел
// действия, как у намерения без исхода. Откатилась — failed, ничего не
// изменилось, в счёте окна — ничего. Второй раз спрашивать нечего.
func TestCutOffActionGetsItsOutcomeFromTheDatabase(t *testing.T) {
	limits := func(c *Config) { c.RowLimit, c.WindowRows, c.Window = 20, 50, time.Hour }
	for _, c := range []struct {
		status  string
		outcome string
		rows    int // в счёте окна
	}{
		{"committed", "committed", 20},
		{"aborted", "failed", 0},
	} {
		t.Run(c.status, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "receipts.jsonl")
			db := &fakeDB{}
			cut(t, serverOn(t, db, path, limits), db)
			db.answers = xactStatus(strp(c.status), fakeStarted, fakeTimeline)
			s := serverOn(t, db, path, limits) // новый запуск
			if n, err := s.Core().Settle(context.Background()); err != nil || n != 1 {
				t.Fatalf("settled %d: %v", n, err)
			}
			// Вопрос — в своей транзакции со своими настройками: search_path
			// агента не подменит функцию (P-242).
			if q := db.log[len(db.log)-1]; !strings.HasPrefix(q, "BEGIN; SET LOCAL search_path = pg_catalog, pg_temp; ") ||
				!strings.Contains(q, "; SELECT pg_xact_status('751'::xid8)::text, ") || !strings.HasSuffix(q, "; COMMIT") {
				t.Fatalf("the question to the database: %q", q)
			}
			rcs := receipts(t, path)
			if len(rcs) != 1 || rcs[0].ActionID != "a-1" || rcs[0].Outcome != c.outcome || rcs[0].Rows != 0 || rcs[0].Cause != "" {
				t.Fatalf("receipts: %+v", rcs)
			}
			o := rcs[0]
			switch c.outcome {
			case "committed":
				if !o.RowsUnknown || o.Error != "" {
					t.Fatalf("%+v", o)
				}
			case "failed":
				if o.RowsUnknown || !strings.Contains(o.Error, "transaction 751 was rolled back: nothing changed") {
					t.Fatalf("%+v", o)
				}
			}
			if body := string(chain(t, path)[1].Body); !strings.Contains(body, `"settled":"by the status of its transaction in PostgreSQL`) {
				t.Fatalf("the outcome does not say how it was settled: %s", body)
			}
			if _, rows, _, err := s.Core().Usage(time.Now(), ""); err != nil || rows != c.rows {
				t.Fatalf("rows in the window: %d, want %d (%v)", rows, c.rows, err)
			}
			if n, err := s.Core().Settle(context.Background()); err != nil || n != 0 || asked(db) != 1 {
				t.Fatalf("settled again: %d %v, asked %d times", n, err, asked(db))
			}
		})
	}
}

// TestCutOffActionIsUnknownWhenTheDatabaseCannotTell — по номеру транзакции
// исход не выяснить ни сейчас, ни потом: база перезапускалась с намерения
// (поднятая из копии или после падения, она могла отдать номер другой
// транзакции), сменила линию времени, такого номера ещё не давала
// («in the future», 22023) или статус транзакции уже не хранит. Исход —
// unknown с причиной cannot-tell и rows_unknown (mcpcore.ErrCannotTell,
// P-631): его проверяет человек по тревоге сборщика, в счёте окна — худший
// случай, WARN в журнале сервера, а базу о нём больше не спрашивают ни
// следующие действия, ни запуск.
func TestCutOffActionIsUnknownWhenTheDatabaseCannotTell(t *testing.T) {
	for _, c := range []struct {
		name              string
		status            *string
		started, timeline string
		fail              error // ответ базы на вопрос — ошибка
		want              string
	}{
		{"started again", strp("committed"), "1795400000000001", fakeTimeline, nil, "the database was started again since the action"},
		{"another timeline", strp("committed"), fakeStarted, "4", nil, "the database writes timeline 4, and the action was on timeline 3"},
		{"too old", nil, fakeStarted, fakeTimeline, nil, "its transaction 751 is too old"},
		{"never given", nil, "", "", &pgwire.PgError{Severity: "ERROR", Code: "22023", Message: "transaction ID 751 is in the future"},
			"the database has not given the transaction id 751 yet"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var logs bytes.Buffer
			path := filepath.Join(t.TempDir(), "receipts.jsonl")
			db := &fakeDB{}
			s := loggedServer(t, db, path, &logs)
			cut(t, s, db)
			db.answers = xactStatus(c.status, c.started, c.timeline)
			if c.fail != nil {
				db.answers, db.fail = nil, map[string]error{"pg_xact_status": c.fail}
			}
			for range 2 {
				if out, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'y' WHERE id = 1"}`); isErr {
					t.Fatal(out)
				}
			}
			if asked(db) != 1 {
				t.Fatalf("asked %d times: the next action asks again about what the database cannot tell", asked(db))
			}
			if l := logs.String(); !strings.Contains(l, "the system cannot tell its outcome") || !strings.Contains(l, c.want) || strings.Contains(l, "could not be settled") {
				t.Fatalf("the server's log: %s", l)
			}
			rcs := receipts(t, path)
			if len(rcs) != 3 || rcs[0].ActionID != "a-1" || rcs[1].ActionID != "a-2" || rcs[2].ActionID != "a-3" {
				t.Fatalf("receipts: %+v", rcs)
			}
			if o := rcs[0]; o.Outcome != "unknown" || o.Cause != mcpcore.CauseCannotTell || !o.RowsUnknown || !strings.Contains(o.Error, c.want) || o.XID != "751" {
				t.Fatalf("the outcome the database cannot tell: %+v", o)
			}
			if n, err := s.Core().Settle(context.Background()); err != nil || n != 0 || asked(db) != 1 {
				t.Fatalf("settled %d: %v, asked %d times", n, err, asked(db))
			}
		})
	}
}

// TestCutOffActionInProgressIsAskedAgain — транзакция оборванного действия
// ещё идёт (база не заметила, что соединение оборвалось): исхода пока нет,
// это ошибка выяснения, и следующее действие спрашивает снова; кончилась —
// исход, и дальше не спрашивается.
func TestCutOffActionInProgressIsAskedAgain(t *testing.T) {
	var logs bytes.Buffer
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	db := &fakeDB{}
	s := loggedServer(t, db, path, &logs)
	cut(t, s, db)
	db.answers = xactStatus(strp("in progress"), fakeStarted, fakeTimeline)
	if n, err := s.Core().Settle(context.Background()); err == nil || n != 0 || !strings.Contains(err.Error(), "its transaction 751 is in progress") {
		t.Fatalf("settled %d: %v", n, err)
	}
	execute := func() {
		t.Helper()
		if out, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'y' WHERE id = 1"}`); isErr {
			t.Fatal(out)
		}
	}
	execute()
	if asked(db) != 2 || !strings.Contains(logs.String(), "could not be settled") {
		t.Fatalf("asked %d times; the server's log: %s", asked(db), logs.String())
	}
	db.answers = xactStatus(strp("aborted"), fakeStarted, fakeTimeline)
	execute()
	execute()
	if asked(db) != 3 {
		t.Fatalf("asked %d times, want 3", asked(db))
	}
	rcs := receipts(t, path)
	if len(rcs) != 4 || rcs[0].ActionID != "a-2" || rcs[1].ActionID != "a-1" || rcs[1].Outcome != "failed" || rcs[2].ActionID != "a-3" || rcs[3].ActionID != "a-4" {
		t.Fatalf("receipts: %+v", rcs)
	}
}

// TestCutOffActionWithoutWhatToAskIsUnknown — по намерению базу не спросить:
// в нём нет запуска базы (квитанции старых версий: транзакцию по одному
// номеру не отличить от чужой) или номер транзакции — не число. База не
// спрашивается, и исход не выяснится и потом: unknown с причиной cannot-tell
// (P-631), WARN, а не ошибка.
func TestCutOffActionWithoutWhatToAskIsUnknown(t *testing.T) {
	for _, c := range []struct {
		name, xid, started, want string
	}{
		{"no start of the database", "751", "", "does not say when the database was started"},
		{"not a number", "7x1", fakeStarted, "is not a number"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var logs bytes.Buffer
			path := filepath.Join(t.TempDir(), "receipts.jsonl")
			db := &fakeDB{answers: xactStatus(strp("committed"), fakeStarted, fakeTimeline)}
			s := loggedServer(t, db, path, &logs)
			if _, err := gateway.Append(path, testKey, "esmcp", gateway.Draft{Action: "a-1", Step: alert.StepIntent,
				Refs: []gateway.Ref{{Source: "postgres", Subject: c.xid}},
				Body: bodyOf(Receipt{Action: gateway.Action{ActionID: "a-1", Time: time.Now().UTC().Format(time.RFC3339Nano), Agent: "support-bot", Tool: "execute", Outcome: OutcomePending},
					XID: c.xid, DBStarted: c.started})}); err != nil {
				t.Fatal(err)
			}
			n, err := s.Core().Settle(context.Background())
			if err != nil || n != 1 || asked(db) != 0 {
				t.Fatalf("settled %d: %v, asked %d times", n, err, asked(db))
			}
			if l := logs.String(); !strings.Contains(l, "the system cannot tell its outcome") {
				t.Fatalf("the server's log: %s", l)
			}
			if rcs := receipts(t, path); len(rcs) != 1 || rcs[0].Outcome != "unknown" || rcs[0].Cause != mcpcore.CauseCannotTell || !strings.Contains(rcs[0].Error, c.want) {
				t.Fatalf("receipts: %+v", rcs)
			}
		})
	}
}

// TestSettleAsksAnUnreachableDatabaseOnce — база недоступна, а оборванных
// действий три: перед действием агента сервер пробует соединиться о первом
// и об остальных в этот раз не спрашивает — иначе каждое действие ждало бы
// срок соединения на каждое из них, под замком агента (P-629).
func TestSettleAsksAnUnreachableDatabaseOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	var dials atomic.Int32
	s := serverOn(t, &fakeDB{}, path, func(c *Config) {
		c.Dial = func(map[string]string) (DB, error) {
			dials.Add(1)
			return nil, errors.New("i/o timeout")
		}
	})
	for i := range 3 {
		id, xid := fmt.Sprintf("cut-%d", i), fmt.Sprint(900+i)
		if _, err := gateway.Append(path, testKey, "esmcp", gateway.Draft{Action: id, Step: alert.StepIntent,
			Refs: []gateway.Ref{{Source: "postgres", Subject: xid}},
			Body: bodyOf(Receipt{Action: gateway.Action{ActionID: id, Time: time.Now().UTC().Format(time.RFC3339Nano), Agent: "support-bot", Tool: "execute", Outcome: OutcomePending},
				XID: xid, FullXID: xid, DBStarted: fakeStarted, DBTimeline: fakeTimeline})}); err != nil {
			t.Fatal(err)
		}
	}
	if out, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'y' WHERE id = 1"}`); !isErr {
		t.Fatalf("an action with the database down: %s", out)
	}
	if n := dials.Load(); n != 2 {
		t.Fatalf("%d connection attempts; want 2: one for the cut-off actions, one for the action", n)
	}
}

// TestSettleTouchesOnlyItsDatabase — файл квитанций общий с сервером другой
// базы под тем же ключом: намерение ссылается на её источник, и этот сервер
// её транзакцию не спрашивает и исхода не пишет.
func TestSettleTouchesOnlyItsDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	db := &fakeDB{}
	cut(t, serverOn(t, db, path, nil), db)
	db.answers = xactStatus(strp("committed"), fakeStarted, fakeTimeline)
	s := serverOn(t, db, path, func(c *Config) { c.PGSource = "warehouse" })
	if n, err := s.Core().Settle(context.Background()); err != nil || n != 0 || asked(db) != 0 {
		t.Fatalf("settled %d: %v, asked %d times", n, err, asked(db))
	}
	if rcs := receipts(t, path); len(rcs) != 0 {
		t.Fatalf("receipts: %+v", rcs)
	}
}

// TestAPanicInAnActionIsSettledBeforeTheNextOne — паника посреди действия:
// соединение с базой закрыто (открытая транзакция откатывается вместе с ним,
// а не достаётся следующему вызову), и следующее действие сначала выясняет
// исход оборванного — раньше своего намерения (P-610, P-621).
func TestAPanicInAnActionIsSettledBeforeTheNextOne(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	db := &fakeDB{}
	s := serverOn(t, db, path, nil)
	cut(t, s, db)
	if s.db != nil {
		t.Fatal("the connection to the database is kept after the panic: its transaction would go to the next call")
	}
	db.answers = xactStatus(strp("aborted"), fakeStarted, fakeTimeline)
	if out, isErr := callText(t, s, "execute", `{"sql":"UPDATE accounts SET note = 'y' WHERE id = 1"}`); isErr {
		t.Fatal(out)
	}
	c := chain(t, path)
	if len(c) != 4 || c[1].Step != alert.StepOutcome || c[1].Action != "a-1" || c[2].Step != alert.StepIntent || c[2].Action != "a-2" ||
		c[3].Step != alert.StepOutcome || c[3].Action != "a-2" {
		t.Fatalf("receipts: %+v", c)
	}
	if rcs := receipts(t, path); rcs[0].Outcome != "failed" || rcs[1].Outcome != "committed" {
		t.Fatalf("outcomes: %+v", rcs)
	}
}

// TestActionsSettleTheCutOffAction — действие оборвано, новый запуск его не
// выяснял (человек из списка сотрудников, P-644), и агент спрашивает
// actions: список сам спрашивает базу о транзакции и показывает исход
// settled, а не pending, которого агенту велено ждать.
func TestActionsSettleTheCutOffAction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	db := &fakeDB{}
	cut(t, serverOn(t, db, path, nil), db)
	db.answers = xactStatus(strp("aborted"), fakeStarted, fakeTimeline)
	s := serverOn(t, db, path, nil) // новый запуск
	text, isErr := callText(t, s, "actions", `{}`)
	if isErr || !strings.Contains(text, `"outcome":"failed"`) || strings.Contains(text, `"pending"`) || asked(db) != 1 {
		t.Fatalf("the list: %s; asked %d times", text, asked(db))
	}
	if rcs := receipts(t, path); len(rcs) != 1 || rcs[0].ActionID != "a-1" || rcs[0].Outcome != "failed" {
		t.Fatalf("receipts: %+v", rcs)
	}
}
