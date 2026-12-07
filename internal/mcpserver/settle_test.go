package mcpserver

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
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

// TestCutOffActionIsLeftWhenTheDatabaseCannotTell — по номеру транзакции
// исход не выяснить: база перезапускалась с намерения (поднятая из копии,
// она могла отдать номер другой транзакции), сменила линию времени,
// транзакция ещё идёт (база не заметила обрыва) или база её не знает.
// Исхода нет, намерение — в счёте окна худшим случаем, и следующий раз сервер
// спросит снова.
func TestCutOffActionIsLeftWhenTheDatabaseCannotTell(t *testing.T) {
	for _, c := range []struct {
		name              string
		status            *string
		started, timeline string
		want              string
	}{
		{"started again", strp("committed"), "1795400000000001", fakeTimeline, "the database was started again since the action"},
		{"another timeline", strp("committed"), fakeStarted, "4", "the database writes timeline 4, and the action was on timeline 3"},
		{"in progress", strp("in progress"), fakeStarted, fakeTimeline, "its transaction 751 is in progress"},
		{"unknown", nil, fakeStarted, fakeTimeline, "its transaction 751 is unknown to the database"},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "receipts.jsonl")
			db := &fakeDB{}
			cut(t, serverOn(t, db, path, nil), db)
			db.answers = xactStatus(c.status, c.started, c.timeline)
			s := serverOn(t, db, path, nil)
			n, err := s.Core().Settle(context.Background())
			if err == nil || n != 0 || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("settled %d: %v", n, err)
			}
			if rcs := receipts(t, path); len(rcs) != 0 {
				t.Fatalf("an outcome was written: %+v", rcs)
			}
			if _, err := s.Core().Settle(context.Background()); err == nil || asked(db) != 2 {
				t.Fatalf("not asked again: %v, asked %d times", err, asked(db))
			}
		})
	}
}

// TestCutOffActionWithoutTheDatabaseStartIsLeft — в намерении нет запуска
// базы (квитанции старых версий): транзакцию по одному номеру не отличить от
// чужой — база не спрашивается, исход не пишется.
func TestCutOffActionWithoutTheDatabaseStartIsLeft(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	db := &fakeDB{answers: xactStatus(strp("committed"), fakeStarted, fakeTimeline)}
	s := serverOn(t, db, path, nil)
	if _, err := gateway.Append(path, testKey, "esmcp", gateway.Draft{Action: "a-1", Step: alert.StepIntent,
		Refs: []gateway.Ref{{Source: "postgres", Subject: "751"}},
		Body: bodyOf(Receipt{Action: gateway.Action{ActionID: "a-1", Time: time.Now().UTC().Format(time.RFC3339Nano), Agent: "support-bot", Tool: "execute", Outcome: OutcomePending}, XID: "751"})}); err != nil {
		t.Fatal(err)
	}
	n, err := s.Core().Settle(context.Background())
	if err == nil || n != 0 || !strings.Contains(err.Error(), "does not say when the database was started") || asked(db) != 0 {
		t.Fatalf("settled %d: %v, asked %d times", n, err, asked(db))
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
