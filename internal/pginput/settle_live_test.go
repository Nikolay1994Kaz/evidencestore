package pginput

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpserver"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgundo"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// TestLiveSettle — действие без квитанции исхода на настоящем PostgreSQL
// (P-621): пока SQL агента идёт (pg_sleep), файл квитанций подменён
// каталогом — исход не записывается, как у сервера, убитого между намерением
// и исходом. Чем кончилась транзакция, база говорит по номеру из намерения
// (pg_xact_status): новый запуск сервера (Settle) пишет committed с
// rows_unknown — изменение в базе есть; следующее действие того же сервера —
// failed за транзакцию, которая откатилась. Номер, которого база ещё не
// давала, — не ошибка выяснения: система не скажет, и исход — unknown с
// причиной cannot-tell (п. 91). Транзакция, которая ещё идёт, — не «не
// скажет», а «спросить снова»: кончилась — исход (P-625). Запуск — как у
// TestLive (PGINPUT_TEST_DSN); всё своё — в схеме pgs, роли — с приставкой
// pgs_.
func TestLiveSettle(t *testing.T) {
	base := os.Getenv("PGINPUT_TEST_DSN")
	if base == "" {
		t.Skip("PGINPUT_TEST_DSN is not set")
	}
	ctx := context.Background()
	acfg, err := pgwire.ParseDSN(base + " user=postgres")
	if err != nil {
		t.Fatal(err)
	}
	admin, err := pgwire.Dial(ctx, acfg)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	exec := func(sql string) {
		t.Helper()
		if _, err := admin.Query(sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	tidy := func() {
		admin.Query("ROLLBACK")
		admin.Query("DROP PUBLICATION IF EXISTS pgs_pub")
		admin.Query("DROP SCHEMA IF EXISTS pgs CASCADE")
	}
	exec("SET client_min_messages = warning")
	tidy()
	defer tidy()
	exec("CREATE SCHEMA pgs; CREATE TABLE pgs.docs (id int PRIMARY KEY, body text); INSERT INTO pgs.docs SELECT g, 'v' FROM generate_series(1, 3) g")
	cfg := Config{DSN: base + " user=pgs_tap", Slot: "pgs_slot", Publication: "pgs_pub", Dir: t.TempDir(), MCPRoles: []string{"pgs_agent"}, Tables: []string{"pgs.docs"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	script, err := SetupSQL(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	exec(script)

	gw := newLiveGateway(t, "esmcp")
	dcfg, err := pgwire.ParseDSN(base + " user=pgs_agent application_name=esmcp/pgs-bot")
	if err != nil {
		t.Fatal(err)
	}
	newServer := func() *mcpserver.Server {
		// Без пределов строк: их счёт читает файл квитанций посреди действия, и
		// подменённый файл остановил бы действие раньше COMMIT.
		return mcpserver.New(gw.server(mcpserver.Config{Agent: "pgs-bot", Version: "test",
			Dial: func(params map[string]string) (mcpserver.DB, error) {
				c := dcfg
				c.Params = params
				return pgwire.Dial(ctx, c)
			}}), nil)
	}
	tool := func(s *mcpserver.Server, stmts ...string) (string, bool) {
		var m struct {
			Result struct {
				Content []struct{ Text string } `json:"content"`
				IsError bool                    `json:"isError"`
			} `json:"result"`
		}
		args, _ := json.Marshal(map[string]any{"statements": stmts, "reason": "settle"})
		out := s.Handle([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"execute","arguments":` + string(args) + `}}`))
		if json.Unmarshal(out, &m) != nil || len(m.Result.Content) != 1 {
			return string(out), true
		}
		return m.Result.Content[0].Text, m.Result.IsError
	}
	intents := func() int {
		data, _ := os.ReadFile(gw.path)
		n := 0
		for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
			if r, err := gateway.ParseReceipt(line); err == nil && r.Step == alert.StepIntent {
				n++
			}
		}
		return n
	}
	// lose — действие stmts, пока оно в базе, остаётся без квитанции исхода:
	// файл квитанций — каталог, пока SQL агента спит; want — его намерение по
	// счёту.
	lose := func(s *mcpserver.Server, want int, stmts ...string) {
		t.Helper()
		done := make(chan string, 1)
		go func() {
			text, _ := tool(s, stmts...)
			done <- text
		}()
		for wait := time.Now().Add(5 * time.Second); intents() < want; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(wait) {
				t.Fatal("no intent of the action")
			}
		}
		if err := os.Rename(gw.path, gw.path+".kept"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(gw.path, 0o700); err != nil {
			t.Fatal(err)
		}
		text := <-done
		if err := os.Remove(gw.path); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(gw.path+".kept", gw.path); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(text, "receipt could not be written") {
			t.Fatalf("the agent was told: %s", text)
		}
	}
	outcomeOf := func(n int) map[string]any {
		t.Helper()
		outs := gw.outcomes(0)
		if len(outs) < n {
			t.Fatalf("%d outcomes, want %d: %v", len(outs), n, outs)
		}
		return outs[n-1]
	}

	// Зафиксировано, а исход не записан: новый запуск выясняет у базы.
	s := newServer()
	lose(s, 1, "UPDATE pgs.docs SET body = 'x' WHERE id = 1", "SELECT pg_sleep(1)")
	if n, err := newServer().Core().Settle(ctx); err != nil || n != 1 {
		t.Fatalf("settled %d: %v", n, err)
	}
	if o := outcomeOf(1); o["outcome"] != "committed" || o["rows_unknown"] != true || !strings.Contains(o["settled"].(string), "PostgreSQL") {
		t.Fatalf("the settled outcome: %v", o)
	}
	row, ok, err := admin.QueryRow("SELECT body FROM pgs.docs WHERE id = 1")
	if err != nil || !ok || *row[0] != "x" {
		t.Fatalf("the change of the action is not in the table: %v %v", row, err)
	}

	// Откатилось (ошибка в SQL агента после сна), а исход не записан: того же
	// сервера следующее действие сначала выясняет его — failed.
	lose(s, 2, "UPDATE pgs.docs SET body = 'y' WHERE id = 2", "SELECT pg_sleep(1)", "SELECT 1/0")
	if text, isErr := tool(s, "UPDATE pgs.docs SET body = 'z' WHERE id = 3"); isErr {
		t.Fatalf("the next action: %s", text)
	}
	if o := outcomeOf(2); o["outcome"] != "failed" || !strings.Contains(o["error"].(string), "was rolled back: nothing changed") || o["settled"] == nil {
		t.Fatalf("the settled outcome: %v", o)
	}
	if o := outcomeOf(3); o["outcome"] != "committed" || o["rows_unknown"] != nil {
		t.Fatalf("the next action: %v", o)
	}
	row, ok, err = admin.QueryRow("SELECT string_agg(id || '=' || body, ',' ORDER BY id) FROM pgs.docs")
	if err != nil || !ok || *row[0] != "1=x,2=v,3=z" {
		t.Fatalf("the table: %v %v", row, err)
	}

	// Намерения ниже пишет ядро, как сервер перед SQL агента, — через голову
	// цепочки: выяснение берёт оборванные из её состояния (п. 91), и
	// намерение, дописанное в файл мимо головы, оно не увидело бы (P-710).
	intent := func(rc mcpserver.Receipt, subject string) {
		t.Helper()
		if err := newServer().Core().Intent(&rc, alert.StepIntent, gateway.Ref{Source: "postgres", Subject: subject}); err != nil {
			t.Fatal(err)
		}
	}

	// Намерение с номером, которого база ещё не давала, хотя запуск и линия
	// времени — её: база отвечает «in the future», и система не скажет, чем
	// кончилось действие. Исход — unknown с причиной cannot-tell, проверить
	// человеку (п. 91); Settle — без ошибки.
	row, ok, err = admin.QueryRow("SELECT (pg_snapshot_xmax(pg_current_snapshot())::text::bigint + 1000000)::text, " + pgundo.StartedSQL + ", " + pgundo.TimelineSQL)
	if err != nil || !ok || row[0] == nil || row[1] == nil || row[2] == nil {
		t.Fatalf("the database: %v %v", row, err)
	}
	future := *row[0]
	intent(mcpserver.Receipt{Action: gateway.Action{ActionID: "a-future", Time: time.Now().UTC().Format(time.RFC3339Nano), Agent: "pgs-bot",
		Tool: "execute", Outcome: mcpserver.OutcomePending}, XID: future, FullXID: future, DBStarted: *row[1], DBTimeline: *row[2]}, future)
	if n, err := newServer().Core().Settle(ctx); err != nil || n != 1 {
		t.Fatalf("settled %d: %v", n, err)
	}
	if o := outcomeOf(4); o["action_id"] != "a-future" || o["outcome"] != "unknown" || o["cause"] != mcpcore.CauseCannotTell || o["rows_unknown"] != true {
		t.Fatalf("the settled outcome: %v", o)
	}

	// Транзакция действия ещё идёт (база не заметила, что сервер пропал), и
	// ни одна позже неё не кончилась: исхода пока нет, и это ошибка
	// выяснения — спросить снова, а не «не скажет» (P-625). Кончилась — failed.
	other, err := pgwire.Dial(ctx, acfg)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := other.Query("BEGIN"); err != nil {
		t.Fatal(err)
	}
	row, ok, err = other.QueryRow("SELECT pg_current_xact_id()::xid::text, pg_current_xact_id()::text, " + pgundo.StartedSQL + ", " + pgundo.TimelineSQL)
	if err != nil || !ok || row[0] == nil || row[1] == nil || row[2] == nil || row[3] == nil {
		t.Fatalf("the open transaction: %v %v", row, err)
	}
	xid := *row[0]
	intent(mcpserver.Receipt{Action: gateway.Action{ActionID: "a-open", Time: time.Now().UTC().Format(time.RFC3339Nano), Agent: "pgs-bot",
		Tool: "execute", Outcome: mcpserver.OutcomePending}, XID: xid, FullXID: *row[1], DBStarted: *row[2], DBTimeline: *row[3]}, xid)
	if n, err := newServer().Core().Settle(ctx); err == nil || n != 0 || !strings.Contains(err.Error(), "is in progress") {
		t.Fatalf("settled %d: %v", n, err)
	}
	if _, err := other.Query("ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	if n, err := newServer().Core().Settle(ctx); err != nil || n != 1 {
		t.Fatalf("settled %d: %v", n, err)
	}
	if o := outcomeOf(5); o["action_id"] != "a-open" || o["outcome"] != "failed" {
		t.Fatalf("the settled outcome: %v", o)
	}
}
