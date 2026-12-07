package pginput

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpserver"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// TestLiveFenceAfterACrash — P-626 на настоящем PostgreSQL. Процесс сервера
// базы, в котором идёт действие агента, убит (kill -9 — так его убивает OOM
// killer): база перезапускает все свои процессы и поднимается по журналу
// сама, pg_postmaster_start_time прежний. Номер транзакции действия в журнал
// не попал (SQL агента ещё ничего не писал), и без забора база отдавала его
// следующей транзакции — правке человека, которую сборщик брал действием
// агента по его намерению, а esundo предлагал откатить. С забором (pgundo.Fence)
// следующая транзакция получает номер больше, а транзакция действия —
// откачена. Умолчание роли агента synchronous_commit = off забору не мешает.
//
// Тест роняет базу: только на своём кластере (PGINPUT_CRASH_DSN), как
// TestLiveRestoredDatabase, и только там, где тест может убить процесс базы
// (root или её владелец):
//
//	PGINPUT_CRASH_DSN="host=/path/sock port=55460 dbname=live" go test ./internal/pginput -run TestLiveFenceAfterACrash -v
func TestLiveFenceAfterACrash(t *testing.T) {
	base := os.Getenv("PGINPUT_CRASH_DSN")
	if base == "" {
		t.Skip("PGINPUT_CRASH_DSN is not set")
	}
	ctx := context.Background()
	dial := func(dsn string) (*pgwire.Conn, error) {
		cfg, err := pgwire.ParseDSN(dsn)
		if err != nil {
			t.Fatal(err)
		}
		return pgwire.Dial(ctx, cfg)
	}
	admin, err := dial(base + " user=postgres")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { admin.Close() }()
	exec := func(sql string) {
		t.Helper()
		if _, err := admin.Query(sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	one := func(sql string) string {
		t.Helper()
		row, ok, err := admin.QueryRow(sql)
		if err != nil || !ok || row[0] == nil {
			t.Fatalf("%s: %v", sql, err)
		}
		return *row[0]
	}
	tidy := func() {
		admin.Query("ROLLBACK")
		admin.Query("DROP PUBLICATION IF EXISTS pgf_pub")
		admin.Query("DROP SCHEMA IF EXISTS pgf CASCADE")
	}
	exec("SET client_min_messages = warning")
	tidy()
	defer func() { tidy() }()
	exec("CREATE SCHEMA pgf; CREATE TABLE pgf.docs (id int PRIMARY KEY, body text); INSERT INTO pgf.docs SELECT g, 'v' FROM generate_series(1, 3) g")
	cfg := Config{DSN: base + " user=pgf_tap", Slot: "pgf_slot", Publication: "pgf_pub", Dir: t.TempDir(), MCPRoles: []string{"pgf_agent"}, Tables: []string{"pgf.docs"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	script, err := SetupSQL(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	exec(script)
	// Роль агента фиксирует без ожидания диска: забор ставит своё.
	exec("ALTER ROLE pgf_agent SET synchronous_commit = off")
	defer func() { admin.Query("ALTER ROLE pgf_agent RESET synchronous_commit") }()

	gw := newLiveGateway(t, "esmcp")
	dcfg, err := pgwire.ParseDSN(base + " user=pgf_agent application_name=esmcp/pgf-bot")
	if err != nil {
		t.Fatal(err)
	}
	s := mcpserver.New(gw.server(mcpserver.Config{Agent: "pgf-bot", Version: "test",
		Dial: func(params map[string]string) (mcpserver.DB, error) {
			c := dcfg
			c.Params = params
			return pgwire.Dial(ctx, c)
		}}), nil)
	started := one("SELECT pg_postmaster_start_time()::text")

	// Действие спит в SQL агента, ничего ещё не записав; пока спит — его
	// процесс сервера базы убит.
	done := make(chan string, 1)
	go func() {
		args, _ := json.Marshal(map[string]any{"statements": []string{"SELECT pg_sleep(30)", "UPDATE pgf.docs SET body = 'agent' WHERE id = 1"}, "reason": "crash"})
		done <- string(s.Handle([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"execute","arguments":` + string(args) + `}}`)))
	}()
	var pid int
	for wait := time.Now().Add(10 * time.Second); pid == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(wait) {
			t.Fatal("the action did not reach its sleep")
		}
		if row, ok, err := admin.QueryRow("SELECT pid::text FROM pg_stat_activity WHERE usename = 'pgf_agent' AND wait_event = 'PgSleep'"); err == nil && ok && row[0] != nil {
			pid, _ = strconv.Atoi(*row[0])
		}
	}
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		if errors.Is(err, syscall.EPERM) {
			t.Skipf("the test may not kill the database's process %d: %v", pid, err)
		}
		t.Fatal(err)
	}
	if out := <-done; !strings.Contains(out, `"isError":true`) {
		t.Fatalf("the agent was told: %s", out)
	}
	// База поднимается сама: тот же запуск, новые соединения.
	admin.Close()
	for wait := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if admin, err = dial(base + " user=postgres"); err == nil {
			if _, err = admin.Query("SELECT 1"); err == nil {
				break
			}
			admin.Close()
		}
		if time.Now().After(wait) {
			t.Fatalf("the database did not come back: %v", err)
		}
	}
	if now := one("SELECT pg_postmaster_start_time()::text"); now != started {
		t.Fatalf("the database was started again (%s, %s): not the crash of one process", started, now)
	}
	// Номер действия — из его намерения.
	var xid8 string
	data, _ := os.ReadFile(gw.path)
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		if r, err := gateway.ParseReceipt(line); err == nil && r.Step == alert.StepIntent {
			var body struct {
				XID8 string `json:"xid8"`
			}
			json.Unmarshal(r.Body, &body)
			xid8 = body.XID8
		}
	}
	if xid8 == "" {
		t.Fatalf("no intent of the action:\n%s", data)
	}
	// Правка человека — первая транзакция после подъёма.
	exec("BEGIN")
	person := one("SELECT pg_current_xact_id()::text")
	exec("UPDATE pgf.docs SET body = 'a person' WHERE id = 2")
	exec("COMMIT")
	x, _ := strconv.ParseUint(xid8, 10, 64)
	p, _ := strconv.ParseUint(person, 10, 64)
	t.Logf("the action's transaction %d, the person's after the crash %d", x, p)
	if p <= x {
		t.Fatalf("the database gave the person's transaction %d after the action's %d", p, x)
	}
	if st := one("SELECT pg_xact_status('" + xid8 + "'::xid8)::text"); st != "aborted" {
		t.Fatalf("the action's transaction %s is %s", xid8, st)
	}
	if outs := gw.outcomes(0); len(outs) != 1 || outs[0]["outcome"] != "failed" {
		t.Fatalf("outcomes %v", outs)
	}
}
