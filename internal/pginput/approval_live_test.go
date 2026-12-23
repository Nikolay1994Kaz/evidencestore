package pginput

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
	"github.com/Nikolay1994Kaz/evidencestore/internal/approval/approvaltest"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpserver"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgtap"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// TestLiveApproval — одобрение человеком (DECISIONS, п. 127) на настоящем
// PostgreSQL вместе со сборщиком. Действие больше approve_over откачено —
// каскад внешнего ключа в счёте, — и пока человек думает, строки не
// заблокированы; людям — тревога с адресом запроса. С решением тот же SQL
// проходит один раз, сборщик берёт его целиком как действие агента. Запуск —
// как у TestLive (PGINPUT_TEST_DSN); всё своё — в схеме pga, роли и слот — с
// приставкой pga_.
func TestLiveApproval(t *testing.T) {
	base := os.Getenv("PGINPUT_TEST_DSN")
	if base == "" {
		t.Skip("PGINPUT_TEST_DSN is not set")
	}
	super := os.Getenv("PGINPUT_TEST_SUPERUSER")
	if super == "" {
		super = "postgres"
	}
	ctx := context.Background()
	acfg, err := pgwire.ParseDSN(base + " user=" + super)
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
	one := func(sql string) string {
		t.Helper()
		row, ok, err := admin.QueryRow(sql)
		if err != nil || !ok || row[0] == nil {
			t.Fatalf("%s: %v", sql, err)
		}
		return *row[0]
	}
	exec("SET client_min_messages = warning")
	tidy := func() {
		admin.Query("SELECT pg_terminate_backend(active_pid) FROM pg_replication_slots WHERE slot_name = 'pga_slot' AND active")
		for i := 0; i < 100; i++ {
			if row, ok, _ := admin.QueryRow("SELECT 1 FROM pg_replication_slots WHERE slot_name = 'pga_slot' AND active"); !ok || row == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		admin.Query("SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE slot_name = 'pga_slot'")
		admin.Query("DROP PUBLICATION IF EXISTS pga_pub")
		admin.Query("DROP SCHEMA IF EXISTS pga CASCADE")
	}
	tidy()
	defer tidy()
	exec("CREATE SCHEMA pga; CREATE TABLE pga.orders (id int PRIMARY KEY, note text); " +
		"CREATE TABLE pga.items (id int PRIMARY KEY, order_id int REFERENCES pga.orders ON DELETE CASCADE); " +
		"INSERT INTO pga.orders SELECT g FROM generate_series(1, 3) g; INSERT INTO pga.items SELECT g, 1 FROM generate_series(1, 5) g")

	gw := newLiveGateway(t, "esmcp")
	cfg := Config{DSN: base + " user=pga_tap", Slot: "pga_slot", Publication: "pga_pub", Dir: t.TempDir(), Receipts: liveReceipts(gw),
		MCPRoles: []string{"pga_agent"}, Roles: []string{"pga_ai"}, Tables: []string{"pga.orders", "pga.items"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	script, err := SetupSQL(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	exec(script)
	src, err := New(cfg, slog.New(slog.NewTextHandler(logTo{t}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	sink := &memSink{}
	if err := src.Open(sink.cursor, sink); err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if _, err := src.ReadAll(ctx); err != nil {
		t.Fatal(err)
	}

	dcfg, err := pgwire.ParseDSN(base + " user=pga_agent")
	if err != nil {
		t.Fatal(err)
	}
	desk := approvaltest.New(t)
	agent := mcpserver.New(gw.server(mcpserver.Config{Agent: "ivanov", Version: "test",
		Rules: func() mcpcore.Grant {
			return mcpcore.Grant{Version: "v", Rule: 1, Write: true, Limits: mcpcore.Limits{RowLimit: 100, WindowRows: 1000, Window: time.Hour, Approve: true, ApproveOver: 5}}
		},
		Approvals: &mcpcore.Approvals{Source: desk.Source(), URL: "https://approve.example.com/"},
		Dial: func(params map[string]string) (mcpserver.DB, error) {
			c := dcfg
			c.Params = params
			return pgwire.Dial(ctx, c)
		}}), nil)
	defer agent.Close()
	execute := func(approval string) (text string, isErr bool) {
		t.Helper()
		out := agent.HandleContext(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"execute","arguments":{"sql":"DELETE FROM pga.orders WHERE id = 1","reason":"отменён","approval":"`+approval+`"}}}`))
		var m struct {
			Result struct {
				Content []struct{ Text string } `json:"content"`
				IsError bool                    `json:"isError"`
			} `json:"result"`
		}
		if err := json.Unmarshal(out, &m); err != nil || len(m.Result.Content) != 1 {
			t.Fatalf("%s: %v", out, err)
		}
		return m.Result.Content[0].Text, m.Result.IsError
	}

	// Один заказ и пять его строк каскадом — шесть.
	text, isErr := execute("")
	if !isErr || !strings.Contains(text, "it would change 6 rows, and a change of more than 5 needs a person's approval") {
		t.Fatalf("%v %s", isErr, text)
	}
	id := regexp.MustCompile(`"approval": "([^"]+)"`).FindStringSubmatch(text)[1]
	if got := one("SELECT (SELECT count(*) FROM pga.orders) || ' ' || (SELECT count(*) FROM pga.items)"); got != "3 5" {
		t.Fatalf("the action that waits has changed the tables: %s", got)
	}
	// Человек думает — работа с теми же строками идёт.
	exec("SET lock_timeout = '1s'; UPDATE pga.orders SET note = 'срочно' WHERE id = 1; UPDATE pga.items SET order_id = 1; RESET lock_timeout")
	if got := one("SELECT count(*)::text FROM pg_stat_activity WHERE usename = 'pga_agent' AND state LIKE 'idle in transaction%'"); got != "0" {
		t.Fatalf("%s transactions of the server stay open while a person thinks", got)
	}

	var sum string
	for _, o := range gw.outcomes(0) {
		sum, _ = o["ask"].(map[string]any)["sum"].(string)
	}
	desk.Decide(t, id, approval.Decision{Server: "esmcp", Agent: "ivanov", Tool: "execute", Sum: sum, Rows: 6, By: "petrova"}, true, time.Now())
	text, isErr = execute(id)
	if isErr {
		t.Fatalf("the approved action: %s", text)
	}
	if got := one("SELECT (SELECT count(*) FROM pga.orders) || ' ' || (SELECT count(*) FROM pga.items)"); got != "2 0" {
		t.Fatalf("after the approved action: %s", got)
	}
	if text, isErr := execute(id); !isErr || !strings.Contains(text, "is spent") {
		t.Fatalf("the second run: %v %s", isErr, text)
	}

	// Сборщик: тревога людям — одна, с адресом запроса; одобренное действие —
	// целиком.
	var done struct{ XID string }
	json.Unmarshal([]byte(text), &done)
	xid, err := strconv.ParseUint(done.XID, 10, 32)
	if err != nil {
		t.Fatalf("not a committed action: %s", text)
	}
	index := filepath.Join(cfg.Dir, pgtap.IndexFile)
	for deadline := time.Now().Add(15 * time.Second); ; src.Wait(ctx, 100*time.Millisecond) {
		if _, err := src.ReadAll(ctx); err != nil {
			t.Fatal(err)
		}
		alerts, _ := os.ReadFile(filepath.Join(cfg.Dir, pgtap.AlertsFile))
		e, taken, err := pgtap.Lookup(index, uint32(xid))
		if err != nil {
			t.Fatal(err)
		}
		if taken && strings.Contains(string(alerts), "needs-approval") {
			if strings.Count(string(alerts), `"needs-approval"`) != 1 || !strings.Contains(string(alerts), "https://approve.example.com/#"+id) || !strings.Contains(string(alerts), "would change 6 rows") {
				t.Fatalf("the alert:\n%s", alerts)
			}
			if e.Kind != "" || e.Action == nil || e.Action.Agent != "ivanov" || e.Changes != 6 {
				t.Fatalf("the approved action in the collector: %+v %+v", e, e.Action)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the collector: action %v, alerts:\n%s", taken, alerts)
		}
	}
}
