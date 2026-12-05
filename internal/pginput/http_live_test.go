package pginput

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpserver"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgtap"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// TestLiveMCPOverHTTPS — сетевой режим esmcp (DECISIONS, п. 67) на настоящем
// PostgreSQL вместе со сборщиком: два агента ходят к шлюзу по HTTPS со своими
// токенами, их действия сборщик берёт целиком по намерениям, и чьё действие —
// говорит токен, а не клиент; отказ по пределу строк — тревога людям; без
// токена до базы не доходит ничего. Запуск — как у TestLive (PGINPUT_TEST_DSN);
// всё своё тест держит в схеме pgh, роли и слот — с приставкой pgh_.
func TestLiveMCPOverHTTPS(t *testing.T) {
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
		admin.Query("SELECT pg_terminate_backend(active_pid) FROM pg_replication_slots WHERE slot_name = 'pgh_slot' AND active")
		for i := 0; i < 100; i++ {
			if row, ok, _ := admin.QueryRow("SELECT 1 FROM pg_replication_slots WHERE slot_name = 'pgh_slot' AND active"); !ok || row == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		admin.Query("SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE slot_name = 'pgh_slot'")
		admin.Query("DROP PUBLICATION IF EXISTS pgh_pub")
		admin.Query("DROP SCHEMA IF EXISTS pgh CASCADE")
	}
	tidy()
	defer tidy()
	exec("CREATE SCHEMA pgh; CREATE TABLE pgh.docs (id int PRIMARY KEY, body text); INSERT INTO pgh.docs SELECT g, 'doc ' || g FROM generate_series(1, 5) g")

	gw := newLiveGateway(t, "esmcp")
	cfg := Config{DSN: base + " user=pgh_tap", Slot: "pgh_slot", Publication: "pgh_pub", Dir: t.TempDir(), Receipts: liveReceipts(gw),
		MCPRoles: []string{"pgh_agent"}, Roles: []string{"pgh_ai"}, Tables: []string{"pgh.docs"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	script, err := SetupSQL(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	exec(script)
	sink := &memSink{}
	src, err := New(cfg, slog.New(slog.NewTextHandler(logTo{t}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := src.Open(sink.cursor, sink); err != nil {
		t.Fatal(err)
	}
	defer func() { src.Close() }()
	read := func() {
		t.Helper()
		if _, err := src.ReadAll(ctx); err != nil {
			t.Fatal(err)
		}
	}
	read() // слот заведён: журнал копится с этого места

	// Шлюз в сетевом режиме: агенты — по токенам, у каждого свой сервер с
	// пределом в 2 строки на действие и своим соединением с базой.
	dcfg, err := pgwire.ParseDSN(base + " user=pgh_agent")
	if err != nil {
		t.Fatal(err)
	}
	tokens := map[string]string{"aigerim-claude": "token-of-aigerim", "dana-codex": "token-of-dana"}
	var agents []mcpserver.HTTPAgent
	for name, tok := range tokens {
		agents = append(agents, mcpserver.HTTPAgent{Name: name, Token: sha256.Sum256([]byte(tok))})
	}
	h := mcpserver.NewHTTP(mcpserver.HTTPConfig{Agents: agents, IdleClose: time.Minute, Server: func(agent string) *mcpserver.Server {
		return mcpserver.New(gw.server(mcpserver.Config{Agent: agent, RowLimit: 2, Version: "test", AppName: "esmcp/" + agent,
			Dial: func(params map[string]string) (mcpserver.DB, error) {
				c := dcfg
				c.AppName, c.Params = "esmcp/"+agent, params
				return pgwire.Dial(ctx, c)
			}}), nil)
	}})
	defer h.Close()
	ts := httptest.NewTLSServer(h)
	defer ts.Close()
	client := ts.Client()
	// call — tools/call ревизии 2026-07-28 по HTTPS, как его шлёт клиент.
	call := func(token, tool, args string) (text string, isErr bool, status int) {
		t.Helper()
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + args +
			`,"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"aigerim-claude","version":"1"}}}}`
		req, _ := http.NewRequest(http.MethodPost, ts.URL+mcpserver.MCPPath, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("MCP-Protocol-Version", "2026-07-28")
		req.Header.Set("Mcp-Method", "tools/call")
		req.Header.Set("Mcp-Name", tool)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		var m struct {
			Result struct {
				Content []struct{ Text string } `json:"content"`
				IsError bool                    `json:"isError"`
			} `json:"result"`
		}
		if json.Unmarshal(data, &m) != nil || len(m.Result.Content) != 1 {
			return string(data), true, resp.StatusCode
		}
		return m.Result.Content[0].Text, m.Result.IsError, resp.StatusCode
	}
	docs := func() string { return one("SELECT string_agg(id || '=' || body, ',' ORDER BY id) FROM pgh.docs") }
	xidOf := func(text string) uint32 {
		t.Helper()
		var out struct{ XID, Outcome string }
		json.Unmarshal([]byte(text), &out)
		x, err := strconv.ParseUint(out.XID, 10, 32)
		if err != nil || out.Outcome != "committed" {
			t.Fatalf("not a committed action: %s", text)
		}
		return uint32(x)
	}

	// Без токена и с чужим — 401, и до базы не доходит ничего.
	for _, tok := range []string{"", "token-of-nobody"} {
		if text, _, status := call(tok, "execute", `{"sql":"UPDATE pgh.docs SET body = 'x' WHERE id = 4"}`); status != http.StatusUnauthorized {
			t.Fatalf("token %q: %d %s", tok, status, text)
		}
	}
	if docs() != "1=doc 1,2=doc 2,3=doc 3,4=doc 4,5=doc 5" {
		t.Fatalf("a call without a token changed the table: %s", docs())
	}

	// Два агента — каждый своим токеном. Клиент Даны называет себя
	// aigerim-claude (clientInfo): чьё действие, решает токен.
	textA, isErr, status := call("token-of-aigerim", "execute", `{"sql":"UPDATE pgh.docs SET body = 'by aigerim' WHERE id = 1","reason":"fix doc 1"}`)
	if isErr || status != http.StatusOK {
		t.Fatalf("aigerim: %d %s", status, textA)
	}
	textD, isErr, status := call("token-of-dana", "execute", `{"sql":"UPDATE pgh.docs SET body = 'by dana' WHERE id = 2","reason":"fix doc 2"}`)
	if isErr || status != http.StatusOK {
		t.Fatalf("dana: %d %s", status, textD)
	}
	xa, xd := xidOf(textA), xidOf(textD)
	if got := one("SELECT xmin::text FROM pgh.docs WHERE id = 1"); got != strconv.FormatUint(uint64(xa), 10) {
		t.Fatalf("the receipt names transaction %d, the row was written by %s", xa, got)
	}
	// Чтение тоже идёт: строки — агенту.
	if text, isErr, _ := call("token-of-dana", "query", `{"sql":"SELECT id, body FROM pgh.docs WHERE id <= 2 ORDER BY id"}`); isErr ||
		text != `{"columns":["id","body"],"rows":[["1","by aigerim"],["2","by dana"]]}` {
		t.Fatalf("query: %v %s", isErr, text)
	}
	// Отказ по пределу строк — до фиксации, через сеть так же.
	before := docs()
	if text, isErr, status := call("token-of-aigerim", "execute", `{"sql":"UPDATE pgh.docs SET body = 'all'","reason":"everything"}`); !isErr || status != http.StatusOK ||
		!strings.Contains(text, "would change 5 rows") {
		t.Fatalf("over the row limit: %d %v %s", status, isErr, text)
	}
	if docs() != before {
		t.Fatalf("a refused action changed the table: %s", docs())
	}

	// Сборщик: оба действия — целиком, по намерениям шлюза, с именем агента
	// из токена; отказ — тревога людям с именем агента.
	index := filepath.Join(cfg.Dir, pgtap.IndexFile)
	deadline := time.Now().Add(15 * time.Second)
	for {
		read()
		alerts, _ := os.ReadFile(filepath.Join(cfg.Dir, pgtap.AlertsFile))
		_, okA, _ := pgtap.Lookup(index, xa)
		_, okD, _ := pgtap.Lookup(index, xd)
		if okA && okD && strings.Contains(string(alerts), "refused") {
			if !strings.Contains(string(alerts), "aigerim-claude") {
				t.Fatalf("the refused alert does not name the agent:\n%s", alerts)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the collector did not take the actions (%v %v) or raise refused:\n%s", okA, okD, alerts)
		}
		src.Wait(ctx, 100*time.Millisecond)
	}
	for xid, agent := range map[uint32]string{xa: "aigerim-claude", xd: "dana-codex"} {
		e, _, err := pgtap.Lookup(index, xid)
		if err != nil {
			t.Fatal(err)
		}
		if e.Kind != "" || e.Action == nil || e.Action.Agent != agent || e.Action.Gateway != "esmcp" || e.Changes != 1 {
			t.Fatalf("transaction %d: kind %q, changes %d, action %+v; want the whole action of %s", xid, e.Kind, e.Changes, e.Action, agent)
		}
	}
	// В квитанциях исхода — то же имя: оно из записи токена.
	agentsSeen := map[string]int{}
	for _, o := range gw.outcomes(0) {
		a, _ := o["agent"].(string)
		agentsSeen[a]++
	}
	if agentsSeen["aigerim-claude"] != 2 || agentsSeen["dana-codex"] != 1 || len(agentsSeen) != 2 {
		t.Fatalf("agents in the outcomes: %v", agentsSeen)
	}
	// Соединения сервера — по агенту, своим именем программы.
	if got := one("SELECT string_agg(DISTINCT application_name, ',' ORDER BY application_name) FROM pg_stat_activity WHERE usename = 'pgh_agent'"); got != "esmcp/aigerim-claude,esmcp/dana-codex" {
		t.Fatalf("connections of the server: %s", got)
	}
}
