package mcpserver

// Сетевой режим (http.go): токены, заголовки двух эпох протокола, Origin,
// пределы запроса, агенты одновременно и по одному, закрытие простоявших
// соединений.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// testHTTP — обработчик для агентов names с токенами "tok-<имя>"; у каждого
// агента своя поддельная база, файл квитанций — общий.
type testHTTP struct {
	h        *HTTP
	receipts string
	mu       sync.Mutex
	dbs      map[string]DB
	db       func(agent string) DB // своя база агента; nil — fakeDB
}

func newTestHTTP(t *testing.T, names ...string) *testHTTP {
	t.Helper()
	th := &testHTTP{receipts: filepath.Join(t.TempDir(), "receipts.jsonl"), dbs: map[string]DB{}}
	var agents []HTTPAgent
	for _, n := range names {
		agents = append(agents, HTTPAgent{Name: n, Token: sha256.Sum256([]byte("tok-" + n))})
	}
	th.h = NewHTTP(HTTPConfig{Agents: agents, IdleClose: time.Minute, Server: func(agent string) *Server {
		th.mu.Lock()
		defer th.mu.Unlock()
		var db DB = &fakeDB{}
		if th.db != nil {
			db = th.db(agent)
		}
		th.dbs[agent] = db
		cfg := Config{Agent: agent, Version: "test", Dial: func(map[string]string) (DB, error) { return db, nil }}
		gatewayOn(&cfg, th.receipts)
		return New(cfg, nil)
	}})
	return th
}

// post шлёт тело на /mcp с заголовками hdr ("Имя: значение").
func (th *testHTTP) post(body string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, MCPPath, strings.NewReader(body))
	for _, h := range hdr {
		k, v, _ := strings.Cut(h, ": ")
		r.Header.Add(k, v)
	}
	w := httptest.NewRecorder()
	th.h.ServeHTTP(w, r)
	return w
}

// rpc — ответ JSON-RPC из записи.
func rpc(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("not JSON-RPC (%d): %q", w.Code, w.Body.String())
	}
	return m
}

func errCode(m map[string]any) float64 {
	e, _ := m["error"].(map[string]any)
	c, _ := e["code"].(float64)
	return c
}

// modernCall — tools/call ревизии 2026-07-28 и заголовки к нему.
func modernCall(tool, args string) (string, []string) {
	body := `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + args + `,` + meta + `}}`
	return body, []string{"MCP-Protocol-Version: 2026-07-28", "Mcp-Method: tools/call", "Mcp-Name: " + tool}
}

func TestHTTPNeedsTheAgentsToken(t *testing.T) {
	th := newTestHTTP(t, "bot-a")
	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`
	for _, auth := range []string{"", "Bearer", "Bearer ", "Bearer tok-bot-b", "Basic dG9rLWJvdC1h", "Basic tok-bot-a", "Token tok-bot-a", "tok-bot-a", "Bearer tok-bot-a2"} {
		var hdr []string
		if auth != "" {
			hdr = append(hdr, "Authorization: "+auth)
		}
		w := th.post(body, hdr...)
		if w.Code != http.StatusUnauthorized || !strings.HasPrefix(w.Header().Get("WWW-Authenticate"), "Bearer") {
			t.Errorf("Authorization %q: %d %q", auth, w.Code, w.Body.String())
		}
	}
	if len(th.h.sessions) != 0 {
		t.Fatal("a refused request made an agent session")
	}
	// Пустой токен не пускается и тогда, когда в настройках — хэш пустой строки.
	th.h.cfg.Agents = append(th.h.cfg.Agents, HTTPAgent{Name: "nobody", Token: sha256.Sum256(nil)})
	for _, auth := range []string{"Bearer ", "Bearer", "Bearer  "} {
		if w := th.post(body, "Authorization: "+auth); w.Code != http.StatusUnauthorized {
			t.Errorf("an empty token %q: %d", auth, w.Code)
		}
	}
	for _, auth := range []string{"Bearer tok-bot-a", "bearer tok-bot-a", "Bearer  tok-bot-a "} {
		if w := th.post(body, "Authorization: "+auth); w.Code != http.StatusOK {
			t.Errorf("Authorization %q: %d %q", auth, w.Code, w.Body.String())
		}
	}
}

func TestHTTPMethodsPathsAndHealth(t *testing.T) {
	th := newTestHTTP(t, "bot-a")
	for _, c := range []struct {
		method, path string
		code         int
	}{
		{http.MethodGet, MCPPath, http.StatusMethodNotAllowed},
		{http.MethodDelete, MCPPath, http.StatusMethodNotAllowed},
		{http.MethodPut, MCPPath, http.StatusMethodNotAllowed},
		{http.MethodPost, "/other", http.StatusNotFound},
		{http.MethodGet, "/", http.StatusNotFound},
		{http.MethodGet, "/healthz", http.StatusOK},
		{http.MethodPost, "/healthz", http.StatusMethodNotAllowed},
	} {
		r := httptest.NewRequest(c.method, c.path, strings.NewReader(`{}`))
		r.Header.Set("Authorization", "Bearer tok-bot-a")
		w := httptest.NewRecorder()
		th.h.ServeHTTP(w, r)
		if w.Code != c.code {
			t.Errorf("%s %s: %d, want %d", c.method, c.path, w.Code, c.code)
		}
		if c.path == MCPPath && w.Header().Get("Allow") != "POST" {
			t.Errorf("%s %s: Allow %q", c.method, c.path, w.Header().Get("Allow"))
		}
	}
}

// Страница в браузере не должна дотянуться до шлюза (DNS rebinding): запрос
// с чужим Origin — 403, даже с токеном.
func TestHTTPRefusesAForeignOrigin(t *testing.T) {
	th := newTestHTTP(t, "bot-a")
	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`
	if w := th.post(body, "Authorization: Bearer tok-bot-a", "Origin: https://evil.example"); w.Code != http.StatusForbidden {
		t.Fatalf("a foreign Origin: %d", w.Code)
	}
	if w := th.post(body, "Origin: https://evil.example"); w.Code != http.StatusForbidden {
		t.Fatalf("a foreign Origin without a token: %d", w.Code)
	}
	th.h.cfg.Origins = []string{"https://tools.example"}
	if w := th.post(body, "Authorization: Bearer tok-bot-a", "Origin: https://tools.example"); w.Code != http.StatusOK {
		t.Fatalf("an allowed Origin: %d", w.Code)
	}
	if w := th.post(body, "Authorization: Bearer tok-bot-a", "Origin: https://tools.example.evil"); w.Code != http.StatusForbidden {
		t.Fatalf("an Origin that only starts like the allowed one: %d", w.Code)
	}
}

func TestHTTPBodyLimitAndParse(t *testing.T) {
	th := newTestHTTP(t, "bot-a")
	big := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query","arguments":{"sql":"` + strings.Repeat("x", maxHTTPBody) + `"}}}`
	if w := th.post(big, "Authorization: Bearer tok-bot-a"); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("a body past the limit: %d", w.Code)
	}
	for _, body := range []string{"not json", `[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]`, `{"jsonrpc":"1.0","id":1,"method":"tools/list"}`, `{"jsonrpc":"2.0","id":1,"result":{}}`} {
		w := th.post(body, "Authorization: Bearer tok-bot-a")
		if w.Code != http.StatusBadRequest || errCode(rpc(t, w)) != -32700 {
			t.Errorf("%s: %d %s", body, w.Code, w.Body.String())
		}
	}
}

// Прежние ревизии: initialize без сеанса, уведомление — 202, версия из
// заголовка сверяется со своими.
func TestHTTPLegacyClient(t *testing.T) {
	th := newTestHTTP(t, "bot-a")
	auth := "Authorization: Bearer tok-bot-a"
	w := th.post(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"old-client","version":"9"}}}`, auth)
	m := rpc(t, w)
	if w.Code != http.StatusOK || m["result"].(map[string]any)["protocolVersion"] != "2025-11-25" || w.Header().Get("Mcp-Session-Id") != "" ||
		w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("initialize: %d %v %v", w.Code, w.Header(), m)
	}
	if w := th.post(`{"jsonrpc":"2.0","method":"notifications/initialized"}`, auth, "MCP-Protocol-Version: 2025-11-25"); w.Code != http.StatusAccepted || w.Body.Len() != 0 {
		t.Fatalf("a notification: %d %q", w.Code, w.Body.String())
	}
	w = th.post(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, auth, "MCP-Protocol-Version: 2025-11-25")
	if w.Code != http.StatusOK || len(rpc(t, w)["result"].(map[string]any)["tools"].([]any)) != 3 {
		t.Fatalf("tools/list: %d %s", w.Code, w.Body.String())
	}
	w = th.post(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"execute","arguments":{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1","reason":"legacy"}}}`, auth, "MCP-Protocol-Version: 2025-11-25")
	if res := rpc(t, w)["result"].(map[string]any); w.Code != http.StatusOK || res["isError"] != false {
		t.Fatalf("execute: %d %s", w.Code, w.Body.String())
	}
	// Без заголовка версии — клиент 2025-03-26: принимается.
	if w := th.post(`{"jsonrpc":"2.0","id":4,"method":"tools/list"}`, auth); w.Code != http.StatusOK {
		t.Fatalf("without MCP-Protocol-Version: %d", w.Code)
	}
	// Версия, которой сервер не знает, — 400; современная в заголовке при
	// теле без _meta — расхождение.
	if w := th.post(`{"jsonrpc":"2.0","id":5,"method":"tools/list"}`, auth, "MCP-Protocol-Version: 2024-01-01"); w.Code != http.StatusBadRequest || errCode(rpc(t, w)) != -32022 {
		t.Fatalf("an unknown version: %d %s", w.Code, w.Body.String())
	}
	if w := th.post(`{"jsonrpc":"2.0","id":6,"method":"tools/list"}`, auth, "MCP-Protocol-Version: 2026-07-28"); w.Code != http.StatusBadRequest || errCode(rpc(t, w)) != HeaderMismatch {
		t.Fatalf("a modern version without _meta: %d %s", w.Code, w.Body.String())
	}
	// Неизвестный метод у прежних ревизий — 200 с ошибкой JSON-RPC.
	if w := th.post(`{"jsonrpc":"2.0","id":7,"method":"resources/list"}`, auth, "MCP-Protocol-Version: 2025-11-25"); w.Code != http.StatusOK || errCode(rpc(t, w)) != -32601 {
		t.Fatalf("an unknown method: %d %s", w.Code, w.Body.String())
	}
}

// Ревизия 2026-07-28: заголовки обязательны и сходятся с телом.
func TestHTTPModernHeaders(t *testing.T) {
	th := newTestHTTP(t, "bot-a")
	auth := "Authorization: Bearer tok-bot-a"
	w := th.post(`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{`+meta+`}}`, auth, "MCP-Protocol-Version: 2026-07-28", "Mcp-Method: server/discover")
	if res := rpc(t, w)["result"].(map[string]any); w.Code != http.StatusOK || res["resultType"] != "complete" {
		t.Fatalf("server/discover: %d %s", w.Code, w.Body.String())
	}
	body, hdr := modernCall("query", `{"sql":"SELECT id, note FROM accounts"}`)
	w = th.post(body, append(hdr, auth)...)
	if res := rpc(t, w)["result"].(map[string]any); w.Code != http.StatusOK || res["isError"] != false {
		t.Fatalf("tools/call: %d %s", w.Code, w.Body.String())
	}
	enc := "=?base64?" + base64.StdEncoding.EncodeToString([]byte("query")) + "?="
	if w := th.post(body, auth, "MCP-Protocol-Version: 2026-07-28", "Mcp-Method: tools/call", "Mcp-Name: "+enc); w.Code != http.StatusOK {
		t.Fatalf("Mcp-Name in Base64: %d %s", w.Code, w.Body.String())
	}
	for _, c := range []struct {
		name string
		hdr  []string
	}{
		{"no MCP-Protocol-Version", []string{"Mcp-Method: tools/call", "Mcp-Name: query"}},
		{"another MCP-Protocol-Version", []string{"MCP-Protocol-Version: 2025-11-25", "Mcp-Method: tools/call", "Mcp-Name: query"}},
		{"no Mcp-Method", []string{"MCP-Protocol-Version: 2026-07-28", "Mcp-Name: query"}},
		{"another Mcp-Method", []string{"MCP-Protocol-Version: 2026-07-28", "Mcp-Method: tools/list", "Mcp-Name: query"}},
		{"no Mcp-Name", []string{"MCP-Protocol-Version: 2026-07-28", "Mcp-Method: tools/call"}},
		{"another Mcp-Name", []string{"MCP-Protocol-Version: 2026-07-28", "Mcp-Method: tools/call", "Mcp-Name: execute"}},
		{"another Mcp-Name in Base64", []string{"MCP-Protocol-Version: 2026-07-28", "Mcp-Method: tools/call", "Mcp-Name: =?base64?" + base64.StdEncoding.EncodeToString([]byte("execute")) + "?="}},
		{"broken Base64", []string{"MCP-Protocol-Version: 2026-07-28", "Mcp-Method: tools/call", "Mcp-Name: =?base64?%%%?="}},
	} {
		w := th.post(body, append(c.hdr, auth)...)
		if w.Code != http.StatusBadRequest || errCode(rpc(t, w)) != HeaderMismatch || rpc(t, w)["id"] != float64(5) {
			t.Errorf("%s: %d %s", c.name, w.Code, w.Body.String())
		}
	}
	// Версия в _meta пустая, заголовка нет: заголовок обязателен — 400 с
	// HeaderMismatch, а не «версия не та».
	empty := strings.Replace(body, `protocolVersion":"2026-07-28"`, `protocolVersion":""`, 1)
	if empty == body {
		t.Fatal("the version in _meta was not emptied")
	}
	for _, c := range []struct {
		name string
		hdr  []string
	}{
		{"an empty version in _meta and no header", []string{"Mcp-Method: tools/call", "Mcp-Name: query"}},
	} {
		w := th.post(empty, append(c.hdr, auth)...)
		if w.Code != http.StatusBadRequest || errCode(rpc(t, w)) != HeaderMismatch || rpc(t, w)["id"] != float64(5) {
			t.Errorf("%s: %d %s", c.name, w.Code, w.Body.String())
		}
	}
	// Что расходится с телом, не исполнено: в базе — ни одного запроса после
	// двух вызовов query.
	if n := strings.Count(strings.Join(th.dbs["bot-a"].(*fakeDB).log, "\n"), "PREPARE es_agent_0"); n != 2 {
		t.Fatalf("%d calls reached the database", n)
	}
	// Метода нет — 404; версии нет у сервера — 400 с её списком.
	if w := th.post(`{"jsonrpc":"2.0","id":8,"method":"ping","params":{`+meta+`}}`, auth, "MCP-Protocol-Version: 2026-07-28", "Mcp-Method: ping"); w.Code != http.StatusNotFound || errCode(rpc(t, w)) != -32601 {
		t.Fatalf("an unknown method: %d %s", w.Code, w.Body.String())
	}
	odd := strings.Replace(meta, "2026-07-28", "2027-01-01", 1)
	if w := th.post(`{"jsonrpc":"2.0","id":9,"method":"tools/list","params":{`+odd+`}}`, auth, "MCP-Protocol-Version: 2027-01-01", "Mcp-Method: tools/list"); w.Code != http.StatusBadRequest || errCode(rpc(t, w)) != -32022 {
		t.Fatalf("an unknown version: %d %s", w.Code, w.Body.String())
	}
}

// Кто действовал, говорит токен: имя агента в квитанции — из его записи, а
// не из clientInfo, которое шлёт сам клиент.
func TestHTTPAgentIsTheTokens(t *testing.T) {
	th := newTestHTTP(t, "bot-a", "bot-b")
	body := strings.Replace(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"execute","arguments":{"sql":"UPDATE accounts SET note = 'x' WHERE id = 1"},`+meta+`}}`,
		`{"name":"c","version":"1"}`, `{"name":"bot-a","version":"1"}`, 1)
	if !strings.Contains(body, `"name":"bot-a"`) {
		t.Fatal("the client does not claim to be bot-a")
	}
	if w := th.post(body, "Authorization: Bearer tok-bot-b", "MCP-Protocol-Version: 2026-07-28", "Mcp-Method: tools/call", "Mcp-Name: execute"); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	rcs := chain(t, th.receipts)
	if len(rcs) != 2 {
		t.Fatalf("%d receipts", len(rcs))
	}
	for _, r := range rcs {
		var b Receipt
		json.Unmarshal(r.Body, &b)
		if b.Agent != "bot-b" {
			t.Fatalf("the receipt names agent %q", b.Agent)
		}
	}
	if _, ok := th.h.sessions["bot-a"]; ok {
		t.Fatal("a session for the agent the client only claimed to be")
	}
}

// gateDB — база, чей запрос с pg_sleep ждёт, пока его не отпустят.
type gateDB struct {
	*fakeDB
	in, out chan struct{}
}

func (d *gateDB) Pipeline(sqls []string, keep []pgwire.Keep) ([]pgwire.Result, error) {
	for _, s := range sqls {
		if strings.Contains(s, "pg_sleep") {
			d.in <- struct{}{}
			<-d.out
		}
	}
	return d.fakeDB.Pipeline(sqls, keep)
}

// Агенты — одновременно, вызовы одного агента — по одному: долгий запрос
// одного не держит другого, а свой следующий вызов ждёт.
func TestHTTPAgentsAtOnceAndOneAtATime(t *testing.T) {
	th := newTestHTTP(t, "bot-a", "bot-b")
	gate := &gateDB{fakeDB: &fakeDB{}, in: make(chan struct{}), out: make(chan struct{})}
	th.db = func(agent string) DB {
		if agent == "bot-a" {
			return gate
		}
		return &fakeDB{}
	}
	call := func(agent, sql string) <-chan int {
		done := make(chan int, 1)
		go func() {
			body, hdr := modernCall("query", `{"sql":"`+sql+`"}`)
			done <- th.post(body, append(hdr, "Authorization: Bearer tok-"+agent)...).Code
		}()
		return done
	}
	long := call("bot-a", "SELECT pg_sleep(10)")
	<-gate.in // запрос bot-a в базе и держится
	select {
	case code := <-call("bot-b", "SELECT id FROM accounts"):
		if code != http.StatusOK {
			t.Fatalf("bot-b: %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("bot-b waited for bot-a")
	}
	second := call("bot-a", "SELECT id FROM accounts")
	select {
	case <-second:
		t.Fatal("the second call of bot-a ran while its first one was in the database")
	case <-time.After(100 * time.Millisecond):
	}
	gate.out <- struct{}{}
	if code := <-long; code != http.StatusOK {
		t.Fatalf("bot-a, first call: %d", code)
	}
	if code := <-second; code != http.StatusOK {
		t.Fatalf("bot-a, second call: %d", code)
	}
}

func TestHTTPClosesIdleConnections(t *testing.T) {
	th := newTestHTTP(t, "bot-a", "bot-b")
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	th.h.now = func() time.Time { return now }
	for _, a := range []string{"bot-a", "bot-b"} {
		body, hdr := modernCall("query", `{"sql":"SELECT id FROM accounts"}`)
		if w := th.post(body, append(hdr, "Authorization: Bearer tok-"+a)...); w.Code != http.StatusOK {
			t.Fatalf("%s: %d", a, w.Code)
		}
	}
	a, b := th.h.sessions["bot-a"], th.h.sessions["bot-b"]
	now = now.Add(30 * time.Second)
	th.h.CloseIdle()
	if a.srv.db == nil || b.srv.db == nil {
		t.Fatal("a connection idle for less than idle_close was closed")
	}
	now = now.Add(time.Minute)
	b.mu.Lock() // вызов bot-b идёт: его соединение не трогается
	th.h.CloseIdle()
	b.mu.Unlock()
	if a.srv.db != nil || b.srv.db == nil {
		t.Fatalf("after idle_close: bot-a open %v, bot-b (busy) open %v", a.srv.db != nil, b.srv.db != nil)
	}
	// Следующий вызов открывает соединение заново.
	body, hdr := modernCall("query", `{"sql":"SELECT id FROM accounts"}`)
	if w := th.post(body, append(hdr, "Authorization: Bearer tok-bot-a")...); w.Code != http.StatusOK || a.srv.db == nil {
		t.Fatalf("after the close: %d", w.Code)
	}
	th.h.cfg.IdleClose = 0
	now = now.Add(time.Hour)
	th.h.CloseIdle()
	if a.srv.db == nil {
		t.Fatal("idle_close 0 closed a connection")
	}
}

func TestHTTPCloseRefusesNewCalls(t *testing.T) {
	th := newTestHTTP(t, "bot-a")
	body, hdr := modernCall("query", `{"sql":"SELECT id FROM accounts"}`)
	if w := th.post(body, append(hdr, "Authorization: Bearer tok-bot-a")...); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	th.h.Close()
	if th.h.sessions["bot-a"].srv.db != nil {
		t.Fatal("Close left the connection open")
	}
	if w := th.post(body, append(hdr, "Authorization: Bearer tok-bot-a")...); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("after Close: %d", w.Code)
	}
}

// Квитанции агентов одного сетевого сервера — одна цепочка: каждая подписана
// ключом шлюза и сцеплена с предыдущей.
func TestHTTPAgentsShareOneChain(t *testing.T) {
	th := newTestHTTP(t, "bot-a", "bot-b")
	for i, a := range []string{"bot-a", "bot-b", "bot-a"} {
		body, hdr := modernCall("execute", `{"sql":"UPDATE accounts SET note = 'n' WHERE id = `+string(rune('1'+i))+`"}`)
		if w := th.post(body, append(hdr, "Authorization: Bearer tok-"+a)...); w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", a, w.Code, w.Body.String())
		}
	}
	rcs := chain(t, th.receipts)
	if len(rcs) != 6 {
		t.Fatalf("%d receipts", len(rcs))
	}
	for i, r := range rcs {
		if r.Seq != uint64(i+1) || (i > 0 && r.Prev != rcs[i-1].Hash) {
			t.Fatalf("receipt %d: seq %d, prev %s", i+1, r.Seq, r.Prev)
		}
	}
	if _, err := os.Stat(th.receipts + ".head"); err != nil {
		t.Fatal(err)
	}
}
