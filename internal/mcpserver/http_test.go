package mcpserver

// Сетевой режим (http.go): токены, заголовки двух эпох протокола, Origin,
// пределы запроса, агенты одновременно и по одному, закрытие простоявших
// соединений.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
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

// postCtx — post, у которого клиент может оборвать соединение: отмена ctx.
func (th *testHTTP) postCtx(ctx context.Context, body string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, MCPPath, strings.NewReader(body)).WithContext(ctx)
	for _, h := range hdr {
		k, v, _ := strings.Cut(h, ": ")
		r.Header.Add(k, v)
	}
	w := httptest.NewRecorder()
	th.h.ServeHTTP(w, r)
	return w
}

// notify — уведомление: ответ на него — сразу, не дожидаясь очереди агента,
// иначе отмена ждала бы конца того самого вызова, который отменяет.
func (th *testHTTP) notify(t *testing.T, body string, hdr ...string) *httptest.ResponseRecorder {
	t.Helper()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- th.post(body, hdr...) }()
	select {
	case w := <-done:
		return w
	case <-time.After(time.Second):
		t.Fatal("a notification waited for the agent's queue")
		return nil
	}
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

// Прежние ревизии: initialize выдаёт сеанс (только для отмены, P-527),
// уведомление — 202, версия из заголовка сверяется со своими.
func TestHTTPLegacyClient(t *testing.T) {
	th := newTestHTTP(t, "bot-a")
	auth := "Authorization: Bearer tok-bot-a"
	initialize := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"old-client","version":"9"}}}`
	w := th.post(initialize, auth)
	m := rpc(t, w)
	sid := w.Header().Get("Mcp-Session-Id")
	if w.Code != http.StatusOK || m["result"].(map[string]any)["protocolVersion"] != "2025-11-25" || len(sid) != 22 ||
		strings.Trim(sid, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") != "" || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("initialize: %d %v %v", w.Code, w.Header(), m)
	}
	if other := th.post(initialize, auth).Header().Get("Mcp-Session-Id"); other == sid || other == "" {
		t.Fatalf("two sessions: %q and %q", sid, other)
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
	b.turn <- struct{}{} // вызов bot-b идёт: его соединение не трогается
	th.h.CloseIdle()
	<-b.turn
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

// legacyCall — вызов инструмента прежней ревизии с этим id.
func legacyCall(id, tool, args string) string {
	return `{"jsonrpc":"2.0","id":` + id + `,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + args + `}}`
}

// cancelled — notifications/cancelled прежней ревизии для запроса id.
func cancelled(id string) string {
	return `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":` + id + `,"reason":"User pressed Esc"}}`
}

// waitPost — ответ на post, пришедший не позже чем через 5 с.
func waitPost(t *testing.T, done <-chan *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	t.Helper()
	select {
	case w := <-done:
		return w
	case <-time.After(5 * time.Second):
		t.Fatal("no answer to the call")
		return nil
	}
}

// Клиент оборвал соединение посреди вызова (ревизия 2026-07-28 так и
// отменяет): запрос агента отменён в базе, действие откатилось, в квитанции —
// как клиент отказался.
func TestHTTPCancelOnDisconnect(t *testing.T) {
	th := newTestHTTP(t, "bot-a")
	db := newSlowDB("pg_sleep")
	db.in = make(chan struct{}, 1)
	th.db = func(string) DB { return db }
	conn, hangUp := context.WithCancel(context.Background())
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		body, hdr := modernCall("execute", `{"sql":"UPDATE accounts SET note = pg_sleep(3600)::text"}`)
		done <- th.postCtx(conn, body, append(hdr, "Authorization: Bearer tok-bot-a")...)
	}()
	<-db.in
	hangUp()
	if w := waitPost(t, done); w.Code != http.StatusAccepted || w.Body.Len() != 0 {
		t.Fatalf("%d %q", w.Code, w.Body.String())
	}
	if cancels, _ := db.counts(); cancels != 1 {
		t.Fatalf("cancels %d", cancels)
	}
	rc := receipts(t, th.receipts)
	if len(rc) != 1 || rc[0].Agent != "bot-a" || rc[0].Cause != CauseCancelled || !strings.HasSuffix(rc[0].Error, "the client closed the connection") {
		t.Fatalf("receipt %+v", rc)
	}
}

// Клиент прежней ревизии (Claude Code, Codex) отменяет уведомлением, а
// соединение держит: вызов отменяется, на него — 202 без тела. Уведомление с
// чужим id или от другого агента вызов не трогает.
func TestHTTPCancelNotification(t *testing.T) {
	th := newTestHTTP(t, "bot-a", "bot-b")
	db := newSlowDB("pg_sleep")
	db.in = make(chan struct{}, 1)
	th.db = func(agent string) DB {
		if agent == "bot-a" {
			return db
		}
		return &fakeDB{}
	}
	// Вызов с тем же id, уже законченный, из учёта ушёл: отмена ниже —
	// не двусмысленная.
	if w := th.post(legacyCall("41", "query", `{"sql":"SELECT id FROM accounts"}`), "Authorization: Bearer tok-bot-a"); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- th.post(legacyCall("41", "execute", `{"sql":"UPDATE accounts SET note = pg_sleep(3600)::text"}`), "Authorization: Bearer tok-bot-a")
	}()
	<-db.in
	for _, n := range []struct{ id, agent string }{{"99", "bot-a"}, {`"41"`, "bot-a"}, {"41", "bot-b"}} {
		if w := th.notify(t, cancelled(n.id), "Authorization: Bearer tok-"+n.agent); w.Code != http.StatusAccepted {
			t.Fatalf("%v: %d", n, w.Code)
		}
	}
	select {
	case w := <-done:
		t.Fatalf("a notification for another call cancelled this one: %d", w.Code)
	case <-time.After(100 * time.Millisecond):
	}
	if w := th.notify(t, cancelled("41"), "Authorization: Bearer tok-bot-a"); w.Code != http.StatusAccepted {
		t.Fatal(w.Code)
	}
	if w := waitPost(t, done); w.Code != http.StatusAccepted || w.Body.Len() != 0 {
		t.Fatalf("%d %q", w.Code, w.Body.String())
	}
	rc := receipts(t, th.receipts)
	if len(rc) != 1 || rc[0].Cause != CauseCancelled || !strings.HasSuffix(rc[0].Error, "the client sent notifications/cancelled (User pressed Esc)") {
		t.Fatalf("receipt %+v", rc)
	}
}

// Вызов, который ждал своей очереди, уходит из неё, не начавшись: от него
// отказались — в базу он не идёт и квитанции не оставляет.
func TestHTTPCancelWhileQueued(t *testing.T) {
	th := newTestHTTP(t, "bot-a")
	gate := &gateDB{fakeDB: &fakeDB{}, in: make(chan struct{}), out: make(chan struct{})}
	th.db = func(string) DB { return gate }
	auth := "Authorization: Bearer tok-bot-a"
	first := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		body, hdr := modernCall("query", `{"sql":"SELECT pg_sleep(10)"}`)
		first <- th.post(body, append(hdr, auth)...)
	}()
	<-gate.in
	second, byNote := make(chan *httptest.ResponseRecorder, 1), make(chan *httptest.ResponseRecorder, 1)
	conn, hangUp := context.WithCancel(context.Background())
	go func() {
		body, hdr := modernCall("execute", `{"sql":"UPDATE accounts SET note = 'queued' WHERE id = 1"}`)
		second <- th.postCtx(conn, body, append(hdr, auth)...)
	}()
	go func() {
		byNote <- th.post(legacyCall("8", "execute", `{"sql":"UPDATE accounts SET note = 'noted' WHERE id = 1"}`), auth)
	}()
	time.Sleep(100 * time.Millisecond) // оба ждут в очереди
	hangUp()
	if w := waitPost(t, second); w.Code != http.StatusAccepted {
		t.Fatalf("the call cancelled while queued: %d", w.Code)
	}
	if w := th.notify(t, cancelled("8"), auth); w.Code != http.StatusAccepted {
		t.Fatal(w.Code)
	}
	if w := waitPost(t, byNote); w.Code != http.StatusAccepted {
		t.Fatalf("the call cancelled by a notification while queued: %d", w.Code)
	}
	gate.out <- struct{}{}
	if w := waitPost(t, first); w.Code != http.StatusOK {
		t.Fatalf("the first call: %d", w.Code)
	}
	if slices.ContainsFunc(gate.log, func(q string) bool { return strings.Contains(q, "queued") || strings.Contains(q, "noted") }) || len(chain(t, th.receipts)) != 0 {
		t.Fatalf("a cancelled call reached the database: %q", gate.log)
	}
}

// Один id у двух вызовов агента (два клиента с одним токеном): чей —
// неизвестно, и уведомление не отменяет ни один.
func TestHTTPCancelOfAnAmbiguousIDIsIgnored(t *testing.T) {
	th := newTestHTTP(t, "bot-a")
	gate := &gateDB{fakeDB: &fakeDB{}, in: make(chan struct{}), out: make(chan struct{})}
	th.db = func(string) DB { return gate }
	auth := "Authorization: Bearer tok-bot-a"
	first, second := make(chan *httptest.ResponseRecorder, 1), make(chan *httptest.ResponseRecorder, 1)
	go func() { first <- th.post(legacyCall("5", "query", `{"sql":"SELECT pg_sleep(10)"}`), auth) }()
	<-gate.in
	go func() { second <- th.post(legacyCall("5", "query", `{"sql":"SELECT id FROM accounts"}`), auth) }()
	time.Sleep(100 * time.Millisecond)
	if w := th.notify(t, cancelled("5"), auth); w.Code != http.StatusAccepted {
		t.Fatal(w.Code)
	}
	gate.out <- struct{}{}
	for _, c := range []chan *httptest.ResponseRecorder{first, second} {
		if w := waitPost(t, c); w.Code != http.StatusOK || w.Body.Len() == 0 {
			t.Fatalf("%d %q", w.Code, w.Body.String())
		}
	}
}

// Причину отмены пишет клиент, а она идёт в журнал и в квитанцию исхода: не
// длиннее 200 байт и без битых знаков, иначе квитанция могла бы не уместиться.
func TestCutText(t *testing.T) {
	for in, want := range map[string]string{
		"User pressed Esc":             "User pressed Esc",
		strings.Repeat("я", 150):       strings.Repeat("я", 100),
		strings.Repeat("a", 199) + "я": strings.Repeat("a", 199),
		"abc\xff":                      "abc",
	} {
		if got := cutText(in, 200); got != want {
			t.Fatalf("cutText(%q) = %q", in, got)
		}
	}
}

// P-526: вызовов одного агента на сервере — не больше maxAgentCalls. Сверх —
// 429 сразу, тело не читается: иначе агент своим токеном держал бы в памяти
// сколько угодно тел, ждущих его очереди, и служба упала бы для всех. Другой
// агент идёт как шёл.
func TestHTTPAgentCallsAreBounded(t *testing.T) {
	th := newTestHTTP(t, "bot-a", "bot-b")
	gate := &gateDB{fakeDB: &fakeDB{}, in: make(chan struct{}), out: make(chan struct{})}
	th.db = func(agent string) DB {
		if agent == "bot-a" {
			return gate
		}
		return &fakeDB{}
	}
	auth := "Authorization: Bearer tok-bot-a"
	done := make(chan *httptest.ResponseRecorder, maxAgentCalls)
	go func() {
		body, hdr := modernCall("query", `{"sql":"SELECT pg_sleep(10)"}`)
		done <- th.post(body, append(hdr, auth)...)
	}()
	<-gate.in
	for range maxAgentCalls - 1 {
		go func() {
			body, hdr := modernCall("query", `{"sql":"SELECT id FROM accounts"}`)
			done <- th.post(body, append(hdr, auth)...)
		}()
	}
	th.h.mu.Lock()
	slots := th.h.sessions["bot-a"].slots
	th.h.mu.Unlock()
	for start := time.Now(); len(slots) < maxAgentCalls; time.Sleep(time.Millisecond) {
		if time.Since(start) > 5*time.Second {
			t.Fatalf("%d calls of the agent on the server, %d expected", len(slots), maxAgentCalls)
		}
	}
	// Тело, которое не кончается: прочти его сервер — запрос бы повис.
	never, _ := io.Pipe()
	r := httptest.NewRequest(http.MethodPost, MCPPath, never)
	r.Header.Set("Authorization", "Bearer tok-bot-a")
	over := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w := httptest.NewRecorder()
		th.h.ServeHTTP(w, r)
		over <- w
	}()
	if w := waitPost(t, over); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" || !strings.Contains(w.Body.String(), "calls on the server already") {
		t.Fatalf("one call over the limit: %d %v %s", w.Code, w.Header(), w.Body.String())
	}
	body, hdr := modernCall("query", `{"sql":"SELECT id FROM accounts"}`)
	if w := th.post(body, append(hdr, "Authorization: Bearer tok-bot-b")...); w.Code != http.StatusOK {
		t.Fatalf("another agent: %d", w.Code)
	}
	gate.out <- struct{}{}
	for range maxAgentCalls {
		if w := waitPost(t, done); w.Code != http.StatusOK {
			t.Fatalf("a call within the limit: %d %s", w.Code, w.Body.String())
		}
	}
	if w := th.post(body, append(hdr, auth)...); w.Code != http.StatusOK {
		t.Fatalf("after the queue: %d", w.Code)
	}
}

// P-527: два сеанса одного токена (два окна Claude Code у сотрудника), id
// считают каждый с нуля. Поздний notifications/cancelled сеанса X для его
// законченного id 6 не трогает идущий вызов сеанса Y с тем же id; отмена без
// сеанса — тоже. Отмена самого Y — отменяет.
func TestHTTPCancelStaysInItsSession(t *testing.T) {
	th := newTestHTTP(t, "bot-a")
	db := newSlowDB("pg_sleep")
	db.in = make(chan struct{}, 1)
	th.db = func(string) DB { return db }
	auth := "Authorization: Bearer tok-bot-a"
	session := func() string {
		w := th.post(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"cc","version":"1"}}}`, auth)
		if w.Code != http.StatusOK || w.Header().Get("Mcp-Session-Id") == "" {
			t.Fatalf("initialize: %d %v", w.Code, w.Header())
		}
		return "Mcp-Session-Id: " + w.Header().Get("Mcp-Session-Id")
	}
	x, y := session(), session()
	if w := th.post(legacyCall("6", "query", `{"sql":"SELECT id FROM accounts"}`), auth, x); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- th.post(legacyCall("6", "execute", `{"sql":"UPDATE accounts SET note = pg_sleep(3600)::text"}`), auth, y)
	}()
	<-db.in
	for _, hdr := range [][]string{{auth, x}, {auth}} {
		if w := th.notify(t, cancelled("6"), hdr...); w.Code != http.StatusAccepted {
			t.Fatal(w.Code)
		}
	}
	select {
	case w := <-done:
		t.Fatalf("a cancel of another session cancelled this call: %d", w.Code)
	case <-time.After(100 * time.Millisecond):
	}
	if w := th.notify(t, cancelled("6"), auth, y); w.Code != http.StatusAccepted {
		t.Fatal(w.Code)
	}
	if w := waitPost(t, done); w.Code != http.StatusAccepted || w.Body.Len() != 0 {
		t.Fatalf("%d %q", w.Code, w.Body.String())
	}
	if rc := receipts(t, th.receipts); len(rc) != 1 || rc[0].Cause != CauseCancelled {
		t.Fatalf("receipt %+v", rc)
	}
}

// P-528: служба останавливается — вызовы из очереди агента получают 503 и не
// начинаются (ни ждавший, ни пришедший после), идущий доходит до конца.
func TestHTTPDrainRefusesQueuedCalls(t *testing.T) {
	th := newTestHTTP(t, "bot-a")
	gate := &gateDB{fakeDB: &fakeDB{}, in: make(chan struct{}), out: make(chan struct{})}
	th.db = func(string) DB { return gate }
	auth := "Authorization: Bearer tok-bot-a"
	first, queued := make(chan *httptest.ResponseRecorder, 1), make(chan *httptest.ResponseRecorder, 1)
	go func() {
		body, hdr := modernCall("query", `{"sql":"SELECT pg_sleep(10)"}`)
		first <- th.post(body, append(hdr, auth)...)
	}()
	<-gate.in
	execute, hdr := modernCall("execute", `{"sql":"UPDATE accounts SET note = 'queued' WHERE id = 1"}`)
	go func() { queued <- th.post(execute, append(hdr, auth)...) }()
	time.Sleep(100 * time.Millisecond) // ждёт в очереди
	th.h.Drain()
	stopping := func(w *httptest.ResponseRecorder) {
		t.Helper()
		if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "shutting down") {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
	}
	stopping(waitPost(t, queued))
	stopping(th.post(execute, append(hdr, auth)...)) // очередь занята
	gate.out <- struct{}{}
	if w := waitPost(t, first); w.Code != http.StatusOK {
		t.Fatalf("the call in progress: %d", w.Code)
	}
	stopping(th.post(execute, append(hdr, auth)...)) // очередь свободна
	if slices.ContainsFunc(gate.log, func(q string) bool { return strings.Contains(q, "queued") }) || len(chain(t, th.receipts)) != 0 {
		t.Fatalf("a call started after Drain: %q", gate.log)
	}
}
