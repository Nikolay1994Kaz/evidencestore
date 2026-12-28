package mcpcore

// Дверь сетевого режима (http.go) изнутри, с подставным адаптером: токены,
// методы и пути, Origin, предел тела, места агента, закрытие простоявших
// соединений, Close. Насквозь — с адаптером PostgreSQL и поддельной базой:
// отмена, квитанции, заголовки двух эпох — в тестах internal/mcpserver.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// gate — вызов, который держится, пока его не отпустят: in — он начался, out
// — отпустить.
type gate struct{ in, out chan struct{} }

func newGate() *gate { return &gate{in: make(chan struct{}), out: make(chan struct{})} }

// fakeAdapter — система агента в тестах ядра: соединение с ней открывает
// вызов, закрывает Close. Вызов с pg_sleep в аргументах держится на gate
// (nil — не держится). settings — что адаптер отдаёт ядру (Settings).
type fakeAdapter struct {
	gate     *gate
	settings Settings
	// extra — инструменты сверх query, execute и actions (в списке; Call
	// их не знает).
	extra []string

	mu    sync.Mutex
	open  bool
	calls []string
}

func (a *fakeAdapter) Info() Info {
	return Info{Name: "test-server", Version: "test", Instructions: "A test system.", ActionTools: []string{"execute", "undo_apply"},
		WriteTools: []string{"execute", "undo_apply"}, UndoTools: []string{"undo_apply"}}
}

// Refusal — тело квитанции отказа: аргументы — как SQL.
func (a *fakeAdapter) Refusal(_ string, args json.RawMessage) Body {
	return &sqlBody{SQL: string(args)}
}

func (a *fakeAdapter) Settings() Settings { return a.settings }

func (a *fakeAdapter) Tools() []map[string]any {
	list := []map[string]any{{"name": "query"}, {"name": "execute"}, {"name": "actions"}}
	for _, n := range a.extra {
		list = append(list, map[string]any{"name": n})
	}
	return list
}

func (a *fakeAdapter) Call(ctx context.Context, name string, args json.RawMessage) (string, error) {
	if err := Stopped(ctx); err != nil {
		return "", err
	}
	a.mu.Lock()
	a.open = true
	a.calls = append(a.calls, name+" "+string(args))
	a.mu.Unlock()
	if a.gate != nil && strings.Contains(string(args), "pg_sleep") {
		a.gate.in <- struct{}{}
		<-a.gate.out
	}
	switch name {
	case "query", "execute", "actions":
		return `{"done":true}`, nil
	}
	return "", UnknownTool(name)
}

func (a *fakeAdapter) Idle() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return !a.open
}

func (a *fakeAdapter) Close() {
	a.mu.Lock()
	a.open = false
	a.mu.Unlock()
}

// testHTTP — дверь для агентов names с токенами "tok-<имя>"; у каждого агента
// своё ядро над своим подставным адаптером.
type testHTTP struct {
	h       *HTTP
	mu      sync.Mutex
	fakes   map[string]*fakeAdapter
	adapter func(agent string) *fakeAdapter // свой адаптер агента; nil — fakeAdapter без gate
}

func newTestHTTP(t *testing.T, names ...string) *testHTTP {
	t.Helper()
	th := &testHTTP{fakes: map[string]*fakeAdapter{}}
	var agents []HTTPAgent
	for _, n := range names {
		agents = append(agents, HTTPAgent{Name: n, Token: sha256.Sum256([]byte("tok-" + n))})
	}
	th.h = NewHTTP(HTTPConfig{Agents: agents, IdleClose: time.Minute, Core: func(agent string) *Core {
		th.mu.Lock()
		defer th.mu.Unlock()
		a := &fakeAdapter{}
		if th.adapter != nil {
			a = th.adapter(agent)
		}
		th.fakes[agent] = a
		return New(Config{}, a)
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

const meta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"c","version":"1"}}`

// modernCall — tools/call ревизии 2026-07-28 и заголовки к нему.
func modernCall(tool, args string) (string, []string) {
	body := `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + args + `,` + meta + `}}`
	return body, []string{"MCP-Protocol-Version: 2026-07-28", "Mcp-Method: tools/call", "Mcp-Name: " + tool}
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
	if a.core.Idle() || b.core.Idle() {
		t.Fatal("a connection idle for less than idle_close was closed")
	}
	now = now.Add(time.Minute)
	b.turn <- struct{}{} // вызов bot-b идёт: его соединение не трогается
	th.h.CloseIdle()
	<-b.turn
	if !a.core.Idle() || b.core.Idle() {
		t.Fatalf("after idle_close: bot-a open %v, bot-b (busy) open %v", !a.core.Idle(), !b.core.Idle())
	}
	// Следующий вызов открывает соединение заново.
	body, hdr := modernCall("query", `{"sql":"SELECT id FROM accounts"}`)
	if w := th.post(body, append(hdr, "Authorization: Bearer tok-bot-a")...); w.Code != http.StatusOK || a.core.Idle() {
		t.Fatalf("after the close: %d", w.Code)
	}
	th.h.cfg.IdleClose = 0
	now = now.Add(time.Hour)
	th.h.CloseIdle()
	if a.core.Idle() {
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
	if !th.h.sessions["bot-a"].core.Idle() {
		t.Fatal("Close left the connection open")
	}
	if w := th.post(body, append(hdr, "Authorization: Bearer tok-bot-a")...); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("after Close: %d", w.Code)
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

// ⭐ P-1160: пока у человека идёт долгий вызов, его второй разговор начинается сразу:
// приветствие и список инструментов очереди не ждут, а вызов инструмента — ждёт. Список
// — по тем же правилам, что у вызовов.
func TestHTTPGreetsWhileACallRuns(t *testing.T) {
	th := newTestHTTP(t, "ivanov")
	gate := newGate()
	th.adapter = func(string) *fakeAdapter { return &fakeAdapter{gate: gate} }
	auth := "Authorization: Bearer tok-ivanov"
	long, next := make(chan *httptest.ResponseRecorder, 1), make(chan *httptest.ResponseRecorder, 1)
	call := func(args string, done chan<- *httptest.ResponseRecorder) {
		body, hdr := modernCall("query", args)
		done <- th.post(body, append(hdr, auth)...)
	}
	go call(`{"sql":"SELECT pg_sleep(10)"}`, long)
	<-gate.in
	answers := make(chan *httptest.ResponseRecorder, 1)
	for method, want := range map[string]string{
		`"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"mcp","version":"1"}}`: `"instructions":"A test system."`,
		`"tools/list"`:             `"name":"execute"`,
		`"ping"`:                   `"result":{}`,
		`"server/discover"`:        `"supportedVersions"`,
		`"tools/list","params":{}`: `"name":"query"`,
	} {
		go func() { answers <- th.post(`{"jsonrpc":"2.0","id":1,"method":`+method+`}`, auth) }()
		if w := waitPost(t, answers); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s while a call runs: %d %s", method, w.Code, w.Body.String())
		} else if strings.HasPrefix(method, `"initialize"`) && w.Header().Get(headerSession) == "" {
			t.Error("initialize gives no session")
		}
	}
	go call(`{"sql":"SELECT 1"}`, next)
	select {
	case w := <-next:
		t.Fatalf("a second call went past the queue: %s", w.Body.String())
	case <-time.After(50 * time.Millisecond):
	}
	gate.out <- struct{}{}
	for _, done := range []chan *httptest.ResponseRecorder{long, next} {
		if w := waitPost(t, done); w.Code != http.StatusOK {
			t.Errorf("a call: %d %s", w.Code, w.Body.String())
		}
	}
	// Останавливаясь, сервер не начинает и этого.
	th.h.Drain()
	if w := th.post(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, auth); w.Code != http.StatusServiceUnavailable {
		t.Errorf("tools/list of a server that stops: %d %s", w.Code, w.Body.String())
	}
}

// P-526: вызовов одного агента на сервере — не больше maxAgentCalls. Сверх —
// 429 сразу, тело не читается: иначе агент своим токеном держал бы в памяти
// сколько угодно тел, ждущих его очереди, и служба упала бы для всех. Другой
// агент идёт как шёл.
func TestHTTPAgentCallsAreBounded(t *testing.T) {
	th := newTestHTTP(t, "bot-a", "bot-b")
	gate := newGate()
	th.adapter = func(agent string) *fakeAdapter {
		if agent == "bot-a" {
			return &fakeAdapter{gate: gate}
		}
		return &fakeAdapter{}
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
