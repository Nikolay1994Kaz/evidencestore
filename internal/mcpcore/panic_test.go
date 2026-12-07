package mcpcore

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// panicAdapter — подставной адаптер, у которого инструмент boom паникует
// посреди вызова (P-610), а closePanics — паникует и Close.
type panicAdapter struct {
	fakeAdapter
	closePanics bool

	cmu    sync.Mutex
	closed int
}

func (a *panicAdapter) Call(ctx context.Context, name string, args json.RawMessage) (string, error) {
	if name == "boom" {
		a.mu.Lock()
		a.open = true // соединение с системой открыто: у PostgreSQL — транзакция действия
		a.mu.Unlock()
		var m map[string]int
		m["x"]++ // паника: запись в пустое отображение
	}
	return a.fakeAdapter.Call(ctx, name, args)
}

func (a *panicAdapter) Close() {
	a.cmu.Lock()
	a.closed++
	a.cmu.Unlock()
	a.fakeAdapter.Close()
	if a.closePanics {
		panic("Close failed too")
	}
}

func (a *panicAdapter) closes() int {
	a.cmu.Lock()
	defer a.cmu.Unlock()
	return a.closed
}

// TestAPanicInACallIsAnErrorAndTheServerGoesOn — паника в вызове адаптера:
// агенту — ошибка JSON-RPC с советом не повторять, в журнал сервера — ERROR
// со стеком, соединение адаптера с системой закрыто, и сервер отвечает
// дальше — и по Handle, и в цикле stdio (P-610).
func TestAPanicInACallIsAnErrorAndTheServerGoesOn(t *testing.T) {
	var logs bytes.Buffer
	a := &panicAdapter{}
	c := New(Config{Log: slog.New(slog.NewTextHandler(&logs, nil))}, a)
	boom := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"boom","arguments":{}}}`
	var m map[string]any
	if err := json.Unmarshal(c.Handle([]byte(boom)), &m); err != nil {
		t.Fatal(err)
	}
	e, _ := m["error"].(map[string]any)
	msg, _ := e["message"].(string)
	if errCode(m) != -32603 || m["id"] != float64(7) || !strings.Contains(msg, "failed inside this call") ||
		!strings.Contains(msg, "do not repeat it") {
		t.Fatalf("answer: %v", m)
	}
	if a.closes() != 1 || !a.Idle() {
		t.Fatalf("the connection to the system is not closed after the panic: %d closes", a.closes())
	}
	line := logs.String()
	for _, want := range []string{"level=ERROR", "a call failed inside the server", "tool=boom", "assignment to entry in nil map", "panic_test.go"} {
		if !strings.Contains(line, want) {
			t.Fatalf("the server's log has no %q: %s", want, line)
		}
	}
	// Сервер идёт дальше: следующий вызов отвечает, как обычно.
	if out := string(c.Handle([]byte(`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"query","arguments":{}}}`))); !strings.Contains(out, `{\"done\":true}`) {
		t.Fatalf("the call after the panic: %s", out)
	}
	// Цикл stdio: паника — ответ с ошибкой, следующая строка — свой ответ.
	var out bytes.Buffer
	in := boom + "\n" + `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"query","arguments":{}}}` + "\n"
	if err := c.Serve(strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "-32603") || !strings.Contains(lines[1], `{\"done\":true}`) {
		t.Fatalf("stdio: %q", out.String())
	}
}

// TestHTTPAPanicDoesNotHoldTheAgent — паника в вызове по сети: агенту —
// ответ с ошибкой, и его следующий вызов идёт, а не стоит в очереди до
// перезапуска сервера (P-610). И когда паника уходит мимо ядра (здесь —
// паникует и Close адаптера), очередь агента освобождается.
func TestHTTPAPanicDoesNotHoldTheAgent(t *testing.T) {
	for _, closePanics := range []bool{false, true} {
		th := newTestHTTP(t, "bot-a")
		th.h.cfg.Core = func(agent string) *Core {
			return New(Config{}, &panicAdapter{closePanics: closePanics})
		}
		auth := "Authorization: Bearer tok-bot-a"
		body, hdr := modernCall("boom", `{}`)
		done := make(chan *httptest.ResponseRecorder, 1)
		escaped := make(chan any, 1)
		go func() {
			defer func() { escaped <- recover() }()
			done <- th.post(body, append(hdr, auth)...)
		}()
		p := <-escaped
		switch {
		case !closePanics && p != nil:
			t.Fatalf("the panic left the core: %v", p)
		case closePanics && p == nil:
			t.Fatal("a panic in Close was expected to leave the core")
		case !closePanics:
			w := <-done
			if m := rpc(t, w); w.Code != 200 || errCode(m) != -32603 {
				t.Fatalf("%d %s", w.Code, w.Body.String())
			}
		}
		body, hdr = modernCall("query", `{}`)
		next := make(chan *httptest.ResponseRecorder, 1)
		go func() { next <- th.post(body, append(hdr, auth)...) }()
		if w := waitPost(t, next); w.Code != 200 || !strings.Contains(w.Body.String(), `{\"done\":true}`) {
			t.Fatalf("close panics %v: the call after the panic: %d %s", closePanics, w.Code, w.Body.String())
		}
	}
}
