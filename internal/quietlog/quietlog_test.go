package quietlog

import (
	"bytes"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

// Первые First строк за Every — как есть, остальные — счётом, одной строкой в
// следующую минуту; нечего считать — строки нет.
func TestLine(t *testing.T) {
	out := &buffer{}
	log := slog.New(slog.NewTextHandler(out, nil))
	count := func(part string) int { return strings.Count(out.b.String(), part) }
	var q Log
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	var wait sync.WaitGroup
	for i := range First + 7 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			q.Line(log, now.Add(time.Duration(i)*time.Second), slog.LevelWarn, "more", "refused", "peer", "10.0.0.5")
		}()
	}
	wait.Wait()
	if n := count("level=WARN msg=refused peer=10.0.0.5\n"); n != First || count("msg=more") != 0 {
		t.Fatalf("%d lines:\n%s", n, out.b.String())
	}
	now = now.Add(2 * Every)
	q.Line(log, now, slog.LevelInfo, "more", "models")
	if count("level=WARN msg=more requests=7 since=2026-12-28T12:00:") != 1 || count("written_per_minute=20") != 1 || count("level=INFO msg=models") != 1 {
		t.Fatalf("after a minute:\n%s", out.b.String())
	}
	q.Line(log, now.Add(Every-1), slog.LevelInfo, "more", "models")
	q.Line(log, now.Add(Every), slog.LevelInfo, "more", "models")
	if count("msg=more") != 1 || count("msg=models") != 3 {
		t.Errorf("nothing was left out, and it is counted:\n%s", out.b.String())
	}
}

// Настоящий сервер HTTPS, к которому приходят не по TLS: строк — First, остальные
// счётом. Паника обработчика рядом с ними видна всякий раз.
func TestErrorLogOfAServer(t *testing.T) {
	out := &buffer{}
	var q Log
	var mu sync.Mutex
	now := time.Now()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("the handler fell") }))
	srv.Config.ErrorLog = q.ErrorLog(slog.New(slog.NewTextHandler(out, nil)), func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	})
	srv.StartTLS()
	defer srv.Close()
	garbage := func(n int) {
		t.Helper()
		for range n {
			c, err := net.Dial("tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
			io.Copy(io.Discard, c) // сервер отвечает, что ждал TLS, и закрывает
			c.Close()
		}
	}
	lines := func(part string) int { return strings.Count(out.String(), part) }
	garbage(First + 9)
	for range 3 {
		if resp, err := srv.Client().Get(srv.URL); err == nil {
			resp.Body.Close()
		}
	}
	wait := func(what string, ok func() bool) {
		t.Helper()
		for until := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(until) {
				t.Fatalf("%s:\n%s", what, out.String())
			}
		}
	}
	wait("the panics are not in the log", func() bool { return lines("the handler fell") == 3 })
	if n := lines("TLS handshake error"); n != First {
		t.Errorf("%d lines about broken handshakes, want %d", n, First)
	}
	mu.Lock()
	now = now.Add(Every)
	mu.Unlock()
	garbage(1)
	wait("no count of what was left out", func() bool { return lines("more connections broke off before the TLS handshake was over") == 1 })
	if lines("requests=9 ") != 1 {
		t.Errorf("the count:\n%s", out.String())
	}
}
