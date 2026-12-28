package quietlog_test

import (
	"crypto/tls"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/quietlog"
	"github.com/Nikolay1994Kaz/evidencestore/internal/quietlog/quiettest"
)

// Первые First строк за Every — как есть, остальные — счётом, одной строкой в
// следующую минуту; нечего считать — строки нет.
func TestLine(t *testing.T) {
	out := &quiettest.Journal{}
	log := slog.New(slog.NewTextHandler(out, nil))
	var q quietlog.Log
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	var wait sync.WaitGroup
	for i := range quietlog.First + 7 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			q.Line(log, now.Add(time.Duration(i)*time.Second), slog.LevelWarn, "more", "refused", "peer", "10.0.0.5")
		}()
	}
	wait.Wait()
	if n := out.Count("level=WARN msg=refused peer=10.0.0.5\n"); n != quietlog.First || out.Count("msg=more") != 0 {
		t.Fatalf("%d lines:\n%s", n, out)
	}
	now = now.Add(2 * quietlog.Every)
	q.Line(log, now, slog.LevelInfo, "more", "models")
	if out.Count("level=WARN msg=more requests=7 since=2026-12-28T12:00:") != 1 || out.Count("written_per_minute=20") != 1 || out.Count("level=INFO msg=models") != 1 {
		t.Fatalf("after a minute:\n%s", out)
	}
	q.Line(log, now.Add(quietlog.Every-1), slog.LevelInfo, "more", "models")
	q.Line(log, now.Add(quietlog.Every), slog.LevelInfo, "more", "models")
	if out.Count("msg=more") != 1 || out.Count("msg=models") != 3 {
		t.Errorf("nothing was left out, and it is counted:\n%s", out)
	}
}

// Длинный текст того, кто пришёл, обрезается по целым знакам, а короткий и всё, что не
// текст, идёт как есть.
func TestLineIsShort(t *testing.T) {
	out := &quiettest.Journal{}
	log := slog.New(slog.NewTextHandler(out, nil))
	var q quietlog.Log
	args := []any{"path", strings.Repeat("\xff", 1<<20), "err", errors.New(strings.Repeat("e", 1<<20)), "word", "/" + strings.Repeat("ж", 300), "n", 7, "nothing", nil}
	q.Line(log, time.Now(), slog.LevelWarn, "more", strings.Repeat("m", 1<<20), args...)
	if n := len(out.String()); n > 8*quietlog.MaxText {
		t.Errorf("a line of %d bytes", n)
	}
	for _, want := range []string{
		"msg=" + strings.Repeat("m", quietlog.MaxText) + "… ", "err=" + strings.Repeat("e", quietlog.MaxText) + "… ",
		" word=/" + strings.Repeat("ж", quietlog.MaxText/2-1) + "… n=7 nothing=<nil>\n",
	} {
		if out.Count(want) != 1 {
			t.Errorf("no %.40q in the line:\n%.2000s", want, out)
		}
	}
	if len(args[1].(string)) != 1<<20 {
		t.Error("the caller's own values are changed")
	}
	exact := strings.Repeat("x", quietlog.MaxText)
	if q.Line(log, time.Now(), slog.LevelWarn, "more", "exact", "path", exact); out.Count("msg=exact path="+exact+"\n") != 1 {
		t.Errorf("a text of %d bytes is not as it was", len(exact))
	}
}

// Настоящий сервер HTTPS, к которому приходят чужие: не по TLS, с мусором, с кадром не к
// месту и с молчанием по HTTP/2, с прощаниями без конца. Строк о них всех — First, остальные
// счётом. Что сервер говорит о себе — паника обработчика, со стеком, — видно и рядом с
// ними, и счёт у неё свой.
func TestErrorLogOfAServer(t *testing.T) {
	out := &quiettest.Journal{}
	var q quietlog.Log
	var mu sync.Mutex
	now := time.Now()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("the handler fell") }))
	srv.EnableHTTP2 = true
	srv.Config.ErrorLog = q.ErrorLog(slog.New(slog.NewTextHandler(out, nil)), func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	})
	srv.StartTLS()
	defer srv.Close()
	addr := srv.Listener.Addr().String()
	wait := func(what string, ok func() bool) {
		t.Helper()
		for until := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(until) {
				t.Fatalf("%s:\n%.8000s", what, out)
			}
		}
	}
	strangers := func() int {
		return out.Count("http: TLS handshake error") + out.Count("http2: ") - out.Count("http2: panic") + out.Count("timeout waiting")
	}
	fall := func(c *http.Client, n int) {
		for range n {
			if resp, err := c.Get(srv.URL); err == nil {
				resp.Body.Close()
			}
		}
	}

	// Чужой сам пишет, чего хочет: строка о нём не длиннее, чем можно.
	var protos []string
	for range 240 {
		protos = append(protos, strings.Repeat("\x01", 255))
	}
	if c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: protos}); err == nil {
		c.Close()
		t.Fatal("the server speaks a protocol nobody knows")
	}
	wait("no line about the protocols", func() bool { return out.Count("unsupported application protocols") == 1 })
	if n := len(out.String()); n > 5*quietlog.MaxText {
		t.Errorf("a line of %d bytes", n)
	}

	quiettest.NotTLS(t, addr, quietlog.First+9)
	for _, raw := range []string{
		strings.Repeat("garbage", 10),
		quiettest.Preface, // и молчание
		quiettest.Preface + quiettest.Settings + quiettest.Stray,
		quiettest.Preface + quiettest.Settings + strings.Repeat(quiettest.GoAway, 100),
	} {
		quiettest.HTTP2(t, addr, raw)
	}
	one := srv.Client().Transport.(*http.Transport).Clone()
	one.ForceAttemptHTTP2, one.TLSClientConfig.NextProtos, one.TLSNextProto = false, nil, map[string]func(string, *tls.Conn) http.RoundTripper{}
	http1 := &http.Client{Transport: one} // по HTTP/1 строка о панике раньше, чем клиент узнаёт о ней
	fall(srv.Client(), 2)
	fall(http1, 1)
	wait("the panics are not in the log", func() bool { return out.Count("http2: panic serving") == 2 && out.Count("http: panic serving") == 1 })
	if out.Count("the handler fell") != 3 || out.Count("quietlog_test.go") < 3 {
		t.Errorf("a panic without its stack:\n%.8000s", out)
	}
	if n := strangers(); n != quietlog.First {
		t.Errorf("%d lines about strangers, want %d:\n%.8000s", n, quietlog.First, out)
	}
	fall(http1, quietlog.First)
	if n := out.Count("the handler fell"); n != quietlog.First {
		t.Errorf("%d lines about panics, want %d", n, quietlog.First)
	}

	mu.Lock()
	now = now.Add(quietlog.Every)
	mu.Unlock()
	quiettest.NotTLS(t, addr, 1)
	wait("no count of what was left out", func() bool {
		return out.Count("more connections broke off before a request or broke the protocol; their lines are not written") == 1
	})
	// Строка о протоколах, First+9 не по TLS, мусор, молчание, кадр не к месту и сто
	// прощаний — без First записанных.
	if out.Count("requests=113 ") != 1 {
		t.Errorf("the count:\n%.8000s", out)
	}
	if fall(http1, 1); out.Count("more lines of the HTTP server about itself are not written") != 1 || out.Count("requests=3 ") != 1 {
		t.Errorf("the count of the panics:\n%.8000s", out)
	}
}
