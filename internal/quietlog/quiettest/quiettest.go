// Package quiettest — чужие у порта службы, для тестов: что любой, кто дотянулся до порта,
// может заставить сервер Go записать в журнал, ещё не прислав ни одного запроса.
package quiettest

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/quietlog"
)

// Journal — журнал службы в памяти; пишут в него разом многие.
type Journal struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (j *Journal) Write(p []byte) (int, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.b.Write(p)
}

func (j *Journal) String() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.b.String()
}

// Count — сколько раз в журнале есть part.
func (j *Journal) Count(part string) int { return strings.Count(j.String(), part) }

// Preface начинает разговор HTTP/2; дальше идут кадры.
const Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// Кадры HTTP/2: настройки, с которых разговор начинается, данные потока, которого нет, и
// прощание с ошибкой — его шлют сколько угодно раз.
var (
	Settings = frame(4, "")
	Stray    = frame(0, "x")
	GoAway   = frame(7, "\x00\x00\x00\x00\x00\x00\x00\x01")
)

func frame(kind byte, body string) string {
	return string([]byte{0, 0, byte(len(body)), kind, 0, 0, 0, 0, 0}) + body
}

// NotTLS приходит на addr n раз не по TLS.
func NotTLS(t testing.TB, addr string, n int) {
	t.Helper()
	for range n {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
		io.Copy(io.Discard, c) // сервер отвечает, что ждал TLS, и закрывает
		c.Close()
	}
}

// HTTP2 приходит на addr по HTTP/2, шлёт raw и ждёт, пока сервер не закроет соединение.
func HTTP2(t testing.TB, addr, raw string) {
	t.Helper()
	c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if p := c.ConnectionState().NegotiatedProtocol; p != "h2" {
		t.Fatalf("the server speaks %q, want HTTP/2", p)
	}
	c.SetDeadline(time.Now().Add(20 * time.Second))
	io.WriteString(c, raw)
	io.Copy(io.Discard, c)
}

// Check — сколько бы чужих ни пришло на addr (HTTPS), строк о них в журнале службы log не
// больше quietlog.First.
func Check(t testing.TB, addr string, log *Journal) {
	t.Helper()
	NotTLS(t, addr, quietlog.First+30)
	HTTP2(t, addr, Preface+Settings+strings.Repeat(GoAway, 100))
	if n := log.Count("http: TLS handshake error") + log.Count("http2: "); n == 0 || n > quietlog.First {
		t.Errorf("%d lines about strangers, want 1 to %d:\n%.4000s", n, quietlog.First, log)
	}
}
