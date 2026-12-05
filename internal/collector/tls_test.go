package collector

// Сертификаты TLS без перезапуска (P-475): приём хранилища отдаёт
// сертификат из tlsreload, и сборщик предъявляет продлённый свой.

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/tlsreload"
)

// startTLS запускает hs с TLS приёма cfg. Не StartTLS: тот положил бы в
// Certificates свой сертификат, и сборщику, который идёт по адресу IP без
// имени сервера (SNI), сервер отдавал бы его, а не тот, что даёт
// cfg.GetCertificate.
func startTLS(hs *httptest.Server, cfg *tls.Config) {
	hs.Listener = tls.NewListener(hs.Listener, cfg)
	hs.Start()
	hs.URL = "https://" + hs.Listener.Addr().String()
}

// lockedBuffer — журнал теста: в него пишут и соединения сборщика.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// Продлённый сертификат сборщик предъявляет без перезапуска, с первого
// нового соединения через tlsreload.Every; сертификат другого источника — нет:
// в ходу остаётся прежний, причина — в журнале.
func TestCollectorTakesARenewedCertificate(t *testing.T) {
	var seen atomic.Pointer[big.Int] // номер сертификата сборщика у последнего запроса
	r := newRig(t, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			seen.Store(req.TLS.PeerCertificates[0].SerialNumber)
			h.ServeHTTP(w, req)
		})
	})
	var logs lockedBuffer
	c, err := New(r.cfg, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	// Часы сертификата сдвигаются тестом: ждать tlsreload.Every не нужно.
	var shift atomic.Int64
	c.wall = func() time.Time { return time.Now().Add(time.Duration(shift.Load())) }
	if err := c.Bootstrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	n := 0
	// send доводит новую строку журнала до хранилища по новому соединению;
	// номер — сертификата, который предъявил сборщик.
	send := func() *big.Int {
		t.Helper()
		n++
		appendLines(t, r.cfg.File, fmt.Sprintf("line %d\n", n))
		if _, err := c.ReadOnce(); err != nil {
			t.Fatal(err)
		}
		c.http.CloseIdleConnections()
		if err := c.SendOnce(context.Background()); err != nil {
			t.Fatalf("line %d: %v", n, err)
		}
		if c.Pending() != 0 {
			t.Fatalf("line %d: %d records pending", n, c.Pending())
		}
		return seen.Load()
	}
	start := send()
	certDir := filepath.Dir(r.cfg.Cert)
	renewed, err := r.ca.Client("abs-core")
	if err != nil {
		t.Fatal(err)
	}
	if err := renewed.Write(certDir, "abs-core"); err != nil {
		t.Fatal(err)
	}
	if got := send(); got.Cmp(start) != 0 {
		t.Fatalf("before tlsreload.Every: serial %v, want the one from the start, %v", got, start)
	}
	shift.Add(int64(tlsreload.Every))
	if got := send(); got.Cmp(renewed.Cert.SerialNumber) != 0 {
		t.Fatalf("after the renewal: serial %v, want %v", got, renewed.Cert.SerialNumber)
	}

	other, err := r.ca.Client("other-src")
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Write(certDir, "abs-core"); err != nil {
		t.Fatal(err)
	}
	shift.Add(int64(tlsreload.Every))
	if got := send(); got.Cmp(renewed.Cert.SerialNumber) != 0 {
		t.Errorf("a certificate of another source: serial %v, want the renewed one, %v, still", got, renewed.Cert.SerialNumber)
	}
	if out := logs.String(); !strings.Contains(out, "other-src") || !strings.Contains(out, "another source takes a restart") {
		t.Errorf("no reason in the log:\n%s", out)
	}
}
