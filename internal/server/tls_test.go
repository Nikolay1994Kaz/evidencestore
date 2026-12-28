package server

// Приём отдаёт продлённый сертификат без перезапуска (P-475): его даёт
// tlsreload, и сборщик без имени сервера (SNI) получает тот же, что с ним.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/config"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pki"
	"github.com/Nikolay1994Kaz/evidencestore/internal/quietlog/quiettest"
	"github.com/Nikolay1994Kaz/evidencestore/internal/tlsreload"
)

// startTLS запускает hs с TLS приёма cfg. Не StartTLS: тот положил бы в
// Certificates свой сертификат, и клиенту без имени сервера (SNI) сервер
// отдавал бы его, а не тот, что даёт cfg.GetCertificate.
func startTLS(hs *httptest.Server, cfg *tls.Config) {
	hs.Listener = tls.NewListener(hs.Listener, cfg)
	hs.Start()
	hs.URL = "https://" + hs.Listener.Addr().String()
}

func TestIntakeTakesARenewedCertificate(t *testing.T) {
	dir := t.TempDir()
	ca, err := pki.NewCA("test collectors CA")
	if err != nil {
		t.Fatal(err)
	}
	first, err := ca.Server("127.0.0.1", "localhost")
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Write(dir, "server"); err != nil {
		t.Fatal(err)
	}
	if err := pki.WriteCert(filepath.Join(dir, "ca.crt"), ca.Cert); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{TLS: config.TLS{Cert: filepath.Join(dir, "server.crt"), Key: filepath.Join(dir, "server.key"), ClientCA: filepath.Join(dir, "ca.crt")}}
	// Часы сертификата сдвигаются тестом: ждать Every не нужно.
	var shift atomic.Int64
	tlsCfg, err := TLSConfig(cfg, tlsreload.Options{Now: func() time.Time { return time.Now().Add(time.Duration(shift.Load())) }})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.TLS.PeerCertificates[0].Subject.CommonName)
	}))
	startTLS(hs, tlsCfg)
	t.Cleanup(hs.Close)

	collector, err := ca.Client("abs-core")
	if err != nil {
		t.Fatal(err)
	}
	clientCert := tls.Certificate{Certificate: [][]byte{collector.Cert.Raw}, PrivateKey: collector.Key}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	served := func(name string) *big.Int {
		t.Helper()
		conn, err := tls.Dial("tcp", hs.Listener.Addr().String(), &tls.Config{RootCAs: roots, ServerName: name, Certificates: []tls.Certificate{clientCert}})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0].SerialNumber
	}
	// "" — по адресу 127.0.0.1: SNI клиент не шлёт.
	for _, name := range []string{"", "localhost"} {
		if got := served(name); got.Cmp(first.Cert.SerialNumber) != 0 {
			t.Fatalf("at start, server name %q: serial %v, want %v", name, got, first.Cert.SerialNumber)
		}
	}
	renewed, err := ca.Server("127.0.0.1", "localhost")
	if err != nil {
		t.Fatal(err)
	}
	if err := renewed.Write(dir, "server"); err != nil {
		t.Fatal(err)
	}
	shift.Add(int64(tlsreload.Every))
	for _, name := range []string{"", "localhost"} {
		if got := served(name); got.Cmp(renewed.Cert.SerialNumber) != 0 {
			t.Errorf("after the renewal, server name %q: serial %v, want %v", name, got, renewed.Cert.SerialNumber)
		}
	}
	// Сборщика приём по-прежнему узнаёт по его сертификату.
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{clientCert}}}}
	resp, err := client.Get(hs.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	client.CloseIdleConnections()
	if resp.StatusCode != http.StatusOK || string(b) != "abs-core" {
		t.Errorf("the intake: %d %q", resp.StatusCode, b)
	}
}

// P-1157: сертификата у чужого нет, и дальше рукопожатия его соединения не идут. Сколько бы их
// ни было, журнала хранилища они не заполняют.
func TestStrangersDoNotFillTheLog(t *testing.T) {
	e := setup(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e.cfg.Listen, e.cfg.AdminSocket = l.Addr().String(), filepath.Join(t.TempDir(), "admin.sock")
	l.Close()
	log := &quiettest.Journal{}
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- New(e.cfg, e.st, slog.New(slog.NewTextHandler(log, nil))).Run(ctx) }()
	for until := time.Now().Add(10 * time.Second); log.Count("evidencestore listening") == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatalf("the store does not listen:\n%s", log)
		}
	}
	quiettest.Check(t, e.cfg.Listen, log)
	cancel()
	if err := <-errc; err != nil {
		t.Errorf("Run: %v", err)
	}
}
