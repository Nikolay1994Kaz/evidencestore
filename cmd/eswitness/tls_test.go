package main

// Свидетель отдаёт продлённый сертификат HTTPS без перезапуска (P-475):
// serveOn берёт его у tlsreload, и клиент без имени сервера (SNI) получает
// тот же, что с ним.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/quietlog/quiettest"
	"github.com/Nikolay1994Kaz/evidencestore/internal/tlsreload"
)

// tlsPair пишет в certFile и keyFile самоподписанный сертификат на
// witness.test и 127.0.0.1 с номером serial и его ключ; возвращает
// сертификат (PEM).
func tlsPair(t *testing.T, certFile, keyFile string, serial int64) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "witness.test"},
		DNSNames:     []string{"witness.test"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPEM
}

// servedSerial — номер сертификата, который сервер на addr отдаёт клиенту с
// именем сервера name ("" — без SNI: адрес — IP).
func servedSerial(addr, name string, roots *x509.CertPool) (int64, error) {
	conn, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: roots, ServerName: name})
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates[0].SerialNumber.Int64(), nil
}

func TestServeTakesARenewedCertificate(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(tlsPair(t, certFile, keyFile, 1))
	// Часы сертификата сдвигаются тестом: ждать Every не нужно.
	var shift atomic.Int64
	cert, err := tlsreload.Load(certFile, keyFile, tlsreload.Options{
		Now: func() time.Time { return time.Now().Add(time.Duration(shift.Load())) },
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	srv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "witness") }),
		ReadHeaderTimeout: 10 * time.Second,
	}
	errc := make(chan error, 1)
	go func() { errc <- serveOn(srv, ln, cert) }()

	for _, name := range []string{"", "witness.test"} {
		if s, err := servedSerial(addr, name, roots); err != nil || s != 1 {
			t.Fatalf("at start, server name %q: serial %d, %v, want 1", name, s, err)
		}
	}
	roots.AppendCertsFromPEM(tlsPair(t, certFile, keyFile, 2))
	shift.Add(int64(tlsreload.Every))
	for _, name := range []string{"", "witness.test"} {
		if s, err := servedSerial(addr, name, roots); err != nil || s != 2 {
			t.Errorf("after the renewal, server name %q: serial %d, %v, want 2", name, s, err)
		}
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
	resp, err := client.Get("https://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	client.CloseIdleConnections()
	if resp.StatusCode != http.StatusOK || string(b) != "witness" {
		t.Errorf("the witness: %d %q", resp.StatusCode, b)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
		t.Errorf("serveOn: %v", err)
	}
}

// Без сертификата свидетель принимает по HTTP: TLS — у прокси перед ним.
func TestServeWithoutTLS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "witness") }),
		ReadHeaderTimeout: 10 * time.Second,
	}
	errc := make(chan error, 1)
	go func() { errc <- serveOn(srv, ln, nil) }()
	client := &http.Client{Transport: &http.Transport{}}
	resp, err := client.Get("http://" + ln.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	client.CloseIdleConnections()
	if resp.StatusCode != http.StatusOK || string(b) != "witness" {
		t.Errorf("the witness: %d %q", resp.StatusCode, b)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
		t.Errorf("serveOn: %v", err)
	}
}

// P-1157: соединения, где до запроса не дошло, журнала свидетеля не заполняют.
func TestStrangersDoNotFillTheLogOfTheWitness(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	tlsPair(t, certFile, keyFile, 1)
	cert, err := tlsreload.Load(certFile, keyFile, tlsreload.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	log := &quiettest.Journal{}
	srv := newServer(http.NotFoundHandler(), slog.New(slog.NewTextHandler(log, nil)))
	go serveOn(srv, ln, cert)
	defer srv.Close()
	quiettest.Check(t, ln.Addr().String(), log)
}
