package main

// Страница отдаёт продлённый сертификат без перезапуска (P-475): serve берёт
// его у tlsreload, и клиент без имени сервера (SNI) получает тот же, что с ним.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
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

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/quietlog/quiettest"
	"github.com/Nikolay1994Kaz/evidencestore/internal/tlsreload"
	"github.com/Nikolay1994Kaz/evidencestore/internal/view"
)

// tlsPair пишет в certFile и keyFile самоподписанный сертификат на view.test
// и 127.0.0.1 с номером serial и его ключ; возвращает сертификат (PEM).
func tlsPair(t *testing.T, certFile, keyFile string, serial int64) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "view.test"},
		DNSNames:     []string{"view.test"},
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

// overTLS запускает serve с журналом log и своим сертификатом номер 1 и ждёт, пока он не
// ответит. renew кладёт на его место сертификат номер 2 и сдвигает часы: ждать Every не нужно.
func overTLS(t *testing.T, log io.Writer) (addr string, roots *x509.CertPool, renew func()) {
	t.Helper()
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	roots = x509.NewCertPool()
	roots.AppendCertsFromPEM(tlsPair(t, certFile, keyFile, 1))
	pub, err := gateway.GenerateKey(filepath.Join(dir, "gate.key"))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := gateway.ParseKeySet([]gateway.KeyEntry{{Key: hex.EncodeToString(pub)}})
	if err != nil {
		t.Fatal(err)
	}
	list, err := view.New(view.Config{Files: []string{filepath.Join(dir, "gate.jsonl")}, Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr = l.Addr().String()
	l.Close()
	cfg := &Config{Listen: addr, TLSCert: certFile, TLSKey: keyFile}
	var shift atomic.Int64
	cert, err := tlsreload.Load(cfg.TLSCert, cfg.TLSKey, tlsreload.Options{
		Now: func() time.Time { return time.Now().Add(time.Duration(shift.Load())) },
	})
	if err != nil {
		t.Fatal(err)
	}
	page := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "page") })
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- serve(ctx, cfg, cert, list, page, slog.New(slog.NewTextHandler(log, nil))) }()
	t.Cleanup(func() {
		if cancel(); t.Failed() {
			return
		}
		if err := <-errc; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	for deadline := time.Now().Add(10 * time.Second); ; {
		s, err := servedSerial(addr, "", roots)
		if err == nil {
			if s != 1 {
				t.Fatalf("at start: serial %d, want 1", s)
			}
			break
		}
		select {
		case err := <-errc:
			t.Fatalf("esview stopped: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("no TLS on %s: %v", addr, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	return addr, roots, func() {
		roots.AppendCertsFromPEM(tlsPair(t, certFile, keyFile, 2))
		shift.Add(int64(tlsreload.Every))
	}
}

func TestServeTakesARenewedCertificate(t *testing.T) {
	addr, roots, renew := overTLS(t, io.Discard)
	renew()
	for _, name := range []string{"", "view.test"} {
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
	if resp.StatusCode != http.StatusOK || string(b) != "page" {
		t.Errorf("the page: %d %q", resp.StatusCode, b)
	}
}

// P-1157: соединения, где до запроса не дошло, журнала страницы не заполняют.
func TestStrangersDoNotFillTheLogOfThePage(t *testing.T) {
	log := &quiettest.Journal{}
	addr, _, _ := overTLS(t, log)
	quiettest.Check(t, addr, log)
}
