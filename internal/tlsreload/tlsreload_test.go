package tlsreload

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// pair — самоподписанный сертификат на gate.test и 127.0.0.1 с номером
// serial и его ключ, PEM.
func pair(t *testing.T, serial int64) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "gate.test"},
		DNSNames:     []string{"gate.test"},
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
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

// put кладёт data в path; nil — файла нет.
func put(t *testing.T, path string, data []byte) {
	t.Helper()
	if data == nil {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		return
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// paths — файлы пары в каталоге теста.
func paths(t *testing.T) (certFile, keyFile string) {
	dir := t.TempDir()
	return filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
}

// clock — часы теста: идут, только когда их двигают.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)} }

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// serialOf — номер сертификата, который c отдаёт подключению.
func serialOf(c *Cert) (int64, error) {
	cert, err := c.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil || cert == nil {
		return 0, fmt.Errorf("GetCertificate: %v, %v", cert, err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return 0, err
	}
	return leaf.SerialNumber.Int64(), nil
}

func serial(t *testing.T, c *Cert) int64 {
	t.Helper()
	s, err := serialOf(c)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Записи журнала, по которым тесты считают события.
const (
	logReloaded = `msg="TLS certificate reloaded"`
	logRefused  = `msg="TLS certificate not reloaded: the previous one stays in use"`
	logBack     = `msg="TLS certificate files read again: the certificate in use did not change"`
)

// Load отказывает в том же, в чём отказал бы tls.LoadX509KeyPair, и называет
// файлы.
func TestLoadRefusesWhatTLSRefuses(t *testing.T) {
	certFile, keyFile := paths(t)
	certA, keyA := pair(t, 1)
	_, keyB := pair(t, 2)
	for _, c := range []struct {
		name      string
		cert, key []byte // nil — файла нет
		want      string
	}{
		{"no certificate file", nil, keyA, "tls.crt"},
		{"no key file", certA, nil, "tls.key"},
		{"not PEM", []byte("certificate"), keyA, "tls.crt"},
		{"the key of another certificate", certA, keyB, "does not match"},
	} {
		put(t, certFile, c.cert)
		put(t, keyFile, c.key)
		if _, err := Load(certFile, keyFile, Options{}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error naming %q", c.name, err, c.want)
		}
	}
	put(t, certFile, certA)
	put(t, keyFile, keyA)
	c, err := Load(certFile, keyFile, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := serial(t, c); got != 1 {
		t.Errorf("serial %d, want 1", got)
	}
}

// Продлённая пара идёт в работу при первом подключении через Every после
// прошлой сверки, не раньше.
func TestRenewedPairIsTakenWithinEvery(t *testing.T) {
	certFile, keyFile := paths(t)
	certA, keyA := pair(t, 1)
	put(t, certFile, certA)
	put(t, keyFile, keyA)
	clk := newClock()
	var log bytes.Buffer
	c, err := Load(certFile, keyFile, Options{Now: clk.Now, Log: slog.New(slog.NewTextHandler(&log, nil))})
	if err != nil {
		t.Fatal(err)
	}
	// Вторая замена стережёт и срок: следующая сверка — через Every от
	// прошлой.
	for _, want := range []int64{2, 3} {
		certNew, keyNew := pair(t, want)
		put(t, certFile, certNew)
		put(t, keyFile, keyNew)
		if got := serial(t, c); got != want-1 {
			t.Fatalf("renewal to %d, at once: serial %d, want %d", want, got, want-1)
		}
		clk.add(Every - time.Nanosecond)
		if got := serial(t, c); got != want-1 {
			t.Fatalf("renewal to %d, just before Every: serial %d, want %d", want, got, want-1)
		}
		clk.add(time.Nanosecond)
		if got := serial(t, c); got != want {
			t.Fatalf("renewal to %d, at Every: serial %d", want, got)
		}
	}
	// Сверка после замены, файлы те же — не замена.
	clk.add(Every)
	if got := serial(t, c); got != 3 {
		t.Fatalf("after the renewals: serial %d, want 3", got)
	}
	out := log.String()
	if strings.Count(out, logReloaded) != 2 || strings.Contains(out, "level=WARN") ||
		!strings.Contains(out, "names=gate.test,127.0.0.1") || !strings.Contains(out, "not_after=") {
		t.Errorf("log:\n%s", out)
	}
}

// Файлы, переписанные теми же байтами, — не замена: пара не читается заново
// и не проверяется.
func TestUnchangedFilesAreNotLoadedAgain(t *testing.T) {
	certFile, keyFile := paths(t)
	certA, keyA := pair(t, 1)
	put(t, certFile, certA)
	put(t, keyFile, keyA)
	clk := newClock()
	checks := 0
	c, err := Load(certFile, keyFile, Options{Now: clk.Now, Check: func(*tls.Certificate) error { checks++; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	first, _ := c.GetCertificate(nil)
	for i := range 3 {
		put(t, certFile, certA)
		put(t, keyFile, keyA)
		clk.add(Every)
		if got, _ := c.GetCertificate(nil); got != first {
			t.Fatalf("sweep %d: the same files were loaded again", i)
		}
	}
	if checks != 0 {
		t.Errorf("the check ran %d times on unchanged files", checks)
	}
}

// Продление на полпути или сломанные файлы: в работе прежняя пара, в журнале
// одна строка о причине; продление закончено — в работе новая.
func TestBrokenRenewalKeepsThePreviousPair(t *testing.T) {
	certA, keyA := pair(t, 1)
	certB, keyB := pair(t, 2)
	for _, b := range []struct {
		name      string
		cert, key []byte // что лежит в файлах; nil — файла нет
		want      string // в записи журнала
	}{
		{"the new certificate with the old key", certB, keyA, "does not match"},
		{"the certificate is gone", nil, keyB, "tls.crt"},
		{"the certificate is cut short", certB[:len(certB)/2], keyB, "tls.crt"},
		{"the key is empty", certB, []byte{}, "tls.key"},
	} {
		t.Run(b.name, func(t *testing.T) {
			certFile, keyFile := paths(t)
			put(t, certFile, certA)
			put(t, keyFile, keyA)
			clk := newClock()
			var log bytes.Buffer
			c, err := Load(certFile, keyFile, Options{Now: clk.Now, Log: slog.New(slog.NewTextHandler(&log, nil))})
			if err != nil {
				t.Fatal(err)
			}
			put(t, certFile, b.cert)
			put(t, keyFile, b.key)
			for i := range 3 {
				clk.add(Every)
				if got := serial(t, c); got != 1 {
					t.Fatalf("sweep %d: serial %d, want the previous 1", i, got)
				}
			}
			if out := log.String(); strings.Count(out, logRefused) != 1 || !strings.Contains(out, b.want) {
				t.Errorf("want one line naming %q:\n%s", b.want, out)
			}
			put(t, certFile, certB)
			put(t, keyFile, keyB)
			clk.add(Every)
			if got := serial(t, c); got != 2 {
				t.Errorf("after the renewal is done: serial %d, want 2", got)
			}
			if out := log.String(); strings.Count(out, logReloaded) != 1 {
				t.Errorf("log:\n%s", out)
			}
		})
	}
}

// Новая пара, не прошедшая проверку, в работу не идёт; проверку повторяют и
// при тех же файлах: права на ключ исправляют, не трогая его байтов.
func TestRefusedCheckIsRetried(t *testing.T) {
	certFile, keyFile := paths(t)
	certA, keyA := pair(t, 1)
	put(t, certFile, certA)
	put(t, keyFile, keyA)
	clk := newClock()
	var log bytes.Buffer
	open := true
	var checked []int64 // номера пар, которые видела проверка
	c, err := Load(certFile, keyFile, Options{Now: clk.Now, Log: slog.New(slog.NewTextHandler(&log, nil)),
		Check: func(next *tls.Certificate) error {
			leaf, err := x509.ParseCertificate(next.Certificate[0])
			if err != nil {
				return err
			}
			checked = append(checked, leaf.SerialNumber.Int64())
			if open {
				return errors.New("tls.key is open to everyone on this machine")
			}
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	certB, keyB := pair(t, 2)
	put(t, certFile, certB)
	put(t, keyFile, keyB)
	for i := range 2 {
		clk.add(Every)
		if got := serial(t, c); got != 1 {
			t.Fatalf("sweep %d: serial %d, want the previous 1", i, got)
		}
	}
	if out := log.String(); strings.Count(out, logRefused) != 1 || !strings.Contains(out, "open to everyone") {
		t.Errorf("log:\n%s", out)
	}
	open = false
	clk.add(Every)
	if got := serial(t, c); got != 2 {
		t.Errorf("after the check passes: serial %d, want 2", got)
	}
	if !slices.Equal(checked, []int64{2, 2, 2}) {
		t.Errorf("the check saw pairs %v, want the new one, 2, at each of the 3 sweeps", checked)
	}
}

// Одна строка на причину — пока причина та же. После возврата к исправным
// файлам та же причина записывается снова.
func TestAReasonIsLoggedAgainAfterARecovery(t *testing.T) {
	certFile, keyFile := paths(t)
	certA, keyA := pair(t, 1)
	certB, keyB := pair(t, 2)
	put(t, certFile, certA)
	put(t, keyFile, keyA)
	clk := newClock()
	var log bytes.Buffer
	c, err := Load(certFile, keyFile, Options{Now: clk.Now, Log: slog.New(slog.NewTextHandler(&log, nil))})
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		cert, key []byte
		serial    int64
	}{
		{nil, keyA, 1},   // файл пропал
		{certA, keyA, 1}, // вернулся тем же
		{nil, keyA, 1},   // пропал снова
		{certB, keyB, 2}, // продлён
		{nil, keyB, 2},   // пропал снова
	} {
		put(t, certFile, step.cert)
		put(t, keyFile, step.key)
		clk.add(Every)
		if got := serial(t, c); got != step.serial {
			t.Fatalf("serial %d, want %d", got, step.serial)
		}
	}
	out := log.String()
	if strings.Count(out, logRefused) != 3 || strings.Count(out, logBack) != 1 || strings.Count(out, logReloaded) != 1 {
		t.Errorf("want 3 refusals, 1 return, 1 reload:\n%s", out)
	}
}

// Пока одно подключение сверяет файлы, другие его не ждут и получают пару в
// работе.
func TestConnectionsDoNotWaitForASweep(t *testing.T) {
	certFile, keyFile := paths(t)
	certA, keyA := pair(t, 1)
	put(t, certFile, certA)
	put(t, keyFile, keyA)
	clk := newClock()
	inCheck, release := make(chan struct{}), make(chan struct{})
	c, err := Load(certFile, keyFile, Options{Now: clk.Now, Check: func(*tls.Certificate) error {
		close(inCheck)
		<-release
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	certB, keyB := pair(t, 2)
	put(t, certFile, certB)
	put(t, keyFile, keyB)
	clk.add(Every)
	type result struct {
		serial int64
		err    error
	}
	sweeping := make(chan result, 1)
	go func() { s, err := serialOf(c); sweeping <- result{s, err} }()
	select {
	case <-inCheck:
	case r := <-sweeping:
		t.Fatalf("no sweep after Every: serial %d, %v", r.serial, r.err)
	}
	other := make(chan result, 1)
	go func() { s, err := serialOf(c); other <- result{s, err} }()
	select {
	case r := <-other:
		if r.err != nil || r.serial != 1 {
			t.Errorf("during the sweep: serial %d, %v, want the previous 1", r.serial, r.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a connection waited for another one's sweep")
	}
	close(release)
	if r := <-sweeping; r.err != nil || r.serial != 2 {
		t.Errorf("the sweeping connection: serial %d, %v, want 2", r.serial, r.err)
	}
}

// Настоящий сервер с пустыми путями отдаёт продлённую пару и клиенту без имени
// сервера (SNI), и с ним: с путями net/http клиенту без SNI отдавал бы пару,
// прочитанную при запуске.
func TestServerHandsOutTheRenewedPair(t *testing.T) {
	certFile, keyFile := paths(t)
	certA, keyA := pair(t, 1)
	certB, keyB := pair(t, 2)
	put(t, certFile, certA)
	put(t, keyFile, keyA)
	clk := newClock()
	c, err := Load(certFile, keyFile, Options{Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler:           http.NotFoundHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: c.GetCertificate},
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { srv.Close() })
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certA)
	roots.AppendCertsFromPEM(certB)
	served := func(name string) int64 {
		t.Helper()
		conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{RootCAs: roots, ServerName: name})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0].SerialNumber.Int64()
	}
	// "" — по адресу 127.0.0.1: SNI клиент не шлёт.
	if bare, named := served(""), served("gate.test"); bare != 1 || named != 1 {
		t.Fatalf("at start: %d without SNI, %d with it, want 1", bare, named)
	}
	put(t, certFile, certB)
	put(t, keyFile, keyB)
	clk.add(Every)
	if bare, named := served(""), served("gate.test"); bare != 2 || named != 2 {
		t.Errorf("after the renewal: %d without SNI, %d with it, want 2", bare, named)
	}
}

// Клиент предъявляет продлённую пару с первого соединения через Every после
// замены файлов: сервер видит её номер.
func TestClientPresentsTheRenewedPair(t *testing.T) {
	certFile, keyFile := paths(t)
	certA, keyA := pair(t, 1)
	certB, keyB := pair(t, 2)
	put(t, certFile, certA)
	put(t, keyFile, keyA)
	clk := newClock()
	c, err := Load(certFile, keyFile, Options{Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	// Сервер со своей парой (номер 100) требует сертификат клиента и отвечает
	// его номером.
	srvCert, srvKey := pair(t, 100)
	sp, err := tls.X509KeyPair(srvCert, srvKey)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{sp}, ClientAuth: tls.RequireAnyClientCert})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				tc := conn.(*tls.Conn)
				if tc.Handshake() == nil {
					fmt.Fprintf(tc, "%d\n", tc.ConnectionState().PeerCertificates[0].SerialNumber.Int64())
				}
			}()
		}
	}()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(srvCert)
	presented := func() int64 {
		t.Helper()
		conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{RootCAs: roots, GetClientCertificate: c.GetClientCertificate})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		var n int64
		if _, err := fmt.Fscan(conn, &n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if got := presented(); got != 1 {
		t.Fatalf("at start: the server saw %d, want 1", got)
	}
	put(t, certFile, certB)
	put(t, keyFile, keyB)
	if got := presented(); got != 1 {
		t.Fatalf("before Every: the server saw %d, want the previous 1", got)
	}
	clk.add(Every)
	if got := presented(); got != 2 {
		t.Errorf("after the renewal: the server saw %d, want 2", got)
	}
}

// Подключения идут, пока файлы переписывают: каждое получает исправную пару,
// а после продления в работе последняя (go test -race).
func TestConcurrentConnectionsDuringRenewals(t *testing.T) {
	certFile, keyFile := paths(t)
	certA, keyA := pair(t, 1)
	put(t, certFile, certA)
	put(t, keyFile, keyA)
	clk := newClock()
	c, err := Load(certFile, keyFile, Options{Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, err := serialOf(c); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	for s := int64(2); s <= 5; s++ {
		certNew, keyNew := pair(t, s)
		put(t, certFile, certNew)
		put(t, keyFile, keyNew)
		clk.add(Every)
	}
	close(stop)
	wg.Wait()
	clk.add(Every)
	if got := serial(t, c); got != 5 {
		t.Errorf("serial %d, want the last 5", got)
	}
}
