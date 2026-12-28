package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/pki"
	"github.com/Nikolay1994Kaz/evidencestore/internal/quietlog"
	"github.com/Nikolay1994Kaz/evidencestore/internal/quietlog/quiettest"
)

// Кто дотянулся до порта, журнала сервера не заполняет: ни запросами без токена, ни
// соединениями, где не вышло и рукопожатие TLS, ни кадрами HTTP/2 без единого запроса
// (P-1173). Настоящая программа по HTTPS.
func TestStrangersDoNotFillTheLogOfTheServer(t *testing.T) {
	crm := newDeals(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := l.Addr().String()
	l.Close()
	config := httpConfig(t, crm.srv.URL, writeRule, "")
	dir := filepath.Dir(config)
	ca, err := pki.NewCA("office")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca.Server("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.Write(dir, "server"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("t-sales"))
	if err := os.WriteFile(config, []byte(strings.Replace(string(raw), `"agent": "sales-bot"`, `"listen": "`+listen+`", "tls_cert": "server.crt", "tls_key": "server.key",
	  "agents": [{"name": "sales-bot", "token_sha256": "`+hex.EncodeToString(sum[:])+`"}]`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	p, logs := program(t, "-config", config), &quiettest.Journal{}
	p.Stderr = logs
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { p.Process.Kill(); p.Wait() }()
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	call := func(token string) int {
		req, _ := http.NewRequest("POST", "https://"+listen+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_deal","arguments":{"id":410}}}`))
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err != nil {
			return 0
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}
	for until := time.Now().Add(20 * time.Second); call("t-sales") != 200; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatalf("the server does not answer:\n%s", logs)
		}
	}
	for range quietlog.First {
		quiettest.NotTLS(t, listen, 1)
		if code := call("nobody"); code != 401 {
			t.Fatalf("a token of nobody: %d", code)
		}
	}
	if code := call("t-sales"); code != 200 {
		t.Fatalf("the agent: %d", code)
	}
	quiettest.Check(t, listen, logs)
	broken, refused := logs.Count("TLS handshake error")+logs.Count("http2: "), logs.Count("a request without a valid token was refused")
	if broken == 0 || refused == 0 || broken+refused > quietlog.First {
		t.Errorf("%d lines of broken connections and %d of refused requests; want no more than %d together:\n%s", broken, refused, quietlog.First, logs)
	}
}
