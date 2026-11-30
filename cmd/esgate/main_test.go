//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "gate.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestConfigDefaults(t *testing.T) {
	path := writeConfig(t, `{"listen": "127.0.0.1:8787", "receipts": "receipts/gate.jsonl", "key": "keys/gate.key"}`)
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(path)
	if c.upstream.String() != defaultUpstream || c.UserHeader != defaultUserHeader || c.Gateway != defaultGateway {
		t.Errorf("defaults: upstream %s, header %s, gateway %s", c.upstream, c.UserHeader, c.Gateway)
	}
	// Пути — от каталога файла настроек; голова цепочки — рядом с ключом, не
	// с квитанциями.
	if c.Receipts != filepath.Join(dir, "receipts/gate.jsonl") || c.Key != filepath.Join(dir, "keys/gate.key") {
		t.Errorf("paths: %s, %s", c.Receipts, c.Key)
	}
	if c.Head != gateway.DefaultHead(c.Key, c.Receipts, c.Gateway) || filepath.Dir(c.Head) != filepath.Dir(c.Key) {
		t.Errorf("head %s", c.Head)
	}
}

func TestConfigExample(t *testing.T) {
	c, err := loadConfig("../../configs/esgate.example.json")
	if err != nil {
		t.Fatal(err)
	}
	if c.TLSCert == "" || c.upstream.Host != "api.anthropic.com" {
		t.Errorf("example: %+v", c)
	}
}

func TestConfigRefusals(t *testing.T) {
	const paths = `"receipts": "/var/lib/esgate/r.jsonl", "key": "/etc/esgate/k"`
	for _, c := range []struct{ name, body, want string }{
		{"no listen", `{` + paths + `}`, "listen"},
		{"listen without a port", `{"listen": "localhost", ` + paths + `}`, "listen"},
		// В каждом запросе — токен входа клиента: открытым текстом он по сети
		// офиса не идёт.
		{"plain HTTP on every interface", `{"listen": ":8080", ` + paths + `}`, "loopback"},
		{"plain HTTP on an office address", `{"listen": "10.0.0.5:8080", ` + paths + `}`, "loopback"},
		{"a certificate without its key", `{"listen": ":8443", "tls_cert": "c.pem", ` + paths + `}`, "go together"},
		{"plain HTTP to the model API", `{"listen": "127.0.0.1:1", "upstream": "http://api.anthropic.com", ` + paths + `}`, "loopback"},
		{"upstream without a scheme", `{"listen": "127.0.0.1:1", "upstream": "api.anthropic.com", ` + paths + `}`, "upstream"},
		{"no receipts", `{"listen": "127.0.0.1:1", "key": "/k"}`, "receipts"},
		{"no key", `{"listen": "127.0.0.1:1", "receipts": "/r"}`, "key"},
		{"gateway name", `{"listen": "127.0.0.1:1", "gateway": "my gate", ` + paths + `}`, "gateway"},
		{"negative max_text", `{"listen": "127.0.0.1:1", "max_text": -1, ` + paths + `}`, "max_text"},
		{"an unknown key", `{"listen": "127.0.0.1:1", "rules": [], ` + paths + `}`, "unknown field"},
	} {
		_, err := loadConfig(writeConfig(t, c.body))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error naming %q", c.name, err, c.want)
		}
	}
	// На своей машине — можно и без TLS, и к модели по http (проба, локальный
	// переводчик).
	for _, body := range []string{
		`{"listen": "127.0.0.1:8787", ` + paths + `}`,
		`{"listen": "[::1]:8787", ` + paths + `}`,
		`{"listen": "localhost:8787", "upstream": "http://127.0.0.1:4000/anthropic", ` + paths + `}`,
		`{"listen": "0.0.0.0:8443", "tls_cert": "c.pem", "tls_key": "k.pem", ` + paths + `}`,
	} {
		if _, err := loadConfig(writeConfig(t, body)); err != nil {
			t.Errorf("%s: %v", body, err)
		}
	}
}
