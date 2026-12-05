package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// write кладёт настройки рядом с ключом и квитанциями.
func write(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "mcp.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const common = `"dsn": "host=db user=esmcp_bot dbname=shop", "receipts": "r/receipts.jsonl", "key": "k/esmcp.key"`

var hashA = strings.Repeat("a", 64)

func TestConfigStdioAsBefore(t *testing.T) {
	c, err := loadConfig(write(t, `{`+common+`, "agent": "support-bot"}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != "" || c.Agent != "support-bot" || c.StatementTimeout.D() != time.Minute || c.ReplyTimeout.D() != time.Minute+replyMargin || c.Gateway != "esmcp" {
		t.Fatalf("%+v", c)
	}
	// Поля сетевого режима без listen — ошибка: иначе их молча не было бы.
	for _, extra := range []string{`"tls_cert": "c.pem", "tls_key": "k.pem"`, `"agents": [{"name": "a", "token_sha256": "` + hashA + `"}]`,
		`"allowed_origins": ["https://x.example"]`, `"idle_close": "1m"`} {
		if _, err := loadConfig(write(t, `{`+common+`, "agent": "support-bot", `+extra+`}`)); err == nil || !strings.Contains(err.Error(), "network mode") {
			t.Errorf("%s without listen: %v", extra, err)
		}
	}
}

func TestConfigNetwork(t *testing.T) {
	c, err := loadConfig(write(t, `{`+common+`, "listen": "0.0.0.0:8444", "tls_cert": "tls/c.pem", "tls_key": "tls/k.pem",
		"agents": [{"name": "aigerim-claude", "token_sha256": "`+hashA+`"}, {"name": "dana-codex", "token_sha256": "`+strings.ToUpper(strings.Repeat("b", 64))+`"}],
		"allowed_origins": ["https://tools.example"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.agents) != 2 || c.agents[0].Name != "aigerim-claude" || hex.EncodeToString(c.agents[0].Token[:]) != hashA ||
		c.IdleClose.D() != defaultIdleClose || !filepath.IsAbs(c.TLSCert) {
		t.Fatalf("%+v", c)
	}
	for name, body := range map[string]string{
		"not a loopback address without TLS": `"listen": "0.0.0.0:8444", "agents": [{"name": "a", "token_sha256": "` + hashA + `"}]`,
		"a TLS key without a certificate":    `"listen": "127.0.0.1:8444", "tls_key": "k.pem", "agents": [{"name": "a", "token_sha256": "` + hashA + `"}]`,
		"no agents":                          `"listen": "127.0.0.1:8444"`,
		"agent for stdio":                    `"listen": "127.0.0.1:8444", "agent": "x", "agents": [{"name": "a", "token_sha256": "` + hashA + `"}]`,
		"a short hash":                       `"listen": "127.0.0.1:8444", "agents": [{"name": "a", "token_sha256": "abc"}]`,
		"the same token twice":               `"listen": "127.0.0.1:8444", "agents": [{"name": "a", "token_sha256": "` + hashA + `"}, {"name": "b", "token_sha256": "` + hashA + `"}]`,
		"an empty name":                      `"listen": "127.0.0.1:8444", "agents": [{"name": "", "token_sha256": "` + hashA + `"}]`,
		"a name with a newline":              `"listen": "127.0.0.1:8444", "agents": [{"name": "a\nb", "token_sha256": "` + hashA + `"}]`,
		"any origin":                         `"listen": "127.0.0.1:8444", "agents": [{"name": "a", "token_sha256": "` + hashA + `"}], "allowed_origins": ["*"]`,
		"a negative idle_close":              `"listen": "127.0.0.1:8444", "agents": [{"name": "a", "token_sha256": "` + hashA + `"}], "idle_close": "-1s"`,
		"no port":                            `"listen": "127.0.0.1", "agents": [{"name": "a", "token_sha256": "` + hashA + `"}]`,
		"the hash of an empty token":         `"listen": "127.0.0.1:8444", "agents": [{"name": "a", "token_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}]`,
	} {
		if _, err := loadConfig(write(t, `{`+common+`, `+body+`}`)); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	// На адресе петли — без TLS (свой прокси TLS перед ним).
	if _, err := loadConfig(write(t, `{`+common+`, "listen": "127.0.0.1:8444", "agents": [{"name": "a", "token_sha256": "`+hashA+`"}], "idle_close": "0s"}`)); err != nil {
		t.Fatal(err)
	}
}

func TestMakeToken(t *testing.T) {
	token, sum, err := makeToken()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	h := sha256.Sum256([]byte(token))
	if err != nil || len(raw) != 32 || sum != hex.EncodeToString(h[:]) {
		t.Fatalf("token %q, sum %s", token, sum)
	}
	if other, _, _ := makeToken(); other == token {
		t.Fatal("two tokens are the same")
	}
}
