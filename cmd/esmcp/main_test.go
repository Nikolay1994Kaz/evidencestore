package main

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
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
		`"allowed_origins": ["https://x.example"]`, `"idle_close": "1m"`, `"users_file": "users.json", "service": "pg-shop"`} {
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
		"users_file without a service":       `"listen": "127.0.0.1:8444", "users_file": "users.json"`,
		"a service without users_file":       `"listen": "127.0.0.1:8444", "service": "pg-shop", "agents": [{"name": "a", "token_sha256": "` + hashA + `"}]`,
		"a service name with a space":        `"listen": "127.0.0.1:8444", "users_file": "users.json", "service": "pg shop"`,
	} {
		if _, err := loadConfig(write(t, `{`+common+`, `+body+`}`)); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	// На адресе петли — без TLS (свой прокси TLS перед ним).
	if _, err := loadConfig(write(t, `{`+common+`, "listen": "127.0.0.1:8444", "agents": [{"name": "a", "token_sha256": "`+hashA+`"}], "idle_close": "0s"}`)); err != nil {
		t.Fatal(err)
	}
	// Только список сотрудников, без agents; путь — от каталога настроек.
	u, err := loadConfig(write(t, `{`+common+`, "listen": "127.0.0.1:8444", "users_file": "users.json", "service": "pg-shop"}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(u.agents) != 0 || !filepath.IsAbs(u.UsersFile) || u.Service != "pg-shop" {
		t.Fatalf("%+v", u)
	}
}

// Человек, которого сервер пускает, не носит имени агента из agents и не
// держит его токена: иначе два клиента шли бы одним агентом (п. 71).
func TestUsersAreNotAgents(t *testing.T) {
	c, err := loadConfig(write(t, `{`+common+`, "listen": "127.0.0.1:8444", "users_file": "users.json", "service": "pg-shop",
		"agents": [{"name": "bot", "token_sha256": "`+hashA+`"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	var tokA, tokB [32]byte
	copy(tokA[:], bytesOf(hashA))
	copy(tokB[:], bytesOf(strings.Repeat("b", 64)))
	for _, bad := range [][]users.Entry{
		{{Name: "bot", Token: tokB, Allowed: true}},
		{{Name: "kim", Token: tokA, Allowed: true}},
		// Сюда kim не пускают, но с токеном бота он был бы здесь ботом, а в
		// шлюзе — kim.
		{{Name: "kim", Token: tokA}},
	} {
		if err := c.notAnAgent(bad); err == nil {
			t.Errorf("%+v: taken", bad)
		}
	}
	// Кого этот сервер не пускает, тот агенту не мешает: бот под своим
	// именем и со своим токеном — в списке для шлюза, здесь — в agents.
	if err := c.notAnAgent([]users.Entry{{Name: "bot", Token: tokA}, {Name: "kim", Token: tokB, Allowed: true}}); err != nil {
		t.Error(err)
	}
}

func bytesOf(h string) []byte {
	b, _ := hex.DecodeString(h)
	return b
}
