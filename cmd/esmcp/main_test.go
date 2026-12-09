package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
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

// Журнал — в файл log, путь от файла настроек; у службы Windows без log —
// esmcp.log рядом с настройками, иначе — stderr.
func TestConfigLog(t *testing.T) {
	path := write(t, `{`+common+`, "agent": "support-bot", "log": "log/esmcp.log"}`)
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Log != filepath.Join(filepath.Dir(path), "log", "esmcp.log") {
		t.Fatalf("log %s", c.Log)
	}
	cfg := filepath.Join("C:", "ProgramData", "esmcp", "mcp.json")
	if got := serviceLog(true, "", cfg); got != filepath.Join(filepath.Dir(cfg), "esmcp.log") {
		t.Errorf("a service without log: %s", got)
	}
	if got := serviceLog(true, "/var/log/esmcp.log", cfg); got != "/var/log/esmcp.log" {
		t.Errorf("a service with log: %s", got)
	}
	if got := serviceLog(false, "", cfg); got != "" {
		t.Errorf("not a service: %s", got)
	}
	// Журнал в файле получает и отказ, с которым сервер останавливается.
	t.Cleanup(func() {
		if logFile != nil {
			logFile.Close()
		}
		fileLog, logFile = nil, nil
	})
	log, err := openLog(c.Log)
	if err != nil {
		t.Fatal(err)
	}
	log.Error("esmcp stops", "err", "probe")
	if b, _ := os.ReadFile(c.Log); !strings.Contains(string(b), "probe") || fileLog == nil {
		t.Fatalf("the log file: %q", b)
	}
}

// Каталог квитанций, которого нет, создаётся; голова в нём — отказ, как при
// запуске.
func TestPrepareFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "k"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Receipts: filepath.Join(dir, "r", "receipts.jsonl"), Head: filepath.Join(dir, "k", "esmcp.head")}
	if err := prepareFiles(cfg); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Dir(cfg.Receipts)); err != nil || !fi.IsDir() {
		t.Fatalf("the receipts directory: %v", err)
	}
	cfg.Head = filepath.Join(dir, "r", "esmcp.head")
	if err := prepareFiles(cfg); err == nil {
		t.Fatal("a head in the receipts directory is taken")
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
	path := write(t, `{`+common+`, "listen": "127.0.0.1:8444", "users_file": "users.json", "service": "pg-shop",
		"agents": [{"name": "bot", "token_sha256": "`+hashA+`"}]}`)
	// Файл списка есть: под Windows проверка списка смотрит и его права.
	if err := os.WriteFile(filepath.Join(filepath.Dir(path), "users.json"), []byte(`{"users": []}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := loadConfig(path)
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

// common1C — настройки 1С: раздел 1c вместо dsn.
const common1C = `"system": "1c", "receipts": "r/receipts.jsonl", "key": "k/esmcp.key"`

func TestConfig1C(t *testing.T) {
	t.Setenv("ESMCP_1C_PASSWORD", "from-env")
	c, err := loadConfig(write(t, `{`+common1C+`, "agent": "support-bot", "1c": {"url": "https://1c.local/shop/hs/es", "user": "esmcp", "ca": "tls/ca.pem", "action_timeout": "90s"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.System != "1c" || c.OneC.Password != "from-env" || c.OneC.Source != "1c" || c.PGSource != "" ||
		!filepath.IsAbs(c.OneC.CA) || c.OneC.ActionTimeout.D() != 90*time.Second || c.StatementTimeout != nil {
		t.Fatalf("%+v %+v", c, c.OneC)
	}
	if c, err := loadConfig(write(t, `{`+common1C+`, "agent": "a", "1c": {"url": "http://127.0.0.1:8080/s/hs/es", "user": "esmcp", "password": "p", "source": "1c-journal"}}`)); err != nil ||
		c.OneC.Password != "p" || c.OneC.Source != "1c-journal" {
		t.Fatalf("a loopback http address: %v", err)
	}
	for _, body := range []string{
		`"agent": "a"`, // нет раздела 1c
		`"agent": "a", "1c": {"url": "https://h/s/hs/es"}`,                                         // нет пользователя
		`"agent": "a", "1c": {"url": "http://1c.local/s/hs/es", "user": "u"}`,                      // пароль по сети открытым текстом
		`"agent": "a", "1c": {"url": "ftp://h/x", "user": "u"}`,                                    // не HTTP
		`"agent": "a", "1c": {"url": "https://h/s/hs/es", "user": "u"}, "dsn": "host=db"`,          // настройки PostgreSQL
		`"agent": "a", "1c": {"url": "https://h/s/hs/es", "user": "u"}, "statement_timeout": "1m"`, // таймаут PostgreSQL
		`"agent": "a", "1c": {"url": "https://h/s/hs/es", "user": "u", "reply_timeout": "0s"}`,     // нулевой таймаут
	} {
		if _, err := loadConfig(write(t, `{`+common1C+`, `+body+`}`)); err == nil {
			t.Errorf("accepted: %s", body)
		}
	}
	if _, err := loadConfig(write(t, `{`+common+`, "agent": "a", "1c": {"url": "https://h/s/hs/es", "user": "u"}}`)); err == nil || !strings.Contains(err.Error(), `"system": "1c"`) {
		t.Errorf("the section 1c with PostgreSQL: %v", err)
	}
	if _, err := loadConfig(write(t, `{`+common+`, "agent": "a", "system": "oracle"}`)); err == nil {
		t.Error("an unknown system was accepted")
	}
}

// slowAdapter — адаптер, чей вызов идёт, пока его не отпустят (release).
type slowAdapter struct{ started, release chan struct{} }

func (a *slowAdapter) Info() mcpcore.Info {
	return mcpcore.Info{Name: "test", Version: "test", ActionTools: []string{"act"}}
}
func (a *slowAdapter) Settings() mcpcore.Settings { return mcpcore.Settings{Agent: "support-bot"} }
func (a *slowAdapter) Tools() []map[string]any {
	return []map[string]any{{"name": "act", "inputSchema": map[string]any{"type": "object"}}}
}
func (a *slowAdapter) Idle() bool { return true }
func (a *slowAdapter) Close()     {}
func (a *slowAdapter) Call(context.Context, string, json.RawMessage) (string, error) {
	close(a.started)
	<-a.release
	return "done", nil
}

// Сигнал остановки stdio-сервера ждёт вызов, который идёт: клиент MCP шлёт
// SIGTERM следом за закрытым вводом, и сервер умирал посреди действия, без
// квитанции исхода (разбор 06.12). Без вызова — выход сразу; вызов дольше
// grace — выход с ошибкой.
func TestStdioStopWaitsForTheCall(t *testing.T) {
	run := func(grace time.Duration) (a *slowAdapter, in *io.PipeWriter, out *bytes.Buffer, stop chan os.Signal, exited chan int) {
		a = &slowAdapter{started: make(chan struct{}), release: make(chan struct{})}
		r, w := io.Pipe()
		out, stop, exited = new(bytes.Buffer), make(chan os.Signal, 1), make(chan int, 1)
		go serveStdio(mcpcore.New(mcpcore.Config{}, a), r, out, stop, grace, func(code int) { exited <- code }, slog.New(slog.DiscardHandler))
		t.Cleanup(func() { w.Close() })
		return a, w, out, stop, exited
	}
	call := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"act","arguments":{}}}` + "\n")

	t.Run("a call is running", func(t *testing.T) {
		a, in, out, stop, exited := run(time.Minute)
		go in.Write(call)
		<-a.started
		stop <- syscall.SIGTERM
		select {
		case code := <-exited:
			t.Fatalf("exited (%d) while the call was running", code)
		case <-time.After(300 * time.Millisecond):
		}
		close(a.release)
		select {
		case code := <-exited:
			if code != 0 {
				t.Fatalf("exit code %d", code)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("did not exit after the call ended")
		}
		if !strings.Contains(out.String(), `"done"`) {
			t.Fatalf("the answer was not written before the exit: %q", out.String())
		}
	})
	t.Run("no call", func(t *testing.T) {
		_, _, _, stop, exited := run(time.Minute)
		stop <- syscall.SIGTERM
		select {
		case code := <-exited:
			if code != 0 {
				t.Fatalf("exit code %d", code)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("an idle server did not exit")
		}
	})
	t.Run("the call outlives the grace", func(t *testing.T) {
		a, in, _, stop, exited := run(200 * time.Millisecond)
		t.Cleanup(func() { close(a.release) })
		go in.Write(call)
		<-a.started
		stop <- syscall.SIGTERM
		select {
		case code := <-exited:
			if code != 1 {
				t.Fatalf("exit code %d; want 1", code)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the server waited past its grace")
		}
	})
}
