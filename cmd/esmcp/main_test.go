package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval/approvaltest"
	"github.com/Nikolay1994Kaz/evidencestore/internal/config"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpserver"
	"github.com/Nikolay1994Kaz/evidencestore/internal/policy"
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

// common — настройки PostgreSQL; base — они же без имени службы и файла
// правил.
const (
	base   = `"dsn": "host=db user=esmcp_bot dbname=shop", "receipts": "r/receipts.jsonl", "key": "k/esmcp.key"`
	common = base + `, "service": "pg-shop", "policy": "rules.json"`
)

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
		`"allowed_origins": ["https://x.example"]`, `"idle_close": "1m"`, `"users_file": "users.json"`, `"metrics_listen": "127.0.0.1:9471"`} {
		if _, err := loadConfig(write(t, `{`+common+`, "agent": "support-bot", `+extra+`}`)); err == nil || !strings.Contains(err.Error(), "network mode") {
			t.Errorf("%s without listen: %v", extra, err)
		}
	}
}

// pooler_actions (P-1016): по умолчанию 8, своё — как задано; без пулера и
// меньше одного — отказ.
func TestConfigPoolerActions(t *testing.T) {
	for extra, want := range map[string]int{`"pooler": true`: 8, `"pooler": true, "pooler_actions": 3`: 3} {
		c, err := loadConfig(write(t, `{`+common+`, "agent": "a", `+extra+`}`))
		if err != nil || *c.PoolerActions != want {
			t.Errorf("%s: %v, %v", extra, c, err)
		}
	}
	for extra, want := range map[string]string{`"pooler_actions": 3`: `goes with "pooler": true`, `"pooler": true, "pooler_actions": 0`: "1 or more"} {
		if _, err := loadConfig(write(t, `{`+common+`, "agent": "a", `+extra+`}`)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", extra, err)
		}
	}
}

// max_connections (п. 172): по умолчанию 20, у агента их до двух. Через пулер, в stdio и
// у других систем его нет.
func TestConfigMaxConnections(t *testing.T) {
	network := `"listen": "127.0.0.1:0", "agents": [{"name": "a", "token_sha256": "` + hashA + `"}]`
	for extra, want := range map[string]int{``: 10, `, "max_connections": 2`: 1, `, "max_connections": 51`: 25, `, "pooler": true`: 0} {
		c, err := loadConfig(write(t, `{`+common+`, `+network+extra+`}`))
		if err != nil {
			t.Errorf("%s: %v", extra, err)
		} else if got := c.door(nil, nil, nil).MaxOpen; got != want {
			t.Errorf("%s: connections of %d agents at once, want %d", extra, got, want)
		}
	}
	for extra, want := range map[string]string{
		network + `, "max_connections": 1`:                  "2 or more",
		network + `, "pooler": true, "max_connections": 30`: "for a direct connection",
		`"agent": "a", "max_connections": 30`:               "network mode",
	} {
		if _, err := loadConfig(write(t, `{`+common+`, `+extra+`}`)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", extra, err)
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
		"metrics without a host":             `"listen": "127.0.0.1:8444", "metrics_listen": "9471", "agents": [{"name": "a", "token_sha256": "` + hashA + `"}]`,
		"an agent that owns itself":          `"listen": "127.0.0.1:8444", "agents": [{"name": "a", "token_sha256": "` + hashA + `", "owner": "a"}]`,
		"an owner with a newline":            `"listen": "127.0.0.1:8444", "agents": [{"name": "a", "token_sha256": "` + hashA + `", "owner": "b\nc"}]`,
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
	// Только список сотрудников, без agents; путь — от каталога настроек.
	u, err := loadConfig(write(t, `{`+common+`, "listen": "127.0.0.1:8444", "users_file": "users.json"}`))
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
	path := write(t, `{`+common+`, "listen": "127.0.0.1:8444", "users_file": "users.json",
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
const common1C = `"system": "1c", "receipts": "r/receipts.jsonl", "key": "k/esmcp.key", "service": "1c-buh", "policy": "rules.json"`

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
func (a *slowAdapter) Refusal(string, json.RawMessage) mcpcore.Body {
	return &mcpserver.Receipt{}
}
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

// Имя службы и файл правил обязательны в обоих режимах; прежние пределы в
// настройках — отказ запуска с подсказкой, куда их перенести (п. 118).
func TestConfigRules(t *testing.T) {
	path := write(t, `{`+common+`, "agent": "support-bot"}`)
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Service != "pg-shop" || c.Policy != filepath.Join(filepath.Dir(path), "rules.json") {
		t.Fatalf("service %q, policy %q", c.Service, c.Policy)
	}
	for name, c := range map[string]struct{ body, want string }{
		"no service":            {`"policy": "rules.json", "agent": "a"`, "service"},
		"a service with spaces": {`"policy": "rules.json", "service": "pg shop", "agent": "a"`, "service"},
		"no rules file":         {`"service": "pg-shop", "agent": "a"`, "policy"},
	} {
		if _, err := loadConfig(write(t, `{`+base+`, `+c.body+`}`)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, old := range []string{`"max_rows": 200`, `"action_row_limit": 100`, `"actions_per_minute": 10`, `"window_rows": 1000`, `"window": "1h"`} {
		_, err := loadConfig(write(t, `{`+common+`, "agent": "a", `+old+`}`))
		field := old[1 : strings.Index(old[1:], `"`)+1]
		if err == nil || !strings.Contains(err.Error(), field+": the limits are in the rules file now") || !strings.Contains(err.Error(), `{"service": "pg-shop"`) {
			t.Errorf("%s: %v", old, err)
		}
	}
	if _, err := loadConfig(write(t, `{`+common1C+`, "agent": "a", "window": "1h", "1c": {"url": "https://h/s/hs/es", "user": "u"}}`)); err == nil ||
		!strings.Contains(err.Error(), `{"service": "1c-buh"`) {
		t.Errorf("1C with window: %v", err)
	}
}

// rulesForTest — файл правил шлюза, базы и 1С; правила pg-shop: группа devs
// (отдел Разработка и бот ci-bot) меняет, остальные читают.
const rulesForTest = `{
	"groups": [{"name": "devs", "people": ["ci-bot"], "departments": ["Разработка"]}],
	"rules": [
		{"service": "llm", "who": "*", "route": "*"},
		{"service": "pg-shop", "who": "devs", "access": "write", "row_limit": 5, "window_rows": 20, "window": "30m", "actions_per_minute": 3, "undo": true},
		{"service": "pg-shop", "who": "*", "access": "read", "max_rows": 50},
		{"service": "1c-buh", "who": "devs", "access": "read"}
	]
}`

// Права агента — по правилам на каждом запросе: человеку из списка — по
// имени и отделу, агенту из agents — по имени; замена файла действует без
// перезапуска.
func TestGrantFor(t *testing.T) {
	dir := t.TempDir()
	rulesPath, usersPath := filepath.Join(dir, "rules.json"), filepath.Join(dir, "users.json")
	if err := os.WriteFile(rulesPath, []byte(rulesForTest), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	if err := os.WriteFile(usersPath, []byte(`{"users": [
		{"name": "petrova", "token_sha256": "`+sum("t-p")+`", "access": ["pg-shop"], "department": "Разработка"},
		{"name": "kim", "token_sha256": "`+sum("t-k")+`", "access": ["pg-shop"]},
		{"name": "ops-bot", "token_sha256": "`+sum("t-o")+`", "access": ["llm"], "department": "Разработка"}
	]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	clock := func() time.Time { return now }
	rules, err := policy.Load(rulesPath, policy.Options{Service: "pg-shop", Kind: policy.DB, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	people, err := users.Load(usersPath, users.Options{Service: "pg-shop"})
	if err != nil {
		t.Fatal(err)
	}
	agents := []mcpcore.HTTPAgent{{Name: "ci-bot"}, {Name: "ops-bot"}}
	for name, want := range map[string]string{
		// Номер правила — его место в файле, среди правил всех служб.
		"petrova": "rule 2 write undo 5/20/30m0s/3 max 200",
		"kim":     "rule 3 read max 50",
		"ci-bot":  "rule 2 write undo 5/20/30m0s/3 max 200",
		// Агент из agents — по имени: отдел той же записи в списке для шлюза
		// ему не даёт ничего.
		"ops-bot": "rule 3 read max 50",
	} {
		g := grantFor(rules, people, agents, name)()
		got := fmt.Sprintf("rule %d read max %d", g.Rule, g.Limits.MaxRows)
		if g.Write {
			got = fmt.Sprintf("rule %d write undo %d/%d/%s/%d max %d", g.Rule, g.Limits.RowLimit, g.Limits.WindowRows, g.Limits.Window, g.Limits.ActionsPerMinute, g.Limits.MaxRows)
			if !g.Undo {
				got = strings.Replace(got, " undo", "", 1)
			}
		}
		if got != want || g.Version != rules.Rules().Version() {
			t.Errorf("%s: %s (version %s), want %s", name, got, g.Version, want)
		}
	}
	// stdio: людей нет, агент — по имени.
	if g := grantFor(rules, nil, nil, "ci-bot")(); g.Rule != 2 || !g.Write {
		t.Errorf("stdio ci-bot: %+v", g)
	}
	// Новая версия файла: kim больше не читает — правило «всем» убрано.
	if err := os.WriteFile(rulesPath, []byte(strings.Replace(rulesForTest, `{"service": "pg-shop", "who": "*", "access": "read", "max_rows": 50},`, "", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	now = now.Add(policy.Every)
	if g := grantFor(rules, people, agents, "kim")(); g.Rule != 0 || g.Write || g.Version == "" {
		t.Errorf("kim after the change: %+v", g)
	}
	// Правил pg-shop не осталось вовсе — сервер закрыт для всех (P-852), а
	// не работает по прежней версии с правом записи.
	if err := os.WriteFile(rulesPath, []byte(`{"rules": [{"service": "llm", "who": "*", "route": "/local"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	now = now.Add(policy.Every)
	for _, name := range []string{"petrova", "ci-bot", "kim"} {
		if g := grantFor(rules, people, agents, name)(); g.Rule != 0 || g.Write {
			t.Errorf("%s with no rules of pg-shop: %+v", name, g)
		}
	}
}

// ⭐ Человека убрали из списка, сняли с него этот сервер или вышел его срок,
// пока вызов шёл от двери до правил: прав у него нет, хотя правило и для всех
// (п. 156). Пределы правила остаются: по ним считается действие, чьих строк не
// узнать. Вернули — права снова его.
func TestGrantForSomeoneOffTheList(t *testing.T) {
	dir := t.TempDir()
	rulesPath, usersPath := filepath.Join(dir, "rules.json"), filepath.Join(dir, "users.json")
	if err := os.WriteFile(rulesPath, []byte(`{"rules": [{"service": "pg-shop", "who": "*", "access": "write", "undo": true, "row_limit": 7, "window_rows": 70, "window": "2h"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	write := func(line string) {
		t.Helper()
		if line != "" {
			line = ", " + line
		}
		if err := os.WriteFile(usersPath, []byte(`{"users": [{"name": "kim", "token_sha256": "`+sum("t-k")+`", "access": ["pg-shop"]}`+line+`]}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	line := func(access, more string) string {
		return `{"name": "ivanov", "token_sha256": "` + sum("t-i") + `", "access": ["` + access + `"]` + more + `}`
	}
	write(line("pg-shop", ""))
	now := time.Now()
	rules, err := policy.Load(rulesPath, policy.Options{Service: "pg-shop", Kind: policy.DB})
	if err != nil {
		t.Fatal(err)
	}
	people, err := users.Load(usersPath, users.Options{Service: "pg-shop", Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ask := grantFor(rules, people, nil, "ivanov")
	for _, x := range []struct {
		name, line string
		has        bool
	}{
		{"on the list", line("pg-shop", ""), true},
		{"off the list", "", false},
		{"back on the list", line("pg-shop", ""), true},
		{"without access to this server", line("llm", ""), false},
		{"past the term", line("pg-shop", `, "expires": "2020-01-01T00:00:00Z"`), false},
		{"an agent nobody answers for", line("pg-shop", `, "owner": "somebody"`), false},
		{"an agent of kim", line("pg-shop", `, "owner": "kim"`), true},
		{"a service", line("pg-shop", `, "vouches": "X-OpenWebUI-User-Email", "from": ["10.0.0.5"]`), false},
	} {
		write(x.line)
		now = now.Add(users.Every)
		g := ask()
		if has := g.Rule == 1 && g.Write && g.Undo; has != x.has || !x.has && (g.Rule != 0 || g.Write || g.Undo) {
			t.Errorf("%s: %+v, want rights %v", x.name, g, x.has)
		}
		if g.Limits.RowLimit != 7 || g.Limits.Window != 2*time.Hour || g.Version != rules.Rules().Version() {
			t.Errorf("%s: the limits %+v of version %q", x.name, g.Limits, g.Version)
		}
	}
	// Ядро с именем самого сервера вызовов не ведёт: пределы у него — чтобы
	// считать за всех при запуске, прав нет.
	if g := grantFor(rules, people, nil, "esmcp")(); g.Rule != 0 || g.Write || g.Limits.RowLimit != 7 {
		t.Errorf("the server itself: %+v", g)
	}
}

// ⭐ П. 127: раздел approvals — чьим решениям сервер верит. Чей агент, он
// обязан знать: без имени человека не отличить чужое одобрение от своего.
func TestConfigApprovals(t *testing.T) {
	const key = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
	const ok = `"approvals": {"receipts": "approve.jsonl", "gateway_key": "` + key + `", "url": "https://approve.example.com/"}`
	path := write(t, `{`+common+`, "agent": "claude-ivanov", "owner": "ivanov", `+ok+`}`)
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	_, own, _ := ed25519.GenerateKey(nil)
	a, err := c.decisions(own)
	if err != nil || a.URL != "https://approve.example.com/" || a.Source.Gateway != "esapprove" || a.Source.Path != filepath.Join(filepath.Dir(path), "approve.jsonl") || a.Source.Keys.Len() != 1 ||
		a.Wait != time.Hour {
		t.Fatalf("%+v, %v", a, err)
	}
	// Файл решений — каталог: сказать при запуске, а не агенту.
	if err := os.Mkdir(a.Source.Path, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := c.decisions(own); err == nil || !strings.Contains(err.Error(), "the decisions could not be read") {
		t.Errorf("unreadable decisions: %v", err)
	}
	// Ключ esapprove — ключ самого сервера: он одобрял бы сам себе.
	c.Approvals.keys = gateway.OneKey(own.Public().(ed25519.PublicKey))
	if _, err := c.decisions(own); err == nil || !strings.Contains(err.Error(), "this server's own") {
		t.Errorf("its own key: %v", err)
	}
	plain, err := loadConfig(write(t, `{`+common+`, "agent": "a"}`))
	if err != nil {
		t.Fatal(err)
	}
	if a, err := plain.decisions(own); a != nil || err != nil {
		t.Errorf("no approvals: %+v, %v", a, err)
	}

	stdio := `{` + common + `, "agent": "claude-ivanov", "owner": "ivanov", "approvals": `
	net := func(agent, more string) string {
		return `{` + common + `, "listen": "127.0.0.1:0", "agents": [{"name": "nightly", "token_sha256": "` + hashA + `"` + agent + `}], ` + ok + more + `}`
	}
	for _, c := range []struct{ config, want string }{
		{`{` + common + `, "agent": "claude-ivanov", ` + ok + `}`, "owner: with approvals, name the person this agent acts for"},
		{`{` + common + `, "agent": "ivanov", "owner": "ivanov", ` + ok + `}`, `owner "ivanov": the name of the person who answers for the agent`},
		{`{` + common + `, "agent": "a", "owner": "ivanov\n", ` + ok + `}`, "the name of the person who answers for the agent"},
		{net("", ""), "agents[0] (nightly): owner: with approvals, name the person who answers for the agent"},
		{net(`, "owner": "petrova"`, `, "owner": "ivanov"`), "owner is for stdio"},
		{stdio + `{}}`, "approvals.receipts: name the receipts file of esapprove"},
		{stdio + `{}}`, "approvals.gateway_key: the public key of esapprove"},
		{stdio + `{"receipts": "a", "gateway_key": "` + key + `", "gateway_keys": ["` + key + `"]}}`, "one or the other"},
		{stdio + `{"receipts": "a", "gateway_key": "abc"}}`, "64 hex"},
		{stdio + `{"receipts": "a", "gateway_key": "` + key + `", "gateway": "a b"}}`, `approvals.gateway "a b"`},
		{stdio + `{"receipts": "a", "gateway_key": "` + key + `", "url": "approve.example.com"}}`, `approvals.url "approve.example.com"`},
		{stdio + `{"receipts": "a", "gateway_key": "` + key + `", "url": "https://a.example.com/ now"}}`, "approvals.url"},
		{stdio + `{"receipts": "a", "gateway_key": "` + key + `", "url": "https://a.example.com/#x"}}`, "without #"},
		{stdio + `{"receipts": "a", "gateway_key": "` + key + `", "wait": "25h"}}`, "approvals.wait 25h0m0s: how long a call waits for a person's decision, from 0s (it does not wait) to 24h0m0s"},
		{stdio + `{"receipts": "a", "gateway_key": "` + key + `", "wait": "-1s"}}`, "approvals.wait -1s"},
		{stdio + `{"receipts": "a", "gateway_key": "` + key + `", "waits": "1h"}}`, `unknown field "waits"`},
	} {
		if _, err := loadConfig(write(t, c.config)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s\n  %v\n  want %q", c.config, err, c.want)
		}
	}
	if _, err := loadConfig(write(t, net(`, "owner": "petrova"`, ""))); err != nil {
		t.Errorf("an agent with an owner: %v", err)
	}
	// Ждать ли решения и сколько (п. 128): "0s" — не ждать.
	c, err = loadConfig(write(t, stdio+`{"receipts": "a", "gateway_key": "`+key+`", "wait": "0s"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if a, err := c.decisions(own); err != nil || a.Wait != 0 {
		t.Errorf("a server whose calls do not wait: %+v, %v", a, err)
	}
}

// Правило с approve_over у сервера без раздела approvals при запуске — ошибка:
// решать некому. Работающий сервер такую версию берёт и говорит об этом раз:
// иначе в силе остались бы прежние, более мягкие правила.
func TestRulesWithApprovalsNeedTheirSection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	if err := os.WriteFile(path, []byte(strings.Replace(rulesForTest, `"row_limit": 5, `, `"row_limit": 5, "approve_over": 2, `, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRules(path, "pg-shop", false, nil); err == nil || !strings.Contains(err.Error(), "rule 2: approve_over needs the section approvals in the config of pg-shop") {
		t.Errorf("without the section: %v", err)
	}
	rules, err := loadRules(path, "pg-shop", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if g := grantFor(rules, nil, []mcpcore.HTTPAgent{{Name: "ci-bot", Owner: "ivanov"}}, "ci-bot")(); !g.Limits.Approve || g.Limits.ApproveOver != 2 || g.Owner != "ivanov" {
		t.Errorf("the limits of the rule: %+v", g)
	}
	var logged strings.Builder
	running := &rulesCheck{path: path, service: "pg-shop", log: slog.New(slog.NewTextHandler(&logged, nil)), running: true}
	for range 3 {
		if err := running.run(rules.Rules()); err != nil {
			t.Fatalf("a running server leaves the stricter rules out: %v", err)
		}
	}
	if n := strings.Count(logged.String(), "it refuses every change over approve_over"); n != 1 || !strings.Contains(logged.String(), "rule 2") {
		t.Errorf("told %d times: %s", n, &logged)
	}
}

// ⭐ П. 124: вместе с правами ядро узнаёт, кто отвечает за агента без
// человека, — из списка сотрудников или из agents настроек; у человека — никто
// другой.
func TestGrantNamesTheOwner(t *testing.T) {
	dir := t.TempDir()
	rulesPath, usersPath := filepath.Join(dir, "rules.json"), filepath.Join(dir, "users.json")
	if err := os.WriteFile(rulesPath, []byte(rulesForTest), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	if err := os.WriteFile(usersPath, []byte(`{"users": [
		{"name": "petrova", "token_sha256": "`+sum("t-p")+`", "access": ["pg-shop"], "department": "Разработка"},
		{"name": "nightly", "token_sha256": "`+sum("t-n")+`", "access": ["pg-shop"], "owner": "petrova"}
	]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rules, err := policy.Load(rulesPath, policy.Options{Service: "pg-shop", Kind: policy.DB})
	if err != nil {
		t.Fatal(err)
	}
	people, err := users.Load(usersPath, users.Options{Service: "pg-shop"})
	if err != nil {
		t.Fatal(err)
	}
	agents := []mcpcore.HTTPAgent{{Name: "ci-bot", Owner: "petrova"}, {Name: "old-bot"}}
	for name, want := range map[string]string{"petrova": "", "nightly": "petrova", "ci-bot": "petrova", "old-bot": ""} {
		if g := grantFor(rules, people, agents, name)(); g.Owner != want {
			t.Errorf("%s: owner %q, want %q", name, g.Owner, want)
		}
	}
	// Отдел ответственного правам его агента не достаётся: petrova меняет по
	// правилу отдела, её ночной скрипт — по правилу «всем», только читает.
	if p, n := grantFor(rules, people, agents, "petrova")(), grantFor(rules, people, agents, "nightly")(); !p.Write || n.Write {
		t.Errorf("petrova writes: %v, her agent writes: %v; the rights of a department are not its agents'", p.Write, n.Write)
	}
}

// esmcp -check: правила этого сервера строками и код 0; файл с ошибкой — 1
// и что не так.
func TestCheckRules(t *testing.T) {
	path := write(t, `{`+common+`, "agent": "a"}`)
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.Policy, []byte(rulesForTest), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := checkRules(c, "", &out, &errb); code != 0 || errb.Len() != 0 {
		t.Fatalf("code %d: %s", code, errb.String())
	}
	for _, want := range []string{"2 rules of pg-shop (and 2 of other services, which this server skips)",
		"rule 2: group devs -> write: 5 rows an action, 20 rows in 30m, 3 actions a minute, reads of up to 200 rows, undo of their actions",
		"rule 3: everyone the server lets in -> read: reads of up to 50 rows", "a call no rule lets through is refused"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in:\n%s", want, out.String())
		}
	}
	// Файл без правил этого сервера годен (P-852): сервер отказывает на
	// каждый вызов, и -check так и говорит.
	none := filepath.Join(t.TempDir(), "none.json")
	if err := os.WriteFile(none, []byte(`{"rules": [{"service": "llm", "who": "*", "route": "/local"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := checkRules(c, none, &out, &errb); code != 0 || errb.Len() != 0 ||
		!strings.Contains(out.String(), "no rule is for pg-shop: the server refuses every call until one is added") {
		t.Errorf("a file without rules of pg-shop: code %d\n%s%s", code, out.String(), errb.String())
	}
	bad := filepath.Join(t.TempDir(), "new.json")
	if err := os.WriteFile(bad, []byte(strings.Replace(rulesForTest, `"row_limit": 5, `, "", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errb.Reset()
	if code := checkRules(c, bad, &out, &errb); code != 1 || !strings.Contains(errb.String(), "needs row_limit") || out.Len() != 0 {
		t.Fatalf("code %d, out %q, err %q", code, out.String(), errb.String())
	}
	// Откуда решения людей — рядом с правилами (п. 127).
	for wait, want := range map[time.Duration]string{time.Hour: "a call waits for a decision up to 1h0m0s", 0: "a call does not wait for a decision"} {
		d := config.Duration(wait)
		c.Approvals = &Approvals{Receipts: "/var/lib/esapprove/receipts.jsonl", Gateway: "esapprove", Wait: &d}
		out.Reset()
		errb.Reset()
		if code := checkRules(c, "", &out, &errb); code != 0 || !strings.Contains(out.String(), "approvals: the decisions of esapprove are read from /var/lib/esapprove/receipts.jsonl; "+want+"\n") {
			t.Fatalf("code %d, out %q, err %q", code, out.String(), errb.String())
		}
	}
	// Агентов остановили люди — -check так и говорит (п. 164); пустили — молчит; не прочесть —
	// сказано, что это не проверено.
	desk := approvaltest.New(t)
	d := config.Duration(0)
	c.Approvals = &Approvals{Receipts: desk.Path, Gateway: "esapprove", Wait: &d, keys: gateway.OneKey(desk.Key.Public().(ed25519.PublicKey))}
	at := time.Date(2026, 12, 30, 9, 5, 0, 0, time.UTC)
	says := func(what string, stopped bool) {
		t.Helper()
		out.Reset()
		if code := checkRules(c, "", &out, &errb); code != 0 || stopped != strings.Contains(out.String(),
			"the agents are stopped: director has stopped them on the page of approvals at 2026-12-30 09:05 UTC, and the server refuses every call until people let them go on\n") {
			t.Errorf("%s: code %d, %s", what, code, out.String())
		}
	}
	says("nobody has stopped them", false)
	desk.Stop(t, "director", "", true, at)
	says("stopped", true)
	desk.Stop(t, "director", "", false, at.Add(time.Minute))
	says("they go on", false)
	c.Approvals.Receipts = t.TempDir() // каталог вместо файла
	out.Reset()
	if code := checkRules(c, "", &out, &errb); code != 0 || !strings.Contains(out.String(), "note: whether people have stopped the agents is not checked") {
		t.Errorf("a file that cannot be read: code %d, %s", code, out.String())
	}
	_, own, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.decisions(own); err == nil || !strings.Contains(err.Error(), "could not be read") {
		t.Errorf("the server starts with decisions it cannot read: %v", err)
	}
	c.Approvals.Receipts = desk.Path
	if p, err := c.decisions(own); err != nil || p.Stops == nil || p.Source.Path != desk.Path {
		t.Errorf("the decisions and the stop come from one file: %+v, %v", p, err)
	}
}

// esmcp -check без -rules смотрит и остальное, что прочтёт запуск (P-967):
// ключ сервера, чей ключ в approvals, список сотрудников. Файла нет — строка,
// файл плохой — код 1.
func TestCheckStart(t *testing.T) {
	path := write(t, `{`+common+`, "listen": "127.0.0.1:8444", "users_file": "users.json"}`)
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	put := func(file, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put(c.Policy, rulesForTest)
	check := func(file string, code int, out, errs []string) {
		t.Helper()
		var o, e bytes.Buffer
		if got := checkRules(c, file, &o, &e); got != code {
			t.Errorf("code %d, not %d: %s%s", got, code, o.String(), e.String())
		}
		for _, w := range out {
			if !strings.Contains(o.String(), w) {
				t.Errorf("no %q in %s", w, o.String())
			}
		}
		for _, w := range errs {
			if !strings.Contains(e.String(), w) {
				t.Errorf("no %q in %s", w, e.String())
			}
		}
		if len(errs) == 0 && e.Len() != 0 {
			t.Errorf("errors: %s", e.String())
		}
	}
	check("", 0, []string{"note: key is not checked, and the server does not start until it can read it", "note: users_file is not checked"}, nil)

	if err := os.MkdirAll(filepath.Dir(c.Key), 0o700); err != nil {
		t.Fatal(err)
	}
	pub, err := gateway.GenerateKey(c.Key)
	if err != nil {
		t.Fatal(err)
	}
	put(c.UsersFile, `{"users": [{"name": "petrova", "department": "Продажи", "token_sha256": "`+hashA+`", "access": ["pg-shop"]}]}`)
	var o, e bytes.Buffer
	if code := checkRules(c, "", &o, &e); code != 0 || e.Len() != 0 || strings.Contains(o.String(), "note:") {
		t.Errorf("good files: %d %s%s", code, o.String(), e.String())
	}

	put(c.UsersFile, `{"users": [`)
	check("", 1, nil, []string{"error: users_file: "})
	check(c.Policy, 0, nil, nil) // новые правила до замены: остальное ни при чём

	if c.Approvals, err = approvalsWith(pub); err != nil {
		t.Fatal(err)
	}
	check("", 1, nil, []string{"error: users_file: ", "error: gateway_key: approvals: the key is this server's own"})
	put(c.Key, "not a key")
	check("", 1, nil, []string{"error: key: ", "not a PKCS#8 PEM private key"})
}

// approvalsWith — раздел approvals с этим ключом страницы.
func approvalsWith(pub ed25519.PublicKey) (*Approvals, error) {
	wait := config.Duration(time.Hour)
	keys, err := gateway.NewKeySet(gateway.Key{Pub: pub})
	return &Approvals{Receipts: "decisions.jsonl", Gateway: "esapprove", Wait: &wait, keys: keys}, err
}

// Пример общего файла правил (configs/rules.example.json, п. 118): правила
// чата, базы pg-shop и 1С в одном файле. Каждая служба читает свои: база —
// Разработка меняет с откатом, остальные читают; 1С — Бухгалтерия меняет,
// остальные читают меньше.
func TestRulesExample(t *testing.T) {
	raw, err := os.ReadFile("../../configs/rules.example.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		service, dept string
		want          string
	}{
		{"pg-shop", "Разработка", "rule 3, write: 100 rows an action, 1000 rows in 1h, 10 actions a minute, reads of up to 200 rows, undo of their actions"},
		{"pg-shop", "Бухгалтерия", "rule 4, read: reads of up to 200 rows, all reads up to 2000 rows and 500 KB in 1h, a receipt for each read"},
		{"1c-buh", "Бухгалтерия", "rule 5, write: 20 rows an action, 200 rows in 1h, 10 actions a minute, reads of up to 200 rows"},
		{"1c-buh", "", "rule 6, read: reads of up to 100 rows"},
	} {
		rs, err := policy.Parse(raw, c.service, policy.DB)
		if err != nil {
			t.Fatalf("%s: %v", c.service, err)
		}
		g := rs.Grant(policy.Person{Name: "x", Department: c.dept})
		if got := fmt.Sprintf("rule %d, %s", g.Rule, policy.GrantText(g)); got != c.want {
			t.Errorf("%s, %q: %s, want %s", c.service, c.dept, got, c.want)
		}
	}
	// Пример сетевых настроек называет файл правил.
	ex, err := os.ReadFile("../../configs/esmcp-network.example.json")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(ex, &m); err != nil || m["policy"] == nil || m["service"] != "pg-shop" || m["action_row_limit"] != nil {
		t.Errorf("configs/esmcp-network.example.json: %v %v", err, m)
	}
}
