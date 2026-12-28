package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pki"
	"github.com/Nikolay1994Kaz/evidencestore/internal/quietlog/quiettest"
	"github.com/Nikolay1994Kaz/evidencestore/internal/tlsreload"
)

const pub = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"

func write(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "approve.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Настройки: пути — от их каталога, умолчания, и что без чего не работает.
func TestConfig(t *testing.T) {
	const rest = `"users_file": "users.json", "key": "k/approve.key", "receipts": "r/decisions.jsonl"`
	const servers = `"servers": [{"name": "Магазин", "receipts": ["../esmcp/receipts.jsonl*"], "gateway_key": "` + pub + `"}]`
	path := write(t, `{"listen": "127.0.0.1:0", `+rest+`, `+servers+`}`)
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(path)
	if c.Service != "approve" || c.Gateway != "esapprove" || c.Key != filepath.Join(dir, "k", "approve.key") || c.Receipts != filepath.Join(dir, "r", "decisions.jsonl") ||
		!strings.HasPrefix(c.Head, c.Key+".head-") || len(c.servers) != 1 || c.servers[0].Files[0] != filepath.Join(filepath.Dir(dir), "esmcp", "receipts.jsonl*") || c.servers[0].Keys.Len() != 1 {
		t.Fatalf("%+v", c)
	}
	server := func(s string) string { return `{"listen": "127.0.0.1:0", ` + rest + `, "servers": [` + s + `]}` }
	for _, x := range []struct{ config, want string }{
		{`{"listen": "0.0.0.0:8445", ` + rest + `, ` + servers + `}`, "is not a loopback address: the tokens of the people who approve go over it"},
		{`{"listen": "127.0.0.1:0", "tls_cert": "c.pem", ` + rest + `, ` + servers + `}`, "tls_cert and tls_key go together"},
		{`{"listen": "127.0.0.1", ` + rest + `, ` + servers + `}`, `listen "127.0.0.1"`},
		{`{"listen": "127.0.0.1:0", "metrics_listen": "9468", ` + rest + `, ` + servers + `}`, `metrics_listen "9468"`},
		{`{"listen": "127.0.0.1:0"}`, "users_file: name the list of people"},
		{`{"listen": "127.0.0.1:0"}`, "key: name the key of the service"},
		{`{"listen": "127.0.0.1:0"}`, "receipts: name the file of the decisions"},
		{`{"listen": "127.0.0.1:0"}`, "servers: name the esmcp servers"},
		{`{"listen": "127.0.0.1:0", "service": "a b", "gateway": "a b", ` + rest + `, ` + servers + `}`, `service "a b"`},
		{`{"listen": "127.0.0.1:0", "service": "a b", "gateway": "a b", ` + rest + `, ` + servers + `}`, `gateway "a b"`},
		{`{"listen": "127.0.0.1:0", "token_sha256": "ab", ` + rest + `, ` + servers + `}`, `unknown field "token_sha256"`},
		{server(`{"name": "", "receipts": ["r"], "gateway_key": "` + pub + `"}`), `servers[0]: name ""`},
		{server(`{"name": "a", "receipts": ["r"], "gateway_key": "` + pub + `"}, {"name": "a", "receipts": ["r"], "gateway_key": "` + pub + `"}`), `servers[1]: name "a" twice`},
		{server(`{"name": "a", "gateway_key": "` + pub + `"}`), "servers[0] (a): receipts: name the receipts files of the server"},
		{server(`{"name": "a", "receipts": ["r"]}`), "servers[0] (a): gateway_key: the server's public key"},
		{server(`{"name": "a", "receipts": ["r"], "gateway_key": "` + pub + `", "gateway_keys": ["` + pub + `"]}`), "one or the other"},
		{server(`{"name": "a", "receipts": ["r"], "gateway_key": "xyz"}`), "64 hex"},
	} {
		if _, err := loadConfig(write(t, x.config)); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s\n  %v\n  want %q", x.config, err, x.want)
		}
	}
}

// Пример из configs/ читается: его копируют как есть, вписав ключ сервера.
func TestExampleConfig(t *testing.T) {
	raw, err := os.ReadFile("../../configs/esapprove.example.json")
	if err != nil {
		t.Fatal(err)
	}
	c, err := loadConfig(write(t, strings.Replace(string(raw), "<esmcp -pubkey>", pub, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if err := gateway.CheckHead(c.Head, c.Receipts); err != nil && strings.Contains(err.Error(), "lies in the directory") {
		t.Error(err)
	}
	if c.Service != "approve" || c.Listen != "0.0.0.0:8445" || c.servers[0].Name != "Магазин (PostgreSQL)" {
		t.Errorf("%+v", c)
	}
}

// site — каталог работающей службы: ключи, люди, квитанции сервера с одним
// запросом на одобрение.
func site(t *testing.T) (dir, config string) {
	t.Helper()
	dir = t.TempDir()
	for _, d := range []string{"keys", "mcp", "mcp-key"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := gateway.GenerateKey(filepath.Join(dir, "keys", "approve.key")); err != nil {
		t.Fatal(err)
	}
	mcpPub, err := gateway.GenerateKey(filepath.Join(dir, "mcp-key", "esmcp.key"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := gateway.LoadKey(filepath.Join(dir, "mcp-key", "esmcp.key"))
	if err != nil {
		t.Fatal(err)
	}
	sum, _ := approval.Sum(json.RawMessage(`{"tool":"execute","sql":"DELETE FROM cart"}`))
	chain := gateway.Chain{Path: filepath.Join(dir, "mcp", "receipts.jsonl"), Head: filepath.Join(dir, "mcp-key", "head"), Key: key, Name: "esmcp"}
	const id = "20261222T100000Z-aabbccddeeff"
	for _, r := range [][2]string{{"intent", `{"tool":"execute","agent":"ivanov","sql":"DELETE FROM cart","outcome":"pending"}`},
		{"outcome", `{"tool":"execute","agent":"ivanov","sql":"DELETE FROM cart","outcome":"refused","cause":"needs-approval","ask":{"sum":"` + sum + `","rows":60,"over":50}}`}} {
		if _, err := chain.Append(gateway.Draft{Action: id, Step: r[0], Body: json.RawMessage(r[1])}); err != nil {
			t.Fatal(err)
		}
	}
	hash := sha256.Sum256([]byte("t-petrova"))
	people := `{"users": [{"name": "petrova", "token_sha256": "` + hex.EncodeToString(hash[:]) + `", "access": ["approve"], "sees": ["*"]}]}`
	if err := os.WriteFile(filepath.Join(dir, "users.json"), []byte(people), 0o600); err != nil {
		t.Fatal(err)
	}
	config = filepath.Join(dir, "approve.json")
	body := `{"listen": "ADDR", "users_file": "users.json", "key": "keys/approve.key", "receipts": "out/decisions.jsonl", "view_log": "views.jsonl", "log": "log/esapprove.log",
	  "servers": [{"name": "Магазин", "receipts": ["mcp/receipts.jsonl"], "gateway_key": "` + hex.EncodeToString(mcpPub) + `"}]}`
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	body = strings.Replace(body, "ADDR", l.Addr().String(), 1)
	l.Close()
	if err := os.WriteFile(config, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, config
}

// TestHelperRunMain — не тест: так дочерний процесс становится esapprove.
func TestHelperRunMain(t *testing.T) {
	cfg := os.Getenv("ESAPPROVE_TEST_CONFIG")
	if cfg == "" {
		t.Skip("helper process only")
	}
	os.Args = append([]string{"esapprove", "-config", cfg}, strings.Fields(os.Getenv("ESAPPROVE_TEST_ARGS"))...)
	main()
}

// ⭐ Служба целиком, отдельным процессом: поднимается, показывает запрос из
// квитанций сервера, пишет решение подписанной квитанцией и помнит его после
// перезапуска.
func TestMainServes(t *testing.T) {
	dir, config := site(t)
	c, err := loadConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable() // не os.Args[0]: под Windows он бывает относительным
	if err != nil {
		t.Fatal(err)
	}
	start := func() *exec.Cmd {
		t.Helper()
		cmd := exec.Command(self, "-test.run", "^TestHelperRunMain$")
		cmd.Env = append(os.Environ(), "ESAPPROVE_TEST_CONFIG="+config)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		return cmd
	}
	call := func(method, path string, body any, out any) int {
		t.Helper()
		var r io.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			r = bytes.NewReader(raw)
		}
		req, _ := http.NewRequest(method, "http://"+c.Listen+path, r)
		req.Header.Set("Authorization", "Bearer t-petrova")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0
		}
		defer res.Body.Close()
		if out != nil {
			json.NewDecoder(res.Body).Decode(out)
		}
		return res.StatusCode
	}
	type list struct {
		Requests []struct{ Ref, Status, By string }
	}
	wait := func(status string) list {
		t.Helper()
		var got list
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			got = list{}
			if call("GET", "/api/requests", nil, &got) == 200 && len(got.Requests) == 1 && got.Requests[0].Status == status {
				return got
			}
		}
		log, _ := os.ReadFile(c.Log)
		t.Fatalf("no request with the status %s: %+v\n%s", status, got, log)
		return got
	}
	cmd := start()
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	ref := wait("waiting").Requests[0].Ref
	var d struct{ Sum string }
	if code := call("GET", "/api/requests/"+ref, nil, &d); code != 200 {
		t.Fatal(code)
	}
	if code := call("POST", "/api/requests/"+ref, map[string]any{"allow": true, "sum": d.Sum}, nil); code != 200 {
		t.Fatal(code)
	}
	key, err := gateway.LoadKey(filepath.Join(dir, "keys", "approve.key"))
	if err != nil {
		t.Fatal(err)
	}
	src := approval.Source{Path: c.Receipts, Keys: gateway.OneKey(key.Public().(ed25519.PublicKey)), Gateway: "esapprove"}
	if got, err := src.Find(strings.TrimPrefix(ref, "0.")); err != nil || got == nil || !got.Allow || got.By != "petrova" || got.Server != "esmcp" {
		t.Fatalf("the decision: %+v, %v", got, err)
	}
	cmd.Process.Kill()
	cmd.Wait()
	cmd = start()
	if got := wait("allowed"); got.Requests[0].By != "petrova" {
		t.Errorf("after a restart: %+v", got)
	}
}

// Ключ службы — ключ сервера: сервер одобрял бы сам за людей. Голова цепочки
// решений — не в каталоге с самими решениями.
func TestKeyOfItsOwn(t *testing.T) {
	_, config := site(t)
	raw, _ := os.ReadFile(config)
	same := strings.Replace(string(raw), "keys/approve.key", "mcp-key/esmcp.key", 1)
	if err := os.WriteFile(config, []byte(same), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := loadConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := newServer(c, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), `it is the key of the server "Магазин" too`) {
		t.Errorf("the key of the server: %v", err)
	}
	c.Head = filepath.Join(filepath.Dir(c.Receipts), "head")
	if err := checkFiles(config, c); err == nil || !strings.Contains(err.Error(), "lies in the directory of the receipts file") {
		t.Errorf("the head next to the decisions: %v", err)
	}
}

// Решать некому — служба говорит об этом при запуске, а не молчит до первого
// запроса.
func TestNobodyToDecide(t *testing.T) {
	dir, config := site(t)
	hash := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	people := `{"users": [{"name": "petrova", "token_sha256": "` + hash("a") + `", "access": ["approve"]},
	  {"name": "nightly", "token_sha256": "` + hash("b") + `", "access": ["approve"], "owner": "petrova"}]}`
	if err := os.WriteFile(filepath.Join(dir, "users.json"), []byte(people), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := loadConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkFiles(config, c); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	_, _, done, err := newServer(c, slog.New(slog.NewTextHandler(&log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	for _, want := range []string{"sees nobody's requests: name departments in sees of the users list\" name=petrova", "the entry is not a person's: its token cannot decide\" name=nightly", "nobody can decide"} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("no %q in the log:\n%s", want, log.String())
		}
	}
}

// -check читает то же, что запуск, и говорит, кто решает; чего прочесть нельзя,
// — отказ с причиной, а не служба, что поднялась и молчит.
func TestCheckSettings(t *testing.T) {
	check := func(t *testing.T, config string, change func(*Config)) (string, error) {
		t.Helper()
		c, err := loadConfig(config)
		if err != nil {
			t.Fatal(err)
		}
		if change != nil {
			change(c)
		}
		var out bytes.Buffer
		err = checkSettings(config, c, &out)
		return out.String(), err
	}
	hash := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	dir, config := site(t)
	people := `{"users": [{"name": "petrova", "token_sha256": "` + hash("a") + `", "access": ["approve"], "sees": ["Склад", "Продажи"]},
	  {"name": "director", "token_sha256": "` + hash("b") + `", "access": ["view", "approve"], "sees": ["*"]},
	  {"name": "ivanov", "token_sha256": "` + hash("c") + `", "access": ["llm"], "sees": ["*"]},
	  {"name": "nightly", "token_sha256": "` + hash("d") + `", "access": ["approve"], "owner": "ivanov"}]}`
	if err := os.WriteFile(filepath.Join(dir, "users.json"), []byte(people), 0o600); err != nil {
		t.Fatal(err)
	}
	// Файл замка действий агента лежит рядом с квитанциями, под той же маской, и
	// закрыт от всех, кроме сервера.
	if err := os.WriteFile(filepath.Join(dir, "mcp", "receipts.jsonl.ab12.lock"), nil, 0); err != nil {
		t.Fatal(err)
	}
	out, err := check(t, config, func(c *Config) { c.servers[0].Files = []string{filepath.Join(dir, "mcp", "receipts.jsonl*")} })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"server \"Магазин\": files of receipts: 1\n", "petrova decides about the agents of Склад, Продажи\n", "director decides about all agents\n", "its token cannot decide\" name=nightly"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "ivanov decides") || strings.Contains(out, "nobody decides") || strings.Contains(out, "time=") || strings.Contains(out, "level=INFO") {
		t.Errorf("too much is said:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "log")); !os.IsNotExist(err) {
		t.Error("-check opened the log of the service")
	}
	// Квитанций у нового сервера ещё нет: его каталог есть — и довольно.
	if out, err := check(t, config, func(c *Config) { c.servers[0].Files = []string{filepath.Join(dir, "mcp", "other.jsonl*")} }); err != nil || !strings.Contains(out, "files of receipts: 0") {
		t.Errorf("a server without receipts yet: %v\n%s", err, out)
	}
	for name, x := range map[string]struct {
		change func(*Config)
		want   string
	}{
		"no folder of the receipts": {func(c *Config) { c.servers[0].Files = []string{filepath.Join(dir, "gone", "r.jsonl*")} }, `the receipts of the server "Магазин" cannot be read`},
		"the key of a server":       {func(c *Config) { c.Key = filepath.Join(dir, "mcp-key", "esmcp.key") }, `it is the key of the server "Магазин" too`},
		"no key":                    {func(c *Config) { c.Key = filepath.Join(dir, "keys", "none") }, "none"},
		"no certificate": {func(c *Config) {
			c.TLSCert, c.TLSKey = filepath.Join(dir, "c.pem"), filepath.Join(dir, "keys", "approve.key")
		}, "tls_cert, tls_key"},
		"no users file":             {func(c *Config) { c.UsersFile = filepath.Join(dir, "none.json") }, "none.json"},
		"the head by the decisions": {func(c *Config) { c.Head = filepath.Join(filepath.Dir(c.Receipts), "head") }, "lies in the directory of the receipts file"},
	} {
		if out, err := check(t, config, x.change); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %v; want %q\n%s", name, err, x.want, out)
		}
	}
	// Файл, который не открыть: каталог на его месте не читается как файл, а
	// закрытый файл — только не root.
	if os.Geteuid() != 0 && runtime.GOOS != "windows" {
		if err := os.Chmod(filepath.Join(dir, "mcp", "receipts.jsonl"), 0); err != nil {
			t.Fatal(err)
		}
		if _, err := check(t, config, nil); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("closed receipts: %v", err)
		}
	}
	// Решать некому — это не отказ: людей добавляют и после установки.
	if err := os.WriteFile(filepath.Join(dir, "users.json"), []byte(`{"users": []}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "mcp", "receipts.jsonl"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := check(t, config, nil); err != nil || !strings.Contains(out, "nobody decides yet: a person needs approve in access") {
		t.Errorf("nobody to decide: %v\n%s", err, out)
	}
}

// У единственного, кто решает, вышел срок токена: на страницу ему не войти, и
// решать некому (п. 147) — так и сказано, а не «petrova decides».
func TestEndedTokenDecidesNothing(t *testing.T) {
	dir, config := site(t)
	hash := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	people := `{"users": [{"name": "petrova", "token_sha256": "` + hash("a") + `", "access": ["approve"], "sees": ["*"], "expires": "2020-01-01"}]}`
	if err := os.WriteFile(filepath.Join(dir, "users.json"), []byte(people), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := loadConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	var out, log bytes.Buffer
	if err := checkSettings(config, c, &out); err != nil {
		t.Fatal(err)
	}
	if s := out.String(); strings.Contains(s, "petrova decides") || !strings.Contains(s, "nobody decides yet") || !strings.Contains(s, "tokens past their term") || !strings.Contains(s, "[petrova]") {
		t.Errorf("-check:\n%s", s)
	}
	_, _, done, err := newServer(c, slog.New(slog.NewTextHandler(&log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	if !strings.Contains(log.String(), "nobody can decide") {
		t.Errorf("the start:\n%s", log.String())
	}
}

// Сам флаг -check: код выхода и вывод.
func TestMainChecks(t *testing.T) {
	dir, config := site(t)
	run := func() (string, error) {
		cmd := exec.Command(os.Args[0], "-test.run", "^TestHelperRunMain$")
		cmd.Env = append(os.Environ(), "ESAPPROVE_TEST_CONFIG="+config, "ESAPPROVE_TEST_ARGS=-check")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := run(); err != nil || !strings.Contains(out, "petrova decides about all agents") {
		t.Errorf("%v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "log")); !os.IsNotExist(err) {
		t.Errorf("-check opened the log of the service: %v", err)
	}
	if err := os.Rename(filepath.Join(dir, "mcp"), filepath.Join(dir, "gone")); err != nil {
		t.Fatal(err)
	}
	if out, err := run(); err == nil || !strings.Contains(out, `the receipts of the server "Магазин" cannot be read`) {
		t.Errorf("no folder of the receipts: %v\n%s", err, out)
	}
	if err := os.WriteFile(config, []byte(`{"listen": "127.0.0.1:0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := run(); err == nil || !strings.Contains(out, "users_file: name the list of people") {
		t.Errorf("wrong settings: %v\n%s", err, out)
	}
}

// Остановка: сигнал кончает serve без ошибки, занятый порт — с ней.
func TestServeStops(t *testing.T) {
	_, config := site(t)
	c, err := loadConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkFiles(config, c); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	h, acts, done, err := newServer(c, log)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	l, err := net.Listen("tcp", c.Listen)
	if err != nil {
		t.Fatal(err)
	}
	busy, stop := context.WithCancel(context.Background())
	if err := serve(busy, c, nil, acts, h, log); err == nil {
		t.Error("the port is taken, and serve went on")
	}
	stop() // чтение квитанций этого запуска — тоже
	l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := serve(ctx, c, nil, acts, h, log); err != nil {
		t.Errorf("a stop: %v", err)
	}
}

// P-1157: соединения, где до запроса не дошло, журнала страницы не заполняют.
func TestStrangersDoNotFillTheLogOfThePage(t *testing.T) {
	dir, config := site(t)
	c, err := loadConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := pki.NewCA("office")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := ca.Server("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if err := pair.Write(dir, "server"); err != nil {
		t.Fatal(err)
	}
	cert, err := tlsreload.Load(filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key"), tlsreload.Options{})
	if err != nil {
		t.Fatal(err)
	}
	journal := &quiettest.Journal{}
	log := slog.New(slog.NewTextHandler(journal, nil))
	h, acts, done, err := newServer(c, log)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	ctx, stop := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- serve(ctx, c, cert, acts, h, log) }()
	for until := time.Now().Add(10 * time.Second); journal.Count("esapprove is listening") == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatalf("esapprove does not listen:\n%s", journal)
		}
	}
	quiettest.Check(t, c.Listen, journal)
	stop()
	if err := <-errc; err != nil {
		t.Errorf("serve: %v", err)
	}
}

// Страница /metrics службы: показатели страницы и неудачные чтения квитанций;
// адрес занят — служба не запускается.
func TestMetricsPage(t *testing.T) {
	dir, config := site(t)
	c, err := loadConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	h, acts, done, err := newServer(c, log)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c.MetricsListen = l.Addr().String()
	if err := serve(context.Background(), c, nil, acts, h, log); err == nil || !strings.Contains(err.Error(), "metrics_listen") {
		t.Errorf("a taken address: %v", err)
	}
	l.Close()
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	errc := make(chan error, 1)
	go func() { errc <- serve(ctx, c, nil, acts, h, log) }()
	// wait — страница показателей, где для каждого выражения want есть строка.
	wait := func(want ...string) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			body := ""
			if resp, err := http.Get("http://" + c.MetricsListen + "/metrics"); err == nil {
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				body = string(b)
			}
			if !slices.ContainsFunc(want, func(line string) bool { return !regexp.MustCompile("(?m)^" + line + "$").MatchString(body) }) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("no %q on the page of metrics:\n%s", want, body)
			}
		}
	}
	wait(`esapprove_waiting\{server="Магазин"\} 1`, "esapprove_read_errors_total 0")
	// Квитанции сервера читать нельзя: каждое неудачное чтение считается, а
	// прочитанный раньше запрос со страницы не пропадает. Права файла не мешают
	// ни root, ни Windows — там этой части нет.
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		receipts := filepath.Join(dir, "mcp", "receipts.jsonl")
		if err := os.Chmod(receipts, 0); err != nil {
			t.Fatal(err)
		}
		wait(`esapprove_waiting\{server="Магазин"\} 1`, "esapprove_read_errors_total [1-9][0-9]*")
		if err := os.Chmod(receipts, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stop()
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
}
