package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/llmgate"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// P-1133: порт шлюза открыт, пока он читает свои квитанции.

// startBench — настройки шлюза: одна модель, и каждому — два запроса в сутки. tokens —
// токены ivanov и petrova.
func startBench(t *testing.T) (path string, tokens [2]string) {
	t.Helper()
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"model":"m","choices":[{"message":{"role":"assistant","content":"ok"}}]}`)
	}))
	t.Cleanup(model.Close)
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer free.Close()
	dir := t.TempDir()
	if _, err := gateway.GenerateKey(filepath.Join(dir, "k")); err != nil {
		t.Fatal(err)
	}
	var sums [2]string
	for i := range tokens {
		tokens[i], sums[i] = users.NewToken()
	}
	path = filepath.Join(dir, "gate.json")
	for name, body := range map[string]string{
		path: fmt.Sprintf(`{"listen": %q, "receipts": "receipts/gate.jsonl", "key": "k", "users_file": "users.json", "policy": "rules.json",
			"routes": [{"path": "/llm", "api": "openai", "upstream": "%s/v1", "local": true}]}`, free.Addr(), model.URL),
		filepath.Join(dir, "users.json"): `{"users": [{"name": "ivanov", "token_sha256": "` + sums[0] + `", "access": ["llm"]}, {"name": "petrova", "token_sha256": "` + sums[1] + `", "access": ["llm"]}]}`,
		filepath.Join(dir, "rules.json"): `{"rules": [{"service": "llm", "who": "*", "route": "/llm", "limit": "2/day"}]}`,
	} {
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return path, tokens
}

// started — настройки path, прочитанные так, как их читает запуск.
func started(t *testing.T, path string) (*Config, llmgate.Config) {
	t.Helper()
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := prepareFiles(cfg); err != nil {
		t.Fatal(err)
	}
	key, err := gateway.LoadKey(cfg.Key)
	if err != nil {
		t.Fatal(err)
	}
	people, err := loadPeople(cfg, path, nil)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := loadRules(cfg, cfg.Policy, nil)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, gateConfig(cfg, people, rules, key)
}

// syncLog — журнал шлюза, который читают, пока он пишется.
type syncLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *syncLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *syncLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// answer — ответ шлюза: код и начало тела; -1 — ответа нет.
func answer(client *http.Client, addr, token string) (int, string) {
	req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/llm/chat/completions", strings.NewReader(`{"model":"m","messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-es-token", token)
	resp, err := client.Do(req)
	if err != nil {
		return -1, err.Error()
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

// ⭐ Перезапуск посреди дня: пока шлюз читает квитанции, соединение не отвергается, а
// запрос ждёт — и ответ на него уже знает, сколько запросов человек сделал до
// перезапуска. «esgate is listening» — после чтения.
func TestARequestWaitsWhileTheReceiptsAreRead(t *testing.T) {
	path, tokens := startBench(t)
	noon := time.Date(2026, 12, 27, 12, 0, 0, 0, time.Local)
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 30 * time.Second}
	// run — шлюз от запуска до остановки; reading зовётся, когда он взялся за квитанции.
	run := func(reading func()) (log *syncLog, addr string, stop func()) {
		cfg, gc := started(t, path)
		var once sync.Once
		gc.Now = func() time.Time { once.Do(reading); return noon }
		log = &syncLog{}
		l := slog.New(slog.NewTextHandler(log, nil))
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			ln, g, err := open(cfg, gc, l)
			if err == nil {
				err = serve(ctx, cfg, ln, nil, g, nil, l)
			}
			done <- err
		}()
		stop = sync.OnceFunc(func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("the gateway: %v", err)
			}
		})
		t.Cleanup(stop)
		return log, cfg.Listen, stop
	}
	const ready = "esgate is listening"
	listens := func(log *syncLog) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); !strings.Contains(log.String(), ready); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("the gateway does not listen:\n%s", log)
			}
		}
	}

	log, addr, stop := run(func() {})
	listens(log)
	for range 2 {
		if code, body := answer(client, addr, tokens[0]); code != http.StatusOK {
			t.Fatalf("before the restart: %d %s", code, body)
		}
	}
	stop()

	reads, goOn := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(goOn) })
	log, addr, _ = run(func() { close(reads); <-goOn })
	t.Cleanup(release) // раньше остановки: она ждёт, пока шлюз дочитает
	select {
	case <-reads:
	case <-time.After(20 * time.Second):
		t.Fatal("the gateway does not read its receipts")
	}
	type got struct {
		code int
		body string
	}
	var early [2]chan got
	for i := range early {
		early[i] = make(chan got, 1)
		go func() { code, body := answer(client, addr, tokens[i]); early[i] <- got{code, body} }()
	}
	select {
	case a := <-early[0]:
		t.Fatalf("ivanov did not wait: %d %s", a.code, a.body)
	case a := <-early[1]:
		t.Fatalf("petrova did not wait: %d %s", a.code, a.body)
	case <-time.After(300 * time.Millisecond):
	}
	if s := log.String(); strings.Contains(s, ready) {
		t.Fatalf("the log says that the gateway is ready while it reads:\n%s", s)
	}
	release()
	if a := <-early[0]; a.code != http.StatusForbidden || !strings.Contains(a.body, "2 requests a day") {
		t.Errorf("ivanov, whose two requests of the day are made: %d %s", a.code, a.body)
	}
	if a := <-early[1]; a.code != http.StatusOK {
		t.Errorf("petrova, who came while the gateway was reading: %d %s", a.code, a.body)
	}
	if read, on := strings.Index(log.String(), "are read from the receipts"), strings.Index(log.String(), ready); read < 0 || on < read {
		t.Errorf("the order in the log (%d, %d):\n%s", read, on, log)
	}
}

// Порт занят, или настройки не те — запуск кончается, и порт не остаётся открытым. О
// занятом порте шлюз говорит, не читая квитанций.
func TestTheStartEndsOnATakenPortAndOnWrongSettings(t *testing.T) {
	path, _ := startBench(t)
	cfg, gc := started(t, path)
	gc.Now = func() time.Time { t.Error("the receipts are read though the port is taken"); return time.Now() }
	taken, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		t.Fatal(err)
	}
	quiet := slog.New(slog.DiscardHandler)
	if _, _, err := open(cfg, gc, quiet); !errors.As(err, new(portError)) || !strings.Contains(err.Error(), "listen tcp "+cfg.Listen) {
		t.Errorf("a taken port: %v", err)
	}
	taken.Close()

	gc.Now, gc.MaxText = nil, -1
	if _, _, err := open(cfg, gc, quiet); err == nil || errors.As(err, new(portError)) || !strings.Contains(err.Error(), "max_text") {
		t.Errorf("wrong settings: %v", err)
	}
	again, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		t.Fatalf("the port is left open: %v", err)
	}
	again.Close()
}

// Сама программа, своим процессом: -check порта не трогает — он и должен быть занят
// шлюзом, который работает, — а запуск на занятом порте кончается кодом 1 и словами о
// порте, без «esgate is listening».
func TestCheckOpensNoPort(t *testing.T) {
	const argsEnv = "ES_TEST_ESGATE_ARGS"
	if args, ok := os.LookupEnv(argsEnv); ok {
		os.Args, flag.CommandLine = append([]string{"esgate"}, strings.Split(args, "\n")...), flag.NewFlagSet("esgate", flag.ExitOnError)
		main()
		os.Exit(0)
	}
	path, _ := startBench(t)
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	taken, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (int, string) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, self, "-test.run", "^"+t.Name()+"$")
		cmd.Env = append(os.Environ(), argsEnv+"="+strings.Join(args, "\n"))
		out, err := cmd.CombinedOutput()
		if err != nil && !errors.As(err, new(*exec.ExitError)) {
			t.Fatal(err)
		}
		return cmd.ProcessState.ExitCode(), string(out)
	}
	if code, out := run("-config", path, "-check"); code != 0 || !strings.Contains(out, "ok: the gateway starts with these settings") {
		t.Errorf("-check beside a gateway that runs: %d\n%s", code, out)
	}
	if code, out := run("-config", path); code != 1 || !strings.Contains(out, "error: listen tcp "+cfg.Listen+": bind: ") || strings.Contains(out, "esgate is listening") {
		t.Errorf("a start on a taken port: %d\n%s", code, out)
	}
}
