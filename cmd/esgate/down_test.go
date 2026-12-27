package main

// Облако недоступно — своя модель (DECISIONS, п. 148): настройка when_down,
// тревога администратору, остановка, пока запросы ждут облако. Сама замена —
// тесты internal/llmgate.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/llmgate"
)

func TestConfigWhenDown(t *testing.T) {
	const paths = `"listen": "127.0.0.1:8787", "receipts": "r.jsonl", "key": "k"`
	load := func(more string) (*Config, error) {
		return loadConfig(writeConfig(t, `{`+paths+`, "routes": [{"path": "/cloud", "api": "openai", "upstream": "https://api.example.com/v1"`+more+`}]}`))
	}
	for more, want := range map[string]string{
		`, "private": "http://127.0.0.1:11434/v1", "private_model": "qwen3:4b"`:                       "route /cloud -> https://api.example.com/v1, private requests -> http://127.0.0.1:11434/v1 as qwen3:4b",
		`, "private": "http://127.0.0.1:11434/v1", "private_model": "qwen3:4b", "when_down": "local"`: "route /cloud -> https://api.example.com/v1, private requests -> http://127.0.0.1:11434/v1 as qwen3:4b, and every request while api.example.com does not answer",
	} {
		c, err := load(more)
		if err != nil {
			t.Fatalf("%s: %v", more, err)
		}
		if got := routeText(c, c.routes[0]); got != want {
			t.Errorf("-check says %q, want %q", got, want)
		}
		if down := c.routes[0].WhenDown == llmgate.WhenDownLocal; down != strings.Contains(more, "when_down") {
			t.Errorf("%s: when_down is %q", more, c.routes[0].WhenDown)
		}
	}
	// Отказ называет ключ настроек, а не поле маршрута шлюза.
	for more, want := range map[string]string{
		`, "when_down": "local"`: `/cloud: when_down "local" without private`,
		`, "private": "http://127.0.0.1:11434/v1", "when_down": "cloud"`:                `/cloud: when_down "cloud"`,
		`, "private": "http://127.0.0.1:11434/v1", "when_down": true`:                   "when_down",
		`, "local": true, "private": "http://127.0.0.1:11434/v1", "when_down": "local"`: "local",
	} {
		if _, err := load(more); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want an error naming %q", more, err, want)
		}
	}
}

// Тревога об облаке доходит до человека словами, на языке notify.language, и
// без имени файла настроек или ключа; -check о ней говорит.
func TestNotifyTellsThatTheCloudDoesNotAnswer(t *testing.T) {
	got := make(chan string, 4)
	bot := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m struct{ Text string }
		_ = json.NewDecoder(r.Body).Decode(&m)
		got <- m.Text
	}))
	defer bot.Close()
	at := time.Date(2026, 12, 27, 14, 3, 20, 0, time.Local)
	down := llmgate.CloudEvent{At: at, Since: at.Add(-time.Minute), Route: "/cloud", Upstream: "api.example.com", Why: llmgate.WhyUnreachable, Local: true}
	refuses := down
	refuses.Route, refuses.Why, refuses.Local = "/claude", "status 529", false
	up := down
	up.At, up.Up = at.Add(25*time.Hour), true
	// Одна модель маршрута: перегружена, рвёт связь до ответа, снова отвечает.
	busy := down
	busy.Model, busy.Why = "big-model", llmgate.WhyOverloaded
	cut := busy
	cut.Why = llmgate.WhyUnreachable
	back := busy
	back.At, back.Up, back.Last = up.At, true, up.At.Add(-5*time.Minute)
	// Ночью её никто не спрашивал.
	morning := back
	morning.Last = at.Add(9 * time.Minute)
	for _, lang := range []struct{ language, down, refuses, up, busy, cut, back, morning string }{
		{"en",
			"the model API of the route /cloud (api.example.com) has not answered since 2026-12-27 14:02 (it cannot be reached). The requests of this route go to the office's own model until it does",
			"the model API of the route /claude (api.example.com) has not answered since 2026-12-27 14:02 (it refuses with the status 529). The requests of this route get no answer until it does",
			"the model API of the route /cloud (api.example.com) answers again; it did not from 2026-12-27 14:02 to 2026-12-28 15:03",
			"the model big-model of the route /cloud (api.example.com) has not answered since 2026-12-27 14:02 (it is overloaded). The requests to it go to the office's own model until it does",
			"the model big-model of the route /cloud (api.example.com) has not answered since 2026-12-27 14:02 (the connection breaks before an answer). The requests to it go to the office's own model until it does",
			"the model big-model of the route /cloud (api.example.com) answers again; it did not from 2026-12-27 14:02 to 2026-12-28 15:03",
			"the model big-model of the route /cloud (api.example.com) answers again; it did not from 2026-12-27 14:02 to 2026-12-27 14:12, and nobody asked it after that until 2026-12-28 15:03"},
		{"ru",
			"облако маршрута /cloud (api.example.com) не отвечает с 2026-12-27 14:02 (до него не дойти). Запросы этого маршрута пока идут к нашей модели",
			"облако маршрута /claude (api.example.com) не отвечает с 2026-12-27 14:02 (отказ с кодом 529). Запросы этого маршрута пока остаются без ответа",
			"облако маршрута /cloud (api.example.com) снова отвечает; не отвечало с 2026-12-27 14:02 до 2026-12-28 15:03",
			"модель big-model маршрута /cloud (api.example.com) не отвечает с 2026-12-27 14:02 (она перегружена). Запросы к ней пока идут к нашей модели",
			"модель big-model маршрута /cloud (api.example.com) не отвечает с 2026-12-27 14:02 (связь рвётся до ответа). Запросы к ней пока идут к нашей модели",
			"модель big-model маршрута /cloud (api.example.com) снова отвечает; не отвечала с 2026-12-27 14:02 до 2026-12-28 15:03",
			"модель big-model маршрута /cloud (api.example.com) снова отвечает; не отвечала с 2026-12-27 14:02 до 2026-12-27 14:12, а потом до 2026-12-28 15:03 её никто не спрашивал"},
	} {
		dir := t.TempDir()
		cfg := &Config{Gateway: "office", Receipts: filepath.Join(dir, "gate.jsonl")}
		cfg.Notify = &NotifyConfig{Language: lang.language, File: filepath.Join(dir, "alerts.jsonl"), To: targets(t, fmt.Sprintf(`[{"type": "slack", "url": %q}]`, bot.URL))}
		if text := strings.Join(notifyText(cfg), "\n"); !strings.Contains(text, "alerts about a model API that has not answered for a minute, and when it answers again -> slack") {
			t.Errorf("-check: %s", text)
		}
		var log bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&log, nil))
		var gc llmgate.Config
		raised, err := openAlerts(cfg, &gc, logger)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			x          llmgate.CloudEvent
			kind, want string
		}{{down, alert.KindCloudDown, lang.down}, {refuses, alert.KindCloudDown, lang.refuses}, {up, alert.KindCloudUp, lang.up},
			{busy, alert.KindCloudDown, lang.busy}, {cut, alert.KindCloudDown, lang.cut}, {back, alert.KindCloudUp, lang.back}, {morning, alert.KindCloudUp, lang.morning}} {
			gc.CloudDown(c.x)
			select {
			case m := <-got:
				if !strings.Contains(m, "office") || !strings.HasSuffix(m, "• "+c.kind+": "+c.want) {
					t.Errorf("%s: the message\n%s\nwant its end\n%s: %s", lang.language, m, c.kind, c.want)
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("%s: no message", lang.language)
			}
		}
		raised.Close()
		if log.Len() > 0 && strings.Contains(log.String(), "ERROR") {
			t.Errorf("the log: %s", log.String())
		}
	}
}

// Агент ждёт, вернётся ли облако, — остановка шлюза его не ждёт: он сразу
// получает отказ, и serve кончается.
func TestServeStopsWhileAnAgentWaitsForTheCloud(t *testing.T) {
	own := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("the own model was asked: %s", r.URL.Path)
	}))
	defer own.Close()
	free := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().String()
	}
	dir, addr := t.TempDir(), free()
	if _, err := gateway.GenerateKey(filepath.Join(dir, "k")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "gate.json")
	if err := os.WriteFile(path, fmt.Appendf(nil, `{"listen": %q, "receipts": "receipts/gate.jsonl", "key": "k",
		"routes": [{"path": "/claude", "api": "anthropic", "upstream": "http://127.0.0.1:9", "private": %q, "when_down": "local"}]}`, addr, own.URL), 0o600); err != nil {
		t.Fatal(err)
	}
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
	ln, g, err := open(cfg, gateConfig(cfg, nil, nil, key), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Своё соединение на каждый запрос: запасное, открытое клиентом и не
	// занятое, остановка сервера ждала бы 5 секунд (net/http, Shutdown).
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	served := make(chan error, 1)
	go func() { served <- serve(ctx, cfg, ln, nil, g, nil, slog.New(slog.DiscardHandler)) }()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if resp, err := client.Get("http://" + addr + "/healthz"); err == nil {
			resp.Body.Close()
			break
		}
		if time.Now().After(end) {
			t.Fatal("the gateway does not listen")
		}
	}
	answer := make(chan string, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/claude/v1/messages", strings.NewReader(`{"model":"m","messages":[{"role":"user","content":"привет"}]}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("x-es-user", "ivanov")
		resp, err := client.Do(req)
		if err != nil {
			answer <- err.Error()
			return
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		answer <- fmt.Sprint(resp.StatusCode, " ", string(raw))
	}()
	down := func() bool {
		for _, f := range g.Metrics() {
			if f.Name == "esgate_cloud_down" {
				return f.Samples[0].Value == 1
			}
		}
		return false
	}
	for end := time.Now().Add(10 * time.Second); !down(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the gateway does not know that the cloud is down")
		}
	}
	select {
	case a := <-answer:
		t.Fatalf("the agent did not wait: %s", a)
	case <-time.After(300 * time.Millisecond):
	}
	start := time.Now()
	cancel()
	if err := <-served; err != nil {
		t.Errorf("serve: %v", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("the stop took %v", d)
	}
	if a := <-answer; !strings.HasPrefix(a, "502 ") || !strings.Contains(a, "is stopping") {
		t.Errorf("the agent got %s", a)
	}
}
