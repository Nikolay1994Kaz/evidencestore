package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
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

// ⭐ Тревога от настроек до человека (DECISIONS, п. 132): запрос с ИИН уходит в
// облако по маршруту без своей модели, и бот Telegram пишет об этом
// руководителю — кто и с чем, со ссылкой на карточку; ИИН в сообщении нет.
// Очередь лежит рядом с квитанциями, показатели говорят о доставке.
func TestNotifyTellsOfPrivateDataInTheCloud(t *testing.T) {
	got := make(chan string, 4)
	bot := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m struct {
			Chat any    `json:"chat_id"`
			Text string `json:"text"`
		}
		_ = json.NewDecoder(r.Body).Decode(&m)
		got <- fmt.Sprint(r.URL.Path, " ", m.Chat, "\n", m.Text)
		io.WriteString(w, `{"ok": true}`)
	}))
	defer bot.Close()
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if raw, _ := io.ReadAll(r.Body); bytes.Contains(raw, []byte("обрыв")) {
			panic(http.ErrAbortHandler)
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"m","type":"message","role":"assistant","content":[{"type":"text","text":"ок"}],"stop_reason":"end_turn"}`)
	}))
	defer model.Close()
	dir := t.TempDir()
	if _, err := gateway.GenerateKey(filepath.Join(dir, "gate.key")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "gate.json")
	body := fmt.Sprintf(`{"listen": "127.0.0.1:0", "receipts": "receipts/gate.jsonl", "key": "gate.key", "gateway": "office",
		"routes": [{"path": "/anthropic", "api": "anthropic", "upstream": %q}],
		"notify": {"to": [{"type": "telegram", "token": "123:secret", "chat": "42", "url": %q}], "kinds": ["iin"], "language": "ru", "page": "https://view.office.example:8096/"}}`, model.URL, bot.URL)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&log, nil))
	key, err := gateway.LoadKey(cfg.Key)
	if err != nil {
		t.Fatal(err)
	}
	gc := gateConfig(cfg, nil, nil, key)
	raised, err := openAlerts(cfg, &gc, logger)
	if err != nil {
		t.Fatal(err)
	}
	g, err := llmgate.New(gc, logger)
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewServer(g)
	ask := func(user, text string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, front.URL+"/anthropic/v1/messages", strings.NewReader(`{"model":"m","messages":[{"role":"user","content":"`+text+`"}]}`))
		req.Header.Set("x-es-user", user)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	told := func(words string) {
		t.Helper()
		select {
		case m := <-got:
			if !strings.HasPrefix(m, "/bot123:secret/sendMessage 42\nevidencestore, office: "+words) ||
				!strings.Contains(m, "\nhttps://view.office.example:8096/#req=") || strings.Contains(m, "900101300017") {
				t.Errorf("the message: %s; want %s", m, words)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("no message")
		}
	}
	ask("ivanov", "карта 4111 1111 1111 1111") // не из kinds: тревоги нет
	ask("ivanov", "клиент с ИИН 900101300017")
	told("личное ушло в облако\nivanov, /anthropic\nнашлось: ИИН\n")
	ask("petrova", "обрыв: клиент с ИИН 900101300017") // P-1068
	told("личное могло уйти в облако: связь оборвалась до ответа\npetrova, /anthropic\nнашлось: ИИН\n")
	front.Close()
	g.Wait()
	shown := func() string {
		var names []string
		for _, f := range raised.metrics(g.Metrics)() {
			if strings.HasPrefix(f.Name, "esgate_alerts") {
				names = append(names, fmt.Sprint(f.Name, " ", f.Samples[0].Labels[0][1], " ", f.Samples[0].Value))
			}
		}
		return strings.Join(names, "; ")
	}
	// Получатель уже ответил, а отметка об отправке ложится следом: ждём её.
	const sent = "esgate_alerts_waiting telegram 0; esgate_alerts_target_failing telegram 0"
	for end := time.Now().Add(10 * time.Second); shown() != sent && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
	if s := shown(); s != sent {
		t.Errorf("metrics: %s", s)
	}
	raised.Close()
	line, err := os.ReadFile(filepath.Join(dir, "receipts", "alerts.jsonl"))
	if err != nil || bytes.Count(line, []byte("\n")) != 2 || !bytes.Contains(line, []byte(`"user":"ivanov"`)) || bytes.Count(line, []byte(`"broke_off":true`)) != 1 || bytes.Contains(line, []byte("900101300017")) {
		t.Errorf("the queue: %v %s", err, line)
	}
	if s := log.String(); strings.Count(s, "private data went to the cloud") != 1 || strings.Count(s, "private data may have gone to the cloud") != 1 {
		t.Errorf("the log of the gateway: %s", s)
	}
	if strings.Contains(log.String(), "123:secret") || strings.Contains(log.String(), "900101300017") {
		t.Errorf("a secret or a value in the log: %s", log.String())
	}
	if len(got) != 0 {
		t.Errorf("one more message: %s", <-got)
	}
}

// -notify-test: сообщение каждому получателю; один не принял — код 1 и причина
// без ключа.
func TestNotifyTest(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"ok": false, "description": "bot was kicked from the chat"}`)
	}))
	defer bad.Close()
	var texts []string
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		texts = append(texts, string(raw))
	}))
	defer good.Close()
	cfg := &Config{Gateway: "esgate"}
	var out, errs bytes.Buffer
	if code := notifyTest(cfg, &out, &errs); code != 1 || !strings.Contains(errs.String(), `no "notify" section`) {
		t.Errorf("without the section: %d %s", code, errs.String())
	}
	errs.Reset()
	cfg.Notify = &NotifyConfig{Language: "ru"}
	cfg.Notify.To = append(cfg.Notify.To, targets(t, fmt.Sprintf(`[{"type": "slack", "url": %q}, {"type": "telegram", "token": "123:secret", "chat": "42", "url": %q}]`, good.URL, bad.URL))...)
	if code := notifyTest(cfg, &out, &errs); code != 1 || !strings.Contains(out.String(), "slack: the target took the message") ||
		!strings.Contains(errs.String(), "telegram: not delivered") || !strings.Contains(errs.String(), "bot was kicked") || strings.Contains(errs.String(), "secret") {
		t.Errorf("one refuses: %d\n%s\n%s", code, out.String(), errs.String())
	}
	if len(texts) != 1 || !strings.Contains(texts[0], "это проверка тревог") {
		t.Errorf("the message: %v", texts)
	}
	cfg.Notify.To = cfg.Notify.To[:1]
	if code := notifyTest(cfg, &out, &errs); code != 0 {
		t.Errorf("all take it: %d", code)
	}
}

func targets(t *testing.T, raw string) (to []alert.Target) {
	t.Helper()
	if err := json.Unmarshal([]byte(raw), &to); err != nil {
		t.Fatal(err)
	}
	if err := alert.ValidateTargets(to); err != nil {
		t.Fatal(err)
	}
	return to
}

// Раздел notify проверяется при чтении настроек, все ошибки разом; -check
// говорит, кому и о чём тревоги, — без ключей и адресов.
func TestNotifySettings(t *testing.T) {
	load := func(notify string) (*Config, string, error) {
		_, path := checkBench(t, func(body string) string {
			return strings.Replace(body, `"listen"`, `"notify": `+notify+`, "listen"`, 1)
		})
		cfg, err := loadConfig(path)
		return cfg, path, err
	}
	for notify, want := range map[string]string{
		`{}`: "name at least one target",
		`{"to": [{"type": "telegram", "token": "1:a"}]}`:                                                             "telegram needs token",
		`{"to": [{"type": "sms"}]}`:                                                                                  `type "sms"`,
		`{"to": [{"type": "slack", "url": "https://h.example/x"}], "language": "kk"}`:                                `notify.language "kk": en or ru`,
		`{"to": [{"type": "slack", "url": "https://h.example/x"}], "every_minutes": -1}`:                             "notify.every_minutes -1",
		`{"to": [{"type": "slack", "url": "https://h.example/x"}], "every_minutes": 99999}`:                          "from 0 to 10080",
		`{"to": [{"type": "slack", "url": "https://h.example/x"}], "page": "view.office"}`:                           "notify.page",
		`{"to": [{"type": "slack", "url": "https://h.example/x"}], "page": "https://view.office/?t=1"}`:              "notify.page",
		`{"to": [{"type": "slack", "url": "https://h.example/x"}], "kind": ["iin"]}`:                                 `unknown field "kind"`,
		`{"to": [{"type": "slack", "url": "https://h.example/x"}, {"type": "slack", "url": "https://i.example/x"}]}`: `two notify targets are called "slack"`,
	} {
		if _, _, err := load(notify); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", notify, err, want)
		}
	}
	cfg, path, err := load(`{"to": [{"type": "slack", "url": "https://h.example/secret"}, {"name": "boss", "type": "telegram", "token": "1:secret", "chat": "7"}], "kinds": ["iin", "card"], "every_minutes": 30}`)
	if err != nil {
		t.Fatal(err)
	}
	_, lines, err := check(cfg, path)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(lines, "\n")
	if want := "alerts about private data in the cloud (iin, card) -> slack, boss (telegram), at most one in 30 minutes about a person and a kind"; !strings.Contains(text, want) || strings.Contains(text, "secret") {
		t.Errorf("-check: %s", text)
	}
	if cfg.Notify.File != filepath.Join(filepath.Dir(cfg.Receipts), "alerts.jsonl") {
		t.Errorf("the queue: %s", cfg.Notify.File)
	}
	// Вид, которого проверка не знает, — отказ, как при запуске.
	cfg, path, err = load(`{"to": [{"type": "slack", "url": "https://h.example/x"}], "kinds": ["инн"]}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := check(cfg, path); err == nil || !strings.Contains(err.Error(), `"инн"`) {
		t.Errorf("an unknown kind: %v", err)
	}
}
