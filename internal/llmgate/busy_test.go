package llmgate

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ⭐ Шаг 3.2: сверх предела запрос к модели сразу получает 503 с
// Retry-After — тип ошибки «перегружен», модель его не видит, квитанции у
// него нет. Место освободилось — запрос снова проходит. Отказы — одной
// строкой журнала в минуту, со счётом.
func TestRequestsOverTheLimitAreRefused(t *testing.T) {
	release := make(chan struct{})
	reached := make(chan struct{}, 4)
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		reached <- struct{}{}
		<-release
		plainAPI(w, r)
	}, func(c *Config) { c.MaxRequests = 2 })
	l := b.logTo()
	// Отпустить модель — на любом пути из теста, до закрытия серверов
	// стенда: они ждут конца запросов.
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	defer free()
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, _ := b.post(msgPath, askBody, askHeaders)
			if resp.StatusCode != http.StatusOK {
				t.Errorf("a request within the limit: %d", resp.StatusCode)
			}
		}()
	}
	for range 2 {
		select {
		case <-reached:
		case <-time.After(10 * time.Second):
			t.Fatal("the requests within the limit did not reach the model")
		}
	}
	// Сверх предела ответ — сразу: клиент с коротким сроком, чтобы
	// пропущенный к модели запрос не повесил тест (модель держит ответ).
	quick := &http.Client{Timeout: 5 * time.Second}
	for range 3 {
		req, _ := http.NewRequest(http.MethodPost, b.front.URL+msgPath, strings.NewReader(askBody))
		for k, v := range askHeaders {
			req.Header.Set(k, v)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := quick.Do(req)
		if err != nil {
			free()
			t.Fatalf("over the limit, no answer at once: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		var e struct {
			Error struct{ Type string } `json:"error"`
		}
		_ = json.Unmarshal(body, &e)
		if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != "5" || e.Error.Type != "overloaded_error" ||
			resp.Header.Get("X-Should-Retry") == "false" {
			free()
			t.Fatalf("over the limit: %d, Retry-After %q, %s", resp.StatusCode, resp.Header.Get("Retry-After"), body)
		}
	}
	m := b.g.Metrics()
	if metricOf(m, "esgate_refused_total", "why", "busy") != 3 || metricOf(m, "esgate_requests_in_flight") != 2 || metricOf(m, "esgate_requests_limit") != 2 {
		free()
		t.Fatalf("metrics over the limit: busy %v, in flight %v, limit %v", metricOf(m, "esgate_refused_total", "why", "busy"),
			metricOf(m, "esgate_requests_in_flight"), metricOf(m, "esgate_requests_limit"))
	}
	free()
	if n := b.hits.Load(); n != 2 {
		t.Fatalf("the model saw %d requests, want the two within the limit", n)
	}
	if n := l.count("over the limit of requests at once"); n != 1 {
		t.Fatalf("log lines about the refusals: %d, want one a minute", n)
	}
	wg.Wait()
	b.ask()
	if n := len(b.chain()); n != 6 {
		t.Fatalf("receipts: %d, want 6 — none for the refused requests", n)
	}
	if n := metricOf(b.g.Metrics(), "esgate_requests_in_flight"); n != 0 {
		t.Fatalf("in flight after all answered: %v", n)
	}
}

// Без предела (0) места не считаются: запросов сколько угодно.
// Отрицательный предел — отказ.
func TestNoLimitWithoutMaxRequests(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	if _, err := New(Config{Routes: DefaultRoutes(), UserHeader: "x-es-user", ReceiptsPath: filepath.Join(t.TempDir(), "gate.jsonl"), Key: key, Gateway: "g", MaxRequests: -1}, nil); err == nil || !strings.Contains(err.Error(), "max requests") {
		t.Fatalf("a negative limit: %v", err)
	}
	b := newBench(t, plainAPI)
	if b.g.slots != nil {
		t.Fatal("slots without a limit")
	}
	for range 3 {
		b.ask()
	}
	resp, _ := b.post(msgPath, askBody, askHeaders)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
}
