package view

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// heldSource — список, который держит запрос списка, пока тест не отпустит.
type heldSource struct {
	*Index
	in      chan struct{}
	release chan struct{}
}

func (h heldSource) ListRequests(q Query) ([]Entry, error) {
	h.in <- struct{}{}
	<-h.release
	return h.Index.ListRequests(q)
}

// ⭐ Шаг 3.2: сверх предела запрос API сразу получает 503 с Retry-After,
// без токена — по-прежнему 401; место освободилось — отвечает.
func TestServerRefusesRequestsOverTheLimit(t *testing.T) {
	g := newGate(t)
	g.ask("ivanov", "вопрос", "ответ")
	tok, sum, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	src := heldSource{Index: g.index(), in: make(chan struct{}, 1), release: make(chan struct{})}
	srv, err := NewServerWith(src, ServerConfig{TokenSHA256: sum, MaxRequests: 1, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	// Отпустить держащий запрос — на любом пути из теста, до ts.Close: он
	// ждёт конца запросов.
	var once sync.Once
	free := func() { once.Do(func() { close(src.release) }) }
	defer free()
	get := func(path, token string) (*http.Response, string) {
		r, _ := http.NewRequest("GET", ts.URL+path, nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	done := make(chan int)
	go func() {
		resp, _ := get("/api/requests", tok)
		done <- resp.StatusCode
	}()
	select {
	case <-src.in:
	case <-time.After(10 * time.Second):
		t.Fatal("the first request did not reach the list")
	}
	resp, body := get("/api/status", tok)
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != "2" || !strings.Contains(body, "too many requests at once") {
		t.Fatalf("over the limit: %d, Retry-After %q, %s", resp.StatusCode, resp.Header.Get("Retry-After"), body)
	}
	if resp, _ := get("/api/status", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("without a token over the limit: %d", resp.StatusCode)
	}
	if resp, _ := get("/", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("the page itself over the limit: %d", resp.StatusCode)
	}
	if m := srv.Metrics(); metricOf(m, "esview_refused_total", "why", "busy") != 1 || metricOf(m, "esview_refused_total", "why", "token") != 1 {
		t.Errorf("metrics over the limit: %+v", m)
	}
	free()
	if code := <-done; code != http.StatusOK {
		t.Fatalf("the held request: %d", code)
	}
	if resp, _ := get("/api/status", tok); resp.StatusCode != http.StatusOK {
		t.Fatalf("after the slot is free: %d", resp.StatusCode)
	}
	if _, err := NewServerWith(g.index(), ServerConfig{TokenSHA256: sum, MaxRequests: -1}); err == nil {
		t.Fatal("a negative limit is taken")
	}
}
