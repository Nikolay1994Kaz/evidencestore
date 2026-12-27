package view

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/metrics"
)

func metricOf(fams []metrics.Family, name string, labels ...string) float64 {
	for _, f := range fams {
		if f.Name != name {
			continue
		}
	next:
		for _, s := range f.Samples {
			if len(s.Labels)*2 != len(labels) {
				continue
			}
			for i, l := range s.Labels {
				if l[0] != labels[2*i] || l[1] != labels[2*i+1] {
					continue next
				}
			}
			return s.Value
		}
	}
	return -1
}

// failingSummary — список, сводка которого не отвечает (база недоступна).
type failingSummary struct{ *Index }

func (failingSummary) Summary() (Status, error) { return Status{}, errors.New("the database is down") }

// ⭐ Шаг 3.3: показатели страницы — запросы API по тому, что спрашивали,
// отказы и почему, что прочитано и сколько не цело.
func TestServerMetrics(t *testing.T) {
	g := newGate(t)
	g.ask("ivanov", "вопрос", "ответ")
	g.ask("petrov", "ещё", "да")
	tok, sum, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	ix := g.index()
	views, err := OpenViewLog(filepath.Join(t.TempDir(), "views.jsonl"), nil)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServerWith(ix, ServerConfig{TokenSHA256: sum, Views: views, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	get := func(path, token string) int {
		r, _ := http.NewRequest("GET", ts.URL+path, nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	get("/api/requests", tok)
	get("/api/requests?user=ivanov", tok)
	get("/api/status", tok)
	get("/api/status", "wrong")
	// Журнал просмотров перестал писаться: данных нет, отказ — view_log.
	views.f.Close()
	if code := get("/api/requests?user=petrov", tok); code != http.StatusServiceUnavailable {
		t.Fatalf("a view that cannot be logged: %d", code)
	}
	m := srv.Metrics()
	for _, c := range []struct {
		name   string
		labels []string
		want   float64
	}{
		{"esview_up", nil, 1},
		{"esview_api_requests_total", []string{"what", "requests"}, 3},
		{"esview_api_requests_total", []string{"what", "status"}, 1},
		{"esview_refused_total", []string{"why", "token"}, 1},
		{"esview_refused_total", []string{"why", "view_log"}, 1},
		{"esview_refused_total", []string{"why", "busy"}, 0},
		{"esview_refused_total", []string{"why", "pass"}, 0},
		{"esview_action_receipts_not_intact", nil, -1}, // серверов у страницы нет
		{"esview_list_up", nil, 1},
		{"esview_receipts", nil, 4},
		{"esview_requests", nil, 2},
		{"esview_receipts_not_intact", nil, 0},
		{"esview_last_receipt_timestamp_seconds", nil, float64(g.at.Unix())},
	} {
		if got := metricOf(m, c.name, c.labels...); got != c.want {
			t.Errorf("%s%v = %v, want %v", c.name, c.labels, got, c.want)
		}
	}

	down, err := NewServerWith(failingSummary{ix}, ServerConfig{TokenSHA256: sum})
	if err != nil {
		t.Fatal(err)
	}
	if m := down.Metrics(); metricOf(m, "esview_list_up") != 0 || metricOf(m, "esview_receipts") != -1 {
		t.Fatalf("the list does not answer: %+v", m)
	}
}
