package llmgate

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/metrics"
)

// metricOf — значение показателя name с метками labels (пары имя, значение);
// -1 — такого нет.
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

// ⭐ Шаг 3.3: показатели шлюза — сколько запросов ушло и куда, сколько
// отказано и почему, сколько квитанций не легло; страница — в формате
// Prometheus.
func TestMetricsCountRequestsRefusalsAndReceipts(t *testing.T) {
	b := newBench(t, plainAPI, func(c *Config) { c.MaxBody = int64(len(askBody)) + 64 })
	b.ask()
	b.ask()
	if resp, _ := b.post("/nowhere/v1/messages", askBody, askHeaders); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("an unknown path: %d", resp.StatusCode)
	}
	if resp, _ := b.post(msgPath, askBody, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("no sender: %d", resp.StatusCode)
	}
	big := strings.Replace(askBody, `"max_tokens":1024`, `"max_tokens":1024,"pad":"`+strings.Repeat("x", 200)+`"`, 1)
	if resp, _ := b.post(msgPath, big, askHeaders); resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("a body over the limit: %d", resp.StatusCode)
	}
	m := b.g.Metrics()
	for _, c := range []struct {
		name   string
		labels []string
		want   float64
	}{
		{"esgate_up", nil, 1},
		{"esgate_requests_total", []string{"route", "/anthropic", "to", "cloud"}, 2},
		{"esgate_refused_total", []string{"why", "path"}, 1},
		{"esgate_refused_total", []string{"why", "sender"}, 1},
		{"esgate_refused_total", []string{"why", "body"}, 1},
		{"esgate_refused_total", []string{"why", "receipt"}, -1},
		{"esgate_receipts_unwritten_total", []string{"step", "request"}, -1},
		{"esgate_requests_in_flight", nil, 0},
		{"esgate_requests_limit", nil, 0},
		{"esgate_response_receipts_owed", nil, 0},
	} {
		if got := metricOf(m, c.name, c.labels...); got != c.want {
			t.Errorf("%s%v = %v, want %v", c.name, c.labels, got, c.want)
		}
	}
	var page bytes.Buffer
	if err := metrics.Write(&page, m); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		`esgate_requests_total{route="/anthropic",to="cloud"} 2`,
		`esgate_refused_total{why="body"} 1`,
		"# TYPE esgate_refused_total counter",
	} {
		if !strings.Contains(page.String(), line+"\n") {
			t.Errorf("the page has no line %q:\n%s", line, page.String())
		}
	}
}

// Квитанция запроса не легла — отказ «receipt» и незаписанная квитанция
// запроса; модель не ответила — сбой у маршрута.
func TestMetricsCountUnwrittenReceiptsAndUpstreamFailures(t *testing.T) {
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) { t.Error("the request reached the model API") },
		func(c *Config) {
			c.ReceiptsPath = filepath.Join(filepath.Dir(c.ReceiptsPath), "dir")
			if err := os.Mkdir(c.ReceiptsPath, 0o700); err != nil {
				t.Fatal(err)
			}
		})
	if resp, _ := b.post(msgPath, askBody, askHeaders); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("no receipt: %d", resp.StatusCode)
	}
	m := b.g.Metrics()
	if metricOf(m, "esgate_refused_total", "why", "receipt") != 1 || metricOf(m, "esgate_receipts_unwritten_total", "step", "request") != 1 ||
		metricOf(m, "esgate_requests_total", "route", "/anthropic", "to", "cloud") != -1 {
		t.Fatalf("a request whose receipt was not written: %+v", m)
	}

	u := newBench(t, func(w http.ResponseWriter, r *http.Request) {})
	u.up.Close()
	if resp, _ := u.post(msgPath, askBody, askHeaders); resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("the model API is down: %d", resp.StatusCode)
	}
	u.g.Wait()
	m = u.g.Metrics()
	if metricOf(m, "esgate_upstream_failures_total", "route", "/anthropic") != 1 || metricOf(m, "esgate_requests_total", "route", "/anthropic", "to", "cloud") != 1 {
		t.Fatalf("an upstream failure: %+v", m)
	}
}
