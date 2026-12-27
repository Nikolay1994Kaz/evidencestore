package approver

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/metrics"
)

func (b *bench) page() string {
	b.t.Helper()
	var out bytes.Buffer
	if err := metrics.Write(&out, b.s.Metrics()); err != nil {
		b.t.Fatal(err)
	}
	return out.String()
}

func (b *bench) has(when string, lines ...string) {
	b.t.Helper()
	page := b.page()
	for _, l := range lines {
		if !strings.Contains(page, l+"\n") {
			b.t.Errorf("%s: no line %q", when, l)
		}
	}
	if b.t.Failed() {
		b.t.Fatal(page)
	}
}

// Сколько запросов ждёт и как давно, что решили и за сколько, кого страница не
// пустила. Решённый запрос ждать перестаёт, и ряд сервера остаётся с нулём;
// просроченный — не ждёт. Имён на странице показателей нет.
func TestMetrics(t *testing.T) {
	b := newBench(t)
	b.has("nobody asked", `esapprove_decisions_total{decision="allowed"} 0`, `esapprove_decisions_total{decision="denied"} 0`,
		`esapprove_refused_total{why="own"} 0`, `esapprove_refused_total{why="not-person"} 0`, `esapprove_refused_total{why="token"} 0`)
	b.has("nobody asked", `esapprove_up 1`, `esapprove_waiting{server="Магазин"} 0`, `esapprove_waiting_oldest_seconds 0`, `esapprove_decision_seconds_count 0`)
	first := b.ask(x, "ivanov", map[string]any{"sql": "DELETE FROM cart"}, 60)
	b.now = b.now.Add(10 * time.Minute)
	second := b.ask(y, "ivanov", map[string]any{"sql": "DELETE FROM orders"}, 70)
	b.has("two wait", `esapprove_waiting{server="Магазин"} 2`, `esapprove_waiting_oldest_seconds 600`)
	if code, why := b.decide("t-petrova", first, true, ""); code != 200 {
		t.Fatal(code, why)
	}
	b.has("one is decided", `esapprove_waiting{server="Магазин"} 1`, `esapprove_waiting_oldest_seconds 0`, `esapprove_decisions_total{decision="allowed"} 1`,
		`esapprove_decision_seconds_bucket{le="5"} 0`, `esapprove_decision_seconds_bucket{le="300"} 0`, `esapprove_decision_seconds_bucket{le="900"} 1`, `esapprove_decision_seconds_sum 600`)
	if code, why := b.decide("t-petrova", second, false, "нет"); code != 200 {
		t.Fatal(code, why)
	}
	// Свой запрос, токен агента, без токена.
	if code, _ := b.decide("t-ivanov", second, true, ""); code != 403 {
		t.Fatalf("own agent: %d", code)
	}
	for tok, want := range map[string]int{"t-nightly": 403, "": 401, "t-nobody": 401} {
		if code := b.call(tok, "GET", "/api/requests", nil, nil); code != want {
			t.Fatalf("token %q: %d, want %d", tok, code, want)
		}
	}
	b.has("all are decided", `esapprove_waiting{server="Магазин"} 0`, `esapprove_decisions_total{decision="allowed"} 1`, `esapprove_decisions_total{decision="denied"} 1`,
		`esapprove_refused_total{why="own"} 1`, `esapprove_refused_total{why="not-person"} 1`, `esapprove_refused_total{why="token"} 2`, `esapprove_receipts_not_intact 0`)
	b.ask("20261222T100002Z-aabbccddeeff", "ivanov", map[string]any{"sql": "DELETE FROM payments"}, 80)
	b.now = b.now.Add(25 * time.Hour)
	b.has("nobody decided in a day", `esapprove_waiting{server="Магазин"} 0`, `esapprove_waiting_oldest_seconds 0`)
	for _, no := range []string{"ivanov", "petrova", "nightly"} {
		if strings.Contains(b.page(), no) {
			t.Errorf("the page names %s", no)
		}
	}
}

// Агент спросил о том же ещё раз — ждёт один запрос, а не два.
func TestMetricsOfARepeatedRequest(t *testing.T) {
	b := newBench(t)
	b.ask(x, "ivanov", map[string]any{"sql": "DELETE FROM cart"}, 60)
	b.now = b.now.Add(time.Minute)
	b.ask(y, "ivanov", map[string]any{"sql": "DELETE FROM cart"}, 60)
	waiting := 0
	for _, r := range b.requests("t-petrova") {
		if r.Status == Waiting {
			waiting++
		}
	}
	if waiting != 1 {
		t.Fatalf("%d requests wait on the page", waiting)
	}
	b.has("the same twice", `esapprove_waiting{server="Магазин"} 1`, `esapprove_waiting_oldest_seconds 0`)
}
