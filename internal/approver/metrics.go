package approver

// Показатели страницы одобрений для Prometheus: сколько запросов ждёт
// человека и как давно, что люди решили и за сколько, сколько раз решить
// пытались без права. Имён здесь нет: кто решил и о чьём агенте — в решениях и
// на самой странице.

import (
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
	"github.com/Nikolay1994Kaz/evidencestore/internal/metrics"
	"github.com/Nikolay1994Kaz/evidencestore/internal/view"
)

// Почему страница отказала (esapprove_refused_total{why}).
const (
	whyToken  = "token"      // нет годного токена
	whyPerson = "not-person" // токен агента или службы
	whyOwn    = "own"        // человек решал об изменении своего агента
	whyNotAll = "resume"     // пустить агентов снова хотел не тот, кто остановил, и не тот, кто видит всех
)

// decisionSeconds — границы корзин для времени решения: от секунд до суток,
// дольше запрос не ждёт (approval.Wait).
var decisionSeconds = []float64{5, 15, 30, 60, 120, 300, 900, 1800, 3600, 7200, 14400, 28800, 86400}

// stats — счёт страницы с запуска.
type stats struct {
	mu      sync.Mutex
	decided map[string]int64 // Allowed, Denied → решений
	refused map[string]int64
	took    *metrics.Buckets // от запроса до решения
}

func (s *stats) refuse(why string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refused[why]++
}

func (s *stats) decide(allow bool, waited time.Duration) {
	what := Denied
	if allow {
		what = Allowed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.decided[what]++
	s.took.Observe(waited.Seconds())
}

// waiting — запросы, о которых ещё никто не решил: сколько их у каждого
// сервера и когда спросил самый старый (нулевое время — ни одного).
func (s *Server) waiting(now time.Time) (n map[string]int, oldest time.Time) {
	n = map[string]int{}
	newer, before := map[[3]string]bool{}, "" // о чём спрошено позже: список — от новых к старым
	for {
		acts := s.cfg.Actions.List(view.ActionQuery{Asks: true, From: now.Add(-approval.Wait), Before: before, Limit: 500})
		for _, a := range acts {
			about := [3]string{a.Source, a.Agent, a.Ask.Sum}
			s.mu.Lock()
			d := s.last(a)
			s.mu.Unlock()
			if st, _ := status(a, d, now, newer[about]); st == Waiting && a.Intact {
				n[a.Source]++
				oldest = a.Time
			}
			newer[about] = newer[about] || a.Intact
		}
		if len(acts) < 500 {
			return n, oldest
		}
		before = acts[len(acts)-1].Ref
	}
}

// Metrics — показатели страницы на этот миг.
func (s *Server) Metrics() []metrics.Family {
	now := s.cfg.Now()
	n, oldest := s.waiting(now)
	st := s.cfg.Actions.Status()
	wait := metrics.Family{Name: "esapprove_waiting", Help: "requests of agents nobody has decided on yet, by server", Type: metrics.Gauge}
	for _, src := range st.Sources { // и ноль: ряд не должен пропадать, когда всё решено
		wait.Samples = append(wait.Samples, metrics.Sample{Labels: [][2]string{{"server", src.Name}}, Value: float64(n[src.Name])})
	}
	age := 0.0
	if !oldest.IsZero() {
		age = max(0, now.Sub(oldest).Seconds())
	}
	stopped := 0.0
	if h, err := s.stops.Now(); h != nil && err == nil {
		stopped = 1
	}
	t := &s.stats
	t.mu.Lock()
	defer t.mu.Unlock()
	by := func(label string, m map[string]int64, known ...string) []metrics.Sample {
		var out []metrics.Sample
		m = metrics.WithZeros(m, known...)
		for _, k := range slices.Sorted(maps.Keys(m)) {
			out = append(out, metrics.Sample{Labels: [][2]string{{label, k}}, Value: float64(m[k])})
		}
		return out
	}
	return []metrics.Family{
		metrics.One("esapprove_up", "1 while the page of approvals runs", metrics.Gauge, 1),
		wait,
		metrics.One("esapprove_waiting_oldest_seconds", "how long the oldest of them waits; 0 when none does", metrics.Gauge, age),
		{Name: "esapprove_decisions_total", Help: "decisions of people, by decision: allowed or denied", Type: metrics.Counter, Samples: by("decision", t.decided, Allowed, Denied)},
		{Name: "esapprove_decision_seconds", Help: "how long a request had waited when a person decided", Type: metrics.Histogram, Samples: t.took.Samples(nil)},
		{Name: "esapprove_refused_total", Help: "attempts the page refused, by why: token (no valid token), not-person (the token of an agent or a service), own (a change of the person's own agent), resume (the agents were stopped by somebody else, and the person does not see everybody)", Type: metrics.Counter, Samples: by("why", t.refused, whyToken, whyPerson, whyOwn, whyNotAll)},
		metrics.One("esapprove_agents_stopped", "1 while the agents are stopped by a person: no server that follows this page does anything for them", metrics.Gauge, stopped),
		metrics.One("esapprove_receipts_not_intact", "receipts of the servers whose signature or link failed: a request among them cannot be decided on", metrics.Gauge, float64(st.NotIntact)),
	}
}
