package view

// Показатели страницы для Prometheus (шаг 3.3 плана для офиса, DECISIONS,
// п. 85): запросы API, отказы и почему, что прочитано из файлов шлюза и
// сколько не цело. Страницу /metrics отдаёт esview (metrics_listen).

import (
	"sort"
	"sync"

	"github.com/Nikolay1994Kaz/evidencestore/internal/metrics"
)

// viewStats — счёт страницы.
type viewStats struct {
	mu      sync.Mutex
	api     map[string]int64 // что спрашивали (status, requests…) → запросов
	refused map[string]int64 // почему (token, busy, view_log, pass) → отказов
}

func (s *viewStats) add(m *map[string]int64, key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if *m == nil {
		*m = map[string]int64{}
	}
	(*m)[key]++
}

func samples(label string, m map[string]int64) []metrics.Sample {
	out := make([]metrics.Sample, 0, len(m))
	for k, v := range m {
		out = append(out, metrics.Sample{Labels: [][2]string{{label, k}}, Value: float64(v)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Labels[0][1] < out[j].Labels[0][1] })
	return out
}

// Metrics — показатели страницы на этот миг; сводку списка (Summary)
// спрашивает здесь же: список в базе недоступен — esview_list_up 0.
func (s *Server) Metrics() []metrics.Family {
	s.stats.mu.Lock()
	api, refused := samples("what", s.stats.api), samples("why", metrics.WithZeros(s.stats.refused, "token", "busy", "view_log", "pass"))
	s.stats.mu.Unlock()
	fams := []metrics.Family{
		metrics.One("esview_up", "1 while the page runs", metrics.Gauge, 1),
		{Name: "esview_api_requests_total", Help: "API requests answered past the token, by what was asked", Type: metrics.Counter, Samples: api},
		{Name: "esview_refused_total", Help: "API requests refused, by why: token (no valid token), busy (over max_requests), view_log (the line of the view log was not written), pass (a link that opens the page was used twice or too late)", Type: metrics.Counter, Samples: refused},
	}
	if s.acts != nil {
		broken := metrics.Family{Name: "esview_action_receipts_not_intact", Help: "receipts of the servers that act (esmcp) whose signature or link failed, by server", Type: metrics.Gauge}
		for _, src := range s.acts.Status().Sources {
			broken.Samples = append(broken.Samples, metrics.Sample{Labels: [][2]string{{"server", src.Name}}, Value: float64(src.NotIntact)})
		}
		fams = append(fams, broken)
	}
	st, err := s.src.Summary()
	fams = append(fams, metrics.One("esview_list_up", "1 if the list answered (the database is reachable)", metrics.Gauge, metrics.Bool(err == nil)))
	if err != nil {
		return fams
	}
	if expected, silent, ok := s.silence(); ok {
		fams = append(fams,
			metrics.One("esview_people", "people on the users list who may use the gateway", metrics.Gauge, float64(expected)),
			metrics.One("esview_people_silent", "of them, those with no request at all or none for silent_days", metrics.Gauge, float64(silent)))
	}
	last := 0.0
	if !st.Last.IsZero() {
		last = float64(st.Last.Unix())
	}
	return append(fams,
		metrics.One("esview_receipts", "gateway receipts read from the files", metrics.Gauge, float64(st.Receipts)),
		metrics.One("esview_receipts_not_intact", "receipts whose signature or link failed, or that the list could not hold", metrics.Gauge, float64(st.NotIntact)),
		metrics.One("esview_requests", "requests in the list", metrics.Gauge, float64(st.Requests)),
		metrics.One("esview_last_receipt_timestamp_seconds", "when the newest receipt read was written; 0 before the first", metrics.Gauge, last),
	)
}
