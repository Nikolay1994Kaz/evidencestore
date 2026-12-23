package llmgate

// Показатели шлюза для Prometheus (шаг 3.3 плана для офиса, DECISIONS, п. 85):
// сколько запросов ушло к модели и куда, сколько отказано и почему, сколько
// квитанций не легло, сколько запросов идёт сейчас, сколько повёрнутых файлов
// ждёт сборщиков. Страницу /metrics отдаёт esgate (metrics_listen). Счёт
// ведётся по ходу запросов, снимок складывается в момент запроса страницы.

import (
	"sort"
	"sync"
	"sync/atomic"

	"github.com/Nikolay1994Kaz/evidencestore/internal/metrics"
)

// Почему отказано (esgate_refused_total{why}).
const (
	whyPath    = "path"    // путь или метод, которых у шлюза нет
	whySender  = "sender"  // без имени отправителя или личного токена
	whyVouch   = "vouch"   // доверенная служба не назвала того, кого шлюз пускает, или пришла не со своего адреса
	whyBusy    = "busy"    // сверх max_requests
	whyPerson  = "person"  // сверх max_requests_per_person
	whyBody    = "body"    // тело не принято: велико, не дошло
	whyReceipt = "receipt" // квитанция запроса не легла: запрос не передан
	whyRule    = "rule"    // ни одно правило не пускает человека на маршрут
	whyLimit   = "limit"   // предел правила в сутки исчерпан
)

// stats — счёт шлюза.
type stats struct {
	mu        sync.Mutex
	forwarded map[[2]string]int64 // маршрут, куда (cloud, local) → запросов
	refused   map[string]int64    // почему → отказов
	upstream  map[string]int64    // маршрут → модель не ответила
	unwritten map[string]int64    // шаг (request, response) → квитанций не легло
	vouched   map[string]int64    // доверенная служба → переданных запросов людей, которых она назвала
	exposed   map[string]int64    // вид находки → запросов, с которыми он ушёл в облако (exposed.go)
	// inFlight — запросы к модели, которые идут сейчас (между take и
	// release); rotated — повёрнутых файлов осталось после прохода чистки.
	inFlight atomic.Int64
	rotated  atomic.Int64
}

func (s *stats) add(m *map[string]int64, key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if *m == nil {
		*m = map[string]int64{}
	}
	(*m)[key]++
}

func (s *stats) forward(route, to string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.forwarded == nil {
		s.forwarded = map[[2]string]int64{}
	}
	s.forwarded[[2]string{route, to}]++
}

// Metrics — показатели шлюза на этот миг.
func (g *Gateway) Metrics() []metrics.Family {
	s := &g.stats
	s.mu.Lock()
	var fwd []metrics.Sample
	for k, v := range s.forwarded {
		fwd = append(fwd, metrics.Sample{Labels: [][2]string{{"route", k[0]}, {"to", k[1]}}, Value: float64(v)})
	}
	labeled := func(label string, m map[string]int64) []metrics.Sample {
		out := make([]metrics.Sample, 0, len(m))
		for k, v := range m {
			out = append(out, metrics.Sample{Labels: [][2]string{{label, k}}, Value: float64(v)})
		}
		return out
	}
	refused, upstream, unwritten := labeled("why", s.refused), labeled("route", s.upstream), labeled("step", s.unwritten)
	vouched, exposed := labeled("via", s.vouched), labeled("kind", s.exposed)
	s.mu.Unlock()
	for _, x := range [][]metrics.Sample{fwd, refused, upstream, unwritten, vouched, exposed} {
		sort.Slice(x, func(i, j int) bool { return labelKey(x[i]) < labelKey(x[j]) })
	}
	g.mu.Lock()
	owed := len(g.owed)
	g.mu.Unlock()
	return []metrics.Family{
		metrics.One("esgate_up", "1 while the gateway runs", metrics.Gauge, 1),
		{Name: "esgate_requests_total", Help: "requests to the models forwarded after their request receipt, by route and where they went (cloud or local)", Type: metrics.Counter, Samples: fwd},
		{Name: "esgate_refused_total", Help: "requests refused before they left, by why: path, sender, vouch (a service that vouches for people named nobody the gateway lets in, or came from another address), busy (over max_requests), person (over max_requests_per_person), body, receipt (the request receipt was not written), rule (no rule of the rules file lets the person use the route), limit (the person has used the requests a day their rule allows); a refusal by rule or limit has its receipts", Type: metrics.Counter, Samples: refused},
		{Name: "esgate_requests_vouched_total", Help: "requests forwarded for people a service named (Open WebUI), by via: the service; they are in esgate_requests_total too", Type: metrics.Counter, Samples: vouched},
		{Name: "esgate_private_to_cloud_total", Help: "requests that went to a cloud model with something private in them, by kind (iin, card, phone...): through a route without a local model, past the gateway (telemetry) or from the browser; a request with two kinds is counted in both", Type: metrics.Counter, Samples: exposed},
		{Name: "esgate_upstream_failures_total", Help: "forwarded requests the model API did not answer, by route", Type: metrics.Counter, Samples: upstream},
		{Name: "esgate_receipts_unwritten_total", Help: "receipts that could not be written, by step: a request so refused, a response kept in memory or lost", Type: metrics.Counter, Samples: unwritten},
		metrics.One("esgate_response_receipts_owed", "response receipts held in memory until the receipts file takes them", metrics.Gauge, float64(owed)),
		metrics.One("esgate_requests_in_flight", "requests to the models being handled now", metrics.Gauge, float64(s.inFlight.Load())),
		metrics.One("esgate_requests_limit", "max_requests: how many requests the gateway handles at once; 0 — no limit", metrics.Gauge, float64(cap(g.slots))),
		metrics.One("esgate_requests_limit_per_person", "max_requests_per_person: how many of them one person may hold; 0 — no limit", metrics.Gauge, float64(g.cfg.MaxPerPerson)),
		metrics.One("esgate_rotated_files", "rotated receipts files left after the last cleanup pass: waiting for the collectors, or kept without them", metrics.Gauge, float64(s.rotated.Load())),
	}
}

// labelKey — значения меток подряд: порядок вывода не зависит от карты.
func labelKey(s metrics.Sample) string {
	k := ""
	for _, l := range s.Labels {
		k += l[1] + "\x00"
	}
	return k
}
