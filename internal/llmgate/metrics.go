package llmgate

// Показатели шлюза для Prometheus (шаг 3.3 плана для офиса, DECISIONS, п. 85):
// сколько запросов ушло к модели и куда, сколько отказано и почему, сколько
// квитанций не легло, сколько запросов идёт сейчас, сколько повёрнутых файлов
// ждёт сборщиков. Страницу /metrics отдаёт esgate (metrics_listen). Счёт
// ведётся по ходу запросов, снимок складывается в момент запроса страницы.

import (
	"maps"
	"net/http"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/diskfree"
	"github.com/Nikolay1994Kaz/evidencestore/internal/metrics"
	"github.com/Nikolay1994Kaz/evidencestore/internal/setlog"
)

// Почему отказано (esgate_refused_total{why}).
const (
	whyPath    = "path"     // путь или метод, которых у шлюза нет
	whySender  = "sender"   // без имени отправителя или личного токена
	whyVouch   = "vouch"    // доверенная служба не назвала того, кого шлюз пускает, или пришла не со своего адреса
	whyBusy    = "busy"     // сверх max_requests
	whyPerson  = "person"   // сверх max_requests_per_person
	whyBody    = "body"     // тело не принято: велико, не дошло
	whyReceipt = "receipt"  // квитанция запроса не легла: запрос не передан
	whyRule    = "rule"     // ни одно правило не пускает человека на маршрут
	whyLimit   = "limit"    // предел правила в сутки исчерпан
	whyTokens  = "tokens"   // предел токенов в сутки исчерпан (tokens.go)
	whyNoTools = "no-tools" // помощник чата остался без инструментов своих баз
	whyPrivate = "private"  // личное, которое метками не закрыть, а своей модели нет (labels.go)
	// whyLocalBusy — своя модель занята, и очередь к ней полна или не дошла (turn.go).
	whyLocalBusy = "local-busy"
)

// stats — счёт шлюза.
type stats struct {
	mu        sync.Mutex
	forwarded map[[2]string]int64 // маршрут, куда (cloud, local) → запросов
	refused   map[string]int64    // почему → отказов (refusals)
	upstream  map[string]int64    // маршрут → модель не ответила
	unwritten map[string]int64    // шаг (request, response) → квитанций не легло
	recorded  map[string]int64    // действие (setlog.ActionPeople, ActionRules) → смен записано
	vouched   map[string]int64    // доверенная служба → переданных запросов людей, которых она назвала
	exposed   map[string]int64    // вид находки → запросов, с которыми он ушёл в облако (exposed.go)
	leaked    int64               // запросов, ушедших в облако с личным: с двумя видами — один
	labelled  map[string]int64    // вид находки → запросов, в которых он ушёл в облако меткой (labels.go)
	// Ответы моделей (answered): маршрут, куда ходил запрос и статус → ответов;
	// они же и вид → токенов; маршрут и куда → сколько ждали ответа целиком (took) и
	// его начала (first).
	answers     map[[3]string]int64
	tokens      map[[3]string]int64
	took, first map[[2]string]*metrics.Buckets
	// turns — сколько ждали места у своей модели, по ступеням (turnRank); предела нет —
	// пусты.
	turns [3]*metrics.Buckets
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

// expose — запрос ушёл в облако с личным видов kinds; их нет — не считается.
func (s *stats) expose(kinds []FindCount) {
	if len(kinds) == 0 {
		return
	}
	for _, k := range kinds {
		s.add(&s.exposed, k.Kind)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.leaked++
}

func (s *stats) forward(route, to string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.forwarded == nil {
		s.forwarded = map[[2]string]int64{}
	}
	s.forwarded[[2]string{route, to}]++
}

// answered — модель ответила на запрос маршрута route, ушедший к to (cloud,
// local): статус, расход токенов (u; nil — модель его не назвала) и сколько
// шёл ответ, от запроса до первого (first) и до последнего куска (took); меньше
// нуля — сколько, неизвестно. Время — только у ответов без ошибки: отказ за
// миллисекунды не делает модель быстрой. Токены входа и кэша не пересекаются, и их
// сумма — всё прочитанное: у OpenAI (api) взятое из кэша уже входит в input_tokens, у
// Anthropic — нет.
func (s *stats) answered(route, to string, api API, status int, u *usageOut, first, took time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.answers == nil {
		s.answers, s.tokens = map[[3]string]int64{}, map[[3]string]int64{}
		s.took, s.first = map[[2]string]*metrics.Buckets{}, map[[2]string]*metrics.Buckets{}
	}
	s.answers[[3]string{route, to, strconv.Itoa(status)}]++
	if u != nil {
		in := u.In
		if api != APIAnthropic {
			in -= u.CacheRead
		}
		for _, t := range []struct {
			kind string
			n    int64
		}{{"in", in}, {"out", u.Out}, {"cache", u.CacheRead + u.CacheWrite}} {
			if t.n > 0 {
				s.tokens[[3]string{route, to, t.kind}] += min(t.n, maxTokens)
			}
		}
	}
	if status == http.StatusOK {
		k := [2]string{route, to}
		timed(s.took, k, took)
		timed(s.first, k, first)
	}
}

// timed — ещё одно время d в ряд k; меньше нуля — неизвестно.
func timed(m map[[2]string]*metrics.Buckets, k [2]string, d time.Duration) {
	if d < 0 {
		return
	}
	if m[k] == nil {
		m[k] = metrics.NewBuckets(metrics.Seconds)
	}
	m[k].Observe(d.Seconds())
}

// refusals — все причины отказа, tokenKinds — все виды токенов, usualStatuses —
// чем обычно отвечают API моделей: эти ряды есть и нулём (metrics.WithZeros).
var (
	refusals      = []string{whyPath, whySender, whyVouch, whyBusy, whyPerson, whyBody, whyReceipt, whyRule, whyLimit, whyTokens, whyNoTools, whyPrivate, whyLocalBusy}
	tokenKinds    = []string{"in", "cache", "out"}
	usualStatuses = []string{"200", "400", "401", "403", "404", "413", "429", "500", "502", "503", "504", "529"}
)

// ways — куда ведут маршруты: маршрут и cloud или local. Рассказ клиентов о себе
// (telemetry.go) — всегда об облаке.
func (g *Gateway) ways() [][2]string {
	var out [][2]string
	for _, r := range g.cfg.Routes {
		if r.Local {
			out = append(out, [2]string{r.Path, "local"})
			continue
		}
		out = append(out, [2]string{r.Path, "cloud"})
		if r.Private != nil {
			out = append(out, [2]string{r.Path, "local"})
		}
	}
	return append(out, [2]string{TelemetryRoute, "cloud"})
}

// Metrics — показатели шлюза на этот миг.
func (g *Gateway) Metrics() []metrics.Family {
	ways := g.ways()
	each := func(third []string) (out [][3]string) {
		for _, w := range ways {
			for _, x := range third {
				out = append(out, [3]string{w[0], w[1], x})
			}
		}
		return out
	}
	var routes, services []string
	for _, r := range g.cfg.Routes {
		routes = append(routes, r.Path)
	}
	if g.cfg.Users != nil {
		for _, p := range g.cfg.Users.People() {
			if p.Vouches != "" { // служба, которая говорит за людей (Open WebUI)
				services = append(services, p.Name)
			}
		}
	}
	s := &g.stats
	s.mu.Lock()
	var fwd []metrics.Sample
	for k, v := range metrics.WithZeros(s.forwarded, append(ways, [2]string{BrowserRoute, "cloud"})...) {
		fwd = append(fwd, metrics.Sample{Labels: [][2]string{{"route", k[0]}, {"to", k[1]}}, Value: float64(v)})
	}
	labeled := func(label string, m map[string]int64, known ...string) []metrics.Sample {
		out := make([]metrics.Sample, 0, len(m))
		for k, v := range metrics.WithZeros(m, known...) {
			out = append(out, metrics.Sample{Labels: [][2]string{{label, k}}, Value: float64(v)})
		}
		return out
	}
	refused, upstream, unwritten := labeled("why", s.refused, refusals...), labeled("route", s.upstream, routes...), labeled("step", s.unwritten, StepRequest, StepResponse)
	vouched, exposed, leaked := labeled("via", s.vouched, services...), labeled("kind", s.exposed, allFinds...), s.leaked
	changed := []metrics.Sample{{Labels: [][2]string{{"what", setlog.People}}, Value: float64(s.recorded[setlog.ActionPeople])}, {Labels: [][2]string{{"what", setlog.Rules}}, Value: float64(s.recorded[setlog.ActionRules])}}
	hidden := labeled("kind", s.labelled, slices.Sorted(maps.Keys(labelOf))...)
	three := func(third string, m map[[3]string]int64, known [][3]string) []metrics.Sample {
		out := make([]metrics.Sample, 0, len(m))
		for k, v := range metrics.WithZeros(m, known...) {
			out = append(out, metrics.Sample{Labels: [][2]string{{"route", k[0]}, {"to", k[1]}, {third, k[2]}}, Value: float64(v)})
		}
		return out
	}
	answers, tokens := three("status", s.answers, each(usualStatuses)), three("kind", s.tokens, each(tokenKinds))
	times := func(m map[[2]string]*metrics.Buckets) (out []metrics.Sample) {
		for _, k := range slices.SortedFunc(maps.Keys(m), func(a, b [2]string) int { return slices.Compare(a[:], b[:]) }) {
			out = append(out, m[k].Samples([][2]string{{"route", k[0]}, {"to", k[1]}})...)
		}
		return out
	}
	took, first := times(s.took), times(s.first)
	s.mu.Unlock()
	for _, x := range [][]metrics.Sample{fwd, refused, upstream, unwritten, vouched, exposed, hidden, answers, tokens} {
		sort.Slice(x, func(i, j int) bool { return labelKey(x[i]) < labelKey(x[j]) })
	}
	g.mu.Lock()
	owed := len(g.owed)
	g.mu.Unlock()
	fams := append([]metrics.Family{
		metrics.One("esgate_up", "1 while the gateway runs", metrics.Gauge, 1),
		{Name: "esgate_requests_total", Help: "requests to the models forwarded after their request receipt, by route and where they went (cloud or local)", Type: metrics.Counter, Samples: fwd},
		{Name: "esgate_refused_total", Help: "requests refused before they left, by why: path, sender, vouch (a service that vouches for people named nobody the gateway lets in, or came from another address), busy (over max_requests), person (over max_requests_per_person), body, receipt (the request receipt was not written), rule (no rule of the rules file lets the person use the route), limit (the person has used the requests a day their rule allows), tokens (the tokens a day it allows), no-tools (the chat's assistant has lost all its systems), private (what no label can stand for, on a route without a local model), local-busy (the office's own model is busy, over max_local_requests, and the request found no place in the queue or did not wait for its turn); a refusal by rule, limit, tokens, no-tools or private has its receipts", Type: metrics.Counter, Samples: refused},
		{Name: "esgate_requests_vouched_total", Help: "requests forwarded for people a service named (Open WebUI), by via: the service; they are in esgate_requests_total too", Type: metrics.Counter, Samples: vouched},
		{Name: "esgate_private_to_cloud_total", Help: "requests that went to a cloud model with something private in them, by kind (iin, card, phone...): through a route without a local model, past the gateway (telemetry) or from the browser; one whose connection broke off before an answer may have got there and counts too; a request with two kinds is counted in both", Type: metrics.Counter, Samples: exposed},
		metrics.One("esgate_private_to_cloud_requests_total", "requests that went to a cloud model with something private in them, or may have gone (the connection broke off before an answer), each counted once", metrics.Counter, float64(leaked)),
		{Name: "esgate_private_labelled_total", Help: "requests that went to a cloud model with labels in place of something private, by kind: a route with labels; a request with two kinds is counted in both", Type: metrics.Counter, Samples: hidden},
		{Name: "esgate_upstream_failures_total", Help: "requests the model API did not answer, by route: there was no connection, or it broke off before an answer", Type: metrics.Counter, Samples: upstream},
		{Name: "esgate_answers_total", Help: "answers of the models, by route, where the request went (cloud or local) and the HTTP status; a model that gave no answer is in esgate_upstream_failures_total", Type: metrics.Counter, Samples: answers},
		{Name: "esgate_answer_seconds", Help: "how long an answer without an error took, from the moment the request reached the gateway to the last piece of the answer, by route and where the request went; none for telemetry: it tells of a whole turn of an agent", Type: metrics.Histogram, Samples: took},
		{Name: "esgate_first_token_seconds", Help: "how long it took until the first piece of such an answer came (a word, a thought or a call of a tool), from the moment the request reached the gateway, by route and where the request went; only answers that come as a stream", Type: metrics.Histogram, Samples: first},
		{Name: "esgate_tokens_total", Help: "tokens of the answers, as the models counted them (an answer the model gave no count for is estimated from its text), by route, where the request went and kind: in (read anew), cache (read from the model's cache or written to it), out (written); in and cache together are all the model read", Type: metrics.Counter, Samples: tokens},
		{Name: "esgate_receipts_unwritten_total", Help: "receipts that could not be written, by step: a request so refused, a response kept in memory or lost", Type: metrics.Counter, Samples: unwritten},
		{Name: "esgate_settings_changes_total", Help: "changes of the users file and of the rules file that the gateway has recorded in its receipts, by what: people or rules; the first look at a file counts too", Type: metrics.Counter, Samples: changed},
		metrics.One("esgate_response_receipts_owed", "response receipts held in memory until the receipts file takes them", metrics.Gauge, float64(owed)),
		metrics.One("esgate_requests_in_flight", "requests to the models being handled now", metrics.Gauge, float64(s.inFlight.Load())),
		metrics.One("esgate_requests_limit", "max_requests: how many requests the gateway handles at once; 0 — no limit", metrics.Gauge, float64(cap(g.slots))),
		metrics.One("esgate_requests_limit_per_person", "max_requests_per_person: how many of them one person may hold; 0 — no limit", metrics.Gauge, float64(g.cfg.MaxPerPerson)),
		metrics.One("esgate_rotated_files", "rotated receipts files left after the last cleanup pass: waiting for the collectors, or kept without them", metrics.Gauge, float64(s.rotated.Load())),
	}, append(g.downMetrics(), g.turnMetrics()...)...)
	if free, size, err := diskfree.Of(filepath.Dir(g.cfg.ReceiptsPath)); err == nil {
		fams = append(fams,
			metrics.One("esgate_disk_free_bytes", "free space on the disk of the receipts file: on a full disk the gateway refuses every request", metrics.Gauge, float64(free)),
			metrics.One("esgate_disk_size_bytes", "size of that disk", metrics.Gauge, float64(size)))
	}
	return fams
}

// labelKey — значения меток подряд: порядок вывода не зависит от карты.
func labelKey(s metrics.Sample) string {
	k := ""
	for _, l := range s.Labels {
		k += l[1] + "\x00"
	}
	return k
}
