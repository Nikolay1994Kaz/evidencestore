package llmgate

// ОЧЕРЕДЬ К СВОЕЙ МОДЕЛИ (DECISIONS, п. 171).
//
// Облако отвечает всем разом, а своя модель — скольким успевает: видеокарта одна, и
// нередко это один запрос за раз. Остальных её сервер ставит в очередь сам, но в свою:
// по порядку прихода, на сотни мест и не зная, кто спрашивает. Агент с десятком
// субагентов занимает её надолго, и вопрос с личным, которому в облако нельзя, ждёт за
// ними — и за заголовками чужих разговоров.
//
// С Config.MaxLocal к одной своей модели уходит не больше стольких запросов разом, а
// остальные ждут здесь.
//
// КТО ПЕРВЫЙ (turnRank). Личное: больше ему идти некуда. Потом прочие вопросы — на
// маршруте к своей модели и те, на которые не ответило облако. Последними — служебные
// запросы чата, ответа которых никто не ждёт: заголовок разговора, метки, подсказки.
// Внутри ступени люди чередуются (round): второй запрос одного человека — после первых
// запросов всех остальных, сколько бы он их ни прислал и когда бы ни начал. Вперёд и с
// личным проходят по одному: субагенты разговора, в который попал пароль, стоят с
// вопросами, иначе один такой разговор закрыл бы модель всему офису.
//
// ОЧЕРЕДЬ КОРОТКАЯ. Ждут в ней не дольше LocalWait: честное «занята, повторите через
// минуту» лучше, чем вопрос, который крутится десять минут и не дождётся. Кто за это время
// своей очереди не увидит, узнаёт сразу: шлюз знает, сколько модель отвечает в последнее
// время (held) и сколько запросов впереди (soon; п. 172). Служебное ждёт дольше
// (serviceWait): его никто не ждёт, и отказывать ему незачем.
//
// Число мест можно и назвать (Config.LocalQueue). Тогда, когда их нет, отказ получает тот,
// кому идти последним, а не тот, кто пришёл последним: личное вытеснит чужой заголовок.
//
// Отказ — 503 с Retry-After, без квитанции, как всякий отказ за предел (busy.go): запрос
// никуда не ушёл, а Claude Code и Codex повторят его сами. Сколько ждал тот, кто
// дождался, — в квитанции запроса (waited_ms).
//
// Очередь — у адреса модели, а не у маршрута: к одной видеокарте обычно ведут несколько.
// Подсчёт токенов (count_tokens) в ней не стоит: его делает не модель.

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/metrics"
)

const (
	// DefaultLocalWait — сколько запрос ждёт своей очереди (Config.LocalWait).
	DefaultLocalWait = time.Minute
	// serviceWait — сколько ждёт служебный запрос. Заголовок разговора нужен и через
	// несколько минут, а занять модель раньше вопроса ему нельзя.
	serviceWait = 10 * time.Minute
	// graceAfter — служебный запрос встаёт в очередь на столько позже. Чат просит
	// заголовок вместе с первым вопросом и чуть раньше него: у свободной модели, которая
	// отвечает по одному, первое слово ждало бы заголовка (п. 172).
	graceAfter = 2 * time.Second
	// localRetry — через сколько секунд клиенту повторить (Retry-After). Дольше, чем у
	// прочих отказов за предел: место у модели освобождается не чаще.
	localRetry = 15
	// stallAfter — сколько клиент, которому отвечает своя модель, может не брать ответ.
	// Видно это, когда полны буферы сети, — через мегабайты; дальше место держал бы он,
	// пока не сдастся TCP, четверть часа, а оно бывает и одно.
	stallAfter = time.Minute
)

// turnRank — кому место раньше.
type turnRank int

const (
	turnPrivate turnRank = iota // личное и разговор с ним
	turnQuestion
	turnService // служебное, чего никто не ждёт
)

// turnNames — они же в показателе esgate_local_wait_seconds.
var turnNames = []string{"private", "question", "service"}

// unwatched — служебные запросы Open WebUI, ответа которых человек не ждёт. Прочие —
// запрос к поиску, выбор инструмента — часть его вопроса: ответ начнётся после них.
var unwatched = []string{"title_generation", "tags_generation", "follow_up_generation", "emoji_generation", "autocomplete_generation"}

// rankOf — на какую ступень идёт запрос ex.
func rankOf(ex *exchange) turnRank {
	switch {
	case slices.Contains(unwatched, ex.class):
		return turnService
	case ex.private != nil:
		return turnPrivate
	}
	return turnQuestion
}

// Сколько место занимают вопрос и служебный запрос, пока шлюз этого не видел (turns.held).
var firstHeld = [2]time.Duration{15 * time.Second, 3 * time.Second}

// turns — места у одной своей модели и очередь к ним.
type turns struct {
	// places — скольким она отвечает разом. room — сколько может ждать; 0 — все, кто
	// дождётся (soon).
	places, room int

	mu      sync.Mutex
	busy    int // мест занято
	waiting []*waiter
	// has — сколько запросов у каждого человека и у модели, и в очереди. round — круг,
	// до которого дошла очередь: с него начинает тот, кто пришёл сейчас, и чужого
	// прошлого не навёрстывает.
	has   map[comer]int
	round int
	// held — сколько место в последнее время занимают вопрос и служебный запрос:
	// скользящее среднее.
	held [2]time.Duration
}

// comer — чей запрос и с чем он пришёл.
type comer struct {
	user string
	rank turnRank
}

// kind — который это запрос в turns.held.
func (c comer) kind() int {
	if c.rank == turnService {
		return 1
	}
	return 0
}

// waiter — запрос, который ждёт: на ступени at, на круге round. mine: true — место его;
// false — его вытеснили.
type waiter struct {
	comer
	at    turnRank
	round int
	mine  chan bool
}

// before — место w раньше, чем x.
func (w *waiter) before(x *waiter) bool {
	return w.at < x.at || w.at == x.at && w.round < x.round
}

func newTurns(places, room int) *turns {
	return &turns{places: places, room: room, has: map[comer]int{}, held: firstHeld}
}

// Чем кончилось ожидание (turns.wait).
type turnEnd int

const (
	turnMine turnEnd = iota // место есть: вернуть его — done
	turnFull                // в очереди нет места
	turnLate                // не дождался
	turnGone                // клиент ушёл
	turnStop                // шлюз останавливается
)

// wait занимает место для запроса who — сразу или когда дойдёт очередь, не дольше most.
func (q *turns) wait(ctx, life context.Context, who comer, most time.Duration) turnEnd {
	w, end := q.join(who, most)
	if w == nil {
		return end
	}
	return q.await(ctx, life, w, most)
}

// await ждёт в очереди за w.
func (q *turns) await(ctx, life context.Context, w *waiter, most time.Duration) (end turnEnd) {
	timer := time.NewTimer(most)
	defer timer.Stop()
	select {
	case mine := <-w.mine:
		if !mine {
			return turnFull
		}
		return turnMine
	case <-timer.C:
		end = turnLate
	case <-ctx.Done():
		end = turnGone
	case <-life.Done():
		end = turnStop
	}
	if q.leave(w) {
		return end
	}
	// Решилось тем же мигом: место его или он вытеснен.
	switch mine := <-w.mine; {
	case !mine:
		return turnFull
	case end == turnLate:
		return turnMine
	}
	q.done(w.comer, 0)
	return end
}

// join занимает место или встаёт в очередь (w), если в ней есть место или запрос дождётся
// своего за most. w == nil — ответ в end: место есть или ждать нечего.
func (q *turns) join(who comer, most time.Duration) (w *waiter, end turnEnd) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.busy < q.places { // пока есть места, очереди нет
		q.busy++
		q.has[who]++
		return nil, turnMine
	}
	w = &waiter{comer: who, mine: make(chan bool, 1)}
	w.at, w.round = q.stand(who)
	i := sort.Search(len(q.waiting), func(i int) bool { return w.before(q.waiting[i]) })
	if q.room > 0 && i >= q.room || q.room == 0 && !q.soon(i, most) {
		return nil, turnFull
	}
	q.has[who]++
	q.waiting = slices.Insert(q.waiting, i, w)
	if last := len(q.waiting) - 1; q.room > 0 && last >= q.room {
		out := q.waiting[last]
		q.waiting = slices.Delete(q.waiting, last, last+1)
		q.forget(out.comer)
		out.mine <- false
	}
	return w, turnMine
}

// soon — дождётся ли за most тот, перед кем в очереди i запросов. Сколько осталось тем, кому
// модель отвечает сейчас, неизвестно — в среднем половина. По одному на место ждёт кто
// угодно: среднее — не обещание, и с долгими ответами очереди иначе не было бы вовсе. Под
// q.mu.
func (q *turns) soon(i int, most time.Duration) bool {
	ahead := time.Duration(0)
	for _, w := range q.waiting[:i] {
		ahead += q.held[w.kind()]
	}
	return i < q.places || q.held[0]/2+ahead/time.Duration(q.places) <= most
}

// stand — куда встаёт запрос who: ступень и круг. Второй запрос человека с личным стоит
// с вопросами. Служебные своего же разговора вопрос не отодвигают. Под q.mu.
func (q *turns) stand(who comer) (at turnRank, round int) {
	n := q.has[who]
	switch {
	case who.rank == turnQuestion:
		n += q.has[comer{who.user, turnPrivate}]
	case who.rank == turnPrivate && n > 0:
		return turnQuestion, q.round + n + q.has[comer{who.user, turnQuestion}]
	}
	return who.rank, q.round + n
}

// leave — w больше не ждёт. false — поздно: его уже позвали или вытеснили.
func (q *turns) leave(w *waiter) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	i := slices.Index(q.waiting, w)
	if i < 0 {
		return false
	}
	q.waiting = slices.Delete(q.waiting, i, i+1)
	q.forget(w.comer)
	return true
}

// done — ответ на запрос who кончился: место берёт первый в очереди. took — сколько who
// его занимал; ноль — не занимал.
func (q *turns) done(who comer, took time.Duration) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if h := &q.held[who.kind()]; took > 0 {
		*h = (3**h + took) / 4
	}
	q.forget(who)
	if len(q.waiting) == 0 {
		q.busy--
		return
	}
	w := q.waiting[0]
	q.waiting = slices.Delete(q.waiting, 0, 1)
	q.round = max(q.round, w.round)
	w.mine <- true
}

// forget — одним запросом у who меньше. Под q.mu.
func (q *turns) forget(who comer) {
	if q.has[who]--; q.has[who] <= 0 {
		delete(q.has, who)
	}
}

// load — сколько запросов у модели и сколько ждут.
func (q *turns) load() (busy, waiting int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.busy, len(q.waiting)
}

// serverOf — чья это очередь: хост и порт адреса модели. У своей машины много имён, и
// localhost с 127.0.0.1 — один сервер.
func serverOf(u *url.URL) string {
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if ip := net.ParseIP(host); host == "localhost" || ip != nil && ip.IsLoopback() {
		host = "127.0.0.1"
	}
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return net.JoinHostPort(host, port)
}

// ownServers — адреса своих моделей у маршрутов: куда уходит личное и куда ведёт
// маршрут local.
func ownServers(routes []Route) (out []string) {
	for _, r := range routes {
		for _, u := range []*url.URL{r.Private, r.Upstream} {
			if u == nil || u == r.Upstream && !r.Local {
				continue
			}
			if s := serverOf(u); !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	return out
}

// turn — место у своей модели для запроса ex, который уходит к ней; остальным оно не
// нужно. free возвращает его, когда ответ кончился. ok == false — места нет, и клиент
// получил отказ.
func (g *Gateway) turn(w http.ResponseWriter, r *http.Request, t *target, ex *exchange, who person) (free func(), ok bool) {
	free = func() {}
	if g.turns == nil || ex.path == countTokens || !ex.local() && !t.route.Local {
		return free, true
	}
	at := t.route.Upstream
	if ex.local() {
		at = t.route.Private
	}
	server, mine := serverOf(at), comer{ex.user, rankOf(ex)}
	q, start, most := g.turns[server], time.Now(), g.cfg.LocalWait
	if mine.rank == turnService {
		most = max(most, serviceWait)
		g.giveWay(r.Context())
	}
	end := q.wait(r.Context(), g.clouds.life, mine, most)
	taken := time.Now()
	ex.waited = taken.Sub(start)
	switch end {
	case turnMine:
		g.stats.turns[mine.rank].Observe(ex.waited.Seconds())
		ex.placed = true
		return func() { q.done(mine, time.Since(taken)) }, true
	case turnGone:
		g.log.Info("a client left before the office's own model could take its request: it went nowhere", "user", ex.user, "route", ex.route, "model_server", server, "waited_ms", ex.waited.Milliseconds())
	case turnStop:
		refuse(w, http.StatusServiceUnavailable, "api_error", g.ownText(who, "the gateway is stopping; try again in a minute", func(w *chatWords) string { return w.stopping }))
	default:
		g.refuseTurn(w, ex, who, server, end)
	}
	return free, false
}

// giveWay — служебный запрос пропускает вперёд вопрос, который идёт за ним следом.
func (g *Gateway) giveWay(ctx context.Context) {
	t := time.NewTimer(g.grace)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	case <-g.clouds.life.Done():
	}
}

// refuseTurn — отказ: своя модель занята, и запрос не дождётся или не дождался.
func (g *Gateway) refuseTurn(w http.ResponseWriter, ex *exchange, who person, server string, end turnEnd) {
	_, waiting := g.turns[server].load()
	g.stats.add(&g.stats.refused, whyLocalBusy)
	g.fullTurns.warn(g, "the office's own model is busy: a request is refused, and the client may repeat it", "user", ex.user, "route", ex.route, "model_server", server,
		"at_once", g.cfg.MaxLocal, "waiting", waiting, "waited_ms", ex.waited.Milliseconds(), "private", ex.private != nil, "down", ex.down.Reason())
	w.Header().Set("Retry-After", fmt.Sprint(localRetry))
	full := fmt.Sprintf("the office's own model is busy: it answers %d at once, and %d more wait already; try again in a minute", g.cfg.MaxLocal, waiting)
	if end == turnLate {
		full = fmt.Sprintf("the office's own model is busy: this request has waited %v for its turn; try again in a minute", ex.waited.Round(time.Second))
	}
	if ex.down != nil {
		full = "the model API does not answer, and " + full
	}
	refuse(w, http.StatusServiceUnavailable, "overloaded_error", g.ownText(who, full, func(w *chatWords) string {
		switch {
		case ex.private != nil:
			return w.busyPrivate
		case ex.down != nil:
			return w.busyDown
		}
		return w.busy
	}))
}

// ownText — слова отказа: full, а сотруднику из чата — короткие на языке чата.
func (g *Gateway) ownText(who person, full string, short func(*chatWords) string) string {
	if g.chat == nil || who.via == "" {
		return full
	}
	return short(g.chat)
}

// taking — писатель ответа клиенту, который держит место своей модели: срок — на каждый
// кусок, а не на ответ. Модель молчит — срок не идёт: под HTTP/2 он оборвал бы и того,
// кто ждёт её слов.
type taking struct {
	http.ResponseWriter
	rc    *http.ResponseController
	stall time.Duration
}

func (t *taking) timed(do func() error) error {
	_ = t.rc.SetWriteDeadline(time.Now().Add(t.stall))
	defer func() { _ = t.rc.SetWriteDeadline(time.Time{}) }()
	return do()
}

func (t *taking) Write(p []byte) (n int, err error) {
	err = t.timed(func() (err error) { n, err = t.ResponseWriter.Write(p); return err })
	return n, err
}

// FlushError — кусок уходит к клиенту здесь (http.ResponseController.Flush).
func (t *taking) FlushError() error { return t.timed(t.rc.Flush) }

func (t *taking) Unwrap() http.ResponseWriter { return t.ResponseWriter }

// turnMetrics — показатели очереди; предела нет — нет и их.
func (g *Gateway) turnMetrics() []metrics.Family {
	if g.turns == nil {
		return nil
	}
	var busy, waiting, limit []metrics.Sample
	for _, server := range ownServers(g.cfg.Routes) {
		b, w := g.turns[server].load()
		of := [][2]string{{"server", server}}
		busy, waiting = append(busy, metrics.Sample{Labels: of, Value: float64(b)}), append(waiting, metrics.Sample{Labels: of, Value: float64(w)})
		limit = append(limit, metrics.Sample{Labels: of, Value: float64(g.cfg.MaxLocal)})
	}
	var took []metrics.Sample
	for i, name := range turnNames {
		took = append(took, g.stats.turns[i].Samples([][2]string{{"turn", name}})...)
	}
	return []metrics.Family{
		{Name: "esgate_local_in_flight", Help: "requests the office's own model is answering now, by the server it runs on", Type: metrics.Gauge, Samples: busy},
		{Name: "esgate_local_waiting", Help: "requests that wait for their turn at the office's own model, by its server", Type: metrics.Gauge, Samples: waiting},
		{Name: "esgate_local_limit", Help: "max_local_requests: how many requests the office's own model gets at once, by its server", Type: metrics.Gauge, Samples: limit},
		{Name: "esgate_local_wait_seconds", Help: "how long a request waited for its turn at the office's own model, by turn: private (what may not go to the cloud), question, service (what the chat asks for itself and nobody waits for); those that did not get one are in esgate_refused_total with why=\"local-busy\"", Type: metrics.Histogram, Samples: took},
	}
}
