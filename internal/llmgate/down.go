package llmgate

// ОБЛАКО НЕ ОТВЕЧАЕТ — СВОЯ МОДЕЛЬ (DECISIONS, п. 148).
//
// Маршрут с "when_down": "local" (Route.WhenDown) работает и тогда, когда его
// облако недоступно: запрос уходит к локальной модели маршрута
// (Route.Private) на тех же условиях, что запрос с личным, — без учётных
// данных клиента, под её именем модели. Обратной дороги нет: запрос, который
// увела проверка личного, в облако не уходит и тогда, когда своя модель сама
// не отвечает.
//
// ЧТО ЗНАЧИТ «НЕДОСТУПНО». Это две разные беды, и шлюз ведёт их порознь
// (outage):
//   - НЕТ СОЕДИНЕНИЯ — у всего маршрута и сразу: имя, порт, TLS, прокси
//     (wire.go, noConnection).
//   - МОДЕЛЬ НЕ ОТВЕЧАЕТ — только у неё, и с третьего раза подряд: статус из
//     downStatuses, слово о перегрузке раньше ответа (WhyOverloaded) или обрыв
//     раньше ответа. Перегружается обычно одна модель, и остальные работают
//     дальше. «Подряд» — ни одного ответа этой модели между отказами и не больше
//     downTimes.stale от одного до другого. Обрывы, которые пришли разом, — один:
//     по HTTP/2 все запросы идут одним соединением. А когда соединения с облаком
//     нет вовсе, обрыв старого говорит о сети, не о модели, — и не о том, что
//     сеть вернулась (P-1105).
//
// Прочие ответы о модели не говорят ничего: ни отказ, ни ответ. 400, 401, 403,
// 404, 413, 429 — о самом запросе, ключе или лимите человека, и он должен это
// увидеть; 500 бывает из-за запроса. Считать их отказом — один человек увёл бы
// от облака всех; считать ответом — один неверный ключ вернул бы всех к облаку,
// которое не отвечает.
//
// КЛИЕНТ ОТКАЗА НЕ ВИДИТ — и первого тоже: шлюз спрашивает облако ещё раз сам, а
// не вышло — отвечает своя модель. Отдать отказ и ждать повтора клиента нельзя:
// Codex на слово о перегрузке в потоке сдаётся сразу (P-1103), на 503 с ним же —
// за три с половиной секунды, Claude Code с ключом API — после трёх 529, за две
// (P-1087), а человек в чате сам и есть повтор.
//
// ЧАТ УХОДИТ СРАЗУ, АГЕНТ — ЧЕРЕЗ 20 СЕКУНД. Вопрос чата (Chat Completions) —
// сам по себе: облако ответило, и следующий вопрос снова идёт туда. Поэтому
// отказ он повторяет один раз, а у недоступной модели не ждёт ничего. Разговор
// агента (Messages, Responses) остаётся у своей модели до конца: в его истории
// её блоки размышлений, подписи облака на них нет, и такой разговор облако не
// примет (400). Разговор — это человек, сеанс и субагент: история у субагента
// своя (P-1106); а остаётся он с первым словом ответа своей модели, не раньше
// (P-1107). Увести его из-за обрыва в несколько секунд — оставить человека
// со слабой моделью до вечера. Поэтому запрос агента шлюз держит (wayOf) и
// пробует облако сам, раз в несколько секунд, у недоступной модели — одним
// запросом за раз; вернулось — клиент получает его ответ. Через downTimes.agents
// каждый разговор пробует облако сам, и только потом ему отвечает своя модель.
//
// ОТКАЗ БЫВАЕТ И МИНУТНЫМ: 504 и 524 — это срок, который вышел у посредника, у
// Cloudflare — сто секунд. Поэтому медленный отказ чат не повторяет, а модель,
// которая отказывает, проба ждёт недолго: downTimes.trial до заголовков (P-1108).
//
// КОГДА ОБЛАКО ВЕРНУЛОСЬ. Нет соединения — его пробует сам шлюз (probe): сразу и
// потом раз в несколько секунд; запросы людей в это время соединения не ждут.
// Отказывает модель — открытое соединение ничего не скажет: раз в
// downTimes.retry её пробует один настоящий вопрос чата, остальные идут к своей
// модели.
//
// КВИТАНЦИИ. Сколько бы раз шлюз ни спросил облако, это одна пара — с исходом
// последней попытки и их числом (tries). Ответ своей модели — вторая пара, с
// Down: почему и чья это замена (of). Что ушло в облако, а что нет, по журналу
// видно всегда.
//
// Состояние ведётся у каждого маршрута в облако, и без when_down: по нему
// показатель esgate_cloud_down и весть администратору (Config.CloudDown).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/metrics"
)

// WhenDownLocal — Route.WhenDown: облако недоступно — запрос идёт к локальной
// модели маршрута.
const WhenDownLocal = "local"

// Почему облако недоступно (DownNote.Why); отказ статусом — «status 529»
// (statusWhy).
const (
	// WhyUnreachable — до облака не дошли, или оно оборвало запрос, не ответив.
	WhyUnreachable = "unreachable"
	// WhyOverloaded — облако ответило 200 и сказало о перегрузке уже в потоке.
	WhyOverloaded = "overloaded"
)

// whySticky — в показателях: разговор агента, которому своя модель отвечала и
// раньше.
const whySticky = "sticky"

// downAfter — который отказ подряд делает модель недоступной.
const downAfter = 3

// maxDownModels — о стольких моделях маршрута шлюз помнит отказы: имя модели
// называет клиент.
const maxDownModels = 64

// keepTalks — сколько разговор агента помнится у своей модели после её
// последнего ответа, и после перезапуска тоже (memory.go).
const keepTalks = 30 * 24 * time.Hour

// skimFor, maxSkim — сколько читать тело отказа, который клиенту не уходит:
// квитанции нужны вид ошибки и хэш, а ждать ради них человеку незачем.
const (
	skimFor = 2 * time.Second
	maxSkim = 1 << 20
)

// maxBegin — столько потока шлюз держит, пока ждёт начала ответа (begin): первое
// событие Responses повторяет весь запрос с описаниями инструментов.
const maxBegin = 1 << 20

// Слова отказов, когда облака нет.
const (
	unreachableText = "the gateway could not reach the model API"
	movedText       = "the model API sent the request on to another address, and the gateway does not let it go there: tell the administrator, who is to check the address of this API in the gateway's settings"
	ownGoneText     = "this conversation is with the office's own model, and the gateway could not reach that model; a new conversation goes to the model API"
	localTooText    = "the model API does not answer, and the gateway could not reach the office's own model either"
	stoppingText    = "the gateway could not reach the model API and is stopping; try again in a minute"
)

// DownNote — квитанция запроса, ушедшего к локальной модели потому, что облако
// маршрута недоступно.
type DownNote struct {
	// Why — почему: unreachable, overloaded или «status 529». У разговора,
	// который уже у своей модели (Sticky), — нет.
	Why string `json:"why,omitempty"`
	// Of — req попытки этого же запроса в облако, которой он на смену. Нет —
	// попытки не было: шлюз уже знал, что облако недоступно.
	Of string `json:"of,omitempty"`
	// Sticky — в этом разговоре агента уже отвечала своя модель, и он
	// остаётся у неё.
	Sticky bool `json:"sticky,omitempty"`
}

// Reason — причина одним словом: для показателя и журнала. "" — запрос не
// уводился.
func (n *DownNote) Reason() string {
	switch {
	case n == nil:
		return ""
	case n.Sticky:
		return whySticky
	}
	return n.Why
}

// CloudEvent — облако маршрута или одна его модель недоступны дольше минуты или
// (Up) снова отвечают: администратору (Config.CloudDown).
type CloudEvent struct {
	// At — когда это стало ясно, Since — с какого времени недоступно.
	At, Since time.Time
	// Route — маршрут, Upstream — хост его облака.
	Route, Upstream string
	// Model — модель, которая не отвечает; "" — всё облако: до него не дошли.
	// Какую модель клиент назвал, видно не всегда (сжатое тело): тогда Model
	// пуста, а Why говорит, что облако отказывает.
	Model string
	// Why — как DownNote.Why; у Up — почему было недоступно.
	Why string
	// Last — у Up модели: её последний отказ, дальше её могли и не спрашивать. Нет
	// — не было соединения: его шлюз пробует сам, всё время.
	Last time.Time
	// Local — такие запросы пока идут к локальной модели маршрута (when_down).
	Local bool
	Up    bool
}

// downTimes — сроки; тесты ставят свои.
type downTimes struct {
	agents time.Duration // столько агент ждёт облако, прежде чем уйти к своей модели
	first  time.Duration // через сколько шлюз повторяет запрос, который облако не взяло; дальше — вдвое дольше
	quick  time.Duration // пока ждёт: раз во сколько шлюз пробует облако
	probe  time.Duration // потом: раз во сколько пробует соединение
	answer time.Duration // сколько проба ждёт соединения
	retry  time.Duration // раз во сколько отказавшую модель пробует вопрос чата
	tell   time.Duration // недоступно столько — сказать администратору
	stale  time.Duration // отказ старше — уже не подряд со следующим, и показатель гаснет
	list   time.Duration // сколько ждать список моделей, когда есть прошлый
	burst  time.Duration // обрывы ближе друг к другу — один: рвётся соединение, а запросов на нём много
	slow   time.Duration // отказ шёл дольше — медленный: чат его не повторяет
	trial  time.Duration // сколько ждать заголовков ответа от модели, которая отказывает
	hold   time.Duration // сколько держать начало потока, пока в нём нет ответа
}

var defaultDownTimes = downTimes{
	agents: 20 * time.Second,
	first:  time.Second,
	quick:  3 * time.Second,
	probe:  15 * time.Second,
	answer: 10 * time.Second,
	retry:  30 * time.Second,
	tell:   time.Minute,
	stale:  5 * time.Minute,
	// Open WebUI ждёт список 10 секунд — столько же, сколько шлюз ждёт
	// соединения: при равных сроках чат уходил бы раньше, чем шлюз узнавал, что
	// облака нет.
	list:  5 * time.Second,
	burst: time.Second,
	slow:  5 * time.Second,
	trial: 15 * time.Second,
	// Дольше клиент без единого байта ждать не обязан: у прокси перед шлюзом и у
	// самого клиента свои сроки, и пинги облака идут как раз ради них.
	hold: 10 * time.Second,
}

// downStatuses — ответы, которыми облако (или Cloudflare перед ним) говорит
// «сейчас не могу», а не «запрос не тот»: 529 — перегрузка у Anthropic, 520–526
// и 530 — Cloudflare не дошёл до самого API. Слова к ним на графиках — в
// scripts/dashboards.py.
var downStatuses = []int{502, 503, 504, 520, 521, 522, 523, 524, 525, 526, 529, 530}

func downStatus(status int) bool { return slices.Contains(downStatuses, status) }

func statusWhy(status int) string { return fmt.Sprintf("status %d", status) }

// overloads — то же слово внутри потока: у Anthropic и у OpenAI.
var overloads = []string{"overloaded_error", "server_is_overloaded", "slow_down"}

// stays — разговор после ответа своей модели остаётся у неё.
func stays(k kind) bool { return k == kindMessages || k == kindResponses }

// clouds — что шлюз знает об облаках своих маршрутов.
type clouds struct {
	times downTimes
	// of — по пути маршрута; маршрутов к модели на своём сервере здесь нет.
	of map[string]*cloudState
	// talks — разговоры агентов, которым ответила своя модель (talkOf).
	talks *sticky
	// life кончается с шлюзом (Stop), а с ней — пробы и ждущие запросы.
	life context.Context
	die  context.CancelFunc
}

// outage — одно «недоступно»: соединения с облаком нет или его модель не
// отвечает.
type outage struct {
	model string
	// why — почему; "" — отвечает: у модели отказов подряд ещё меньше downAfter.
	// since — с какого времени.
	why   string
	since time.Time
	// changed закрывается, когда why снова "": его ждёт wayOf.
	changed chan struct{}
	told    bool // администратору сказано
	// Только у модели: отказов подряд, последний из них, последний обрыв и когда
	// её последний раз спрашивали.
	fails            int
	last, cut, asked time.Time
}

// cloudState — облако одного маршрута.
type cloudState struct {
	mu sync.Mutex
	// lost — соединения с облаком нет; probing — его пробует probe.
	lost    outage
	probing bool
	// models — модели, которые отказали, и с тех пор не ответили.
	models map[string]*outage
	// moved — сколько запросов ушло к своей модели, по причине.
	moved map[string]int64
	// lists — последние списки моделей облака, новые первыми (modelList).
	lists []*modelList
}

func newClouds(routes []Route) *clouds {
	cs := &clouds{times: defaultDownTimes, of: map[string]*cloudState{}, talks: newSticky(keepTalks)}
	cs.life, cs.die = context.WithCancel(context.Background())
	for _, r := range routes {
		if !r.Local {
			cs.of[r.Path] = &cloudState{models: map[string]*outage{}, moved: map[string]int64{}}
		}
	}
	return cs
}

// Stop — шлюз останавливается: запросы, которые ждут облако, получают отказ, а
// не держат остановку, и пробы кончаются. Идущие запросы идут своим ходом: их
// ждёт Wait — она зовёт Stop и сама.
func (g *Gateway) Stop() { g.clouds.die() }

// outageBegins — облако или модель недоступны: why — почему. Под c.mu.
func (g *Gateway) outageBegins(r *Route, o *outage, why string, now time.Time) {
	was := o.why
	o.why = why
	if was != "" {
		return
	}
	o.since, o.changed = now, make(chan struct{})
	then := "its requests go to the office's own model until it does"
	if r.WhenDown == "" {
		then = "its requests go on to it, for the route has no \"when_down\""
	}
	g.log.Warn("the model API of a route does not answer: "+then, "route", r.Path, "upstream", r.Upstream.Host, "model", o.model, "why", why)
}

// outageEnds — облако или модель снова отвечают. Под c.mu.
func (g *Gateway) outageEnds(r *Route, o *outage, now time.Time) {
	if o.why == "" {
		return
	}
	g.log.Info("the model API of a route answers again", "route", r.Path, "upstream", r.Upstream.Host, "model", o.model, "why", o.why, "after", now.Sub(o.since).Round(time.Second).String())
	if o.told {
		g.cfg.CloudDown(CloudEvent{At: now, Since: o.since, Route: r.Path, Upstream: r.Upstream.Host, Model: o.model, Why: o.why, Last: o.last, Local: r.WhenDown != "", Up: true})
	}
	o.why, o.told = "", false
	close(o.changed)
}

// tell — весть администратору, когда недоступно уже times.tell: одна на случай.
// Под c.mu: вести идут в том порядке, в каком всё было.
func (g *Gateway) tell(r *Route, o *outage, now time.Time) {
	if g.cfg.CloudDown == nil || o.told || now.Sub(o.since) < g.clouds.times.tell {
		return
	}
	o.told = true
	g.cfg.CloudDown(CloudEvent{At: now, Since: o.since, Route: r.Path, Upstream: r.Upstream.Host, Model: o.model, Why: o.why, Local: r.WhenDown != ""})
}

// cloudLost — соединения с облаком маршрута нет: начинается проба, если ещё не
// идёт. Зовётся по ходу запроса.
func (g *Gateway) cloudLost(r *Route) {
	c := g.clouds.of[r.Path]
	if c == nil {
		return
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	g.outageBegins(r, &c.lost, WhyUnreachable, now)
	g.tell(r, &c.lost, now)
	if !c.probing && g.clouds.life.Err() == nil {
		c.probing = true
		g.inflight.Add(1) // остановка ждёт и пробу; счёт здесь не ноль — идёт запрос
		go func() {
			defer g.inflight.Done()
			g.probe(r, c)
		}()
	}
}

// cloudFound — соединение с облаком маршрута есть: пришёл ответ, любой, или его
// открыла проба. О моделях это не говорит ничего.
func (g *Gateway) cloudFound(r *Route) {
	if c := g.clouds.of[r.Path]; c != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		g.outageEnds(r, &c.lost, time.Now())
	}
}

// probe пробует соединение с облаком, пока оно не откроется — всё равно, у пробы
// или у чьего-то запроса — или шлюз не остановится.
func (g *Gateway) probe(r *Route, c *cloudState) {
	t := g.clouds.times
	for {
		ctx, cancel := context.WithTimeout(g.clouds.life, t.answer)
		if g.wire.reach(ctx, r.Upstream) == nil {
			g.cloudFound(r)
		}
		cancel()
		now := time.Now()
		c.mu.Lock()
		if c.lost.why == "" || g.clouds.life.Err() != nil {
			c.probing = false
			c.mu.Unlock()
			return
		}
		g.tell(r, &c.lost, now)
		wait, changed := t.probe, c.lost.changed
		if now.Sub(c.lost.since) < t.agents {
			wait = t.quick
		}
		c.mu.Unlock()
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-changed: // открылось у запроса: дальше — конец или новый обрыв
		case <-g.clouds.life.Done():
		}
		timer.Stop()
	}
}

// cloudRefused — на вопрос к модели model облако не ответило: why — почему.
// Третий отказ подряд делает модель недоступной для всех.
func (g *Gateway) cloudRefused(r *Route, model, why string) {
	c := g.clouds.of[r.Path]
	if c == nil {
		return
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if why == WhyUnreachable && c.lost.why != "" {
		return // нет сети — рвутся и старые соединения: модель тут ни при чём
	}
	o := c.models[model]
	if o == nil {
		o = &outage{model: model}
		c.forgetOne()
		c.models[model] = o
	}
	if why == WhyUnreachable {
		if now.Sub(o.cut) < g.clouds.times.burst {
			return
		}
		o.cut = now
	}
	// Дольше stale никто не спрашивал, и что было между отказами — неизвестно:
	// череда начинается заново, а у модели, которая так и не ответила, — срок.
	if now.Sub(o.last) > g.clouds.times.stale {
		o.fails, o.since = 0, now
	}
	o.fails++
	o.last, o.asked = now, now
	if o.why == "" && o.fails < downAfter {
		return
	}
	g.outageBegins(r, o, why, now)
	g.tell(r, o, now)
}

// forgetOne освобождает место в models, если его нет: уходит модель, у которой
// последний отказ самый старый, и сперва та, что ещё не недоступна. Под c.mu.
func (c *cloudState) forgetOne() {
	if len(c.models) < maxDownModels {
		return
	}
	var out *outage
	for _, o := range c.models {
		if out == nil || (o.why == "") != (out.why == "") && o.why == "" || (o.why == "") == (out.why == "") && o.last.Before(out.last) {
			out = o
		}
	}
	delete(c.models, out.model)
	if out.why != "" {
		close(out.changed) // кто её ждал — спросит облако сам
	}
}

// cloudAnswered — модель model ответила: её отказы кончились.
func (g *Gateway) cloudAnswered(r *Route, model string) {
	c := g.clouds.of[r.Path]
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if o := c.models[model]; o != nil {
		delete(c.models, model)
		g.outageEnds(r, o, time.Now())
	}
}

// way — куда идёт запрос маршрута с when_down (wayOf).
type way int

const (
	toCloud way = iota
	toOwn
	nowhere // отвечать некому: клиент ушёл или шлюз останавливается
)

// caller — кто спрашивает облако: что wayOf нужно знать о запросе.
type caller struct {
	model string
	talk  bool // запрос агента: его разговор у своей модели останется (stays)
	count bool // подсчёт токенов: отказы модели его не касаются
	full  bool // предел суток исчерпан: облаком ему сегодня не воспользоваться
	// tries — сколько раз облако уже не ответило на этот запрос, missed — когда
	// первый раз: клиенту об этом не сказано (unsaid). quick — в последний раз
	// оно отказало, и быстро: вопрос чата стоит повторить. Оборванный облако могло
	// и выполнить, а медленного отказа второй раз не ждут.
	tries  int
	missed time.Time
	quick  bool
}

// outageOf — что мешает запросу a: нет соединения или не отвечает его модель.
// nil — ничего. Под c.mu.
func (c *cloudState) outageOf(a caller) *outage {
	if c.lost.why != "" {
		return &c.lost
	}
	if o := c.models[a.model]; o != nil && o.why != "" && !a.count {
		return o
	}
	return nil
}

// wayOf — куда теперь запросу a: до попытки и после неудачной. Ждёт здесь, пока
// неясно, надолго ли беда. why — почему облако недоступно; "" — оно отвечает.
// toCloud с непустым why — облако недоступно, а этот запрос его пробует.
func (g *Gateway) wayOf(ctx context.Context, r *Route, a caller) (to way, why string) {
	c, waited := g.clouds.of[r.Path], a.tries == 0
	for {
		c.mu.Lock()
		to, why, wait, changed := c.next(a, waited, &g.clouds.times, time.Now())
		c.mu.Unlock()
		if wait <= 0 {
			return to, why
		}
		timer := time.NewTimer(wait)
		select {
		case <-changed:
		case <-timer.C:
		case <-ctx.Done():
		case <-g.clouds.life.Done():
		}
		timer.Stop()
		if ctx.Err() != nil || g.clouds.life.Err() != nil {
			return nowhere, why
		}
		waited = true
	}
}

// next — что делать запросу a: идти (wait — ноль) или подождать, до changed и не
// дольше wait, и решать снова. waited — после своей неудачи он уже ждал. Под
// c.mu.
func (c *cloudState) next(a caller, waited bool, t *downTimes, now time.Time) (to way, why string, wait time.Duration, changed <-chan struct{}) {
	o := c.outageOf(a)
	if o != nil {
		why, changed = o.why, o.changed
	}
	lost := o == &c.lost
	// turn — модель давно не спрашивали: этому запросу её пробовать.
	turn := func(every time.Duration) bool {
		if o == nil || lost || now.Sub(o.asked) < every {
			return false
		}
		o.asked = now
		return true
	}
	switch {
	case a.full && o != nil: // вернётся облако — ему всё равно откажет предел
		return toOwn, why, 0, nil
	case a.talk:
	case waited && (o == nil || turn(t.retry)):
		return toCloud, why, 0, nil
	case !waited && o == nil && a.quick && a.tries == 1:
		return toCloud, why, t.first, nil
	default:
		return toOwn, why, 0, nil
	}
	// Сколько агенту ещё ждать: срок идёт от начала беды или от первой неудачи
	// этого запроса — сеть, которая то есть, то нет, держала бы его без конца.
	from := now
	if o != nil {
		from = o.since
	}
	if a.tries > 0 && a.missed.Before(from) {
		from = a.missed
	}
	left := t.agents - now.Sub(from)
	switch {
	case left <= 0 && (!waited || lost):
		return toOwn, why, 0, nil
	case waited && o == nil, left <= 0 && turn(0), turn(t.quick):
		return toCloud, why, 0, nil
	case lost:
		return toCloud, why, left, changed
	case o == nil:
		pause := t.quick
		if a.tries < 8 { // дальше сдвиг длиннее quick и подавно
			pause = min(pause, t.first<<(a.tries-1))
		}
		return toCloud, why, min(left, pause), nil
	}
	return toCloud, why, min(left, t.quick-now.Sub(o.asked)), changed
}

// firstWay — куда идёт запрос ex маршрута с when_down, пока он не ушёл никуда. К
// своей модели — причина в ex.down.
func (g *Gateway) firstWay(ctx context.Context, t *target, ex *exchange, full bool) (to way, why string) {
	if stays(ex.kind) && g.clouds.talks.has(ex.talk(), g.cfg.Now()) {
		ex.down = &DownNote{Sticky: true}
		return toOwn, ""
	}
	if to, why = g.wayOf(ctx, t.route, ex.caller(full)); to == toOwn {
		ex.down = &DownNote{Why: why}
	}
	return to, why
}

// errAgain — облако не ответило, а клиенту об этом не говорят: ответит шлюз —
// со следующей попытки, своей моделью (exchange.again) или прошлым списком
// моделей.
var errAgain = errors.New("the refusal of the model API is not for the client")

// unsaid — облако не ответило на запрос ex, и клиенту об этом пока не сказано:
// дальше решает pass.
func (ex *exchange) unsaid(why string) {
	now := time.Now()
	if ex.misses == 0 {
		ex.missed = now
	}
	ex.again, ex.misses = why, ex.misses+1
	ex.slow = now.Sub(ex.sent) > ex.g.clouds.times.slow
}

// errTrial — модель, которая отказывает, не прислала за срок пробы и заголовков.
var errTrial = errors.New("a model that refuses did not begin to answer in time")

// limit — срок одной попытки: ex.trial — модель отказывает, а запрос её пробует.
// Кончается срок с заголовками ответа (answers): дальше модель отвечает, сколько
// ей нужно. Без срока — запрос, который потока не просил: у него заголовки
// приходят с последним словом ответа. done — попытка кончилась.
func (ex *exchange) limit(ctx context.Context) (_ context.Context, done func()) {
	if !ex.trial || !ex.sse {
		return ctx, func() {}
	}
	ctx, cancel := context.WithCancelCause(ctx)
	ex.clock = time.AfterFunc(ex.g.clouds.times.trial, func() { cancel(errTrial) })
	return ctx, func() {
		ex.clock.Stop()
		ex.clock = nil
		cancel(nil)
	}
}

// answers — пришли заголовки ответа. false — срок попытки вышел тем же мигом, и
// ответ уже оборван.
func (ex *exchange) answers() bool { return ex.clock == nil || ex.clock.Stop() }

// cloudSaid — облако ответило на запрос ex заголовками. Ошибка — клиенту этого
// ответа не видеть. raw — тело без обёртки: его закрывает skim.
func (g *Gateway) cloudSaid(r *Route, ex *exchange, resp *http.Response, raw io.Closer) error {
	g.cloudFound(r)
	switch {
	case ex.path == countTokens: // считает не модель
	case downStatus(resp.StatusCode):
		why := statusWhy(resp.StatusCode)
		g.cloudRefused(r, ex.model, why)
		if r.WhenDown != "" {
			skim(resp.Body, raw)
			ex.unsaid(why)
			return errAgain
		}
	case resp.StatusCode/100 != 2:
	case ex.watch.mode != modeSSE:
		g.cloudAnswered(r, ex.model)
	default: // поток: что с моделью, скажет его начало (look)
		ex.hears = r
		if r.WhenDown != "" {
			return ex.begin(resp, raw)
		}
	}
	return nil
}

// look — что прочитанное из потока облака говорит о его модели: начался ответ —
// отвечает, слово о перегрузке — отказала.
func (ex *exchange) look() {
	w := ex.watch
	if ex.binds && (w.began || w.unparsed || w.mode != modeSSE) {
		// До клиента этот кусок ещё не дошёл: следующий запрос разговора не
		// обгонит отметку.
		ex.binds = false
		ex.g.clouds.talks.mark(ex.talk(), ex.g.cfg.Now())
	}
	switch {
	case ex.hears == nil:
	case slices.Contains(overloads, w.errType):
		ex.g.cloudRefused(ex.hears, ex.model, WhyOverloaded)
		ex.hears, ex.refused = nil, true
	case w.began: // дальше может оборваться ответ, но не отказать модель
		ex.g.cloudAnswered(ex.hears, ex.model)
		ex.hears = nil
	}
}

// begin держит поток облака, пока в нём не начался ответ: о перегрузке облако
// говорит и после статуса 200, а клиенту, которому ушли заголовки, своей моделью
// уже не ответить. Начало ответа — первое же событие, которое не о том, что
// запрос принят. Дольше downTimes.hold поток не держится: клиент получает, что
// пришло, — пинги, которыми облако держит соединение, идут и ему (P-1109). Поток,
// который кончился раньше ответа, — обрыв, пусть и вежливый.
func (ex *exchange) begin(resp *http.Response, raw io.Closer) error {
	b := &heldBody{body: resp.Body}
	timer := time.NewTimer(ex.g.clouds.times.hold)
	defer timer.Stop()
	for w := ex.watch; b.err == nil && !w.began && w.errType == "" && !w.unparsed && len(b.head) < maxBegin; {
		b.late = make(chan piece, 1)
		go func(to chan<- piece) {
			buf := make([]byte, 4<<10)
			n, err := b.body.Read(buf)
			to <- piece{buf[:n], err}
		}(b.late)
		select {
		case p := <-b.late:
			b.late, b.head, b.err = nil, append(b.head, p.data...), p.err
		case <-timer.C: // чтение ещё идёт: watch — его, пока не кончится
			resp.Body = b
			return nil
		}
	}
	switch w := ex.watch; {
	case ex.refused:
		skim(resp.Body, raw)
		ex.unsaid(WhyOverloaded)
		return errAgain
	case b.err != nil && !w.began && w.errType == "" && !w.unparsed:
		if b.err == io.EOF {
			b.err = errNoAnswer
		}
		return &wireError{b.err, brokeOff}
	}
	resp.Body = b
	return nil
}

// errNoAnswer — поток кончился, а ответа в нём не было.
var errNoAnswer = errors.New("the model API ended the stream before an answer began")

// piece — прочитанное за раз.
type piece struct {
	data []byte
	err  error
}

// heldBody — тело, начало которого прочитано раньше, чем его стали отдавать:
// сперва оно, потом чтение, на котором вышел срок (late), потом остальное.
type heldBody struct {
	body io.ReadCloser
	head []byte
	err  error // чем кончилось прочитанное
	late chan piece
}

func (b *heldBody) Read(p []byte) (int, error) {
	if len(b.head) == 0 && b.late != nil {
		b.wait()
	}
	if len(b.head) > 0 {
		n := copy(p, b.head)
		b.head = b.head[n:]
		return n, nil
	}
	if b.err != nil {
		return 0, b.err
	}
	return b.body.Read(p)
}

// Close закрывает тело и дожидается начатого чтения: оно пишет в watch, а его
// потом читает квитанция ответа.
func (b *heldBody) Close() error {
	err := b.body.Close()
	if b.late != nil {
		b.wait()
	}
	return err
}

func (b *heldBody) wait() {
	x := <-b.late
	b.late, b.head, b.err = nil, x.data, x.err
}

// cloudBroke — на запрос к облаку не пришло ничего; f — чья это неудача. ex ==
// nil — это был список моделей.
func (g *Gateway) cloudBroke(r *Route, ex *exchange, f fault) {
	switch f {
	case notSent: // дело в самом запросе
		return
	case noConnection:
		g.cloudLost(r)
	case brokeOff: // о сети обрыв не говорит ничего: соединение могло быть старше беды
		if ex == nil || ex.path == countTokens {
			return
		}
		g.cloudRefused(r, ex.model, WhyUnreachable)
	}
	if ex != nil && r.WhenDown != "" {
		ex.unsaid(WhyUnreachable)
	}
}

// ownGone — слова, когда до своей модели не дошли: у разговора, который с ней
// остался, облако может и отвечать (P-1125).
func (g *Gateway) ownGone(ex *exchange) string {
	c := g.clouds.of[ex.route]
	c.mu.Lock()
	defer c.mu.Unlock()
	if ex.down.Sticky && c.outageOf(ex.caller(false)) == nil {
		return ownGoneText
	}
	return localTooText
}

// skim дочитывает отказ, который клиенту не уходит: body — для квитанции, raw —
// что закрыть, если отказ не кончается.
func skim(body io.Reader, raw io.Closer) {
	timer := time.AfterFunc(skimFor, func() { raw.Close() })
	defer timer.Stop()
	_, _ = io.Copy(io.Discard, io.LimitReader(body, maxSkim))
}

// talkOf — разговор агента: человек, сеанс, который назвал клиент, и субагент —
// история у него своя, а сеанс общий. "" — сеанса нет, и держать нечего.
func talkOf(user, session, agent string) string {
	if session == "" {
		return ""
	}
	return user + " " + session + " " + agent
}

func (ex *exchange) talk() string { return talkOf(ex.user, ex.session, ex.agent) }

// staying — если своя модель ответит, разговор агента останется у неё. Подсчёт
// токенов и служебные запросы клиента (заголовок разговора) его не привязывают:
// их ответы в историю разговора не ложатся.
func (ex *exchange) staying() bool {
	return ex.down != nil && ex.status == http.StatusOK && stays(ex.kind) && ex.path != countTokens && ex.class != classAuxiliary
}

// fallBack — запрос к своей модели взамен попытки first, на которую облако не
// ответило: клиенту до этого мига не ушло ничего. rb — квитанция попытки, body —
// тело, каким его прислал клиент, took — что попытка заняла в счёте суток, who — кто
// спрашивает.
func (g *Gateway) fallBack(w http.ResponseWriter, r *http.Request, t *target, first *exchange, rb requestBody, body []byte, took taken, who person) {
	if r.Context().Err() != nil {
		return // клиент ушёл: отвечать некому
	}
	ex := &exchange{
		g: g, req: newRequestID(), user: first.user, route: first.route, api: first.api, path: first.path, kind: first.kind, model: first.model,
		stream: first.stream, session: first.session, agent: first.agent, class: first.class, came: first.came, start: g.cfg.Now(),
		down: &DownNote{Why: first.again, Of: first.req}, lost: first.lost,
	}
	ex.note = g.noteFor(ex, who)
	send, modelSent := forLocal(t.route, body, rb.Encoding)
	rb.Req, rb.Upstream, rb.ModelSent, rb.Down = ex.req, t.route.Private.Host, modelSent, ex.down
	if rb.Labelled != nil { // своя модель видит настоящее: метки были для облака
		sum := sha256.Sum256(body)
		rb.Labelled, rb.Bytes, rb.SHA256 = nil, int64(len(body)), hex.EncodeToString(sum[:])
	}
	if rb.Policy != nil { // к своей модели запрос идёт не в счёт предела
		p := *rb.Policy
		p.Count, p.Uncounted, p.Tokens, p.TokensLimit = 0, 0, 0, 0
		rb.Policy = &p
	}
	free, ok := g.turn(w, r, t, ex, who)
	if !ok { // и своя модель занята
		return
	}
	defer free()
	rb.Waited = ex.waited.Milliseconds()
	if !g.admit(w, ex, rb) {
		return
	}
	g.counts.undo(took, ex.user, ex.route)
	g.log.Warn("the model API did not take a request: it goes to the office's own model", "user", ex.user, "route", ex.route, "why", first.again, "tries", first.tries, "req", ex.req, "of", first.req)
	g.pass(w, r, t, ex, send)
}

// countMoved — запрос ушёл к своей модели, потому что облако недоступно.
func (c *cloudState) countMoved(why string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.moved[why]++
}

// СПИСОК МОДЕЛЕЙ. Open WebUI спрашивает его у каждого подключения, когда
// открывают страницу чата, и модель, которой в списке нет, для чата не
// существует: вопрос к ней до шлюза не дойдёт. Облако недоступно — и из чата
// пропали бы его модели, а с ними и замена. Поэтому у маршрута с when_down шлюз
// помнит последний список и отдаёт его, пока облако не отвечает.

const (
	maxModelList  = 1 << 20 // список длиннее шлюз не помнит
	maxModelLists = 8       // стольким разным ключам: чату и тем, кто ходит по маршруту со своим
)

// modelList — последний список моделей облака. who — кому он был ответом
// (listAsker): другому его не отдают — у другого ключа другие модели.
type modelList struct {
	who         [sha256.Size]byte
	contentType string
	body        []byte
}

func (l *modelList) write(w http.ResponseWriter) {
	w.Header().Set("Content-Type", l.contentType)
	_, _ = w.Write(l.body)
}

// listFor — последний список тому, кто who; nil — его нет. Под c.mu.
func (c *cloudState) listFor(who [sha256.Size]byte) *modelList {
	for _, l := range c.lists {
		if l.who == who {
			return l
		}
	}
	return nil
}

// keepList запоминает список; лишний — самый старый. Под c.mu.
func (c *cloudState) keepList(l *modelList) {
	rest := slices.DeleteFunc(c.lists, func(old *modelList) bool { return old.who == l.who })
	c.lists = append([]*modelList{l}, rest[:min(len(rest), maxModelLists-1)]...)
}

// listAsk — запрос списка моделей у маршрута с when_down. saved — прошлый
// список тому же; nil — его нет.
type listAsk struct {
	who   [sha256.Size]byte
	saved *modelList
}

type listKey struct{}

// errListLate — облако не дало список за downTimes.list, а прошлый есть.
var errListLate = errors.New("the model API did not give its list of models in time")

// listAsker — чей это запрос списка: хэш учётных данных и строки запроса.
func listAsker(r *http.Request) [sha256.Size]byte {
	var b strings.Builder
	for _, h := range privateDropHeaders {
		fmt.Fprintf(&b, "%s: %q\n", h, r.Header.Values(h))
	}
	b.WriteString(r.URL.RawQuery)
	return sha256.Sum256([]byte(b.String()))
}

// modelsOf — запрос списка моделей у маршрута с when_down.
func (g *Gateway) modelsOf(w http.ResponseWriter, r *http.Request, t *target) {
	c, a := g.clouds.of[t.route.Path], &listAsk{who: listAsker(r)}
	c.mu.Lock()
	lost := c.lost.why != ""
	a.saved = c.listFor(a.who)
	c.mu.Unlock()
	ctx := r.Context()
	if a.saved != nil {
		if lost {
			a.saved.write(w)
			return
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeoutCause(ctx, g.clouds.times.list, errListLate)
		defer cancel()
	}
	g.proxy.ServeHTTP(w, r.Clone(context.WithValue(context.WithValue(ctx, targetKey{}, t), listKey{}, a)))
}

// listSaid — облако ответило на запрос списка моделей; a == nil — маршрут без
// when_down. Список запоминается; на отказ (downStatus) шлюз отдаёт прошлый.
func (g *Gateway) listSaid(r *Route, a *listAsk, resp *http.Response) error {
	g.cloudFound(r)
	if err := redirected(resp); err != nil {
		return err
	}
	if a == nil {
		return nil
	}
	if a.saved != nil && downStatus(resp.StatusCode) {
		return errAgain
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Encoding") != "" {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxModelList+1))
	if err != nil {
		return err // оборвался: прошлый список лучше половины нового
	}
	if len(raw) <= maxModelList {
		c := g.clouds.of[r.Path]
		c.mu.Lock()
		c.keepList(&modelList{who: a.who, contentType: resp.Header.Get("Content-Type"), body: raw})
		c.mu.Unlock()
	}
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(raw), resp.Body), resp.Body}
	return nil
}

// downMetrics — показатели недоступности облаков.
func (g *Gateway) downMetrics() []metrics.Family {
	state := metrics.Family{Name: "esgate_cloud_down", Help: "1 while the model API of the route cannot be reached, or one of its models has left three requests in a row without an answer (502, 503, 504, 520-526, 529, 530, an overload inside the answer, a connection cut before it) and answered none since; the log names the model; by route, none for a route to the office's own model", Type: metrics.Gauge}
	moved := metrics.Family{Name: "esgate_down_to_local_total", Help: "requests that went to the office's own model because the model API of their route did not answer (when_down), by route and why: unreachable, overloaded, status 529 and the like, sticky (an agent's conversation that the own model has answered before); they are in esgate_requests_total too, as local", Type: metrics.Counter}
	for _, r := range g.cfg.Routes {
		c := g.clouds.of[r.Path]
		if c == nil {
			continue
		}
		c.mu.Lock()
		down := c.lost.why != ""
		for _, o := range c.models {
			down = down || o.why != "" && time.Since(o.last) < g.clouds.times.stale
		}
		state.Samples = append(state.Samples, metrics.Sample{Labels: [][2]string{{"route", r.Path}}, Value: metrics.Bool(down)})
		var known []string // маршрут, который к своей модели не переходит, рядов не заводит
		if r.WhenDown == WhenDownLocal {
			known = []string{WhyUnreachable, WhyOverloaded, whySticky}
			for _, status := range downStatuses {
				known = append(known, statusWhy(status))
			}
		}
		whys := metrics.WithZeros(c.moved, known...)
		for _, why := range slices.Sorted(maps.Keys(whys)) {
			moved.Samples = append(moved.Samples, metrics.Sample{Labels: [][2]string{{"route", r.Path}, {"why", why}}, Value: float64(whys[why])})
		}
		c.mu.Unlock()
	}
	return []metrics.Family{state, moved}
}
