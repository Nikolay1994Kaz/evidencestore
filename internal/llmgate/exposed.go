package llmgate

// Личное ушло в облако (DECISIONS, п. 132).
//
// Проверка личного уводит запрос к своей модели, когда у маршрута она есть
// (private.go). Остальными тремя путями личное уходит, и шлюз это видит:
//
//   - запрос через шлюз по маршруту без своей модели: увести его некуда, а
//     отказывать за содержимое шлюз не берётся (п. 119). До 22.12 такой запрос
//     не проверялся вовсе: ИИН уходил незамеченным и ложился в квитанцию
//     открытым текстом;
//   - вопрос мимо шлюза, о котором говорит телеметрия клиента (telemetry.go);
//   - отправленное на сайте ИИ из браузера (browser.go).
//
// НАЙДЕННОЕ — в квитанции: у запроса через шлюз — exposed, у прочих —
// seen.found. Само значение в тексте квитанции заменено видом. Тело запроса
// уходит как есть, до байта.
//
// ЗАПРОС НЕ ЖДЁТ ПРОВЕРКИ. До квитанции запроса проверяется только новый
// текст отправителя (десятки килобайт, миллисекунды): в квитанции он уже со
// скрытым. Всё тело — разговор целиком, прочитанные файлы, мегабайты —
// проверяется в стороне, пока запрос идёт к модели; найденное в нём — в
// квитанции ответа. Поэтому «проверено, ничего нет» (checked) у такого
// маршрута тоже говорит квитанция ответа.
//
// ТРЕВОГА (Config.Exposed) — одна на разговор и вид находки: агент шлёт весь
// разговор на каждом шаге, и тот же ИИН едет в облако десятки раз. И о том же
// человеке и виде — не чаще ExposedEvery: сколько разговоров при этом
// пропущено, скажет следующая. Счёт — в памяти: после перезапуска шлюза
// тревога о разговоре, который ещё идёт, придёт снова.
//
// УШЛО ИЛИ МОГЛО УЙТИ (Exposure.BrokeOff, P-1068). Запрос начали отправлять, и связь
// оборвалась до ответа: дошёл ли он, шлюз не знает. Тревога та же, слова другие, и
// «ушло» она собой не закрывает: оборвавшийся запрос клиент шлёт ещё раз сам.

import (
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultExposedEvery — как часто тревога об одном человеке и виде
	// находки, если настройки не говорят.
	DefaultExposedEvery = time.Hour
	// exposedKeep — столько помнится, что о разговоре уже сказано.
	exposedKeep = 24 * time.Hour
	// maxExposed — больше этого в памяти не держится: сверх — забывается
	// старше половины срока, а не помогло — всё.
	maxExposed = 100_000
	// scanGrace — столько конец ответа ждёт проверку тела на месте; дольше —
	// квитанция ответа ложится следом, а клиент свой ответ уже получил.
	scanGrace = 100 * time.Millisecond
	// bigScan — тело больше этого проверяется в стороне одно на весь шлюз:
	// проверка держит до десятков размеров тела (P-738), и несколько таких
	// разом заняли бы память маленького сервера целиком.
	bigScan = 4 << 20
)

// Exposure — личное, ушедшее в облако: о чём тревога. Самих значений нет.
type Exposure struct {
	At               time.Time
	Req              string // номер запроса в квитанциях
	User, Department string
	// Owner — отправитель — агент без человека (п. 124), и это тот, кто за
	// него отвечает; "" — человек.
	Owner string
	// Client — чем человек пользовался: «claude-code 2.1.354», «chatgpt.com»,
	// у запроса через шлюз — маршрут («/anthropic»).
	Client string
	Found  []FindCount
	// BrokeOff — личное могло уйти, а могло и нет: запрос начали отправлять, и связь
	// оборвалась раньше ответа.
	BrokeOff bool
	// More — сколько разговоров этого человека с личным прошло без тревоги с
	// прошлой: тревога о том же виде идёт не чаще ExposedEvery.
	More int
}

// exposures — что о личном уже сказано.
type exposures struct {
	mu    sync.Mutex
	talks map[string]saidAt // человек, разговор и вид — когда замечено
	last  map[string]saidAt // человек и вид — когда была тревога
	more  map[string]int    // человек — разговоров без тревоги
}

// saidAt — когда сказано: at — любыми словами, sure — что ушло наверняка.
type saidAt struct{ at, sure time.Time }

// covers — о таком, как x, уже сказано, и с тех пор не прошло keep.
func (s saidAt) covers(x Exposure, keep time.Duration) bool {
	if x.BrokeOff {
		return x.At.Sub(s.at) < keep
	}
	return x.At.Sub(s.sure) < keep
}

// with — теперь сказано и о x.
func (s saidAt) with(x Exposure) saidAt {
	s.at = x.At
	if !x.BrokeOff {
		s.sure = x.At
	}
	return s
}

// expose поднимает тревогу о личном, ушедшем в облако, если о нём ещё не
// сказано. talk — номер разговора у клиента; пусто — запрос сам по себе.
func (g *Gateway) expose(x Exposure, talk string) {
	if g.cfg.Exposed == nil {
		return
	}
	if len(g.cfg.ExposedKinds) > 0 {
		x.Found = slices.DeleteFunc(slices.Clone(x.Found), func(f FindCount) bool { return !slices.Contains(g.cfg.ExposedKinds, f.Kind) })
	}
	if len(x.Found) == 0 {
		return
	}
	if talk == "" {
		talk = x.Req
	}
	s := &g.exposed
	s.mu.Lock()
	if s.talks == nil {
		s.talks, s.last, s.more = map[string]saidAt{}, map[string]saidAt{}, map[string]int{}
	}
	fresh, due := false, false
	for _, f := range x.Found {
		key := x.User + "\x00" + talk + "\x00" + f.Kind
		if s.talks[key].covers(x, exposedKeep) {
			continue
		}
		s.talks[key], fresh = s.talks[key].with(x), true
		if !s.last[x.User+"\x00"+f.Kind].covers(x, g.cfg.ExposedEvery) {
			due = true
		}
	}
	switch {
	case !fresh:
	case !due:
		s.more[x.User]++
	default:
		for _, f := range x.Found {
			key := x.User + "\x00" + f.Kind
			s.last[key] = s.last[key].with(x)
		}
		x.More = s.more[x.User]
		delete(s.more, x.User)
	}
	s.prune(x.At)
	s.mu.Unlock()
	if due {
		g.cfg.Exposed(x)
	}
}

// prune держит память о сказанном в пределе. Под mu.
func (s *exposures) prune(now time.Time) {
	for _, m := range []map[string]saidAt{s.talks, s.last} {
		if len(m) <= maxExposed {
			continue
		}
		for k, v := range m {
			if now.Sub(v.at) >= exposedKeep/2 {
				delete(m, k)
			}
		}
		if len(m) > maxExposed {
			clear(m)
		}
	}
}

// readsBody — шлюз читает запрос маршрута в облако, чтобы пометить и скрыть личное:
// не у маршрута к своей модели, не сжатое тело и не при выключенной проверке.
func (g *Gateway) readsBody(t *target, encoding string) bool {
	return !t.route.Local && encoding == "" && (g.cfg.Private == nil || !g.cfg.Private.NoMark)
}

// bodyScan — проверка всего тела запроса в стороне.
type bodyScan struct {
	done  chan struct{}
	found []FindCount
	ok    bool  // тело прочитано целиком
	echo  *echo // найденные значения: их повтор в ответе тоже скрыт
}

// scanBehind проверяет тело, не держа запрос. Разом — не больше, чем ядер у
// машины, а большое (bigScan) — одно: остальные ждут, и вместе с ними их места
// (releaseAfter).
func (g *Gateway) scanBehind(body []byte) *bodyScan {
	s := &bodyScan{done: make(chan struct{}), echo: &echo{}}
	places := 1
	if len(body) > bigScan {
		places = cap(g.scans)
	}
	go func() {
		defer close(s.done)
		if places > 1 {
			// Все места берёт только один: двое, взявшие по части, ждали бы
			// друг друга вечно.
			g.bigScans.Lock()
			defer g.bigScans.Unlock()
		}
		for range places {
			g.scans <- struct{}{}
			defer func() { <-g.scans }()
		}
		counts, ok := g.args.walk(body, s.echo)
		s.found, s.ok = findCounts(counts), ok
	}()
	return s
}

// ready ждёт конца проверки не дольше d. nil — проверки нет.
func (s *bodyScan) ready(d time.Duration) bool {
	if s == nil {
		return true
	}
	select {
	case <-s.done:
		return true
	default:
	}
	if d <= 0 {
		return false
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-s.done:
		return true
	case <-t.C:
		return false
	}
}

// releaseAfter освобождает место запроса, когда кончилась и проверка его тела:
// место держит память, а тело ещё в ней.
func (g *Gateway) releaseAfter(s *bodyScan, user string) {
	if s.ready(0) {
		g.release(user)
		return
	}
	g.inflight.Add(1)
	go func() {
		defer g.inflight.Done()
		<-s.done
		g.release(user)
	}()
}

// reasons — виды находок через запятую: для журнала.
func reasons(found []FindCount) string {
	var s []string
	for _, f := range found {
		s = append(s, f.Kind)
	}
	return strings.Join(s, ",")
}

// maxCounts — счёт по видам из двух: у вида — большее.
func maxCounts(a, b []FindCount) []FindCount {
	m := map[string]int{}
	for _, f := range append(slices.Clone(a), b...) {
		m[f.Kind] = max(m[f.Kind], f.N)
	}
	return findCounts(m)
}

// scanSlots — сколько тел проверяется разом.
func scanSlots() int { return max(1, runtime.GOMAXPROCS(0)) }

// clientName — клиент и его версия одной строкой.
func clientName(client, version string) string { return strings.TrimSpace(client + " " + version) }
