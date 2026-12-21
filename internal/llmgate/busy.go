package llmgate

// Предел одновременных запросов к модели (шаг 3.2 плана для офиса, DECISIONS,
// п. 84). Запрос держит тело в памяти (до 40 МиБ, и разбор — до трёх раз
// сверх того) от чтения до передачи и место — до конца ответа: поток идёт
// минутами. Мест нет — сразу 503 с Retry-After: Claude Code и Codex
// повторяют такой запрос сами, а очередь держала бы соединения и память
// тех, кто ждёт. Квитанции у отказа нет, как у всякого отказа до тела. Один
// человек держит не больше MaxPerPerson мест (P-652): сверх — 429.

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

// busyRetry — через сколько секунд клиенту повторить (Retry-After).
const busyRetry = 5

// busyEvery — как часто отказы за предел называются в журнале: одной
// строкой со счётом, а не строкой на отказ.
const busyEvery = time.Minute

// busyState — отказы за предел с последней строки журнала.
type busyState struct {
	mu    sync.Mutex
	n     int       // с последней строки
	total int64     // за всё время
	said  time.Time // последняя строка
}

// take занимает место для запроса человека user. "" — занято; иначе почему
// нет: whyPerson — у него уже MaxPerPerson запросов, whyBusy — мест нет.
// Сначала — предел человека: иначе его лишние запросы занимали бы общие
// места и отказывали другим.
func (g *Gateway) take(user string) string {
	if g.cfg.MaxPerPerson > 0 {
		g.perMu.Lock()
		if g.perPerson[user] >= g.cfg.MaxPerPerson {
			g.perMu.Unlock()
			return whyPerson
		}
		g.perPerson[user]++
		g.perMu.Unlock()
	}
	if g.slots != nil {
		select {
		case g.slots <- struct{}{}:
		default:
			g.unperson(user)
			return whyBusy
		}
	}
	g.stats.inFlight.Add(1)
	return ""
}

// release освобождает место, занятое take. Не ждёт: освободить больше, чем
// занято, нельзя, и ошибка счёта не вешает запрос.
func (g *Gateway) release(user string) {
	g.stats.inFlight.Add(-1)
	g.unperson(user)
	if g.slots == nil {
		return
	}
	select {
	case <-g.slots:
	default:
	}
}

// unperson — место человека свободно.
func (g *Gateway) unperson(user string) {
	if g.cfg.MaxPerPerson <= 0 {
		return
	}
	g.perMu.Lock()
	if g.perPerson[user]--; g.perPerson[user] <= 0 {
		delete(g.perPerson, user)
	}
	g.perMu.Unlock()
}

// refuseBusy — отказ за предел: 503 с Retry-After (мест нет) или 429 (у
// человека их столько, сколько можно) и строка в журнале не чаще busyEvery,
// со счётом отказов.
func (g *Gateway) refuseBusy(w http.ResponseWriter, why, user string, r *http.Request) {
	g.stats.add(&g.stats.refused, why)
	b := &g.busy
	b.mu.Lock()
	b.n++
	b.total++
	now := g.cfg.Now()
	if now.Sub(b.said) >= busyEvery {
		g.log.Warn("requests over the limit of requests at once are refused: the clients repeat them after a few seconds",
			"limit", cap(g.slots), "limit_per_person", g.cfg.MaxPerPerson, "refused", b.n, "refused_total", b.total, "user", user, "why", why, "path", r.URL.Path)
		b.n, b.said = 0, now
	}
	b.mu.Unlock()
	w.Header().Set("Retry-After", fmt.Sprint(busyRetry))
	if why == whyPerson {
		refuse(w, http.StatusTooManyRequests, "rate_limit_error",
			fmt.Sprintf("%s has %d requests to the models in flight, the limit for one person; try again when one of them ends", user, g.cfg.MaxPerPerson))
		return
	}
	refuse(w, http.StatusServiceUnavailable, "overloaded_error",
		fmt.Sprintf("the gateway is handling %d requests at once, its limit; try again in a few seconds", cap(g.slots)))
}

// Тела, которые шлюз читает целиком и проверяет сам, без модели: пачки
// телеметрии (telemetry.go, до 32 МиБ разжатыми) и события расширения
// браузера (browser.go, до 8 МиБ). Их разбор и проверка личного — сотни
// мегабайт памяти и секунды процессора на одно тело (событие в 7,8 МБ —
// 16 с процессора и 442 МиБ, P-926), а мест запросов к модели (take) они не
// занимают. Читается не больше maxReads тел сразу и не больше
// maxReadsPerPerson — одного человека; сверх — 503 с Retry-After: экспортёры
// OTLP повторяют такой ответ сами, расширение — через минуту.
const (
	maxReads          = 4
	maxReadsPerPerson = 2
)

// readSlots — места для таких тел: всего и у каждого человека.
type readSlots struct {
	mu  sync.Mutex
	n   int
	per map[string]int
}

// take занимает место для тела человека user; false — мест нет.
func (s *readSlots) take(user string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.n >= maxReads || s.per[user] >= maxReadsPerPerson {
		return false
	}
	if s.per == nil {
		s.per = map[string]int{}
	}
	s.n++
	s.per[user]++
	return true
}

// release освобождает место, занятое take.
func (s *readSlots) release(user string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n--
	if s.per[user]--; s.per[user] <= 0 {
		delete(s.per, user)
	}
}

// refuseReading — отказ за предел readSlots: 503 с Retry-After; again —
// кто и когда повторит.
func (g *Gateway) refuseReading(w http.ResponseWriter, again string) {
	g.stats.add(&g.stats.refused, whyBusy)
	w.Header().Set("Retry-After", fmt.Sprint(busyRetry))
	refuse(w, http.StatusServiceUnavailable, "overloaded_error",
		fmt.Sprintf("the gateway is reading %d bodies of telemetry and of the browser extension at once, its limit (%d of one person); %s", maxReads, maxReadsPerPerson, again))
}

// quietLog — строки журнала по слову того, кого шлюз не знает: запрос без
// токена, с чужим токеном, список моделей без имени. Квитанций о них нет
// намеренно — писать на диск по слову любого, кто дотянулся до порта, значит
// дать ему заполнить диск; но строка в журнале на каждый такой запрос — то же
// самое: 6000 отказов в секунду с одной машины — 0,9 МБ журнала в секунду, а
// журнал лежит на одном томе с квитанциями (P-734). Первые quietFirst строк
// за quietEvery пишутся как есть — по ним чинят клиента с неверными
// настройками; остальные — одной строкой со счётом.
type quietLog struct {
	mu     sync.Mutex
	since  time.Time
	said   int
	silent int
}

const (
	quietEvery = time.Minute
	quietFirst = 20
)

func (q *quietLog) warn(g *Gateway, msg string, args ...any) { q.log(g, slog.LevelWarn, msg, args) }
func (q *quietLog) info(g *Gateway, msg string, args ...any) { q.log(g, slog.LevelInfo, msg, args) }

func (q *quietLog) log(g *Gateway, level slog.Level, msg string, args []any) {
	now := g.cfg.Now()
	q.mu.Lock()
	if now.Sub(q.since) >= quietEvery {
		if q.silent > 0 {
			g.log.Warn("more requests from senders the gateway does not know were refused or served without a name; their lines are not written",
				"requests", q.silent, "since", q.since.Format(time.RFC3339), "written_per_minute", quietFirst)
		}
		q.since, q.said, q.silent = now, 0, 0
	}
	say := q.said < quietFirst
	if say {
		q.said++
	} else {
		q.silent++
	}
	q.mu.Unlock()
	if say {
		g.log.Log(context.Background(), level, msg, args...)
	}
}
