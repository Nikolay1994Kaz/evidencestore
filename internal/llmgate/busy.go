package llmgate

// Предел одновременных запросов к модели (шаг 3.2 плана для офиса, DECISIONS,
// п. 84). Запрос держит тело в памяти (до 40 МиБ, и разбор — до трёх раз
// сверх того) от чтения до передачи и место — до конца ответа: поток идёт
// минутами. Мест нет — сразу 503 с Retry-After: Claude Code и Codex
// повторяют такой запрос сами, а очередь держала бы соединения и память
// тех, кто ждёт. Квитанции у отказа нет, как у всякого отказа до тела. Один
// человек держит не больше MaxPerPerson мест (P-652): сверх — 429.

import (
	"fmt"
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
