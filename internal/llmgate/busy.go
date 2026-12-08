package llmgate

// Предел одновременных запросов к модели (шаг 3.2 плана для офиса, DECISIONS,
// п. 84). Запрос держит тело в памяти (до 40 МиБ, и разбор — до трёх раз
// сверх того) от чтения до передачи и место — до конца ответа: поток идёт
// минутами. Мест нет — сразу 503 с Retry-After: Claude Code и Codex
// повторяют такой запрос сами, а очередь держала бы соединения и память
// тех, кто ждёт. Квитанции у отказа нет, как у всякого отказа до тела.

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

// take занимает место для запроса; false — мест нет.
func (g *Gateway) take() bool {
	if g.slots == nil {
		g.stats.inFlight.Add(1)
		return true
	}
	select {
	case g.slots <- struct{}{}:
		g.stats.inFlight.Add(1)
		return true
	default:
		return false
	}
}

// release освобождает место, занятое take. Не ждёт: освободить больше, чем
// занято, нельзя, и ошибка счёта не вешает запрос.
func (g *Gateway) release() {
	g.stats.inFlight.Add(-1)
	if g.slots == nil {
		return
	}
	select {
	case <-g.slots:
	default:
	}
}

// refuseBusy — отказ за предел: 503 с Retry-After и строка в журнале не
// чаще busyEvery, со счётом отказов.
func (g *Gateway) refuseBusy(w http.ResponseWriter, user string, r *http.Request) {
	g.stats.add(&g.stats.refused, whyBusy)
	b := &g.busy
	b.mu.Lock()
	b.n++
	b.total++
	now := g.cfg.Now()
	if now.Sub(b.said) >= busyEvery {
		g.log.Warn("requests over the limit of requests at once are refused: the clients repeat them after a few seconds",
			"limit", cap(g.slots), "refused", b.n, "refused_total", b.total, "user", user, "path", r.URL.Path)
		b.n, b.said = 0, now
	}
	b.mu.Unlock()
	w.Header().Set("Retry-After", fmt.Sprint(busyRetry))
	refuse(w, http.StatusServiceUnavailable, "overloaded_error",
		fmt.Sprintf("the gateway is handling %d requests at once, its limit; try again in a few seconds", cap(g.slots)))
}
