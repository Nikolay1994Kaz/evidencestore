package mcpserver

import (
	"context"
	"fmt"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
)

// Slots — сколько действий всех агентов процесса держат транзакцию в базе
// разом (P-1016). Действие держит соединение своей транзакцией и просит второе
// — забору номера (fence). У пулера соединений к базе — default_pool_size, у
// PgBouncer по умолчанию 20: двадцать действий разом занимали их все, каждое
// ждало второго, и весь сервер, чтения тоже, стоял до ReplyTimeout — 75 с на
// стенде с 50 агентами. Пока открытых действий меньше, чем соединений в пуле,
// забору всегда есть по чему пройти. nil — без предела: прямое соединение
// второго не ждёт, база его даёт или отказывает сразу.
type Slots chan struct{}

// NewSlots — предел в n действий.
func NewSlots(n int) Slots { return make(Slots, n) }

// slotWait — сколько действие ждёт места; fenceWait — сколько забор ждёт
// ответа через пулер: его работа — одна короткая фиксация, и дольше он ждёт
// только соединения, которого пулер не даёт. Переменные — для тестов.
var (
	slotWait  = time.Minute
	fenceWait = 10 * time.Second
)

// slot занимает место действию; отдаёт, чем его освободить. Клиент отказался
// или место не освободилось — ошибка: действие не началось.
func (s *Server) slot(ctx context.Context) (func(), error) {
	slots := s.cfg.Slots
	if slots == nil {
		return func() {}, nil
	}
	// Одно ожидание без перерывов: канал пускает по очереди прихода, и тот, кто
	// отходил бы проверить отказ клиента, вставал бы в её конец.
	var gone <-chan struct{}
	if ctx != nil {
		gone = ctx.Done()
	}
	late := time.NewTimer(slotWait)
	defer late.Stop()
	select {
	case slots <- struct{}{}:
		return func() { <-slots }, nil
	case <-gone:
		return nil, mcpcore.Stopped(ctx)
	case <-late.C:
		return nil, fmt.Errorf("%d other actions have been running in the database for %s, and this server runs no more at once: nothing was changed; try again later", cap(slots), slotWait)
	}
}
