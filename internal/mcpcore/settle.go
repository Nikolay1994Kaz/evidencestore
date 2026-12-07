package mcpcore

// ОБОРВАННЫЕ ДЕЙСТВИЯ (P-604, P-621). Сервер, убитый посреди действия
// (kill -9, падение), паника посреди действия, незаписанная квитанция исхода
// — у действия есть намерение, а исхода нет: оно в счёте окна худшим случаем,
// а в уликах — без конца. Что с ним стало, знает система: под замком действий
// агента ядро находит такие намерения и спрашивает адаптер (Settler.Fate),
// а исход пишет само — с пометкой settled. Обход, замок, порядок и запись —
// здесь; у адаптера — только вопрос к своей системе.

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
)

// Settler — адаптер, который знает, чем кончилось действие, оборвавшееся
// между намерением и исходом. Необязателен: без него такие действия так и
// остаются без исхода.
type Settler interface {
	// Fate — исход действия по его намерению intent: тело квитанции исхода
	// (своя квитанция адаптера, разобранная из intent.Body) с исходом
	// committed или failed. nil без ошибки — действие не этой системы
	// (файл квитанций общий с другим сервером под тем же ключом): его не
	// трогать. Ошибка — система не ответила: намерение остаётся без исхода,
	// и ядро спросит снова перед следующим действием. ErrCannotTell в
	// ошибке — система не скажет и потом.
	Fate(ctx context.Context, intent Entry) (Body, error)
}

// ErrCannotTell — в ошибке Fate: исхода этого действия система не скажет ни
// сейчас, ни потом (у PostgreSQL — база перезапускалась с намерения, и номер
// транзакции мог достаться другой). Намерение остаётся без исхода — его
// проверяет человек; ядро пишет WARN, а перед каждым действием о нём не
// спрашивает: снова — при следующем запуске или после следующего обрыва.
var ErrCannotTell = errors.New("its outcome cannot be told by the system: a person is to check it")

// Settled — пометка settled в квитанции исхода, когда адаптер не сказал
// своей: исход выяснен после действия, кончившегося без квитанции исхода.
const Settled = "after the action ended without its outcome receipt"

// Settle выясняет исходы действий агента, оборвавшихся вместе с сервером, и
// дописывает их квитанции (Settler.Fate). Под замком действий агента
// намерение без исхода — такое действие: идущее держит замок, пока не допишет
// исход. ctx ограничивает только ожидание замка: при запуске сервер не ждёт
// идущее действие другого своего запуска. Отдаёт, сколько исходов дописано.
func (c *Core) Settle(ctx context.Context) (int, error) {
	unlock, err := c.ActionLock(ctx)
	if err != nil {
		return 0, err
	}
	defer unlock()
	return c.settle(context.WithoutCancel(ctx))
}

// settle — Settle под взятым замком. Без ошибок — выяснять больше нечего до
// следующей паники или незаписанной квитанции исхода (c.settled).
func (c *Core) settle(ctx context.Context) (int, error) {
	f, ok := c.adapter.(Settler)
	if !ok {
		c.settled.Store(true)
		return 0, nil
	}
	tools := c.adapter.Info().ActionTools
	type open struct {
		n int
		e Entry
	}
	intents, n := map[string]open{}, 0
	_, err := c.History(func(e Entry) {
		switch {
		case e.Step == alert.StepOutcome:
			delete(intents, e.ActionID)
		case (e.Step == alert.StepIntent || e.Step == alert.StepUndo) && slices.Contains(tools, e.Tool):
			n++
			intents[e.ActionID] = open{n, e}
		}
	})
	if err != nil {
		return 0, err
	}
	done := 0
	var errs []error
	for _, o := range slices.SortedFunc(maps.Values(intents), func(a, b open) int { return a.n - b.n }) {
		id := o.e.ActionID
		b, err := f.Fate(ctx, o.e)
		switch {
		case errors.Is(err, ErrCannotTell):
			c.log.Warn("an action was cut off in the middle, and the system cannot tell its outcome: it stays without its outcome receipt",
				"action", id, "err", err)
			continue
		case err != nil:
			errs = append(errs, fmt.Errorf("the action %s: %w", id, err))
			continue
		case b == nil:
			continue // не этой системы
		}
		a := b.Common()
		if a.ActionID != id || (a.Outcome != "committed" && a.Outcome != "failed") {
			errs = append(errs, fmt.Errorf("the action %s: the adapter gave the outcome %q of action %q", id, a.Outcome, a.ActionID))
			continue
		}
		if a.Info == nil {
			a.Info = map[string]any{}
		}
		if _, ok := a.Info["settled"]; !ok {
			a.Info["settled"] = Settled
		}
		if err := c.Keep(b); err != nil {
			errs = append(errs, fmt.Errorf("the outcome of the action %s could not be written: %w", id, err))
			continue
		}
		done++
		c.log.Warn("an action was cut off in the middle (a stop of the server, a panic or a lost receipt): its outcome is settled by the system",
			"action", id, "outcome", a.Outcome, "rows", a.Rows, "rows_unknown", a.RowsUnknown)
	}
	if len(errs) > 0 {
		return done, errors.Join(errs...)
	}
	c.settled.Store(true)
	return done, nil
}
