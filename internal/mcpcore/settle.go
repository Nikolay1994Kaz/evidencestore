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
	"runtime/debug"
	"slices"
	"time"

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
// исход. ctx ограничивает только ожидание замка, сами вопросы к системе — её
// сроки ответа. Отдаёт, сколько исходов дописано.
func (c *Core) Settle(ctx context.Context) (int, error) {
	unlock, err := c.ActionLock(ctx)
	if err != nil {
		return 0, err
	}
	defer unlock()
	return c.settle(context.WithoutCancel(ctx))
}

// LatestSettled — последние n действий агента (Latest) для чтения actions.
// Намерение без исхода среди них — действие идёт или оборвалось; под замком
// действий агента идущих нет, и оборванные выясняются у системы, а список
// читается снова (P-644). Без этого агент, которому велено не повторять
// действие с неизвестным исходом, ждал исхода, а сервер — следующего
// действия агента. Замок занят дольше readLockWait — действие агента идёт:
// список как есть, выяснит оно или следующее.
func (c *Core) LatestSettled(ctx context.Context, n int) ([]Entry, error) {
	list, err := c.Latest(n)
	if err != nil || !c.cutIn(list) {
		return list, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	unlock, err := c.lockFor(ctx, readLockWait)
	if err != nil {
		return list, nil
	}
	defer unlock()
	done, err := c.settle(context.WithoutCancel(ctx))
	if err != nil {
		c.log.Warn("the outcomes of actions cut off in the middle could not be settled for the list of actions: they are shown pending, and the next action tries again",
			"err", err)
	}
	if done == 0 {
		return list, nil
	}
	return c.Latest(n)
}

// cutIn — среди квитанций list есть намерение действия без исхода.
func (c *Core) cutIn(list []Entry) bool {
	tools := c.adapter.Info().ActionTools
	for _, e := range list {
		if (e.Step == alert.StepIntent || e.Step == alert.StepUndo) && slices.Contains(tools, e.Tool) {
			return true
		}
	}
	return false
}

// readLockWait — сколько чтение actions ждёт замок действий агента, чтобы
// выяснить оборванные (в тестах — меньше).
var readLockWait = 2 * time.Second

// CutOff — имена агентов шлюза, у которых в текущем файле квитанций есть
// намерение действия без исхода, по порядку имён: оборванное — или идущее
// у другого сервера под тем же ключом (выяснение всё равно ждёт замок
// агента). Запуск в сетевом режиме выясняет их все, а не только agents
// конфига: людей из списка сотрудников там нет (P-644).
func (c *Core) CutOff() ([]string, error) {
	tools := c.adapter.Info().ActionTools
	type key struct{ agent, action string }
	open, ended := map[key]bool{}, map[key]bool{}
	if _, err := c.scan(func(e Entry) {
		k := key{e.Agent, e.ActionID}
		switch {
		case e.Step == alert.StepOutcome:
			delete(open, k)
			ended[k] = true
		case (e.Step == alert.StepIntent || e.Step == alert.StepUndo) && slices.Contains(tools, e.Tool) && !ended[k]:
			open[k] = true
		}
	}); err != nil {
		return nil, err
	}
	var names []string
	for k := range open {
		if !slices.Contains(names, k.agent) {
			names = append(names, k.agent)
		}
	}
	slices.Sort(names)
	return names, nil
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
	intents, ended, n := map[string]open{}, map[string]bool{}, 0
	_, err := c.History(func(e Entry) {
		switch {
		case e.Step == alert.StepOutcome:
			delete(intents, e.ActionID)
			ended[e.ActionID] = true
		case (e.Step == alert.StepIntent || e.Step == alert.StepUndo) && slices.Contains(tools, e.Tool) && !ended[e.ActionID]:
			// Намерение после исхода того же действия — копия строки: файл
			// дописывает и тот, у кого ключа нет (P-351), а настоящее
			// намерение идёт раньше своего исхода. Второй исход шлюз ему не
			// подписывает (P-628).
			n++
			intents[e.ActionID] = open{n, e}
		}
	})
	if err != nil {
		return 0, err
	}
	done := 0
	var errs []error
	list := slices.SortedFunc(maps.Values(intents), func(a, b open) int { return a.n - b.n })
pass:
	for i, o := range list {
		id := o.e.ActionID
		b, err := c.fate(ctx, f, o.e)
		switch {
		case errors.Is(err, ErrCannotTell):
			c.log.Warn("an action was cut off in the middle, and the system cannot tell its outcome: it stays without its outcome receipt",
				"action", id, "err", err)
			continue
		case err != nil:
			// Система не ответила: об остальных в этот раз не спрашивать —
			// каждый вопрос ждал бы её срока под замком агента, а действие
			// агента — их всех (P-629). Спросит следующее действие.
			errs = append(errs, fmt.Errorf("the action %s: %w", id, err))
			if rest := len(list) - i - 1; rest > 0 {
				errs = append(errs, fmt.Errorf("%d more actions cut off in the middle are not asked about this time", rest))
			}
			break pass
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

// fate — вопрос адаптеру о действии e. Паника в нём — не падение сервера и
// не та же паника перед каждым действием: ERROR со стеком, соединение
// адаптера с системой закрыто, а о действии — как о том, чего система не
// скажет (P-630).
func (c *Core) fate(ctx context.Context, f Settler, e Entry) (b Body, err error) {
	defer func() {
		if p := recover(); p != nil {
			c.log.Error("the question about an action cut off in the middle failed inside the server",
				"action", e.ActionID, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
			c.adapter.Close()
			b, err = nil, fmt.Errorf("a failure inside the server (%v); %w", p, ErrCannotTell)
		}
	}()
	return f.Fate(ctx, e)
}
