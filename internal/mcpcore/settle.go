package mcpcore

// ОБОРВАННЫЕ ДЕЙСТВИЯ (P-604, P-621). Сервер, убитый посреди действия
// (kill -9, падение), паника посреди действия, незаписанная квитанция исхода
// — у действия есть намерение, а исхода нет: оно в счёте окна худшим случаем,
// а в уликах — без конца. Что с ним стало, знает система: под замком действий
// агента ядро берёт такие действия из состояния шлюза (state.go) и
// спрашивает адаптер (Settler.Fate), а исход пишет само — с пометкой settled.
// Список, замок, порядок и запись — здесь; у адаптера — только вопрос к своей
// системе. Файл квитанций выяснение не читает (DECISIONS, п. 91): действие,
// оборванное до поворота файла, выясняется так же (P-639), копия строки
// намерения второго исхода не получает (P-628, P-633), обрывок или обрезанная
// строка исхода — тоже (P-640), а запуск не читает весь файл (P-641).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime/debug"
	"slices"
	"time"
)

// Settler — адаптер, который знает, чем кончилось действие, оборвавшееся
// между намерением и исходом. Необязателен: без него такие действия так и
// остаются без исхода.
type Settler interface {
	// SettleKey — что нужно Fate из намерения intent, чтобы потом спросить
	// систему о его исходе (у PostgreSQL — номер транзакции, запуск базы,
	// линия времени): коротко — состояние шлюза держит его, пока действие
	// открыто (Cut.Key). Общие поля и ссылки намерения у Fate и так есть.
	SettleKey(intent Entry) json.RawMessage
	// OutcomeOf — тело квитанции исхода действия cut: общие поля
	// (Cut.Common) и поля ключа, без исхода (его ставит звавший). Текста
	// действия в нём нет: он в намерении того же действия.
	OutcomeOf(cut Cut) Body
	// Fate — исход действия cut: тело квитанции исхода (OutcomeOf) с исходом
	// committed или failed. nil без ошибки — действие не этой системы (файл
	// квитанций общий с другим сервером под тем же ключом): его не трогать.
	// Ошибка — система не ответила: действие остаётся без исхода, и ядро
	// спросит снова перед следующим действием. ErrCannotTell в ошибке —
	// система не скажет и потом.
	Fate(ctx context.Context, cut Cut) (Body, error)
}

// ErrCannotTell — в ошибке Fate: исхода этого действия система не скажет ни
// сейчас, ни потом (у PostgreSQL — база перезапускалась с намерения, и номер
// транзакции мог достаться другой). Ядро пишет исход unknown с причиной
// CauseCannotTell (P-631): по нему сборщик поднимает тревогу людям, в счёте
// окна — худший случай, и о действии больше не спрашивают.
var ErrCannotTell = errors.New("its outcome cannot be told by the system: a person is to check it")

// errInside — паника адаптера в вопросе о действии (fate): ошибка сервера, а
// не ответ системы. Действие остаётся без исхода — в счёте окна худшим
// случаем: исход unknown закрыл бы навсегда то, что скажет исправленный
// сервер, а его спросит следующий запуск.
var errInside = errors.New("a failure inside the server")

// Settled — пометка settled в квитанции исхода, когда адаптер не сказал
// своей: исход выяснен после действия, кончившегося без квитанции исхода.
const Settled = "after the action ended without its outcome receipt"

// CauseCannotTell — причина исхода unknown, когда система не скажет, чем
// кончилось оборванное действие (ErrCannotTell): не обрыв связи на фиксации
// (CauseUnknown), а исход, которого не узнать. Сборщик поднимает по ней
// тревогу своим текстом.
const CauseCannotTell = "cannot-tell"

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
// У агента есть действие без исхода — оно идёт или оборвалось; под замком
// действий агента идущих нет, и оборванные выясняются у системы (P-644). Без
// этого агент, которому велено не повторять действие с неизвестным исходом,
// ждал исхода, а сервер — следующего действия агента. Список читается после
// замка, а не до него: пока вызов ждал, оборванное мог выяснить другой —
// выяснение при запуске или другой сеанс, — и список, прочитанный раньше,
// показал бы его без исхода, а после поворота файла — пустым (P-673). Без
// действий без исхода список читается после состояния: исход, который
// закрыл действие, уже в файле (State не опережает файл). Замок занят дольше
// readLockWait — действие агента идёт: список как есть, выяснит оно или
// следующее.
func (c *Core) LatestSettled(ctx context.Context, n int) ([]Entry, error) {
	if !c.cutIn() {
		return c.Latest(n)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	unlock, err := c.lockFor(ctx, readLockWait)
	if err != nil {
		return c.Latest(n)
	}
	defer unlock()
	if _, err := c.settle(context.WithoutCancel(ctx)); err != nil {
		c.log.Warn("the outcomes of actions cut off in the middle could not be settled for the list of actions: they are shown pending, and the next action tries again",
			"err", err)
	}
	return c.Latest(n)
}

// cutIn — у агента есть действия без исхода (состояние шлюза), кроме тех, о
// которых это ядро уже спросило зря (skips). Состояния не прочесть — да:
// выяснение скажет почему.
func (c *Core) cutIn() bool {
	if c.adapter.Settings().Receipts.Path == "" {
		return false
	}
	s, err := c.load()
	if err != nil {
		return true
	}
	agent := c.adapter.Settings().Agent
	return slices.ContainsFunc(s.Open, func(o Cut) bool { return o.Agent == agent && !c.isSkipped(o.ActionID) })
}

// skip — действие id это ядро больше не выясняет: его спросит следующий запуск.
func (c *Core) skip(id string) {
	c.skipsMu.Lock()
	defer c.skipsMu.Unlock()
	if c.skips == nil {
		c.skips = map[string]bool{}
	}
	c.skips[id] = true
}

func (c *Core) isSkipped(id string) bool {
	c.skipsMu.Lock()
	defer c.skipsMu.Unlock()
	return c.skips[id]
}

// readLockWait — сколько чтение actions ждёт замок действий агента, чтобы
// выяснить оборванные (в тестах — меньше).
var readLockWait = 2 * time.Second

// CutOff — имена агентов шлюза, у которых есть действие без исхода
// (состояние шлюза), по порядку имён: оборванное — или идущее у другого
// сервера под тем же ключом (выяснение всё равно ждёт замок агента). Запуск
// в сетевом режиме выясняет их все, а не только agents конфига: людей из
// списка сотрудников там нет (P-644).
func (c *Core) CutOff() ([]string, error) {
	if c.adapter.Settings().Receipts.Path == "" {
		return nil, nil
	}
	s, err := c.load()
	if err != nil {
		return nil, err
	}
	var names []string
	for _, o := range s.Open {
		if !slices.Contains(names, o.Agent) {
			names = append(names, o.Agent)
		}
	}
	slices.Sort(names)
	return names, nil
}

// settle — Settle под взятым замком. Без ошибок — выяснять больше нечего до
// следующей паники или незаписанной квитанции исхода (c.settled).
func (c *Core) settle(ctx context.Context) (int, error) {
	f, ok := c.adapter.(Settler)
	if !ok || c.adapter.Settings().Receipts.Path == "" {
		c.settled.Store(true)
		return 0, nil
	}
	s, err := c.load()
	if err != nil {
		return 0, err
	}
	agent := c.adapter.Settings().Agent
	var list []Cut
	for _, o := range s.Open {
		if o.Agent == agent && !c.isSkipped(o.ActionID) {
			list = append(list, o)
		}
	}
	done := 0
	var errs []error
pass:
	for i, o := range list {
		id := o.ActionID
		b, err := c.fate(ctx, f, o)
		switch {
		case errors.Is(err, errInside):
			c.skip(id)
			continue // ERROR со стеком — в fate
		case errors.Is(err, ErrCannotTell):
			// Система не скажет и потом (P-631): исход unknown со своей
			// причиной — людям тревога сборщика, в счёте окна худший случай, и
			// перед каждым действием о нём больше не спрашивают.
			if b = c.untold(f, o, err); b == nil {
				c.skip(id)
				continue
			}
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
			c.skip(id)
			continue // не этой системы
		}
		a := b.Common()
		if a.ActionID != id || a.Agent != agent || !slices.Contains([]string{"committed", "failed", "unknown"}, a.Outcome) || a.Outcome == "unknown" && a.Cause != CauseCannotTell {
			errs = append(errs, fmt.Errorf("the action %s: the adapter gave the outcome %q of action %q", id, a.Outcome, a.ActionID))
			continue
		}
		a.Unheard = c.mindsRepeats()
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
		if a.Outcome == "unknown" {
			// ERROR: проверить действие должен человек, а у 1С, кроме журнала
			// сервера, об этом не скажет никто (тревога — у PostgreSQL).
			c.log.Error("an action was cut off in the middle, and the system cannot tell its outcome: it is written unknown, a person is to check it, and it counts toward the window as the worst case",
				"action", id, "err", a.Error)
			continue
		}
		c.log.Warn("an action was cut off in the middle (a stop of the server, a panic or a lost receipt): its outcome is settled by the system",
			"action", id, "outcome", a.Outcome, "rows", a.Rows, "rows_unknown", a.RowsUnknown)
	}
	if len(errs) > 0 {
		return done, errors.Join(errs...)
	}
	c.settled.Store(true)
	return done, nil
}

// untold — тело исхода unknown с причиной CauseCannotTell для действия o,
// исхода которого система не скажет (why). Паника адаптера — nil: действие
// остаётся без исхода (ERROR в журнале).
func (c *Core) untold(f Settler, o Cut, why error) (b Body) {
	defer func() {
		if p := recover(); p != nil {
			c.log.Error("the outcome of an action cut off in the middle could not be made inside the server",
				"action", o.ActionID, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
			b = nil
		}
	}()
	b = f.OutcomeOf(o)
	a := b.Common()
	a.Outcome, a.Cause, a.Rows, a.RowsUnknown, a.Alerted = "unknown", CauseCannotTell, 0, true, false
	a.Error = "the action ended without its outcome receipt (the server stopped or failed in the middle of it, or could not write the receipt), " +
		"and the system cannot tell its outcome: " + why.Error()
	return b
}

// fate — вопрос адаптеру о действии o. Паника в нём — не падение сервера и
// не та же паника перед каждым действием: ERROR со стеком, соединение
// адаптера с системой закрыто, а действие остаётся без исхода до следующего
// запуска (errInside, P-630).
func (c *Core) fate(ctx context.Context, f Settler, o Cut) (b Body, err error) {
	defer func() {
		if p := recover(); p != nil {
			c.log.Error("the question about an action cut off in the middle failed inside the server",
				"action", o.ActionID, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
			c.adapter.Close()
			b, err = nil, fmt.Errorf("%w (%v)", errInside, p)
		}
	}()
	return f.Fate(ctx, o)
}
