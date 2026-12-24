package mcpcore

// ОТВЕТ НА ДЕЙСТВИЕ — ТОЖЕ ЧТЕНИЕ (DECISIONS, п. 144; P-1056).
//
// Строк в ответе на действие нет, а данные в нём бывают. Ошибка системы
// пересказывает их: «invalid input syntax for type integer: "+7701…"» — и агент
// с правом менять нарочно ронял команду на том, что хотел прочесть: 6 290
// телефонов за десять вызовов при пределе чтений 10 КБ. Число строк у команды
// агент тоже считает по данным сам: «UPDATE 7» — это цифра чужого номера.
//
// Поэтому:
//
//   - адаптер отдаёт ошибку без слов системы (Words): код, вид и имена. Она и в
//     квитанции — а значит, в хранилище, где данные стирают только месяцем
//     целиком, — и в ответе агенту;
//   - слова, которые всё же нужны агенту (отказ функции или триггера самой
//     компании), и числа строк идут в тот же счёт, что и чтения. Предел выбран —
//     действие идёт, а слов и чисел агент не получает (Untold).
//
// Остаётся исход — прошло или нет, и чем кончилось: по нескольку бит на
// действие. Сколько их, держит предел действий в минуту.

import (
	"context"
	"errors"
	"fmt"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// Words — ошибка системы, в чьих словах могут быть её данные.
type Words struct {
	Err  error  // без слов системы: в квитанцию и агенту
	Said string // слова системы для агента; пусто — их ему не говорят
}

func (w *Words) Error() string { return w.Err.Error() }
func (w *Words) Unwrap() error { return w.Err }

// Say — ошибка err вместе со словами системы, если они в ней есть.
func Say(err error) error {
	var w *Words
	if errors.As(err, &w) && w.Said != "" {
		return fmt.Errorf("%w: %s", err, w.Said)
	}
	return err
}

// Numbers — в ответе на действие n байт чисел, которые посчитал SQL агента
// (сколько строк взяла каждая его команда).
func (st *Step) Numbers(n int) { st.numbers = int64(n) }

// tell — ответ агенту на действие a, кончившееся с err (nil — зафиксировано):
// ошибка со словами системы, если их можно сказать. numbers — байты чисел
// строк. Слова и числа вошли в счёт (Told) или не отданы (Untold). counted
// отпускает замок счёта: звать, когда квитанция исхода записана.
func (c *Core) tell(ctx context.Context, a *gateway.Action, err error, numbers int64) (answer error, counted func()) {
	counted = func() {}
	said := ""
	var w *Words
	if errors.As(err, &w) {
		said = w.Said
	}
	n := numbers + int64(len(said))
	if n == 0 {
		return err, counted
	}
	if lim := c.adapter.Settings().Limits; lim.LogReads {
		if ctx == nil {
			ctx = context.Background()
		}
		var ok bool
		if ok, counted = c.mayTell(ctx, lim, n); !ok {
			a.Untold = true
			return err, counted
		}
		a.Told = n
	}
	return Say(err), counted
}

// mayTell — можно ли отдать агенту ещё n байт: остаток предела чтений, под их
// замком. Предел есть, а не сосчитать — нельзя.
func (c *Core) mayTell(ctx context.Context, lim Limits, n int64) (ok bool, unlock func()) {
	limited := lim.ReadRows > 0 || lim.ReadBytes > 0
	unlock, err := c.lockFor(context.WithoutCancel(ctx), ".reads", lockWait)
	if err != nil {
		c.log.Warn("the numbers of rows and the words of the system in the answer to an action could not be counted with the reads of the agent", "told", !limited, "err", err)
		return !limited, func() {}
	}
	if !limited {
		return true, unlock
	}
	rows, size, _, err := c.reads(lim)
	if err != nil {
		c.log.Warn("the numbers of rows and the words of the system in the answer to an action could not be counted with the reads of the agent", "told", false, "err", err)
		return false, unlock
	}
	return !(lim.ReadRows > 0 && rows >= lim.ReadRows || lim.ReadBytes > 0 && size+n > lim.ReadBytes), unlock
}

// UntoldText — почему в ответе на действие нет чисел строк.
func (l Limits) UntoldText() string {
	return fmt.Sprintf("how many rows each statement took is not said: the limit of reads of this agent (%s) is used up, and these numbers can carry data. The receipt has them, for people", l.readLimit())
}
