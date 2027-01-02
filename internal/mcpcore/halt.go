package mcpcore

// ОСТАНОВКА АГЕНТОВ (DECISIONS, п. 164). Человек нажал «Остановить агентов» на странице
// одобрений — и этот сервер не делает для них ничего: ни чтения, ни изменения, — пока их не
// пустят снова. Запись о том — в файле решений, который сервер и так читает (Approvals).
//
// Сверка стоит в двух местах. Вызов, который ещё не начат, не начинается (halt): до правил, до
// замка действий, до системы. Изменение, которое уже идёт, не доводится (Step.Halted): адаптер
// спрашивает в последнем месте, где его ещё можно не сделать, — перед COMMIT, перед отправкой
// в 1С и в систему с HTTP API. Посланное остановить нечем.
//
// Отказ — квитанция с причиной stopped. В счёт пределов он не идёт, и тревоги о нём нет: об
// остановке люди знают, а агентов много, и каждый придёт со своим вызовом.

import (
	"encoding/json"
	"fmt"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
)

// stopped — остановка, которая идёт; nil — агенты работают, или этому серверу не сказано, где
// решения людей.
func (c *Core) stopped() (*approval.Stop, error) { return c.cfg.Approvals.stopped() }

func (p *Approvals) stopped() (*approval.Stop, error) {
	if p == nil || p.Stops == nil {
		return nil, nil
	}
	return p.Stops.Now()
}

// stopText — слова агенту об остановке s.
func stopText(s *approval.Stop) error {
	why := ""
	if s.Comment != "" {
		why = fmt.Sprintf(" and wrote: %q", s.Comment)
	}
	return fmt.Errorf("%s has stopped all agents (%s)%s. Do not retry and do not look for another way: tell the person that the agents are stopped, and stop. They go on when people let them",
		s.By, s.Time.UTC().Format("2006-01-02 15:04 UTC"), why)
}

// halt — вызов инструмента tool с аргументами args, пока агенты остановлены: квитанция отказа
// и ответ агенту; nil — идти дальше. Не узнать, остановлены ли, — тоже отказ: кнопка, которая
// молча не работает, хуже той, которой нет.
func (c *Core) halt(tool string, args json.RawMessage) error {
	s, err := c.stopped()
	if s == nil && err == nil || !c.has(tool) {
		return nil
	}
	b := c.adapter.Refusal(tool, args)
	a := b.Common()
	if err != nil {
		c.log.Error("whether people have stopped the agents could not be read: the call is refused", "tool", tool, "err", err)
		a.Outcome = "failed"
		return c.Note(tool, b, fmt.Errorf("this server could not read whether people have stopped the agents, so nothing was done: %w. Tell the person, and do not retry in a loop", err))
	}
	a.Outcome, a.Cause, a.By = "refused", CauseStopped, s.By
	why := fmt.Errorf("refused: %w", stopText(s))
	c.Note(tool, b, why)
	return fmt.Errorf("action %s was %w. Nothing was done", a.ActionID, why)
}

// Halted — агентов остановили, пока действие шло: звать там, где его ещё можно не сделать.
// Исход — refused с причиной stopped; nil — идти дальше.
func (st *Step) Halted() error {
	s, err := st.c.stopped()
	if err != nil {
		return fmt.Errorf("whether people have stopped the agents could not be read, so the action did not go on: %w", err)
	}
	if s == nil {
		return nil
	}
	a := st.b.Common()
	a.Outcome, a.Cause, a.By = "refused", CauseStopped, s.By
	return stopText(s)
}
