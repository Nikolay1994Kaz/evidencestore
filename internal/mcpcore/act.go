package mcpcore

// Каркас действия агента (DECISIONS, п. 72): что у действия одинаково в
// любой системе. Act ведёт его снаружи — номер, замок действий агента,
// время, предел частоты, квитанция исхода, ответ агенту, — а изменение в
// системе делает функция адаптера, которой ядро даёт Step: им она пишет
// намерение до первого изменения, говорит, сколько строк изменено, и чем
// кончилось (отказ пределом, обрыв на фиксации, фиксация, отказ по роли).
// Note — квитанция вызова-чтения, без замка и частоты.

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// CauseNoIntent — сторож Act: действие зафиксировано, а намерения не было
// (функция адаптера не звала Step.Intent). Сборщик берёт такое изменение
// отпечатком, а не действием агента, и по исходу с номером транзакции без
// намерения поднимает тревогу (intent-missing); в журнал сервера — ERROR.
const CauseNoIntent = "no-intent"

// Стадии, на которых кончилось действие (Ended.Stage).
const (
	StageLock    = "lock"    // замок действий агента не взят: действия нет, квитанции нет
	StageStopped = "stopped" // клиент отказался, пока вызов ждал замка: действия нет, квитанции нет
	StageRate    = "rate"    // предел частоты (или его не проверить): функция адаптера не звалась, квитанция исхода есть
	StageRan     = "ran"     // функция адаптера шла
)

// Ended — действие кончилось не фиксацией, или его квитанция исхода не
// записалась: ответ агенту. Текст (Error) — формы execute у PostgreSQL;
// адаптер со своими словами берёт поля и говорит сам. Отказ клиента
// (ErrCancelled) — внутри (Unwrap): на него ответа нет; кроме случая, когда
// не записалась квитанция, — об этом сказать надо.
type Ended struct {
	ActionID, Outcome, Cause string
	Stage                    string
	Err                      error // почему: ошибка функции адаптера или отказ ядра; nil — зафиксировано
	Lost                     error // квитанция исхода не записалась
}

// LostAdvice — конец ответа агенту, когда квитанция исхода не записалась:
// что бы ни было с действием, повторять его нельзя — что с ним, людям
// говорит эта квитанция, а её нет (P-564, P-570).
const LostAdvice = "Do not repeat it: ask a person to check it"

func (e *Ended) Error() string {
	id, err := e.ActionID, e.Err
	switch {
	case e.Stage == StageLock || e.Stage == StageStopped:
		return fmt.Sprintf("action %s did not run: %v", id, err)
	case e.Lost != nil && err != nil:
		return fmt.Sprintf("action %s is %s (%v), but its receipt could not be written: %v. %s", id, e.Outcome, err, e.Lost, LostAdvice)
	case e.Lost != nil:
		return fmt.Sprintf("action %s is %s, but its receipt could not be written: %v. %s", id, e.Outcome, e.Lost, LostAdvice)
	case e.Cause == CauseRate:
		return fmt.Sprintf("action %s was refused: %v", id, err)
	case !slices.Contains(outcomes, e.Outcome):
		// Исход системы (у PostgreSQL — escaped): ошибка адаптера и есть
		// сказуемое — «action … left the server's transaction: …».
		return fmt.Sprintf("action %s %v", id, err)
	case e.Outcome == "unknown":
		return fmt.Sprintf("action %s: %v", id, err)
	case e.Outcome == "refused":
		return fmt.Sprintf("action %s was refused and rolled back, nothing changed: %v", id, err)
	case e.Cause == CauseRole:
		return fmt.Sprintf("action %s did not run: %v", id, err)
	}
	return fmt.Sprintf("action %s failed and was rolled back: %v", id, err)
}

func (e *Ended) Unwrap() error {
	if e.Lost != nil {
		return nil
	}
	return e.Err
}

// outcomes — исходы, которые знает ядро; иные — исходы системы.
var outcomes = []string{"committed", "failed", "refused", "unknown", OutcomePending}

// Step — то, что функция адаптера получает от ядра в Act: номер действия,
// намерение, бюджет строк и слова для исхода. Исход ставит тело действия (у
// адаптера — Body), Step — сразу с тем, что о нём должно знать ядро.
type Step struct {
	c   *Core
	ctx context.Context
	b   Body
	// intent — намерение записано (Intent без ошибки).
	intent bool
	// notStarted — функция адаптера сказала: действие не началось
	// (NotStarted), квитанции исхода не будет.
	notStarted bool
	// numbers — байты чисел строк в ответе (Numbers).
	numbers int64
	// decision — решение человека, по которому действие идёт (UseApproval);
	// nil — без одобрения.
	decision *approval.Decision
	// overtaken — намерение записано, но на том же месте разговора раньше начал другой
	// его человек (again.go): действию дальше не идти, и причина — эта.
	overtaken error
}

// ActionID — номер действия: в квитанциях, в ответе агенту; у системы — ключ
// для второго свидетеля (например, номер действия в её собственном журнале).
func (st *Step) ActionID() string { return st.b.Common().ActionID }

// Intent пишет намерение действия — до первого изменения в системе: по нему
// сборщик берёт изменение целиком как действие агента (DECISIONS, п. 42).
// refs — на что оно ссылается в системе (у PostgreSQL — транзакция). Шаг —
// undo, если действие откатывает другое (Undoes), иначе intent. Без файла
// квитанций — ничего. Не записалось — действия не должно быть. Действие идёт
// по одобрению человека — решение, как его подписал esapprove, в намерении.
// Ошибка — и когда тот же вопрос чата раньше взялся делать другой человек того же
// разговора: словами адаптера о ней не скажут, их даст ядро (Act).
func (st *Step) Intent(refs ...gateway.Ref) error {
	step := alert.StepIntent
	if st.b.Common().Undoes != "" {
		step = alert.StepUndo
	}
	var by *gateway.Approval
	if d := st.decision; d != nil {
		by = &gateway.Approval{Format: approval.Format, Credential: d.Line}
	}
	if err := st.c.intent(st.b, step, by, refs...); err != nil {
		return err
	}
	st.intent = true
	st.overtaken = st.c.askedAgain(st.b)
	return st.overtaken
}

// Budget — сколько строк действие может изменить: меньшее из предела одного
// действия и остатка окна (что агент изменил за окно, кроме этого действия).
// -1 — без предела. Квитанций не прочесть — ошибка: не сосчитать — не
// пускать.
func (st *Step) Budget() (int, error) {
	lim := st.c.adapter.Settings().Limits
	left := -1
	if lim.RowLimit > 0 {
		left = lim.RowLimit
	}
	if lim.WindowRows > 0 {
		_, used, _, err := st.c.Usage(st.c.now(), st.ActionID())
		if err != nil {
			return 0, fmt.Errorf("the receipts journal could not be read, so the limit of %d rows in %s cannot be checked: %w", lim.WindowRows, lim.Window, err)
		}
		if w := max(lim.WindowRows-used, 0); left < 0 || w < left {
			left = w
		}
	}
	return left, nil
}

// Changed — сколько строк действие изменило: в исходе, в счёте окна.
func (st *Step) Changed(n int) { st.b.Common().Rows = n }

// Refuse — действие остановлено пределом до фиксации, ничего не изменено:
// исход refused с причиной cause, подробности info — в квитанцию исхода (по
// ней тревога людям). Отдаёт why; о пределе окна, который заняло прерванное
// действие, — своими словами (unsettled).
func (st *Step) Refuse(cause string, info map[string]any, why error) error {
	a := st.b.Common()
	if cause == CauseWindowRows {
		info, why = st.unsettled(info, why)
	}
	a.Cause = cause
	st.c.MarkRefused(st.b, info)
	a.Outcome = "refused"
	return why
}

// unsettled — отказ по окну (info, why), если окно занято не сделанным, а
// прерванным действием без исхода: оно в счёте худшим случаем, и без него это
// действие прошло бы. «Агент изменил бы 1007 строк, попросите поднять предел»
// — тогда неправда: изменил он семь, а исход вот-вот станет известен (P-1061).
// Не прошло бы и без него — отказ прежний.
func (st *Step) unsettled(info map[string]any, why error) (map[string]any, error) {
	lim, now := st.c.adapter.Settings().Limits, st.c.now()
	ids, held, err := st.c.cutRows(now, st.ActionID())
	if err != nil || len(ids) == 0 {
		return info, why
	}
	_, used, _, err := st.c.Usage(now, st.ActionID())
	rows, _ := info["rows"].(int)
	if err != nil || used-held+max(rows, 1) > lim.WindowRows {
		return info, why
	}
	names := "action " + ids[0] + " was"
	if len(ids) > 1 {
		names = fmt.Sprintf("action %s and %d more were", ids[0], len(ids)-1)
	}
	own := map[string]any{"unsettled": ids[0], "unsettled_rows": held}
	maps.Copy(own, info)
	return own, fmt.Errorf("%s cut off in the middle, and the outcome is not known yet. Until the server learns it, it counts as the most that could have changed, %d, "+
		"and this action does not fit into what is left of the limit of %d in %s. The limit itself is not used up, nobody has to raise it. "+
		"Try this action once more in a minute; if it is refused in the same way, tell a person", names, held, lim.WindowRows, lim.Window)
}

// Unknown — связь с системой оборвалась на фиксации: зафиксировано ли,
// отсюда не узнать. Исход unknown: строки идут в счёт окна, людям — тревога
// (info). «Откатилось» сказать нельзя — агент повторил бы действие. Отдаёт
// why.
func (st *Step) Unknown(info map[string]any, why error) error {
	a := st.b.Common()
	a.Outcome, a.Cause = "unknown", CauseUnknown
	st.c.MarkRefused(st.b, info)
	return why
}

// Committed — действие зафиксировано.
func (st *Step) Committed() { st.b.Common().Outcome = "committed" }

// Role — вызов не пошёл: учётная запись сервера в системе не своя (у
// PostgreSQL — роль, ErrSharedRole). Исход failed с причиной role: по
// квитанции сборщик поднимает тревогу людям — на первый отказ и потом не
// чаще раза в минуту, как за частоту. Отдаёт err.
func (st *Step) Role(err error) error {
	st.c.roleRefused(st.b)
	return err
}

// Stopped — клиент отказался от вызова: ErrCancelled и как; nil — нет.
// Отказ до фиксации останавливает действие, после — нет.
func (st *Step) Stopped() error { return Stopped(st.ctx) }

// NotStarted — действие не началось (до намерения): квитанции исхода нет,
// ответ агенту — err как есть. Так кончаются отказы, которые сами ничего не
// трогали (у PostgreSQL — откат, которому нечего применять или не из чего
// собрать план). Намерение уже записано — исход будет: действие шло.
func (st *Step) NotStarted(err error) error {
	st.notStarted = true
	return err
}

// slowAnswer — действие, которое шло дольше, клиент мог и не дождаться: у
// иных предел на вызов — десятки секунд, а у самых нетерпеливых и десять (в
// тестах — меньше).
var slowAnswer = 10 * time.Second

// Act ведёт одно действие агента — инструмент tool, тело b — в том же
// порядке, что раньше execute у PostgreSQL:
//
//  1. новый номер действия; агент, инструмент, клиент — в тело, исход —
//     failed, пока функция не скажет иного;
//  2. замок действий агента; не взят — «did not run», квитанции нет;
//  3. клиент отказался, пока ждали, — «did not run», квитанции нет;
//     исходы прежних оборвавшихся действий агента — у системы (Settle);
//  4. время — после замка: частота считается по нему;
//  5. предел частоты: отказ refused/rate, тревога людям не чаще раза в
//     минуту (alerted);
//  6. ответ чата, который попросили заново: прежний уже изменил данные —
//     отказ refused/asked-again (again.go);
//  7. функция адаптера fn;
//  8. квитанция исхода (сторож: зафиксировано без намерения — no-intent и
//     ERROR); не записалась — ERROR в журнал и ответ агенту «its receipt
//     could not be written»;
//  9. ответ: nil — зафиксировано (текст успеха — у адаптера), иначе Ended.
//
// fn вернула NotStarted — квитанции исхода нет, ответ — её ошибка как есть.
func (c *Core) Act(ctx context.Context, tool string, b Body, fn func(*Step) error) error {
	began := time.Now() // не часы ядра: сколько ждёт клиент
	a := b.Common()
	a.ActionID = c.cfg.NewID()
	a.Agent, a.Tool, a.Client, a.Outcome = c.adapter.Settings().Agent, tool, c.client, "failed"
	a.Policy, a.Owner, a.Via, a.Session, a.Turn = c.policyRef(), c.owner(), c.via, c.talk.session, c.talk.turn
	unlock, err := c.ActionLock(ctx)
	if err != nil {
		return &Ended{ActionID: a.ActionID, Outcome: a.Outcome, Stage: StageLock, Err: err}
	}
	defer unlock()
	if err := Stopped(ctx); err != nil {
		// Клиент отказался, пока вызов ждал замка: действия не было, и
		// квитанции тоже.
		return &Ended{ActionID: a.ActionID, Outcome: a.Outcome, Stage: StageStopped, Err: err}
	}
	// Действия агента, оборвавшиеся посреди (сервер убит, паника, квитанция
	// исхода не записалась, убит другой сеанс того же агента; P-957), — их
	// исходы у системы, раньше этого: под замком идущих действий нет, и
	// открытое — оборвано. Пока исхода нет, они в счёте окна худшим случаем. Не
	// вышло — действие идёт, следующее спросит снова.
	if c.cutIn() {
		sctx := ctx
		if sctx == nil {
			sctx = context.Background()
		}
		if _, err := c.settle(context.WithoutCancel(sctx)); err != nil {
			c.log.Warn("the outcomes of actions cut off in the middle could not be settled: they count toward the window as the worst case, and the next action tries again",
				"err", err)
		}
	}
	// Время — после замка: частота считается по нему. Раньше оно ставилось до
	// ожидания, а ждать можно дольше минуты (до времени действия и lockWait),
	// и действия, прождавшие в очереди за долгим, были записаны в прошлое —
	// счёт их не видел, и проходили все подряд (R2 заход 2).
	a.Time = c.now().UTC().Format(time.RFC3339Nano)
	st := &Step{c: c, ctx: ctx, b: b}
	stage := StageRate
	err = c.throttle(b)
	if err == nil {
		stage = StageRan
		if err = c.askedAgain(b); err == nil {
			if err = fn(st); st.overtaken != nil {
				err = st.overtaken
			}
		}
		if st.notStarted && !st.intent {
			return err
		}
	}
	if err != nil {
		a.Error = err.Error()
	}
	// Слова системы в ошибке и числа строк — в счёт чтений агента, под его
	// замком: до квитанции, которая этот счёт и меняет (told.go).
	err, counted := c.tell(ctx, a, err, st.numbers)
	defer counted()
	// Агент мог не узнать, чем действие кончилось: клиент отказался, когда оно
	// уже шло, или молча перестал ждать — по stdio об этом не сказано никак, и
	// судить остаётся по времени. То же — об отказе, который рассказал агенту о
	// первом таком же изменении (repeat.go).
	a.Unheard = c.mindsRepeats() && (st.intent || a.Cause == CauseRepeated) && (Stopped(ctx) != nil || time.Since(began) >= slowAnswer)
	if a.Outcome == "committed" && !st.intent {
		c.log.Error("an action was committed without its intent: the collector keeps its change as a fingerprint, not as the agent's action",
			"action", a.ActionID, "tool", tool)
		a.Cause = CauseNoIntent
	}
	if werr := c.Keep(b); werr != nil {
		// Действие без квитанции — дыра в учёте: о ней должен узнать и агент, и
		// оператор. Намерение осталось без исхода: следующее действие спросит
		// систему, чем это кончилось (Settle).
		c.log.Error("receipt not written", "action", a.ActionID, "outcome", a.Outcome, "err", werr)
		return &Ended{ActionID: a.ActionID, Outcome: a.Outcome, Cause: a.Cause, Stage: stage, Err: err, Lost: werr}
	}
	if err == nil {
		return nil
	}
	return &Ended{ActionID: a.ActionID, Outcome: a.Outcome, Cause: a.Cause, Stage: stage, Err: err}
}

// throttle — предел действий в минуту: отказ раньше, чем действие пойдёт в
// систему.
func (c *Core) throttle(b Body) error {
	lim := c.adapter.Settings().Limits.ActionsPerMinute
	if lim <= 0 {
		return nil
	}
	now := c.now()
	actions, _, alerted, err := c.Usage(now, "")
	if err != nil {
		// Не сосчитать — не пускать: предел, который молча не работает, хуже
		// его отсутствия.
		return fmt.Errorf("the receipts journal could not be read, so the limit of %d actions a minute cannot be checked: %w", lim, err)
	}
	if actions < lim {
		return nil
	}
	a := b.Common()
	a.Outcome, a.Cause = "refused", CauseRate
	// Тревога людям — на первый отказ и потом не чаще раза в минуту: агент в
	// цикле не должен завалить их сообщениями. В квитанциях — каждый отказ, и
	// по ним же видно, когда тревога уже была: сеансов у агента много.
	if now.Sub(alerted[CauseRate]) >= time.Minute {
		// В квитанции «тревога ушла» — только если сборщик её увидит: файл
		// квитанций есть.
		a.Alerted = c.MarkRefused(b, map[string]any{"actions": actions, "limit": lim})
	}
	return fmt.Errorf("%d actions in the last minute, and the limit is %d. Wait before the next one and do not retry in a loop; if this pace is needed, ask a person to raise the limit",
		actions, lim)
}

// roleRefused — вызов не пошёл по роли (Step.Role, Note): исход failed с
// причиной role, тревога — на первый отказ и потом не чаще раза в минуту.
// Раньше шлюз стоял молча: агенту — отказ на каждый вызов, людям — ничего, ни
// в журнале сервера, ни тревогой (P-522).
func (c *Core) roleRefused(b Body) {
	a := b.Common()
	a.Outcome, a.Cause = "failed", CauseRole
	now := c.now()
	// Квитанций не прочесть — тревога: лишняя лучше, чем ни одной.
	if _, _, alerted, err := c.Usage(now, ""); err != nil || now.Sub(alerted[CauseRole]) >= time.Minute {
		a.Alerted = c.MarkRefused(b, nil)
	}
}

// Note — квитанция вызова-чтения: без замка действий и без счёта частоты, без
// намерения — только исход, в память сеанса и в файл. Ядро ставит номер,
// время, агента, инструмент tool, клиента и ошибку err (Error). Отказ по
// роли адаптер помечает причиной CauseRole в теле: исход — failed, тревога —
// не чаще раза в минуту (как Step.Role); тревога людям идёт по квитанции, и
// агент, который только читает, иначе стоял бы без неё. Иной исход (у
// PostgreSQL — чтение, вышедшее из своей транзакции, escaped) адаптер ставит
// сам. Квитанция не записалась — ERROR в журнал; что сказать агенту, решает
// адаптер.
//
// Отдаёт слова агенту о вызове, который не пошёл: err с номером квитанции. Номер нужен в
// любом ответе на вызов, о котором есть квитанция: по нему шлюз перед моделью узнаёт, что
// ответ она получила (llmgate, actionids.go). Об отказе без номера страница руководителя
// говорила, что модель его не видела (P-1186).
func (c *Core) Note(tool string, b Body, err error) error {
	c.note(tool, b, err)
	return fmt.Errorf("action %s did not run: %w", b.Common().ActionID, err)
}

// note — Note, который говорит, записалась ли квитанция (Read).
func (c *Core) note(tool string, b Body, err error) error {
	a := b.Common()
	a.ActionID, a.Time = c.cfg.NewID(), c.now().UTC().Format(time.RFC3339Nano)
	a.Agent, a.Tool, a.Client = c.adapter.Settings().Agent, tool, c.client
	a.Policy, a.Owner, a.Via, a.Session, a.Turn = c.policyRef(), c.owner(), c.via, c.talk.session, c.talk.turn
	if err != nil {
		a.Error = err.Error()
	}
	if a.Cause == CauseRole {
		c.roleRefused(b)
	}
	werr := c.Keep(b)
	if werr != nil {
		c.log.Error("receipt not written", "action", a.ActionID, "outcome", a.Outcome, "err", werr)
	}
	return werr
}
