package mcpcore

// Учёт расхода агента и замок его действий: пределы, которые не зависят от
// прав агента в системе, — сколько действий в минуту и сколько строк за окно.
//
// ПОЧЕМУ СЧЁТ — В СОСТОЯНИИ ШЛЮЗА. Ядро живёт один сеанс агента. Счёт в
// памяти обнулялся бы с каждым новым сеансом, а состояние шлюза (state.go) у
// всех сеансов агента общее: каждое действие, его время и число строк
// попадают в него в миг записи своей квитанции. Под замком действий агента
// (ActionLock) сеансы проверяют пределы по очереди. Раньше счёт шёл по файлу
// квитанций — с его поворотами, копиями строк и мусором (P-634, P-648).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// Причины отказа и срыва действия (gateway.Action.Cause, в квитанции исхода).
// Свои причины системы — у адаптера (у PostgreSQL — escaped).
const (
	CauseRowLimit   = "row-limit"   // действие меняет больше строк, чем можно одному
	CauseWindowRows = "window-rows" // с ним агент превысил бы предел строк за окно
	CauseRate       = "rate"        // слишком много действий за минуту
	CauseTimeout    = "timeout"     // запрос шёл дольше предела и отменён
	CauseUnknown    = "unknown"     // связь с системой оборвалась на фиксации: действие могло зафиксироваться
	CauseCancelled  = "cancelled"   // клиент отказался от вызова до фиксации: откачено, тревоги нет
	CauseReadLimit  = "read-limit"  // чтение вывело бы агента за предел строк или байт за окно: ответ не отдан
	CauseRole       = "role"        // учётная запись сервера в системе не своя: вызов не пошёл, и не пойдёт ни один, пока лишнее не уберут
	// Отказы по правилам (internal/policy, п. 118): вызов не пошёл, в счёт
	// пределов не идёт, тревоги людям нет — отказ виден в квитанциях и на
	// странице руководителя, как отказ шлюза к моделям.
	CauseNoRule   = "no-rule"   // ни одно правило не пускает агента к серверу
	CauseReadOnly = "read-only" // правило агента даёт только читать, а инструмент меняет
	CauseNoUndo   = "no-undo"   // правило агента не даёт откатывать (undo)
	// Одобрение человеком (approvals.go, п. 127): действие откачено или не
	// начиналось.
	CauseNeedsApproval = "needs-approval" // строк больше, чем правило даёт без человека: ждёт решения (Action.Ask), людям — тревога
	CauseNotApproved   = "not-approved"   // агент назвал одобрение, которого нет или которое сюда не годится
	CauseDenied        = "denied"         // человек запретил
	// CauseRepeated — то же изменение агент уже посылал, и чем оно кончилось,
	// он мог не узнать (repeat.go): второй раз не послано, номер первого — в
	// Action.Repeats.
	CauseRepeated = "repeated"
	// CauseAskedAgain — действие шло в ответе чата, который человек попросил
	// заново, а прежний ответ на этом месте разговора данные уже изменил
	// (again.go, п. 157): номер его действия — в Action.Repeats.
	CauseAskedAgain = "asked-again"
	// CauseStopped — люди остановили агентов (halt.go, п. 164): вызов не начат или не доведён.
	CauseStopped = "stopped"
)

// ByRules — отказ по правилам: причина cause — одна из CauseNoRule,
// CauseReadOnly, CauseNoUndo.
func ByRules(cause string) bool {
	return cause == CauseNoRule || cause == CauseReadOnly || cause == CauseNoUndo
}

// Usage — сколько действий агент сделал за последнюю минуту, сколько строк
// изменил за окно и когда об отказе за частоту и по роли (по причине)
// последний раз ушла тревога. Действие без исхода — в счёте худшим случаем
// (предел одного действия, без него — предел окна), пока исход его не
// заменит.
//
// self — действие, которое сейчас идёт: его намерение уже в состоянии, а
// строки считает тот, кто спрашивает; пусто — действие ещё не начато.
func (c *Core) Usage(now time.Time, self string) (actions, rows int, alerted map[string]time.Time, err error) {
	st := c.adapter.Settings()
	s, err := c.current(now)
	if err != nil {
		return 0, 0, nil, err
	}
	return s.usage(st, now, self)
}

// current — состояние шлюза сейчас. Файла квитанций нет (тесты) — по памяти
// этого сеанса: те же правила (fold) по его исходам.
func (c *Core) current(now time.Time) (state, error) {
	if c.adapter.Settings().Receipts.Path != "" {
		return c.load()
	}
	var raw json.RawMessage
	for _, e := range c.recent {
		if next, err := c.fold(raw, gateway.Receipt{Action: e.ActionID, Step: alert.StepOutcome, Body: e.Body, Time: now}); err == nil {
			raw = next
		}
	}
	var s state
	json.Unmarshal(raw, &s)
	return s, nil
}

// usage — счёт агента st.Agent по состоянию на миг now (Usage).
func (s *state) usage(st Settings, now time.Time, self string) (actions, rows int, alerted map[string]time.Time, err error) {
	if u := s.Agents[st.Agent]; u != nil {
		for _, it := range u.Spent {
			age := now.Sub(time.UnixMilli(it.At))
			if age <= time.Minute {
				actions += max(it.N, 1)
			}
			if age <= st.Limits.Window {
				rows += it.Rows
			}
		}
		if len(u.Alerted) > 0 {
			alerted = map[string]time.Time{}
			for cause, at := range u.Alerted {
				alerted[cause] = time.UnixMilli(at)
			}
		}
	}
	for _, o := range s.Open {
		if o.Agent == st.Agent && (self == "" || o.ActionID != self) && now.Sub(actionTime(o.Time, now)) <= time.Minute {
			actions++
		}
	}
	_, held := s.cutRows(st, now, self)
	return actions, rows + held, alerted, nil
}

// cutRows — действия агента st.Agent без исхода в окне на миг now и сколько строк
// за них в счёте: у каждого худший случай (worstRows).
func (s *state) cutRows(st Settings, now time.Time, self string) (ids []string, rows int) {
	for _, o := range s.Open {
		if o.Agent == st.Agent && (self == "" || o.ActionID != self) && now.Sub(actionTime(o.Time, now)) <= st.Limits.Window {
			ids = append(ids, o.ActionID)
		}
	}
	return ids, len(ids) * worstRows(st.Limits)
}

// cutRows — то же по состоянию сейчас (Step.unsettled).
func (c *Core) cutRows(now time.Time, self string) (ids []string, rows int, err error) {
	s, err := c.current(now)
	if err != nil {
		return nil, 0, err
	}
	ids, rows = s.cutRows(c.adapter.Settings(), now, self)
	return ids, rows, nil
}

// MarkRefused кладёт подробности отказа в квитанцию исхода действия b
// (Common().Info): по ней сборщик поднимает тревогу для людей (pginput,
// receipts.go). В журнал системы ничего не пишется: «что случилось» говорит
// подписанная квитанция шлюза (DECISIONS, п. 42). true — тревога будет: файл
// квитанций есть.
func (c *Core) MarkRefused(b Body, info map[string]any) bool {
	rc := b.Common()
	if rc.Info == nil {
		rc.Info = map[string]any{}
	}
	for k, v := range info {
		rc.Info[k] = v
	}
	return c.adapter.Settings().Receipts.Path != ""
}

// ActionLock — замок на действие агента для всех его сеансов: flock на
// файле рядом с квитанциями, свой у каждого агента. Проверка частоты и окна,
// действие и квитанция идут под ним: без замка одновременные сеансы
// проходили проверку разом, и при пределе 4 действия в минуту из 30
// одновременных проходило до 30 (P-252). Ждёт не дольше, чем может идти одно
// действие (Limits.ActionTime) и ещё lockWait: дольше — другое действие
// агента зависло, и агенту честнее так и сказать. Клиент отказался от вызова
// ctx, пока ждали, — Stopped. Без файла квитанций на чтение (тесты) замка
// нет.
func (c *Core) ActionLock(ctx context.Context) (func(), error) {
	return c.lockFor(ctx, "", lockWait+c.adapter.Settings().Limits.ActionTime)
}

// lockFor — ActionLock, который ждёт замок не дольше wait. what — чей замок:
// "" — действий, ".reads" — счёта чтений (reads.go).
func (c *Core) lockFor(ctx context.Context, what string, wait time.Duration) (func(), error) {
	st := c.adapter.Settings()
	if st.Receipts.Path == "" {
		return func() {}, nil
	}
	sum := sha256.Sum256([]byte(st.Agent))
	path := st.Receipts.Path + "." + hex.EncodeToString(sum[:8]) + what + ".lock"
	deadline := time.Now().Add(wait)
	for {
		// Файл замка лежит в каталоге квитанций, а его пишет и тот, у кого
		// ключа нет: подмени он файл другим (или ссылкой), сеансы держали бы
		// замки разных файлов и шли бы разом — мимо счёта пределов (P-252).
		// Замок взят — путь обязан вести к тому же файлу, иначе — заново.
		f, err := openLock(path)
		if err != nil {
			return nil, fmt.Errorf("the lock of the agent's actions could not be opened, so the limits cannot be checked: %w", err)
		}
		locked := false
		for {
			locked, err = tryLock(f)
			if locked || err != nil || time.Now().After(deadline) {
				break
			}
			if serr := Stopped(ctx); serr != nil {
				// Клиент отказался, пока вызов ждал замка: действия не будет.
				f.Close()
				return nil, serr
			}
			time.Sleep(20 * time.Millisecond)
		}
		if !locked {
			f.Close()
			if err == nil {
				return nil, fmt.Errorf("another action of this agent has been running for more than %s: wait for it and do not retry in a loop", wait)
			}
			return nil, fmt.Errorf("the lock of the agent's actions failed, so the limits cannot be checked: %w", err)
		}
		held, herr := f.Stat()
		now, nerr := os.Lstat(path)
		if herr == nil && nerr == nil && held.Mode().IsRegular() && os.SameFile(held, now) {
			return func() { unlock(f); f.Close() }, nil
		}
		f.Close()
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("the lock file of the agent's actions %s keeps being replaced, so the limits cannot be checked", path)
		}
	}
}

// lockWait — сколько ждать замок сверх времени одного действия (в тестах — меньше).
var lockWait = 10 * time.Second

// TryLock берёт замок на файле path (заводит его), не дожидаясь: ok false —
// его держит другой процесс. release отпускает; отпускает его и конец
// процесса. По нему сеансы одного сервера, запущенные рядом (stdio), решают,
// кто из них делает общее дело: доставляет тревоги esmcp.
func TryLock(path string) (release func(), ok bool, err error) {
	f, err := openLock(path)
	if err != nil {
		return nil, false, err
	}
	if ok, err = tryLock(f); err != nil || !ok {
		f.Close()
		return nil, false, err
	}
	return func() { unlock(f); f.Close() }, true, nil
}
