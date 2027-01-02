package mcpcore

// СОСТОЯНИЕ ШЛЮЗА (DECISIONS, п. 91). Что выяснению исходов и пределам надо
// знать о прошлых действиях — какие оборвались без исхода и сколько агент
// потратил за окно, — лежит в голове цепочки шлюза (gateway.Chain), рядом с
// ключом, куда пишет только шлюз, и меняется в миг записи каждой своей
// квитанции: под замком цепочки, до строки (fold). Файл квитанций ядро для
// этого больше не перечитывает: его пишут и без ключа (копии, мусор,
// обрезка) и поворачивают (mv, copytruncate, сжатие), и каждое решение по
// нему было дырой (P-628, P-633, P-634, P-639…P-642, P-648).

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// state — состояние шлюза у ядра MCP (gateway.Head.State): у цепочки шлюза
// одно на всех его агентов.
type state struct {
	// System — чей адаптер складывает состояние (Info.Name): цепочка — одной
	// системы. Сервер другой системы на той же цепочке складывал бы чужие
	// квитанции своим адаптером — у оборванных действий не было бы ключа
	// выяснения, а окна пределов сбивались бы (P-675); он получает отказ.
	// Пусто — голова прежней версии: её берёт первый, кто запишет.
	System string `json:"system,omitempty"`
	// Open — действия без исхода (намерение есть, исхода нет), по порядку
	// цепочки: оборвались — или идут у другого сеанса.
	Open []Cut `json:"open,omitempty"`
	// Agents — расход и тревоги по агентам.
	Agents map[string]*usage `json:"agents,omitempty"`
}

// Cut — действие без исхода, как его держит состояние: общие поля его
// намерения, ссылки (у PostgreSQL — на транзакцию) и ключ выяснения от
// адаптера (Settler.SettleKey). Текста действия (SQL, операции 1С) здесь
// нет: он в намерении, а намерение — у сборщика и в хранилище. Причина —
// есть (до 2000 байт, maxReason адаптеров): по исходу сборщик пишет тревогу
// людям, и в ней — зачем действие шло.
type Cut struct {
	Agent    string          `json:"agent"`
	Via      string          `json:"via,omitempty"`
	Session  string          `json:"session,omitempty"`
	Turn     *gateway.Turn   `json:"turn,omitempty"`
	ActionID string          `json:"action"`
	Tool     string          `json:"tool"`
	Step     string          `json:"step"`
	Time     string          `json:"time"` // время действия (Action.Time): по нему — окно
	Reason   string          `json:"reason,omitempty"`
	Undoes   string          `json:"undoes,omitempty"`
	Seq      uint64          `json:"seq"` // квитанция намерения
	Refs     []gateway.Ref   `json:"refs,omitempty"`
	Key      json.RawMessage `json:"key,omitempty"`
	// Approved — действие пошло по одобрению человека: пока исхода нет, то же
	// одобрение второму действию не годится.
	Approved *gateway.Approved `json:"approved,omitempty"`
}

// Common — общие поля тела квитанции исхода действия cut: с них адаптер
// начинает тело выясненного исхода (Settler.OutcomeOf).
func (c Cut) Common() gateway.Action {
	return gateway.Action{ActionID: c.ActionID, Time: c.Time, Agent: c.Agent, Via: c.Via, Session: c.Session, Turn: c.Turn, Tool: c.Tool, Reason: c.Reason, Undoes: c.Undoes, Approved: c.Approved}
}

// usage — расход агента: действия окна и когда последний раз ушла тревога
// об отказе за частоту и по роли.
type usage struct {
	// Keep — сколько помнить, мс: самое длинное окно агента (не меньше
	// минуты), как его знает тот, кто последним записал квитанцию агента.
	Keep  int64   `json:"keep"`
	Spent []spend `json:"spent,omitempty"`
	// Alerted — причина (rate, role, read-limit) → время действия, об отказе которого
	// последний раз ушла тревога, мс.
	Alerted map[string]int64 `json:"alerted,omitempty"`
	// Reads — отданное чтениями, корзинами (reads.go).
	Reads []given `json:"reads,omitempty"`
	// Asks — запросы на одобрение, по порядку: ждут решения человека или уже
	// потрачены (approvals.go).
	Asks []ask `json:"asks,omitempty"`
	// Doubts — недавние изменения, которые второй раз не посылаются, по порядку
	// (repeat.go).
	Doubts []Doubt `json:"doubts,omitempty"`
	// Answers — ответы чата, которые изменили данные, по порядку (again.go).
	Answers []answered `json:"answers,omitempty"`

	// enc — эта запись байтами: есть — она общая, и меняют только её копию
	// (statecode.go). due — миг, мс, раньше которого prune в ней ничего не
	// изменит.
	enc json.RawMessage
	due int64
}

// spend — действие с исходом в счёте агента: когда (время действия, мс),
// сколько строк. Старше минуты — корзинами (bucket): действия одного
// отрезка — одной записью со временем последнего и суммой строк. Окно так
// считает их чуть дольше, чем надо, но не меньше: занизить расход нельзя.
type spend struct {
	At   int64 `json:"t"`
	Rows int   `json:"r,omitempty"`
	N    int   `json:"n,omitempty"` // действий в корзине; 0 — одно
}

// bucketsPerKeep — на сколько отрезков делится окно у корзин: запись
// состояния не растёт с числом действий агента.
const bucketsPerKeep = 64

// find — место открытого действия id агента в s.Open; -1 — нет.
func (s *state) find(agent, id string) int {
	return slices.IndexFunc(s.Open, func(c Cut) bool { return c.Agent == agent && c.ActionID == id })
}

// of — расход агента (заводится).
func (s *state) of(agent string) *usage {
	if s.Agents == nil {
		s.Agents = map[string]*usage{}
	}
	u := s.Agents[agent]
	if u == nil {
		u = &usage{}
		s.Agents[agent] = u
	}
	return u
}

// fold — что своя квитанция r меняет в состоянии шлюза (gateway.Chain.Fold):
//
//   - намерение действия (intent, undo) инструмента-действия — открыто, с
//     ключом выяснения; ещё одно намерение того же действия (откат,
//     повторённый в порядке внешних ключей, R1-1) — то же действие, ключ —
//     новый;
//   - исход — закрывает его и идёт в счёт: строки у зафиксированного и у
//     неизвестного (rows_unknown — худший случай); отказ за частоту и по роли
//     — не в счёт (P-522); тревога (alerted) — время; действие, которому
//     нужно одобрение, — запрос (ask), пошедшее по одобрению — тратит его;
//   - чтение с квитанцией (Read) — в счёт чтений, кроме отказа; туда же —
//     слова системы и числа строк в ответе на действие (Told);
//   - метка о сервере, поднятом из копии (gateway.RestoredOf), — снимает все
//     запросы на одобрение (forgetAsks);
//   - прочая квитанция не действия (чтение без счёта — только тревога по роли,
//     чужое тело) — ничего.
//
// Свои квитанции и только они: копию строки, дописанную в файл без ключа,
// fold не видит никогда.
func (c *Core) fold(raw json.RawMessage, r gateway.Receipt) (json.RawMessage, error) {
	s, err := c.stateOf(raw)
	if err != nil {
		return nil, err
	}
	if err := c.ownChain(s); err != nil {
		return nil, err
	}
	if _, ok := gateway.RestoredOf(r); ok {
		return c.forgetAsks(raw, s)
	}
	var a gateway.Action
	if json.Unmarshal(r.Body, &a) != nil || a.ActionID != r.Action || a.Agent == "" {
		return raw, nil
	}
	s = s.fork(a.Agent)
	c.count(&s, a, r)
	s.prune(r.Time)
	out, err := s.encode()
	if err != nil {
		return nil, err
	}
	seenStates.Add(c.adapter.Settings().Receipts.head(), out, s)
	return out, nil
}

// forgetAsks — состояние s (его байты — raw) без запросов на одобрение: сервер
// поднят из копии (DECISIONS, п. 149). Запрос, который в копии ждёт решения или
// уже одобрен, прежний сервер после неё мог и выполнить, а здесь об этом ничего
// нет: то же одобрение пустило бы то же изменение второй раз. Агент просит
// заново, и человек решает заново. Расход, действия без исхода и недавние
// изменения (Doubts) остаются: с ними сервер только строже.
func (c *Core) forgetAsks(raw json.RawMessage, s state) (json.RawMessage, error) {
	left := s.fork("")
	changed := false
	for name, u := range s.Agents {
		if len(u.Asks) == 0 {
			continue
		}
		u = u.fork()
		u.Asks = nil
		left.Agents[name] = u
		changed = true
	}
	if !changed {
		return raw, nil
	}
	out, err := left.encode()
	if err != nil {
		return nil, err
	}
	seenStates.Add(c.adapter.Settings().Receipts.head(), out, left)
	return out, nil
}

// count — что меняет в s квитанция r с телом a (fold). s и запись агента a в
// нём — свои (fork).
func (c *Core) count(s *state, a gateway.Action, r gateway.Receipt) {
	info, st := c.adapter.Info(), c.adapter.Settings()
	s.System = info.Name
	action := slices.Contains(info.ActionTools, a.Tool)
	at := actionTime(a.Time, r.Time)
	switch r.Step {
	case alert.StepIntent, alert.StepUndo:
		if !action {
			break
		}
		cut := Cut{Agent: a.Agent, Via: a.Via, Session: a.Session, Turn: a.Turn, ActionID: a.ActionID, Tool: a.Tool, Step: r.Step, Time: a.Time, Reason: a.Reason, Undoes: a.Undoes, Seq: r.Seq, Refs: r.Refs, Approved: a.Approved}
		if f, ok := c.adapter.(Settler); ok {
			cut.Key = keyBytes(f.SettleKey(Entry{Action: a, Step: r.Step, Refs: r.Refs, Body: r.Body, Written: r.Time}))
		}
		if i := s.find(a.Agent, a.ActionID); i >= 0 {
			s.Open[i] = cut
		} else {
			s.Open = append(s.Open, cut)
		}
	case alert.StepOutcome:
		u := s.of(a.Agent)
		var cut *Cut
		if i := s.find(a.Agent, a.ActionID); i >= 0 {
			open := s.Open[i]
			cut = &open
			s.Open = slices.Delete(s.Open, i, i+1)
		}
		u.doubted(c.adapter, cut, a, r, r.Time)
		if action && a.Cause != CauseRate && a.Cause != CauseRole && a.Cause != CauseStopped && !ByRules(a.Cause) {
			rows := 0
			if a.Outcome == "committed" || a.Outcome == "unknown" {
				rows = a.Rows
				if a.RowsUnknown {
					// Счёт строк потерян вместе с сервером (Settle): худший
					// случай, как у намерения без исхода.
					rows = max(a.Rows, worstRows(st.Limits))
				}
			}
			u.Spent = append(u.Spent, spend{At: at.UnixMilli(), Rows: rows})
		}
		if a.Read != nil && a.Outcome != "refused" {
			u.Reads = append(u.Reads, given{At: at.UnixMilli(), Rows: a.Read.Rows, Bytes: a.Read.Bytes})
		}
		if action && a.Told > 0 {
			u.Reads = append(u.Reads, given{At: at.UnixMilli(), Bytes: a.Told})
		}
		if a.Alerted && (a.Cause == CauseRate || a.Cause == CauseRole || a.Cause == CauseReadLimit) && at.UnixMilli() > u.Alerted[a.Cause] {
			if u.Alerted == nil {
				u.Alerted = map[string]int64{}
			}
			u.Alerted[a.Cause] = at.UnixMilli()
		}
		if action {
			u.asked(a, at)
			u.answered(a, r.Time, a.Agent == st.Agent && st.Limits.counted())
		}
	}
	// Срок — у агента этого ядра свой; чужого агента (сборка заново по
	// файлу, где квитанции всех агентов шлюза) — тот же, пока его ядро не
	// запишет своего: без правил настройки у агентов одного сервера общие.
	// С правилами (п. 118) окно у каждого своё и здесь его не знать: чужой
	// расход помнится самое долгое окно правил, пока его ядро не запишет
	// своего, — короче было бы забыть расход раньше его окна.
	if u := s.Agents[a.Agent]; u != nil && (a.Agent == st.Agent || u.Keep == 0) {
		keep := keepOf(st.Limits)
		if _, rules := c.Grant(); rules && a.Agent != st.Agent {
			keep = maxKeep
		}
		u.Keep = keep.Milliseconds()
	}
}

// actionTime — время действия из тела; не читается — время квитанции.
func actionTime(s string, written time.Time) time.Time {
	if at, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return at
	}
	return written
}

// maxKeep — сколько помнить расход чужого агента при правилах: самое
// длинное окно, какое правило может дать (policy.MaxWindow).
const maxKeep = 24 * time.Hour

// keepOf — сколько помнить расход: самое длинное окно, не меньше минуты
// (частота).
func keepOf(lim Limits) time.Duration { return max(time.Minute, lim.Window) }

// worstRows — строк у действия, чей счёт неизвестен (намерение без исхода,
// rows_unknown): предел одного действия, без него — предел окна.
func worstRows(lim Limits) int {
	if lim.RowLimit > 0 {
		return lim.RowLimit
	}
	return lim.WindowRows
}

// prune забывает расход старше окна агента (на миг now — время квитанции),
// собирает действия старше минуты в корзины и убирает агентов, о которых
// помнить нечего. Запись, которой забывать ещё нечего (due), не трогает, а
// общую (enc) заменяет копией.
func (s *state) prune(now time.Time) {
	ms := now.UnixMilli()
	for name, u := range s.Agents {
		if ms < u.due {
			continue
		}
		if u.enc != nil {
			u = u.fork()
			s.Agents[name] = u
		}
		keep := max(u.Keep, time.Minute.Milliseconds())
		width := max(time.Minute.Milliseconds(), keep/bucketsPerKeep)
		// Выясненный исход несёт время намерения: по порядку цепочки время
		// не растёт.
		slices.SortStableFunc(u.Spent, func(a, b spend) int { return int(a.At - b.At) })
		var out []spend
		for _, it := range u.Spent {
			switch {
			case ms-it.At > keep:
				continue
			case ms-it.At > time.Minute.Milliseconds():
				// Корзина отрезка: время — последнего действия в ней.
				if n := len(out); n > 0 && out[n-1].At/width == it.At/width && ms-out[n-1].At > time.Minute.Milliseconds() {
					last := &out[n-1]
					last.N = max(last.N, 1) + max(it.N, 1)
					last.Rows += it.Rows
					last.At = max(last.At, it.At)
					continue
				}
			}
			out = append(out, it)
		}
		u.Spent = out
		u.Reads = pruneReads(u.Reads, ms, keep)
		for cause, at := range u.Alerted {
			if ms-at > keep {
				delete(u.Alerted, cause)
			}
		}
		u.Asks = slices.DeleteFunc(u.Asks, func(q ask) bool { return ms-q.At > askKeep.Milliseconds() })
		u.Doubts = slices.DeleteFunc(u.Doubts, func(d Doubt) bool { return ms-d.At > RepeatKeep.Milliseconds() })
		u.Answers = slices.DeleteFunc(u.Answers, func(x answered) bool { return ms-x.At > answersKeep.Milliseconds() })
		if len(u.Spent) == 0 && len(u.Reads) == 0 && len(u.Alerted) == 0 && len(u.Asks) == 0 && len(u.Doubts) == 0 && len(u.Answers) == 0 {
			delete(s.Agents, name)
		}
	}
}

// chain — цепочка своих квитанций шлюза с состоянием ядра (fold).
func (c *Core) chain() *gateway.Chain {
	r := c.adapter.Settings().Receipts
	return &gateway.Chain{Path: r.Path, Head: r.head(), Key: r.Key, Name: r.Gateway, Fold: c.fold, Cut: c.cut, Join: c.join,
		Crash: chainCrash, Layout: chainLayout}
}

// chainCrash и chainLayout — для симуляции обрывов (sim_test.go):
// gateway.Chain.Crash и Layout.
var (
	chainCrash  func(point string)
	chainLayout gateway.Layout
)

// head — голова цепочки и состояния; без неё в настройках — рядом с файлом
// квитанций (тесты: esmcp всегда ставит её рядом с ключом).
func (r Receipts) head() string {
	if r.Head != "" {
		return r.Head
	}
	return r.Path + ".head"
}

// load — состояние шлюза из головы: его читают и другие сеансы, и менять его
// нельзя (statecode.go). Собрано заново (головы не было, её
// писала версия без состояния) — WARN: чего нет в текущем файле
// квитанций (до поворота), того нет и в нём.
func (c *Core) load() (state, error) {
	raw, rebuilt, err := c.chain().State()
	if err != nil {
		return state{}, fmt.Errorf("the state of the gateway could not be read: %w", err)
	}
	if rebuilt {
		c.rebuiltWarn()
	}
	s, err := c.stateOf(raw)
	if err != nil {
		return state{}, err
	}
	if err := c.ownChain(s); err != nil {
		return state{}, err
	}
	return s, nil
}

// ErrForeignChain — состояние цепочки квитанций складывает сервер другой
// системы (P-675).
var ErrForeignChain = errors.New("the receipts file is kept by a server of another system")

// ownChain — состояние цепочки складывает адаптер этой же системы (или ещё
// ничей: голова прежней версии). Иначе — отказ со словами, что делать: два
// сервера разных систем на одном файле квитанций (P-675).
func (c *Core) ownChain(s state) error {
	if name := c.adapter.Info().Name; s.System != "" && s.System != name {
		return fmt.Errorf("%w (%s), and this one is %s: give each server a receipts file of its own (%s)",
			ErrForeignChain, s.System, name, c.adapter.Settings().Receipts.Path)
	}
	return nil
}

// CheckChain — цепочка квитанций этого сервера ему годится: её состояние
// не ведёт сервер другой системы (P-675). esmcp зовёт при запуске: отказ —
// до первого вызова агента, а не на его действии. Прочие ошибки состояния —
// не здесь: они, как и прежде, — на первом действии.
func (c *Core) CheckChain() error {
	if c.adapter.Settings().Receipts.Path == "" {
		return nil
	}
	if _, err := c.load(); errors.Is(err, ErrForeignChain) {
		return err
	}
	return nil
}

func (c *Core) rebuiltWarn() {
	c.log.Warn("the state of the gateway (actions without an outcome, the agents' spending) was missing or behind its chain, and is rebuilt from the current receipts file: "+
		"what lies only in rotated files is not in it", "file", c.adapter.Settings().Receipts.Path)
}
