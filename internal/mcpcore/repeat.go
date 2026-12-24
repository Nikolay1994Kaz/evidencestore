package mcpcore

// ПОВТОР ИЗМЕНЕНИЯ, О КОТОРОМ НЕ ИЗВЕСТНО, ЧЕМ ОНО КОНЧИЛОСЬ (DECISIONS,
// п. 130; заход 23.12, P-956). Изменение в чужой системе может идти дольше,
// чем ждёт клиент MCP: клиент бросил вызов, слов «не повторять» никто не
// прочёл, и модель зовёт то же самое ещё раз. Там, где изменение — не
// транзакция и номера у него нет, система исполнит его второй раз: робот уже
// двинул сделку дальше, а повтор вернёт её назад.
//
// Поэтому состояние шлюза помнит недавние изменения, чей исход неизвестен, чей
// ответ клиент мог не дождаться (Action.Unheard) или после которых в записи
// стоит не то, что просил агент (Doubt), и такое же второй раз не пускает:
// агенту — чем кончилось первое. Включает это адаптер (Repeater): у PostgreSQL
// и 1С есть транзакция и забор номера.

import (
	"bytes"
	"encoding/json"
	"slices"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// Repeater — адаптер, которому повтор недавнего изменения опасен.
type Repeater interface {
	// Doubtful — об исходе e агент мог не узнать, или сделано не то, что он
	// просил: такое же изменение в ближайшие RepeatKeep не посылается
	// (Step.Repeated).
	Doubtful(e Entry) bool
}

// mindsRepeats — адаптер помнит недавние изменения (Repeater).
func (c *Core) mindsRepeats() bool {
	_, ok := c.adapter.(Repeater)
	return ok
}

const (
	// RepeatKeep — сколько помнить такое изменение. Запрос, застрявший в
	// дороге, дольше не ходит, а человек, который проверил запись, повторит
	// его и позже.
	RepeatKeep = 10 * time.Minute
	// maxDoubts — сколько их помнится у одного агента: последние.
	maxDoubts = 16
)

// Doubt — изменение агента, которое снова не посылается: какое (Key — ключ
// выяснения его намерения, Settler.SettleKey), чем и когда кончилось.
type Doubt struct {
	ActionID string          `json:"id"`
	Tool     string          `json:"tool"`
	Outcome  string          `json:"outcome"`
	At       int64           `json:"t"` // мс
	Key      json.RawMessage `json:"key"`
	// Unheard — сделано так, как просили, но ответа клиент мог не дождаться:
	// агенту достаточно сказать об этом один раз.
	Unheard bool `json:"unheard,omitempty"`
}

// Time — когда оно кончилось.
func (d Doubt) Time() time.Time { return time.UnixMilli(d.At).UTC() }

// doubted — что исход a действия cut (квитанция r) добавляет к запомненному, и
// что он снимает.
func (u *usage) doubted(f Adapter, cut *Cut, a gateway.Action, r gateway.Receipt, at time.Time) {
	if a.Cause == CauseRepeated {
		// Агенту сказано, чем кончилось то изменение: следующее такое же — уже
		// новое, если первое было сделано и дело только в ответе.
		if !a.Unheard {
			u.Doubts = slices.DeleteFunc(u.Doubts, func(d Doubt) bool { return d.ActionID == a.Repeats && d.Unheard })
		}
		return
	}
	rp, ok := f.(Repeater)
	if !ok || cut == nil || len(cut.Key) == 0 || !rp.Doubtful(Entry{Action: a, Step: r.Step, Body: r.Body, Written: r.Time}) {
		return
	}
	u.Doubts = append(u.Doubts, Doubt{ActionID: a.ActionID, Tool: a.Tool, Outcome: a.Outcome, At: at.UnixMilli(), Key: cut.Key,
		Unheard: a.Unheard && a.Outcome == "committed"})
	if n := len(u.Doubts) - maxDoubts; n > 0 {
		u.Doubts = slices.Delete(u.Doubts, 0, n)
	}
}

// Repeated — такое же изменение (инструмент действия, ключ key — как у
// намерения) этот агент недавно посылал, и чем оно кончилось, он мог не узнать.
// nil — нет.
func (st *Step) Repeated(key json.RawMessage) (*Doubt, error) {
	c := st.c
	now := c.now()
	s, err := c.current(now)
	if err != nil {
		return nil, err
	}
	u := s.Agents[c.adapter.Settings().Agent]
	if u == nil {
		return nil, nil
	}
	// Тем же видом, каким ключ намерения лежит в состоянии (keyBytes).
	want, err := json.Marshal(key)
	if err != nil {
		return nil, err
	}
	for _, d := range slices.Backward(u.Doubts) {
		if d.Tool == st.b.Common().Tool && now.Sub(d.Time()) <= RepeatKeep && bytes.Equal(d.Key, want) {
			return &d, nil
		}
	}
	return nil, nil
}

// Repeat — действие остановлено: то же самое уже послано действием d. Отдаёт
// why.
func (st *Step) Repeat(d *Doubt, why error) error {
	a := st.b.Common()
	a.Outcome, a.Cause, a.Repeats = "refused", CauseRepeated, d.ActionID
	return why
}
