package view

// ЧТЕНИЯ АГЕНТОВ (DECISIONS, п. 141). Когда правило просит квитанцию о каждом
// чтении, их бывает в сто раз больше, чем действий: в общем списке они
// вытеснили бы действия. Поэтому страница показывает чтения сводкой — кто, где,
// сколько строк и байт за неделю и в самый плотный час: по ней человек видит
// обычный расход и ставит по нему предел (window_read_rows, window_read_kb).
// Каждое чтение отдельно — в квитанциях и в хранилище. Чтение, которое
// остановил предел, — событие: оно строкой среди действий.

import (
	"slices"
	"strings"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

const (
	// readsKeep — за сколько сводка; readsSlot — отрезок счёта: самый плотный
	// час складывается из отрезков.
	readsKeep = 7 * 24 * time.Hour
	readsSlot = 10 * time.Minute
	// maxReaders — у стольких агентов источника чтения считаются: имя агента —
	// из квитанции, и память не должна расти с числом имён.
	maxReaders = 2000
)

// ReadsOf — чтения одного агента у одного источника за readsKeep.
type ReadsOf struct {
	Agent  string `json:"agent"`
	Source string `json:"source"`
	// OfPerson — Agent — имя человека: читал его агент (Action.OfPerson).
	OfPerson bool `json:"of_person,omitempty"`
	// Reads — чтений; Failed — из них не удалось. Rows, Bytes — сколько ушло
	// агенту (у неудачных — байты ошибки).
	Reads  int   `json:"reads"`
	Failed int   `json:"failed,omitempty"`
	Rows   int   `json:"rows"`
	Bytes  int64 `json:"bytes"`
	// HourRows, HourBytes — самый плотный час: не меньше, чем было за любые 60
	// минут подряд, и больше не более чем на отрезок readsSlot.
	HourRows  int       `json:"hour_rows"`
	HourBytes int64     `json:"hour_bytes"`
	Last      time.Time `json:"last"`
}

// readSum — чтения одного отрезка времени.
type readSum struct {
	n, failed, rows int
	bytes           int64
}

// reader — чтения одного агента: номер отрезка → сумма.
type reader struct {
	slots map[int64]*readSum
	last  time.Time
}

// tookRead — квитанция чтения agent в сводку. Под a.mu.
func (a *Actions) tookRead(s *actionSource, agent string, at time.Time, r gateway.ReadSize, failed bool) {
	now := a.cfg.Now()
	if now.Sub(at) > readsKeep || at.After(now.Add(readsSlot)) {
		return
	}
	u := s.reads[agent]
	if u == nil {
		if len(s.reads) >= maxReaders {
			return
		}
		u = &reader{slots: map[int64]*readSum{}}
		if s.reads == nil {
			s.reads = map[string]*reader{}
		}
		s.reads[agent] = u
	}
	slot := at.UnixNano() / int64(readsSlot)
	sum := u.slots[slot]
	if sum == nil {
		// Новый отрезок — повод забыть вышедшие за неделю.
		old := now.Add(-readsKeep).UnixNano() / int64(readsSlot)
		for k := range u.slots {
			if k < old {
				delete(u.slots, k)
			}
		}
		sum = &readSum{}
		u.slots[slot] = sum
	}
	sum.n, sum.rows, sum.bytes = sum.n+1, sum.rows+max(r.Rows, 0), sum.bytes+max(r.Bytes, 0)
	if failed {
		sum.failed++
	}
	if at.After(u.last) {
		u.last = at
	}
}

// Reads — сводка чтений под отбор q (агент, источник, чьи видны): больше всего
// прочитавшие — первыми.
func (a *Actions) Reads(q ActionQuery) []ReadsOf {
	a.mu.RLock()
	defer a.mu.RUnlock()
	old := a.cfg.Now().Add(-readsKeep).UnixNano() / int64(readsSlot)
	out := []ReadsOf{}
	for _, s := range a.sources {
		if q.Source != "" && q.Source != s.Name {
			continue
		}
		for agent, u := range s.reads {
			if q.Only != nil && !q.Only[agent] || q.User != "" && q.User != agent {
				continue
			}
			r := ReadsOf{Agent: agent, Source: s.Name, Last: u.last}
			for at, sum := range u.slots {
				if at < old {
					continue
				}
				r.Reads, r.Failed, r.Rows, r.Bytes = r.Reads+sum.n, r.Failed+sum.failed, r.Rows+sum.rows, r.Bytes+sum.bytes
				// Час, который начался в этом отрезке, задевает ещё шесть.
				rows, bytes := 0, int64(0)
				for k := at; k <= at+int64(time.Hour/readsSlot); k++ {
					if x := u.slots[k]; x != nil {
						rows, bytes = rows+x.rows, bytes+x.bytes
					}
				}
				r.HourRows, r.HourBytes = max(r.HourRows, rows), max(r.HourBytes, bytes)
			}
			if r.Reads > 0 {
				out = append(out, r)
			}
		}
	}
	slices.SortFunc(out, func(x, y ReadsOf) int {
		if x.Bytes != y.Bytes {
			if x.Bytes > y.Bytes {
				return -1
			}
			return 1
		}
		return strings.Compare(x.Source+"\x00"+x.Agent, y.Source+"\x00"+y.Agent)
	})
	return out
}
