package mcpcore

// Показатели сервера esmcp для Prometheus: сколько вызовов и чем кончились,
// сколько действий, каков их исход и сколько строк они изменили, сколько ждал
// агент, сколько квитанций не легло. Счёт один на процесс (Config.Stats): ядер
// в нём столько, сколько агентов. Имён людей и агентов здесь нет намеренно:
// страницу показателей видит всякий, кто видит графики, а кто что делал —
// страница руководителя, у неё права по отделам.

import (
	"maps"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/diskfree"
	"github.com/Nikolay1994Kaz/evidencestore/internal/metrics"
)

// Чем кончился вызов инструмента (esmcp_calls_total{result}).
const (
	resultOK        = "ok"
	resultError     = "error"     // агент получил ошибку: отказ правил, предела, системы
	resultCancelled = "cancelled" // клиент отказался, ответа нет
	resultFailed    = "failed"    // вызов оборвала паника внутри сервера
)

// callSeconds — границы корзин для времени вызова: чтение базы — сотые доли
// секунды, изменение в чужой системе — секунды, большой запрос — минуты.
var callSeconds = []float64{0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 300}

// unknownTool — имя в метке у вызова инструмента, которого у сервера нет: имя
// пишет модель, и каждое новое заводило бы свой ряд.
const unknownTool = "unknown"

// Stats — счёт сервера. nil годится: счёта нет.
type Stats struct {
	inFlight, unwritten atomic.Int64

	mu      sync.Mutex
	calls   map[[2]string]int64 // инструмент, чем кончился → вызовов
	took    map[string]*metrics.Buckets
	actions map[[3]string]int64 // инструмент, исход, причина → квитанций исхода
	changed map[string]int64    // инструмент → строк изменили зафиксированные действия
	read    map[string]int64    // инструмент → строк отдали чтения
}

// NewStats — счёт с нуля.
func NewStats() *Stats {
	return &Stats{calls: map[[2]string]int64{}, took: map[string]*metrics.Buckets{}, actions: map[[3]string]int64{},
		changed: map[string]int64{}, read: map[string]int64{}}
}

// Чем кончаются действия и чем — отказанные чтения: исход и причина. Прочие
// пары (committed с no-intent — ошибка самого сервера) появятся рядом, если
// случатся.
var (
	actionEnds = [][2]string{
		{"committed", ""},
		{"failed", ""}, {"failed", CauseTimeout}, {"failed", CauseCancelled}, {"failed", CauseRole},
		{"unknown", CauseUnknown}, {"unknown", CauseCannotTell},
		{"refused", CauseRowLimit}, {"refused", CauseWindowRows}, {"refused", CauseRate},
		{"refused", CauseNeedsApproval}, {"refused", CauseNotApproved}, {"refused", CauseDenied}, {"refused", CauseRepeated},
		{"refused", CauseNoRule}, {"refused", CauseStopped},
	}
	readEnds = [][2]string{{"refused", CauseReadLimit}, {"refused", CauseNoRule}, {"refused", CauseStopped}, {"failed", CauseRole}}
)

// Expect — чей это счёт: сервера, у которого инструменты ядра c (ядра у агентов
// свои, инструменты у всех одни). Ряды, которые у них бывают, видны нулями ещё
// до первого вызова (metrics.WithZeros).
func (s *Stats) Expect(c *Core) {
	if s == nil {
		return
	}
	info := c.adapter.Info()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range c.adapter.Tools() {
		tool, _ := t["name"].(string)
		for _, r := range []string{resultOK, resultError, resultCancelled, resultFailed} {
			s.calls[[2]string{tool, r}] += 0
		}
		rows, known := s.read, readEnds
		if slices.Contains(info.ActionTools, tool) {
			rows, known = s.changed, append(slices.Clone(actionEnds), info.Ends...)
		}
		if slices.Contains(info.WriteTools, tool) { // и undo_preview: готовит изменение, сам не меняет
			known = append(slices.Clone(known), [2]string{"refused", CauseReadOnly})
		}
		if slices.Contains(info.UndoTools, tool) {
			known = append(slices.Clone(known), [2]string{"refused", CauseNoUndo})
		}
		rows[tool] += 0
		for _, e := range known {
			s.actions[[3]string{tool, e[0], e[1]}] += 0
		}
	}
	s.calls[[2]string{unknownTool, resultError}] += 0
}

// call — вызов инструмента начат; возвращённая функция считает, чем он
// кончился. known — инструмент у сервера есть.
func (s *Stats) call(tool string, known bool) func(result string) {
	if s == nil {
		return func(string) {}
	}
	if !known {
		tool = unknownTool
	}
	s.inFlight.Add(1)
	start := time.Now()
	return func(result string) {
		s.inFlight.Add(-1)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.calls[[2]string{tool, result}]++
		if s.took[tool] == nil {
			s.took[tool] = metrics.NewBuckets(callSeconds)
		}
		s.took[tool].Observe(time.Since(start).Seconds())
	}
}

// kept — исход действия или чтения b; written — его квитанция записана. Исход
// без квитанции — только в unwritten: когда его установит следующее действие
// (settle.go), он ляжет и войдёт в счёт один раз. Чтения здесь — только
// отказанные: квитанция есть не у всякого чтения (Limits.LogReads), и счёт
// действий зависел бы от правила; сами чтения — в calls и read.
func (s *Stats) kept(b Body, written bool) {
	if s == nil {
		return
	}
	if !written {
		s.unwritten.Add(1)
		return
	}
	a := b.Common()
	if a.Read != nil && a.Outcome != "refused" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.actions[[3]string{a.Tool, a.Outcome, a.Cause}]++
	if a.Outcome == "committed" && a.Rows > 0 {
		s.changed[a.Tool] += int64(a.Rows)
	}
}

// gave — чтение инструментом tool отдало агенту rows строк.
func (s *Stats) gave(tool string, rows int) {
	if s == nil || rows <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.read[tool] += int64(rows)
}

// Metrics — показатели сервера системы system (её имя в правилах) на этот миг;
// receipts — его файл квитанций: по нему — место на диске ("" — не говорить).
func (s *Stats) Metrics(system, receipts string) []metrics.Family {
	of := func(l ...[2]string) [][2]string { return append([][2]string{{"system", system}}, l...) }
	one := func(name, help string, typ metrics.Type, v float64) metrics.Family {
		return metrics.Family{Name: name, Help: help, Type: typ, Samples: []metrics.Sample{{Labels: of(), Value: v}}}
	}
	fams := []metrics.Family{
		one("esmcp_up", "1 while the server runs", metrics.Gauge, 1),
		one("esmcp_calls_in_flight", "tool calls being handled now", metrics.Gauge, float64(s.inFlight.Load())),
		one("esmcp_receipts_unwritten_total", "outcome receipts that could not be written: an action without its receipt", metrics.Counter, float64(s.unwritten.Load())),
	}
	if receipts != "" {
		if free, size, err := diskfree.Of(filepath.Dir(receipts)); err == nil {
			fams = append(fams,
				one("esmcp_disk_free_bytes", "free space on the disk of the receipts file: on a full disk no change is made", metrics.Gauge, float64(free)),
				one("esmcp_disk_size_bytes", "size of that disk", metrics.Gauge, float64(size)))
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	calls := metrics.Family{Name: "esmcp_calls_total", Help: "calls of the server's tools, by tool and result: ok, error (the agent was told an error: a rule, a limit or the system refused), cancelled (the client gave up), failed (the server broke inside the call)", Type: metrics.Counter}
	for _, k := range slices.SortedFunc(maps.Keys(s.calls), func(a, b [2]string) int { return slices.Compare(a[:], b[:]) }) {
		calls.Samples = append(calls.Samples, metrics.Sample{Labels: of([2]string{"tool", k[0]}, [2]string{"result", k[1]}), Value: float64(s.calls[k])})
	}
	took := metrics.Family{Name: "esmcp_call_seconds", Help: "how long a call took inside the server, by tool; the wait for a person's decision is not in it", Type: metrics.Histogram}
	for _, tool := range slices.Sorted(maps.Keys(s.took)) {
		took.Samples = append(took.Samples, s.took[tool].Samples(of([2]string{"tool", tool}))...)
	}
	acts := metrics.Family{Name: "esmcp_actions_total", Help: "changes the agents asked for that have their outcome receipt, by tool, outcome (committed, refused, failed, unknown, escaped) and cause (needs-approval, row-limit, rate...; empty when there is none); a read counts here only when it was refused", Type: metrics.Counter}
	for _, k := range slices.SortedFunc(maps.Keys(s.actions), func(a, b [3]string) int { return slices.Compare(a[:], b[:]) }) {
		acts.Samples = append(acts.Samples, metrics.Sample{Labels: of([2]string{"tool", k[0]}, [2]string{"outcome", k[1]}, [2]string{"cause", k[2]}), Value: float64(s.actions[k])})
	}
	rows := func(name, help string, m map[string]int64) metrics.Family {
		f := metrics.Family{Name: name, Help: help, Type: metrics.Counter}
		for _, tool := range slices.Sorted(maps.Keys(m)) {
			f.Samples = append(f.Samples, metrics.Sample{Labels: of([2]string{"tool", tool}), Value: float64(m[tool])})
		}
		return f
	}
	return append(fams, calls, took, acts,
		rows("esmcp_rows_changed_total", "rows (records) changed by committed actions, by tool", s.changed),
		rows("esmcp_rows_read_total", "rows (records) the reads gave to the agents, by tool", s.read))
}

// has — инструмент name есть у сервера.
func (c *Core) has(name string) bool {
	return slices.ContainsFunc(c.adapter.Tools(), func(t map[string]any) bool { return t["name"] == name })
}
