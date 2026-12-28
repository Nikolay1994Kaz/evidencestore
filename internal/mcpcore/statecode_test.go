package mcpcore

// Состояние шлюза из байтов и обратно (statecode.go): те же байты, что давал
// прежний fold, который разбирал и собирал всё заново на каждую квитанцию, и ни
// одного разбора, пока состояние пишет этот же процесс.

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// foldWhole — fold, каким он был до п. 142: всё состояние — из байтов, забывание
// — у всех агентов, и всё — в байты.
func foldWhole(t *testing.T, c *Core, raw json.RawMessage, r gateway.Receipt) json.RawMessage {
	t.Helper()
	var s state
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &s); err != nil {
			t.Fatal(err)
		}
	}
	var a gateway.Action
	if json.Unmarshal(r.Body, &a) != nil || a.ActionID != r.Action || a.Agent == "" {
		return raw
	}
	c.count(&s, a, r)
	const minute = int64(time.Minute / time.Millisecond)
	ms := r.Time.UnixMilli()
	for name, u := range s.Agents {
		keep := max(u.Keep, minute)
		width := max(minute, keep/bucketsPerKeep)
		slices.SortStableFunc(u.Spent, func(a, b spend) int { return int(a.At - b.At) })
		var out []spend
		for _, it := range u.Spent {
			if ms-it.At > keep {
				continue
			}
			if n := len(out); n > 0 && ms-it.At > minute && out[n-1].At/width == it.At/width && ms-out[n-1].At > minute {
				last := &out[n-1]
				last.N = max(last.N, 1) + max(it.N, 1)
				last.Rows += it.Rows
				last.At = max(last.At, it.At)
				continue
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
	out, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// foreignKey — ключ выяснения не таким, каким его пишет json.Marshal: с
// пробелами и знаками, которые он прячет.
type foreignKey struct{ repeatAdapter }

func (a *foreignKey) SettleKey(e Entry) json.RawMessage {
	return json.RawMessage(fmt.Sprintf("{ \"id\" : \"<%s>\",\n \"n\": [1, 2] }", e.ActionID))
}

// forget — процесс, который состояния этой цепочки ещё не видел.
func (c *Core) forget() {
	path := c.adapter.Settings().Receipts.head()
	seenStates.Forget(path)
	seenParts.Forget(path)
}

// sameState — a и b — одно и то же состояние (пустой список — то же, что нет).
func sameState(a, b state) bool {
	plain := func(s state) state {
		if len(s.Open) == 0 {
			s.Open = nil
		}
		s = s.fork("")
		for name, u := range s.Agents {
			v := *u
			if len(v.Spent) == 0 {
				v.Spent = nil
			}
			if len(v.Reads) == 0 {
				v.Reads = nil
			}
			if len(v.Asks) == 0 {
				v.Asks = nil
			}
			if len(v.Doubts) == 0 {
				v.Doubts = nil
			}
			if len(v.Alerted) == 0 {
				v.Alerted = nil
			}
			if len(v.Answers) == 0 {
				v.Answers = nil
			}
			s.Agents[name] = &v
		}
		if len(s.Agents) == 0 {
			s.Agents = nil
		}
		return s
	}
	return reflect.DeepEqual(plain(a), plain(b))
}

// receipts — случайные квитанции одного шлюза: агенты с именами, которые json
// прячет, действия, чтения, отказы, тревоги, запросы на одобрение, повторы,
// вызовы из разговоров чата, квитанции не действий, и часы, которые идут, прыгают и
// отстают.
type receipts struct {
	rng    *rand.Rand
	now    time.Time
	seq    uint64
	agents []string
	open   map[string][]string // действия без исхода
	asks   []string
	done   []string
}

func pick[T any](rng *rand.Rand, list []T) T { return list[rng.IntN(len(list))] }

func (g *receipts) next() gateway.Receipt {
	switch g.rng.IntN(12) {
	case 0:
		g.now = g.now.Add(time.Duration(g.rng.IntN(90)) * time.Second)
	case 1:
		g.now = g.now.Add(time.Duration(g.rng.IntN(90)) * time.Minute)
	case 2:
		if g.rng.IntN(10) == 0 {
			g.now = g.now.Add(time.Duration(g.rng.IntN(30)) * time.Hour)
		} else if g.rng.IntN(5) == 0 {
			g.now = g.now.Add(-time.Duration(g.rng.IntN(100)) * time.Second)
		}
	default:
		g.now = g.now.Add(time.Duration(g.rng.IntN(4000)) * time.Millisecond)
	}
	g.seq++
	agent := pick(g.rng, g.agents)
	id := fmt.Sprintf("act-%d", g.seq)
	a := gateway.Action{ActionID: id, Time: g.now.Format(time.RFC3339Nano), Agent: agent, Tool: "execute", Reason: "цена < 5 & \"так\""}
	if g.rng.IntN(3) == 0 { // из чата: место вопроса он называет не всегда
		a.Via, a.Session = "webui", fmt.Sprintf("talk-%d", g.rng.IntN(9))
		if g.rng.IntN(5) > 0 {
			a.Turn = &gateway.Turn{After: pick(g.rng, []string{"", "", "m1", "m2"}), Answer: fmt.Sprintf("a%d", g.rng.IntN(4))}
		}
	}
	step := alert.StepOutcome
	switch k := g.rng.IntN(20); {
	case k < 7: // намерение
		step = pick(g.rng, []string{alert.StepIntent, alert.StepIntent, alert.StepUndo})
		a.Outcome = "pending"
		if len(g.asks) > 0 && g.rng.IntN(4) == 0 {
			a.Approved = &gateway.Approved{ID: pick(g.rng, g.asks), By: "petrova"}
		}
		if list := g.open[agent]; len(list) > 0 && g.rng.IntN(8) == 0 {
			a.ActionID = pick(g.rng, list) // второе намерение того же действия
		} else {
			g.open[agent] = append(g.open[agent], id)
		}
	case k < 14: // исход: своего намерения, а то и без него
		if list := g.open[agent]; len(list) > 0 && g.rng.IntN(6) > 0 {
			i := g.rng.IntN(len(list))
			a.ActionID = list[i]
			g.open[agent] = slices.Delete(list, i, i+1)
			if g.rng.IntN(3) == 0 { // исход выяснен позже: время — намерения
				a.Time = g.now.Add(-time.Duration(g.rng.IntN(600)) * time.Second).Format(time.RFC3339Nano)
			}
		}
		a.Outcome = pick(g.rng, []string{"committed", "committed", "failed", "unknown", "refused"})
		a.Rows, a.RowsUnknown, a.Unheard = g.rng.IntN(40), g.rng.IntN(9) == 0, g.rng.IntN(5) == 0
		if a.Outcome == "refused" {
			a.Cause = pick(g.rng, []string{CauseRate, CauseRole, CauseNeedsApproval, CauseNeedsApproval, CauseRepeated, CauseNoRule, "row-limit"})
			a.Alerted = g.rng.IntN(2) == 0
			if a.Cause == CauseNeedsApproval {
				a.Ask = &gateway.Ask{Sum: fmt.Sprintf("%064d", g.seq), Rows: a.Rows, Call: pick(g.rng, []string{"", "c1"}), Same: pick(g.rng, []string{"", "", "act-1"})}
				g.asks = append(g.asks, a.ActionID)
			}
			if a.Cause == CauseRepeated && len(g.done) > 0 {
				a.Repeats = pick(g.rng, g.done)
			}
		} else {
			g.done = append(g.done, a.ActionID)
			if len(g.asks) > 0 && g.rng.IntN(4) == 0 {
				a.Approved = &gateway.Approved{ID: pick(g.rng, g.asks), By: "petrova"}
			}
		}
	case k < 18: // чтение
		a.Tool, a.Outcome, a.Read = "query", OutcomeRead, &gateway.ReadSize{Rows: g.rng.IntN(300), Bytes: g.rng.Int64N(1 << 16)}
		if g.rng.IntN(5) == 0 {
			a.Outcome, a.Cause, a.Alerted = "refused", CauseReadLimit, true
		}
	case k < 19: // не действие шлюза: чужое тело, другой номер
		return gateway.Receipt{Seq: g.seq, Time: g.now, Action: id, Step: step, Body: json.RawMessage(pick(g.rng, []string{`{"action_id":"other","agent":"dev"}`, `{"action_id":"` + id + `"}`, `[1]`}))}
	default: // намерение чтения
		a.Tool, step = "query", alert.StepIntent
	}
	body, _ := json.Marshal(a)
	return gateway.Receipt{Seq: g.seq, Time: g.now, Action: a.ActionID, Step: step, Refs: []gateway.Ref{{Source: "shop", Subject: a.ActionID}}, Body: body}
}

// ⭐ П. 142: состояние после каждой квитанции — байт в байт такое, каким его
// собирал прежний fold, из памяти и из байтов — одно и то же, а то, что лежит в
// памяти, — ровно то, что прочтёт другой процесс. И то же самое, байт в байт,
// даёт основа с частью поверх неё (cut, join) — в том числе основа новее части:
// шлюз упал, не успев назвать её в голове.
func TestStateBytes(t *testing.T) {
	windows := []time.Duration{0, 5 * time.Minute, time.Hour, 24 * time.Hour}
	seeds := uint64(24)
	if testing.Short() || raceEnabled {
		seeds = 8 // гонкам здесь взяться неоткуда: шаги идут по очереди
	}
	for seed := range seeds {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			g := &receipts{rng: rand.New(rand.NewPCG(seed, 142)), now: time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC),
				agents: []string{"dev", "<b>&", `ночной "бот"`, "petrova", "kim"}, open: map[string][]string{}}
			var cores []*Core
			for i, name := range g.agents {
				settings := Settings{Agent: name, Limits: Limits{RowLimit: 50, WindowRows: 1000, Window: windows[(i+int(seed))%len(windows)]},
					Receipts: Receipts{Path: filepath.Join(t.TempDir(), "receipts.jsonl"), Head: fmt.Sprintf("bytes-%d", seed), Key: testKey, Gateway: "esmcp"}}
				adapters := []Adapter{&fakeAdapter{settings: settings}, &repeatAdapter{fateAdapter{fakeAdapter: fakeAdapter{settings: settings}}},
					&foreignKey{repeatAdapter{fateAdapter{fakeAdapter: fakeAdapter{settings: settings}}}}}
				cores = append(cores, New(Config{}, adapters[(i+int(seed/4))%len(adapters)]))
			}
			var raw, want, base, part json.RawMessage
			for n := range 900 {
				r, c := g.next(), pick(g.rng, cores)
				if g.rng.IntN(20) == 0 {
					c.forget() // другой процесс
				}
				want = foldWhole(t, c, want, r)
				got, err := c.fold(raw, r)
				if err != nil {
					t.Fatal(err)
				}
				if string(got) != string(want) {
					t.Fatalf("receipt %d (%s %s, %s): the state is\n%s\nand the whole fold gives\n%s", n, r.Step, r.Body, r.Time, got, want)
				}
				if len(got) == 0 {
					continue // состояния ещё нет, и делить нечего
				}
				if g.rng.IntN(40) == 0 {
					base, part = raw, nil
				}
				if part, err = c.cut(part, raw, got); err != nil {
					t.Fatal(err)
				}
				for what, under := range map[string]json.RawMessage{"the base": base, "a base that already has it": got} {
					whole, err := c.join(under, part)
					if err != nil || string(whole) != string(got) {
						t.Fatalf("receipt %d (%s %s, %s): the part over %s gives (%v)\n%s\nwant\n%s\nthe part:\n%s", n, r.Step, r.Body, r.Time, what, err, whole, got, part)
					}
				}
				before := raw
				raw = got
				if len(raw) == 0 || n%7 > 0 {
					continue
				}
				// То, из чего сделано новое, осталось каким было: квитанция могла и
				// не лечь, и следующая ляжет поверх него же.
				both := []json.RawMessage{raw, before}
				if len(before) == 0 {
					both = both[:1]
				}
				var kept []state
				for _, b := range both {
					s, err := c.stateOf(b)
					if err != nil {
						t.Fatal(err)
					}
					kept = append(kept, s)
				}
				c.forget()
				for i, b := range both {
					read, err := c.stateOf(b)
					if err != nil {
						t.Fatal(err)
					}
					if !sameState(kept[i], read) {
						t.Fatalf("receipt %d (the state after it, then the one before: %d): in memory\n%+v\nand its bytes read\n%+v\n%s", n, i, kept[i], read, b)
					}
				}
			}
			if len(raw) < 1000 {
				t.Errorf("the history left almost nothing: %s", raw)
			}
		})
	}
}

// ⭐ Пока цепочку пишет один процесс, состояния он не разбирает ни разу, сколько
// бы сеансов ни было. Записал его другой — разбирает один раз, и видно то, что
// записал он: память сверяется с байтами, а не с их длиной.
func TestStateIsParsedOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	core := func(agent string) *Core {
		return New(Config{}, &fakeAdapter{settings: Settings{Agent: agent, Limits: Limits{RowLimit: 100, WindowRows: 100_000, Window: 24 * time.Hour, LogReads: true, ReadRows: 1_000_000},
			Receipts: Receipts{Path: path, Head: path + ".head", Key: testKey, Gateway: "esmcp"}}})
	}
	n := 0
	parsed = func() { n++ }
	defer func() { parsed = nil }()
	do := func(c *Core) {
		t.Helper()
		if err := c.Act(t.Context(), "execute", &sqlBody{SQL: "UPDATE t"}, func(st *Step) error {
			if err := st.Intent(); err != nil {
				return err
			}
			st.Changed(3)
			st.Committed()
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readOf(c, "a phone", 1, nil); err != nil {
			t.Fatal(err)
		}
	}
	list := []*Core{core("dev"), core("kim"), core("dev")}
	for range 5 {
		for _, c := range list {
			do(c)
		}
	}
	if n != 0 {
		t.Fatalf("15 actions and 15 reads of one process: the state was parsed %d times", n)
	}
	// Другой процесс: байт столько же, а расход другой.
	head, err := os.ReadFile(path + ".head")
	if err != nil {
		t.Fatal(err)
	}
	_, rows, _, err := list[0].Usage(time.Now(), "")
	if err != nil || rows != 30 {
		t.Fatalf("%d rows, %v", rows, err)
	}
	n = 0
	other := strings.Replace(string(head), `"r":3`, `"r":9`, 1)
	if len(other) != len(head) || other == string(head) {
		t.Fatalf("the test needs a head of the same length: %s", head)
	}
	if err := os.WriteFile(path+".head", []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, rows, _, err = list[0].Usage(time.Now(), ""); err != nil || rows != 36 {
			t.Fatalf("the state written by another process: %d rows, want 36 (%v)", rows, err)
		}
	}
	if n != 1 {
		t.Errorf("the state of another process was parsed %d times, want once", n)
	}
}

// ⭐ Сеансы читают одно состояние разом, пока другие его меняют: гонки нет (go
// test -race), и счёт у каждого агента свой и полный.
func TestStateIsSharedByTheSessions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	const agents, times = 6, 12
	var wg sync.WaitGroup
	var reads atomic.Int64
	parsed = func() { reads.Add(1) }
	defer func() { parsed = nil }()
	errs := make(chan error, 2*agents)
	for i := range agents {
		_, c := repeatCore(t, path)
		c.adapter.(*repeatAdapter).settings.Agent = fmt.Sprintf("agent-%d", i)
		c.adapter.(*repeatAdapter).settings.Limits = Limits{RowLimit: 10, WindowRows: 1000, Window: time.Hour}
		wg.Go(func() {
			for k := range times {
				if _, err := act(c, t.Context(), fmt.Sprint(i, k), pick(rand.New(rand.NewPCG(uint64(i), uint64(k))), []func(*Step) error{made, lost})); err != nil && !errors.As(err, new(*Ended)) {
					errs <- err
					return
				}
			}
			errs <- nil
		})
		wg.Go(func() {
			for range 4 * times {
				if _, _, _, err := c.Usage(time.Now(), ""); err != nil {
					errs <- err
					return
				}
				if _, err := c.LatestSettled(t.Context(), 3); err != nil {
					errs <- err
					return
				}
			}
			errs <- nil
		})
	}
	wg.Wait()
	for range 2 * agents {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	// Версия, прочитанная до чужой записи, — ещё в памяти: разбирать её заново
	// и вытеснять свежую незачем (P-1018). С одной версией в памяти разборов
	// выходило по одному на десяток квитанций; несколько — если сеанс надолго
	// остановился посреди чтения.
	if n := reads.Load(); n > agents*times/20 {
		t.Errorf("%d actions of %d sessions: the state was parsed %d times", agents*times, agents, n)
	}
	_, c := repeatCore(t, path)
	s, err := c.load()
	if err != nil {
		t.Fatal(err)
	}
	for i := range agents {
		n := 0
		if u := s.Agents[fmt.Sprintf("agent-%d", i)]; u != nil {
			for _, it := range u.Spent {
				n += max(it.N, 1)
			}
		}
		if n != times {
			t.Errorf("agent-%d: %d actions in the state, want %d", i, n, times)
		}
	}
	if len(s.Open) != 0 {
		t.Errorf("open actions: %+v", s.Open)
	}
}

// agedState — состояние шлюза, проработавшего сутки: agents агентов, у каждого
// заняты все корзины окна.
func agedState(agents int, now time.Time) json.RawMessage {
	s := state{System: "test-server", Agents: map[string]*usage{}}
	keep := (24 * time.Hour).Milliseconds()
	for a := range agents {
		u := &usage{Keep: keep}
		for i := range bucketsPerKeep {
			u.Spent = append(u.Spent, spend{At: now.UnixMilli() - keep + int64(i+1)*keep/bucketsPerKeep - 90_000, Rows: 20 + a, N: 12})
		}
		for i := range readBuckets {
			u.Reads = append(u.Reads, given{At: now.UnixMilli() - keep + int64(i+1)*keep/readBuckets - 90_000, Rows: 900 + a, Bytes: 48_000})
		}
		s.Agents[fmt.Sprintf("agent%03d", a)] = u
	}
	raw, _ := json.Marshal(s)
	return raw
}

// Цена одной квитанции для состояния: пустого и суточного.
func BenchmarkFold(b *testing.B) {
	for _, agents := range []int{0, 20, 50, 200} {
		for _, how := range []string{"kept", "parsed"} {
			b.Run(fmt.Sprintf("agents=%d/%s", agents, how), func(b *testing.B) {
				now := time.Now()
				c := New(Config{}, &fakeAdapter{settings: Settings{Agent: "agent000", Limits: Limits{RowLimit: 100, WindowRows: 100_000, Window: 24 * time.Hour},
					Receipts: Receipts{Path: "bench", Key: testKey, Gateway: "esmcp"}}})
				raw := agedState(agents, now)
				body, _ := json.Marshal(gateway.Action{ActionID: "a", Agent: "agent000", Tool: "execute", Outcome: "committed", Rows: 1, Time: now.Format(time.RFC3339Nano)})
				b.SetBytes(int64(len(raw)))
				b.ReportAllocs()
				for i := 0; b.Loop(); i++ {
					if how == "parsed" {
						c.forget()
					}
					out, err := c.fold(raw, gateway.Receipt{Action: "a", Step: alert.StepOutcome, Body: body, Time: now.Add(time.Duration(i) * time.Millisecond)})
					if err != nil {
						b.Fatal(err)
					}
					if raw = out; i%50 == 0 { // действий последней минуты — как у занятого агента, не больше
						b.StopTimer()
						raw = agedState(agents, now)
						c.stateOf(raw)
						b.StartTimer()
					}
				}
			})
		}
	}
}
