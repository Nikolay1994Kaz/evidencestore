package mcpcore

// ⭐ СИМУЛЯЦИЯ СОСТОЯНИЯ ШЛЮЗА (DECISIONS, п. 91): вместо таблицы случаев —
// случайные последовательности, а после каждого шага — свойства, которые
// должны держаться всегда.
//
// Мир: два агента, у каждого — сеансы (ядра над одной цепочкой и одной
// головой, как сеансы одного esmcp), модель системы и часы, которые идут
// скачками. Шаги: действие (зафиксировано, отказ системы, обрыв связи на
// фиксации; иногда со вторым намерением — повтор после отката первой
// попытки), обрыв сервера посреди действия (до системы и после неё) и
// посреди записи квитанции (голова до строки, строка без подтверждения,
// строка из головы дописана), запуск нового сеанса с выяснением, чтение
// actions, поворот файла квитанций (mv, copytruncate, сжатие), чужие строки
// в файле (копия своей, обрывок, чужой ключ, подделка), система молчит о
// действии или не скажет о нём никогда.
//
// Свойства (проверка только читает файлы и голову — ничего не дописывает):
//  1. у действия не больше одного исхода (копии той же квитанции — не второй);
//  2. в конце, когда система отвечает обо всём, у каждого начатого действия
//     есть исход;
//  3. расход в состоянии не меньше того, что агент сделал в системе: действий
//     за минуту, строк за окно;
//  4. цепочка линейна: у каждого seq одна квитанция, без пропусков, prev —
//     хэш предыдущей;
//  5. открытые действия состояния — ровно намерения без исхода во всех
//     файлах (с квитанцией, которую голова называет до строки);
//
// и ещё: исход каждого действия верен системе (зафиксировано — committed с её
// строками, нет — failed, не скажет — unknown с cannot-tell; P-633, P-634,
// P-639), а состояние никогда не отстаёт от цепочки (его не приходится
// собирать заново: сборка по одному файлу потеряла бы повёрнутое).
//
// Провал называет мир (GWSIM_SEED=N): тот же мир с полным следом шагов —
// GWSIM_SEED=N go test -run TestSimulation ./internal/mcpcore/.

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// simCrash — паника, которой симуляция обрывает сервер.
type simCrash struct{ where string }

// simSystem — модель системы: что она сделала с каждым действием и что
// ответит на вопрос о нём.
type simSystem struct {
	did    map[string]int       // действие дошло до системы: строк зафиксировано; -1 — не зафиксировано
	when   map[string]time.Time // когда
	agent  map[string]string
	silent map[string]bool // о действии система пока молчит
	cannot map[string]bool // исхода действия система не скажет никогда
	asked  int
}

// simAdapter — адаптер сеанса симуляции: Settler над моделью системы.
type simAdapter struct {
	fakeAdapter
	sys *simSystem
}

func (a *simAdapter) SettleKey(intent Entry) json.RawMessage {
	key, _ := json.Marshal(map[string]string{"id": intent.ActionID})
	return key
}

func (a *simAdapter) OutcomeOf(c Cut) Body { return &sqlBody{Action: c.Common()} }

func (a *simAdapter) Fate(_ context.Context, c Cut) (Body, error) {
	var key struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(c.Key, &key) != nil || key.ID != c.ActionID {
		return nil, fmt.Errorf("the settle key %s is not of action %s", c.Key, c.ActionID)
	}
	s := a.sys
	s.asked++
	switch {
	case s.silent[c.ActionID]:
		return nil, errors.New("the system did not answer")
	case s.cannot[c.ActionID]:
		return nil, fmt.Errorf("the system forgot it; %w", ErrCannotTell)
	}
	b := a.OutcomeOf(c).(*sqlBody)
	if rows, ok := s.did[c.ActionID]; ok && rows >= 0 {
		b.Outcome, b.Rows = "committed", rows
	} else {
		b.Outcome = "failed"
	}
	return b, nil
}

// simRec — своя квитанция шлюза из файлов симуляции.
type simRec struct {
	r    gateway.Receipt
	body sqlBody
	file string
}

type sim struct {
	t        *testing.T
	seed     uint64
	rng      *rand.Rand
	procs    *rand.Rand // когда цепочку берёт другой процесс: свой, чтобы миры прежних номеров не менялись
	dir      string
	path     string
	head     string
	clock    time.Time
	lim      Limits
	sys      *simSystem
	agents   []string
	sessions map[string][]*Core
	n        int // номер следующего действия
	rot      int // номер следующего поворота
	other    ed25519.PrivateKey
	trail    []string // что делалось: в отчёт о провале
	seen     map[string]int
	once     map[string]bool
	pending  bool               // голова называет квитанцию до строки после обрыва
	parsed   map[string]*simRec // строка → своя квитанция (nil — не своя): подпись проверяется раз
}

func newSim(t *testing.T, seed uint64) *sim {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "private"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, other, _ := ed25519.GenerateKey(nil)
	return &sim{
		t: t, seed: seed, rng: rand.New(rand.NewPCG(seed, 0x5eed)), procs: rand.New(rand.NewPCG(seed, 0x9c0c)),
		dir: dir, path: filepath.Join(dir, "receipts.jsonl"), head: filepath.Join(dir, "private", "esmcp.head"),
		clock: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC),
		lim:   Limits{RowLimit: 5, WindowRows: 1_000_000, Window: 30 * time.Minute},
		sys: &simSystem{did: map[string]int{}, when: map[string]time.Time{}, agent: map[string]string{},
			silent: map[string]bool{}, cannot: map[string]bool{}},
		agents:   []string{"ivanov", "petrov"},
		sessions: map[string][]*Core{},
		other:    other,
		seen:     map[string]int{},
		once:     map[string]bool{},
		parsed:   map[string]*simRec{},
	}
}

// count — событие kind о key (действии, квитанции) — один раз.
func (s *sim) count(kind, key string) {
	if !s.once[kind+"\x00"+key] {
		s.once[kind+"\x00"+key] = true
		s.seen[kind]++
	}
}

func (s *sim) note(format string, args ...any) {
	s.trail = append(s.trail, fmt.Sprintf(format, args...))
}

func (s *sim) fail(format string, args ...any) {
	s.t.Helper()
	tail := s.trail
	if len(tail) > 40 && os.Getenv("GWSIM_SEED") == "" {
		tail = tail[len(tail)-40:]
	}
	s.t.Fatalf("GWSIM_SEED=%d: %s\nthe last steps (GWSIM_SEED=%d replays the world with all of them):\n  %s", s.seed, fmt.Sprintf(format, args...), s.seed, strings.Join(tail, "\n  "))
}

// layout — где в этом мире лежит состояние шлюза (gateway.Layout): в трёх мирах
// из четырёх — рядом с головой, и основа переписывается через раз или реже.
func (s *sim) layout() gateway.Layout {
	switch s.seed % 4 {
	case 0:
		return gateway.Layout{} // оно мало: в голове
	case 1:
		return gateway.Layout{Inline: 1, Parts: 1}
	case 2:
		return gateway.Layout{Inline: 1, Parts: 2500}
	default:
		return gateway.Layout{Inline: 400, Parts: 6000}
	}
}

// stateOf — состояние головы h по её последнюю квитанцию last, как его прочтёт
// другой процесс: только чтение и своим кодом, без Core.join.
func (s *sim) stateOf(h gateway.Head, last string) (st state) {
	s.t.Helper()
	open := func(raw json.RawMessage, what string) (x struct {
		System string                     `json:"system"`
		Open   json.RawMessage            `json:"open"`
		Agents map[string]json.RawMessage `json:"agents"`
	}) {
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &x); err != nil {
				s.fail("%s: %v", what, err)
			}
		}
		return x
	}
	raw := h.State
	if h.StateBase == "" {
		if h.StateOf != last {
			s.fail("the state is behind its chain: of %s, the chain is at %s", h.StateOf, last)
		}
		if h.PartOf != "" || len(h.StatePart) > 0 {
			s.fail("the head has a state and a part of another")
		}
	} else {
		data, err := os.ReadFile(gateway.StateFile(s.head))
		if err != nil {
			s.fail("the state beside the head: %v", err)
		}
		var base struct {
			Of    string          `json:"of"`
			State json.RawMessage `json:"state"`
		}
		if err := json.Unmarshal(data, &base); err != nil {
			s.fail("the state beside the head: %v", err)
		}
		if h.PartOf != last || len(h.State) > 0 {
			s.fail("the part of the state is of %s, the chain is at %s (%d bytes of a state in the head)", h.PartOf, last, len(h.State))
		}
		if base.Of != h.StateBase && base.Of != last {
			s.fail("the state beside the head is of %s; the head names %s, the chain is at %s", base.Of, h.StateBase, last)
		}
		if base.Of != h.StateBase {
			s.seen["a base newer than its head"]++
		}
		whole, part := open(base.State, "the base"), open(h.StatePart, "the part")
		if len(h.StatePart) > 0 {
			whole.System, whole.Open = part.System, part.Open
		}
		if whole.Agents == nil {
			whole.Agents = map[string]json.RawMessage{}
		}
		for name, u := range part.Agents {
			if whole.Agents[name] = u; string(u) == "null" {
				delete(whole.Agents, name)
			}
		}
		if raw, err = json.Marshal(whole); err != nil {
			s.fail("%v", err)
		}
		s.seen["a state beside the head"]++
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &st); err != nil {
			s.fail("the state: %v", err)
		}
	}
	return st
}

// newSession — новый сеанс агента (запуск сервера).
func (s *sim) newSession(agent string) *Core {
	a := &simAdapter{fakeAdapter: fakeAdapter{settings: Settings{Agent: agent,
		Receipts: Receipts{Path: s.path, Head: s.head, Key: testKey, Gateway: "esmcp"}, Limits: s.lim}}, sys: s.sys}
	c := New(Config{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return s.clock },
		NewID: func() string { s.n++; return fmt.Sprintf("act-%04d", s.n) }}, a)
	s.sessions[agent] = append(s.sessions[agent], c)
	return c
}

// session — живой сеанс агента: прежний или новый.
func (s *sim) session(agent string) *Core {
	if list := s.sessions[agent]; len(list) > 0 && s.rng.IntN(4) > 0 {
		return list[s.rng.IntN(len(list))]
	}
	return s.newSession(agent)
}

// arm — обрыв посреди записи квитанции, k-й раз в точке point (иногда).
func (s *sim) arm() {
	if s.rng.IntN(100) >= 30 {
		return
	}
	point := []string{gateway.CrashAhead, gateway.CrashLine, gateway.CrashRewritten}[s.rng.IntN(3)]
	k := 1 + s.rng.IntN(3)
	if s.procs.IntN(4) == 0 {
		// Новая основа состояния на диске, а голова ещё прежняя.
		point = gateway.CrashState
	}
	if s.pending && s.rng.IntN(2) == 0 {
		// Голова называет квитанцию до строки: обрыв, пока её дописывают.
		point, k = gateway.CrashRewritten, 1
	}
	chainCrash = func(p string) {
		if p != point {
			return
		}
		if k--; k == 0 {
			chainCrash = nil
			panic(simCrash{"the receipt, at " + p})
		}
	}
}

// run — шаг сеанса c; обрыв (simCrash) — сеанса больше нет.
func (s *sim) run(agent string, c *Core, what string, fn func() error) {
	defer func() {
		chainCrash = nil
		p := recover()
		if p == nil {
			return
		}
		crash, ok := p.(simCrash)
		if !ok {
			panic(p)
		}
		s.sessions[agent] = slices.DeleteFunc(s.sessions[agent], func(x *Core) bool { return x == c })
		s.note("  the server of %s died in %s", agent, crash.where)
		s.seen["crash: "+crash.where]++
		s.pending = crash.where == "the receipt, at "+gateway.CrashAhead || crash.where == "the receipt, at "+gateway.CrashRewritten
	}()
	err := fn()
	if err != nil {
		s.note("  %s: %v", what, err)
	}
}

// otherProcess — дальше цепочку ведёт другой процесс: помнить голову и состояние
// ему неоткуда, он разбирает их из файла (DECISIONS, п. 142). Память о голове — в
// пакете gateway, и её сбивает лишний перевод строки: байты уже не те.
func (s *sim) otherProcess() {
	seenStates.Forget(s.head)
	seenParts.Forget(s.head)
	data, err := os.ReadFile(s.head)
	if err != nil {
		return
	}
	if err := os.WriteFile(s.head, append(data, '\n'), 0o600); err != nil {
		s.t.Fatal(err)
	}
	s.seen["another process"]++
}

func (s *sim) step() {
	if s.procs.IntN(3) == 0 {
		s.otherProcess()
	}
	agent := s.agents[s.rng.IntN(len(s.agents))]
	switch r := s.rng.IntN(100); {
	case r < 50:
		s.act(agent)
	case r < 57:
		s.rotate()
	case r < 64:
		s.foreign()
	case r < 74:
		c := s.newSession(agent)
		s.note("a new session of %s settles", agent)
		s.arm()
		s.run(agent, c, "settle", func() error { _, err := c.Settle(context.Background()); return err })
	case r < 80:
		c := s.session(agent)
		s.note("%s reads actions", agent)
		s.arm()
		s.run(agent, c, "actions", func() error { _, err := c.LatestSettled(context.Background(), 5); return err })
	case r < 92:
		d := time.Duration(s.rng.IntN(20)) * time.Second
		if s.rng.IntN(3) == 0 {
			d = time.Duration(1+s.rng.IntN(20)) * time.Minute
		}
		s.clock = s.clock.Add(d)
		s.note("the clock: +%s", d)
	default:
		// По порядку: мир повторяется по номеру (GWSIM_SEED), а порядок
		// обхода map у Go каждый раз другой.
		for _, id := range slices.Sorted(maps.Keys(s.sys.silent)) {
			if s.rng.IntN(2) == 0 {
				delete(s.sys.silent, id)
				s.note("the system answers about %s", id)
			}
		}
	}
}

// act — действие агента; иногда сервер умирает посреди него.
func (s *sim) act(agent string) {
	c := s.session(agent)
	kinds := []string{"commit", "commit", "commit", "fail", "unknown", "die before the system", "die after the system"}
	kind := kinds[s.rng.IntN(len(kinds))]
	rows := s.rng.IntN(s.lim.RowLimit + 1)
	s.note("%s acts: %s, %d rows", agent, kind, rows)
	s.arm()
	s.run(agent, c, "the action", func() error {
		return c.Act(context.Background(), "execute", &sqlBody{SQL: "UPDATE t"}, func(st *Step) error {
			if err := st.Intent(); err != nil {
				return err
			}
			id := st.ActionID()
			s.note("  intent %s", id)
			if s.rng.IntN(5) == 0 {
				// Первая попытка откатилась, и действие повторяется (откат в
				// порядке внешних ключей): намерение на каждую попытку, а
				// действие — одно.
				if err := st.Intent(); err != nil {
					return err
				}
				s.note("  a second intent of %s", id)
				s.count("a second intent", id)
			}
			if kind == "die before the system" {
				s.maybeForget(id)
				panic(simCrash{"the action, before the system"})
			}
			s.sys.when[id], s.sys.agent[id] = s.clock, agent
			if kind == "fail" {
				s.sys.did[id] = -1
				return errors.New("the system refused it")
			}
			committed := kind != "unknown" || s.rng.IntN(2) == 0
			if committed {
				s.sys.did[id] = rows
			} else {
				s.sys.did[id] = -1
			}
			if kind == "die after the system" {
				s.maybeForget(id)
				panic(simCrash{"the action, after the system"})
			}
			st.Changed(rows)
			if kind == "unknown" {
				return st.Unknown(nil, errors.New("the connection broke during the commit"))
			}
			st.Committed()
			return nil
		})
	})
}

// maybeForget — о действии, оборванном посреди, система иногда молчит, а
// иногда не скажет никогда.
func (s *sim) maybeForget(id string) {
	switch s.rng.IntN(6) {
	case 0:
		s.sys.silent[id] = true
		s.note("  the system is silent about %s", id)
	case 1:
		s.sys.cannot[id] = true
		s.note("  the system cannot tell %s", id)
	}
}

// rotate поворачивает файл квитанций: mv, copytruncate или сжатие.
func (s *sim) rotate() {
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		s.fail("%v", err)
	}
	s.rot++
	to := fmt.Sprintf("%s-%04d", s.path, s.rot)
	kind := []string{"mv", "copytruncate", "gzip"}[s.rng.IntN(3)]
	s.note("rotation %s to %s", kind, filepath.Base(to))
	s.seen["rotation: "+kind]++
	switch kind {
	case "mv":
		err = os.Rename(s.path, to)
	case "copytruncate":
		if err = os.WriteFile(to, data, 0o600); err == nil {
			err = os.Truncate(s.path, 0)
		}
	case "gzip":
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		z.Write(data)
		z.Close()
		if err = os.WriteFile(to+".gz", b.Bytes(), 0o600); err == nil {
			err = os.Remove(s.path)
		}
	}
	if err != nil {
		s.fail("%v", err)
	}
}

// foreign дописывает в файл квитанций строку мимо шлюза.
func (s *sim) foreign() {
	var line []byte
	kind := []string{"a copy", "a torn line", "another key", "a forgery"}[s.rng.IntN(4)]
	switch kind {
	case "a copy", "a forgery":
		lines := s.lines()
		if len(lines) == 0 {
			return
		}
		line = bytes.Clone(lines[s.rng.IntN(len(lines))])
		if kind == "a forgery" {
			line = bytes.Replace(line, []byte(`"rows":`), []byte(`"rows":9`), 1)
		}
		line = append(line, '\n')
	case "a torn line":
		line = []byte(`{"gateway":"esmcp","seq":`)
	case "another key":
		signer, _ := gateway.NewSigner(s.other, "esmcp", nil)
		l, err := signer.Sign(gateway.Draft{Time: s.clock, Action: "x", Step: alert.StepOutcome, Body: json.RawMessage(`{"action_id":"x","agent":"ivanov","tool":"execute","outcome":"committed","rows":1}`)})
		if err != nil {
			s.fail("%v", err)
		}
		line = append(l, '\n')
	}
	s.note("a line past the gateway: %s", kind)
	f, err := os.OpenFile(s.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		s.fail("%v", err)
	}
	f.Write(line)
	f.Close()
}

// files — файлы квитанций: повёрнутые по порядку, потом текущий.
func (s *sim) files() []string {
	list, _ := filepath.Glob(s.path + "-*")
	sort.Strings(list)
	return append(list, s.path)
}

// lines — все строки всех файлов.
func (s *sim) lines() [][]byte {
	var out [][]byte
	for _, name := range s.files() {
		data, err := os.ReadFile(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			s.fail("%v", err)
		}
		if strings.HasSuffix(name, ".gz") {
			z, err := gzip.NewReader(bytes.NewReader(data))
			if err != nil {
				s.fail("%s: %v", name, err)
			}
			if data, err = io.ReadAll(z); err != nil {
				s.fail("%s: %v", name, err)
			}
		}
		for _, l := range bytes.Split(data, []byte("\n")) {
			if len(l) > 0 {
				out = append(out, l)
			}
		}
	}
	return out
}

// own — свои квитанции шлюза во всех файлах и квитанция, которую голова
// называет до строки (она ляжет первой).
func (s *sim) own(h gateway.Head) []simRec {
	pub := testKey.Public().(ed25519.PublicKey)
	var out []simRec
	add := func(line []byte, file string) {
		p, ok := s.parsed[string(line)]
		if !ok {
			if r, err := gateway.ParseReceipt(line); err == nil && r.Gateway == "esmcp" && r.Verify(pub) == nil {
				p = &simRec{r: r}
				json.Unmarshal(r.Body, &p.body)
			}
			s.parsed[string(line)] = p
		}
		if p != nil {
			rec := *p
			rec.file = file
			out = append(out, rec)
		}
	}
	for _, name := range s.files() {
		data, err := os.ReadFile(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if strings.HasSuffix(name, ".gz") {
			z, _ := gzip.NewReader(bytes.NewReader(data))
			data, _ = io.ReadAll(z)
		}
		for _, l := range bytes.Split(data, []byte("\n")) {
			add(l, filepath.Base(name))
		}
	}
	if h.Next != nil && h.Next.Line != "" {
		add([]byte(h.Next.Line), "the head")
	}
	return out
}

// check — свойства (только чтение). final — система ответила обо всём, и
// исход есть у всех.
func (s *sim) check(final bool) {
	s.t.Helper()
	raw, err := os.ReadFile(s.head)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		s.fail("the head: %v", err)
	}
	var h gateway.Head
	if err := json.Unmarshal(raw, &h); err != nil {
		s.fail("the head: %v", err)
	}
	last := h.Hash
	if h.Next != nil {
		last = h.Next.Hash
	}
	st := s.stateOf(h, last)
	recs := s.own(h)

	// 4. Цепочка линейна.
	bySeq := map[uint64]simRec{}
	files := map[string]map[string]bool{} // хэш → в каких файлах
	var top uint64
	for _, rec := range recs {
		if files[rec.r.Hash] == nil {
			files[rec.r.Hash] = map[string]bool{}
		}
		files[rec.r.Hash][rec.file] = true
		if prev, ok := bySeq[rec.r.Seq]; ok {
			if prev.r.Hash != rec.r.Hash {
				s.fail("seq %d has two receipts: %s (%s) and %s (%s)", rec.r.Seq, prev.r.Hash[:12], prev.file, rec.r.Hash[:12], rec.file)
			}
			continue
		}
		bySeq[rec.r.Seq] = rec
		top = max(top, rec.r.Seq)
	}
	for seq := uint64(1); seq <= top; seq++ {
		rec, ok := bySeq[seq]
		if !ok {
			s.fail("seq %d is in no file (the chain is at %d)", seq, top)
		}
		want := gateway.Genesis
		if seq > 1 {
			want = bySeq[seq-1].r.Hash
		}
		if rec.r.Prev != want {
			s.fail("seq %d does not follow seq %d", seq, seq-1)
		}
	}
	for hash, fs := range files {
		if len(fs) > 1 {
			s.count("a receipt in two files", hash)
		}
	}

	// 1. Не больше одного исхода; исход верен системе.
	intents, outcomes := map[string]simRec{}, map[string]simRec{}
	for seq := uint64(1); seq <= top; seq++ {
		rec := bySeq[seq]
		id := rec.r.Action
		switch rec.r.Step {
		case alert.StepIntent, alert.StepUndo:
			intents[id] = rec
		case alert.StepOutcome:
			if prev, ok := outcomes[id]; ok {
				s.fail("action %s has two outcomes: seq %d (%s) and seq %d (%s)", id, prev.r.Seq, prev.body.Outcome, seq, rec.body.Outcome)
			}
			outcomes[id] = rec
			if _, ok := intents[id]; !ok {
				s.fail("the outcome of action %s (seq %d) comes before its intent", id, seq)
			}
			s.truth(id, rec)
		}
	}

	// 5. Открытые действия состояния — намерения без исхода.
	var open, cut []string
	for id, rec := range intents {
		if _, ok := outcomes[id]; !ok {
			open = append(open, rec.body.Agent+"/"+id)
		}
	}
	for _, o := range st.Open {
		cut = append(cut, o.Agent+"/"+o.ActionID)
	}
	slices.Sort(open)
	slices.Sort(cut)
	if !slices.Equal(open, cut) {
		s.fail("the open actions of the state %v are not the intents without an outcome %v", cut, open)
	}

	// 3. Расход не занижен.
	for _, agent := range s.agents {
		actions, rows, _, _ := st.usage(Settings{Agent: agent, Limits: s.lim}, s.clock, "")
		wantActions, wantRows := 0, 0
		for id, at := range s.sys.when {
			if s.sys.agent[id] != agent {
				continue
			}
			age := s.clock.Sub(at)
			if age <= time.Minute {
				wantActions++
			}
			if r := s.sys.did[id]; r > 0 && age <= s.lim.Window {
				wantRows += r
			}
		}
		if actions < wantActions || rows < wantRows {
			s.fail("%s: the state counts %d actions in a minute and %d rows in the window; the system did %d and %d", agent, actions, rows, wantActions, wantRows)
		}
	}

	// 2. У каждого начатого действия есть исход.
	if final {
		if len(open) > 0 {
			s.fail("actions without an outcome at the end: %v", open)
		}
		for id := range s.sys.did {
			if _, ok := outcomes[id]; !ok {
				s.fail("action %s reached the system and has no outcome", id)
			}
		}
	}
}

// truth — исход rec действия id верен системе.
func (s *sim) truth(id string, rec simRec) {
	b := rec.body
	did, ran := s.sys.did[id]
	settled := strings.Contains(string(rec.r.Body), `"settled"`)
	if settled {
		s.count("settled: "+b.Outcome, id)
	}
	switch b.Outcome {
	case "committed":
		if !ran || did != b.Rows {
			s.fail("action %s is committed with %d rows, and the system did %d (ran %v)", id, b.Rows, did, ran)
		}
	case "failed":
		if ran && did >= 0 {
			s.fail("action %s is failed, and the system committed %d rows", id, did)
		}
	case "unknown":
		switch {
		case b.Cause == CauseCannotTell:
			if !s.sys.cannot[id] || !b.RowsUnknown || !settled {
				s.fail("action %s is unknown (cannot-tell), and the system can tell it", id)
			}
		case b.Cause == CauseUnknown && !settled:
		default:
			s.fail("action %s is unknown with cause %q", id, b.Cause)
		}
	default:
		s.fail("action %s has the outcome %q", id, b.Outcome)
	}
}

// finish — система отвечает обо всём; каждый агент запускает сеанс, и тот
// выясняет оборванное.
func (s *sim) finish() {
	s.sys.silent = map[string]bool{}
	for _, agent := range s.agents {
		c := s.newSession(agent)
		s.note("the end: a new session of %s settles", agent)
		if _, err := c.Settle(context.Background()); err != nil {
			s.fail("the last settle of %s: %v", agent, err)
		}
	}
	s.check(true)
}

// simSeeds — какие миры и сколько шагов: под -race и с -short — меньше
// (детектор гонок замедляет её в разы, а гонкам здесь взяться неоткуда: шаги
// идут по очереди); GWSIM_SEEDS — сколько скажут (долгий прогон:
// GWSIM_SEEDS=500 go test -timeout 0 -run TestSimulation ./internal/mcpcore/);
// GWSIM_SEED — один мир, тот, что назвал провал.
func simSeeds(t *testing.T) (first, seeds uint64, steps int) {
	first, seeds, steps = 1, 24, 80
	if testing.Short() || raceEnabled {
		seeds = 6
	}
	for name, to := range map[string]*uint64{"GWSIM_SEEDS": &seeds, "GWSIM_SEED": &first} {
		if v := os.Getenv(name); v != "" {
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			*to = n
		}
	}
	if os.Getenv("GWSIM_SEED") != "" {
		seeds = 1
	}
	return first, seeds, steps
}

func TestSimulation(t *testing.T) {
	defer func() { chainLayout = gateway.Layout{} }()
	first, seeds, steps := simSeeds(t)
	seen := map[string]int{}
	for seed := range seeds {
		s := newSim(t, first+seed)
		chainLayout = s.layout()
		for range steps {
			s.step()
			s.check(false)
		}
		s.finish()
		for k, v := range s.seen {
			seen[k] += v
		}
	}
	var keys []string
	for k := range seen {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		t.Logf("%s: %d", k, seen[k])
	}
	// Симуляция не пустая: каждый обрыв, поворот и исход выяснения был.
	for _, k := range []string{
		"crash: the action, before the system", "crash: the action, after the system",
		"crash: the receipt, at " + gateway.CrashAhead, "crash: the receipt, at " + gateway.CrashLine, "crash: the receipt, at " + gateway.CrashRewritten,
		"rotation: mv", "rotation: copytruncate", "rotation: gzip", "a receipt in two files", "a second intent",
		"settled: committed", "settled: failed", "settled: unknown", "another process",
		"crash: the receipt, at " + gateway.CrashState, "a state beside the head", "a base newer than its head",
	} {
		if seen[k] == 0 && seeds >= 24 {
			t.Errorf("the simulation never had %q", k)
		}
	}
}
