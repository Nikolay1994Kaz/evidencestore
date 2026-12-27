package llmgate

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// P-1133: чтение квитанций при запуске стало дешевле, а прочитанное — то же. Образец —
// прежнее чтение: строка за строкой, и разбирается каждая.

// oldLines — строки файла path с байта from, как их читал шлюз до P-1133.
func oldLines(path string, from int64, each func(line []byte)) error {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	_, err = gateway.ReadLines(f, min(from, fi.Size()), fi.Size(), func(line []byte, _ int64, long bool) {
		if !long {
			each(line)
		}
	})
	return err
}

// oldCounts — счёт пределов этих суток прежним чтением: образец для restoreCounts.
func (g *Gateway) oldCounts() (map[countKey]int, error) {
	now := g.cfg.Now()
	start := g.dayStart(now)
	files := []string{g.cfg.ReceiptsPath}
	dir, base := filepath.Split(g.cfg.ReceiptsPath)
	if ents, err := os.ReadDir(dir); err == nil {
		for _, e := range ents {
			if at, ok := rotatedAt(base, e.Name()); ok && !at.Before(start) {
				files = append(files, filepath.Join(dir, e.Name()))
			}
		}
	}
	sort.Strings(files[1:])
	type taken struct {
		req string
		key countKey
		n   int
	}
	var all []taken
	replaced := map[string]bool{}
	for _, path := range files {
		if err := oldLines(path, 0, func(line []byte) {
			r, err := gateway.ParseReceipt(line)
			if err != nil || r.Step != StepRequest || r.Time.Before(start) || r.Time.After(now) {
				return
			}
			var b struct {
				Req    string      `json:"req"`
				Route  string      `json:"route"`
				Policy *PolicyNote `json:"policy"`
				Down   *DownNote   `json:"down"`
			}
			if json.Unmarshal(r.Body, &b) != nil {
				return
			}
			if b.Down != nil && b.Down.Of != "" {
				replaced[b.Down.Of] = true
			}
			if b.Policy == nil || b.Policy.Count <= 0 || b.Route == "" {
				return
			}
			all = append(all, taken{b.Req, countKey{r.Action, b.Route}, b.Policy.Count})
		}); err != nil {
			return nil, err
		}
	}
	type sum struct{ left, back, top int }
	sums := map[countKey]sum{}
	for _, t := range all {
		s := sums[t.key]
		if replaced[t.req] {
			s.back++
		} else {
			s.left++
		}
		s.top = max(s.top, t.n)
		sums[t.key] = s
	}
	out := map[countKey]int{}
	for k, s := range sums {
		if n := max(s.left, s.top-s.back); n > 0 {
			out[k] = n
		}
	}
	return out, nil
}

// oldRestore — номера сеансов из файла path прежним чтением: образец для restore.
func (t *tickets) oldRestore(path string, from int64, now time.Time) error {
	return oldLines(path, from, func(line []byte) {
		r, err := gateway.ParseReceipt(line)
		if err != nil || r.Step != StepRequest || r.Time.After(now) || now.Sub(r.Time) >= ticketKeep {
			return
		}
		var b struct {
			Req     string      `json:"req"`
			Session string      `json:"session"`
			Class   string      `json:"class"`
			AgentID string      `json:"agent_id"`
			Task    bool        `json:"task"`
			Ticket  *TicketNote `json:"ticket"`
		}
		if json.Unmarshal(r.Body, &b) != nil || b.Ticket == nil || b.Ticket.ID == "" || b.Session == "" {
			return
		}
		req := b.Ticket.Req
		if b.Ticket.By != ticketBySession {
			if askerOf(b.Class, b.AgentID, b.Task) != askedPerson {
				return
			}
			req = b.Req
		}
		key := r.Action + "\x00" + b.Session
		if h, ok := t.held[key]; ok && r.Time.Before(h.at) {
			return
		}
		t.hold(key, heldTicket{b.Ticket.ID, req, r.Time}, now)
	})
}

// journal — журнал квитанций, который пишет тест. Подпись у всех строк одна, от первой:
// при запуске шлюз её не сверяет (это дело хранилища), а подписывать каждую долго.
type journal struct {
	t    testing.TB
	path string
	jws  []byte
	buf  bytes.Buffer
}

func newJournal(t testing.TB) *journal {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	line := gateway.SignLine(key, []byte("{}"))
	return &journal{t: t, path: filepath.Join(t.TempDir(), "gate.jsonl"), jws: line[bytes.Index(line, []byte(`,"jws":`)):]}
}

// line — квитанция человека who, строкой без перевода.
func (j *journal) line(at time.Time, who, step string, body any) []byte {
	j.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		j.t.Fatal(err)
	}
	line := fmt.Appendf(nil, `{"v":2,"gateway":"test","seq":1,"prev":"genesis","time":%q,"action":%q,"step":%q,"body":%s`, at.UTC().Format(time.RFC3339Nano), who, step, raw)
	line = append(line, j.jws...)
	if _, err := gateway.ParseReceipt(line); err != nil {
		j.t.Fatal(err)
	}
	return line
}

func (j *journal) add(line []byte) { j.buf.Write(line); j.buf.WriteByte('\n') }

// flush — накопленное — в файл журнала; at не ноль — в файл, повёрнутый в этот миг.
func (j *journal) flush(at time.Time) (path string) {
	j.t.Helper()
	path = j.path
	if !at.IsZero() {
		var err error
		if path, err = rotatedName(j.path, at); err != nil {
			j.t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, j.buf.Bytes(), 0o600); err != nil {
		j.t.Fatal(err)
	}
	j.buf.Reset()
	return path
}

// asked — тело квитанции запроса: то, что читают счёт и номера задач.
type asked struct {
	Req     string      `json:"req"`
	Route   string      `json:"route,omitempty"`
	Session string      `json:"session,omitempty"`
	Class   string      `json:"class,omitempty"`
	AgentID string      `json:"agent_id,omitempty"`
	Task    bool        `json:"task,omitempty"`
	Prompt  string      `json:"prompt,omitempty"`
	Policy  *PolicyNote `json:"policy,omitempty"`
	Down    *DownNote   `json:"down,omitempty"`
	Ticket  *TicketNote `json:"ticket,omitempty"`
}

// randomJournal — случайный журнал до мига now: повёрнутые файлы, прежние сутки и
// квитанции из будущего, пределы, замены попыток, номера задач и сеансы, слова, которых
// ищет чтение, в тексте вопроса и в квитанциях ответа, — и порча: испорченный байт,
// оборванная строка, чужая строка, повтор, недописанный конец. files — от старых к новым.
func randomJournal(t *testing.T, rng *rand.Rand, now time.Time) (j *journal, files []string) {
	t.Helper()
	j = newJournal(t)
	at := now.Add(-time.Duration(rng.IntN(40)) * time.Hour)
	pick := func(xs ...string) string { return xs[rng.IntN(len(xs))] }
	var reqs []string
	taken := map[string]int{}
	for i := range 20 + rng.IntN(60) {
		if rng.IntN(3) > 0 { // а то и в тот же миг: побеждает строка, что дальше в файле
			at = at.Add(time.Duration(rng.IntN(41)-1) * time.Minute)
		}
		who := fmt.Sprintf("u%d", rng.IntN(3))
		b := asked{Req: fmt.Sprintf("%016x", i+1), Route: pick("/r0", "/r1"),
			Session: pick("", "s1", "s2", "s3"), Class: pick("", "", "main", "auxiliary", "agent"), AgentID: pick("", "", "", "a1"), Task: rng.IntN(8) == 0,
			Prompt: pick("", `how do I "count": the rows`, `{"count": 5, "down":{"of":"x"}, "ticket":{"id":"PAY-9"}}`, "привет", strings.Repeat("long ", 300))}
		switch rng.IntN(4) {
		case 0:
			b.Policy = &PolicyNote{Version: "v", Rule: 1, Refused: refusedLimit, Limit: 3}
		case 1:
		default:
			taken[who+b.Route]++
			b.Policy = &PolicyNote{Version: "v", Rule: 1, Count: taken[who+b.Route], Limit: 90}
		}
		if rng.IntN(5) == 0 {
			b.Down = &DownNote{Why: "unreachable"}
			if len(reqs) > 0 && rng.IntN(4) > 0 {
				b.Down.Of = pick(reqs...)
			}
		}
		switch rng.IntN(3) {
		case 0:
			b.Ticket = &TicketNote{ID: fmt.Sprintf("PAY-%d", rng.IntN(9)), By: ticketByText}
		case 1:
			if len(reqs) > 0 {
				b.Ticket = &TicketNote{ID: fmt.Sprintf("PAY-%d", rng.IntN(9)), By: ticketBySession, Req: pick(reqs...)}
			}
		}
		step := StepRequest
		if rng.IntN(3) == 0 {
			step = StepResponse
		} else {
			reqs = append(reqs, b.Req)
		}
		if rng.IntN(10) == 0 {
			b.Route = ""
		}
		line := j.line(at, who, step, b)
		switch rng.IntN(12) {
		case 0:
			line[rng.IntN(len(line))] ^= byte(1 + rng.IntN(255))
		case 1:
			line = append(bytes.Clone(line[:rng.IntN(len(line))]), line...)
		case 2:
			line = []byte(`{"count":3,"down":{"of":"` + b.Req + `"},"ticket":{"id":"PAY-1"},"policy":{"count":9}}`)
		case 3:
			j.add(line)
		}
		j.add(line)
		if rng.IntN(25) == 0 {
			files = append(files, j.flush(at))
		}
	}
	if rng.IntN(3) == 0 {
		j.buf.WriteString(`{"v":2,"gateway":"test","body":{"ticket":{"id":"PAY-1"},"policy":{"count":`)
	}
	return j, append(files, j.flush(time.Time{}))
}

// ⭐ Свойство: на любом журнале, целом и испорченном, счёт пределов и номера задач — те
// же, что у чтения строка за строкой. Сколько строк разбирается разом, не важно: от
// одной до всего файла.
func TestReceiptsAreReadAsBefore(t *testing.T) {
	loc := time.FixedZone("+05", 5*3600)
	now := time.Date(2026, 12, 27, 15, 0, 0, 0, loc)
	saved := restoreBatch
	t.Cleanup(func() { restoreBatch = saved })
	counted, held := 0, 0
	for seed := uint64(1); seed <= 60; seed++ {
		rng := rand.New(rand.NewPCG(seed, 1133))
		j, files := randomJournal(t, rng, now)
		restoreBatch = []int{1, 5_000, saved}[rng.IntN(3)]

		g := &Gateway{cfg: Config{ReceiptsPath: j.path, Now: func() time.Time { return now }}, loc: loc, log: slog.New(slog.DiscardHandler)}
		want, err := g.oldCounts()
		if err != nil {
			t.Fatal(err)
		}
		n, err := g.restoreCounts()
		if err != nil {
			t.Fatal(err)
		}
		if !maps.Equal(g.counts.n, want) || n != len(want) || g.counts.day != "2026-12-27" {
			t.Fatalf("seed %d: the counts are %v (%d, day %s), want %v", seed, g.counts.n, n, g.counts.day, want)
		}
		counted += len(want)

		// Номера: файл за файлом, первый — с любого места (предел ticketRestoreBytes).
		got, model := newTickets([]string{"PAY"}), newTickets([]string{"PAY"})
		from := int64(rng.IntN(9_000))
		for _, f := range files {
			if err := got.restore(f, from, now); err != nil {
				t.Fatal(err)
			}
			if err := model.oldRestore(f, from, now); err != nil {
				t.Fatal(err)
			}
			from = 0
		}
		if !maps.Equal(got.held, model.held) {
			t.Fatalf("seed %d: the task numbers are %v, want %v", seed, got.held, model.held)
		}
		held += len(got.held)
	}
	if counted < 60 || held < 60 {
		t.Fatalf("the journals hold too little to compare: %d counts, %d task numbers", counted, held)
	}
}

// Строки, которые ждут разбора, чтение следующих не затирает: файл больше его буфера
// (1 МиБ), и память под строку оно берёт одну и ту же.
func TestLinesWaitForTheParserUntouched(t *testing.T) {
	const lines = 2000
	var b bytes.Buffer
	for i := range lines {
		fmt.Fprintf(&b, "%s\"count\":%d\n", strings.Repeat("x", 900+i%700), i)
	}
	path := filepath.Join(t.TempDir(), "gate.jsonl")
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	var got []int
	if err := restoreLines(path, 0, countWords, func(line []byte) (int, bool) {
		n, err := strconv.Atoi(string(line[bytes.LastIndexByte(line, ':')+1:]))
		return n, err == nil
	}, func(n int) { got = append(got, n) }); err != nil {
		t.Fatal(err)
	}
	for i := range lines {
		if len(got) != lines || got[i] != i {
			t.Fatalf("%d lines of %d, and line %d is not in its place", len(got), lines, i)
		}
	}
}

// Замена попытки лежит в квитанции и без номера по правилу (личное ушло к своей
// модели): такую строку пропустить нельзя, иначе место, которое она вернула, осталось
// бы занятым.
func TestCountsSeeAReplacementWithoutACountOfItsOwn(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	j := newJournal(t)
	j.add(j.line(now.Add(-time.Hour), "ivanov", StepRequest, asked{Req: "1", Route: "/cloud", Policy: &PolicyNote{Version: "v", Rule: 1, Count: 1, Limit: 2}}))
	j.add(j.line(now.Add(-time.Minute), "ivanov", StepRequest, asked{Req: "2", Route: "/cloud", Down: &DownNote{Why: "unreachable", Of: "1"}}))
	j.flush(time.Time{})
	g := &Gateway{cfg: Config{ReceiptsPath: j.path, Now: func() time.Time { return now }}, loc: time.UTC, log: slog.New(slog.DiscardHandler)}
	if n, err := g.restoreCounts(); err != nil || n != 0 {
		t.Fatalf("%d counts (%v): %v; the only request was replaced", n, err, g.counts.n)
	}
}

// Файл не открывается или не читается — это отказ, а не пустой счёт; файла нет — не
// отказ.
func TestAJournalThatCannotBeReadIsAnError(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a file"), nil, 0o600); err != nil { // размер пустой папки бывает нулём
		t.Fatal(err)
	}
	read := func(name string) error {
		return restoreLines(filepath.Join(dir, name), 0, countWords, func([]byte) (int, bool) { return 0, true }, func(int) { t.Errorf("%q: a line", name) })
	}
	if err := read("none"); err != nil {
		t.Errorf("no file: %v", err)
	}
	if err := read("a\x00b"); err == nil {
		t.Error("a file that cannot be opened: no error")
	}
	if runtime.GOOS != "windows" { // там у папки нет размера, и читать нечего
		if err := read("."); err == nil {
			t.Error("a folder in place of the file: no error")
		}
	}
}

// BenchmarkStart — чтение квитанций при запуске: день на 43 тысячи квитанций, у каждого
// запроса — предел и номер задачи. -bench Start -benchtime 3x.
func BenchmarkStart(b *testing.B) {
	now := time.Date(2026, 12, 27, 18, 0, 0, 0, time.UTC)
	j := newJournal(b)
	prompt := strings.Repeat("Проверь договор и скажи, что в нём не так. ", 20)
	const requests = 43_000 / 2
	for i := range requests {
		at, who := now.Add(-time.Duration(requests-i)*time.Second), fmt.Sprintf("u%d", i%100)
		req := fmt.Sprintf("%016x", i)
		j.add(j.line(at, who, StepRequest, asked{Req: req, Route: "/cloud", Session: "s", Prompt: prompt, Policy: &PolicyNote{Version: "v", Rule: 1, Count: i/100 + 1, Limit: 500}, Ticket: &TicketNote{ID: "PAY-1", By: ticketByText}}))
		j.add(j.line(at, who, StepResponse, map[string]any{"req": req, "status": 200, "answer": prompt}))
	}
	j.flush(time.Time{})
	g := &Gateway{cfg: Config{ReceiptsPath: j.path, Now: func() time.Time { return now }}, loc: time.UTC, log: slog.New(slog.DiscardHandler)}
	g.tickets = newTickets([]string{"PAY"})
	for _, x := range []struct {
		name string
		read func() error
	}{
		{"counts", func() error { _, err := g.restoreCounts(); return err }},
		{"counts-before", func() error { _, err := g.oldCounts(); return err }},
		{"tickets", func() error { _, err := g.restoreTickets(); return err }},
		{"tickets-before", func() error { return g.tickets.oldRestore(j.path, 0, now) }},
	} {
		b.Run(x.name, func(b *testing.B) {
			for range b.N {
				if err := x.read(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
