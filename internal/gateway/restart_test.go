//go:build unix || windows

package gateway

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// office — шлюз и его файлы на одном сервере; copyTo снимает с них копию на
// другой, как её снял бы администратор.
type office struct {
	t   *testing.T
	dir string
	key ed25519.PrivateKey
}

func newOffice(t *testing.T) office {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return office{t, t.TempDir(), key}
}

func (o office) file() string { return filepath.Join(o.dir, "gate.jsonl") }

func (o office) chain() *Chain {
	return &Chain{Path: o.file(), Head: DefaultHead(filepath.Join(o.dir, "gate.key"), o.file(), "esgate"), Key: o.key, Name: "esgate",
		Now: func() time.Time { return lifted }}
}

// lift — подъём из копии, снятой в copied, в час at.
func (o office) lift(copied, at time.Time) (Receipt, bool) {
	o.t.Helper()
	c := o.chain()
	c.Now = func() time.Time { return at }
	a, done, err := c.Restart(copied)
	if err != nil {
		o.t.Fatal(err)
	}
	return a.Receipt, done
}

func (o office) append(n int) (lines [][]byte) {
	o.t.Helper()
	for range n {
		a, err := o.chain().Append(Draft{Action: "ivanov", Step: "request"})
		if err != nil {
			o.t.Fatal(err)
		}
		lines = append(lines, a.Line)
	}
	return lines
}

func (o office) lines() [][]byte {
	o.t.Helper()
	data, err := os.ReadFile(o.file())
	if err != nil {
		o.t.Fatal(err)
	}
	return bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
}

// restore кладёт копию на прежнее место: сервер другой, пути те же.
func (o office) restore(files map[string][]byte) {
	o.t.Helper()
	old, err := os.ReadDir(o.dir)
	if err != nil {
		o.t.Fatal(err)
	}
	for _, e := range old {
		if err := os.Remove(filepath.Join(o.dir, e.Name())); err != nil {
			o.t.Fatal(err)
		}
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(o.dir, name), data, 0o600); err != nil {
			o.t.Fatal(err)
		}
	}
}

func (o office) copy() map[string][]byte {
	o.t.Helper()
	out := map[string][]byte{}
	entries, err := os.ReadDir(o.dir)
	if err != nil {
		o.t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".lock") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(o.dir, e.Name()))
		if err != nil {
			o.t.Fatal(err)
		}
		out[e.Name()] = data
	}
	return out
}

func (o office) tracker() *ReceiptTracker {
	ks, err := ParseKeySet([]KeyEntry{{Key: fmt.Sprintf("%x", o.key.Public())}})
	if err != nil {
		o.t.Fatal(err)
	}
	return NewReceiptTracker(ks)
}

// Копию сняли в copied, сервер из неё подняли в lifted: lastMark — номер, который
// тогда у метки.
var (
	copied = time.Date(2026, 12, 27, 3, 0, 0, 0, time.UTC)
	lifted = time.Date(2026, 12, 27, 9, 0, 0, 500, time.UTC)
)

const liftedSeq = 1_798_362_000_000_001

func (o office) restart() Receipt {
	o.t.Helper()
	r, done := o.lift(copied, lifted)
	if done {
		o.t.Fatal("Restart says that the mark is already there")
	}
	return r
}

// Копия отстала: у хранилища квитанции 1–5, в копии — 1–3. Метка называет обе
// границы, номера двух серверов не пересекаются, цепочка идёт дальше целой, а
// копия прежней строки остаётся повтором.
func TestRestartAfterAnOldCopy(t *testing.T) {
	o := newOffice(t)
	o.append(3)
	files := o.copy()
	o.append(2)
	store := o.tracker()
	sent := o.lines()
	for i, l := range sent {
		if v := store.Check(l, time.Now()); !v.Clean() {
			t.Fatalf("receipt %d: %+v", i+1, v)
		}
	}

	o.restore(files)
	mark := o.restart()
	if mark.Seq != liftedSeq || mark.Prev != mustReceipt(t, sent[2]).Hash || !mark.Time.Equal(lifted) {
		t.Fatalf("the mark is seq %d after %s, at %s", mark.Seq, mark.Prev, mark.Time)
	}
	rest, ok := RestoredOf(mark)
	if !ok || rest.LastSeq != 3 || !rest.Copied.Equal(copied) {
		t.Fatalf("RestoredOf: %+v %v", rest, ok)
	}
	v := store.Check(o.lines()[3], time.Now())
	want := "the server of this gateway was restored from a copy of 2026-12-27T03:00:00Z, which ends at its seq 3: receipts 4 to 5 are here and not on that server; " +
		"the chain goes on at seq 1798362000000001. Receipts written after seq 5 and not sent before the failure, if any, are lost"
	if v.Link != LinkBroken || v.Signature != SigValid || v.Problem != want || !v.Restored() || v.Clean() || CheckRestored(v, mark) != nil {
		t.Fatalf("the verdict on the mark: %s %s\n%s\nwant\n%s", v.Link, v.Signature, v.Problem, want)
	}
	for _, l := range o.append(2) {
		if v := store.Check(l, time.Now()); !v.Clean() || v.Link != LinkOK {
			t.Fatalf("a receipt after the mark: %+v", v)
		}
	}
	for i, l := range [][]byte{sent[0], sent[2], sent[4], o.lines()[3]} {
		if v := store.Check(l, time.Now()); v.Link != LinkStale {
			t.Fatalf("a copy of an earlier receipt (%d) is %q: %s", i, v.Link, v.Problem)
		}
	}
	for _, l := range o.append(1) {
		if v := store.Check(l, time.Now()); !v.Clean() {
			t.Fatalf("a receipt after the copies: %+v", v)
		}
	}
}

func mustReceipt(t *testing.T, line []byte) Receipt {
	t.Helper()
	r, err := ParseReceipt(line)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// Копия не отстала (поломка сразу после неё), отстало хранилище, копия без
// квитанций: метка говорит, что есть. Подъём из копии — только когда не хватает
// квитанций новее неё (P-1117): не дошли те, что в копии были, или здесь под их
// номером другая, — поломка, как любая другая.
func TestRestartVerdicts(t *testing.T) {
	for _, tc := range []struct {
		name               string
		inCopy, inStore    int
		link, text, absent string
		restored           bool
	}{
		{"nothing between", 3, 3, LinkBroken, "which ends at its seq 3; the chain goes on at seq 1798362000000001. Receipts written after seq 3 and", "are here", true},
		{"the store is ahead", 3, 4, LinkBroken, "which ends at its seq 3: receipts 4 to 4 are here and not on that server; the chain goes on", "", true},
		{"the store is behind", 4, 2, LinkBroken, "which ends at its seq 4: receipts 3 to 4 have not come here, and they were in that copy; the chain goes on", "are here", false},
		{"no receipts in the copy", 0, 4, LinkBroken, "which holds none of its receipts: receipts 1 to 4 are here and not on that server; the chain goes on at seq 1798362000000001. Receipts written after seq 4", "", true},
		{"no receipts anywhere", 0, 0, LinkGenesis, "", "", false},
		{"a new store", 3, 0, LinkFirstSeen, "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := newOffice(t)
			files := map[string][]byte{}
			o.append(tc.inCopy)
			if tc.inCopy > 0 {
				files = o.copy()
			}
			o.append(max(tc.inStore-tc.inCopy, 0))
			store := o.tracker()
			if tc.inStore > 0 {
				for _, l := range o.lines()[:tc.inStore] {
					store.Check(l, time.Now())
				}
			}
			o.restore(files)
			m := o.restart()
			if m.Seq != liftedSeq {
				t.Fatalf("the mark is seq %d", m.Seq)
			}
			lines := o.lines()
			v := store.Check(lines[len(lines)-1], time.Now())
			if v.Link != tc.link || !strings.Contains(v.Problem, tc.text) || (tc.text == "") != (v.Problem == "") ||
				tc.absent != "" && strings.Contains(v.Problem, tc.absent) || v.Restored() != tc.restored {
				t.Fatalf("%s, restored %v: %q", v.Link, v.Restored(), v.Problem)
			}
			if err := CheckRestored(v, m); err != nil {
				t.Fatal(err)
			}
			for _, l := range o.append(2) {
				if v := store.Check(l, time.Now()); v.Link != LinkOK || !v.Clean() {
					t.Fatalf("after the mark: %+v", v)
				}
			}
		})
	}

	// Под последним номером копии у хранилища другая квитанция.
	o := newOffice(t)
	o.append(2)
	files := o.copy()
	o.append(1)
	store := o.tracker()
	for _, l := range o.lines() {
		store.Check(l, time.Now())
	}
	o.restore(files)
	if _, err := o.chain().Append(Draft{Action: "petrov", Step: "request"}); err != nil {
		t.Fatal(err)
	}
	if v := store.Check(o.lastLine(o.restart()), time.Now()); v.Restored() || !strings.Contains(v.Problem, "ends at its seq 3: its receipt 3 is not the one that is here") {
		t.Fatalf("another receipt under the last number of the copy: %+v", v)
	}
}

// lastLine — строка файла, на которой кончается цепочка: квитанция r.
func (o office) lastLine(r Receipt) []byte {
	o.t.Helper()
	l := o.lines()
	if got := mustReceipt(o.t, l[len(l)-1]); got.Hash != r.Hash {
		o.t.Fatalf("the last line is seq %d, not %d", got.Seq, r.Seq)
	}
	return l[len(l)-1]
}

// Повторённая команда второй метки не пишет, сколько бы шлюз ни написал после
// первой, а подъём из другой копии — пишет.
func TestRestartTwice(t *testing.T) {
	o := newOffice(t)
	o.append(2)
	copyHead, _ := os.ReadFile(o.chain().Head)
	// Время копии — до секунды: с долями это та же копия, а не другая.
	if r, done := o.lift(copied.Add(300*time.Millisecond), lifted); done || r.Seq != liftedSeq {
		t.Fatalf("the first time: done %v, seq %d", done, r.Seq)
	}
	// Упали между меткой и головой: головы нет, или она из копии.
	for _, head := range [][]byte{nil, copyHead} {
		if os.Remove(o.chain().Head); head != nil {
			os.WriteFile(o.chain().Head, head, 0o600)
		}
		if r, done := o.lift(copied, lifted.Add(time.Hour)); !done || r.Seq != liftedSeq {
			t.Fatalf("the second time: done %v, seq %d", done, r.Seq)
		}
		if n := len(o.lines()); n != 3 {
			t.Fatalf("%d lines, want 3", n)
		}
		if h, _, _, err := readHead(o.chain().Head); err != nil || h.Seq != liftedSeq {
			t.Fatalf("the head is at seq %d, %v", h.Seq, err)
		}
	}
	// Головы на метке нет, а шлюз запустили: цепочка идёт от метки.
	os.WriteFile(o.chain().Head, copyHead, 0o600)
	if l := o.append(3); mustReceipt(t, l[2]).Seq != liftedSeq+3 {
		t.Fatalf("the chain goes on at %d", mustReceipt(t, l[2]).Seq)
	}
	if r, done := o.lift(copied, lifted.Add(2*time.Hour)); !done || r.Seq != liftedSeq || len(o.lines()) != 6 {
		t.Fatalf("the same command after the gateway has worked: done %v, seq %d, %d lines", done, r.Seq, len(o.lines()))
	}
	if l := o.append(1); mustReceipt(t, l[0]).Seq != liftedSeq+4 {
		t.Fatalf("the chain goes on at %d", mustReceipt(t, l[0]).Seq)
	}
	day := lifted.Add(24 * time.Hour)
	next, done := o.lift(copied.Add(24*time.Hour), day)
	if rest, ok := RestoredOf(next); done || next.Seq != uint64(day.Unix())*1_000_000+1 || !ok || rest.LastSeq != liftedSeq+4 {
		t.Fatalf("the next restore: done %v, seq %d, %+v", done, next.Seq, rest)
	}
	// Копия следующей ночи кончается этой меткой: о ней самой новая не молчит.
	if next, done = o.lift(copied.Add(48*time.Hour), day.Add(24*time.Hour)); done {
		t.Fatalf("a restore right after a restore: seq %d is there already", next.Seq)
	}
	tr := o.tracker()
	broken := 0
	for _, l := range o.lines() {
		if v := tr.Check(l, time.Now()); !v.Clean() {
			broken++
			if !v.Restored() {
				t.Errorf("not a restore: %+v", v)
			}
		}
	}
	if broken != 3 {
		t.Fatalf("%d receipts of the file are not clean, want the three marks", broken)
	}
}

// Голову, которая ушла дальше метки, та же команда не трогает: шлюз мог умереть,
// назвав в ней квитанцию, строки которой в файле ещё нет.
func TestRestartTwiceLeavesTheHead(t *testing.T) {
	o := newOffice(t)
	o.append(2)
	o.lift(copied, lifted)
	c := o.chain()
	c.Fold = foldIDs
	c.Crash = func(string) { panic("the server died") }
	func() {
		defer func() { recover() }()
		c.Append(Draft{Action: "late", Step: "intent"})
	}()
	c.Crash = nil
	was, _ := os.ReadFile(c.Head)
	if r, done := o.lift(copied, lifted.Add(time.Hour)); !done || r.Seq != liftedSeq {
		t.Fatalf("the second time: done %v, seq %d", done, r.Seq)
	}
	if now, err := os.ReadFile(c.Head); err != nil || !bytes.Equal(now, was) {
		t.Fatalf("the head has changed, %v:\n%s\n%s", err, was, now)
	}
	if a, err := c.Append(Draft{Action: "next", Step: "intent"}); err != nil || a.Rewritten == nil || a.Receipt.Seq != liftedSeq+2 {
		t.Fatalf("the receipt of the head is not written: %+v, %v", a, err)
	}
}

// Два сервера из одной копии одинаковых номеров не дают, сколько бы первый ни
// написал: номер метки — от часов (P-1112). То же, когда квитанций в копии нет, и
// когда копия снята с сервера, который сам поднимали. Хранилище видит оба подъёма.
func TestRestartsFromOneCopy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		inCopy int
		before bool
	}{{"an ordinary copy", 3, false}, {"no receipts in the copy", 0, false}, {"the server had been restored before", 3, true}} {
		t.Run(tc.name, func(t *testing.T) {
			o := newOffice(t)
			o.append(tc.inCopy)
			if tc.before {
				o.lift(copied.Add(-24*time.Hour), lifted.Add(-24*time.Hour))
				o.append(2)
			}
			files := map[string][]byte{}
			if tc.inCopy > 0 {
				files = o.copy()
			}
			store := o.tracker()
			sent := map[uint64]bool{}
			send := func(lines [][]byte) {
				t.Helper()
				for _, l := range lines {
					v := store.Check(l, time.Now())
					if !v.Clean() && !v.Restored() || sent[v.Seq] {
						t.Fatalf("seq %d (here already: %v): %+v", v.Seq, sent[v.Seq], v)
					}
					sent[v.Seq] = true
				}
			}
			if tc.inCopy > 0 {
				send(o.lines())
			}
			send(o.append(4)) // после копии: тот сервер потерян
			for _, at := range []time.Time{lifted, lifted.Add(time.Second), lifted.Add(time.Hour)} {
				o.restore(files)
				r, done := o.lift(copied, at)
				if want := uint64(at.Unix())*1_000_000 + 1; done || r.Seq != want {
					t.Fatalf("done %v, seq %d, want %d", done, r.Seq, want)
				}
				send(append([][]byte{o.lastLine(r)}, o.append(3)...))
			}
		})
	}
}

// Часы отстают от копии — номеру взяться не от чего, и метки нет.
func TestRestartWithASlowClock(t *testing.T) {
	o := newOffice(t)
	o.append(2)
	c := o.chain()
	c.Now = func() time.Time { return copied.Add(-time.Second) }
	if _, _, err := c.Restart(copied); err == nil || !strings.Contains(err.Error(), "the copy was taken at 2026-12-27T03:00:00Z, and the clock of this machine says 2026-12-27T02:59:59Z: set the clock first") {
		t.Fatalf("a clock behind the copy: %v", err)
	}
	if n := len(o.lines()); n != 2 {
		t.Fatalf("%d lines, want 2", n)
	}
	// Часы спешили у прежнего сервера: номер всё равно больше его последнего.
	o.lift(copied, lifted.Add(48*time.Hour))
	o.append(1)
	r, _ := o.lift(copied.Add(time.Hour), lifted)
	if rest, ok := RestoredOf(r); !ok || r.Seq != uint64(lifted.Add(48*time.Hour).Unix()+1)*1_000_000+1 || rest.LastSeq >= r.Seq {
		t.Fatalf("after a clock that was ahead: seq %d, %+v", r.Seq, rest)
	}
}

// Файл в копии только что повёрнут: где кончается цепочка, знает голова.
func TestRestartAfterARotatedFile(t *testing.T) {
	o := newOffice(t)
	sent := o.append(4)
	if err := RotateReceipts(o.file(), o.chain().Head, filepath.Join(o.dir, "gate-1.jsonl")); err != nil {
		t.Fatal(err)
	}
	m := o.restart()
	if rest, ok := RestoredOf(m); !ok || rest.LastSeq != 4 || m.Prev != mustReceipt(t, sent[3]).Hash {
		t.Fatalf("the mark after a rotated file: %+v %v", rest, ok)
	}
	// Голова старше файла: говорит файл.
	o = newOffice(t)
	o.append(2)
	old, _ := os.ReadFile(o.chain().Head)
	o.append(3)
	os.WriteFile(o.chain().Head, old, 0o600)
	if rest, _ := RestoredOf(o.restart()); rest.LastSeq != 5 {
		t.Fatalf("the head is older than the file: last seq %d, want 5", rest.LastSeq)
	}
}

// Копию сняли посреди записи квитанции: голова её называет, а строки в файле ещё
// нет — поднятый её не дописывает: тот сервер мог её записать и отправить. Строка
// уже есть, а голова её не подтвердила — цепочка идёт от неё. Состояние учло её и
// там, и там.
func TestRestartWithAReceiptOnItsWay(t *testing.T) {
	for at, lines := range map[string]int{CrashAhead: 1, CrashLine: 2} {
		t.Run(at, func(t *testing.T) {
			o := newOffice(t)
			c := o.chain()
			c.Fold = foldIDs
			if _, err := c.Append(Draft{Action: "a1", Step: "intent"}); err != nil {
				t.Fatal(err)
			}
			c.Crash = func(point string) {
				if point == at {
					panic("the server died")
				}
			}
			func() {
				defer func() { recover() }()
				c.Append(Draft{Action: "a2", Step: "intent"})
			}()
			c.Crash = nil
			a, _, err := c.Restart(copied)
			if err != nil {
				t.Fatal(err)
			}
			if rest, _ := RestoredOf(a.Receipt); rest.LastSeq != uint64(lines) || len(o.lines()) != lines+1 {
				t.Fatalf("the mark says that the copy ends at %d, and the file has %d lines; want %d and the mark", rest.LastSeq, len(o.lines()), lines)
			}
			wantActions(t, c, false, "a1", "a2", "restored")
		})
	}
}

// foldIDs — состояние шлюза: номера действий по порядку.
func foldIDs(s json.RawMessage, r Receipt) (json.RawMessage, error) {
	var ids []string
	if len(s) > 0 {
		if err := json.Unmarshal(s, &ids); err != nil {
			return nil, err
		}
	}
	return json.Marshal(append(ids, r.Action))
}

func wantActions(t *testing.T, c *Chain, rebuilt bool, want ...string) {
	t.Helper()
	state, lost, err := c.State()
	var got []string
	json.Unmarshal(state, &got)
	if err != nil || lost != rebuilt || !slices.Equal(got, want) {
		t.Fatalf("the state: %v, rebuilt %v, %v; want %v, rebuilt %v", got, lost, err, want, rebuilt)
	}
}

// ⭐ Метка ложится поверх состояния, каким оно было в копии: незаконченное действие
// и расход агента могут быть в прежнем файле, который повернули до неё, и по
// нынешнему их не собрать (P-1118). Большое состояние — рядом с головой — тоже.
func TestRestartKeepsTheState(t *testing.T) {
	for _, tc := range []struct {
		name  string
		state int // байт в голове, больше — в файле рядом
		do    func(t *testing.T, o office, c *Chain)
		want  []string
		lost  bool
	}{
		{"the file was rotated", 0, func(t *testing.T, o office, c *Chain) {
			if err := RotateReceipts(o.file(), c.Head, filepath.Join(o.dir, "gate-1.jsonl")); err != nil {
				t.Fatal(err)
			}
		}, []string{"a1", "a2", "a3", "restored"}, false},
		{"the file is as it was", 0, func(t *testing.T, o office, c *Chain) {}, []string{"a1", "a2", "a3", "restored"}, false},
		{"rotated, and a receipt more", 0, func(t *testing.T, o office, c *Chain) {
			if err := RotateReceipts(o.file(), c.Head, filepath.Join(o.dir, "gate-1.jsonl")); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Append(Draft{Action: "a4", Step: "intent"}); err != nil {
				t.Fatal(err)
			}
		}, []string{"a1", "a2", "a3", "a4", "restored"}, false},
		{"the head is lost: only the file is left", 0, func(t *testing.T, o office, c *Chain) {
			if err := RotateReceipts(o.file(), c.Head, filepath.Join(o.dir, "gate-1.jsonl")); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Append(Draft{Action: "a4", Step: "intent"}); err != nil {
				t.Fatal(err)
			}
			os.Remove(c.Head)
		}, []string{"a4", "restored"}, true},
		{"a large state", 10, func(t *testing.T, o office, c *Chain) {
			if err := RotateReceipts(o.file(), c.Head, filepath.Join(o.dir, "gate-1.jsonl")); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(StateFile(c.Head)); err != nil {
				t.Fatal(err)
			}
		}, []string{"a1", "a2", "a3", "restored"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := newOffice(t)
			chain := func() *Chain {
				c := o.chain()
				c.Fold = foldIDs
				if tc.state > 0 { // часть поверх основы — состояние целиком
					c.Layout.Inline = tc.state
					c.Cut = func(_, _, now json.RawMessage) (json.RawMessage, error) { return now, nil }
					c.Join = func(_, part json.RawMessage) (json.RawMessage, error) { return part, nil }
				}
				return c
			}
			for _, id := range []string{"a1", "a2", "a3"} {
				if _, err := chain().Append(Draft{Action: id, Step: "intent"}); err != nil {
					t.Fatal(err)
				}
			}
			tc.do(t, o, chain())
			o.restore(o.copy())                                     // другой сервер: в памяти — ничего
			if _, _, err := o.chain().Restart(copied); err != nil { // esreceipt состояния не ведёт
				t.Fatal(err)
			}
			wantActions(t, chain(), tc.lost, tc.want...)
			if a, err := chain().Append(Draft{Action: "a9", Step: "intent"}); err != nil || a.Rebuilt || a.Receipt.Seq != liftedSeq+1 {
				t.Fatalf("the receipt after the mark: seq %d, rebuilt %v, %v", a.Receipt.Seq, a.Rebuilt, err)
			}
			wantActions(t, chain(), false, append(tc.want, "a9")...)
		})
	}

	// Первая квитанция после метки — раньше, чем состояние спросили.
	o := newOffice(t)
	c := o.chain()
	c.Fold = foldIDs
	if state, _, err := c.State(); err != nil || state != nil { // запущен, а квитанций ещё нет
		t.Fatalf("%s, %v", state, err)
	}
	o.lift(copied, lifted)
	if a, err := c.Append(Draft{Action: "a1", Step: "intent"}); err != nil || a.Rebuilt {
		t.Fatalf("rebuilt %v, %v", a.Rebuilt, err)
	}
	wantActions(t, c, false, "restored", "a1")
}

// Порванный хвост файла закрывается, а своя целая квитанция без перевода
// строки остаётся последней в копии.
func TestRestartAfterATornLine(t *testing.T) {
	o := newOffice(t)
	o.append(2)
	data, _ := os.ReadFile(o.file())
	os.WriteFile(o.file(), append(bytes.Clone(data), `{"v":2,"gateway":"esgate","se`...), 0o600)
	os.Remove(o.chain().Head)
	if rest, _ := RestoredOf(o.restart()); rest.LastSeq != 2 {
		t.Fatalf("after a torn line: last seq %d, want 2", rest.LastSeq)
	}
	if n := len(o.lines()); n != 4 {
		t.Fatalf("%d lines, want 4: two receipts, the torn one and the mark", n)
	}
	o = newOffice(t)
	o.append(3)
	data, _ = os.ReadFile(o.file())
	os.WriteFile(o.file(), bytes.TrimSuffix(data, []byte("\n")), 0o600)
	os.Remove(o.chain().Head)
	if rest, _ := RestoredOf(o.restart()); rest.LastSeq != 3 {
		t.Fatalf("after a receipt without its newline: last seq %d, want 3", rest.LastSeq)
	}
	if n := len(o.lines()); n != 4 {
		t.Fatalf("%d lines, want 4", n)
	}
}

// Шаг «restored» чужого шлюза о своём деле — не метка, и номер у метки только
// тот, какой ей ставит Restart.
func TestRestoredOfIsStrict(t *testing.T) {
	o := newOffice(t)
	body := func(s string) json.RawMessage { return json.RawMessage(s) }
	s, err := NewSigner(o.key, "shop", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range []json.RawMessage{nil, body(`{"order":7}`), body(`{"restored":true}`), body(`{"restored":{"last_seq":3}}`),
		body(`{"restored":{"copied":"2026-12-27T03:00:00Z","last_seq":3}}`)} {
		line, err := s.Sign(Draft{Action: "order-7", Step: StepRestored, Body: b})
		if err != nil {
			t.Fatal(err)
		}
		if rest, ok := RestoredOf(mustReceipt(t, line)); ok {
			t.Fatalf("a step of another gateway is taken for the mark: %s → %+v", b, rest)
		}
	}
	if _, _, err := o.chain().Restart(time.Time{}); err == nil {
		t.Fatal("Restart without the time of the copy")
	}
	c := o.chain()
	c.Head = ""
	if _, _, err := c.Restart(copied); err == nil {
		t.Fatal("Restart without a head")
	}
	if _, err := restartSeq(MaxSeq-5, lifted); err == nil {
		t.Fatal("restartSeq past MaxSeq")
	}
	if seq, err := restartSeq(0, time.Date(2255, 1, 1, 0, 0, 0, 0, time.UTC)); err != nil || seq > MaxSeq {
		t.Fatalf("the numbers end before 2255: %d, %v", seq, err)
	}
}

// Каждое поле, которое ставит метке Restart, сверяется само по себе: всё прочее
// у этих квитанций — как у метки. То же у вердикта, который о ней говорит.
func TestRestoredChecksEveryField(t *testing.T) {
	mark := func() Receipt {
		return Receipt{Step: StepRestored, Seq: liftedSeq, Prev: strings.Repeat("a", 64), Time: lifted,
			Body: json.RawMessage(`{"restored":{"copied":"2026-12-27T03:00:00Z","last_seq":3}}`)}
	}
	first := func() Receipt {
		r := mark()
		r.Prev, r.Body = Genesis, json.RawMessage(`{"restored":{"copied":"2026-12-27T03:00:00Z","last_seq":0}}`)
		return r
	}
	for _, r := range []Receipt{mark(), first()} {
		if _, ok := RestoredOf(r); !ok {
			t.Fatalf("the mark is not taken for one: %+v", r)
		}
	}
	for what, wrong := range map[string]func() Receipt{
		"another step":                   func() Receipt { r := mark(); r.Step = "request"; return r },
		"the number is not the mark's":   func() Receipt { r := mark(); r.Seq++; return r },
		"the number is of another time":  func() Receipt { r := mark(); r.Time = r.Time.Add(time.Second); return r },
		"goes on from nothing":           func() Receipt { r := mark(); r.Prev = Genesis; return r },
		"no receipts, and yet a prev":    func() Receipt { r := first(); r.Prev = strings.Repeat("a", 64); return r },
		"the time of the copy is absent": func() Receipt { r := mark(); r.Body = json.RawMessage(`{"restored":{"last_seq":3}}`); return r },
		"restored before it was copied": func() Receipt {
			r := mark()
			r.Body = json.RawMessage(`{"restored":{"copied":"2026-12-27T09:00:01Z","last_seq":3}}`)
			return r
		},
	} {
		if rest, ok := RestoredOf(wrong()); ok {
			t.Errorf("%s: taken for the mark: %+v", what, rest)
		}
	}

	text := func(copied time.Time, last uint64) string {
		return Restored{Copied: copied, LastSeq: last}.text() + "; the chain goes on"
	}
	said := func() Verdict {
		return Verdict{Seq: liftedSeq, PrevHash: strings.Repeat("a", 64), Link: LinkBroken, HashOK: true, Signature: SigValid, Problem: text(copied, 3)}
	}
	if v := said(); !v.Restored() || CheckRestored(v, mark()) != nil {
		t.Fatalf("the verdict about the mark is not taken for one: %+v", v)
	}
	for what, wrong := range map[string]func(v *Verdict){
		"the link is whole":        func(v *Verdict) { v.Link = LinkOK },
		"the hash is not":          func(v *Verdict) { v.HashOK = false },
		"somebody else's key":      func(v *Verdict) { v.Signature = SigInvalid },
		"the key is not known":     func(v *Verdict) { v.Signature = SigNoKey },
		"no words":                 func(v *Verdict) { v.Problem = "" },
		"words of nobody":          func(v *Verdict) { v.Problem = RestoredText + "last night, and all is well" },
		"no number":                func(v *Verdict) { v.Problem = RestoredText + "2026-12-27T03:00:00Z, and all is well" },
		"something else before it": func(v *Verdict) { v.Problem = "so they say: " + v.Problem },
		"receipts of the copy missing": func(v *Verdict) {
			v.Problem = strings.Replace(v.Problem, ";", ": receipts 3 to 3 have not come here, and they were in that copy;", 1)
		},
		"the number of no mark":       func(v *Verdict) { v.Seq++ },
		"an ordinary receipt":         func(v *Verdict) { v.Seq = 4 },
		"the first number of all":     func(v *Verdict) { v.Seq, v.Problem, v.PrevHash = 1, text(copied, 0), Genesis },
		"a number before the copy":    func(v *Verdict) { v.Seq = uint64(copied.Unix()-1)*restartStep + 1 },
		"not after the copy's last":   func(v *Verdict) { v.Problem = text(copied, liftedSeq) },
		"goes on from nothing":        func(v *Verdict) { v.PrevHash = Genesis },
		"no receipts, and yet a prev": func(v *Verdict) { v.Problem = text(copied, 0) },
	} {
		v := said()
		wrong(&v)
		if v.Restored() {
			t.Errorf("%s: taken for a restore: %+v", what, v)
		}
	}
	for what, wrong := range map[string]func(r *Receipt, v *Verdict){
		"no mark at all":      func(r *Receipt, _ *Verdict) { r.Step = "request" },
		"of another copy":     func(_ *Receipt, v *Verdict) { v.Problem = text(copied.Add(-time.Hour), 3) },
		"ends at another seq": func(_ *Receipt, v *Verdict) { v.Problem = text(copied, 2) },
	} {
		r, v := mark(), said()
		wrong(&r, &v)
		if CheckRestored(v, r) == nil {
			t.Errorf("%s: the verdict passed", what)
		}
	}
}
