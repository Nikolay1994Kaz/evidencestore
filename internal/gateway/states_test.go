//go:build unix || windows

package gateway

// Большое состояние — основой рядом с головой и частью в ней (states.go).

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Состояние этих тестов — квитанции каждого агента по номерам: {"агент":
// {"seen": […], "pad": "…"}}; агент — действие квитанции, "bye" забывает
// прошлого.
type (
	book  map[string]*pages
	pages struct {
		Seen []uint64 `json:"seen"`
		Pad  string   `json:"pad"`
	}
)

func openBook(raw json.RawMessage) (b book, err error) {
	if len(raw) > 0 {
		err = json.Unmarshal(raw, &b)
	}
	if b == nil {
		b = book{}
	}
	return b, err
}

func foldBook(raw json.RawMessage, r Receipt) (json.RawMessage, error) {
	b, err := openBook(raw)
	if err != nil {
		return nil, err
	}
	if name, bye := strings.CutPrefix(r.Action, "bye-"); bye {
		delete(b, name)
		return json.Marshal(b)
	}
	if b[r.Action] == nil {
		b[r.Action] = &pages{Pad: strings.Repeat("x", 300)}
	}
	b[r.Action].Seen = append(b[r.Action].Seen, r.Seq)
	return json.Marshal(b)
}

func cutBook(part, was, now json.RawMessage) (json.RawMessage, error) {
	p, err := openBook(part)
	old, err2 := openBook(was)
	b, err3 := openBook(now)
	if err := errors.Join(err, err2, err3); err != nil {
		return nil, err
	}
	for name := range p {
		p[name] = b[name]
	}
	for name, v := range b {
		if u := old[name]; u == nil || !slices.Equal(u.Seen, v.Seen) {
			p[name] = v
		}
	}
	for name := range old {
		if b[name] == nil {
			p[name] = nil
		}
	}
	return json.Marshal(p)
}

func joinBook(base, part json.RawMessage) (json.RawMessage, error) {
	b, err := openBook(base)
	p, err2 := openBook(part)
	if err := errors.Join(err, err2); err != nil {
		return nil, err
	}
	maps.Copy(b, p)
	maps.DeleteFunc(b, func(_ string, v *pages) bool { return v == nil })
	return json.Marshal(b)
}

// bookChain — цепочка с таким состоянием; всё, что больше inline, — рядом с
// головой, новая основа — после parts байт частей.
func bookChain(t *testing.T, inline, parts int) *Chain {
	t.Helper()
	c := testChain(t, 91, false)
	c.Fold, c.Cut, c.Join, c.Layout = foldBook, cutBook, joinBook, Layout{Inline: inline, Parts: parts}
	return c
}

// want — состояние, каким его дают строки файла квитанций.
func (c *Chain) want(t *testing.T) string {
	t.Helper()
	var raw json.RawMessage
	for _, line := range history(t, c.Path) {
		r, err := ParseReceipt(line)
		if err != nil {
			t.Fatal(err)
		}
		if raw, err = foldBook(raw, r); err != nil {
			t.Fatal(err)
		}
	}
	return string(raw)
}

// same — состояние цепочки — то, что дают её строки: у этого процесса и у
// другого, которому помнить нечего.
func (c *Chain) same(t *testing.T, what string) {
	t.Helper()
	want := c.want(t)
	for _, who := range []string{"this process", "another process"} {
		state, rebuilt, err := c.State()
		if err != nil || rebuilt || string(state) != want {
			t.Fatalf("%s: %s: the state (rebuilt %v, %v)\n%s\nwant\n%s", what, who, rebuilt, err, state, want)
		}
		seenHeads.Forget(c.Head)
	}
}

func size(t *testing.T, path string) int64 {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Size()
}

// ⭐ П. 142: голова с большим состоянием мала — на квитанцию диску достаётся её
// часть, а не всё, — и состояние при этом то же самое у любого процесса.
func TestBigStateLiesBesideTheHead(t *testing.T) {
	c := bookChain(t, 1000, 0)
	const agents = 40
	for i := range agents {
		c.must(t, fmt.Sprintf("agent-%d", i))
	}
	c.same(t, "every agent once")
	bases, of := 0, ""
	var most int64
	for i := range 300 {
		c.must(t, fmt.Sprintf("agent-%d", i%3))
		most = max(most, size(t, c.Head))
		h, _, _, err := readHead(c.Head)
		if err != nil {
			t.Fatal(err)
		}
		if h.StateBase == "" || len(h.State) > 0 {
			t.Fatalf("a state of %d bytes lies in the head", len(c.want(t)))
		}
		if h.StateBase != of {
			bases, of = bases+1, h.StateBase
		}
	}
	whole := int64(len(c.want(t)))
	if most > whole/3 {
		t.Errorf("the head took up to %d bytes, and the whole state is %d", most, whole)
	}
	if bases < 1 || bases > 5 {
		t.Errorf("300 receipts of three agents: the base was written %d times", bases)
	}
	c.same(t, "three agents of forty")
	// Забытых — нет и в части, и в новой основе.
	for i := range agents - 1 {
		c.must(t, fmt.Sprintf("bye-agent-%d", i))
		if i%9 == 0 {
			c.same(t, fmt.Sprintf("without %d agents", i+1))
		}
	}
	c.same(t, "one agent is left")
	if h, _, _, _ := readHead(c.Head); h.StateBase != "" || len(h.State) == 0 {
		t.Errorf("a small state is not in the head: base %q, %d bytes in the head", h.StateBase, len(h.State))
	}
}

// ⭐ Обрыв в любой точке записи — в том числе между новой основой и головой, — и
// сколько угодно раз подряд: состояние — то, что дают строки, у этого процесса и
// у следующего, а собирать заново его не приходится.
func TestBigStateCrash(t *testing.T) {
	for _, parts := range []int{1, 2500, 1 << 20} {
		for _, point := range []string{CrashState, CrashAhead, CrashLine, CrashRewritten} {
			for _, restart := range []bool{false, true} {
				t.Run(fmt.Sprintf("%d/%s/restart %v", parts, point, restart), func(t *testing.T) {
					t.Parallel()
					c := bookChain(t, 500, parts)
					for i := range 6 {
						c.must(t, fmt.Sprintf("agent-%d", i))
					}
					crashed := 0
					for i := range 24 {
						func() {
							defer func() {
								c.Crash = nil
								if p := recover(); p != nil && p != "crash" {
									panic(p)
								} else if p != nil {
									crashed++
								}
							}()
							if i%3 > 0 { // два обрыва подряд, потом целая квитанция
								c.Crash = func(p string) {
									if p == point {
										panic("crash")
									}
								}
							}
							if a := c.must(t, fmt.Sprintf("agent-%d", i%4)); a.Rebuilt {
								t.Fatalf("receipt %d: the state was rebuilt from the file", i)
							}
						}()
						if restart {
							seenHeads.Forget(c.Head)
						}
						if i%3 == 0 {
							c.same(t, fmt.Sprintf("receipt %d", i))
						}
					}
					hashes, repeats, broken := seqs(t, c)
					linear(t, hashes)
					if repeats != 0 || broken != 0 {
						t.Errorf("%d repeats, %d broken", repeats, broken)
					}
					if crashed == 0 && point != CrashRewritten && (point != CrashState || parts == 1) {
						t.Error("no crash")
					}
				})
			}
		}
	}
}

// ⭐ Квитанция не легла (диск полон), а основу под неё уже переписали: голова
// вернулась прежняя, и она называет основу, которой больше нет. Следующая
// квитанция кладёт часть не поверх чужой основы, а пишет свою: иначе после
// запуска состояние пришлось бы собирать по файлу, а он, может быть, повёрнут.
func TestBigStateAfterAFailedWrite(t *testing.T) {
	c := bookChain(t, 500, 1) // новая основа — на каждой квитанции
	for i := range 6 {
		c.must(t, fmt.Sprintf("agent-%d", i))
	}
	c.Layout.Parts = 1 << 20
	c.must(t, "agent-0")
	c.Layout.Parts = 1
	writeFile = func(*os.File, []byte) (int, error) { return 0, errNoSpace }
	_, err := c.Append(Draft{Time: at, Action: "agent-1", Step: "intent"})
	writeFile = (*os.File).Write
	if !errors.Is(err, errNoSpace) {
		t.Fatal(err)
	}
	c.same(t, "after the receipt that did not land")
	c.Layout.Parts = 1 << 20
	for i := range 3 {
		c.must(t, fmt.Sprintf("agent-%d", i))
		c.same(t, "a receipt after it")
	}
}

// Основу стёрли, испортили или подложили чужую. Процесс, который помнит
// состояние, пишет её заново; новый — собирает состояние по файлу квитанций и
// говорит об этом, и дальше всё, как было.
func TestBigStateWithoutItsBase(t *testing.T) {
	for name, spoil := range map[string]func(t *testing.T, path string){
		"no base": func(t *testing.T, path string) { os.Remove(path) },
		"a cut base": func(t *testing.T, path string) {
			if err := os.Truncate(path, size(t, path)/2); err != nil {
				t.Fatal(err)
			}
		},
		"a base of another receipt": func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte(`{"of":"`+strings.Repeat("a", 64)+`","state":{"mallory":{"seen":[1]}}}`), 0o600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := bookChain(t, 500, 1<<20)
			for i := range 8 {
				c.must(t, fmt.Sprintf("agent-%d", i))
			}
			spoil(t, StateFile(c.Head))
			if name != "a cut base" { // начало у обрезанной — на месте
				if a := c.must(t, "agent-1"); a.Rebuilt {
					t.Error("the process that remembers the state rebuilt it")
				}
				c.same(t, "the process went on")
				spoil(t, StateFile(c.Head))
			}
			seenHeads.Forget(c.Head)
			state, rebuilt, err := c.State()
			if err != nil || !rebuilt || string(state) != c.want(t) {
				t.Fatalf("after a restart: rebuilt %v, %v\n%s\nwant\n%s", rebuilt, err, state, c.want(t))
			}
			c.same(t, "after it was rebuilt")
			spoil(t, StateFile(c.Head))
			seenHeads.Forget(c.Head)
			if a := c.must(t, "agent-2"); !a.Rebuilt {
				t.Error("a receipt over a lost base does not say that the state was rebuilt")
			}
			c.same(t, "after a receipt over a lost base")
		})
	}
}

// На месте основы — не файл шлюза: отказ, как и у головы, а не чтение чужого.
func TestBigStateIsAFileOfTheGateway(t *testing.T) {
	c := bookChain(t, 500, 1<<20)
	for i := range 8 {
		c.must(t, fmt.Sprintf("agent-%d", i))
	}
	path := StateFile(c.Head)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	seenHeads.Forget(c.Head)
	if _, _, err := c.State(); err == nil || !strings.Contains(err.Error(), "not a file of the gateway") && !strings.Contains(err.Error(), path) {
		t.Errorf("a directory in place of the state: %v", err)
	}
	if _, err := c.Append(Draft{Time: at, Action: "agent-1", Step: "intent"}); err == nil {
		t.Error("a receipt went on over it")
	}
}

// Голова прежней версии с большим состоянием внутри читается, как есть, и
// следующая квитанция перекладывает его. Прежняя версия, взявшая новую голову,
// полей состояния в ней не находит: состояние — по файлу, — а новая потом берёт
// её голову.
func TestBigStateUpgrade(t *testing.T) {
	c := bookChain(t, 500, 1<<20)
	c.Cut, c.Join = nil, nil // прежняя версия: всё — в голове
	for i := range 8 {
		c.must(t, fmt.Sprintf("agent-%d", i))
	}
	if h, _, _, _ := readHead(c.Head); h.StateBase != "" || len(h.State) < 1000 {
		t.Fatalf("the head of the version before: base %q, %d bytes", h.StateBase, len(h.State))
	}
	c.Cut, c.Join = cutBook, joinBook
	c.same(t, "the head of the version before")
	if a := c.must(t, "agent-1"); a.Rebuilt {
		t.Error("the upgrade rebuilt the state")
	}
	c.same(t, "after the first receipt of the new version")
	h, raw, _, _ := readHead(c.Head)
	if h.StateBase == "" || len(h.State) > 0 {
		t.Fatalf("the state is still in the head: %d bytes", len(h.State))
	}
	// Прежняя версия полей не знает: их нет и в голове, которую она пишет.
	var old map[string]json.RawMessage
	if err := json.Unmarshal(raw, &old); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"state_base", "state_sum", "part_of", "state_part"} {
		delete(old, key)
	}
	data, _ := json.Marshal(old)
	if err := os.WriteFile(c.Head, data, 0o600); err != nil {
		t.Fatal(err)
	}
	c.Cut, c.Join = nil, nil
	if a := c.must(t, "agent-2"); !a.Rebuilt {
		t.Error("the version before does not say that it rebuilt the state")
	}
	c.same(t, "the version before went on")
	c.Cut, c.Join = cutBook, joinBook
	if a := c.must(t, "agent-3"); a.Rebuilt {
		t.Error("the second upgrade rebuilt the state")
	}
	c.same(t, "the second upgrade")
	if !strings.HasPrefix(filepath.Base(StateFile(c.Head)), filepath.Base(c.Head)) {
		t.Errorf("the state lies in %s", StateFile(c.Head))
	}
}

// Цепочку продолжил шлюз без состояния (esreceipt sign с тем же ключом): и
// основа, и часть отстали, и это видно — состояние собирается заново.
func TestBigStateBehindItsChain(t *testing.T) {
	c := bookChain(t, 500, 1<<20)
	for i := range 8 {
		c.must(t, fmt.Sprintf("agent-%d", i))
	}
	plain := *c
	plain.Fold, plain.Cut, plain.Join = nil, nil, nil
	plain.must(t, "agent-1")
	for _, next := range []func(){
		func() {
			if state, rebuilt, err := c.State(); err != nil || !rebuilt || string(state) != c.want(t) {
				t.Errorf("rebuilt %v, %v: %s\nwant %s", rebuilt, err, state, c.want(t))
			}
		},
		func() {
			plain.must(t, "agent-2")
			if a := c.must(t, "agent-3"); !a.Rebuilt {
				t.Error("a receipt went on over a state that is behind its chain")
			}
		},
	} {
		next()
		c.same(t, "after it")
	}
}

// Состояние читают без замка, пока его пишут и меняют под ним основу: каждое
// прочитанное — целое состояние одной из квитанций, и номера в нём идут подряд.
func TestBigStateIsReadWhileItIsWritten(t *testing.T) {
	c := bookChain(t, 200, 700)
	for i := range 6 {
		c.must(t, fmt.Sprintf("agent-%d", i))
	}
	stop := make(chan struct{})
	var readers sync.WaitGroup
	for n := range 3 {
		d := *c
		readers.Go(func() {
			last := 0
			for {
				select {
				case <-stop:
					return
				default:
				}
				if n == 0 {
					seenHeads.Forget(d.Head) // как другой процесс
				}
				raw, rebuilt, err := d.State()
				if err != nil || rebuilt {
					t.Errorf("rebuilt %v, %v", rebuilt, err)
					return
				}
				b, err := openBook(raw)
				if err != nil {
					t.Error(err)
					return
				}
				var all []uint64
				for _, p := range b {
					all = append(all, p.Seen...)
				}
				slices.Sort(all)
				for i, seq := range all {
					if seq != uint64(i+1) {
						t.Errorf("the state holds %v", all)
						return
					}
				}
				if len(all) < last {
					t.Errorf("the state went back from %d receipts to %d", last, len(all))
				}
				last = len(all)
			}
		})
	}
	var writers sync.WaitGroup
	for w := range 3 {
		d := *c
		writers.Go(func() {
			for i := range 60 {
				if _, err := d.Append(Draft{Time: time.Now(), Action: fmt.Sprintf("agent-%d", (i+w)%6), Step: "intent"}); err != nil {
					t.Error(err)
				}
			}
		})
	}
	writers.Wait()
	close(stop)
	readers.Wait()
	c.same(t, "after all of it")
}

// Временный файл головы или состояния, который оставил убитый посреди записи
// процесс, убирает следующий, кто взял замок цепочки. Чужое рядом с ключом
// остаётся: пробный файл проверки при запуске (его пишут без замка), файлы
// другой цепочки и то, что назвали похоже люди.
func TestStateLeftoversOfAKill(t *testing.T) {
	c := bookChain(t, 1000, 0)
	dir, base := filepath.Dir(c.Head), filepath.Base(c.Head)
	left := []string{"." + base + ".2242138426", "." + base + ".state.77"}
	kept := []string{"." + base + ".check-5", "." + base + ".", "." + base + ".12a", "." + base + ".old.7", "." + base + "2.5", ".other.head.9", base + ".5"}
	for _, n := range slices.Concat(left, kept) {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	folder := "." + base + ".9"
	if err := os.Mkdir(filepath.Join(dir, folder), 0o700); err != nil {
		t.Fatal(err)
	}
	c.must(t, "agent")
	has := func(n string) bool { _, err := os.Lstat(filepath.Join(dir, n)); return err == nil }
	for _, n := range left {
		if has(n) {
			t.Errorf("%s, left by a killed process, is still there", n)
		}
	}
	for _, n := range append(kept, folder, base) {
		if !has(n) {
			t.Errorf("%s was removed", n)
		}
	}
}
