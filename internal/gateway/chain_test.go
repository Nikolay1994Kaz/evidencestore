//go:build unix || windows

package gateway

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// foldActions — состояние для тестов: номера действий квитанций по порядку
// (Chain.Fold).
func foldActions(state json.RawMessage, r Receipt) (json.RawMessage, error) {
	var seen []string
	if len(state) > 0 {
		if err := json.Unmarshal(state, &seen); err != nil {
			return nil, err
		}
	}
	return json.Marshal(append(seen, r.Action))
}

// testChain — цепочка шлюза esmcp в своём каталоге, голова — рядом с ключом
// в другом; stateful — с состоянием (foldActions).
func testChain(t *testing.T, seed byte, stateful bool) *Chain {
	t.Helper()
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	c := &Chain{Path: path, Head: DefaultHead(filepath.Join(t.TempDir(), "gw.key"), path, "esmcp"), Key: receiptKey(t, seed), Name: "esmcp"}
	if stateful {
		c.Fold = foldActions
	}
	return c
}

func (c *Chain) must(t *testing.T, action string) Appended {
	t.Helper()
	a, err := c.Append(Draft{Time: at, Action: action, Step: "intent"})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// crash — Append, оборванный падением шлюза в миг, когда зовётся hook
// (beforeWrite — до строки, syncFile — после неё, до подтверждения): строки и
// голова остаются, какими их застало, замки отпущены (как у убитого
// процесса).
func (c *Chain) crash(t *testing.T, action string, before bool) {
	t.Helper()
	if before {
		beforeWrite = func(string) { panic("crash") }
	} else {
		syncFile = func(*os.File) error { panic("crash") }
	}
	defer func() {
		beforeWrite, syncFile = nil, (*os.File).Sync
		if recover() == nil {
			t.Fatal("Append did not stop at the crash")
		}
	}()
	c.Append(Draft{Time: at, Action: action, Step: "intent"})
}

// rotations — три вида поворота файла квитанций: переименование (logrotate,
// mv), копия с обрезкой (copytruncate) и сжатие с удалением (gzip). У копии
// с обрезкой — ещё случай, когда до следующей квитанции другой писатель
// дописал в обрезанный файл больше, чем в нём было: файл тот же (номер тот
// же) и не короче места квитанции из головы, и прежний его узнаётся только по
// хвосту перед этим местом.
var rotations = map[string]func(t *testing.T, path string){
	"mv": func(t *testing.T, path string) {
		if err := os.Rename(path, path+".1"); err != nil {
			t.Fatal(err)
		}
	},
	"copytruncate": func(t *testing.T, path string) { copyTruncate(t, path) },
	"copytruncate, grown": func(t *testing.T, path string) {
		n := copyTruncate(t, path)
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.Write(bytes.Repeat([]byte(anotherWriter), n/len(anotherWriter)+2)); err != nil {
			t.Fatal(err)
		}
	},
	"gzip": func(t *testing.T, path string) {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var z bytes.Buffer
		w := gzip.NewWriter(&z)
		w.Write(data)
		w.Close()
		if err := os.WriteFile(path+".1.gz", z.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	},
}

// copyTruncate — копия файла path рядом (.1) и обрезка его до нуля; отдаёт,
// сколько в нём было.
func copyTruncate(t *testing.T, path string) int {
	data, err := os.ReadFile(path)
	if err == nil {
		err = os.WriteFile(path+".1", data, 0o600)
	}
	if err == nil {
		err = os.Truncate(path, 0)
	}
	if err != nil {
		t.Fatal(err)
	}
	return len(data)
}

// anotherWriter — строка писателя, который квитанций не пишет (история её
// не берёт).
const anotherWriter = `{"note":"another writer"}` + "\n"

// history — строки всех файлов цепочки по порядку: повёрнутый (сжатый —
// распакованный), потом текущий.
func history(t *testing.T, path string) [][]byte {
	t.Helper()
	var out [][]byte
	add := func(data []byte) {
		for _, l := range bytes.Split(data, []byte("\n")) {
			if len(l) > 0 && string(l)+"\n" != anotherWriter {
				out = append(out, l)
			}
		}
	}
	if data, err := os.ReadFile(path + ".1"); err == nil {
		add(data)
	}
	if f, err := os.Open(path + ".1.gz"); err == nil {
		z, err := gzip.NewReader(f)
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		b.ReadFrom(z)
		f.Close()
		add(b.Bytes())
	}
	if data, err := os.ReadFile(path); err == nil {
		add(data)
	}
	return out
}

// seqs — что видит хранилище по всей истории: хэши квитанций каждого seq
// (повтор — тот же хэш ещё раз) и сколько строк не чистые.
func seqs(t *testing.T, c *Chain) (hashes map[uint64][]string, repeats, broken int) {
	t.Helper()
	tr := NewReceiptTracker(keySet(t, c.Key))
	hashes = map[uint64][]string{}
	for _, l := range history(t, c.Path) {
		v := tr.Check(l, noTime)
		switch {
		case v.Link == LinkStale:
			repeats++
		case !v.Clean():
			broken++
		}
		hashes[v.Seq] = append(hashes[v.Seq], v.Hash)
	}
	return hashes, repeats, broken
}

// linear — у каждого seq один хэш (повтор той же строки — не развилка).
func linear(t *testing.T, hashes map[uint64][]string) {
	t.Helper()
	for seq, hs := range hashes {
		if slices.ContainsFunc(hs, func(h string) bool { return h != hs[0] }) {
			t.Fatalf("seq %d has two receipts: the chain forked", seq)
		}
	}
}

// Писатель версии без замка цепочки (сеанс esmcp, который не перезапустили
// при обновлении) берёт только замок файла квитанций: новая запись ждёт и
// его — иначе их строки ложились бы вперемешку, а номер у обоих был бы один.
func TestChainWaitsForTheFileLockOfAnOlderWriter(t *testing.T) {
	for _, stateful := range []bool{false, true} {
		c := testChain(t, 85, stateful)
		c.must(t, "a-1")
		older, err := OpenReceipts(c.Path, os.O_RDWR|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := lockFile(older); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := c.Append(Draft{Time: at, Action: "a-2", Step: "intent"})
			done <- err
		}()
		select {
		case err := <-done:
			older.Close()
			t.Fatalf("stateful %v: the receipt was written while an older writer held the file (%v)", stateful, err)
		case <-time.After(300 * time.Millisecond):
		}
		older.Close() // замок файла отпускается с ним
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("stateful %v: %v", stateful, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("stateful %v: the receipt still waits after the older writer let the file go", stateful)
		}
		hashes, repeats, broken := seqs(t, c)
		linear(t, hashes)
		if len(hashes) != 2 || repeats != 0 || broken != 0 {
			t.Fatalf("stateful %v: %d seqs, %d repeats, %d broken", stateful, len(hashes), repeats, broken)
		}
	}
}

// ⭐ P-672: писатель, ждавший замка, пока файл квитанций повернули, пишет
// уже в новый, и номер у него следующий. Замок цепочки — рядом с головой, а
// не на файле квитанций: прежде писатель на старом файле и писатель на новом
// подписывали один seq. Поворот и второй писатель — в двух местах первого:
// когда он прочёл голову (afterBegin) и когда голова до строки уже записана
// (beforeWrite).
func TestChainLockHoldsAcrossARotation(t *testing.T) {
	for _, hook := range []*func(string){&afterBegin, &beforeWrite} {
		c := testChain(t, 81, false)
		c.must(t, "a-1")
		done := make(chan Appended, 1)
		*hook = func(p string) {
			*hook = nil
			if err := os.Rename(p, p+".1"); err != nil {
				t.Error(err)
			}
			go func() {
				a, err := c.Append(Draft{Time: at, Action: "a-3", Step: "intent"})
				if err != nil {
					t.Error(err)
				}
				done <- a
			}()
			time.Sleep(50 * time.Millisecond) // второй писатель ждёт замка цепочки
		}
		a2 := c.must(t, "a-2")
		a3 := <-done
		if a2.Receipt.Seq != 2 || a3.Receipt.Seq != 3 || a3.Receipt.Prev != a2.Receipt.Hash {
			t.Fatalf("seq %d, then seq %d after %s", a2.Receipt.Seq, a3.Receipt.Seq, a3.Receipt.Prev)
		}
		hashes, repeats, broken := seqs(t, c)
		linear(t, hashes)
		if len(hashes) != 3 || repeats != 0 || broken != 0 {
			t.Fatalf("%d seqs, %d repeats, %d broken", len(hashes), repeats, broken)
		}
	}
}

// ⭐ P-671: шлюз упал между головой и строкой (до строки или после неё, до
// подтверждения), и файл, может быть, повернули до следующей квитанции. Номер
// не повторяется никогда: голова до строки называет квитанцию, которая
// ложилась. Шлюз с состоянием дописывает её, если в файле её нет, — копия
// получается только тогда, когда строка легла, а файл повернули (повтор, не
// развилка). Без состояния номер не легшей строки берёт следующая, а за
// поворотом цепочка идёт от неё (не легла — разрыв).
func TestChainCrashBetweenHeadAndReceipt(t *testing.T) {
	for _, stateful := range []bool{false, true} {
		for _, before := range []bool{true, false} {
			for _, rot := range []string{"", "mv", "copytruncate", "copytruncate, grown", "gzip"} {
				name := map[bool]string{false: "stateless", true: "stateful"}[stateful] + "/" +
					map[bool]string{true: "before the line", false: "after the line"}[before] + "/" + rot
				t.Run(name, func(t *testing.T) {
					c := testChain(t, 82, stateful)
					c.must(t, "a-1")
					c.crash(t, "a-2", before)
					if rot != "" {
						rotations[rot](t, c.Path)
					}
					a := c.must(t, "a-3")
					hashes, repeats, broken := seqs(t, c)
					linear(t, hashes)
					landed := !before // строка a-2 легла до падения
					switch {
					case stateful && (rot == "" && !landed || rot != ""):
						// Дописана: в файле её не нашли (или файл повернут).
						if a.Rewritten == nil || a.Rewritten.Seq != 2 || a.MaybeCopy != (rot != "") || a.Receipt.Seq != 3 {
							t.Fatalf("rewritten %+v, maybe a copy %v, seq %d", a.Rewritten, a.MaybeCopy, a.Receipt.Seq)
						}
						if want := map[bool]int{true: 1, false: 0}[landed]; repeats != want {
							t.Fatalf("%d repeats, want %d", repeats, want)
						}
					case rot == "" && landed:
						if a.Rewritten != nil || a.Dropped != 0 || a.Unsure != 0 || a.Receipt.Seq != 3 {
							t.Fatalf("the receipt that landed: %+v", a)
						}
					case !stateful && rot == "":
						// Не легла: её номер — у следующей.
						if a.Dropped != 2 || a.Receipt.Seq != 2 {
							t.Fatalf("dropped %d, seq %d", a.Dropped, a.Receipt.Seq)
						}
					default: // без состояния, файл повёрнут: цепочка идёт от неё
						if a.Unsure != 2 || a.Receipt.Seq != 3 {
							t.Fatalf("unsure %d, seq %d", a.Unsure, a.Receipt.Seq)
						}
						if _, ok := hashes[2]; ok != landed {
							t.Fatalf("seq 2 in the history: %v, landed %v", ok, landed)
						}
					}
					if broken != 0 && !(!stateful && rot != "" && !landed) {
						t.Fatalf("%d broken lines", broken)
					}
					if stateful {
						state, rebuilt, err := c.State()
						var seen []string
						json.Unmarshal(state, &seen)
						if err != nil || rebuilt || !slices.Equal(seen, []string{"a-1", "a-2", "a-3"}) {
							t.Fatalf("state %v (rebuilt %v, %v)", seen, rebuilt, err)
						}
					}
				})
			}
		}
	}
}

// Квитанция не легла, и Append сказал об этом звавшему: голова снова
// прежняя, и следующий Append её не дописывает (у шлюза моделей она ждёт в
// его памяти и легла бы дважды).
func TestChainWriteFailurePutsTheHeadBack(t *testing.T) {
	for _, stateful := range []bool{false, true} {
		c := testChain(t, 83, stateful)
		c.must(t, "a-1")
		writeFile = func(*os.File, []byte) (int, error) { return 0, errNoSpace }
		a, err := c.Append(Draft{Time: at, Action: "a-2", Step: "intent"})
		writeFile = (*os.File).Write
		if !errors.Is(err, errNoSpace) || a.Line != nil {
			t.Fatalf("stateful %v: line %q, %v", stateful, a.Line, err)
		}
		if h, _, ok, err := readHead(c.Head); err != nil || !ok || h.Next != nil || h.Seq != 1 {
			t.Fatalf("stateful %v: head %+v", stateful, h)
		}
		next := c.must(t, "a-3")
		if next.Rewritten != nil || next.Dropped != 0 || next.Receipt.Seq != 2 {
			t.Fatalf("stateful %v: %+v", stateful, next)
		}
		if stateful {
			state, _, _ := c.State()
			var seen []string
			json.Unmarshal(state, &seen)
			if !slices.Equal(seen, []string{"a-1", "a-3"}) {
				t.Fatalf("state %v", seen)
			}
		}
	}
}

// Голова называет квитанцию до строки (шлюз упал между ними): State сначала
// дописывает её строку, потом отдаёт состояние. Иначе читающий состояние
// (выяснение исходов, CutOff) опережал бы файл: действие открыто, а его
// намерения нет ни в одном файле, и до следующей квитанции его не увидит
// сборщик.
func TestChainStateWritesTheLineItNames(t *testing.T) {
	c := testChain(t, 85, true)
	c.must(t, "a-1")
	c.crash(t, "a-2", true)
	if n := len(history(t, c.Path)); n != 1 {
		t.Fatalf("%d lines after the crash, want 1", n)
	}
	state, rebuilt, err := c.State()
	var seen []string
	json.Unmarshal(state, &seen)
	if err != nil || rebuilt || !slices.Equal(seen, []string{"a-1", "a-2"}) {
		t.Fatalf("state %v (rebuilt %v, %v)", seen, rebuilt, err)
	}
	if hashes, repeats, broken := seqs(t, c); len(hashes) != 2 || len(hashes[2]) != 1 || repeats != 0 || broken != 0 {
		t.Fatalf("the history: %v, %d repeats, %d broken", hashes, repeats, broken)
	}
	h, _, _, err := readHead(c.Head)
	if err != nil || h.Next != nil || h.Seq != 2 {
		t.Fatalf("head %+v (%v)", h, err)
	}
	if a := c.must(t, "a-3"); a.Receipt.Seq != 3 || a.Rewritten != nil {
		t.Fatalf("after State: %+v", a)
	}
}

// Паника посреди begin — здесь, пока дописывается строка, которую голова
// называет, — не оставляет замок цепочки взятым. Прежде следующий Append того
// же процесса ждал его вечно: у esgate обработчик запроса перехватывает
// панику, и шлюз встал бы на всех квитанциях (нашла симуляция mcpcore).
func TestChainPanicInBeginReleasesTheLock(t *testing.T) {
	c := testChain(t, 86, true)
	c.must(t, "a-1")
	c.crash(t, "a-2", true) // голова называет a-2, строки нет
	c.Crash = func(p string) {
		if p == CrashRewritten {
			panic("crash")
		}
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("Append did not stop at the crash")
			}
		}()
		c.Append(Draft{Time: at, Action: "a-3", Step: "intent"})
	}()
	c.Crash = nil
	done := make(chan error, 1)
	go func() {
		a, err := c.Append(Draft{Time: at, Action: "a-4", Step: "intent"})
		if err == nil && a.Receipt.Seq != 3 {
			err = fmt.Errorf("seq %d, want 3", a.Receipt.Seq)
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the lock of the chain is still held after the panic")
	}
	if hashes, repeats, broken := seqs(t, c); len(hashes) != 3 || repeats != 0 || broken != 0 {
		t.Fatalf("the history: %v, %d repeats, %d broken", hashes, repeats, broken)
	}
}

// Ключ файла (fileKey) идёт за файлом, а не за именем: тот же после
// переименования, другой у нового файла на прежнем месте. По нему голова
// узнаёт, тот ли это файл, куда ложилась квитанция (Next.File).
func TestFileKeyFollowsTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	if err := os.WriteFile(path, []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	key := func(p string) string {
		t.Helper()
		f, err := OpenReceipts(p, os.O_RDONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		return fileKey(f)
	}
	first := key(path)
	if first == "" {
		t.Fatal("no file key")
	}
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := key(path + ".1"); got != first {
		t.Fatalf("renamed file: %s, want %s", got, first)
	}
	if got := key(path); got == first || got == "" {
		t.Fatalf("new file at the old path: %s (old %s)", got, first)
	}
}

// Голова — без записи до квитанции (её писала версия до 08.12) или пропала:
// цепочка идёт от неё (или по файлу), состояние собирается заново по своим
// квитанциям файла (Rebuilt), и дальше — по голове.
func TestChainStateIsRebuilt(t *testing.T) {
	c := testChain(t, 84, true)
	for _, id := range []string{"a-1", "a-2", "a-3"} {
		if a := c.must(t, id); a.Rebuilt {
			t.Fatalf("%s: rebuilt on a fresh chain", id)
		}
	}
	check := func(want []string, rebuilt bool) {
		t.Helper()
		state, got, err := c.State()
		var seen []string
		json.Unmarshal(state, &seen)
		if err != nil || got != rebuilt || !slices.Equal(seen, want) {
			t.Fatalf("state %v (rebuilt %v, %v), want %v (rebuilt %v)", seen, got, err, want, rebuilt)
		}
	}
	check([]string{"a-1", "a-2", "a-3"}, false)

	// Голова версии без состояния: та же цепочка, состояния нет.
	h, _, _, err := readHead(c.Head)
	if err != nil {
		t.Fatal(err)
	}
	old, _ := json.Marshal(map[string]any{"receipts": h.Receipts, "gateway": h.Gateway, "key": h.Key, "seq": h.Seq, "hash": h.Hash, "end": h.End})
	if err := os.WriteFile(c.Head, old, 0o600); err != nil {
		t.Fatal(err)
	}
	check([]string{"a-1", "a-2", "a-3"}, true)
	check([]string{"a-1", "a-2", "a-3"}, false)

	// Головы нет: цепочка — по файлу, состояние — тоже.
	if err := os.Remove(c.Head); err != nil {
		t.Fatal(err)
	}
	if a := c.must(t, "a-4"); !a.Rebuilt || a.Receipt.Seq != 4 {
		t.Fatalf("without the head: rebuilt %v, seq %d", a.Rebuilt, a.Receipt.Seq)
	}
	check([]string{"a-1", "a-2", "a-3", "a-4"}, false)

	// Копия прежней строки и чужая строка в файле в состояние не идут.
	lines := history(t, c.Path)
	f, err := os.OpenFile(c.Path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Write(append(append([]byte{}, lines[1]...), '\n'))
	f.Write([]byte(`{"gateway":"esmcp","seq":9}` + "\n"))
	f.Close()
	if err := os.Remove(c.Head); err != nil {
		t.Fatal(err)
	}
	check([]string{"a-1", "a-2", "a-3", "a-4"}, true)
}
