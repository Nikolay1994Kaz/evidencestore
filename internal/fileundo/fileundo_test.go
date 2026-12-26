package fileundo

import (
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"maps"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// bench — папка проекта, домашняя папка над ней и хранилище.
type bench struct {
	t    *testing.T
	home string
	dir  string // проект
	s    *Store
	n    int
	at   time.Time
}

func newBench(t *testing.T, limits Limits) *bench {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir()) // /tmp на macOS — ссылка
	if err != nil {
		t.Fatal(err)
	}
	b := &bench{t: t, home: home, dir: filepath.Join(home, "shop")}
	if err := os.Mkdir(b.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	b.s = Open(filepath.Join(home, ".store"), home, limits)
	return b
}

// clock ставит хранилищу часы теста: at идёт вперёд на минуту с каждым вопросом.
func (b *bench) clock() {
	b.at = time.Now()
	b.s.now = func() time.Time { return b.at }
}

func (b *bench) write(name, text string) {
	b.t.Helper()
	p := filepath.Join(b.dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		b.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		b.t.Fatal(err)
	}
}

func (b *bench) read(name string) string {
	raw, err := os.ReadFile(filepath.Join(b.dir, filepath.FromSlash(name)))
	if err != nil {
		return "<" + strings.TrimSpace(err.Error()[strings.LastIndex(err.Error(), ":")+1:]) + ">"
	}
	return string(raw)
}

// call — вызов инструмента: Before, само дело do и After.
func (b *bench) call(c Call, do func()) *Change {
	b.t.Helper()
	if c.ID == "" {
		b.n++
		c.ID = fmt.Sprintf("call-%d", b.n)
	}
	if c.Cwd == "" {
		c.Cwd = b.dir
	}
	if err := b.s.Before(c); err != nil {
		b.t.Fatalf("before %s: %v", c.Command, err)
	}
	do()
	ch, err := b.s.After(c.ID)
	if err != nil {
		b.t.Fatalf("after %s: %v", c.Command, err)
	}
	return ch
}

// sh — команда оболочки в папке проекта, как её выполнит агент.
func (b *bench) sh(command string) *Change {
	b.t.Helper()
	return b.call(Call{Client: "claude-code", Session: "s", Turn: "t", Tool: "Bash", Command: command}, func() { b.run(command) })
}

func (b *bench) run(command string) {
	b.t.Helper()
	if runtime.GOOS == "windows" {
		b.t.Skip("a POSIX shell is needed")
	}
	cmd := exec.Command("sh", "-c", command)
	cmd.Dir = b.dir
	cmd.Env = append(os.Environ(), "HOME="+b.home, "GIT_CONFIG_NOSYSTEM=1", "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@a", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@a")
	if out, err := cmd.CombinedOutput(); err != nil {
		b.t.Fatalf("%s: %v\n%s", command, err, out)
	}
}

// back откатывает изменение n и называет, что сделано: «back a.txt; left b.txt».
func (b *bench) back(n int, o Options) string {
	b.t.Helper()
	steps, _, err := b.s.Apply(n, o)
	if err != nil {
		b.t.Fatalf("undo %d: %v", n, err)
	}
	return did(steps)
}

func did(steps []Step) string {
	var out []string
	for _, st := range steps {
		s := st.Do + " " + st.Path
		if st.Why != "" {
			s += " (" + st.Why + ")"
		}
		out = append(out, s)
	}
	return strings.Join(out, "; ")
}

// told — изменение словами: «deleted a.txt; modified b.txt».
func told(c *Change) string {
	if c == nil {
		return "nothing"
	}
	var out []string
	for _, g := range c.Groups {
		for _, f := range g.Files {
			out = append(out, f.Op+" "+f.Path)
		}
	}
	return strings.Join(out, "; ")
}

// tree — всё, что лежит в папке: вид, права, время (у файлов), содержимое.
func tree(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		switch {
		case rel == ".":
		case fi.IsDir():
			fmt.Fprintf(&b, "%q dir %v\n", rel, fi.Mode().Perm())
		case fi.Mode()&fs.ModeSymlink != 0:
			target, _ := os.Readlink(p)
			fmt.Fprintf(&b, "%q link %q\n", rel, target)
		default:
			raw, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			fmt.Fprintf(&b, "%q file %v %d %q\n", rel, fi.Mode().Perm(), fi.ModTime().UnixNano(), raw)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// ⭐ Стёртое через rm возвращается, хотя агент этих файлов не правил: с
// содержимым, правами, временем, ссылками и пустыми папками. Откат — тоже
// изменение: он возвращается, и им же вернётся снова.
func TestUndoARemovedFolder(t *testing.T) {
	b := newBench(t, Limits{})
	b.write("reports/2025.csv", "год;сумма\n")
	b.write("reports/old/2024.csv", "")
	b.write("keep.txt", "остаётся")
	b.run("mkdir reports/empty && chmod 700 reports/empty && chmod 600 reports/2025.csv && ln -s 2025.csv reports/last.csv && ln -s /no/such reports/broken")
	before := tree(t, b.dir)
	c := b.sh("rm -rf reports")
	if d, m, n, g := c.Counts(); d != 4 || m+n+g != 0 || c.N != 1 || c.Command != "rm -rf reports" || c.Client != "claude-code" || c.Unfinished || c.Outside {
		t.Fatalf("the change: %+v, %s", c, told(c))
	}
	if _, err := os.Lstat(filepath.Join(b.dir, "reports")); err == nil {
		t.Fatal("the folder is still there")
	}
	without := tree(t, b.dir)
	b.back(1, Options{})
	if after := tree(t, b.dir); after != before {
		t.Fatalf("after the undo:\n%s\nwant\n%s", after, before)
	}
	list, err := b.s.Changes(0)
	if err != nil || len(list) != 2 || list[0].N != 2 || list[0].Undoes != 1 {
		t.Fatalf("the undo is not on the list: %v %+v", err, list)
	}
	b.back(2, Options{})
	if after := tree(t, b.dir); after != without {
		t.Fatalf("after the undo of the undo:\n%s\nwant\n%s", after, without)
	}
	b.back(3, Options{})
	if after := tree(t, b.dir); after != before {
		t.Fatalf("after the third undo:\n%s\nwant\n%s", after, before)
	}
}

// chaos меняет папку проекта как попало: правка, удаление, новый файл, файл
// вместо папки, папка вместо файла, права, ссылка, переименование.
type chaos struct {
	b      *bench
	r      *rand.Rand
	seed   uint64
	names  []string
	rounds int
	small  bool // папка не помещается в пределы
}

func newChaos(t *testing.T, limits Limits) *chaos {
	x := &chaos{b: newBench(t, limits), seed: uint64(time.Now().UnixNano()), rounds: 500,
		names: []string{"a", "b.txt", "d", "d/e", "d/f.go", "d/g/h", "имя с пробелом", "d/новая\tпапка/x", "z\nz"}}
	x.r = rand.New(rand.NewPCG(x.seed, 1))
	if runtime.GOOS == "windows" {
		x.names = x.names[:7]
	}
	if testing.Short() || runtime.GOOS == "windows" {
		x.rounds = 50
	}
	return x
}

func (x *chaos) path() string {
	return filepath.Join(x.b.dir, filepath.FromSlash(x.names[x.r.IntN(len(x.names))]))
}

func (x *chaos) do(n int) {
	for range n {
		p := x.path()
		switch x.r.IntN(7) {
		case 0, 1:
			_ = os.MkdirAll(filepath.Dir(p), 0o755)
			_ = os.WriteFile(p, fmt.Appendf(nil, "%d", x.r.IntN(5)), 0o644)
		case 2:
			_ = os.RemoveAll(p)
		case 3:
			_ = os.MkdirAll(p, 0o755)
		case 4:
			modes := []fs.FileMode{0o600, 0o644, 0o755}
			if fi, err := os.Lstat(p); err != nil || fi.Mode()&fs.ModeSymlink != 0 {
				continue // права ссылки — права того, на что она смотрит
			} else if fi.IsDir() {
				modes = []fs.FileMode{0o700, 0o750, 0o755}
			}
			_ = os.Chmod(p, modes[x.r.IntN(3)])
		case 5:
			_ = os.Remove(p)
			_ = os.Symlink([]string{"a", "нет", "d"}[x.r.IntN(3)], p)
		case 6:
			_ = os.Rename(p, x.path())
		}
	}
}

// ⭐ Что бы ни сделала команда, откат с Created возвращает папку байт в байт, а
// откат отката — то, что она сделала. Сотни случайных команд подряд, каждая —
// над тем, что осталось от прежних. Удалений, правок и новых файлов должно
// набраться не меньше least: пятидесяти раундов (Windows, -short) случаю
// хватало не всегда, и верный откат падал в двух прогонах из ста (P-1063).
// Мало — раунды идут дальше, до десятикратного числа.
func TestUndoIsExact(t *testing.T) {
	x := newChaos(t, Limits{})
	b, ops, least := x.b, map[string]int{}, x.rounds/4
	few := func() bool { return min(ops[Deleted], ops[Modified], ops[Created]) < least }
	for i := 0; i < x.rounds || few() && i < 10*x.rounds; i++ {
		before := tree(t, b.dir)
		c := b.call(Call{Client: "codex", Session: "s", Turn: "t", Tool: "Bash", Command: "./do"}, func() { x.do(1 + x.r.IntN(6)) })
		if c == nil {
			if now := tree(t, b.dir); stable(now) != stable(before) {
				t.Fatalf("seed %d, round %d: a change was not seen:\n%s\nwas\n%s", x.seed, i, now, before)
			}
			continue
		}
		for _, g := range c.Groups {
			for _, f := range g.Files {
				ops[f.Op]++
			}
		}
		done := tree(t, b.dir)
		said := b.back(c.N, Options{Created: true})
		if after := tree(t, b.dir); stable(after) != stable(before) {
			t.Fatalf("seed %d, round %d: %s\nundo: %s\nafter it:\n%s\nwant\n%s", x.seed, i, told(c), said, after, before)
		}
		said = b.back(c.N+1, Options{})
		if after := tree(t, b.dir); stable(after) != stable(done) {
			t.Fatalf("seed %d, round %d: %s\nundo of the undo: %s\nafter it:\n%s\nwant\n%s", x.seed, i, told(c), said, after, done)
		}
	}
	if few() {
		t.Errorf("the commands do too little: %v", ops)
	}
}

// ⭐ Между командой и откатом папку менял человек — тоже как попало. Обычный
// откат его правок не трогает, ни один на полпути не ломается, а откат отката
// возвращает всё, как было до него. То же — когда папка то и дело перерастает
// пределы, и что с ней сделали, видно не всё.
func TestUndoAmongTheWorkOfOthers(t *testing.T) {
	done := amongOthers(t, newChaos(t, Limits{}), 500)
	if testing.Short() || runtime.GOOS == "windows" {
		return
	}
	for do, least := range map[string]int{Back: 250, Remove: 50, Left: 50, Moved: 5, Same: 2} {
		if done[do] < least {
			t.Errorf("too little of %q: %v", do, done)
		}
	}
	x := newChaos(t, Limits{Files: 6})
	x.small = true
	if done := amongOthers(t, x, 300); done[Back] < 30 {
		t.Errorf("too little over the limits: %v", done)
	}
}

func amongOthers(t *testing.T, x *chaos, rounds int) map[string]int {
	t.Helper()
	b, done := x.b, map[string]int{}
	files := func(tree string) map[string]string {
		out := map[string]string{}
		for l := range strings.Lines(stable(tree)) {
			name, err := strconv.QuotedPrefix(l)
			if err != nil {
				t.Fatal(err)
			}
			out[name] = l[len(name):]
		}
		return out
	}
	for i := range min(x.rounds, rounds) {
		if x.small { // пробовать папку снова, а не через сутки, и с места, где она мала
			if err := os.RemoveAll(filepath.Join(b.home, ".store", "roots")); err != nil {
				t.Fatal(err)
			}
			for _, name := range x.names {
				if top, _, _ := strings.Cut(name, "/"); strings.Count(tree(t, b.dir), "\n") > 5 {
					_ = os.RemoveAll(filepath.Join(b.dir, top))
				}
			}
		}
		was := files(tree(t, b.dir))
		c := b.call(Call{Client: "codex", Session: "s", Turn: "t", Tool: "Bash", Command: "./do"}, func() { x.do(1 + x.r.IntN(6)) })
		left := files(tree(t, b.dir))
		x.do(x.r.IntN(4))
		if c == nil {
			continue
		}
		o := Options{Created: x.r.IntN(2) == 0, Force: x.r.IntN(4) == 0}
		before := tree(t, b.dir)
		steps, undo, err := b.s.Apply(c.N, o)
		after := tree(t, b.dir)
		fail := func(format string, a ...any) {
			t.Helper()
			t.Fatalf("seed %d, round %d: %s\n%+v: %s\nbefore the undo:\n%s\nafter it:\n%s\n%s", x.seed, i, told(c), o, did(steps), before, after, fmt.Sprintf(format, a...))
		}
		if err != nil {
			fail("%v", err)
		}
		for _, st := range steps {
			if done[st.Do]++; st.Do == Failed || st.Do == NoCopy {
				fail("%s", st.Path)
			}
		}
		now, then := files(before), files(after)
		for name := range maps.Collect(joined(now, then)) {
			switch {
			case then[name] == now[name]:
			case now[name] == "" && strings.HasPrefix(then[name], " dir "): // заведена для того, что вернулось в неё
			case then[name] != was[name] && was[name] != "" || then[name] == "" && !o.Created:
				fail("%s: neither as it was nor as it is", name)
			case !o.Force && now[name] != "" && now[name] != left[name]:
				fail("%s: the work of others", name)
			}
		}
		if undo == nil {
			if before != after {
				fail("it says that nothing is changed")
			}
			continue
		}
		said := b.back(undo.N, Options{})
		if again := tree(t, b.dir); stable(again) != stable(before) {
			fail("undo of the undo: %s\n%s", said, again)
		}
	}
	return done
}

func joined(a, b map[string]string) iter.Seq2[string, string] {
	return func(yield func(string, string) bool) {
		for _, m := range []map[string]string{a, b} {
			for k, v := range m {
				if !yield(k, v) {
					return
				}
			}
		}
	}
}

// stable — дерево без времени файлов: у файла, созданного заново с тем же
// содержимым, оно другое, и это не изменение.
func stable(tree string) string {
	lines := strings.Split(tree, "\n")
	for i, l := range lines {
		if f := strings.SplitN(l, " file ", 2); len(f) == 2 {
			w := strings.SplitN(f[1], " ", 3)
			lines[i] = f[0] + " file " + w[0] + " " + w[2]
		}
	}
	return strings.Join(lines, "\n")
}

// ⭐ Файл, который после команды изменил кто-то ещё, откат не трогает и говорит
// об этом; force возвращает и его. Созданное командой остаётся.
func TestUndoLeavesWhatChangedSince(t *testing.T) {
	b := newBench(t, Limits{})
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		b.write(n, "было "+n)
	}
	c := b.sh("rm a b && echo стало > c && echo стало > d && echo стало > e && echo новый > f")
	if want := "deleted a; deleted b; modified c; modified d; modified e; created f"; told(c) != want {
		t.Fatalf("%s, want %s", told(c), want)
	}
	b.write("b", "другой файл")     // на месте стёртого
	b.write("d", "правка человека") // поверх изменённого
	b.run("rm e")                   // изменённый стёрли потом
	if got, want := b.back(c.N, Options{}), "back a; moved b (another file is in its place now); back c; moved d (it was changed since); back e; left f"; got != want {
		t.Errorf("undo: %s\nwant  %s", got, want)
	}
	if got := []string{b.read("a"), b.read("b"), b.read("c"), b.read("d"), b.read("e"), b.read("f")}; !slices.Equal(got, []string{"было a", "другой файл", "было c", "правка человека", "было e", "новый\n"}) {
		t.Errorf("the files: %q", got)
	}
	if got, want := b.back(c.N, Options{Force: true}), "same a; back b; same c; back d; same e; left f"; got != want {
		t.Errorf("undo by force: %s\nwant  %s", got, want)
	}
	if b.read("b") != "было b" || b.read("d") != "было d" {
		t.Errorf("by force: %q %q", b.read("b"), b.read("d"))
	}
	// И то, что лежало на их месте, не пропало: откат силой возвращается.
	list, _ := b.s.Changes(1)
	b.back(list[0].N, Options{})
	if b.read("b") != "другой файл" || b.read("d") != "правка человека" {
		t.Errorf("what the force replaced: %q %q", b.read("b"), b.read("d"))
	}
	if got := b.back(c.N, Options{Created: true}); !strings.HasSuffix(got, "remove f") || b.read("f") != "<no such file or directory>" {
		t.Errorf("with the created files: %s, %q", got, b.read("f"))
	}
	// Права — тоже изменение.
	was := tree(t, b.dir)
	if c = b.sh("chmod 600 a"); told(c) != "modified a" || b.back(c.N, Options{}) != "back a" || tree(t, b.dir) != was {
		t.Errorf("chmod: %s", told(c))
	}
	// Созданное командой, в чём с тех пор есть и чужое, не убирается.
	c = b.sh("mkdir new && echo 1 > new/a && echo 2 > new/b")
	b.write("new/a", "правка человека")
	b.write("new/mine", "человек")
	if got := b.back(c.N, Options{Created: true}); got != "left new (the folder is not empty); moved new/a (it was changed since); remove new/b" || b.read("new/a") != "правка человека" || b.read("new/mine") != "человек" {
		t.Errorf("created and changed since: %s", got)
	}
}

// ⭐ Команда вне папки проекта: названное в ней сохраняется — файл, папка, путь
// через ~, через cd, в кавычках, по шаблону.
func TestUndoOutsideTheProject(t *testing.T) {
	b := newBench(t, Limits{})
	put := func(name string) {
		p := filepath.Join(b.home, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	all := []string{"docs/договор.txt", "docs/old/a.txt", "photos/1.jpg", "photos/2.jpg", "notes.txt", "music/a b.mp3", "cfg/x.yml", "logs/1.log", "logs/2.txt"}
	for _, n := range all {
		put(n)
	}
	before := tree(t, b.home)
	for _, c := range []string{
		"rm -rf ~/docs",
		`rm "$HOME/notes.txt"`,
		"cd ../photos && rm *",
		"cd " + filepath.Join(b.home, "music") + " && rm 'a b.mp3'",
		"sed -i.bak s/x/y/ ../cfg/x.yml; rm ../cfg/x.yml.bak",
		"rm " + b.home + "/logs/*.log",
		"find ~/docs -name '*.txt' -delete",
	} {
		ch := b.sh(c)
		if ch == nil {
			t.Errorf("%s: nothing is recorded", c)
			continue
		}
		if tree(t, b.home) == before {
			t.Fatalf("%s: did nothing", c)
		}
		said := b.back(ch.N, Options{})
		if after := without(tree(t, b.home), ".store"); after != without(before, ".store") {
			t.Errorf("%s: %s\nundo: %s\nafter it:\n%s\nwant\n%s", c, told(ch), said, after, before)
		}
	}
}

// ⭐ «cd ../other && make clean» работает в другом проекте: снимается он, а не
// тот, где стоит агент, и его правки не числятся сделанными вне вызовов.
func TestCommandsThatStartElsewhere(t *testing.T) {
	b := newBench(t, Limits{})
	b.write("a", "1")
	b.run("mkdir -p ../other/.git ../other/sub && echo x > ../other/file && echo y > ../other/sub/file")
	for i, c := range []string{"cd ../other && rm file", "cd " + b.home + "/other/sub; rm file", `cd "$HOME/other" && rm -r sub`} {
		ch := b.sh(c)
		if ch == nil || ch.Groups[0].Root != filepath.Join(b.home, "other") || ch.Partial != "" {
			t.Fatalf("%s: %+v", c, ch)
		}
		if i == 0 {
			b.call(Call{Client: "claude-code", Session: "s", Turn: "t", Tool: "Write", Files: []string{"../other/new"}}, func() { b.run("echo n > ../other/new") })
		}
		b.back(ch.N, Options{})
	}
	if got := b.list(); strings.Contains(got, "outside") {
		t.Errorf("the list:\n%s", got)
	}
	// Не в начале: папка — отдельно, а проект агента — как всегда.
	c := b.sh("rm a; cd ../other && ls * > /dev/null && rm new")
	if told(c) != "deleted a; deleted other/new" {
		t.Errorf("a folder in the middle: %s", told(c))
	}
}

// Чему некуда вернуться, то остаётся, и план говорит почему: на месте папки
// теперь файл или ссылка, на месте файла — папка, в которой что-то лежит. За
// ссылку откат не ходит: там чужое.
func TestUndoHasNoRoom(t *testing.T) {
	b := newBench(t, Limits{})
	b.write("d/a", "1")
	b.write("d/e/b", "2")
	b.write("f", "3")
	b.write("other/a", "чужое")
	c := b.sh("rm -r d f")
	const taken = "moved d (there is a file in its place now); moved d/a (there is a file in place of its folder now); moved d/e (there is a file in place of its folder now); moved d/e/b (there is a file in place of its folder now); "
	for _, x := range []struct{ others, undo string }{
		{"echo x > d", taken + "back f"},
		{"ln -s other d && mkdir f", taken + "moved f (there is a folder in its place now)"},
		{"mkdir d && echo 5 > d/a", "same d; moved d/a (another file is in its place now); back d/e; back d/e/b; back f"},
		{"mkdir -m 700 d", "moved d (another file is in its place now); back d/a; back d/e; back d/e/b; back f"}, // права — человека
	} {
		b.run(x.others)
		was := tree(t, b.dir)
		for _, o := range []Options{{}, {Created: true}} {
			if plan := did(first(b.s.Plan(c.N, o))); plan != x.undo {
				t.Errorf("after %q: %s\nwant %s", x.others, plan, x.undo)
			}
		}
		if said := b.back(c.N, Options{}); strings.Contains(said, Failed) {
			t.Errorf("after %q: %s", x.others, said)
		}
		if b.read("other/a") != "чужое" || b.read("other/e/b") != "<no such file or directory>" {
			t.Errorf("after %q: the undo went through the link", x.others)
		}
		if list, _ := b.s.Changes(1); list[0].Undoes == c.N {
			b.back(list[0].N, Options{})
		}
		if now := tree(t, b.dir); stable(now) != stable(was) {
			t.Errorf("after %q and the undo of the undo:\n%s\nwant\n%s", x.others, now, was)
		}
		b.run("rm -rf d f")
	}
	// Папки, в которой файл лежал, больше нет: она заводится, и возврат возврата
	// убирает и её.
	b.write("d/a", "1")
	c = b.sh("rm d/a")
	b.run("rm -r d")
	was := tree(t, b.dir)
	if b.back(c.N, Options{}); b.read("d/a") != "1" {
		t.Error("the file did not come back into its folder")
	}
	list, _ := b.s.Changes(1)
	if b.back(list[0].N, Options{}); stable(tree(t, b.dir)) != stable(was) {
		t.Errorf("the undo of the undo left:\n%s\nwant\n%s", tree(t, b.dir), was)
	}
	// Папку на месте файла завела сама команда.
	b.write("f", "3")
	c = b.sh("rm f && mkdir f && echo x > f/x")
	if got := b.back(c.N, Options{}); got != "moved f (there is a folder in its place now); left f/x" {
		t.Errorf("a file turned into a folder: %s", got)
	}
	b.write("f/mine", "человек")
	if got := did(first(b.s.Plan(c.N, Options{Created: true}))); got != "moved f (there is a folder in its place now); remove f/x" {
		t.Errorf("with a person's file in it: %s", got)
	}
	b.run("rm f/mine")
	if got := b.back(c.N, Options{Created: true}); got != "back f; remove f/x" || b.read("f") != "3" {
		t.Errorf("with what it created: %s, %q", got, b.read("f"))
	}
}

func first(_ *Change, steps []Step, _ error) []Step { return steps }

// Диск не различает регистра имён, а команда сменила только его: созданное и
// стёртое — один файл, и убрать созданное не значит остаться без файла.
func TestUndoARenameOfCase(t *testing.T) {
	b := newBench(t, Limits{})
	b.write("src/Read.me", "1")
	if _, err := os.Lstat(filepath.Join(b.dir, "SRC", "read.ME")); err != nil {
		t.Skip("this disk tells README from readme")
	}
	b.write("src/other", "2")
	for _, c := range []struct{ from, to string }{{"src/Read.me", "src/READ.me"}, {"src", "Src"}} {
		was := tree(t, b.dir)
		ch := b.call(Call{Tool: "Bash", Command: "./mv"}, func() {
			tmp := filepath.Join(b.dir, "tmp") // Wine такое переименование прямо не делает
			if err := errors.Join(os.Rename(filepath.Join(b.dir, c.from), tmp), os.Rename(tmp, filepath.Join(b.dir, c.to))); err != nil {
				t.Fatal(err)
			}
		})
		if ch == nil {
			t.Fatalf("%s: the new name is not seen", c.to)
		}
		if said := b.back(ch.N, Options{}); b.read(c.to) == "<no such file or directory>" {
			t.Fatalf("%s: %s, and the file is gone", c.to, said)
		}
		if said := b.back(ch.N, Options{Created: true}); stable(tree(t, b.dir)) != stable(was) {
			t.Fatalf("%s: %s\n%s\nwant\n%s", c.to, said, tree(t, b.dir), was)
		}
	}
}

// without — дерево без папки name.
func without(tree, name string) string {
	var out []string
	for _, l := range strings.Split(tree, "\n") {
		if !strings.HasPrefix(l, `"`+name) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// ⭐ Репозиторий git: возвращаются и незакоммиченное, стёртое reset --hard и
// clean -fdx, и ветка, и сам .git со всей историей.
func TestUndoGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is needed")
	}
	b := newBench(t, Limits{})
	b.write("a.txt", "первая\n")
	b.write(".gitignore", ".env\n")
	b.run("git init -q -b main && git add . && git commit -qm первый && echo вторая >> a.txt && git commit -qam второй")
	b.write(".env", "KEY=1")           // git его не хранит
	b.write("a.txt", "незаписанное\n") // и этого
	b.write("draft.md", "черновик")
	b.run("git status --short") // обновить индекс
	before := tree(t, b.dir)
	for _, c := range []string{"git reset --hard HEAD~1", "git clean -fdxq", "git checkout -- .", "rm -rf .git", "rm -rf ./* .git .env .gitignore", "git add -A && git commit -qm третий"} {
		ch := b.sh(c)
		if ch == nil {
			t.Fatalf("%s: nothing is recorded", c)
		}
		said := b.back(ch.N, Options{Created: true})
		// Объекты нового коммита остаются: они ничему не мешают, и git уберёт их
		// сам.
		if after := stable(noObjects(tree(t, b.dir))); after != stable(noObjects(before)) {
			t.Fatalf("%s: undo: %s\nafter it:\n%s\nwant\n%s", c, said, after, before)
		}
		b.run("git fsck --no-dangling && test \"$(git log --oneline | wc -l)\" -eq 2")
	}
	// Объекты в счёт не идут, служебные файлы — отдельно.
	c := b.sh("git commit -qam четвёртый")
	if d, m, n, g := c.Counts(); d+m+n != 0 || g == 0 || strings.Contains(told(c), "objects") {
		t.Errorf("a commit: %d %d %d %d, %s", d, m, n, g, told(c))
	}
	// Репозиторий ушёл вперёд: его служебные файлы остаются все, а рабочие
	// возвращаются.
	b.write("b.txt", "б")
	b.run("git add -A && git commit -qm пятый")
	b.write("b.txt", "правка")
	c = b.sh("git reset --hard")
	b.run("git commit -q --allow-empty -m шестой")
	head := b.read(".git/logs/HEAD")
	if said := b.back(c.N, Options{}); !strings.Contains(said, "back b.txt") || strings.Contains(said, "back .git") {
		t.Errorf("after the repository moved on: %s", said)
	}
	if b.read("b.txt") != "правка" || b.read(".git/logs/HEAD") != head {
		t.Errorf("b.txt %q; the log of the branch changed: %v", b.read("b.txt"), b.read(".git/logs/HEAD") != head)
	}
}

// noObjects — дерево без объектов git: коммит заводит новые.
func noObjects(tree string) string {
	var out []string
	for _, l := range strings.Split(tree, "\n") {
		if !strings.Contains(l, ".git/objects") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
