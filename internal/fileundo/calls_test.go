package fileundo

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// list — изменения словами, новые первыми.
func (b *bench) list() string {
	b.t.Helper()
	all, err := b.s.Changes(0)
	if err != nil {
		b.t.Fatal(err)
	}
	var out []string
	for _, c := range all {
		s := fmt.Sprintf("%d", c.N)
		if c.Outside {
			s += " outside"
		}
		if c.Unfinished {
			s += " unfinished"
		}
		if c.Undoes != 0 {
			s += fmt.Sprintf(" undoes %d", c.Undoes)
		}
		if c.Command != "" {
			s += " [" + c.Command + "]"
		}
		out = append(out, s+" "+told(c))
	}
	return strings.Join(out, "\n")
}

// left — что осталось в папке хранилища calls.
func (b *bench) left() int {
	names, _ := filepath.Glob(filepath.Join(b.home, ".store", "calls", "*"))
	return len(names)
}

// ⭐ Правка файла инструментом: сохраняется только он, и папка проекта ради неё
// не снимается; снимок, который уже есть, правку знает — следующая команда не
// числит её за собой и не зовёт сделанной вне вызовов.
func TestEditsByTheTool(t *testing.T) {
	b := newBench(t, Limits{})
	b.write("a.go", "package a\n")
	b.write("sub/b.go", "package b\n")
	edit := func(name, text string) *Change {
		return b.call(Call{Client: "claude-code", Session: "s", Turn: "t", Tool: "Edit", Files: []string{filepath.Join(b.dir, name)}}, func() { b.write(name, text) })
	}
	c := edit("a.go", "package a // правка\n")
	if told(c) != "modified a.go" || c.Groups[0].Root != b.dir {
		t.Fatalf("an edit: %s", told(c))
	}
	if _, err := os.Stat(filepath.Join(b.home, ".store", "roots")); err == nil {
		t.Error("the whole folder was copied for one edit")
	}
	if c := b.sh("touch nothing-else.txt"); told(c) != "created nothing-else.txt" {
		t.Fatalf("a command: %s", told(c))
	}
	edit("sub/b.go", "package b // правка\n")
	if c := edit("new/deep/c.go", "package c\n"); told(c) != "created new/deep/c.go" && told(c) != "created c.go" {
		t.Errorf("a new file in a new folder: %s", told(c))
	}
	if c := b.sh("rm a.go"); told(c) != "deleted a.go" {
		t.Errorf("the next command: %s", told(c))
	}
	if strings.Contains(b.list(), "outside") {
		t.Errorf("an edit by the tool counts as made outside:\n%s", b.list())
	}
	b.back(1, Options{Force: true})
	if b.read("a.go") != "package a\n" {
		t.Errorf("the edit taken back: %q", b.read("a.go"))
	}
	// Относительный путь — от папки вызова; файл — и вне проекта.
	c = b.call(Call{Client: "codex", Session: "s", Turn: "t", Tool: "apply_patch", Files: []string{"sub/b.go", "../elsewhere.txt"}}, func() {
		b.run("echo x > sub/b.go; echo y > ../elsewhere.txt")
	})
	if got := told(c); got != "modified b.go; created elsewhere.txt" {
		t.Errorf("a patch: %s", got)
	}
}

// ⭐ Изменённое между вызовами — человеком, редактором, фоновой командой — не
// числится за командой агента, но не пропадает: у него своя запись.
func TestChangesOutsideTheCalls(t *testing.T) {
	b := newBench(t, Limits{})
	b.write("a", "1")
	b.write("b", "1")
	b.sh("true; touch start")
	b.write("a", "правка человека")
	b.run("rm b")
	c := b.sh("rm start")
	if told(c) != "deleted start" || c.N != 3 {
		t.Fatalf("the command: %s", told(c))
	}
	if want := "3 [rm start] deleted start\n2 outside modified a; deleted b\n1 [true; touch start] created start"; b.list() != want {
		t.Fatalf("the list:\n%s\nwant\n%s", b.list(), want)
	}
	b.back(2, Options{})
	if b.read("a") != "1" || b.read("b") != "1" {
		t.Errorf("after the undo: %q %q", b.read("a"), b.read("b"))
	}
	// Ничего не менялось — ничего и не записано.
	n := b.list()
	if c := b.sh("true && test -f a"); c != nil || b.list() != n {
		t.Errorf("a command that changed nothing: %s\n%s", told(c), b.list())
	}
}

// ⭐ Вызов, о конце которого клиент не сказал: прерванный Esc, запрещённый,
// ушедший в фон. Что изменилось, записано за ним, когда в разговоре идёт уже
// другой вопрос, — с пометкой, что конец неизвестен.
func TestCallsWithoutAnEnd(t *testing.T) {
	b := newBench(t, Limits{})
	for _, n := range []string{"a", "b", "c"} {
		b.write(n, n)
	}
	start := func(id, turn, command string) {
		t.Helper()
		if err := b.s.Before(Call{ID: id, Client: "claude-code", Session: "s", Turn: turn, Tool: "Bash", Command: command, Cwd: b.dir}); err != nil {
			t.Fatal(err)
		}
	}
	start("1", "t1", "rm a; sleep 100")
	b.run("rm a") // прервана на половине
	// Тот же вопрос: вызовы могут идти и рядом, вывода ещё нет. Удаление a — не
	// этого вызова.
	if c := b.call(Call{ID: "2", Client: "claude-code", Session: "s", Turn: "t1", Tool: "Bash", Command: "rm b"}, func() { b.run("rm b") }); told(c) != "deleted b" {
		t.Fatalf("a call beside an unfinished one: %s", told(c))
	}
	start("3", "t1", "./long")
	b.run("rm c")
	// Другой вопрос: прежние вызовы кончились, и у каждого — своё.
	if c := b.call(Call{ID: "4", Client: "claude-code", Session: "s", Turn: "t2", Tool: "Bash", Command: "touch d"}, func() { b.run("touch d") }); told(c) != "created d" {
		t.Fatalf("the next question: %s", told(c))
	}
	if want := "4 [touch d] created d\n3 unfinished [rm a; sleep 100] deleted a\n2 unfinished [./long] deleted c\n1 [rm b] deleted b"; b.list() != want {
		t.Errorf("the list:\n%s\nwant\n%s", b.list(), want)
	}
	if b.left() != 0 {
		t.Errorf("%d calls are still open", b.left())
	}
	// Разговор на этом кончился: Settle закрывает вызов сам, но молодому даёт
	// время.
	start("5", "t2", "rm d")
	b.run("rm d")
	if err := b.s.Settle(time.Minute); err != nil || b.left() != 1 {
		t.Errorf("a young call: %v, %d open", err, b.left())
	}
	if err := b.s.Settle(0); err != nil || b.left() != 0 || !strings.HasPrefix(b.list(), "5 unfinished [rm d] deleted d\n") {
		t.Errorf("settled: %v, %d open\n%s", err, b.left(), b.list())
	}
	// После того, как вызов закрыт, его конец ничего не меняет.
	if c, err := b.s.After("5"); c != nil || err != nil {
		t.Errorf("a late end: %v %v", told(c), err)
	}
}

// Другой разговор в той же папке чужого вызова не закрывает, пока тому нет
// полудня: он ещё идёт. А потом закрывает: программы, которая его начала, нет.
func TestACallOfAnotherConversation(t *testing.T) {
	b := newBench(t, Limits{})
	b.clock()
	b.write("a", "a")
	b.write("b", "b")
	start := func(id, client, session, command string) {
		t.Helper()
		if err := b.s.Before(Call{ID: id, Client: client, Session: session, Turn: "t-" + id, Tool: "Bash", Command: command, Cwd: b.dir}); err != nil {
			t.Fatal(err)
		}
	}
	touch := func(client, session, name string) {
		t.Helper()
		b.at = b.at.Add(time.Minute)
		if c := b.call(Call{Client: client, Session: session, Turn: "t-" + name, Tool: "Bash", Command: "touch " + name}, func() { b.run("touch " + name) }); told(c) != "created "+name {
			t.Errorf("%s beside: %s", name, told(c))
		}
	}
	start("long", "claude-code", "one", "rm a; make")
	b.run("rm a")
	touch("claude-code", "two", "x")
	touch("codex", "one", "y")
	if c, err := b.s.After("long"); err != nil || c == nil || c.Unfinished || told(c) != "deleted a" {
		t.Errorf("the end of a long call: %s, %v", told(c), err)
	}
	start("gone", "claude-code", "one", "rm b; make")
	b.run("rm b")
	b.at = b.at.Add(callMax - 2*time.Minute)
	if touch("codex", "three", "z"); b.left() != 1 {
		t.Errorf("before half a day: %d calls are open", b.left())
	}
	b.at = b.at.Add(2 * time.Minute)
	if touch("codex", "three", "w"); b.left() != 0 || !strings.Contains(b.list(), "unfinished [rm b; make] deleted b\n") {
		t.Errorf("after half a day: %d calls are open\n%s", b.left(), b.list())
	}
}

// ⭐ Вызовы рядом в одной папке: каждое изменение записано один раз.
func TestCallsSideBySide(t *testing.T) {
	b := newBench(t, Limits{})
	for i := range 8 {
		b.write(fmt.Sprint("f", i), "x")
	}
	call := func(i int) Call {
		return Call{ID: fmt.Sprint("p", i), Client: "claude-code", Session: "s", Turn: "t", Tool: "Bash", Command: fmt.Sprintf("rm f%d", i), Cwd: b.dir}
	}
	for i := range 4 { // начались все, кончаются по одному
		if err := b.s.Before(call(i)); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 4 {
		if err := os.Remove(filepath.Join(b.dir, fmt.Sprint("f", i))); err != nil {
			t.Fatal(err)
		}
		if c, err := b.s.After(call(i).ID); err != nil || told(c) != fmt.Sprintf("deleted f%d", i) {
			t.Errorf("call %d: %s, %v", i, told(c), err)
		}
	}
	// И по-настоящему разом, много раз: ничего не потеряно, не повторено и не
	// приписано человеку.
	const calls = 100
	for i := 4; i < calls; i++ {
		b.write(fmt.Sprint("f", i), "x")
	}
	b.sh("touch now") // новые файлы — не дело этих команд
	turn := make(chan int)
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			for i := range turn {
				if err := b.s.Before(call(i)); err != nil {
					t.Error(err)
				}
				_ = os.Remove(filepath.Join(b.dir, fmt.Sprint("f", i)))
				if _, err := b.s.After(call(i).ID); err != nil {
					t.Error(err)
				}
			}
		})
	}
	for i := 4; i < calls; i++ {
		turn <- i
	}
	close(turn)
	wg.Wait()
	all, _ := b.s.Changes(0)
	seen := map[string]int{}
	for _, c := range all {
		for _, f := range c.Groups[0].Files {
			if f.Op == Deleted {
				seen[f.Path]++
				if c.Outside {
					t.Errorf("%s was deleted by a command, and it is said to be done outside", f.Path)
				}
			}
		}
	}
	for i := range calls {
		if seen[fmt.Sprint("f", i)] != 1 {
			t.Errorf("f%d is recorded %d times", i, seen[fmt.Sprint("f", i)])
		}
	}
	if b.left() != 0 {
		t.Errorf("%d calls are still open", b.left())
	}
}

// ⭐ Папка давно не менялась, и снимок у двух команд, начатых рядом, — один и тот
// же: кончившаяся первой его у второй не отнимает.
func TestCallsShareASnapshot(t *testing.T) {
	b := newBench(t, Limits{})
	b.write("a", "x")
	b.write("b", "x")
	b.clock()
	b.at = b.at.Add(time.Minute)
	b.sh("touch c")
	b.at = b.at.Add(time.Minute)
	b.sh("touch c")
	b.at = b.at.Add(time.Minute)
	for _, id := range []string{"a", "b"} {
		if err := b.s.Before(Call{ID: id, Client: "codex", Session: id, Turn: "t", Tool: "Bash", Command: "rm " + id, Cwd: b.dir}); err != nil {
			t.Fatal(err)
		}
	}
	calls, _ := b.s.calls()
	if len(calls) != 2 || calls[0].Snap != calls[1].Snap {
		t.Fatalf("the calls do not share a snapshot: %+v", calls)
	}
	for _, id := range []string{"a", "b"} {
		b.run("rm " + id)
		if c, err := b.s.After(id); err != nil || told(c) != "deleted "+id {
			t.Errorf("rm %s: %s, %v", id, told(c), err)
		}
	}
}

// ⭐ Пока одна команда идёт, другая успела начаться и кончиться: сделанное первой
// до этого — всё равно её.
func TestACommandWithinAnother(t *testing.T) {
	b := newBench(t, Limits{})
	b.write("a", "x")
	b.write("b", "x")
	b.write("c", "x")
	call := func(id string) Call {
		return Call{ID: id, Client: "codex", Session: id, Turn: "t", Tool: "Bash", Command: "rm " + id, Cwd: b.dir}
	}
	if err := b.s.Before(call("a")); err != nil {
		t.Fatal(err)
	}
	b.run("rm a")
	if c := b.call(call("b"), func() { b.run("rm b") }); told(c) != "deleted b" {
		t.Errorf("the one within: %s", told(c))
	}
	b.run("rm c")
	if c, err := b.s.After("a"); err != nil || told(c) != "deleted a; deleted c" {
		t.Errorf("the one around: %s, %v", told(c), err)
	}
}

// Начатый вызов виден другим ещё до того, как отпущен замок папки: иначе
// начавшийся следом убрал бы его снимок, и сделанное им пропало бы.
func TestACallIsKnownBeforeItsFolderIsFree(t *testing.T) {
	b := newBench(t, Limits{})
	b.write("a", "x")
	p, err := b.s.openRoot(b.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	call := openCall{Call: Call{ID: "1", Client: "codex", Session: "s", Tool: "Bash", Command: "rm a", Cwd: b.dir}, Root: b.dir, Began: time.Now()}
	if big, err := b.s.beforeRoot(p, &call); big != nil || err != nil {
		t.Fatal(big, err)
	}
	if used := b.s.usedSnaps(b.dir, ""); call.Snap == 0 || !used[call.Snap] || b.s.usedSnaps(b.dir, "1")[call.Snap] {
		t.Errorf("snapshot %d is not held by its call: %v", call.Snap, used)
	}
}

// ⭐ Codex выполняет apply_patch из команды оболочки сам: о конце команды он не
// говорит, а о правке — отдельным вызовом внутри неё. Правка записана один раз,
// и команда не остаётся висеть.
func TestAPatchInsideACommand(t *testing.T) {
	b := newBench(t, Limits{})
	b.write("a", "1")
	outer := Call{ID: "outer", Client: "codex", Session: "s", Turn: "t", Tool: "Bash", Command: "apply_patch <<P", Cwd: b.dir}
	if err := b.s.Before(outer); err != nil {
		t.Fatal(err)
	}
	c := b.call(Call{ID: "inner", Parent: "outer", Client: "codex", Session: "s", Turn: "t", Tool: "apply_patch", Files: []string{"a"}}, func() { b.write("a", "2") })
	if told(c) != "modified a" || b.left() != 0 {
		t.Fatalf("the patch: %s, %d open", told(c), b.left())
	}
	b.sh("touch z")
	if want := "2 [touch z] created z\n1 modified a"; b.list() != want {
		t.Errorf("the list:\n%s\nwant\n%s", b.list(), want)
	}
}

// Команда, которая только читает, ничего не стоит: ни снимка, ни вызова.
func TestReadingCommandsCostNothing(t *testing.T) {
	b := newBench(t, Limits{})
	b.write("a", "1")
	b.sh("cat a | head -1; git status || ls -la ..")
	if _, err := os.Stat(filepath.Join(b.home, ".store", "calls")); err == nil {
		t.Error("a reading command left something in the store")
	}
}

// ⭐ Пределы. Большой файл, папка зависимостей, кэш — без копий, но об их пропаже
// сказано. Папка, которая в пределы не поместилась, целиком не копируется —
// только названное в команде, и об этом тоже сказано.
func TestLimits(t *testing.T) {
	b := newBench(t, Limits{File: 100, Files: 60, NamedFiles: 40})
	b.write("big.bin", strings.Repeat("x", 101))
	b.write("fits.bin", strings.Repeat("x", 100))
	b.write("node_modules/a/index.js", "module")
	b.write("target/CACHEDIR.TAG", cacheTag+"\n# cache")
	b.write("target/debug/app", "binary")
	b.write("build/CACHEDIR.TAG", "не метка")
	b.write("build/out", "вывод")
	c := b.sh("rm -rf *")
	got := b.back(c.N, Options{})
	for _, want := range []string{"no-copy big.bin (" + whyBig + ")", "back fits.bin", "no-copy node_modules (" + whyHeavy + ")", "no-copy target (" + whyHeavy + ")", "back build/out", "back build/CACHEDIR.TAG"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in: %s", want, got)
		}
	}
	if b.read("fits.bin") != strings.Repeat("x", 100) || b.read("build/out") != "вывод" {
		t.Error("what fits did not come back")
	}
	// Папка растёт за предел.
	c = b.sh("rm build/out; for i in $(seq 100); do echo $i > n$i; done")
	if !strings.Contains(told(c), "deleted build/out") {
		t.Errorf("a command that outgrew the limits: %s", told(c))
	}
	if b.back(c.N, Options{}); b.read("build/out") != "вывод" {
		t.Error("what was saved before the folder grew did not come back")
	}
	// Прерванная команда, которая вырастила папку, — то же: и сама по себе, и
	// когда разговор пошёл дальше.
	for _, next := range []string{"", "ls -la; true > /dev/null"} {
		b := newBench(t, Limits{Files: 30})
		b.write("a", "1")
		b.write("d/b", "2")
		if err := b.s.Before(Call{ID: "cut", Client: "codex", Session: "s", Turn: "1", Tool: "Bash", Command: "make", Cwd: b.dir}); err != nil {
			t.Fatal(err)
		}
		b.run("rm a && rm -r d && ln -s . d && touch b && for i in $(seq 100); do echo $i > n$i; done")
		if next == "" {
			if err := b.s.Settle(0); err != nil {
				t.Fatal(err)
			}
		} else {
			b.call(Call{Client: "codex", Session: "s", Turn: "2", Tool: "Bash", Command: next}, func() {})
		}
		if want := "1 unfinished [make] deleted a; modified d; deleted d/b"; b.list() != want || b.left() != 0 {
			t.Errorf("a cut command that outgrew the limits, then %q: %d calls are open\n%s\nwant\n%s", next, b.left(), b.list(), want)
		}
		if got := b.back(1, Options{}); b.read("a") != "1" || b.read("d/b") != "2" {
			t.Errorf("then %q: not all came back: %s", next, got)
		}
	}
	c = b.sh("rm n1 ./n2 && rm n3")
	if told(c) != "deleted n1; deleted n2; deleted n3" || c.Partial != "the folder has over 60 files" {
		t.Errorf("named in a folder over the limits: %s, partial %q", told(c), c.Partial)
	}
	if size, err := b.s.Size(); err != nil || !slices.Equal(size.Big, []Folder{{b.dir, "the folder has over 60 files"}}) {
		t.Errorf("a folder over the limits is not named: %+v, %v", size, err)
	}
	b.back(c.N, Options{})
	if b.read("n1") != "1\n" || b.read("n2") != "2\n" || b.read("n3") != "3\n" {
		t.Errorf("named files: %q %q %q", b.read("n1"), b.read("n2"), b.read("n3"))
	}
	if c := b.sh("rm n4* && rm nowhere* 2>/dev/null || true"); len(c.Groups[0].Files) != 11 {
		t.Errorf("a pattern: %s", told(c))
	}
	// Названное — больше своего предела: сказано, что его не стало.
	b.run("mkdir many && cd many && touch $(seq 50)")
	if c := b.sh("rm -r ./many ./n5"); told(c) != "deleted many; deleted n5" || b.back(c.N, Options{}) != "no-copy many (the folder has over 40 files); back n5" {
		t.Errorf("a named folder over the limits: %s", told(c))
	}
	// Через сутки папка пробуется снова: её почистили.
	b.run("rm n*")
	b.clock()
	b.at = b.at.Add(bigAgain + time.Minute)
	if c := b.sh("rm build/out"); told(c) != "deleted build/out" || c.Partial != "" {
		t.Errorf("a day later: %s, partial %q", told(c), c.Partial)
	}
	// Предел на новое содержимое и на время.
	for name, l := range map[string]Limits{"has too much to copy": {Total: 10}, "took too long to read": {Budget: time.Nanosecond}} {
		b := newBench(t, l)
		for i := range 70 {
			b.write(fmt.Sprint("d/", i), "содержимое")
		}
		if c := b.sh("rm d/1"); told(c) != "deleted 1" || !strings.Contains(c.Partial, name) {
			t.Errorf("%s: %s, partial %q", name, told(c), c.Partial)
		}
	}
}

// Агент работает в папке, внутри которой лежит само хранилище: себя оно не
// копирует и своих файлов за изменения не принимает.
func TestTheStoreInsideAProject(t *testing.T) {
	b := newBench(t, Limits{})
	b.s = Open(filepath.Join(b.dir, "share", "copies"), b.home, Limits{})
	b.write("a", "x")
	b.write("share/b", "x")
	if c := b.sh("rm a share/b"); told(c) != "deleted a; deleted share/b" {
		t.Errorf("with the store inside: %s", told(c))
	}
	if c := b.sh("touch c"); told(c) != "created c" {
		t.Errorf("the next one: %s", told(c))
	}
	if got := b.back(1, Options{}); got != "back a; back share/b" {
		t.Errorf("undo: %s", got)
	}
}

// ⭐ Домашняя папка, корень диска и папки системы целиком не копируются; файл,
// названный в команде, — да.
func TestWholeHomeIsNotCopied(t *testing.T) {
	b := newBench(t, Limits{})
	b.dir = b.home
	b.write("notes.txt", "заметки")
	b.write("big/one", "1")
	c := b.sh("rm notes.txt; rm -r big")
	if told(c) != "deleted big; deleted big/one; deleted notes.txt" || c.Partial == "" {
		t.Fatalf("in the home folder: %s, partial %q", told(c), c.Partial)
	}
	b.back(c.N, Options{})
	if b.read("notes.txt") != "заметки" || b.read("big/one") != "1" {
		t.Error("they did not come back")
	}
	if names, _ := filepath.Glob(filepath.Join(b.home, ".store", "roots", "*", "*.idx")); len(names) > 0 {
		t.Error("the home folder was copied")
	}
	for cwd, want := range map[string]string{"/": "disk", "/usr": "system", "/proc/1": "system", "relative": "did not say", b.home: "home", filepath.Dir(b.home): "home"} {
		if runtime.GOOS != "linux" && cwd != b.home {
			continue
		}
		if _, why := b.s.rootOf(cwd); !strings.Contains(why, want) {
			t.Errorf("%s: %q, want %q", cwd, why, want)
		}
	}
	if runtime.GOOS == "linux" {
		for _, cwd := range []string{"/var/www/site", "/opt/app", "/tmp/x"} {
			if _, why := b.s.rootOf(cwd); why != "" {
				t.Errorf("%s: %q", cwd, why)
			}
		}
	}
}

// ⭐ Правка, которую не видно по размеру и времени файла: время вернули назад,
// или она легла в тот же миг, что и снимок.
func TestAChangeThatHidesItself(t *testing.T) {
	b := newBench(t, Limits{})
	b.write("a", "11")
	old := time.Now().Add(-time.Hour)
	os.Chtimes(filepath.Join(b.dir, "a"), old, old)
	b.sh("touch first")
	c := b.sh("printf 22 > a && touch -d '" + old.Format(time.RFC3339Nano) + "' a")
	if runtime.GOOS != "darwin" && told(c) != "modified a" {
		t.Errorf("with the time put back: %s", told(c))
	}
	for i := range 20 { // подряд, без пауз: правка в пределах одного тика часов
		b.write("b", fmt.Sprint(10+i))
		c := b.sh(fmt.Sprintf("printf %d > b", 50+i))
		if !strings.Contains(told(c), "modified b") {
			t.Fatalf("round %d: %s", i, told(c))
		}
		if b.back(c.N, Options{}); b.read("b") != fmt.Sprint(10+i) {
			t.Fatalf("round %d: %q", i, b.read("b"))
		}
	}
}

// Читать ли файл заново, снимок решает по времени: изменённый перед самым прошлым
// снимком — читает (у иных систем время — с точностью до двух секунд), давний —
// нет, а с другим временем изменения — читает, даже если часы с тех пор перевели
// назад.
func TestWhatIsReadAgain(t *testing.T) {
	b := newBench(t, Limits{})
	b.write("a", "11")
	x, err := b.s.scan(b.dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	was := x.files["a"]
	for _, c := range []struct {
		name  string
		after time.Duration // через сколько после изменения файла был снимок
		ctime int64         // насколько другим было время изменения
		again bool
	}{
		{"an old one", time.Hour, 0, false},
		{"changed right before the snapshot", time.Second, 0, true},
		{"changed since, and the clock was put back", time.Hour, -1, true},
	} {
		old := was
		old.ref = strings.Repeat("0", 64) // тогда в нём лежало другое
		old.ctime += c.ctime
		x.files["a"], x.taken = old, time.Unix(0, was.stamp()).Add(c.after)
		y, err := b.s.scan(b.dir, x)
		if err != nil {
			t.Fatal(err)
		}
		if again := y.files["a"].ref == was.ref; again != c.again {
			t.Errorf("%s: read again: %v", c.name, again)
		}
	}
}

// Имя файла не в UTF-8: в записи оно байтами, и файл возвращается под своим
// именем.
func TestANameThatIsNotText(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("such names exist on Linux only")
	}
	b := newBench(t, Limits{})
	name := "отчёт-\xff\xfe\t1"
	b.write(name, "x")
	c := b.sh("rm -f отчёт*")
	if len(c.Groups) != 1 || string(c.Groups[0].Files[0].Raw) != name {
		t.Fatalf("the record: %+v", c.Groups)
	}
	if b.back(c.N, Options{}); b.read(name) != "x" {
		t.Error("it did not come back under its name")
	}
	if raw, err := json.Marshal(c); err != nil || !json.Valid(raw) {
		t.Errorf("the record is not JSON: %v", err)
	}
}
