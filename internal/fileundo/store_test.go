package fileundo

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Что команда называет: слова оболочки, кавычки, шаблоны, перенаправления,
// переменные; чего разбор не раскрывает, того и нет.
func TestNamedInACommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("paths of a POSIX shell")
	}
	b := newBench(t, Limits{})
	for _, n := range []string{"docs/a.txt", "docs/b.md", "x y/z", "one", "-weird", "q'uote"} {
		p := filepath.Join(b.home, n)
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, nil, 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	for command, want := range map[string]string{
		"rm ~/docs/a.txt":                                 "docs/a.txt",
		"rm $HOME/one ${HOME}/docs/b.md":                  "docs/b.md one",
		`rm "../x y/z" '../one'`:                          "one x y/z",
		`rm ../x\ y/z`:                                    "x y/z",
		`rm "../q'uote"`:                                  "q'uote",
		"rm -rf ../docs ../docs/a.txt":                    "docs",
		"cp ../one ../docs/new.txt":                       "one", // новый файл сохранять нечем
		"echo hi>../one":                                  "one",
		"python3 gen.py 2>../one":                         "one",
		"tar --file=../one -c .":                          "one",
		"OUT=../one ./gen":                                "one",
		"rm ../docs/*.txt ../o?e":                         "docs/a.txt one",
		"rm ../docs/{a,b}.txt":                            "docs",
		"rm ../docs/$NAME ../docs/`date`":                 "docs",
		"rm $TARGET":                                      "",
		"rm nothing ../nothing /no/such":                  "",
		"rm one":                                          "", // слово без пути — в папке проекта
		"cd .. && rm one":                                 "one",
		"cd .. && cd docs && rm a.txt":                    "docs",
		"cd ~/docs; rm a.txt":                             "docs",
		"rm -- ../-weird":                                 "-weird",
		"rm ../one # и ../docs":                           "one",
		"rm ..":                                           "", // домашняя папка целиком
		"rm -rf / ~ $HOME ~/.store":                       "",
		"../one --flag":                                   "one",
		"ls /usr/bin; cat /etc/hostname ../one":           "/etc/hostname one",
		"rm ../one\nrm ../docs/a.txt":                     "docs/a.txt one",
		"for f in ../docs/a.txt ../one; do rm $f; done":   "docs/a.txt one",
		"(rm ../one)&rm ../docs/a.txt":                    "docs/a.txt one",
		"cat <<EOF > ../one\nrm ../docs/a.txt\nEOF":       "docs/a.txt one",
		"rm ../one 2>&1 | tee ../docs/a.txt &> /dev/null": "docs/a.txt one",
		"": "",
	} {
		var got []string
		for _, p := range b.s.namedIn(command, b.dir, false) {
			if rel, err := filepath.Rel(b.home, p); err == nil && filepath.IsLocal(rel) {
				p = rel
			}
			got = append(got, p)
		}
		if g := strings.Join(got, " "); g != want {
			t.Errorf("%q: %q, want %q", command, g, want)
		}
	}
}

func TestReadOnly(t *testing.T) {
	for command, want := range map[string]bool{
		"ls -la": true, "cat a b | grep x | wc -l": true, "git status": true, "git log --oneline -5 && git diff": true, "cd x && pwd": true, "echo hi": true,
		"head -5 'a > b'": false, // сомнение — в пользу снимка
		"cat a > b":       false, "ls; rm x": false, "git checkout .": false, "git": false, "git -C x status": false, "echo $(rm x)": false, "echo `rm x`": false,
		"git diff --output=x": false, "find . -delete": false, "sed -i s/a/b/ x": false, "make": false, "X=1 cat a": false, "sort -o x x": false, "": false, ";": false,
		"cat a | tee b": false, "ls && ./run.sh": false, "true & rm x": false, "diff <(rm x) b": false, "/bin/cat a": false,
	} {
		if got := readOnly(command); got != want {
			t.Errorf("%q: %v", command, got)
		}
	}
}

// Снимок переживает запись и чтение, какие бы ни были имена; оборванный или
// чужой файл — не снимок.
func TestIndexRoundTrip(t *testing.T) {
	x := &index{taken: time.Unix(0, 1234567890123456789), files: map[string]entry{
		"a": {kind: kFile, mode: 0o644, size: 5, mtime: -7, ctime: 9, ino: 1 << 63, ref: strings.Repeat("ab", 32)},
		"с табуляцией\tи\nпереводом \\ строки\\n": {kind: kLink, ref: "куда\n\tугодно\\"},
		"d":        {kind: kDir, mode: 0o1777 & 0o777},
		"\xff\xfe": {kind: kLost, ref: whyBig},
	}}
	raw := x.encode()
	y, err := decodeIndex(raw)
	if err != nil || !y.taken.Equal(x.taken) || len(y.files) != len(x.files) {
		t.Fatalf("%v %+v", err, y)
	}
	for p, e := range x.files {
		if y.files[p] != e {
			t.Errorf("%q: %+v, want %+v", p, y.files[p], e)
		}
	}
	for name, bad := range map[string][]byte{"empty": nil, "cut": raw[:len(raw)-3], "another file": []byte("{}\n"), "a line without fields": append([]byte(indexHead+"\t1\n"), "f\t1\n"...), "a word for a number": append([]byte(indexHead+"\t1\n"), "f\t1\tx\t1\t1\t1\t\ta\n"...)} {
		if _, err := decodeIndex(bad); err == nil {
			t.Errorf("%s: taken for a snapshot", name)
		}
	}
}

// ⭐ Повреждённое хранилище: снимок, вызов, копия. Агенту это не мешает, а откат
// не выдаёт испорченную копию за файл.
func TestADamagedStore(t *testing.T) {
	b := newBench(t, Limits{})
	b.write("a", "содержимое")
	c := b.sh("rm a")
	hash := c.Groups[0].Files[0].Before.Hash
	blob := b.s.blobPath(hash)
	if err := errors.Join(os.Chmod(blob, 0o600), os.WriteFile(blob, []byte("СОДЕРЖИМОЕ"), 0o600)); err != nil {
		t.Fatal(err)
	}
	if got := b.back(1, Options{}); got != "failed a (its copy in the store is damaged)" || b.read("a") != "<no such file or directory>" {
		t.Errorf("a damaged copy: %s, %q", got, b.read("a"))
	}
	if names, _ := filepath.Glob(filepath.Join(b.dir, ".*")); len(names) > 0 {
		t.Errorf("left behind: %v", names)
	}
	if err := os.WriteFile(blob, []byte("короче"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := b.back(1, Options{}); got != "no-copy a (its copy is no longer kept)" {
		t.Errorf("a cut copy: %s", got)
	}
	// Обрезанная копия при следующем сохранении заменяется целой.
	b.write("a", "содержимое")
	b.sh("touch b")
	if raw, _ := os.ReadFile(blob); string(raw) != "содержимое" {
		t.Errorf("the cut copy stays: %q", raw)
	}
	snaps, _ := filepath.Glob(filepath.Join(b.home, ".store", "roots", "*", "*.idx"))
	for _, p := range snaps {
		if err := os.WriteFile(p, []byte("мусор"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if c := b.sh("rm b"); told(c) != "deleted b" {
		t.Errorf("with a damaged snapshot: %s", told(c))
	}
	if err := os.WriteFile(filepath.Join(b.home, ".store", "calls", "x.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c := b.sh("rm a"); told(c) != "deleted a" || b.left() != 0 {
		t.Errorf("with a damaged call: %s, %d open", told(c), b.left())
	}
	// Снимок самого вызова пропал: сравнивается с последним, какой есть.
	b.write("x", "1")
	b.write("y", "1")
	for _, id := range []string{"one", "two"} {
		if err := b.s.Before(Call{ID: id, Client: "codex", Session: id, Tool: "Bash", Command: "rm x y", Cwd: b.dir}); err != nil {
			t.Fatal(err)
		}
		b.write(id, "1")
	}
	calls, _ := b.s.calls()
	if err := os.Remove(filepath.Join(b.home, ".store", "roots", id(b.dir), fmt.Sprintf("%d.idx", calls[0].Snap))); err != nil || calls[0].Snap == calls[1].Snap {
		t.Fatal(err, calls)
	}
	b.run("rm x y")
	if c, err := b.s.After("one"); err != nil || told(c) != "created two; deleted x; deleted y" {
		t.Errorf("without its snapshot: %s, %v", told(c), err)
	}
}

// ⭐ Откат пишет только в свою папку: ни запись с путём наружу, ни ссылка,
// подставленная вместо папки, его не выведут; копия называется хэшем, а не
// путём.
func TestUndoStaysInItsFolder(t *testing.T) {
	b := newBench(t, Limits{})
	b.write("d/a", "моё")
	c := b.sh("rm -r d")
	outside := filepath.Join(b.home, "outside")
	if err := os.Mkdir(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(b.dir, "d")); err != nil {
		t.Skip("no symbolic links here")
	}
	b.back(c.N, Options{Force: true})
	if list, _ := os.ReadDir(outside); len(list) > 0 {
		t.Errorf("the undo wrote through a link: %v", list)
	}
	os.Remove(filepath.Join(b.dir, "d"))
	path := filepath.Join(b.home, ".store", "changes", changeName(c.N))
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*Change){
		"a path outside":      func(c *Change) { c.Groups[0].Files[1].Path = "../outside/a" },
		"a full path":         func(c *Change) { c.Groups[0].Files[1].Path = outside + "/a" },
		"raw bytes outside":   func(c *Change) { c.Groups[0].Files[1].Raw = []byte("../outside/a") },
		"a folder by a name":  func(c *Change) { c.Groups[0].Root = "shop" },
		"a copy by a path":    func(c *Change) { c.Groups[0].Files[1].Before.Hash = "../../outside" },
		"an object by a path": func(c *Change) { st := c.Groups[0].Files[1].Before; st.Kind, st.Hash = Object, "../../../outside" },
		"nothing before":      func(c *Change) { c.Groups[0].Files[1].Before = nil },
	} {
		var c Change
		if err := json.Unmarshal(good, &c); err != nil {
			t.Fatal(err)
		}
		edit(&c)
		raw, _ := json.Marshal(c)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := b.s.Apply(c.N, Options{Force: true}); err == nil {
			t.Errorf("%s: taken", name)
		}
		if list, _ := os.ReadDir(outside); len(list) > 0 {
			t.Fatalf("%s: written outside: %v", name, list)
		}
	}
	if _, _, err := b.s.Apply(99, Options{}); err == nil || !strings.Contains(err.Error(), "no change 99") {
		t.Errorf("an unknown number: %v", err)
	}
}

// ⭐ Хранилище закрыто от других пользователей машины: в копиях и ключи.
func TestTheStoreIsPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the folder of the profile is closed by Windows")
	}
	b := newBench(t, Limits{})
	b.write(".env", "KEY=1")
	b.write("big", strings.Repeat("x", inMemory+1))
	b.sh("rm .env big")
	n := 0
	err := filepath.WalkDir(filepath.Join(b.home, ".store"), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		n++
		if err == nil && fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s: %v", p, fi.Mode())
		}
		return err
	})
	if err != nil || n < 8 {
		t.Fatal(n, err)
	}
	if b.back(1, Options{}); len(b.read("big")) != inMemory+1 {
		t.Error("a file over what is read at once did not come back")
	}
}

// ⭐ Чистка: старое уходит вместе с копиями, на которые больше ничто не
// указывает, нужное остаётся и возвращается; сверх места уходят самые старые.
func TestTidy(t *testing.T) {
	b := newBench(t, Limits{})
	b.clock()
	b.write("old", "старое")
	b.write("live", "живое")
	b.write("new", "новое")
	first := b.sh("rm old")
	b.at = b.at.Add(10 * 24 * time.Hour)
	second := b.sh("rm new")
	copies := func() int {
		n := 0
		b.s.eachCopy("blobs", func(string, fs.FileInfo) { n++ })
		return n
	}
	if copies() != 3 {
		t.Fatalf("%d copies", copies())
	}
	if err := os.WriteFile(filepath.Join(b.home, ".store", "blobs", ".new-killed"), []byte("недописанное"), 0o600); err != nil {
		t.Fatal(err)
	}
	b.at = b.at.Add(5 * 24 * time.Hour)
	size, err := b.s.Tidy(DefaultKeep)
	if err != nil || size.Changes != 1 || size.Folders != 1 || copies() != 2 || size.Bytes != int64(len("живое")+len("новое")) {
		t.Fatalf("after two weeks: %+v, %d copies, %v", size, copies(), err)
	}
	if _, err := b.s.Change(first.N); err == nil {
		t.Error("the old change is still there")
	}
	if b.back(second.N, Options{}); b.read("new") != "новое" {
		t.Error("the kept change did not come back")
	}
	// Номера не повторяются и после чистки.
	b.at = b.at.Add(30 * 24 * time.Hour)
	if size, err := b.s.Tidy(DefaultKeep); err != nil || size.Changes+size.Folders != 0 || size.Bytes != 0 || copies() != 0 {
		t.Errorf("a month later: %+v, %d copies, %v", size, copies(), err)
	}
	if c := b.sh("rm live"); c.N != 4 {
		t.Errorf("the number after a cleanup: %d", c.N)
	}
	// Предел места: самое старое уходит первым.
	for i := range 5 {
		b.write("f", strings.Repeat(fmt.Sprint(i), 1000))
		b.at = b.at.Add(time.Minute)
		b.sh("rm f")
	}
	size, err = b.s.Tidy(Keep{For: time.Hour, Bytes: 2500})
	if err != nil || size.Bytes > 2500 || size.Bytes < 2000 {
		t.Errorf("under a limit of place: %+v, %v", size, err)
	}
	list, _ := b.s.Changes(0)
	if len(list) == 0 || list[0].Command != "rm f" {
		t.Fatalf("the newest changes are gone: %s", b.list())
	}
	if b.back(list[0].N, Options{}); b.read("f") != strings.Repeat("4", 1000) {
		t.Error("the newest change did not come back")
	}
	// Незаконченному вызову чистка копий не портит.
	if err := b.s.Before(Call{ID: "open", Tool: "Bash", Command: "rm f", Cwd: b.dir}); err != nil {
		t.Fatal(err)
	}
	b.run("rm f")
	if _, err := b.s.Tidy(Keep{For: time.Hour, Bytes: 0}); err != nil {
		t.Fatal(err)
	}
	if c, err := b.s.After("open"); err != nil || told(c) != "deleted f" {
		t.Errorf("a call after a cleanup: %s, %v", told(c), err)
	} else if b.back(c.N, Options{}); b.read("f") != strings.Repeat("4", 1000) {
		t.Error("the file of the open call did not come back")
	}
	// Папка две недели не менялась, а команда в ней идёт сейчас.
	b.sh("true || rm f")
	b.at = b.at.Add(20 * 24 * time.Hour)
	if err := b.s.Before(Call{ID: "late", Tool: "Bash", Command: "make", Cwd: b.dir}); err != nil {
		t.Fatal(err)
	}
	b.run("rm f")
	if _, err := b.s.Tidy(DefaultKeep); err != nil {
		t.Fatal(err)
	}
	if c, err := b.s.After("late"); err != nil || told(c) != "deleted f" {
		t.Errorf("a call in a folder of long ago: %s, %v", told(c), err)
	}
	if size, err := Open(filepath.Join(b.home, "nowhere"), b.home, Limits{}).Tidy(DefaultKeep); err != nil || size.Changes+size.Folders != 0 || size.Bytes != 0 {
		t.Errorf("no store: %+v, %v", size, err)
	}
}

// Объект git — второе имя файла из репозитория: места он не занимает, пока
// лежит и там.
func TestSizeOfGitObjects(t *testing.T) {
	b := newBench(t, Limits{})
	text := make([]byte, 100_000)
	for i := range text {
		text[i] = byte(rand.IntN(256))
	}
	b.write("data", string(text))
	b.run("git init -q && git add data && git commit -qm 1 && rm data")
	b.sh("touch x")
	if size, err := b.s.Size(); err != nil || size.Bytes > 50_000 {
		t.Errorf("with the repository in its place: %+v, %v", size, err)
	}
	b.sh("rm -rf .git")
	if size, err := b.s.Size(); err != nil || size.Bytes < 100_000 {
		t.Errorf("without it: %+v, %v", size, err)
	}
}

// Сверка папки, в которой ничего не изменилось, не перечитывает файлов.
func BenchmarkUnchangedFolder(b *testing.B) {
	home := b.TempDir()
	dir := filepath.Join(home, "p")
	for i := range 5000 {
		p := filepath.Join(dir, fmt.Sprint(i%100), fmt.Sprint(i))
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, fmt.Appendf(nil, "%d", i), 0o644); err != nil {
			b.Fatal(err)
		}
	}
	time.Sleep(racy + 100*time.Millisecond)
	s := Open(filepath.Join(home, ".store"), home, Limits{})
	c := Call{ID: "1", Tool: "Bash", Command: "make", Cwd: dir}
	if err := s.Before(c); err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		if err := s.Before(c); err != nil {
			b.Fatal(err)
		}
		if _, err := s.After("1"); err != nil {
			b.Fatal(err)
		}
	}
}
