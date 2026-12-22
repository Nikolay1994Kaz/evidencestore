package fileundo

import (
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// ⭐ То же под Windows, его же командами: cmd стирает папку проекта, файл в ней и
// названное вне её, а откат возвращает — с содержимым и временем файлов.
func TestWindowsDeletedByCmd(t *testing.T) {
	b := newBench(t, Limits{})
	for _, n := range []string{"src/main.go", "src/api/ключ.txt", "notes.txt", "stays.txt", "../other/a b.txt", "../other/deep/c.txt", "../logs/1.log", "../logs/2.log"} {
		b.write(n, "было "+n)
	}
	for _, c := range []struct{ command, told string }{
		{`rmdir /s /q src & del notes.txt`, "deleted notes.txt; deleted src; deleted src/api; deleted src/api/ключ.txt; deleted src/main.go"},
		{`del "..\other\a b.txt"`, "deleted a b.txt"},
		{`cd ..\other && rmdir /s /q deep`, "deleted deep; deleted deep/c.txt"},
		{`del ..\logs\*.log`, "deleted 1.log; deleted 2.log"},
		{`echo new> stays.txt`, "modified stays.txt"},
	} {
		before := tree(t, b.home)
		ch := b.call(Call{Client: "codex", Session: "s", Turn: "t", Tool: "Bash", Command: c.command}, func() {
			cmd := exec.Command("cmd")
			cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `cmd /d /c ` + c.command} // как Codex: слова не заключаются в кавычки
			cmd.Dir = b.dir
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%s: %v\n%s", c.command, err, out)
			}
		})
		if told(ch) != c.told {
			t.Errorf("%s: %s, want %s", c.command, told(ch), c.told)
			continue
		}
		b.back(ch.N, Options{})
		if after := without(tree(t, b.home), ".store"); after != without(before, ".store") {
			t.Errorf("%s: after the undo\n%s\nwant\n%s", c.command, after, before)
		}
	}
	// Git Bash пишет диск по-своему: /c/Users/…
	p := filepath.Join(b.home, "other", "a b.txt")
	posix := "/" + strings.ToLower(p[:1]) + filepath.ToSlash(p[2:])
	if got := b.s.namedIn(`rm "`+posix+`"`, b.dir, false); len(got) != 1 || !strings.EqualFold(got[0], p) {
		t.Errorf("%s: %q", posix, got)
	}
}
