//go:build unix

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// ⭐ P-1135: места на диске не хватило посреди записи — список прежний, байт в байт,
// и токены не напечатаны; списка ещё не было — нет и обрезка. Кончившийся диск здесь
// — предел размера файла: запись доходит до него и дальше не идёт. Предел действует
// на весь процесс, поэтому команда — в своём.
func TestFullDiskLeavesTheListAsItWas(t *testing.T) {
	const limitEnv, argsEnv = "ES_TEST_FILE_LIMIT", "ES_TEST_ARGS"
	if limit, err := strconv.ParseUint(os.Getenv(limitEnv), 10, 63); err == nil {
		signal.Ignore(unix.SIGXFSZ)
		if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: limit, Max: limit}); err != nil {
			fmt.Println("setrlimit:", err)
			os.Exit(3)
		}
		os.Exit(usersCmd(strings.Split(os.Getenv(argsEnv), "\n"), strings.NewReader(""), os.Stdout, os.Stderr, usersNow))
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	run := func(limit int, args ...string) (int, string, string) {
		cmd := exec.Command(self, "-test.run", "^"+t.Name()+"$")
		cmd.Env = append(os.Environ(), fmt.Sprintf("%s=%d", limitEnv, limit), argsEnv+"="+strings.Join(args, "\n"))
		var out, errb bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errb
		var exit *exec.ExitError
		if err := cmd.Run(); err != nil && !errors.As(err, &exit) {
			t.Fatal(err)
		}
		return cmd.ProcessState.ExitCode(), out.String(), errb.String()
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	both := []string{"add", "-file", path, "-name", "petrova", "-access", "view", "-agent-access", "llm"}

	// Первый человек: файла не было — нет и теперь.
	if code, out, errs := run(100, both...); code != 1 || out != "" || !strings.Contains(errs, "error: ") {
		t.Errorf("the first person: %d %q %s", code, out, errs)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		raw, _ := os.ReadFile(path)
		t.Fatalf("a list that could not be written is left cut short: %q %v", raw, err)
	}

	if code, _, errs := usersRun(t, "name,access\nivanov,llm\nkim,llm\nlee,\"llm,view\"\n", "issue", "-file", path, "-csv", "-"); code != 0 {
		t.Fatal(errs)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o640); err != nil { // чтобы читала служба: права остаются
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		limit int
		args  []string
		want  string
	}{
		"room for the copy only":           {len(before) + 100, both, "could not be written and stays as it was"},
		"no room for one more letter":      {len(before), []string{"access", "-file", path, "-name", "ivanov", "-access", "llm,pg-shop"}, "could not be written and stays as it was"},
		"no room for the copy of the list": {len(before) - 1, both, "the copy of the previous list could not be written"},
	} {
		code, out, errs := run(c.limit, c.args...)
		if code != 1 || out != "" || !strings.Contains(errs, c.want) {
			t.Errorf("%s: %d %q %s; want an error saying %q", name, code, out, errs, c.want)
		}
		if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
			t.Fatalf("%s: the list is changed (%v):\n%s", name, err, after)
		}
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o640 {
			t.Fatalf("%s: the rights of the list: %v %v", name, fi.Mode(), err)
		}
	}
	// Предел сам по себе ничему не мешает: места хватает — обе записи есть.
	if code, out, errs := run(len(before)+1000, both...); code != 0 || len(tokensOf(t, out)) != 2 {
		t.Errorf("with room enough: %d %q %s", code, out, errs)
	}
	if l := listed(t, path); len(l) != 5 || l["petrova-agent"].Owner != "petrova" {
		t.Errorf("the list: %+v", l)
	}
}
