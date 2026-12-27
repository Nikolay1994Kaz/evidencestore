package main

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/clientsetup"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// ⭐ P-1134: команды разом друг другу не мешают. Каждая читает список, добавляет
// своё и пишет его целиком: без очереди обе прочли бы один и тот же, и люди той,
// что записала первой, пропали бы, хотя их токены уже напечатаны, а код — 0.
// Здесь разом заводят пары, меняют права, выпускают новый токен и убирают: в
// списке — всё, что каждая команда назвала сделанным, и токены — тех самых людей.
func TestCommandsAtOnceLoseNobody(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	for _, args := range [][]string{{"-name", "ivanov", "-access", "llm"}, {"-name", "kim", "-access", "llm"}, {"-name", "lee", "-access", "llm"}} {
		if code, _, errs := usersRun(t, "", append([]string{"add", "-file", path}, args...)...); code != 0 {
			t.Fatal(errs)
		}
	}
	const pairs = 12
	var wg sync.WaitGroup
	tokens := make([][]string, pairs)
	var renewed string
	do := func(args ...string) string {
		code, out, errs := usersRun(t, "", append(args, "-file", path)...)
		if code != 0 {
			t.Errorf("%q: %d %s", args, code, errs)
		}
		return out
	}
	for i := range pairs {
		wg.Go(func() {
			tokens[i] = strings.Fields(do("add", "-name", fmt.Sprintf("p%d", i), "-access", "view", "-agent-access", "llm"))
		})
	}
	wg.Go(func() { do("access", "-name", "ivanov", "-access", "llm,pg-shop") })
	wg.Go(func() { renewed = strings.TrimSpace(do("renew", "-name", "kim")) })
	wg.Go(func() { do("revoke", "-name", "lee") })
	wg.Wait()
	if t.Failed() {
		return
	}
	l := listed(t, path)
	if want := 2*pairs + 2; len(l) != want || l["lee"].Name != "" {
		t.Errorf("%d entries on the list, want %d; lee is on it: %v", len(l), want, l["lee"].Name != "")
	}
	for i, tok := range tokens {
		name := fmt.Sprintf("p%d", i)
		if len(tok) != 2 {
			t.Fatalf("%s: %d tokens", name, len(tok))
		}
		if got, _ := who(t, path, "view", tok[0]); got != name {
			t.Errorf("the token of %s is of %q", name, got)
		}
		if got, _ := who(t, path, "llm", tok[1]); got != name+agentSuffix || l[got].Owner != name {
			t.Errorf("the token of the agent of %s is of %q", name, got)
		}
	}
	if got, _ := who(t, path, "llm", renewed); got != "kim" {
		t.Errorf("the new token of kim is of %q", got)
	}
	if !slices.Equal(l["ivanov"].Access, []string{"llm", "pg-shop"}) {
		t.Errorf("ivanov may use %v", l["ivanov"].Access)
	}
}

// ⭐ P-1136: команду, которую называет отказ, вставляют в терминал сервера, а значения
// в ней — из таблицы, которую составлял кто угодно. Службы и отделы, каких не
// бывает, до команды не доходят: отказ называет строку и ячейку. А почта бывает и с
// «$», и с «`», и с кавычкой: оболочка отдаёт её программе как есть.
func TestATableSaysNothingToTheShell(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	t.Chdir(t.TempDir())
	refused := func(access, sees, email string) string {
		t.Helper()
		var sheet strings.Builder
		w := csv.NewWriter(&sheet)
		w.WriteAll([][]string{{"name", "access", "department", "sees", "email"}, {"petrova", access, "Sales", sees, email}})
		code, out, errs := usersRun(t, sheet.String(), append([]string{"issue", "-csv", "-", "-file", path, "-setup-dir", "people"}, office...)...)
		if code != 1 || out != "" {
			t.Fatalf("%q %q %q: %d %q %s", access, sees, email, code, out, errs)
		}
		return errs
	}
	for _, c := range []struct{ access, sees, want string }{
		{"view", "Sales$(id>x)", `line 2: sees "Sales$(id>x)"`},
		{"view", "`id`", "line 2: sees \"`id`\""},
		{"view", `Sales" & id "`, `line 2: sees "Sales\" & id \""`},
		{"view,$(id>x)", "Sales", `line 2: access "$(id>x)"`},
		{"view,`id`", "Sales", "line 2: access \"`id`\""},
	} {
		if errs := refused(c.access, c.sees, ""); !strings.Contains(errs, c.want) || len(advised(errs)) > 0 {
			t.Errorf("%q, %q: %s; want %s and no command", c.access, c.sees, errs, c.want)
		}
	}
	for _, email := range []string{"petrova@office.kz", "a`id`@office.kz", "$HOME@office.kz", "a!b@office.kz", "o'neil@office.kz", "o'neil$x@office.kz", "r&d*@office.kz"} {
		if !users.ValidEmail(email) {
			t.Fatalf("%s is no email, and the refusal is about that", email)
		}
		want := []string{"users", "add", "-name", "petrova", "-access", "view", "-department", "Sales", "-sees", "Sales", "-email", email,
			"-agent-access", "llm", "-setup", filepath.Join("people", "petrova.essetup")}
		if got := asShell(t, refused("view,llm", "Sales", email)); !slices.Equal(got, want) {
			t.Errorf("%s: the shell gives the program\n%q, want\n%q", email, got, want)
		}
	}
	left, err := os.ReadDir(".")
	if err != nil || len(left) != 1 || left[0].Name() != "people" {
		t.Errorf("the pasted commands left files: %v %v", left, err)
	}
}

// Кавычки команды: простое значение — без них, с пробелом, «*» и запятой — в
// двойных, а в чём оболочка исполнила бы хоть что-то — в одинарных.
func TestQuoted(t *testing.T) {
	for _, c := range []struct{ value, sh, powershell string }{
		{"petrova", "petrova", "petrova"},
		{"people/petrova.essetup", "people/petrova.essetup", "people/petrova.essetup"},
		{"2027-06-30T18:00:00+05:00", `"2027-06-30T18:00:00+05:00"`, `"2027-06-30T18:00:00+05:00"`},
		{"llm,pg-shop", `"llm,pg-shop"`, `"llm,pg-shop"`},
		{"*", `"*"`, `"*"`},
		{"Отдел продаж (Алматы)", `"Отдел продаж (Алматы)"`, `"Отдел продаж (Алматы)"`},
		{"o'neil@office.kz", `"o'neil@office.kz"`, `"o'neil@office.kz"`},
		{"$HOME", `'$HOME'`, `'$HOME'`},
		{"a`id`", "'a`id`'", "'a`id`'"},
		{"o'neil$x", `'o'\''neil$x'`, `'o''neil$x'`},
		{`a"b`, `'a"b'`, `'a"b'`},
		{"a!b", `'a!b'`, `"a!b"`},
		{`C:\people\petrova.essetup`, `'C:\people\petrova.essetup'`, `"C:\people\petrova.essetup"`},
		{"папка “x’", `"папка “x’"`, `'папка “x’’'`},
		{"@boss", "@boss", `"@boss"`},
	} {
		if got := quotedFor(false, c.value); got != c.sh {
			t.Errorf("sh: %s as %s, want %s", c.value, got, c.sh)
		}
		if got := quotedFor(true, c.value); got != c.powershell {
			t.Errorf("PowerShell: %s as %s, want %s", c.value, got, c.powershell)
		}
	}
}

// asShell — что получает программа, когда команду «esgate users …» из errs вставили
// в оболочку этой системы: sh, под Windows — PowerShell. Вместо программы — функция с
// её именем, которая печатает свои параметры.
func asShell(t *testing.T, errs string) []string {
	t.Helper()
	line := ""
	for l := range strings.Lines(errs) {
		if strings.HasPrefix(l, "  esgate users ") {
			line = strings.TrimSpace(l)
		}
	}
	if line == "" {
		t.Fatalf("no command in %s", errs)
	}
	shell, script := []string{"sh"}, "esgate() { for a in \"$@\"; do printf '%s\\n' \"$a\"; done; }\n"+line+"\n"
	if runtime.GOOS == "windows" {
		shell, script = []string{"powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File"}, "function esgate { $args | ForEach-Object { \"$_\" } }\r\n"+line+"\r\n"
	}
	file := filepath.Join(t.TempDir(), "paste.ps1")
	if err := os.WriteFile(file, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(shell[0], append(shell[1:], file)...).CombinedOutput()
	if errors.Is(err, exec.ErrNotFound) {
		t.Skip("no shell here: ", err)
	}
	if err != nil {
		t.Fatalf("%s: %v\n%s", line, err, out)
	}
	return strings.Split(strings.TrimRight(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n"), "\n")
}

// P-1137: токен показывают один раз. Не вышел (stdout шёл в файл, а место на диске
// кончилось) — команда не «сделано», а отказ: кто в списке и чем получить новый
// токен. Файл для машины агента при этом есть: свой токен он несёт сам.
func TestTokenThatCouldNotBePrinted(t *testing.T) {
	dir := t.TempDir()
	path, file := filepath.Join(dir, "users.json"), filepath.Join(dir, "petrova.essetup")
	full := errors.New("no space left on device")
	run := func(args ...string) (int, string) {
		var errb bytes.Buffer
		return usersCmd(append(args, "-file", path), strings.NewReader(""), brokenPipe{full}, &errb, usersNow), errb.String()
	}
	const said = "is on the list, but the token could not be printed: no space left on device (esgate users renew -name "
	if code, errs := run("add", "-name", "ivanov", "-access", "llm"); code != 1 || !strings.Contains(errs, "error: ivanov "+said+"ivanov makes a new one)") {
		t.Errorf("add: %d %s", code, errs)
	}
	if code, errs := run("renew", "-name", "ivanov"); code != 1 || !strings.Contains(errs, "error: ivanov "+said+"ivanov makes a new one)") {
		t.Errorf("renew: %d %s", code, errs)
	}
	if code, errs := run("add", "-name", "kim", "-access", "view", "-agent-access", "llm"); code != 1 || !strings.Contains(errs, "kim "+said+"kim makes") || !strings.Contains(errs, "kim-agent "+said+"kim-agent makes") {
		t.Errorf("both, on the screen: %d %s", code, errs)
	}
	code, errs := run(append([]string{"add", "-name", "petrova", "-access", "view", "-agent-access", "llm", "-setup", file}, office...)...)
	if code != 1 || !strings.Contains(errs, "error: petrova "+said) || strings.Contains(errs, "petrova-agent "+said) {
		t.Errorf("both, with a file: %d %s", code, errs)
	}
	s, err := clientsetup.Read(file)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := who(t, path, "llm", s.Token); got != "petrova-agent" || !ok {
		t.Errorf("the file holds the token of %q", got)
	}
	if l := listed(t, path); len(l) != 5 {
		t.Errorf("the list: %+v", l)
	}
}

// brokenPipe — stdout, в который ничего не ложится.
type brokenPipe struct{ err error }

func (w brokenPipe) Write([]byte) (int, error) { return 0, w.err }
