// esme — журнал для себя: что ваш Claude Code и Codex делали на этом
// компьютере, кто им это разрешил, и возврат файлов, которые они изменили или
// стёрли. Одна команда вместо шлюза, страницы и их настроек (DECISIONS, п. 135).
//
//	esme            включить (если ещё не включён) и открыть журнал в браузере
//	esme undo       что агенты сделали с файлами; esme undo N — вернуть
//	esme status     что работает и сколько хранится
//	esme off        снять настройки и остановить; журнал и копии остаются
//
// Внутри — те же части, что в офисе: приём журнала клиентов (internal/llmgate),
// страница (internal/view) — в одном процессе на петле, со своим ключом и одним
// человеком в списке. Клиенты ходят к своим моделям сами, как и ходили: esme
// стоит не на пути, а рядом, и выключенный работе не мешает. Файлы сохраняет не
// служба, а хук клиента (internal/fileundo): до вызова инструмента и после него.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/openurl"
	"github.com/Nikolay1994Kaz/evidencestore/internal/version"
)

// env — всё, что программа берёт снаружи.
type env struct {
	home           string
	dir            string // папка esme; "" — обычная (dataDir)
	exe            string // сама программа
	goos           string
	port           int // порт новой папки esme
	stdin          io.Reader
	stdout, stderr io.Writer
	// ask — есть ли кого спросить: ввод — терминал.
	ask    bool
	getenv func(string) string
	// look — где программа name (exec.LookPath).
	look func(name string) (string, error)
	// spawn запускает службу (esme run) отдельно от этой программы.
	spawn func(exe string, args []string, log string) error
	open  func(address string) error
	now   func() time.Time
	// managed — файлы управляемых настроек Claude Code: их ставит офис.
	managed []string
}

func main() {
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, "esme:", err)
		os.Exit(1)
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "esme:", err)
		os.Exit(1)
	}
	os.Exit(run(os.Args[1:], env{home: home, exe: exe, goos: runtime.GOOS, port: defaultPort, stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr,
		ask: isTerminal(os.Stdin), getenv: os.Getenv, look: exec.LookPath, spawn: spawn, open: openurl.Open, now: time.Now, managed: managedFiles(runtime.GOOS)}))
}

const usage = `esme keeps a journal of what your Claude Code and Codex do on this computer —
what you asked, what they answered, which commands they ran and who allowed
them — and copies of the files they touch, so that you can take a change back.
Everything stays on this computer.

  esme             turn it on (the first time) and open the journal
  esme undo        what the agents did to files; esme undo N takes change N back
  esme status      what is running and how much is kept
  esme off         take the settings away and stop; the journal and the copies stay

Every command takes -dir FOLDER: where the journal, its key and the copies lie
(by default, in your profile). "esme undo -h" lists what a command takes.
`

// errUsage — вызвано не так: код 2.
var errUsage = errors.New("wrong usage")

// run — код выхода: 0 — сделано, 1 — отказ, 2 — вызвано не так.
func run(args []string, e env) int {
	// Хук без слов: старый Claude Code, который не знает args, зовёт программу
	// без них — и вместо копии файлов открывал бы журнал на каждый вызов.
	if len(args) == 0 && e.getenv("CLAUDE_PROJECT_DIR") != "" && !e.ask {
		args = []string{"hook", "claude-code"}
	}
	commands := map[string]func([]string, env) error{
		"": cmdOn, "on": cmdOn, "undo": cmdUndo, "status": cmdStatus, "off": cmdOff, "run": cmdRun, "hook": cmdHook,
	}
	name := ""
	if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
		name, args = args[0], args[1:]
	}
	switch {
	case name == "" && len(args) > 0 && slices.Contains([]string{"-version", "--version"}, args[0]):
		fmt.Fprintln(e.stdout, version.String("esme"))
		return 0
	case name == "" && len(args) > 0 && slices.Contains([]string{"-h", "-help", "--help"}, args[0]), name == "help":
		fmt.Fprint(e.stdout, usage)
		return 0
	}
	cmd := commands[name]
	if cmd == nil {
		fmt.Fprintf(e.stderr, "esme: no command %q\n\n%s", name, usage)
		return 2
	}
	switch err := cmd(args, e); {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return 0
	case errors.Is(err, errUsage):
		if err != errUsage {
			fmt.Fprintln(e.stderr, "esme:", err)
		}
		return 2
	default:
		fmt.Fprintln(e.stderr, "esme:", err)
		return 1
	}
}

// flags — разбор параметров команды name: общий -dir и свои.
func flags(name string, e *env, args []string, own func(*flag.FlagSet)) ([]string, error) {
	fs := flag.NewFlagSet("esme "+name, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	fs.StringVar(&e.dir, "dir", e.dir, "the folder of esme: its journal, its key and the copies of files (by default, in this user's profile)")
	if own != nil {
		own(fs)
	}
	// Номер можно назвать и до параметров: esme undo 3 -yes.
	var words []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, errUsage
		}
		if fs.NArg() == 0 {
			break
		}
		words, args = append(words, fs.Arg(0)), fs.Args()[1:]
	}
	if e.dir == "" {
		e.dir = dataDir(e.goos, e.home, e.getenv)
	}
	var err error
	e.dir, err = filepath.Abs(e.dir)
	return words, err
}

// dataDir — папка esme в профиле человека.
func dataDir(goos, home string, getenv func(string) string) string {
	switch goos {
	case "windows":
		if d := getenv("LOCALAPPDATA"); d != "" {
			return filepath.Join(d, "evidencestore", "me")
		}
		return filepath.Join(home, "AppData", "Local", "evidencestore", "me")
	case "darwin":
		return filepath.Join(home, "Library", "Application Support", "evidencestore", "me")
	}
	if d := getenv("XDG_DATA_HOME"); filepath.IsAbs(d) {
		return filepath.Join(d, "evidencestore", "me")
	}
	return filepath.Join(home, ".local", "share", "evidencestore", "me")
}

// managedFiles — где офис держит управляемые настройки Claude Code: они сильнее
// настроек человека, и esme поверх них работать не будет.
func managedFiles(goos string) []string {
	const name = "managed-settings.d"
	switch goos {
	case "windows":
		return []string{filepath.Join(os.Getenv("ProgramFiles"), "ClaudeCode", name, "evidencestore.json")}
	case "darwin":
		return []string{filepath.Join("/Library/Application Support/ClaudeCode", name, "evidencestore.json")}
	}
	return []string{filepath.Join("/etc/claude-code", name, "evidencestore.json")}
}
