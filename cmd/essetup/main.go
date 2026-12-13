// Command essetup — настройка машины сотрудника под шлюз evidencestore
// (Windows): машина доверяет сертификату шлюза, Claude Code и Codex шлют
// запросы через шлюз с личным токеном сотрудника. Делает то же, что
// deploy/windows/setup-client.ps1, одной программой: двойной щелчок рядом с
// файлом сотрудника (*.essetup — его пишет esgate users add -setup), ответ
// «Да» на запрос Windows о правах администратора — и машина настроена.
// Окна PowerShell, разрешения на запуск скриптов и набора команды нет.
//
// Что и куда кладётся — internal/clientsetup; саму машину (доверенные корни,
// переменная среды, права администратора) трогает machine (machine_windows.go).
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/clientsetup"
	"github.com/Nikolay1994Kaz/evidencestore/internal/version"
)

const usage = `essetup sets up an employee's Windows machine for the evidencestore gateway:
the machine trusts the gateway's certificate, and Claude Code and Codex send
their requests through the gateway with the employee's personal token.

  essetup                         with the employee's file (NAME.essetup) in the same folder: a double click is enough
  essetup -file ivanov.essetup
  essetup -gateway https://gate.office.example:8443 -token estk_... [-ca-cert office-ca.crt] [-mcp pg-shop:8444,1c-trade:8445]
  essetup -remove

The employee's file is made on the office server, with the person's token:
esgate users add ... -setup ivanov.essetup -gateway https://gate.office.example:8443 -ca office-ca.crt

The program needs administrator rights and asks Windows for them itself.
Started from a window that has them already (a script), it asks nothing and
does not wait for a key at the end.

`

// machine — машина, которую настраивают: то, чего нет в обычных файлах.
type machine interface {
	// Elevated — есть ли у программы права администратора.
	Elevated() bool
	// Elevate запускает программу заново с правами администратора (запрос
	// Windows) и не ждёт её.
	Elevate(args []string) error
	// ClaudeFile — файл управляемых настроек Claude Code.
	ClaudeFile() string
	// AddRoot кладёт сертификат УЦ в доверенные корни машины под именем
	// clientsetup.RootName; added — не лежал ли он там и до того.
	AddRoot(der []byte) (added bool, err error)
	// RemoveRoots убирает корни с именем clientsetup.RootName и называет их.
	RemoveRoots() (subjects []string, err error)
	// HasToken — есть ли в среде машины переменная с токеном.
	HasToken() bool
	// SetToken кладёт токен в среду машины; "" — убирает переменную.
	SetToken(token string) error
	// OwnConsole — окно консоли открыто только для этой программы (двойной
	// щелчок): оно закроется вместе с ней.
	OwnConsole() bool
}

// env — всё, что программа берёт снаружи.
type env struct {
	m              machine
	dir            string // папка программы
	home           string // профиль того, кто запустил
	stdin          io.Reader
	stdout, stderr io.Writer
	probe          func(url string) (string, error)
}

type options struct {
	file, gateway, token, caCert, mcp, codexRoute, userHome string
	noClaude, noCodex, remove, noPause                      bool
}

func main() {
	m, err := newMachine()
	if err != nil {
		fmt.Fprintln(os.Stderr, "essetup:", err)
		os.Exit(1)
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "essetup:", err)
		os.Exit(1)
	}
	home, _ := os.UserHomeDir()
	os.Exit(run(os.Args[1:], env{m: m, dir: filepath.Dir(exe), home: home, stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr, probe: probe}))
}

// probe — ответ службы на GET: её /healthz этой машине по TLS, с корнями,
// которым машина доверяет.
func probe(url string) (string, error) {
	c := &http.Client{Timeout: 15 * time.Second}
	resp, err := c.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status %d", resp.StatusCode)
	}
	return strings.TrimSpace(string(body)), nil
}

// run — код выхода: 0 — сделано (или запущена копия с правами
// администратора), 1 — отказ, 2 — запуск не тот.
func run(args []string, e env) int {
	var o options
	fs := flag.NewFlagSet("essetup", flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	fs.Usage = func() { fmt.Fprint(e.stderr, usage); fs.PrintDefaults() }
	fs.StringVar(&o.file, "file", "", "the employee's file (NAME"+clientsetup.Ext+"); without it, the only such file in the program's folder")
	fs.StringVar(&o.gateway, "gateway", "", "instead of a file: the gateway's address without a path, https://gate.office.example:8443")
	fs.StringVar(&o.token, "token", "", "instead of a file: the employee's personal token (esgate users add prints it)")
	fs.StringVar(&o.caCert, "ca-cert", "", "with -gateway: the CA certificate (PEM or DER) that issued the gateway's certificate; leave it out when the machines trust that CA already")
	fs.StringVar(&o.mcp, "mcp", "", "with -gateway: the MCP servers of the office server, name:port of each, comma-separated")
	fs.StringVar(&o.codexRoute, "codex-route", "", "with -gateway: chatgpt (a ChatGPT sign-in in Codex, the default) or openai (an API key)")
	fs.StringVar(&o.userHome, "user-home", e.home, "the Windows profile whose Codex gets the provider")
	fs.BoolVar(&o.noClaude, "no-claude-code", false, "leave Claude Code alone")
	fs.BoolVar(&o.noCodex, "no-codex", false, "leave Codex alone")
	fs.BoolVar(&o.remove, "remove", false, "take all of it away")
	fs.BoolVar(&o.noPause, "no-pause", false, "do not wait for Enter at the end")
	showVersion := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *showVersion {
		fmt.Fprintln(e.stdout, version.String("essetup"))
		return 0
	}
	// Окно, открытое двойным щелчком, закрылось бы вместе с программой:
	// человек не успел бы прочесть, чем кончилось.
	end := func(code int) int {
		if !o.noPause && e.m.OwnConsole() {
			fmt.Fprint(e.stdout, "\nPress Enter to close this window. ")
			bufio.NewReader(e.stdin).ReadString('\n')
		}
		return code
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(e.stderr, "error: "+format+"\n", a...)
		return end(1)
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(e.stderr, "essetup: unexpected %q\n", fs.Arg(0))
		end(2)
		return 2
	}
	if o.userHome == "" {
		return fail("-user-home: the Windows profile whose Codex gets the provider")
	}

	var s *clientsetup.Setup
	if !o.remove {
		var err error
		if s, err = setupOf(&o, e.dir); err != nil {
			return fail("%v", err)
		}
	}

	if !e.m.Elevated() {
		fmt.Fprintln(e.stdout, "Administrator rights are needed: the settings go where a user of the machine cannot change them. Windows asks for them now.")
		if err := e.m.Elevate(elevatedArgs(&o)); err != nil {
			return fail("administrator rights were not given (%v): start the program again and answer Yes, or ask your administrator to start it", err)
		}
		// Дальше — копия с правами, в своём окне.
		return 0
	}

	say := func(format string, a ...any) { fmt.Fprintf(e.stdout, "== "+format+"\n", a...) }
	if o.remove {
		if err := remove(&o, e, say); err != nil {
			return fail("%v", err)
		}
		fmt.Fprintln(e.stdout, "\nDone: the gateway's settings are off this machine.")
		return end(0)
	}
	warned, err := setup(&o, s, e, say)
	if err != nil {
		return fail("%v", err)
	}
	who := "the employee"
	if s.Name != "" {
		who = s.Name
	}
	fmt.Fprintf(e.stdout, "\nDone: Claude Code and Codex on this machine send their requests through the gateway as %s.\n", who)
	fmt.Fprintln(e.stdout, "Close their windows that are open now and start them again: a program started before does not see the new settings.")
	if o.file != "" {
		fmt.Fprintf(e.stdout, "Delete %s: it holds the token.\n", o.file)
	}
	if warned {
		fmt.Fprintln(e.stdout, "A service did not answer (see the warning above): the settings are written, and requests will not go through until it does.")
	}
	return end(0)
}

// setupOf — настройка из параметров или из файла сотрудника; в o.file
// остаётся полный путь файла, если она из него.
func setupOf(o *options, dir string) (*clientsetup.Setup, error) {
	if o.gateway != "" || o.token != "" {
		if o.file != "" {
			return nil, errors.New("-file, or -gateway and -token: not both")
		}
		s := &clientsetup.Setup{Gateway: o.gateway, Token: o.token, CodexRoute: o.codexRoute}
		for _, m := range strings.FieldsFunc(o.mcp, func(r rune) bool { return r == ',' || r == ' ' }) {
			s.Mcp = append(s.Mcp, m)
		}
		if o.caCert != "" {
			raw, err := os.ReadFile(o.caCert)
			if err != nil {
				return nil, err
			}
			if s.CA, err = clientsetup.CertPEM(raw); err != nil {
				return nil, fmt.Errorf("-ca-cert %s: %w", o.caCert, err)
			}
		}
		if err := s.Check(); err != nil {
			return nil, err
		}
		return s, nil
	}
	if o.caCert != "" || o.mcp != "" || o.codexRoute != "" {
		return nil, errors.New("-ca-cert, -mcp and -codex-route go with -gateway and -token; with a file, they are in the file")
	}
	if o.file == "" {
		found, _ := filepath.Glob(filepath.Join(dir, "*"+clientsetup.Ext))
		sort.Strings(found)
		switch len(found) {
		case 0:
			return nil, fmt.Errorf("no employee's file (NAME%s) in %s: put the file your administrator gave you next to the program and start it again (essetup -h shows the other ways)", clientsetup.Ext, dir)
		case 1:
			o.file = found[0]
		default:
			return nil, fmt.Errorf("%d employee's files in %s (%s): keep the one for this machine, or name it with -file", len(found), dir, strings.Join(baseNames(found), ", "))
		}
	}
	abs, err := filepath.Abs(o.file)
	if err != nil {
		return nil, err
	}
	o.file = abs
	return clientsetup.Read(o.file)
}

func baseNames(paths []string) []string {
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = filepath.Base(p)
	}
	return out
}

// elevatedArgs — параметры копии с правами администратора. Она может идти
// под другой учётной записью (сотрудник не администратор, пароль ввёл
// администратор) и из другой папки: профиль сотрудника и файл называются
// полными путями.
func elevatedArgs(o *options) []string {
	args := []string{"-user-home", o.userHome}
	switch {
	case o.remove:
		args = append(args, "-remove")
	case o.file != "":
		args = append(args, "-file", o.file)
	default:
		args = append(args, "-gateway", o.gateway, "-token", o.token)
		if o.caCert != "" {
			if abs, err := filepath.Abs(o.caCert); err == nil {
				o.caCert = abs
			}
			args = append(args, "-ca-cert", o.caCert)
		}
		if o.mcp != "" {
			args = append(args, "-mcp", o.mcp)
		}
		if o.codexRoute != "" {
			args = append(args, "-codex-route", o.codexRoute)
		}
	}
	if o.noClaude {
		args = append(args, "-no-claude-code")
	}
	if o.noCodex {
		args = append(args, "-no-codex")
	}
	if o.noPause {
		args = append(args, "-no-pause")
	}
	return args
}

// writeFile — файл настроек: UTF-8 без метки порядка байтов (Claude Code и
// Codex её не ждут), папка создаётся.
func writeFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func codexFile(o *options) string { return filepath.Join(o.userHome, ".codex", "config.toml") }

// setup настраивает машину; warned — служба не ответила этой машине.
func setup(o *options, s *clientsetup.Setup, e env, say func(string, ...any)) (warned bool, err error) {
	if s.CA != "" {
		roots, err := s.Roots()
		if err != nil {
			return false, err
		}
		for _, r := range roots {
			added, err := e.m.AddRoot(r.DER)
			if err != nil {
				return false, fmt.Errorf("the CA %s is not added to the machine's trusted roots: %w", r.Subject, err)
			}
			if added {
				say("the CA %s is among the trusted roots now (thumbprint %s)", r.Subject, r.Thumbprint)
			} else {
				say("the CA %s is among the trusted roots already", r.Subject)
			}
		}
	}
	servers := s.Servers()
	names := make([]string, len(servers))
	for i, m := range servers {
		names[i] = m.Name
	}
	if !o.noClaude {
		path := e.m.ClaudeFile()
		if err := writeFile(path, clientsetup.ClaudeSettings(s)); err != nil {
			return false, fmt.Errorf("Claude Code: %w", err)
		}
		say("Claude Code: %s", path)
		if len(servers) > 0 {
			say("Claude Code: the MCP servers %s (Claude Code 2.1.259 or later; /mcp lists them under Managed MCPs)", strings.Join(names, ", "))
		}
	}
	if !o.noCodex {
		path := codexFile(o)
		old, err := os.ReadFile(path)
		if err == nil {
			// Прежний файл остаётся рядом: в нём мог быть свой поставщик.
			err = writeFile(path+".bak", old)
		} else if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		if err == nil {
			err = writeFile(path, []byte(clientsetup.CodexConfig(string(old), s)))
		}
		if err == nil {
			err = e.m.SetToken(s.Token)
		}
		if err != nil {
			return false, fmt.Errorf("Codex: %w", err)
		}
		say("Codex: %s, and %s in the machine's environment (for programs started from now on)", path, clientsetup.TokenEnv)
		if len(servers) > 0 {
			say("Codex: the MCP servers %s", strings.Join(names, ", "))
		}
	}
	// Проба: шлюз отвечает этой машине по TLS. Токен она не проверяет: его
	// проверит первый запрос.
	base := s.Base()
	if body, err := e.probe(base + "/healthz"); err != nil {
		warned = true
		fmt.Fprintf(e.stderr, "warning: the gateway did not answer over TLS at %s/healthz: %v. If the certificate is the reason, the employee's file needs the CA that issued it (esgate users add -setup ... -ca).\n", base, err)
	} else {
		say("the gateway answers: %s", body)
	}
	for _, m := range servers {
		health := strings.TrimSuffix(m.URL, "/mcp") + "/healthz"
		if body, err := e.probe(health); err != nil {
			warned = true
			fmt.Fprintf(e.stderr, "warning: the MCP server %s did not answer over TLS at %s: %v. Its port may be closed in the server's firewall, or it listens on a loopback address.\n", m.Name, health, err)
		} else {
			say("the MCP server %s answers: %s", m.Name, body)
		}
	}
	return warned, nil
}

// remove убирает с машины всё, что положила настройка (эта программа или
// setup-client.ps1): файл Claude Code, переменную с токеном, своё в
// config.toml и корни со своим именем.
func remove(o *options, e env, say func(string, ...any)) error {
	path := e.m.ClaudeFile()
	if err := os.Remove(path); err == nil {
		say("removed %s", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if e.m.HasToken() {
		if err := e.m.SetToken(""); err != nil {
			return err
		}
		say("removed the environment variable %s", clientsetup.TokenEnv)
	}
	codex := codexFile(o)
	if old, err := os.ReadFile(codex); err == nil {
		if text, changed := clientsetup.CodexWithout(string(old)); changed {
			if err := writeFile(codex, []byte(text)); err != nil {
				return err
			}
			say("removed the provider %s and the MCP servers of %s from %s", clientsetup.Provider, clientsetup.TokenEnv, codex)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// Только корни, которые положила настройка: у них её имя.
	subjects, err := e.m.RemoveRoots()
	for _, s := range subjects {
		say("removed the CA %s from the trusted roots", s)
	}
	return err
}
