// Command essetup — настройка машины сотрудника под шлюз evidencestore
// (Windows и Linux): машина доверяет сертификату шлюза, Claude Code и Codex
// шлют запросы через шлюз с личным токеном сотрудника. На Windows делает то
// же, что deploy/windows/setup-client.ps1, одной программой: двойной щелчок
// рядом с файлом сотрудника (*.essetup — его пишет esgate users add -setup),
// ответ «Да» на запрос Windows о правах администратора — и машина настроена.
// Окна PowerShell, разрешения на запуск скриптов и набора команды нет. На
// Linux — одна команда: sudo ./essetup рядом с тем же файлом (п. 115).
//
// Что и куда кладётся — internal/clientsetup; саму машину (доверенные корни,
// переменная среды, права администратора, владельцы файлов) трогает machine
// (machine_windows.go, machine_linux.go).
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
	"github.com/Nikolay1994Kaz/evidencestore/internal/openurl"
	"github.com/Nikolay1994Kaz/evidencestore/internal/version"
)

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
	// Rights — что сказать перед запросом прав администратора и чем
	// кончить, если их не дали (%v — причина).
	Rights() (ask, refused string)
	// InlineToken — токен пишется в сам config.toml у Codex, а не в среду
	// машины (clientsetup.CodexConfig, inline).
	InlineToken() bool
	// Owner — владелец профиля home, которому отдаются его файлы. Профиля нет
	// — ошибка: она — до любой записи (P-869).
	Owner(home string) (owner, error)
	// Give отдаёт только что созданный файл или папку профиля (f, путь name —
	// для слов ошибки) владельцу o с правами mode: программа идёт от
	// администратора, а в файле токен. Там, где файлы профиля и так его, —
	// ничего.
	Give(f *os.File, name string, o owner, mode os.FileMode) error
	// ForOwner оставляет только что созданный файл управляемых настроек у
	// администратора и даёт читать его только владельцу профиля o: в нём
	// токен. Там, где этого не сделать, — ничего.
	ForOwner(f *os.File, name string, o owner) error
	// Readable — прежний файл профиля fi программа может читать от
	// администратора: он такой, какой владелец профиля o прочёл бы и сам, а
	// не чужой файл, подложенный жёсткой ссылкой (P-864).
	Readable(fi os.FileInfo, o owner) bool
	// Owns — папка fi в профиле принадлежит владельцу профиля o: в неё
	// программа пишет. Там, где файлы профиля и так его, — всегда.
	Owns(fi os.FileInfo, o owner) bool
	// Fresh — папка fi в профиле — администратора (её завела программа) и на
	// том же диске, что профиль profile, а не точка монтирования: пустую
	// такую программа может отдать владельцу. Там, где отдавать нечего, —
	// никогда.
	Fresh(fi, profile os.FileInfo) bool
	// ProfileNote — замечание о профиле home, если с ним настройка дойдёт не
	// до того человека; "" — замечаний нет.
	ProfileNote(home string) string
}

// env — всё, что программа берёт снаружи.
type env struct {
	m              machine
	dir            string // папка программы
	home           string // профиль того, кто запустил
	stdin          io.Reader
	stdout, stderr io.Writer
	probe          func(url string) (string, error)
	// fetch — тело ответа на GET (statusError — ответ не 200); nil — без
	// расширения браузера.
	fetch func(url string) ([]byte, error)
	// exe — сама программа: её копию запускает браузер (browser.go).
	exe string
	// Свой журнал (journal.go): переменная среды, билет входа у страницы,
	// адрес — в браузер.
	getenv func(name string) string
	pass   func(base, token string) (string, error)
	open   func(address string) error
}

type options struct {
	file, gateway, token, caCert, mcp, codexRoute, userHome string
	noClaude, noCodex, remove, noPause, observe, user       bool
	noBrowser                                               bool
	journal                                                 string
}

func main() {
	// Браузер спрашивает адрес шлюза и токен для расширения (browser.go): до
	// всего остального — ни прав, ни окна, ни слов.
	if hostLaunch(os.Args[1:]) {
		os.Exit(host(os.Args[1], os.Stdin, os.Stdout, userHome()))
	}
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
	os.Exit(run(os.Args[1:], env{m: m, dir: filepath.Dir(exe), home: userHome(), stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr, probe: probe, fetch: fetch, exe: exe,
		getenv: os.Getenv, pass: openurl.Pass, open: openurl.Open}))
}

// statusError — служба ответила не 200.
type statusError struct{ code int }

func (e statusError) Error() string { return fmt.Sprintf("status %d", e.code) }

// fetch — тело ответа службы на GET (до 64 КиБ), по TLS с корнями, которым
// машина доверяет.
func fetch(url string) ([]byte, error) {
	c := &http.Client{Timeout: 15 * time.Second}
	resp, err := c.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, statusError{resp.StatusCode}
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64<<10))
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
	fs.StringVar(&o.userHome, "user-home", e.home, "the profile (home folder) of the person whose Codex gets the provider")
	fs.BoolVar(&o.noClaude, "no-claude-code", false, "leave Claude Code alone")
	fs.BoolVar(&o.noCodex, "no-codex", false, "leave Codex alone")
	fs.BoolVar(&o.noBrowser, "no-browser", false, "with -user: leave the browser alone (the browser extension gets the gateway's address and the token from this program)")
	fs.BoolVar(&o.observe, "observe", false, "observation only: Claude Code and Codex go to their models themselves and send their log to the gateway; when the gateway is down they keep working, without the log (the employee's file can say so itself)")
	fs.BoolVar(&o.user, "user", false, "without administrator rights, for a logon script of a group policy: only the settings in this person's own profile (~/.claude/settings.json, ~/.codex/config.toml), which they can change; no CA, nothing of the machine's, no MCP servers for Claude Code")
	fs.StringVar(&o.journal, "journal", "", "open this person's own journal in the browser, signed in: the address of the page, https://view.office.example:8096 (the page's own_journal must be on). Changes nothing on the machine")
	fs.BoolVar(&o.remove, "remove", false, "take all of it away (with -user: what -user put into the profile)")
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
		return fail("-user-home: the profile (home folder) of the person whose Codex gets the provider")
	}

	if o.journal != "" {
		return end(openJournal(&o, e))
	}

	var s *clientsetup.Setup
	if !o.remove {
		var err error
		if s, err = setupOf(&o, e.dir); err != nil {
			return fail("%v", err)
		}
	}

	say := func(format string, a ...any) { fmt.Fprintf(e.stdout, "== "+format+"\n", a...) }
	if o.user {
		return end(runUser(&o, s, e, say))
	}
	if !e.m.Elevated() {
		ask, refused := e.m.Rights()
		fmt.Fprintln(e.stdout, ask)
		if err := e.m.Elevate(elevatedArgs(&o)); err != nil {
			return fail(refused, err)
		}
		// Дальше — копия с правами: на Windows в своём окне, на Linux — вместо
		// этой программы (сюда она не возвращается).
		return 0
	}

	if o.remove {
		if err := remove(&o, e, say); err != nil {
			return fail("%v", err)
		}
		fmt.Fprintln(e.stdout, "\nDone: the gateway's settings are off this machine.")
		return end(0)
	}
	if note := e.m.ProfileNote(o.userHome); note != "" {
		fmt.Fprintln(e.stderr, "warning: "+note)
	}
	warned, err := setup(&o, s, e, say)
	if err != nil {
		return fail("%v", err)
	}
	who := "the employee"
	if s.Name != "" {
		who = s.Name
	}
	if s.Observe() {
		fmt.Fprintf(e.stdout, "\nDone: Claude Code and Codex on this machine go to their models themselves and send their log to the gateway as %s.\n", who)
		fmt.Fprintln(e.stdout, "When the gateway does not answer, they keep working, and what they do then is not in the journal.")
	} else {
		fmt.Fprintf(e.stdout, "\nDone: Claude Code and Codex on this machine send their requests through the gateway as %s.\n", who)
	}
	fmt.Fprintln(e.stdout, "Close their windows that are open now and start them again: a program started before does not see the new settings.")
	if !o.noClaude && !s.Observe() {
		// Приложение, в которое вошли аккаунтом, адреса шлюза не берёт, а
		// allowedProviders читает: вкладка Code отказывает (P-914).
		fmt.Fprintln(e.stdout, "The Code tab of the Claude desktop app refuses to work with these settings: use Claude Code in a terminal or in VS Code, or the app's gateway mode with an API key.")
	}
	if !o.noCodex {
		// Codex 0.179: окно терминала говорит с фоновым процессом, и тот живёт
		// с настройками, с которыми запущен (P-975).
		fmt.Fprintln(e.stdout, "Codex may also keep a process of its own in the background, with the settings it started with: `codex app-server daemon stop` ends it, and so does a restart of the computer.")
		if !e.m.InlineToken() && !s.Observe() {
			// Токен — в среде машины, а Codex, запущенный из окна, открытого
			// до настройки, её прежней и видит: 12 отказов подряд (P-916).
			fmt.Fprintln(e.stdout, "Restart the computer before you use Codex: its token is in a variable of this machine, and a program started from what was open before may run without it. The gateway then answers 403, \"this gateway needs your personal token\".")
		}
	}
	if o.file != "" {
		fmt.Fprintf(e.stdout, "Delete %s: it holds the token.\n", o.file)
	}
	if warned {
		if s.Observe() {
			fmt.Fprintln(e.stdout, "A service did not answer (see the warning above): the settings are written, and until it does, the agents work without the journal.")
		} else {
			fmt.Fprintln(e.stdout, "A service did not answer (see the warning above): the settings are written, and requests will not go through until it does.")
		}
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
		if o.observe {
			s.Mode = clientsetup.ModeObserve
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
	s, err := clientsetup.Read(o.file)
	if err == nil && o.observe {
		// Файл, выпущенный для работы через шлюз, ставится и наблюдением.
		s.Mode = clientsetup.ModeObserve
	}
	return s, err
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
	if o.observe && !o.remove {
		args = append(args, "-observe")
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

func codexFile(o *options) string { return filepath.Join(o.userHome, ".codex", "config.toml") }

// setup настраивает машину; warned — служба не ответила этой машине.
// Файлы настроек — UTF-8 без метки порядка байтов (Claude Code и Codex её не
// ждут), пишутся через files.go.
func setup(o *options, s *clientsetup.Setup, e env, say func(string, ...any)) (warned bool, err error) {
	// Профиль — до всякой записи: с неверным профилем (опечатка в
	// -user-home) не остаётся ни файла с токеном, открытого всем, ни
	// полунастроенной машины (P-869).
	own, err := e.m.Owner(o.userHome)
	if err != nil {
		return false, err
	}
	// И сторона Codex — до корней и файла Claude Code: отказ по .codex (ссылка
	// из профиля, чужая папка или файл) не оставляет машину настроенной
	// наполовину.
	if !o.noCodex {
		// Наблюдение пишет в config.toml свою таблицу [otel], а Codex берёт
		// одну: чужая (телеметрия самого человека) — отказ до всякой записи.
		var foreign error
		look := func(old string, _ bool) (string, bool) {
			if s.Observe() && clientsetup.CodexForeignOtel(old) {
				foreign = fmt.Errorf("%s has an [otel] table of its own (its telemetry goes elsewhere), and observation needs its own one there: take that table away, or set the machine up with -no-codex", codexFile(o))
			}
			return "", false
		}
		if _, err := editCodex(o, e.m, own, codexCheck, look); err != nil {
			return false, fmt.Errorf("Codex: %w", err)
		}
		if foreign != nil {
			return false, fmt.Errorf("Codex: %w", foreign)
		}
	}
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
		if err := writeClaude(path, clientsetup.ClaudeSettings(s), e.m, own); err != nil {
			return false, fmt.Errorf("Claude Code: %w", err)
		}
		if s.Observe() {
			say("Claude Code: %s (observation: it goes to its model itself and sends its log to %s)", path, s.Telemetry())
		} else {
			say("Claude Code: %s", path)
		}
		if len(servers) > 0 {
			say("Claude Code: the MCP servers %s (Claude Code 2.1.259 or later; /mcp lists them under Managed MCPs)", strings.Join(names, ", "))
		}
	}
	if !o.noCodex {
		path := codexFile(o)
		// В режиме наблюдения токен — в самом config.toml везде: в заголовке
		// [otel] переменную среды не подставить.
		inline := e.m.InlineToken() || s.Observe()
		// Папку и файлы в профиле человека программа заводит от
		// администратора: они отдаются владельцу профиля (files.go).
		_, err := editCodex(o, e.m, own, codexSetup, func(old string, _ bool) (string, bool) {
			return clientsetup.CodexConfig(old, s, inline), true
		})
		switch {
		case err != nil:
		case !inline:
			err = e.m.SetToken(s.Token)
		case e.m.HasToken():
			// Переменная прежней настройки через шлюз больше не нужна.
			if err = e.m.SetToken(""); err == nil {
				say("removed the environment variable %s: the token is in the file now", clientsetup.TokenEnv)
			}
		}
		if err != nil {
			return false, fmt.Errorf("Codex: %w", err)
		}
		switch {
		case s.Observe():
			say("Codex: %s, with the token in it (observation: it goes to its model itself and sends its log to %s)", path, s.Telemetry())
		case inline:
			say("Codex: %s, with the token in it: only the owner of the profile reads the file", path)
		default:
			say("Codex: %s, and %s in the machine's environment (for programs started from now on)", path, clientsetup.TokenEnv)
		}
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
		if s.Observe() {
			fmt.Fprintln(e.stderr, "warning: in observation the agents work without the gateway, so nothing stops them: only the journal misses what they do.")
		}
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
// config.toml и корни со своим именем. Что не убралось, не мешает убрать
// остальное: ошибки — все вместе в конце.
func remove(o *options, e env, say func(string, ...any)) error {
	var errs []error
	path := e.m.ClaudeFile()
	if err := os.Remove(path); err == nil {
		say("removed %s", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	if e.m.HasToken() {
		if err := e.m.SetToken(""); err != nil {
			errs = append(errs, err)
		} else {
			say("removed the environment variable %s", clientsetup.TokenEnv)
		}
	}
	codex := codexFile(o)
	// Профиля или .codex нет — нет и config.toml, и ничего не заводится. Есть
	// — файл меняется так же, как при настройке: внутри профиля и не через
	// ссылку (P-864).
	if own, err := e.m.Owner(o.userHome); err == nil {
		changed, err := editCodex(o, e.m, own, codexRemove, func(old string, had bool) (string, bool) {
			if !had {
				return "", false
			}
			return clientsetup.CodexWithout(old)
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("Codex: %w", err))
		} else if changed {
			// Чьи серверы MCP убраны: там, где токен лежит в самом файле,
			// переменной с ним нет.
			whose := "of " + clientsetup.TokenEnv
			if e.m.InlineToken() {
				whose = "with the gateway's token"
			}
			say("removed the provider %s, the telemetry table [otel] and the MCP servers %s from %s (what is there of them)", clientsetup.Provider, whose, codex)
		}
	} else if _, serr := os.Stat(o.userHome); !errors.Is(serr, os.ErrNotExist) {
		errs = append(errs, err)
	}
	// Только корни, которые положила настройка: у них её имя.
	subjects, err := e.m.RemoveRoots()
	for _, s := range subjects {
		say("removed the CA %s from the trusted roots", s)
	}
	if err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
