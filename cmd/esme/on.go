package main

// esme, esme status, esme off.

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Nikolay1994Kaz/evidencestore/internal/clientsetup"
	"github.com/Nikolay1994Kaz/evidencestore/internal/fileundo"
	"github.com/Nikolay1994Kaz/evidencestore/internal/openurl"
	"github.com/Nikolay1994Kaz/evidencestore/internal/version"
)

// program — копия программы, которую зовут хуки: сама она могла быть запущена
// из загрузок, и оттуда её уберут.
func (m *me) program(goos string) string {
	if goos == "windows" {
		return m.path("bin", "esme.exe")
	}
	return m.path("bin", "esme")
}

// install кладёт копию exe на место; прежняя служба к этому мигу остановлена,
// если копия другая.
func (m *me) install(exe, goos string) (string, error) {
	dst := m.program(goos)
	if exe == dst {
		return dst, nil
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		return "", err
	}
	if old, err := os.ReadFile(dst); err == nil && string(old) == string(data) {
		return dst, nil
	}
	if _, ok, _ := m.running(); ok {
		if err := m.stop(); err != nil { // Windows запущенной программы не заменит
			return "", err
		}
	}
	if err := writePrivate(dst, data); err != nil {
		return "", err
	}
	return dst, os.Chmod(dst, 0o700)
}

// cmdOn — esme: включить и открыть журнал.
func cmdOn(args []string, e env) error {
	var noFiles, noBrowser bool
	without := map[string]*bool{}
	var given *flag.FlagSet
	words, err := flags("on", &e, args, func(f *flag.FlagSet) {
		given = f
		f.BoolVar(&noFiles, "no-files", false, "do not keep copies of files: the journal alone; remembered, -no-files=false takes it back")
		for _, c := range clients(e) {
			without[c.id] = f.Bool("no-"+c.id, false, "leave "+c.name+" alone; remembered, -no-"+c.id+"=false takes it back")
		}
		f.BoolVar(&noBrowser, "no-browser", false, "do not open the journal in the browser")
	})
	if err != nil {
		return err
	}
	if len(words) > 0 {
		return fmt.Errorf("%w: %q", errUsage, words[0])
	}
	// Сказанное в прошлый раз остаётся, пока не сказано другое: esme без слов
	// только открывает журнал и копий, от которых отказались, не включает.
	if old, err := load(e.dir); err == nil { // отказ назовёт create
		now := map[string]bool{}
		given.Visit(func(f *flag.Flag) { now[f.Name] = true })
		if !now["no-files"] {
			noFiles = !old.cfg.Files
		}
		for id, v := range without {
			if !now["no-"+id] {
				*v = slices.Contains(old.cfg.Without, id)
			}
		}
	}
	// Кого настраивать — до всякой записи: на машине офиса esme не заводится.
	var use, leave []client
	var skipped []string
	for _, c := range clients(e) {
		if *without[c.id] {
			leave = append(leave, c)
			continue
		}
		if !c.installed(e) {
			skipped = append(skipped, c.name+": not on this computer")
			continue
		}
		why, err := c.taken(e)
		if err != nil {
			return err
		}
		if why != "" {
			skipped = append(skipped, c.name+": left as it is: "+why)
			continue
		}
		use = append(use, c)
	}
	if len(use) == 0 {
		return errors.New("nothing to set up. " + strings.Join(skipped, ". "))
	}
	_, had := os.Lstat(filepath.Join(e.dir, "esme.json"))
	m, err := create(e.dir, e.port)
	if err != nil {
		return err
	}
	m.cfg.Files, m.cfg.Without, m.cfg.Off = !noFiles, nil, false
	for _, c := range leave {
		m.cfg.Without = append(m.cfg.Without, c.id)
	}
	if err := m.save(); err != nil {
		return err
	}
	exe, err := m.install(e.exe, e.goos)
	if err != nil {
		return err
	}
	if err := m.start(e, exe); err != nil {
		return err
	}
	changed := false
	for _, c := range use {
		ch, err := c.on(m, e.goos, true)
		if err != nil {
			return fmt.Errorf("%s: %w", c.name, err)
		}
		changed = changed || ch
	}
	// Настроенный раньше, а теперь не нужный — как был до esme.
	for _, c := range leave {
		if !c.touched() {
			continue
		}
		if _, err := c.off(); err != nil {
			return fmt.Errorf("%s: %w", c.name, err)
		}
		changed, skipped = true, append(skipped, c.name+" is as it was before esme.")
	}
	say := func(format string, a ...any) { fmt.Fprintf(e.stdout, format+"\n", a...) }
	if changed || errors.Is(had, fs.ErrNotExist) {
		m.words(e, use, skipped, say)
	}
	if noBrowser {
		say("The journal is running. `esme` without -no-browser opens it.")
		return nil
	}
	return m.browse(e, exe, say)
}

// words — что включено и что ещё сделать человеку.
func (m *me) words(e env, use []client, skipped []string, say func(string, ...any)) {
	var names []string
	for _, c := range use {
		names = append(names, c.name)
	}
	say("esme is on for %s. What they do from their next start on is in the journal; it stays on this computer, in\n  %s", strings.Join(names, " and "), m.dir)
	if m.cfg.Files {
		say("Copies of the files they are about to change are kept there too: `esme undo` shows the changes and takes them back.")
	}
	for _, s := range skipped {
		say("%s", s)
	}
	say("Start again the ones that are open now: a program started earlier does not see the new settings.")
	if slices.ContainsFunc(use, func(c client) bool { return c.id == clientsetup.Codex }) {
		say("Codex also keeps a process in the background with its old settings: `codex app-server daemon stop` ends it.")
		lost := "it does not start the journal after a restart of the computer"
		if m.cfg.Files {
			lost = "no copies of files are kept"
		}
		say("At its next start Codex asks whether to trust the hooks of esme (\"Hooks need review\"): without them it works as before, but %s.", lost)
	}
	say("`esme off` takes all of this away.")
}

// browse открывает журнал в браузере, уже со входом. Служба, чью программу
// только что заменили, кончается сама (poll) — может и между start и этим
// запросом: тогда её запускают ещё раз.
func (m *me) browse(e env, exe string, say func(string, ...any)) error {
	pass, err := openurl.Pass(m.address(), m.token)
	if err != nil {
		if again := m.start(e, exe); again != nil {
			return errors.Join(err, again)
		}
		if pass, err = openurl.Pass(m.address(), m.token); err != nil {
			return err
		}
	}
	link := m.address() + "/#pass=" + pass
	if err := e.open(link); err != nil {
		say("The browser did not open (%v). Open this link yourself, within a minute; it works once:\n%s", err, link)
		return nil
	}
	say("The journal is open in the browser: %s", m.address())
	return nil
}

// cmdOff — esme off: снять настройки и остановить службу. Журнал и копии —
// вещь человека: их убирает он сам.
func cmdOff(args []string, e env) error {
	words, err := flags("off", &e, args, nil)
	if err != nil {
		return err
	}
	if len(words) > 0 {
		return fmt.Errorf("%w: %q", errUsage, words[0])
	}
	var errs []error
	for _, c := range clients(e) {
		changed, err := c.off()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", c.name, err))
		} else if changed {
			fmt.Fprintf(e.stdout, "%s is as it was before esme.\n", c.name)
		}
	}
	m, err := load(e.dir)
	switch {
	case errors.Is(err, errOff):
		fmt.Fprintln(e.stdout, "esme is off.")
		return errors.Join(errs...)
	case err != nil:
		return errors.Join(append(errs, err)...)
	}
	// Сначала запись: открытый сейчас клиент зовёт хук с каждой командой, и он
	// поднял бы службу снова.
	m.cfg.Off = true
	errs = append(errs, m.save())
	if _, ok, _ := m.running(); ok {
		errs = append(errs, m.stop())
	}
	fmt.Fprintf(e.stdout, "esme is off. The journal and the copies of files are still in\n  %s\nIf you do not need them, delete this folder once the agents that are open now are closed: they still call the program in it.\n", m.dir)
	return errors.Join(errs...)
}

// cmdStatus — esme status.
func cmdStatus(args []string, e env) error {
	words, err := flags("status", &e, args, nil)
	if err != nil {
		return err
	}
	if len(words) > 0 {
		return fmt.Errorf("%w: %q", errUsage, words[0])
	}
	m, err := load(e.dir)
	if err != nil {
		return err
	}
	say := func(format string, a ...any) { fmt.Fprintf(e.stdout, format+"\n", a...) }
	switch ver, ok, err := m.running(); {
	case m.cfg.Off:
		say("esme is off: `esme` turns it on again.")
	case ok && ver != version.String("esme"):
		say("The journal is running at %s, in another version (%s): `esme` starts this one.", m.address(), ver)
	case ok:
		say("The journal is running at %s.", m.address())
	case err != nil:
		say("The journal is not running: %v. `esme` starts it at another port.", err)
	default:
		say("The journal is not running: it starts with the next conversation, or with `esme`.")
	}
	for _, c := range clients(e) {
		if m.cfg.Off {
			break
		}
		line, err := c.status(m, e)
		if err != nil {
			line = err.Error()
		}
		say("%s: %s.", c.name, line)
	}
	s := fileundo.Open(m.path("files"), e.home, fileundo.Limits{})
	kept, err := s.Size()
	if err != nil {
		return err
	}
	if kept.Changes+kept.Folders > 0 {
		say("Copies of files: %s, %s that can be taken back, %s.", size(kept.Bytes), count(kept.Changes, "change"), count(kept.Folders, "folder"))
	}
	for _, f := range kept.Big {
		say("  %s is not copied as a whole: %s. Only what a command names is.", f.Path, f.Why)
	}
	say("Everything is in %s", m.dir)
	return nil
}

// status — настроен ли клиент, словами.
func (c *client) status(m *me, e env) (string, error) {
	switch {
	case !c.installed(e):
		return "not on this computer", nil
	case slices.Contains(m.cfg.Without, c.id):
		return "left alone, as you asked: `esme -no-" + c.id + "=false` takes it in", nil
	}
	if why, err := c.taken(e); err != nil || why != "" {
		return "left as it is: " + why, err
	}
	switch changed, err := c.on(m, e.goos, false); {
	case err != nil:
		return "", err
	case changed && !c.touched():
		return "not set up: `esme` does it", nil
	case changed:
		return "its settings are not the ones of this journal: `esme` puts them right", nil
	case !m.cfg.Files:
		return "in the journal, without copies of files", nil
	}
	return "in the journal, with copies of the files it changes", nil
}

// touched — в настройках клиента есть что-то от esme.
func (c *client) touched() bool {
	settings, _ := readSettings(c.settings())
	hooks, _ := readSettings(c.hooks())
	_, hooked, _, _ := clientsetup.HooksWithout(hooks)
	return hooked || strings.Contains(string(settings), clientsetup.EsmePath+clientsetup.TelemetryPath)
}

// count — «1 file», «3 files».
func count(n int, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %ss", n, one)
}

// size — размер словами.
func size(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%d KB", n>>10)
	}
	return count(int(n), "byte")
}
