package main

// Настройки клиентов этого человека: журнал OpenTelemetry — службе esme, хуки —
// самой программе. Меняется только своё; прежний файл остаётся рядом, в .bak.
// Настроенное офисом (шлюз или наблюдение evidencestore) и своя телеметрия
// человека не заменяются: об этом сказано, и клиент остаётся как был.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/Nikolay1994Kaz/evidencestore/internal/clientsetup"
)

// client — Claude Code или Codex.
type client struct {
	id, name string
	dir      string // папка его настроек
	program  string // как он называется в PATH
}

func clients(e env) []client {
	codex := e.getenv("CODEX_HOME")
	if codex == "" {
		codex = filepath.Join(e.home, ".codex")
	}
	claude := e.getenv("CLAUDE_CONFIG_DIR")
	if claude == "" {
		claude = filepath.Join(e.home, ".claude")
	}
	return []client{
		{clientsetup.ClaudeCode, "Claude Code", claude, "claude"},
		{clientsetup.Codex, "Codex", codex, "codex"},
	}
}

// installed — клиент на этой машине есть: его папка или он сам.
func (c *client) installed(e env) bool {
	if fi, err := os.Stat(c.dir); err == nil && fi.IsDir() {
		return true
	}
	_, err := e.look(c.program)
	return err == nil
}

// settings, hooks — файлы клиента: журнал и хуки. У Claude Code это один файл.
func (c *client) settings() string {
	if c.id == clientsetup.Codex {
		return filepath.Join(c.dir, "config.toml")
	}
	return filepath.Join(c.dir, "settings.json")
}

func (c *client) hooks() string {
	if c.id == clientsetup.Codex {
		return filepath.Join(c.dir, "hooks.json")
	}
	return c.settings()
}

// taken — почему клиент не настраивается: он уже отдаёт свой журнал кому-то
// другому; "" — настраивается.
func (c *client) taken(e env) (string, error) {
	if c.id == clientsetup.ClaudeCode {
		for _, p := range e.managed {
			if _, err := os.Lstat(p); err == nil {
				return "this computer is set up by your office's evidencestore (" + p + "): its settings come before yours", nil
			}
		}
	}
	address, ours, mine, err := c.reportsTo()
	switch {
	case err != nil:
		return "", err
	case address == "" || mine:
		return "", nil
	case ours:
		return "it already reports to the gateway of an evidencestore, " + address, nil
	}
	return "it already sends its telemetry to " + address + ", and it can send it to one place only", nil
}

// reportsTo — кому клиент отдаёт свой журнал по настройкам человека: адрес, это
// ли шлюз какого-нибудь evidencestore (ours) и служба ли это esme (mine).
func (c *client) reportsTo() (address string, ours, mine bool, err error) {
	old, err := readSettings(c.settings())
	if err != nil {
		return "", false, false, err
	}
	if c.id == clientsetup.Codex {
		address, ours = clientsetup.CodexReportsTo(string(old))
	} else if address, ours, err = clientsetup.ClaudeReportsTo(old); err != nil {
		return "", false, false, fmt.Errorf("%s %w", c.settings(), err)
	}
	return address, ours, ours && strings.HasSuffix(address, clientsetup.EsmePath+clientsetup.TelemetryPath), nil
}

// on пишет настройки клиента: журнал — службе m, хуки — её программе; если
// файлы не сохраняются, хук один — начала разговора: он поднимает службу после
// перезагрузки. changed — было что менять; с write false файлы остаются
// как были.
func (c *client) on(m *me, goos string, write bool) (changed bool, err error) {
	setup := &clientsetup.Setup{Gateway: m.address(), Token: m.token, Mode: clientsetup.ModeObserve, Esme: true}
	journal := func(old []byte) ([]byte, error) {
		if c.id == clientsetup.Codex {
			return []byte(clientsetup.CodexConfig(string(old), setup, true)), nil
		}
		out, _, err := clientsetup.ClaudeUserSettings(old, setup)
		return out, err
	}
	hooks := func(old []byte) ([]byte, error) {
		out, _, err := clientsetup.Hooks(old, c.id, m.program(goos), goos, m.cfg.Files)
		return out, err
	}
	return c.edit(write, journal, hooks)
}

// off убирает своё: хуки — всегда, а журнал — если он идёт службе esme. Клиента
// мог после неё настроить офис, и его настройку esme не ставил и не снимает.
func (c *client) off() (changed bool, err error) {
	_, _, mine, err := c.reportsTo()
	if err != nil {
		return false, err
	}
	return c.edit(true, func(old []byte) ([]byte, error) {
		if !mine {
			return old, nil
		}
		if c.id == clientsetup.Codex {
			out, _ := clientsetup.CodexWithout(string(old))
			return []byte(out), nil
		}
		out, _, err := clientsetup.ClaudeUserWithout(old)
		if string(out) == "{}\n" {
			out = nil // кроме своего, в нём ничего не было
		}
		return out, err
	}, func(old []byte) ([]byte, error) {
		out, _, empty, err := clientsetup.HooksWithout(old)
		if empty {
			out = nil
		}
		return out, err
	})
}

// edit меняет файл журнала и файл хуков клиента; у Claude Code он один и
// пишется один раз.
func (c *client) edit(write bool, journal, hooks func([]byte) ([]byte, error)) (bool, error) {
	if c.settings() == c.hooks() {
		return editSettings(c.settings(), write, func(old []byte) ([]byte, error) {
			out, err := journal(old)
			if err != nil {
				return nil, err
			}
			return hooks(out)
		})
	}
	a, err := editSettings(c.settings(), write, journal)
	if err != nil {
		return a, err
	}
	b, err := editSettings(c.hooks(), write, hooks)
	return a || b, err
}

// readSettings — файл настроек; нет его — пусто.
func readSettings(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return raw, err
}

// editSettings меняет файл path: edit отдаёт новый текст, пустой — файла быть не
// должно. Файл, который на деле ссылка (настройки в репозитории), правится там,
// где лежит. С write false — только ответ, было ли что менять.
func editSettings(path string, write bool, edit func([]byte) ([]byte, error)) (changed bool, err error) {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	old, err := readSettings(path)
	if err != nil {
		return false, err
	}
	text, err := edit(old)
	if err != nil {
		return false, fmt.Errorf("%s %w", path, err)
	}
	if string(text) == string(old) || !write {
		return string(text) != string(old), nil
	}
	if len(text) == 0 {
		return true, os.Remove(path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return false, err
	}
	// Прежний файл — рядом, но только написанный человеком: свой второй раз его
	// не заменяет.
	if _, err := os.Lstat(path + ".bak"); len(old) > 0 && errors.Is(err, fs.ErrNotExist) {
		if err := writePrivate(path+".bak", old); err != nil {
			return false, err
		}
	}
	return true, writePrivate(path, text)
}
