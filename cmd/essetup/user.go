package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Nikolay1994Kaz/evidencestore/internal/clientsetup"
)

// Настройка без прав администратора (-user): только файлы самого человека в
// его профиле — настройки Claude Code (~/.claude/settings.json) и config.toml
// Codex. Для сценария входа групповой политики: он идёт от имени человека при
// каждом входе, файл сотрудника берёт с общей папки по имени входа. Человек
// может эти настройки изменить — для таких, каких он изменить не может,
// программа идёт от администратора (управляемые настройки машины).

// claudeUserFile — файл настроек Claude Code самого человека.
func claudeUserFile(o *options) string { return filepath.Join(o.userHome, ".claude", "settings.json") }

// editClaudeUser меняет ~/.claude/settings.json профиля o.userHome так же,
// как editCodex — config.toml: папка .claude — владельца профиля (или
// заводится, mode codexSetup), файл в ней — настоящий и его; edit получает
// прежний текст (пусто — файла не было) и отдаёт новый и было ли что менять.
// Пишется только изменённое; прежний файл остаётся рядом, в .bak.
func editClaudeUser(o *options, m machine, own owner, mode codexMode, edit func(old []byte) ([]byte, bool, error)) (bool, error) {
	path := claudeUserFile(o)
	home, err := os.OpenRoot(o.userHome)
	if err != nil {
		return false, fmt.Errorf("the profile %s: %w", o.userHome, err)
	}
	defer home.Close()
	dir, err := profileDir(home, ".claude", filepath.Dir(path), m, own, mode)
	if err != nil || dir == nil {
		return false, err
	}
	defer dir.Close()
	old, had, err := readOwn(dir, "settings.json", path, m, own)
	if err != nil {
		return false, err
	}
	text, change, err := edit([]byte(old))
	if err != nil {
		return false, fmt.Errorf("%s %w", path, err)
	}
	if !change || mode == codexCheck {
		return false, nil
	}
	give := func(name string) func(*os.File) error {
		return func(f *os.File) error { return m.Give(f, name, own, 0o600) }
	}
	if had && mode == codexSetup {
		if err := writeAtomic(dir, "settings.json.bak", []byte(old), give(path+".bak")); err != nil {
			return false, err
		}
	}
	return true, writeAtomic(dir, "settings.json", text, give(path))
}

// userSetup — настройка -user; warned — шлюз не ответил этой машине.
func userSetup(o *options, s *clientsetup.Setup, e env, say func(string, ...any)) (warned bool, err error) {
	own, err := e.m.Owner(o.userHome)
	if err != nil {
		return false, err
	}
	codex := codexFile(o)
	if !o.noCodex {
		var foreign error
		look := func(old string, _ bool) (string, bool) {
			if s.Observe() && clientsetup.CodexForeignOtel(old) {
				foreign = fmt.Errorf("%s has an [otel] table of its own (its telemetry goes elsewhere), and observation needs its own one there: take that table away, or run with -no-codex", codex)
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
	if !o.noClaude {
		// Файл человека, который не JSON, — отказ до всякой записи.
		check := func(old []byte) ([]byte, bool, error) { return clientsetup.ClaudeUserSettings(old, s) }
		if _, err := editClaudeUser(o, e.m, own, codexCheck, check); err != nil {
			return false, fmt.Errorf("Claude Code: %w", err)
		}
	}
	if s.CA != "" {
		say("the CA of the employee's file is not added: that takes administrator rights. The machine has to trust the gateway's certificate already (a group policy adds the CA, or the certificate is from a CA the machines trust)")
	}
	if !o.noClaude {
		changed, err := editClaudeUser(o, e.m, own, codexSetup, func(old []byte) ([]byte, bool, error) { return clientsetup.ClaudeUserSettings(old, s) })
		if err != nil {
			return false, fmt.Errorf("Claude Code: %w", err)
		}
		say("Claude Code: %s%s", claudeUserFile(o), sameNote(changed))
		if len(s.Servers()) > 0 {
			say("Claude Code: the MCP servers are not set up this way: Claude Code takes them from the machine's settings (essetup started as an administrator)")
		}
	}
	if !o.noCodex {
		changed, err := editCodex(o, e.m, own, codexSetup, func(old string, _ bool) (string, bool) {
			text := clientsetup.CodexConfig(old, s, true)
			return text, text != old
		})
		if err != nil {
			return false, fmt.Errorf("Codex: %w", err)
		}
		say("Codex: %s, with the token in it%s", codex, sameNote(changed))
	}
	base := s.Base()
	if body, err := e.probe(base + "/healthz"); err != nil {
		warned = true
		fmt.Fprintf(e.stderr, "warning: the gateway did not answer over TLS at %s/healthz: %v\n", base, err)
	} else {
		say("the gateway answers: %s", body)
		// Расширение браузера — после ответа шлюза: ID расширения даёт он.
		// Не вышло — замечание: настройка клиентов уже записана, а сценарий
		// входа повторит и браузер при следующем входе.
		if !o.noBrowser && e.fetch != nil {
			if err := browserSetup(o, s, e, say); err != nil {
				warned = true
				fmt.Fprintf(e.stderr, "warning: the browser is not set up: %v\n", err)
			}
		}
	}
	return warned, nil
}

// sameNote — слова о файле, который уже был таким.
func sameNote(changed bool) string {
	if changed {
		return ""
	}
	return " (as it was)"
}

// userRemove убирает своё из файлов человека; что не убралось, не мешает
// убрать остальное.
func userRemove(o *options, e env, say func(string, ...any)) error {
	own, err := e.m.Owner(o.userHome)
	if err != nil {
		if _, serr := os.Stat(o.userHome); errors.Is(serr, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var errs []error
	changed, err := editClaudeUser(o, e.m, own, codexRemove, clientsetup.ClaudeUserWithout)
	if err != nil {
		errs = append(errs, fmt.Errorf("Claude Code: %w", err))
	} else if changed {
		say("removed the gateway's settings from %s", claudeUserFile(o))
	}
	changed, err = editCodex(o, e.m, own, codexRemove, func(old string, had bool) (string, bool) {
		if !had {
			return "", false
		}
		return clientsetup.CodexWithout(old)
	})
	if err != nil {
		errs = append(errs, fmt.Errorf("Codex: %w", err))
	} else if changed {
		say("removed the provider %s, the telemetry table [otel] and the MCP servers with the gateway's token from %s (what is there of them)", clientsetup.Provider, codexFile(o))
	}
	if err := browserRemove(o.userHome, say); err != nil {
		errs = append(errs, fmt.Errorf("the browser: %w", err))
	}
	return errors.Join(errs...)
}

// runUser — настройка или удаление -user, код выхода.
func runUser(o *options, s *clientsetup.Setup, e env, say func(string, ...any)) int {
	if o.remove {
		if err := userRemove(o, e, say); err != nil {
			fmt.Fprintf(e.stderr, "error: %v\n", err)
			return 1
		}
		fmt.Fprintln(e.stdout, "\nDone: the gateway's settings are out of this person's profile.")
		return 0
	}
	warned, err := userSetup(o, s, e, say)
	if err != nil {
		fmt.Fprintf(e.stderr, "error: %v\n", err)
		return 1
	}
	who := "the employee"
	if s.Name != "" {
		who = s.Name
	}
	fmt.Fprint(e.stdout, userWords(o, s, who))
	if warned {
		fmt.Fprintln(e.stdout, "The gateway did not answer (see the warning above): the settings are written all the same.")
	}
	return 0
}

// clients — кого настроили: оба клиента, один (другой велели не трогать) или
// никого.
func (o *options) clients() string {
	switch {
	case o.noClaude && o.noCodex:
		return ""
	case o.noClaude:
		return "Codex"
	case o.noCodex:
		return "Claude Code"
	}
	return "Claude Code and Codex"
}

// doneWords — чем кончилась настройка: whose — чьи клиенты (« of ivanov», « on
// this machine»), as — под каким именем шлюз их пишет («» — не называется).
func doneWords(o *options, s *clientsetup.Setup, whose, as string) string {
	c := o.clients()
	if c == "" {
		return "\nDone. Claude Code and Codex are left as they were (-no-claude-code, -no-codex).\n"
	}
	go_, send, they := "go to their models themselves and send their log", "send their requests", "they keep working, and what they do then"
	if o.noClaude || o.noCodex {
		go_, send, they = "goes to its model itself and sends its log", "sends its requests", "it keeps working, and what it does then"
	}
	if s.Observe() {
		return fmt.Sprintf("\nDone: %s%s %s to the gateway%s.\nWhen the gateway does not answer, %s is not in the journal.\n", c, whose, go_, as, they)
	}
	return fmt.Sprintf("\nDone: %s%s %s through the gateway%s.\n", c, whose, send, as)
}

// userWords — итог настройки -user.
func userWords(o *options, s *clientsetup.Setup, who string) string {
	var b strings.Builder
	b.WriteString(doneWords(o, s, " of "+who, ""))
	b.WriteString("The settings are in this person's own profile, and they can change them; settings they cannot change take essetup started as an administrator.\n")
	return b.String()
}
