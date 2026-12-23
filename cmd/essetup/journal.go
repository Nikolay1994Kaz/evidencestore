package main

// Свой журнал (-journal АДРЕС, DECISIONS, п. 134): страница esview, открытая
// сразу со входом. Токен человека лежит на его машине — в настройках, которые
// записала эта же программа, — а сам он его обычно не видел. Программа берёт у
// страницы одноразовый билет (internal/view/own.go) и открывает браузер со
// ссылкой, где билет, а не токен. Прав администратора не нужно, и на машине
// ничего не меняется.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Nikolay1994Kaz/evidencestore/internal/clientsetup"
	"github.com/Nikolay1994Kaz/evidencestore/internal/openurl"
)

// tokenThere — токен шлюза в файле настроек: в заголовке x-es-token (Claude
// Code, Codex) или в browser.json.
var tokenThere = regexp.MustCompile(`(?:x-es-token["' ]*[:=]["' ]*|"token": *")(estk_[A-Za-z0-9_-]{43})(?:[^A-Za-z0-9_-]|$)`)

// machineTokens — личный токен этого человека из всего, что пишет настройка: в
// его профиле, в управляемых настройках машины, в её среде. После замены токена
// в одном из мест может лежать прежний — поэтому все разные, по порядку.
func machineTokens(o *options, e env) []string {
	var out []string
	add := func(tok string) {
		if tok != "" && !slices.Contains(out, tok) {
			out = append(out, tok)
		}
	}
	for _, path := range []string{claudeUserFile(o), codexFile(o), e.m.ClaudeFile(), filepath.Join(browserDir(o.userHome), browserFile)} {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue // этого способа настройки на машине нет, или файл не этого человека
		}
		for _, m := range tokenThere.FindAllSubmatch(raw, -1) {
			add(string(m[1]))
		}
	}
	add(e.getenv(clientsetup.TokenEnv))
	return out
}

// openJournal — код выхода -journal.
func openJournal(o *options, e env) int {
	fail := func(err error) int {
		fmt.Fprintln(e.stderr, "error:", err)
		return 1
	}
	base, err := openurl.Page(o.journal)
	if err != nil {
		return fail(fmt.Errorf("-journal %w", err))
	}
	tokens := machineTokens(o, e)
	if len(tokens) == 0 {
		return fail(errors.New("no token of the gateway in this person's settings: this machine is not set up (essetup sets it up)"))
	}
	var ticket string
	for _, tok := range tokens {
		if ticket, err = e.ticket(base, tok); !errors.Is(err, openurl.ErrNotLetIn) {
			break
		}
	}
	if err != nil {
		return fail(fmt.Errorf("%s: %w", base, err))
	}
	link := base + "/#ticket=" + ticket
	if err := e.open(link); err != nil {
		fmt.Fprintf(e.stdout, "The browser did not open (%s). Open this link yourself, within a minute; it works once:\n%s\n", strings.TrimSpace(err.Error()), link)
		return 0
	}
	fmt.Fprintf(e.stdout, "The journal of this person's requests is open in the browser: %s\n", base)
	return 0
}
