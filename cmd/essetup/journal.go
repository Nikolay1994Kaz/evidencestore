package main

// Свой журнал (-journal АДРЕС, DECISIONS, п. 127): страница esview, открытая
// сразу со входом. Токен человека лежит на его машине — в настройках, которые
// записала эта же программа, — а сам он его обычно не видел. Программа берёт у
// страницы одноразовый билет (internal/view/own.go) и открывает браузер со
// ссылкой, где билет, а не токен. Прав администратора не нужно, и на машине
// ничего не меняется.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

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

// errNotLetIn — страница этот токен не пускает.
var errNotLetIn = errors.New("the page does not let this person in: the page's own_journal is off (view.json on the server), or the token was replaced or is past its term")

// ticketAt — билет входа для токена token у страницы base.
func ticketAt(base, token string) (string, error) {
	req, err := http.NewRequest(http.MethodPost, base+"/api/tickets", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	// Токен — только названной странице: за перенаправлением он не идёт.
	c := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return "", errNotLetIn
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		return "", errors.New("this is not the page of evidencestore, or it is older than this program")
	default:
		return "", fmt.Errorf("the page answered %d %s", resp.StatusCode, bytes.TrimSpace(body))
	}
	var v struct {
		Ticket string `json:"ticket"`
	}
	if err := json.Unmarshal(body, &v); err != nil || v.Ticket == "" {
		return "", errors.New("the page gave no ticket")
	}
	return v.Ticket, nil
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
		if ticket, err = e.ticket(base, tok); !errors.Is(err, errNotLetIn) {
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
