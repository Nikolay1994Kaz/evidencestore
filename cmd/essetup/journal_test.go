package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/openurl"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
	"github.com/Nikolay1994Kaz/evidencestore/internal/view"
)

// journal запускает essetup args на машине s: браузер — opened, среда — env.
func (s *stand) journal(getenv map[string]string, openErr error, args ...string) (code int, out, errs string, opened []string) {
	s.t.Helper()
	var o, e bytes.Buffer
	code = run(args, env{m: s.m, dir: s.dir, home: s.home, stdin: strings.NewReader(""), stdout: &o, stderr: &e,
		getenv: func(name string) string { return getenv[name] },
		ticket: openurl.Ticket,
		open:   func(a string) error { opened = append(opened, a); return openErr }})
	return code, o.String(), e.String(), opened
}

// page — настоящая страница esview: пускает к своему журналу держателя token.
func page(t *testing.T, token string) *httptest.Server {
	t.Helper()
	dir := t.TempDir()
	sum := sha256.Sum256([]byte(token))
	list := filepath.Join(dir, "users.json")
	if err := os.WriteFile(list, []byte(fmt.Sprintf(`{"users": [{"name": "ivanov", "token_sha256": %q, "access": ["llm"]}]}`, hex.EncodeToString(sum[:]))), 0o600); err != nil {
		t.Fatal(err)
	}
	people, err := users.Load(list, users.Options{Service: "view"})
	if err != nil {
		t.Fatal(err)
	}
	ix, err := view.New(view.Config{Files: []string{filepath.Join(dir, "gate.jsonl")}, Keys: gateway.OneKey(ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey))})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := view.NewServerWith(ix, view.ServerConfig{Users: people, GatewayService: "llm", OwnJournal: true})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return ts
}

// ⭐ -journal: токен — из настроек, которые записала сама программа (каждым из
// способов), браузер получает ссылку с билетом, а не с токеном, и страница
// меняет билет на токен этого человека. Прав администратора программа не
// просит и на машине ничего не меняет.
func TestJournalOpensSignedIn(t *testing.T) {
	ts := page(t, testToken)
	for name, prepare := range map[string]func(s *stand) map[string]string{
		"without rights, through the gateway": func(s *stand) map[string]string {
			s.file("ivanov")
			s.m.elevated = false
			s.run("-user", "-no-codex", "-no-pause")
			return nil
		},
		"without rights, observation": func(s *stand) map[string]string {
			s.file("ivanov")
			s.m.elevated = false
			s.run("-user", "-observe", "-no-codex", "-no-pause")
			return nil
		},
		"without rights, Codex alone": func(s *stand) map[string]string {
			s.file("ivanov")
			s.m.elevated = false
			s.run("-user", "-no-claude-code", "-no-pause")
			return nil
		},
		"as an administrator": func(s *stand) map[string]string {
			s.file("ivanov", "pg-shop:8444")
			s.run("-no-codex", "-no-pause")
			return nil
		},
		"the machine's environment": func(s *stand) map[string]string { return map[string]string{"ES_TOKEN": testToken} },
		"the browser's settings": func(s *stand) map[string]string {
			dir := browserDir(s.home)
			os.MkdirAll(dir, 0o700)
			os.WriteFile(filepath.Join(dir, browserFile), []byte(`{"gateway": "https://g", "token": "`+testToken+`", "extension": "x"}`), 0o600)
			return nil
		},
		"an older token in the first file": func(s *stand) map[string]string {
			os.MkdirAll(filepath.Join(s.home, ".claude"), 0o700)
			os.WriteFile(filepath.Join(s.home, ".claude", "settings.json"), []byte(`{"env": {"ANTHROPIC_CUSTOM_HEADERS": "x-es-token: estk_`+strings.Repeat("0", 43)+`"}}`), 0o600)
			return map[string]string{"ES_TOKEN": testToken}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStand(t)
			environ := prepare(s)
			before := tree(t, s.home)
			s.m.elevated, s.m.relaunched = false, nil
			code, out, errs, opened := s.journal(environ, nil, "-journal", ts.URL+"/", "-no-pause")
			if code != 0 || errs != "" || len(opened) != 1 || !strings.Contains(out, ts.URL) {
				t.Fatalf("exit %d, opened %v\n%s\n%s", code, opened, out, errs)
			}
			if len(s.m.relaunched) > 0 || tree(t, s.home) != before {
				t.Error("the program asked for rights or changed the profile")
			}
			m := regexp.MustCompile(`^` + regexp.QuoteMeta(ts.URL) + `/#ticket=([A-Za-z0-9_-]{43})$`).FindStringSubmatch(opened[0])
			if m == nil || strings.Contains(opened[0]+out, testToken) {
				t.Fatalf("the link %s\n%s", opened[0], out)
			}
			resp, err := http.Post(ts.URL+"/api/tickets/redeem", "application/json", strings.NewReader(`{"ticket": "`+m[1]+`"}`))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if body, _ := io.ReadAll(resp.Body); !strings.Contains(string(body), testToken) {
				t.Errorf("the ticket gives %d %s", resp.StatusCode, body)
			}
		})
	}
}

// tree — файлы папки dir с размерами: изменилось ли в ней что-нибудь.
func tree(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	if err := filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		fmt.Fprintln(&b, p, fi.Size(), fi.ModTime().UnixNano())
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// Отказы — словами о том, что делать; токен не уходит никуда, кроме названной
// страницы.
func TestJournalRefusals(t *testing.T) {
	ts := page(t, "estk_"+strings.Repeat("z", 43))
	var got string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got += r.Header.Get("Authorization") }))
	defer other.Close()
	moved := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer moved.Close()
	gone := httptest.NewServer(nil)
	gone.Close()
	env := map[string]string{"ES_TOKEN": testToken}
	for name, c := range map[string]struct {
		address string
		environ map[string]string
		want    string
	}{
		"plain http over the network": {"http://view.office.example:8096", env, "plain http for this machine only"},
		"no address":                  {"view", env, "the page's address without a path"},
		"no token on the machine":     {ts.URL, nil, "this machine is not set up"},
		"the page does not let in":    {ts.URL, env, "own_journal is off"},
		"another site":                {httptestNotFound(t), env, "not the page of evidencestore"},
		"a redirect":                  {moved.URL, env, "the page answered 307"},
		"nobody answers":              {gone.URL, env, "connect"},
	} {
		s := newStand(t)
		code, out, errs, opened := s.journal(c.environ, nil, "-journal", c.address, "-no-pause")
		if code != 1 || len(opened) > 0 || !strings.Contains(errs, c.want) || strings.Contains(out+errs, testToken) {
			t.Errorf("%s: exit %d, opened %v\n%s%s", name, code, opened, out, errs)
		}
	}
	if got != "" {
		t.Errorf("the token went on after a redirect: %s", got)
	}
}

func httptestNotFound(t *testing.T) string {
	t.Helper()
	ts := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(ts.Close)
	return ts.URL
}

// Браузер не открылся (сервер без рабочего стола) — ссылка печатается: её
// откроют руками.
func TestJournalWithoutABrowser(t *testing.T) {
	ts := page(t, testToken)
	s := newStand(t)
	code, out, errs, opened := s.journal(map[string]string{"ES_TOKEN": testToken}, errors.New("xdg-open: not found"), "-journal", ts.URL, "-no-pause")
	if code != 0 || errs != "" || len(opened) != 1 || !strings.Contains(out, opened[0]) || !strings.Contains(out, "within a minute") {
		t.Errorf("exit %d, opened %v\n%s\n%s", code, opened, out, errs)
	}
}
