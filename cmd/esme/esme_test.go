package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/clientsetup"
	"github.com/Nikolay1994Kaz/evidencestore/internal/fileundo"
	"github.com/Nikolay1994Kaz/evidencestore/internal/version"
	"github.com/Nikolay1994Kaz/evidencestore/internal/view"
)

// box — человек с Claude Code и Codex: его домашняя папка и папка проекта.
// Служба работает внутри теста.
type box struct {
	t          *testing.T
	home, proj string
	env        map[string]string
	managed    []string
	port       int
	openErr    error
	opened     []string
	spawned    int
	stop       func() // последней службы
}

func newBox(t *testing.T) *box {
	t.Helper()
	b := &box{t: t, home: t.TempDir(), env: map[string]string{}, port: freePort(t), stop: func() {}}
	b.proj = filepath.Join(b.home, "work", "shop")
	for _, d := range []string{b.proj, filepath.Join(b.home, ".claude"), filepath.Join(b.home, ".codex")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return b
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// dir — папка esme.
func (b *box) dir() string {
	return dataDir(runtime.GOOS, b.home, func(k string) string { return b.env[k] })
}

func (b *box) in(name string) string { return filepath.Join(b.proj, filepath.FromSlash(name)) }

func (b *box) write(name, text string) {
	b.t.Helper()
	if err := os.MkdirAll(filepath.Dir(b.in(name)), 0o755); err != nil {
		b.t.Fatal(err)
	}
	if err := os.WriteFile(b.in(name), []byte(text), 0o644); err != nil {
		b.t.Fatal(err)
	}
}

func (b *box) read(name string) string {
	raw, err := os.ReadFile(b.in(name))
	if errors.Is(err, os.ErrNotExist) {
		return "-"
	}
	if err != nil {
		b.t.Fatal(err)
	}
	return string(raw)
}

// setting — файл настроек клиента; "" — его нет.
func (b *box) setting(name string) string {
	raw, err := os.ReadFile(filepath.Join(b.home, filepath.FromSlash(name)))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		b.t.Fatal(err)
	}
	return string(raw)
}

func (b *box) set(name, text string) {
	b.t.Helper()
	if err := os.WriteFile(filepath.Join(b.home, filepath.FromSlash(name)), []byte(text), 0o600); err != nil {
		b.t.Fatal(err)
	}
}

// serve — служба папки dir в этом же процессе.
func (b *box) serve(dir string) error {
	b.spawned++
	m, err := load(dir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = serve(ctx, m, env{home: b.home}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	b.stop = func() { cancel(); <-done }
	b.t.Cleanup(b.stop)
	return nil
}

type answer struct {
	code      int
	out, errs string
}

// run запускает esme: stdin — ввод, ask — ввод с терминала.
func (b *box) run(stdin string, ask bool, args ...string) answer {
	b.t.Helper()
	exe, err := os.Executable()
	if err != nil {
		b.t.Fatal(err)
	}
	var o, e bytes.Buffer
	code := run(args, env{home: b.home, exe: exe, goos: runtime.GOOS, port: b.port, stdin: strings.NewReader(stdin), stdout: &o, stderr: &e, ask: ask,
		getenv:  func(k string) string { return b.env[k] },
		look:    func(string) (string, error) { return "", errors.New("not found") },
		spawn:   func(_ string, args []string, _ string) error { return b.serve(args[len(args)-1]) },
		open:    func(a string) error { b.opened = append(b.opened, a); return b.openErr },
		now:     time.Now,
		managed: b.managed})
	return answer{code, o.String(), e.String()}
}

// ok — то же, и всё вышло.
func (b *box) ok(args ...string) string {
	b.t.Helper()
	a := b.run("", false, args...)
	if a.code != 0 || a.errs != "" {
		b.t.Fatalf("esme %s: %d\n%s%s", strings.Join(args, " "), a.code, a.out, a.errs)
	}
	return a.out
}

func (b *box) has(text string, want ...string) {
	b.t.Helper()
	for _, w := range want {
		if !strings.Contains(text, w) {
			b.t.Errorf("no %q in:\n%s", w, text)
		}
	}
}

func (b *box) hasNot(text string, not ...string) {
	b.t.Helper()
	for _, w := range not {
		if strings.Contains(text, w) {
			b.t.Errorf("%q in:\n%s", w, text)
		}
	}
}

// hook зовёт хук клиента с описанием in; агенту он не мешает никогда.
func (b *box) hook(client string, in map[string]any) string {
	b.t.Helper()
	raw, _ := json.Marshal(in)
	a := b.run(string(raw), false, "hook", client)
	if a.code != 0 || a.errs != "" {
		b.t.Fatalf("a hook of %s: %d %s", client, a.code, a.errs)
	}
	return a.out
}

var calls int

// sh — команда Claude Code: хук до неё, сама она (do) и хук после.
func (b *box) sh(command string, do func()) {
	b.t.Helper()
	calls++
	in := map[string]any{"hook_event_name": "PreToolUse", "session_id": "70a54ca7-e320-4c9f-89e7-b4c700ad54c1", "prompt_id": "p1", "cwd": b.proj,
		"tool_name": "Bash", "tool_input": map[string]any{"command": command}, "tool_use_id": fmt.Sprintf("toolu_%d", calls)}
	if out := b.hook("claude-code", in); out != "" {
		b.t.Errorf("the hook said something to the agent: %q", out)
	}
	do()
	in["hook_event_name"] = "PostToolUse"
	b.hook("claude-code", in)
}

func (b *box) rm(names ...string) func() {
	return func() {
		for _, n := range names {
			if err := os.RemoveAll(b.in(n)); err != nil {
				b.t.Fatal(err)
			}
		}
	}
}

// api — ответ страницы токену этого журнала.
func (b *box) api(path string, v any) {
	b.t.Helper()
	m, err := load(b.dir())
	if err != nil {
		b.t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", m.address()+path, nil)
	req.Header.Set("Authorization", "Bearer "+m.token)
	resp, err := local.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		b.t.Fatalf("%s: %s %s", path, resp.Status, raw)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		b.t.Fatalf("%s: %v in %s", path, err, raw)
	}
}

// eventually ждёт, пока f не скажет «да».
func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); !f(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not in 15 seconds: %s", what)
		}
	}
}

func parsed(t *testing.T, text string) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		t.Fatalf("%v in %s", err, text)
	}
	return v
}

// ⭐ Одна команда: оба клиента пишут в журнал, копии файлов включены, страница
// открыта и пускает по одноразовой ссылке, в которой токена нет.
func TestOn(t *testing.T) {
	b := newBox(t)
	b.set(".claude/settings.json", `{"theme": "dark", "env": {"FOO": "1"}}`)
	b.set(".codex/config.toml", "model = \"gpt-5.6\"\n")
	out := b.ok()
	b.has(out, "esme is on for Claude Code and Codex", b.dir(), "esme undo", "Hooks need review", "codex app-server daemon stop", "esme off", "is open in the browser")
	m, err := load(b.dir())
	if err != nil {
		t.Fatal(err)
	}
	top := parsed(t, b.setting(".claude/settings.json"))
	e := top["env"].(map[string]any)
	if top["theme"] != "dark" || e["FOO"] != "1" || e["OTEL_EXPORTER_OTLP_LOGS_ENDPOINT"] != m.address()+"/esme/otel/v1/logs" || e["OTEL_EXPORTER_OTLP_HEADERS"] != "x-es-token="+m.token {
		t.Errorf("settings.json: %v", top)
	}
	if _, set := e["ANTHROPIC_BASE_URL"]; set {
		t.Error("the requests of Claude Code go through esme")
	}
	b.has(b.setting(".claude/settings.json"), "PreToolUse", "PostToolUseFailure", "SessionStart")
	if hooks, _, _, _ := clientsetup.HooksWithout([]byte(b.setting(".claude/settings.json"))); strings.Contains(string(hooks), "PreToolUse") {
		t.Errorf("hooks that esme does not know for its own: %s", hooks)
	}
	b.has(b.setting(".codex/config.toml"), `model = "gpt-5.6"`, m.address()+"/esme/otel/v1/logs", m.token)
	b.has(b.setting(".codex/hooks.json"), "PreToolUse", "hook codex")
	if got := b.setting(".claude/settings.json.bak"); got != `{"theme": "dark", "env": {"FOO": "1"}}` {
		t.Errorf("the settings before esme: %q", got)
	}
	// Хуки зовут копию программы, а не ту, что запустил человек.
	exe, _ := os.Executable()
	want, _ := os.ReadFile(exe)
	if got, err := os.ReadFile(m.program(runtime.GOOS)); err != nil || !bytes.Equal(got, want) {
		t.Errorf("the copy of the program: %v", err)
	}
	if runtime.GOOS != "windows" {
		for name, mode := range map[string]os.FileMode{b.dir(): 0o700, m.path("key"): 0o600, m.path("token"): 0o600, m.path("users.json"): 0o600, m.path("bin", "esme"): 0o700,
			filepath.Join(b.home, ".claude", "settings.json"): 0o600, filepath.Join(b.home, ".codex", "config.toml"): 0o600} {
			if fi, err := os.Stat(name); err != nil || fi.Mode().Perm() != mode {
				t.Errorf("%s: %v %v, want %v", name, fi.Mode(), err, mode)
			}
		}
	}
	// Ссылка пускает один раз.
	if len(b.opened) != 1 || strings.Contains(b.opened[0], m.token) {
		t.Fatalf("opened: %q", b.opened)
	}
	base, ticket, ok := strings.Cut(b.opened[0], "/#ticket=")
	if !ok || base != m.address() {
		t.Fatalf("opened: %q", b.opened)
	}
	redeem := func() (code int, token string) {
		resp, err := local.Post(base+"/api/tickets/redeem", "application/json", strings.NewReader(`{"ticket":"`+ticket+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var v struct{ Token string }
		_ = json.NewDecoder(resp.Body).Decode(&v)
		return resp.StatusCode, v.Token
	}
	if code, tok := redeem(); code != 200 || tok != m.token {
		t.Errorf("the ticket: %d %q", code, tok)
	}
	if code, _ := redeem(); code != http.StatusGone {
		t.Errorf("the ticket for the second time: %d", code)
	}
	var who struct {
		Viewer, Token          string
		Own, Personal, Actions bool
	}
	b.api("/api/me", &who)
	if !who.Personal || !who.Own || !who.Actions || who.Viewer != m.cfg.Name {
		t.Errorf("who is looking: %+v", who)
	}
	// Второй раз — только открыть: настройки, ключ и служба прежние.
	files := []string{".claude/settings.json", ".codex/config.toml", ".codex/hooks.json"}
	var before []string
	for _, f := range files {
		before = append(before, b.setting(f))
	}
	if out := b.ok(); strings.Contains(out, "esme is on") || len(b.opened) != 2 || b.opened[1] == b.opened[0] || b.spawned != 1 {
		t.Errorf("for the second time: %q, opened %q, %d services", out, b.opened, b.spawned)
	}
	for i, f := range files {
		if b.setting(f) != before[i] {
			t.Errorf("%s has changed", f)
		}
	}
	// Копия программы — от прежней версии: заменена, и служба — тоже.
	if err := os.WriteFile(m.program(runtime.GOOS), []byte("an old program"), 0o700); err != nil {
		t.Fatal(err)
	}
	b.ok()
	if got, err := os.ReadFile(m.program(runtime.GOOS)); err != nil || !bytes.Equal(got, want) || b.spawned != 2 {
		t.Errorf("the copy of the program is an old one: %v, %d services", err, b.spawned)
	}
	b.opened = b.opened[:2]
	// Браузера нет: ссылка — в окне.
	b.openErr = errors.New("no browser here")
	if out := b.ok(); !regexp.MustCompile(`no browser here.*\n` + regexp.QuoteMeta(m.address()) + `/#ticket=\S+\n`).MatchString(out) {
		t.Errorf("without a browser: %q", out)
	}
	if out := b.ok("-no-browser"); len(b.opened) != 3 || !strings.Contains(out, "is running") {
		t.Errorf("-no-browser: %q, opened %q", out, b.opened)
	}
}

// Чего на машине нет или что уже отдаёт журнал другому, esme не трогает и
// говорит об этом.
func TestOnLeavesOthersAlone(t *testing.T) {
	const own = `{"env":{"CLAUDE_CODE_ENABLE_TELEMETRY":"1","OTEL_LOGS_EXPORTER":"otlp","OTEL_EXPORTER_OTLP_ENDPOINT":"http://collector.example:4318"}}`
	office := func(s *clientsetup.Setup) (claude, codex string) {
		raw, _, err := clientsetup.ClaudeUserSettings(nil, s)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw), clientsetup.CodexConfig("", s, true)
	}
	token := "estk_" + strings.Repeat("a", 43)
	seenClaude, seenCodex := office(&clientsetup.Setup{Gateway: "http://127.0.0.1:8787", Token: token, Mode: clientsetup.ModeObserve})
	gateClaude, gateCodex := office(&clientsetup.Setup{Gateway: "https://gate.office.example:8443", Token: token})
	for name, c := range map[string]struct {
		claude, codex string
		managed       bool
		want          []string
	}{
		"own telemetry":              {own, "[otel]\nexporter = { otlp-http = { endpoint = \"https://logs.example/v1/logs\", protocol = \"json\" } }\n", false, []string{"http://collector.example:4318", "https://logs.example/v1/logs", "one place only"}},
		"observed by the office":     {seenClaude, seenCodex, false, []string{"evidencestore, http://127.0.0.1:8787/otel/v1/logs"}},
		"through the office's gate":  {gateClaude, gateCodex, false, []string{"evidencestore, https://gate.office.example:8443"}},
		"settings that are managed":  {"", gateCodex, true, []string{"set up by your office", "come before yours"}},
		"a Codex with an own [otel]": {gateClaude, "[otel]\nenvironment = \"dev\"\nexporter = \"none\"\n", false, []string{"[otel]"}},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBox(t)
			if c.managed {
				b.managed = []string{filepath.Join(b.home, "managed.json")}
				b.set("managed.json", "{}")
			}
			b.set(".claude/settings.json", c.claude)
			b.set(".codex/config.toml", c.codex)
			for range 2 {
				a := b.run("", false)
				if a.code != 1 {
					t.Errorf("%d %s", a.code, a.out)
				}
				b.has(a.errs, append(c.want, "nothing to set up")...)
			}
			if _, err := os.Stat(b.dir()); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("a folder of esme is made: %v", err)
			}
			b.ok("off") // и снимать здесь нечего
			if b.setting(".claude/settings.json") != c.claude || b.setting(".codex/config.toml") != c.codex || b.setting(".codex/hooks.json") != "" || b.spawned != 0 {
				t.Error("the settings have changed")
			}
			// Одного клиента это не касается другого.
			b.set(".claude/settings.json", "")
			b.managed = nil
			b.has(b.ok("-no-browser"), "esme is on for Claude Code.", "Codex: left as it is")
			if b.setting(".codex/config.toml") != c.codex || b.setting(".codex/hooks.json") != "" {
				t.Error("Codex has changed")
			}
			b.has(b.ok("status"), "Claude Code: in the journal, with copies", "Codex: left as it is")
		})
	}
	b := newBox(t)
	for _, d := range []string{".claude", ".codex"} {
		if err := os.Remove(filepath.Join(b.home, d)); err != nil {
			t.Fatal(err)
		}
	}
	if a := b.run("", false); a.code != 1 || !strings.Contains(a.errs, "Claude Code: not on this computer. Codex: not on this computer") {
		t.Errorf("without the clients: %+v", a)
	}
	b = newBox(t)
	b.set(".claude/settings.json", "{broken")
	if a := b.run("", false); a.code != 1 || !strings.Contains(a.errs, "settings.json is not a JSON object") || b.setting(".claude/settings.json") != "{broken" || b.setting(".codex/hooks.json") != "" {
		t.Errorf("broken settings: %+v", a)
	}
}

// ⭐ Клиенты — где сказано их же переменными. Отказаться можно от одного или от
// копий файлов, и отказ помнится: esme без слов его не отменяет.
func TestOnParts(t *testing.T) {
	b := newBox(t)
	b.env["CODEX_HOME"], b.env["CLAUDE_CONFIG_DIR"] = filepath.Join(b.home, "cx"), filepath.Join(b.home, "cc")
	for _, d := range []string{"cx", "cc"} {
		if err := os.Mkdir(filepath.Join(b.home, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	out := b.ok("-no-browser", "-no-codex")
	b.hasNot(out, "Codex")
	if b.setting("cc/settings.json") == "" || b.setting("cx/config.toml") != "" || b.setting(".claude/settings.json") != "" {
		t.Error("not the client that was asked for")
	}
	b.hasNot(b.ok("-no-browser"), "Codex")
	b.has(b.ok("status"), "Codex: left alone, as you asked: `esme -no-codex=false`")
	if b.setting("cx/config.toml") != "" {
		t.Error("the client was to be left alone")
	}
	out = b.ok("-no-browser", "-no-files", "-no-codex=false")
	b.has(out, "Claude Code and Codex", "Hooks need review", "does not start the journal")
	b.hasNot(out, "esme undo", "copies")
	for _, name := range []string{"cc/settings.json", "cx/hooks.json"} {
		b.has(b.setting(name), "SessionStart")
		b.hasNot(b.setting(name), "PreToolUse")
	}
	for range 2 {
		b.has(b.ok("status"), "Claude Code: in the journal, without copies of files", "Codex: in the journal, without copies of files")
		b.ok("-no-browser")
	}
	// Клиент, открытый до этого, ещё зовёт хуки: копий больше нет.
	b.write("a.txt", "x")
	b.sh("rm a.txt", b.rm("a.txt"))
	b.has(b.ok("undo", "-all"), "nothing to files")
	b.ok("-no-browser", "-no-files=false")
	b.has(b.ok("status"), "Claude Code: in the journal, with copies", "Codex: in the journal, with copies")
	// Настроенный раньше — снова как был.
	b.has(b.ok("-no-browser", "-no-codex"), "esme is on for Claude Code.", "Codex is as it was before esme.")
	if b.setting("cx/config.toml") != "" || b.setting("cx/hooks.json") != "" {
		t.Error("the settings of Codex stay")
	}
	b.has(b.ok("status"), "Claude Code: in the journal, with copies", "Codex: left alone")
	if a := b.run("", false, "-no-claude-code", "-no-codex"); a.code != 1 {
		t.Errorf("nobody at all: %+v", a)
	}
	b.has(b.ok("status"), "Claude Code: in the journal, with copies") // отказ ничего не записал
	b.has(b.run("", false, "on", "-h").errs, "-no-files", "-no-claude-code", "leave Codex alone")
}

// ⭐ Журнал и файлы на одной странице: вопрос по журналу клиента, удаление — по
// хуку; квитанции целы.
func TestJournal(t *testing.T) {
	b := newBox(t)
	b.write("notes.txt", "заметки")
	b.write("src/main.go", "package main")
	b.ok("-no-browser")
	m, _ := load(b.dir())
	send := func(path, token string) int {
		body := `{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"claude-code"}}]},"scopeLogs":[{"logRecords":[{"attributes":[` +
			`{"key":"event.name","value":{"stringValue":"user_prompt"}},{"key":"session.id","value":{"stringValue":"s1"}},{"key":"prompt.id","value":{"stringValue":"p1"}},` +
			`{"key":"prompt","value":{"stringValue":"почисти папку"}}]}]}]}]}`
		req, _ := http.NewRequest("POST", m.address()+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("x-es-token", token)
		resp, err := local.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := send("/esme/otel/v1/logs", "estk_"+strings.Repeat("a", 43)); code != http.StatusForbidden && code != http.StatusUnauthorized {
		t.Errorf("a stranger's token: %d", code)
	}
	if code := send("/otel/v1/logs", m.token); code == http.StatusOK {
		t.Error("the journal is taken at an address of the office's gateway")
	}
	if code := send("/esme/otel/v1/logs", m.token); code != http.StatusOK {
		t.Fatalf("the client's journal: %d", code)
	}
	for _, path := range []string{"/anthropic/v1/messages", "/openai/v1/responses"} {
		if resp, err := local.Post(m.address()+path, "application/json", strings.NewReader("{}")); err != nil || resp.StatusCode < 400 {
			t.Errorf("a request to a model at %s: %v %v", path, resp.Status, err)
		}
	}
	b.sh("rm -rf src notes.txt", b.rm("src", "notes.txt"))
	var reqs []struct {
		Text, User, Seen string
		Intact           bool
	}
	var acts struct{ Actions []view.Action }
	eventually(t, "the question and the change on the page", func() bool {
		b.api("/api/requests", &reqs)
		b.api("/api/actions", &acts)
		return len(reqs) == 1 && len(acts.Actions) == 1
	})
	if r := reqs[0]; r.Text != "почисти папку" || r.User != m.cfg.Name || !strings.HasPrefix(r.Seen, "claude-code") || !r.Intact {
		t.Errorf("the question: %+v", r)
	}
	a := acts.Actions[0]
	if d := a.Did; !a.Intact || a.Kind != "files" || a.What != "rm -rf src notes.txt" || d == nil || d.Deleted != 2 || d.Dir != b.proj || d.How != "esme undo 1" || a.Client != "claude-code" || a.Session != "70a54ca7-e320-4c9f-89e7-b4c700ad54c1" || a.Outcome != "committed" {
		t.Errorf("the change: %+v %+v", a, a.Did)
	}
	// Сделанное человеком между командами — в списке -all, но не в журнале.
	b.write("mine.txt", "x")
	b.sh("touch now", func() {})
	b.has(b.ok("undo", "-all"), "between", "mine.txt")
	// Возврат — тоже на странице, и удаление отмечено возвращённым.
	b.ok("undo", "1", "-yes")
	eventually(t, "the undo on the page", func() bool {
		b.api("/api/actions", &acts)
		return len(acts.Actions) == 2
	})
	if u, was := acts.Actions[0], acts.Actions[1]; u.Undoes != "change-1" || !u.Intact || u.Did.Created != 2 || was.Undo == nil || was.Undo.ID != u.ID {
		t.Errorf("the undo: %+v; the change: %+v", u, was)
	}
}

// ⭐ Возврат: сначала план, потом согласие; изменённое с тех пор остаётся.
func TestUndo(t *testing.T) {
	b := newBox(t)
	b.write("notes.txt", "заметки")
	b.write("src/main.go", "package main")
	b.write("src/deep/a.go", "a")
	if a := b.run("", false, "undo"); a.code != 1 || !strings.Contains(a.errs, "run esme") {
		t.Errorf("before esme is on: %+v", a)
	}
	b.ok("-no-browser")
	b.has(b.ok("undo"), "nothing to files since esme is on")
	b.sh("ls", func() {})
	b.has(b.ok("undo"), "nothing to files since esme is on")
	b.sh("echo > new.txt", func() { b.write("new.txt", "") })
	b.has(b.ok("undo"), "deleted and changed nothing", "-all")
	b.has(b.ok("undo", "-all"), "    1  today ", "Claude Code", "+1", "echo > new.txt", "new.txt")
	b.sh("rm -rf src\nrm notes.txt", b.rm("src", "notes.txt"))
	list := b.ok("undo")
	b.has(list, "    2  today ", "-3", `rm -rf src⏎ rm notes.txt`, "notes.txt, src")
	b.hasNot(list, "new.txt")

	b.write("notes.txt", "новые заметки") // человек завёл файл заново
	a := b.run("", false, "undo", "2")
	if a.code != 1 || !strings.Contains(a.errs, "-yes") || b.read("src/main.go") != "-" {
		t.Errorf("without a terminal: %+v", a)
	}
	b.has(a.out, "Change 2, today", "Claude Code in "+b.proj, "Comes back as it was:", filepath.Join("src", "main.go")+"  12 bytes", "Stays as it is now:\n  notes.txt: ")
	for _, no := range []string{"n\n", "\n", ""} {
		if a := b.run(no, true, "undo", "2"); a.code != 0 || !strings.HasSuffix(a.out, "Go ahead? [y/N] Nothing is changed.\n") || b.read("src/main.go") != "-" {
			t.Errorf("answered %q: %+v", no, a)
		}
	}
	if a := b.run("Y\n", true, "undo", "2"); a.code != 0 || !strings.HasSuffix(a.out, "Done: 2 files. `esme undo 3` takes this back.\n") {
		t.Errorf("agreed: %+v", a)
	}
	if b.read("src/main.go") != "package main" || b.read("src/deep/a.go") != "a" || b.read("notes.txt") != "новые заметки" {
		t.Error("not what the plan said")
	}
	b.has(b.ok("undo"), "you", "+2", "took change 2 back", "(taken back by 3)")
	// С -force — и изменённое; что там было, тоже можно вернуть.
	b.has(b.ok("undo", "-force", "-yes", "2"), "Done: 1 file. `esme undo 4`")
	if b.read("notes.txt") != "заметки" {
		t.Errorf("-force: %q", b.read("notes.txt"))
	}
	b.ok("undo", "4", "-yes")
	if b.read("notes.txt") != "новые заметки" {
		t.Errorf("an undo of an undo: %q", b.read("notes.txt"))
	}
	b.hasNot(b.ok("undo"), "(taken back by 4)")
	// Возврат вернули — изменение снова в силе, и отметки на нём нет.
	b.write("again.txt", "x")
	b.sh("rm again.txt", b.rm("again.txt"))
	n := regexp.MustCompile(`(?m)^ +(\d+)  today .*rm again\.txt`).FindStringSubmatch(b.ok("undo"))
	if n == nil {
		t.Fatalf("no change in the list:\n%s", b.ok("undo"))
	}
	k, _ := strconv.Atoi(n[1])
	b.ok("undo", n[1], "-yes")
	b.has(b.ok("undo"), fmt.Sprintf("rm again.txt  (taken back by %d)", k+1))
	b.ok("undo", strconv.Itoa(k+1), "-yes")
	b.hasNot(b.ok("undo"), fmt.Sprintf("(taken back by %d)\n       again.txt", k+1), "rm again.txt  (taken")
	if b.read("again.txt") != "-" {
		t.Error("an undo of an undo left the file")
	}
	// Созданное остаётся, пока не попросят.
	out := b.ok("undo", "1", "-yes")
	b.has(out, "-created removes it", "nothing to bring back")
	if b.read("new.txt") != "" {
		t.Error("the created file is gone")
	}
	b.has(b.ok("undo", "1", "-created", "-yes"), "Is removed", "Done: 1 file.")
	if b.read("new.txt") != "-" {
		t.Error("the created file stays")
	}
	b.has(b.ok("undo", "1", "-created", "-yes"), "nothing to take back")
	for _, bad := range [][]string{{"undo", "x"}, {"undo", "0"}, {"undo", "1", "2"}, {"undo", "-what"}, {"status", "x"}, {"off", "x"}, {"on", "x"}, {"what"}} {
		if a := b.run("", false, bad...); a.code != 2 || a.errs == "" {
			t.Errorf("esme %q: %+v", bad, a)
		}
	}
	if a := b.run("", false, "undo", "99"); a.code != 1 || a.errs == "" {
		t.Errorf("no such change: %+v", a)
	}
	// Длинный список — по частям, новое первым.
	for i := range 3 {
		name := fmt.Sprintf("f%d", i)
		b.write(name, "x")
		b.sh("rm "+name, b.rm(name))
	}
	out = b.ok("undo", "-n", "2")
	b.has(out, "rm f2", "rm f1", "older ones: esme undo -n 10")
	b.hasNot(out, "rm f0")
}

// Папка, на месте которой команда оставила файл: он уйдёт, и план говорит это.
func TestUndoAFolderTurnedIntoAFile(t *testing.T) {
	b := newBox(t)
	b.write("docs/one.md", "1")
	b.ok("-no-browser")
	b.sh("rm -rf docs && echo x > docs", func() { b.rm("docs")(); b.write("docs", "x") })
	b.has(b.ok("undo"), "-1 ~1", filepath.Join("docs", "one.md")+", docs\n")
	a := b.run("n\n", true, "undo", "1")
	b.has(a.out, "Comes back as it was:\n  docs  a folder again, instead of the file\n  "+filepath.Join("docs", "one.md")+"  1 byte\n")
	b.has(b.ok("undo", "1", "-yes"), "Done: 2 files. `esme undo 2`")
	if b.read("docs/one.md") != "1" {
		t.Error("the folder did not come back")
	}
	b.ok("undo", "2", "-yes")
	if b.read("docs") != "x" {
		t.Error("the undo of the undo did not bring the file")
	}
}

// Чужие слова в списке терминалом не управляют.
func TestUndoPrintsSafely(t *testing.T) {
	b := newBox(t)
	b.write("a.txt", "x")
	b.ok("-no-browser")
	b.sh("rm a.txt # \x1b[2J\u202egnp.exe\u009b1m\r\tend", b.rm("a.txt"))
	for _, out := range []string{b.ok("undo"), b.run("", false, "undo", "1").out} {
		if strings.ContainsAny(out, "\x1b\r\t\u202e\u009b") || !strings.Contains(out, `\u001b[2J\u202egnp.exe\u009b1m\u000d end`) {
			t.Errorf("%q", out)
		}
	}
	b.sh("rm b.txt; "+strings.Repeat("я", 500), func() { b.write("a.txt", "y") })
	b.write("a.txt", "z")
	b.sh(strings.Repeat("ю", 500), b.rm("a.txt"))
	b.has(b.ok("undo"), strings.Repeat("ю", 69)+"…\n")
}

// ⭐ Хук никогда не мешает агенту: ни кодом, ни словом — что бы ни пришло.
func TestHookNeverDisturbs(t *testing.T) {
	b := newBox(t)
	b.write("a.txt", "x")
	pre := func(change map[string]any) string {
		in := map[string]any{"hook_event_name": "PreToolUse", "session_id": "s", "cwd": b.proj, "tool_name": "Bash", "tool_input": map[string]any{"command": "rm a.txt"}, "tool_use_id": "t1"}
		for k, v := range change {
			in[k] = v
		}
		raw, _ := json.Marshal(in)
		return string(raw)
	}
	all := []string{"", "null", "[]", "{", `{"hook_event_name":5}`, `{"hook_event_name":"PreToolUse"}`, pre(map[string]any{"cwd": "relative"}), pre(map[string]any{"tool_use_id": ""}),
		pre(map[string]any{"hook_event_name": "Stop"}), pre(map[string]any{"tool_input": map[string]any{}}), pre(map[string]any{"cwd": filepath.Join(b.home, "nowhere")}),
		pre(map[string]any{"review_only": true}), pre(map[string]any{"tool_target_is_remote": true}), pre(map[string]any{"hook_event_name": "PostToolUse", "tool_use_id": "never-began"})}
	check := func(when string) {
		t.Helper()
		for _, in := range all {
			for _, args := range [][]string{{"hook", "claude-code"}, {"hook", "codex"}, {"hook"}, {"hook", "x", "y"}, {"hook", "-what", "codex"}} {
				if a := b.run(in, false, args...); a.code != 0 || a.out != "" || a.errs != "" && args[1:] == nil {
					t.Errorf("%s: %q %s: %+v", when, args, in, a)
				}
			}
		}
	}
	check("before esme is on")
	b.ok("-no-browser")
	check("on")
	if out := b.ok("undo", "-all"); !strings.Contains(out, "nothing to files") {
		t.Errorf("something was written down: %s", out)
	}
	// Хранилище копий сломано: агент работает, причина — в журнале программы.
	if err := os.RemoveAll(filepath.Join(b.dir(), "files")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(b.dir(), "files"), []byte("not a folder"), 0o600); err != nil {
		t.Fatal(err)
	}
	if a := b.run(pre(nil), false, "hook", "claude-code"); a.code != 0 || a.out != "" || a.errs != "" {
		t.Errorf("a broken store: %+v", a)
	}
	log, _ := os.ReadFile(filepath.Join(b.dir(), "esme.log"))
	b.has(string(log), "a hook did not do all of its work", "a hook was called without its description")
	// Ключ пропал: то же.
	if err := os.Remove(filepath.Join(b.dir(), "key")); err != nil {
		t.Fatal(err)
	}
	if a := b.run(pre(nil), false, "hook", "claude-code"); a.code != 0 || a.out != "" || a.errs != "" {
		t.Errorf("without the key: %+v", a)
	}
}

// Старый Claude Code не знает args и под Windows зовёт программу без слов: это
// хук, а не просьба открыть журнал.
func TestHookWithoutWords(t *testing.T) {
	b := newBox(t)
	b.ok("-no-browser")
	b.env["CLAUDE_PROJECT_DIR"] = b.proj
	if a := b.run("{}", false); a.code != 0 || a.out != "" || len(b.opened) != 0 {
		t.Errorf("a hook without words: %+v, opened %q", a, b.opened)
	}
	// Человек в терминале, который открыт из Claude Code, — человек.
	if a := b.run("", true); a.code != 0 || len(b.opened) != 1 {
		t.Errorf("a person: %+v, opened %q", a, b.opened)
	}
}

// ⭐ После перезагрузки журнал поднимается с первым разговором; порт занят
// чужой программой — человеку сказано, а токена та не видит.
func TestHookWakesTheJournal(t *testing.T) {
	b := newBox(t)
	b.ok("-no-browser")
	b.stop()
	start := map[string]any{"hook_event_name": "SessionStart", "session_id": "s", "cwd": b.proj}
	if out := b.hook("codex", start); out != "" || b.spawned != 2 {
		t.Errorf("the start of a conversation: %q, %d services", out, b.spawned)
	}
	m, _ := load(b.dir())
	eventually(t, "the journal is up", func() bool { _, ok, _ := m.running(); return ok })
	if out := b.hook("claude-code", start); out != "" || b.spawned != 2 {
		t.Errorf("it is running already: %q, %d services", out, b.spawned)
	}
	b.stop()
	b.write("a.txt", "x")
	b.sh("rm a.txt", b.rm("a.txt"))
	if b.spawned != 3 {
		t.Errorf("a command: %d services", b.spawned)
	}
	eventually(t, "the journal is up", func() bool { _, ok, _ := m.running(); return ok })
	b.stop()

	var mu sync.Mutex
	var got []string
	other := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.URL.String()+" "+r.Header.Get("Authorization")+r.Header.Get("x-es-token"))
		mu.Unlock()
		fmt.Fprint(w, `{"proof":"","version":"x"}`)
	})}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", b.port))
	if err != nil {
		t.Fatal(err)
	}
	go other.Serve(ln)
	defer other.Close()
	out := b.hook("claude-code", start)
	if msg, _ := parsed(t, out)["systemMessage"].(string); !strings.Contains(msg, "another program is using esme's port") || !strings.Contains(msg, "Run esme") || b.spawned != 3 {
		t.Errorf("the port is taken: %q, %d services", out, b.spawned)
	}
	b.write("b.txt", "x")
	b.sh("rm b.txt", b.rm("b.txt")) // копии файлов — и без журнала
	b.has(b.ok("undo"), "rm b.txt")
	b.has(b.ok("status"), "not running: another program")
	// esme переходит на другой порт, и клиенты — за ним.
	b.has(b.ok("-no-browser"), "esme is on for Claude Code and Codex")
	was := m.address()
	m, _ = load(b.dir())
	if m.address() == was {
		t.Fatal("the port is the same")
	}
	b.has(b.setting(".claude/settings.json"), m.address())
	b.has(b.setting(".codex/config.toml"), m.address())
	b.has(b.ok("status"), "is running at "+m.address())
	mu.Lock()
	defer mu.Unlock()
	for _, r := range got {
		if strings.Contains(r, m.token) {
			t.Errorf("the other program was given the token: %s", r)
		}
	}
	if len(got) == 0 {
		t.Error("nobody asked the other program who it is")
	}
}

// Обновили программу: служба прежней версии уступает новой.
func TestOnReplacesAnotherVersion(t *testing.T) {
	b := newBox(t)
	b.ok("-no-browser")
	b.stop()
	m, _ := load(b.dir())
	stopped := make(chan struct{})
	old := httptest.NewUnstartedServer(nil)
	old.Listener.Close()
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", b.port))
	if err != nil {
		t.Fatal(err)
	}
	old.Listener = ln
	old.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/esme/hello":
			_ = json.NewEncoder(w).Encode(hello{Proof: m.proof(r.URL.Query().Get("n")), Version: "esme v0.0.1"})
		case "/esme/stop":
			if r.Method == "POST" && r.Header.Get("Authorization") == "Bearer "+m.token {
				ln.Close()
				close(stopped)
			}
		}
	})
	old.Start()
	defer old.Close()
	b.has(b.ok("status"), "in another version (esme v0.0.1)")
	b.ok("-no-browser")
	select {
	case <-stopped:
	default:
		t.Error("the old version was not asked to stop")
	}
	if ver, ok, err := m.running(); !ok || ver != version.String("esme") || b.spawned != 2 {
		t.Errorf("running: %q %v %v, %d services", ver, ok, err, b.spawned)
	}
}

// Токена чужая служба не знает — и останавливать, и отвечать за себя не может.
func TestServiceIsOwn(t *testing.T) {
	b := newBox(t)
	b.ok("-no-browser")
	m, _ := load(b.dir())
	for _, token := range []string{"", "Bearer x", "Bearer "} {
		req, _ := http.NewRequest("POST", m.address()+"/esme/stop", nil)
		if token != "" {
			req.Header.Set("Authorization", token)
		}
		if resp, err := local.Do(req); err != nil {
			t.Fatalf("a stranger stopped the journal with %q: %v", token, err)
		} else if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("a stranger stops the journal with %q: %v", token, resp.Status)
		}
	}
	stranger := &me{cfg: m.cfg, token: "other"}
	if _, ok, err := stranger.running(); ok || !errors.Is(err, errOther) {
		t.Errorf("another token: %v %v", ok, err)
	}
	if _, ok, err := m.running(); !ok || err != nil {
		t.Errorf("its own: %v %v", ok, err)
	}
	// Вторая служба рядом не встаёт и отказом не считается.
	if err := serve(context.Background(), m, env{home: b.home}, slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Errorf("a second service: %v", err)
	}
	// Папку убрали: служба кончается сама.
	if err := os.Rename(m.path("esme.json"), m.path("gone")); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the service is over", func() bool { return free(m.cfg.Port) })
}

// Служба кончается сама в тот же миг, когда её просят остановиться: ответа нет,
// но и отказа тоже.
func TestServiceLeavesByItself(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		ln.Close()
		if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
			c.Close()
		}
	})}
	go srv.Serve(ln)
	defer srv.Close()
	if err := (&me{token: "x", cfg: config{Port: ln.Addr().(*net.TCPAddr).Port}}).stop(); err != nil {
		t.Errorf("stopping a service that is leaving: %v", err)
	}
}

// Команда, ушедшая в фон, дописывается за собой: её конец хук не видит.
func TestBackgroundCommand(t *testing.T) {
	b := newBox(t)
	b.write("a.txt", "x")
	b.write("b.txt", "x")
	b.ok("-no-browser")
	in := map[string]any{"session_id": "s", "prompt_id": "p1", "cwd": b.proj, "tool_name": "Bash", "tool_use_id": "bg",
		"tool_input": map[string]any{"command": "sleep 1; rm a.txt", "run_in_background": true}}
	for _, ev := range []string{"PreToolUse", "PostToolUse"} {
		in["hook_event_name"] = ev
		b.hook("claude-code", in)
	}
	b.has(b.ok("undo"), "nothing to files")
	b.rm("a.txt")()
	next := map[string]any{"hook_event_name": "PreToolUse", "session_id": "s", "prompt_id": "p2", "cwd": b.proj, "tool_name": "Bash", "tool_use_id": "fg", "tool_input": map[string]any{"command": "touch c"}}
	b.hook("claude-code", next)
	b.has(b.ok("undo"), "sleep 1; rm a.txt", "its end is not known", "a.txt")
	b.ok("undo", "1", "-yes")
	if b.read("a.txt") != "x" {
		t.Error("the file did not come back")
	}
}

// Правка Codex (apply_patch) и инструменты Claude Code называют файлы сами.
func TestHookNamesFiles(t *testing.T) {
	for name, c := range map[string]struct {
		in    string
		files []string
		cmd   string
		cwd   string
	}{
		"apply_patch": {`{"tool_name":"apply_patch","tool_input":{"command":"*** Begin Patch\n*** Add File: a b.go\n+x\n*** Update File: src/old.go\n*** Move to: src/new.go\n@@\n-*** Delete File: no.go\n+y\n*** Delete File: gone.go\r\n*** End Patch"}}`,
			[]string{"a b.go", "src/old.go", "src/new.go", "gone.go"}, "", "/w"},
		"apply_patch elsewhere": {`{"tool_name":"apply_patch","workspace_cwd":"/w/sub","tool_input":{"command":"*** Delete File: x"}}`, []string{"x"}, "", "/w/sub"},
		"Edit":                  {`{"tool_name":"Edit","tool_input":{"file_path":"/w/a.go","old_string":"x"}}`, []string{"/w/a.go"}, "", "/w"},
		"NotebookEdit":          {`{"tool_name":"NotebookEdit","tool_input":{"notebook_path":"/w/a.ipynb"}}`, []string{"/w/a.ipynb"}, "", "/w"},
		"Bash":                  {`{"tool_name":"Bash","tool_input":{"command":"rm x"}}`, nil, "rm x", "/w"},
		// Не вызовы: показано человеку, идёт на другой машине, без файлов.
		"apply_patch shown":  {`{"tool_name":"apply_patch","review_only":true,"tool_input":{"command":"*** Delete File: x"}}`, nil, "", ""},
		"apply_patch remote": {`{"tool_name":"apply_patch","tool_target_is_remote":true,"tool_input":{"command":"*** Delete File: x"}}`, nil, "", ""},
		"apply_patch empty":  {`{"tool_name":"apply_patch","tool_input":{"command":""}}`, nil, "", ""},
	} {
		in := hookInput{ID: "t", Cwd: "/w", Prompt: "p", Session: "s", Parent: "outer"}
		if runtime.GOOS == "windows" {
			t.Skip("paths of another system")
		}
		if err := json.Unmarshal([]byte(c.in), &in); err != nil {
			t.Fatal(err)
		}
		got, ok := in.call("codex")
		want := fileundo.Call{ID: "t", Parent: "outer", Client: "codex", Session: "s", Turn: "p", Tool: name, Command: c.cmd, Files: c.files, Cwd: c.cwd}
		want.Tool, _, _ = strings.Cut(name, " ")
		if ok != (c.cwd != "") || ok && !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v %+v, want %+v", name, ok, got, want)
		}
	}
}

// ⭐ esme off возвращает настройки, какими они были, и останавливает службу;
// журнал и копии остаются.
func TestOff(t *testing.T) {
	b := newBox(t)
	b.has(b.ok("off"), "esme is off")
	const claude = "{\n  \"env\": {\n    \"FOO\": \"1\"\n  },\n  \"hooks\": {\n    \"Stop\": [\n      {\n        \"hooks\": [\n          {\n            \"type\": \"command\",\n            \"command\": \"say done\"\n          }\n        ]\n      }\n    ]\n  }\n}\n"
	const codex = "model = \"gpt-5.6\"\n\n[projects.\"/w\"]\ntrust_level = \"trusted\"\n"
	b.set(".claude/settings.json", claude)
	b.set(".codex/config.toml", codex)
	b.write("a.txt", "x")
	b.ok("-no-browser")
	b.sh("rm a.txt", b.rm("a.txt"))
	m, _ := load(b.dir())
	out := b.ok("off")
	b.has(out, "Claude Code is as it was", "Codex is as it was", "esme is off", b.dir())
	if got := b.setting(".claude/settings.json"); got != claude {
		t.Errorf("settings.json:\n%s", got)
	}
	if got := b.setting(".codex/config.toml"); strings.TrimSpace(got) != strings.TrimSpace(codex) {
		t.Errorf("config.toml:\n%s", got)
	}
	if b.setting(".codex/hooks.json") != "" {
		t.Error("hooks.json stays")
	}
	if !free(m.cfg.Port) {
		t.Error("the service is running")
	}
	out = b.ok("status")
	b.has(out, "esme is off", "1 change that can be taken back, 1 folder.", b.dir())
	b.hasNot(out, "Claude Code", "Codex", "running")
	// Клиент, открытый до этого, ещё зовёт хуки: ни службы, ни копий.
	b.write("b.txt", "x")
	b.hook("claude-code", map[string]any{"hook_event_name": "SessionStart", "session_id": "s", "cwd": b.proj})
	b.sh("rm b.txt", b.rm("b.txt"))
	if b.spawned != 1 {
		t.Error("a hook has started the service")
	}
	b.hasNot(b.ok("undo"), "b.txt")
	b.ok("undo", "1", "-yes") // вернуть можно и выключенным
	if b.read("a.txt") != "x" {
		t.Error("the file did not come back")
	}
	b.hasNot(b.ok("off"), "as it was")
	// Служба, которую хук запустил в тот же миг, кончается сама.
	over := make(chan answer, 1)
	go func() { over <- b.run("", false, "run") }()
	select {
	case a := <-over:
		if a.code != 0 || a.errs != "" || !free(m.cfg.Port) {
			t.Errorf("a service that came too late: %+v", a)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("a service that came too late works on")
	}
	// Снова включённый продолжает тот же журнал.
	b.ok("-no-browser")
	if again, _ := load(b.dir()); again.token != m.token {
		t.Error("another token")
	}
	var acts struct{ Actions []view.Action }
	eventually(t, "the journal goes on", func() bool { b.api("/api/actions", &acts); return len(acts.Actions) == 2 })
}

// Машину после esme настроил офис: esme off убирает свои хуки — с ними служба
// поднялась бы с первым же разговором, — а настройки офиса остаются.
func TestOffAfterTheOffice(t *testing.T) {
	b := newBox(t)
	b.ok("-no-browser")
	office := &clientsetup.Setup{Gateway: "https://gate.office.example:8443", Token: "estk_" + strings.Repeat("a", 43), Mode: clientsetup.ModeObserve}
	claude, _, err := clientsetup.ClaudeUserSettings([]byte(b.setting(".claude/settings.json")), office)
	if err != nil {
		t.Fatal(err)
	}
	b.set(".claude/settings.json", string(claude))
	b.set(".codex/config.toml", clientsetup.CodexConfig(b.setting(".codex/config.toml"), office, true))
	b.managed = []string{filepath.Join(b.home, "managed.json")}
	b.set("managed.json", "{}")
	b.ok("off")
	b.has(b.setting(".claude/settings.json"), "https://gate.office.example:8443/otel/v1/logs", office.Token)
	b.has(b.setting(".codex/config.toml"), "https://gate.office.example:8443/otel/v1/logs", office.Token)
	b.hasNot(b.setting(".claude/settings.json"), "PreToolUse")
	if b.setting(".codex/hooks.json") != "" {
		t.Error("the hooks of Codex stay")
	}
	// И своё — из-под управляемых настроек офиса — тоже.
	b = newBox(t)
	b.ok("-no-browser")
	b.managed = []string{filepath.Join(b.home, "managed.json")}
	b.set("managed.json", "{}")
	b.has(b.ok("off"), "Claude Code is as it was", "Codex is as it was")
	if got := b.setting(".claude/settings.json"); got != "" {
		t.Errorf("the settings under the managed ones: %s", got)
	}
}

// Файл настроек, который на деле ссылка, правится там, где лежит; прежний —
// рядом, и второй раз его не заменяют.
func TestSettingsBehindALink(t *testing.T) {
	b := newBox(t)
	real := filepath.Join(b.home, "dotfiles.json")
	if err := os.WriteFile(real, []byte(`{"theme":"dark"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(b.home, ".claude", "settings.json")
	if err := os.Symlink(real, link); err != nil {
		t.Skip("no symlinks here:", err)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Skip("no symlinks here") // Wine делает вместо неё файл
	}
	b.ok("-no-browser")
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link: %v %v", fi, err)
	}
	b.has(b.setting("dotfiles.json"), "PreToolUse")
	b.ok("off")
	b.ok("-no-browser")
	if got := b.setting("dotfiles.json.bak"); got != `{"theme":"dark"}` {
		t.Errorf("the settings before esme: %q", got)
	}
	b.ok("off")
	if got := parsed(t, b.setting("dotfiles.json")); !reflect.DeepEqual(got, map[string]any{"theme": "dark"}) {
		t.Errorf("after esme: %v", got)
	}
}

// Настройки поправили руками или остались от другого журнала: status говорит, а
// esme чинит.
func TestStatusOfOtherSettings(t *testing.T) {
	b := newBox(t)
	if a := b.run("", false, "status"); a.code != 1 || !strings.Contains(a.errs, "run esme") {
		t.Errorf("before esme is on: %+v", a)
	}
	b.ok("-no-browser")
	b.set(".claude/settings.json", strings.Replace(b.setting(".claude/settings.json"), "estk_", "estk_X", 1))
	b.set(".codex/hooks.json", "")
	for range 2 { // status только смотрит
		b.has(b.ok("status"), "Claude Code: its settings are not the ones of this journal", "Codex: its settings are not the ones")
	}
	b.ok("-no-browser")
	b.has(b.ok("status"), "Claude Code: in the journal, with copies", "Codex: in the journal, with copies")
	if err := os.RemoveAll(filepath.Join(b.home, ".codex")); err != nil {
		t.Fatal(err)
	}
	b.has(b.ok("status"), "Codex: not on this computer")
}

func TestMainWords(t *testing.T) {
	b := newBox(t)
	for _, args := range [][]string{{"-h"}, {"--help"}, {"help"}} {
		b.has(b.ok(args...), "esme undo", "esme off", "stays on this computer")
	}
	for _, args := range [][]string{{"-version"}, {"--version"}} {
		if got := b.ok(args...); got != version.String("esme")+"\n" {
			t.Errorf("%q", got)
		}
	}
	if a := b.run("", false, "undo", "-h"); a.code != 0 || !strings.Contains(a.errs, "-force") {
		t.Errorf("undo -h: %+v", a)
	}
	for goos, want := range map[string]string{"windows": filepath.Join("L", "evidencestore", "me"), "darwin": filepath.Join("H", "Library", "Application Support", "evidencestore", "me"),
		"linux": filepath.Join("H", ".local", "share", "evidencestore", "me")} {
		if got := dataDir(goos, "H", func(k string) string { return map[string]string{"LOCALAPPDATA": "L", "XDG_DATA_HOME": "relative"}[k] }); got != want {
			t.Errorf("%s: %s", goos, got)
		}
	}
	if got := when(time.Date(2026, 12, 21, 15, 4, 0, 0, time.Local), time.Date(2026, 12, 22, 1, 0, 0, 0, time.Local)); got != "21 Dec 15:04" {
		t.Errorf("yesterday: %q", got)
	}
	if got := when(time.Date(2025, 12, 21, 15, 4, 0, 0, time.Local), time.Date(2026, 12, 21, 16, 0, 0, 0, time.Local)); got != "2025-12-21" {
		t.Errorf("a year ago: %q", got)
	}
}
