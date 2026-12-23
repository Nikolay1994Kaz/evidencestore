package llmgate

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

func TestClientOfAgent(t *testing.T) {
	for ua, want := range map[string]ClientNote{
		"claude-cli/2.1.355 (external, cli)":                                   {"claude-cli", "2.1.355"},
		"codex_cli_rs/0.172.0 (Ubuntu 24.4.0; x86_64) xterm-256color":          {"codex_cli_rs", "0.172.0"},
		"Codex Desktop/0.110.0 (Mac OS 15.7.3; arm64) unknown (nested (deep))": {"Codex Desktop", "0.110.0"},
		"OpenAI/Python 1.55.0":                                                 {"OpenAI/Python", "1.55.0"},
		"Anthropic/JS 0.60.0":                                                  {"Anthropic/JS", "0.60.0"},
		"OpenAI/Python":                                                        {"OpenAI/Python", ""},
		"python-requests/2.32.3":                                               {"python-requests", "2.32.3"},
		"curl/8.5.0":                                                           {"curl", "8.5.0"},
		"node":                                                                 {"node", ""},
		"Python/3.11 aiohttp/3.11.11":                                          {"Python", "3.11"},
		"one two three four five/1.0":                                          {"one", ""},
		"tool/" + strings.Repeat("9", 100):                                     {"tool", strings.Repeat("9", 64)},
		strings.Repeat("n", 100) + "/1":                                        {strings.Repeat("n", 64), "1"},
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Cursor/1.2.3 Chrome/140.0.0.0 Electron/37.1.0 Safari/537.36": {"Cursor", "1.2.3"},
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36":                                        {"Mozilla", ""},
	} {
		if got := clientOfAgent(ua); got == nil || *got != want {
			t.Errorf("%q: %+v, want %+v", ua, got, want)
		}
	}
	for _, ua := range []string{"", "   ", "(only a comment)", "<script>/1", "имя/1.0", "a\"b/1", "x/1\"2"} {
		if got := clientOfAgent(ua); got != nil {
			t.Errorf("%q: %+v, want nothing", ua, got)
		}
	}
}

// ⭐ П. 124: в квитанции запроса — программа и её версия со слов клиента,
// субагент и тот, кто отвечает за агента без человека. У человека
// ответственного нет, а агента, за которого никто не отвечает, шлюз не
// пускает.
func TestReceiptNamesTheProgramAndTheOwner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	tok := map[string]string{}
	var lines []string
	for name, rest := range map[string]string{"ivanov": "", "nightly": `, "owner": "ivanov"`, "stray": `, "owner": "sidorov"`} {
		token, sum := users.NewToken()
		tok[name] = token
		lines = append(lines, `{"name": "`+name+`", "token_sha256": "`+sum+`", "access": ["llm"]`+rest+`}`)
	}
	if err := os.WriteFile(path, []byte(`{"users": [`+strings.Join(lines, ",")+`]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := users.Load(path, users.Options{Service: "llm"})
	if err != nil {
		t.Fatal(err)
	}
	var sent string
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		sent = r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, plainAnswer)
	}, func(c *Config) { c.Users, c.TokenHeader = list, "x-es-token" })
	body := `{"model":"claude-test","messages":[{"role":"user","content":"привет"}]}`
	const ua = "claude-cli/2.1.355 (external, cli)"
	b.post(msgPath, body, map[string]string{"x-es-token": tok["ivanov"], "User-Agent": ua, "X-Claude-Code-Agent-Id": "agent-7", "X-Claude-Code-Request-Class": "subagent"})
	if sent != ua {
		t.Errorf("the model got the User-Agent %q; the gateway passes it as it is", sent)
	}
	b.post(msgPath, body, map[string]string{"x-es-token": tok["nightly"], "User-Agent": "OpenAI/Python 1.55.0"})
	resp, raw := b.post(msgPath, body, map[string]string{"x-es-token": tok["stray"]})
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(raw), "nobody answers for the agent stray") {
		t.Errorf("an agent nobody answers for: %d %s", resp.StatusCode, raw)
	}
	recs := b.chain()
	if len(recs) != 4 {
		t.Fatalf("%d receipts, want two requests with their answers", len(recs))
	}
	if r := recs[0]; r.Action != "ivanov" || r.Request.Owner != "" || r.Request.AgentID != "agent-7" || r.Request.Client == nil || *r.Request.Client != (ClientNote{"claude-cli", "2.1.355"}) {
		t.Errorf("a person's request: %s", r.Body)
	}
	if r := recs[2]; r.Action != "nightly" || r.Request.Owner != "ivanov" || r.Request.Client == nil || *r.Request.Client != (ClientNote{"OpenAI/Python", "1.55.0"}) {
		t.Errorf("an agent's request: %s", r.Body)
	}
	if s := string(recs[0].Body); strings.Contains(s, `"owner"`) {
		t.Errorf("a person's receipt has an owner: %s", s)
	}
}
