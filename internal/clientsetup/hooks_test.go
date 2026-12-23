package clientsetup

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

const testProgram = "/home/и ван/.local/share/evidencestore/me/bin/esme"

// hooksOf — хуки файла словами: событие, набор, команды.
func hooksOf(t *testing.T, raw []byte) string {
	t.Helper()
	var f struct {
		Hooks map[string][]struct {
			Matcher string
			Hooks   []struct {
				Command string
				Args    []string
				Timeout int
			}
		}
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	var out []string
	for _, event := range []string{"SessionStart", "PreToolUse", "PostToolUse", "PostToolUseFailure", "Stop"} {
		for _, g := range f.Hooks[event] {
			for _, h := range g.Hooks {
				out = append(out, strings.TrimSpace(event+"("+g.Matcher+") "+strings.Join(append([]string{h.Command}, h.Args...), " ")))
			}
		}
	}
	return strings.Join(out, "\n")
}

// ⭐ Хуки обоих клиентов: свои дописываются к хукам и настройкам человека, повтор
// ничего не меняет, а удаление возвращает то, что было.
func TestHooks(t *testing.T) {
	mine := `{"model": "opus", "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "~/check.sh hook claude-code"}]}],
		"Stop": [{"hooks": [{"type": "command", "command": "notify"}]}], "Notification": []}}`
	for _, c := range []struct{ client, goos, call, want string }{
		{ClaudeCode, "linux", `'` + testProgram + `' hook claude-code`, "SessionStart() %\nPreToolUse(Bash) ~/check.sh hook claude-code\nPreToolUse(Bash|PowerShell|Edit|Write|MultiEdit|NotebookEdit) %\n" +
			"PostToolUse(Bash|PowerShell|Edit|Write|MultiEdit|NotebookEdit) %\nPostToolUseFailure(Bash|PowerShell|Edit|Write|MultiEdit|NotebookEdit) %\nStop() notify"},
		{ClaudeCode, "windows", testProgram + ` hook claude-code`, ""},
		{Codex, "darwin", `'` + testProgram + `' hook codex`, "SessionStart() %\nPreToolUse(Bash) ~/check.sh hook claude-code\nPreToolUse(Bash|apply_patch) %\nPostToolUse(Bash|apply_patch) %\nStop() notify"},
		{Codex, "windows", `"` + testProgram + `" hook codex`, ""},
	} {
		out, changed, err := Hooks([]byte(mine), c.client, testProgram, c.goos, true)
		if err != nil || !changed {
			t.Fatalf("%s: %v %v", c.client, changed, err)
		}
		if want := strings.ReplaceAll(c.want, "%", c.call); c.want != "" && hooksOf(t, out) != want {
			t.Errorf("%s, %s:\n%s\nwant\n%s", c.client, c.goos, hooksOf(t, out), want)
		}
		if !strings.Contains(hooksOf(t, out), c.call) || !strings.Contains(string(out), `"model": "opus"`) || !strings.Contains(string(out), `"Notification": []`) {
			t.Errorf("%s, %s:\n%s", c.client, c.goos, out)
		}
		if again, changed, err := Hooks(out, c.client, testProgram, c.goos, true); err != nil || changed || string(again) != string(out) {
			t.Errorf("%s: a second time: %v %v", c.client, changed, err)
		}
		// Программа переехала — прежний вызов уходит.
		if moved, _, _ := Hooks(out, c.client, "/new/esme", c.goos, true); strings.Contains(string(moved), testProgram) || !strings.Contains(string(moved), "/new/esme") {
			t.Errorf("%s: after the program moved:\n%s", c.client, moved)
		}
		back, changed, empty, err := HooksWithout(out)
		if err != nil || !changed || empty || hooksOf(t, back) != hooksOf(t, []byte(mine)) || !strings.Contains(string(back), `"Notification": []`) {
			t.Errorf("%s: taken away: %v %v %v\n%s", c.client, changed, empty, err, back)
		}
	}
	// Без копий файлов остаётся один хук: он поднимает журнал.
	for _, client := range []string{ClaudeCode, Codex} {
		full, _, _ := Hooks([]byte(mine), client, testProgram, "linux", true)
		out, changed, err := Hooks(full, client, testProgram, "linux", false)
		if want := "SessionStart() '" + testProgram + "' hook " + client + "\nPreToolUse(Bash) ~/check.sh hook claude-code\nStop() notify"; err != nil || !changed || hooksOf(t, out) != want {
			t.Errorf("%s without copies: %v %v\n%s", client, changed, err, hooksOf(t, out))
		}
	}
	// Кавычка в пути: строку выполнит оболочка, и путь дойдёт до программы целым.
	if h := hookCommand("/home/o'brien/my esme", Codex, "linux"); h.Command != `'/home/o'\''brien/my esme' hook codex` {
		t.Errorf("a quote in the path: %s", h.Command)
	}
	// Файла не было — после удаления от него ничего не остаётся.
	out, _, err := Hooks(nil, Codex, testProgram, "linux", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, changed, empty, err := HooksWithout(out); !changed || !empty || err != nil {
		t.Errorf("a file of ours alone: %v %v %v", changed, empty, err)
	}
	if raw, changed, empty, err := HooksWithout([]byte(mine)); changed || empty || err != nil || string(raw) != mine {
		t.Errorf("nothing of ours: %v %v %v", changed, empty, err)
	}
	for _, bad := range []string{"[]", "{", `{"hooks": []}`, `{"hooks": {"Stop": [1]}}`} {
		if _, _, err := Hooks([]byte(bad), Codex, testProgram, "linux", true); !errors.Is(err, ErrUserSettings) {
			t.Errorf("%s: %v", bad, err)
		}
	}
	// Своё рядом с чужим в одной группе: чужое остаётся.
	mixed := `{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "'/a/esme' hook codex"}, {"type": "command", "command": "notify"}, {"type": "prompt"}]}]}}`
	if raw, changed, _, err := HooksWithout([]byte(mixed)); !changed || err != nil || strings.Contains(string(raw), "esme") || !strings.Contains(string(raw), "notify") || !strings.Contains(string(raw), "prompt") {
		t.Errorf("a shared group: %v %v\n%s", changed, err, raw)
	}
	// Имя программы — не подстрока чужого.
	for _, other := range []string{"'/a/notesme' hook codex", "esme-tool hook codex", "'/a/esme' hook codex --more", "'/a/esme' undo"} {
		raw, _ := json.Marshal(map[string]any{"hooks": map[string]any{"Stop": []any{map[string]any{"hooks": []any{map[string]any{"type": "command", "command": other}}}}}})
		if _, changed, _, _ := HooksWithout(raw); changed {
			t.Errorf("%s: taken for ours", other)
		}
	}
}

// Кому клиент уже отдаёт журнал: шлюзу офиса, своему сборщику человека, никому.
func TestReportsTo(t *testing.T) {
	office := &Setup{Gateway: "https://gate.office.example:8443", Token: tokenPrefix + strings.Repeat("a", 43)}
	observed := *office
	observed.Mode = ModeObserve
	claude := func(s *Setup) string { raw, _, _ := ClaudeUserSettings(nil, s); return string(raw) }
	for _, c := range []struct {
		name, old, address string
		ours               bool
	}{
		{"no file", "", "", false},
		{"nothing of it", `{"env": {"A": "1", "ANTHROPIC_BASE_URL": "https://proxy"}}`, "", false},
		{"the gateway", claude(office), "https://gate.office.example:8443/anthropic", true},
		{"observation", claude(&observed), "https://gate.office.example:8443/otel/v1/logs", true},
		{"their own collector", `{"env": {"OTEL_EXPORTER_OTLP_ENDPOINT": "http://localhost:4318", "OTEL_LOGS_EXPORTER": "otlp"}}`, "http://localhost:4318", false},
		{"their own metrics", `{"env": {"OTEL_METRICS_EXPORTER": "prometheus", "OTEL_LOGS_EXPORTER": "none"}}`, "prometheus", false},
	} {
		if address, ours, err := ClaudeReportsTo([]byte(c.old)); address != c.address || ours != c.ours || err != nil {
			t.Errorf("Claude Code, %s: %q %v %v", c.name, address, ours, err)
		}
	}
	if _, _, err := ClaudeReportsTo([]byte("[")); !errors.Is(err, ErrUserSettings) {
		t.Errorf("not JSON: %v", err)
	}
	for _, c := range []struct {
		name, old, address string
		ours               bool
	}{
		{"no file", "", "", false},
		{"another provider", "[model_providers.x]\nbase_url = \"https://x\"\n", "", false},
		{"the gateway", CodexConfig("", office, true), "https://gate.office.example:8443/chatgpt", true},
		{"observation", CodexConfig("model = \"m\"\n", &observed, true), "https://gate.office.example:8443/otel/v1/logs", true},
		{"their own collector", "[otel]\nexporter = { otlp-http = { endpoint = \"http://localhost:4318\" } }\n", "http://localhost:4318", false},
		{"their own table", "[otel]\nenvironment = \"dev\"\n", "[otel]", false},
	} {
		if address, ours := CodexReportsTo(c.old); address != c.address || ours != c.ours {
			t.Errorf("Codex, %s: %q %v", c.name, address, ours)
		}
	}
}
