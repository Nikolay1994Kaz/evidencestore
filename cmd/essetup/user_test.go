package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ⭐ Без прав администратора (-user, сценарий входа групповой политики):
// запроса прав нет, корней, файла управляемых настроек и переменной среды нет
// — свои переменные дописываются к ~/.claude/settings.json человека (его
// ключи остаются, прежний файл — в .bak), у Codex токен в самом config.toml.
// Повтор файла не меняет; наблюдение сменяет переменные; удаление оставляет
// только написанное человеком.
func TestUser(t *testing.T) {
	s := newStand(t)
	s.m.elevated = false
	s.file("ivanov", "pg-shop:8444")
	settings := filepath.Join(s.home, ".claude", "settings.json")
	codex := filepath.Join(s.home, ".codex", "config.toml")
	os.MkdirAll(filepath.Dir(settings), 0o700)
	os.MkdirAll(filepath.Dir(codex), 0o700)
	mineClaude := `{"model": "opus", "env": {"MY_VAR": "1"}}`
	os.WriteFile(settings, []byte(mineClaude), 0o600)
	os.WriteFile(codex, []byte("# мой файл\n"), 0o600)

	code, out, errs := s.run("-user", "-no-pause")
	if code != 0 || errs != "" {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	if len(s.m.relaunched) > 0 || len(s.m.roots) > 0 || s.m.token != "" {
		t.Fatalf("machine-wide changes: relaunched %v, roots %d, ES_TOKEN %q", s.m.relaunched, len(s.m.roots), s.m.token)
	}
	if _, err := os.Stat(s.m.claude); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the managed settings are written")
	}
	cc := s.read(settings)
	for _, want := range []string{`"model": "opus"`, `"MY_VAR": "1"`, `"ANTHROPIC_BASE_URL": "https://gate.office.example:8443/anthropic"`, `"ANTHROPIC_CUSTOM_HEADERS": "x-es-token: ` + testToken} {
		if !strings.Contains(cc, want) {
			t.Errorf("no %q in settings.json:\n%s", want, cc)
		}
	}
	if strings.Contains(cc, "allowedProviders") || strings.Contains(cc, "managedMcpServers") {
		t.Fatalf("settings.json:\n%s", cc)
	}
	if s.read(settings+".bak") != mineClaude {
		t.Fatal("the previous settings.json is not kept in .bak")
	}
	toml := s.read(codex)
	for _, want := range []string{"# мой файл", `"x-es-token" = "` + testToken, "[mcp_servers.pg-shop]"} {
		if !strings.Contains(toml, want) {
			t.Errorf("no %q in config.toml:\n%s", want, toml)
		}
	}
	for _, want := range []string{"the CA of the employee's file is not added", "the MCP servers are not set up this way", "the gateway answers", "in this person's own profile"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, testToken) || strings.Contains(out, "Delete ") {
		t.Fatalf("the output:\n%s", out)
	}

	// Повтор при каждом входе — тот же файл.
	if code, out, _ := s.run("-user", "-no-pause"); code != 0 || s.read(settings) != cc || !strings.Contains(out, "settings.json (as it was)") {
		t.Fatalf("a second run:\n%s\n%s", out, s.read(settings))
	}

	if code, out, errs := s.run("-user", "-observe", "-no-pause"); code != 0 || errs != "" {
		t.Fatalf("observation: %d\n%s\n%s", code, out, errs)
	}
	cc = s.read(settings)
	if strings.Contains(cc, "ANTHROPIC_") || !strings.Contains(cc, `"OTEL_EXPORTER_OTLP_HEADERS": "x-es-token=`+testToken) || !strings.Contains(cc, `"MY_VAR": "1"`) {
		t.Fatalf("settings.json in observation:\n%s", cc)
	}
	if toml := s.read(codex); !strings.Contains(toml, "[otel]") || strings.Contains(toml, "model_provider") {
		t.Fatalf("config.toml in observation:\n%s", toml)
	}

	if code, out, errs := s.run("-user", "-remove", "-no-pause"); code != 0 || errs != "" {
		t.Fatalf("removal: %d\n%s\n%s", code, out, errs)
	}
	cc = s.read(settings)
	if strings.Contains(cc, "OTEL_") || strings.Contains(cc, testToken) || !strings.Contains(cc, `"MY_VAR": "1"`) || !strings.Contains(cc, `"model": "opus"`) {
		t.Fatalf("settings.json after the removal:\n%s", cc)
	}
	if left := s.read(codex); left != "# мой файл\n" {
		t.Fatalf("config.toml after the removal:\n%s", left)
	}
	// Удаление там, где ничего не ставили, — не ошибка и ничего не заводит.
	other := newStand(t)
	other.m.elevated = false
	if code, out, errs := other.run("-user", "-remove", "-no-pause"); code != 0 || errs != "" {
		t.Fatalf("removal from a clean profile: %d\n%s\n%s", code, out, errs)
	}
	if _, err := os.Stat(filepath.Join(other.home, ".claude")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the removal made .claude")
	}
}

// Файл настроек человека, который не JSON-объект, и чужая таблица [otel] у
// Codex в наблюдении — отказ до всякой записи.
func TestUserRefusesBeforeWriting(t *testing.T) {
	s := newStand(t)
	s.m.elevated = false
	s.file("ivanov")
	settings := filepath.Join(s.home, ".claude", "settings.json")
	codex := filepath.Join(s.home, ".codex", "config.toml")
	os.MkdirAll(filepath.Dir(settings), 0o700)
	os.MkdirAll(filepath.Dir(codex), 0o700)
	os.WriteFile(settings, []byte(`[1, 2]`), 0o600)
	os.WriteFile(codex, []byte("# мой файл\n"), 0o600)
	code, _, errs := s.run("-user", "-no-pause")
	if code != 1 || !strings.Contains(errs, "is not a JSON object") || s.read(codex) != "# мой файл\n" {
		t.Fatalf("exit %d\n%s\n%s", code, errs, s.read(codex))
	}

	os.WriteFile(settings, []byte(`{}`), 0o600)
	os.WriteFile(codex, []byte("[otel]\nexporter = { otlp-http = { endpoint = \"https://mine.example\" } }\n"), 0o600)
	code, _, errs = s.run("-user", "-observe", "-no-pause")
	if code != 1 || !strings.Contains(errs, "an [otel] table of its own") || s.read(settings) != `{}` {
		t.Fatalf("exit %d\n%s\n%s", code, errs, s.read(settings))
	}
}
