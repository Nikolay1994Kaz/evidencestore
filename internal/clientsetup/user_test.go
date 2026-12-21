package clientsetup

import (
	"encoding/json"
	"strings"
	"testing"
)

// Файл настроек человека: свои переменные дописываются к его ключам и
// переменным, смена режима убирает переменные прежнего, удаление — только
// свои; повтор не меняет файла; не JSON-объект — не трогается.
func TestClaudeUserSettings(t *testing.T) {
	s := &Setup{Gateway: "https://gate.office.example:8443", Token: "estk_" + strings.Repeat("A", 43), Mode: ModeObserve}
	mine := []byte(`{"model": "opus", "env": {"MY_VAR": "1"}, "permissions": {"allow": ["Bash(ls)"]}}`)
	out, changed, err := ClaudeUserSettings(mine, s)
	if err != nil || !changed {
		t.Fatal(changed, err)
	}
	var v struct {
		Model       string            `json:"model"`
		Env         map[string]string `json:"env"`
		Permissions map[string]any    `json:"permissions"`
	}
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatal(err)
	}
	if v.Model != "opus" || v.Env["MY_VAR"] != "1" || v.Permissions == nil || v.Env["OTEL_EXPORTER_OTLP_HEADERS"] != "x-es-token="+s.Token ||
		v.Env["OTEL_EXPORTER_OTLP_LOGS_ENDPOINT"] != "https://gate.office.example:8443/otel/v1/logs" {
		t.Fatalf("%s", out)
	}
	if again, changed, _ := ClaudeUserSettings(out, s); changed || string(again) != string(out) {
		t.Fatalf("a second run changes the file:\n%s", again)
	}
	gw := *s
	gw.Mode = ""
	switched, _, _ := ClaudeUserSettings(out, &gw)
	if strings.Contains(string(switched), "OTEL_") || !strings.Contains(string(switched), `"ANTHROPIC_BASE_URL": "https://gate.office.example:8443/anthropic"`) || !strings.Contains(string(switched), "MY_VAR") {
		t.Fatalf("switched to the gateway:\n%s", switched)
	}
	back, changed, err := ClaudeUserWithout(switched)
	if err != nil || !changed || strings.Contains(string(back), "estk_") || strings.Contains(string(back), "ANTHROPIC") || !strings.Contains(string(back), `"MY_VAR": "1"`) || !strings.Contains(string(back), `"model": "opus"`) {
		t.Fatalf("removal (%v %v):\n%s", changed, err, back)
	}
	// Своя телеметрия человека (не наш заголовок) остаётся.
	own := []byte(`{"env": {"CLAUDE_CODE_ENABLE_TELEMETRY": "1", "OTEL_EXPORTER_OTLP_HEADERS": "Authorization=Bearer mine"}}`)
	if r, changed, _ := ClaudeUserWithout(own); changed || string(r) != string(own) {
		t.Fatalf("the person's own telemetry is taken:\n%s", r)
	}
	if _, _, err := ClaudeUserSettings([]byte(`[1, 2]`), s); err != ErrUserSettings {
		t.Fatalf("not an object: %v", err)
	}
	if _, _, err := ClaudeUserSettings([]byte(`{"env": "x"}`), s); err != ErrUserSettings {
		t.Fatalf("env not an object: %v", err)
	}
	if out, _, err := ClaudeUserSettings(nil, s); err != nil || !strings.Contains(string(out), "OTEL_LOGS_EXPORTER") {
		t.Fatalf("no file: %v\n%s", err, out)
	}
}
