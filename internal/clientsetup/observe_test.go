package clientsetup

import (
	"encoding/json"
	"strings"
	"testing"
)

func observeSetup() *Setup {
	return &Setup{Gateway: "https://gate.office.example:8443", Token: "estk_" + strings.Repeat("A", 43), Mode: ModeObserve, Mcp: []string{"pg-shop:8444"}}
}

// Режим наблюдения: в настройках Claude Code нет ни адреса шлюза, ни
// allowedProviders (вкладка Code приложения Claude работает, P-914), а журнал
// OpenTelemetry уходит на шлюз с токеном. Серверы MCP — как в режиме через
// шлюз.
func TestClaudeSettingsObserve(t *testing.T) {
	raw := ClaudeSettings(observeSetup())
	var v map[string]any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if _, ok := v["allowedProviders"]; ok {
		t.Errorf("allowedProviders in observe mode:\n%s", raw)
	}
	env := v["env"].(map[string]any)
	want := map[string]string{
		"CLAUDE_CODE_ENABLE_TELEMETRY": "1", "OTEL_LOGS_EXPORTER": "otlp", "OTEL_METRICS_EXPORTER": "none",
		"OTEL_EXPORTER_OTLP_LOGS_PROTOCOL": "http/json", "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT": "https://gate.office.example:8443/otel/v1/logs",
		"OTEL_EXPORTER_OTLP_HEADERS": "x-es-token=estk_" + strings.Repeat("A", 43),
		"OTEL_LOG_USER_PROMPTS":      "1", "OTEL_LOG_TOOL_DETAILS": "1", "OTEL_LOG_ASSISTANT_RESPONSES": "1", "OTEL_LOG_RAW_API_BODIES": "1",
	}
	for k, w := range want {
		if env[k] != w {
			t.Errorf("env %s = %v, want %q", k, env[k], w)
		}
	}
	if len(env) != len(want) {
		t.Errorf("env: %v", env)
	}
	if _, ok := env["ANTHROPIC_BASE_URL"]; ok {
		t.Error("the gateway's address in observe mode")
	}
	if _, ok := v["managedMcpServers"].(map[string]any)["pg-shop"]; !ok {
		t.Errorf("the MCP servers: %v", v["managedMcpServers"])
	}
	// Режим через шлюз — как был.
	g := observeSetup()
	g.Mode = ""
	if s := string(ClaudeSettings(g)); !strings.Contains(s, `"allowedProviders"`) || !strings.Contains(s, "ANTHROPIC_BASE_URL") || strings.Contains(s, "OTEL_") {
		t.Errorf("gateway mode:\n%s", s)
	}
}

// Codex в режиме наблюдения: поставщик человека остаётся, свой esgate
// прежней настройки уходит, таблица [otel] — своя, серверы MCP — с токеном в
// файле. Повтор даёт тот же текст; смена режима туда и обратно и удаление
// оставляют только написанное человеком; чужая [otel] — не своя.
func TestCodexObserve(t *testing.T) {
	s := observeSetup()
	gw := *s
	gw.Mode = ""
	user := "# мои настройки\nmodel = \"gpt-5.5\"\nmodel_provider = \"openai\"\n\n[profiles.work]\nmodel = \"o4\"\n"
	viaGate := CodexConfig(user, &gw, false)
	got := CodexConfig(viaGate, s, false)
	if strings.Contains(got, "[model_providers.esgate]") || strings.Contains(got, `model_provider = "esgate"`) || strings.Contains(got, "ES_TOKEN") {
		t.Fatalf("the gateway's provider stays in observe mode:\n%s", got)
	}
	for _, want := range []string{"# мои настройки", "[profiles.work]", "[otel]", `endpoint = "https://gate.office.example:8443/otel/v1/logs"`, `protocol = "json"`,
		`"x-es-token" = "estk_`, "[mcp_servers.pg-shop]", `http_headers = { "Authorization" = "Bearer estk_`} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in:\n%s", want, got)
		}
	}
	if again := CodexConfig(got, s, false); again != got {
		t.Errorf("a second run changes the file:\n%s\n---\n%s", got, again)
	}
	if CodexForeignOtel(got) {
		t.Error("our [otel] is taken for the person's own")
	}
	back := CodexConfig(got, &gw, false)
	if strings.Contains(back, "[otel]") || !strings.Contains(back, `model_provider = "esgate"`) {
		t.Errorf("back to gateway mode:\n%s", back)
	}
	// Прямо в режим наблюдения: поставщик человека остаётся и после удаления
	// (режим через шлюз ставит свой поставщик вместо него — так было и раньше).
	direct := CodexConfig(user, s, false)
	if !strings.Contains(direct, `model_provider = "openai"`) {
		t.Errorf("the person's provider is lost in observe mode:\n%s", direct)
	}
	removed, changed := CodexWithout(direct)
	if !changed || strings.Contains(removed, "[otel]") || strings.Contains(removed, "estk_") || !strings.Contains(removed, `model_provider = "openai"`) || !strings.Contains(removed, "[profiles.work]") {
		t.Errorf("removal (changed %v):\n%s", changed, removed)
	}
	if r, _ := CodexWithout(got); strings.Contains(r, "estk_") || strings.Contains(r, "[otel]") {
		t.Errorf("removal after a switch:\n%s", r)
	}
	own := user + "\n[otel]\nenvironment = \"dev\"\nexporter = \"none\"\n"
	if !CodexForeignOtel(own) {
		t.Error("the person's own [otel] is not seen")
	}
	if r, _ := CodexWithout(own); !strings.Contains(r, "[otel]") {
		t.Error("removal takes the person's own [otel]")
	}
	if r := CodexConfig(own, &gw, false); !strings.Contains(r, "[otel]") || !strings.Contains(r, `environment = "dev"`) {
		t.Errorf("gateway mode takes the person's own [otel]:\n%s", r)
	}
}

func TestModeIsChecked(t *testing.T) {
	s := observeSetup()
	s.Mode = "watch"
	if err := s.Check(); err == nil || !strings.Contains(err.Error(), "observe") {
		t.Fatalf("mode watch: %v", err)
	}
}
