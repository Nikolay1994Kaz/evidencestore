package clientsetup

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"strings"
)

// ClaudeEnv — переменные Claude Code для настройки s: адрес шлюза и токен
// (работа через шлюз) или журнал OpenTelemetry (наблюдение). Те же, что в
// управляемых настройках (ClaudeSettings).
func ClaudeEnv(s *Setup) map[string]string {
	if s.Observe() {
		return map[string]string{
			"CLAUDE_CODE_ENABLE_TELEMETRY":     "1",
			"OTEL_LOGS_EXPORTER":               "otlp",
			"OTEL_METRICS_EXPORTER":            "none",
			"OTEL_EXPORTER_OTLP_LOGS_PROTOCOL": "http/json",
			"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT": s.Telemetry(),
			"OTEL_EXPORTER_OTLP_HEADERS":       "x-es-token=" + s.Token,
			"OTEL_LOG_USER_PROMPTS":            "1",
			"OTEL_LOG_TOOL_DETAILS":            "1",
			"OTEL_LOG_ASSISTANT_RESPONSES":     "1",
			"OTEL_LOG_RAW_API_BODIES":          "1",
		}
	}
	return map[string]string{
		"ANTHROPIC_BASE_URL":               s.Base() + "/anthropic",
		"ANTHROPIC_CUSTOM_HEADERS":         "x-es-token: " + s.Token,
		"CLAUDE_CODE_GATEWAY_HINT_HEADERS": "1",
	}
}

// claudeKeys — переменные, которые пишет настройка, обоих режимов: своя
// настройка прежнего режима убирается целиком.
var claudeKeys = func() []string {
	var keys []string
	for _, s := range []*Setup{{Gateway: "https://x"}, {Gateway: "https://x", Mode: ModeObserve}} {
		for k := range ClaudeEnv(s) {
			keys = append(keys, k)
		}
	}
	return keys
}()

// ourEnv — переменные env принадлежат настройке: в заголовке — личный токен
// шлюза. Чужие (свой журнал человека, свой шлюз) не трогаются.
func ourEnv(env map[string]any) bool {
	for _, k := range []string{"ANTHROPIC_CUSTOM_HEADERS", "OTEL_EXPORTER_OTLP_HEADERS"} {
		if v, ok := env[k].(string); ok && strings.Contains(v, "x-es-token") {
			return true
		}
	}
	return false
}

// ErrUserSettings — файл настроек человека не JSON-объект: настройка его не
// трогает.
var ErrUserSettings = errors.New("is not a JSON object: the setup leaves it alone; fix or remove it and run the program again")

// userEdit — файл настроек человека old без своих переменных (и, если s не
// nil, со своими переменными s). Чужие ключи и переменные остаются; пустой
// old — файла не было.
func userEdit(old []byte, s *Setup) (out []byte, changed bool, err error) {
	top := map[string]json.RawMessage{}
	if len(bytes.TrimSpace(old)) > 0 {
		if err := json.Unmarshal(old, &top); err != nil || top == nil {
			return nil, false, ErrUserSettings
		}
	}
	env := map[string]any{}
	if raw, ok := top["env"]; ok {
		if err := json.Unmarshal(raw, &env); err != nil || env == nil {
			return nil, false, ErrUserSettings
		}
	}
	before := maps.Clone(env)
	if ourEnv(env) {
		for _, k := range claudeKeys {
			delete(env, k)
		}
	}
	if s != nil {
		for k, v := range ClaudeEnv(s) {
			env[k] = v
		}
	}
	if changed = !reflect.DeepEqual(before, env); !changed {
		return old, false, nil
	}
	if len(env) == 0 {
		delete(top, "env")
	} else {
		raw, _ := json.Marshal(env)
		top["env"] = raw
	}
	raw, _ := json.Marshal(top)
	var b bytes.Buffer
	json.Indent(&b, raw, "", "  ")
	b.WriteByte('\n')
	return b.Bytes(), true, nil
}

// ClaudeUserSettings — файл настроек самого человека (~/.claude/settings.json)
// с переменными s: прежний текст old (пусто — файла не было). Для настройки
// без прав администратора (essetup -user): человек может эти настройки
// изменить, поэтому allowedProviders здесь нет, а серверы MCP так не
// ставятся (managedMcpServers — только в управляемых настройках).
func ClaudeUserSettings(old []byte, s *Setup) ([]byte, bool, error) { return userEdit(old, s) }

// ClaudeUserWithout — тот же файл без своих переменных; changed — было что
// убирать.
func ClaudeUserWithout(old []byte) ([]byte, bool, error) { return userEdit(old, nil) }
