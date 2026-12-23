package clientsetup

// Хуки клиентов (DECISIONS, п. 135): Claude Code и Codex зовут программу esme до
// вызова инструмента и после него — с тем, что агент собирается сделать. Формат
// хуков у них один: у Claude Code они лежат в ~/.claude/settings.json, у Codex —
// в отдельном ~/.codex/hooks.json. Чужие хуки и прочие ключи остаются как были.
//
// Проверено на Claude Code 2.1.354 и Codex 0.179.0 (22.12).

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

// Клиенты, как их называет esme hook.
const (
	ClaudeCode = "claude-code"
	Codex      = "codex"
)

// hookTimeout — сколько секунд клиент ждёт хук: первый снимок большой папки —
// до 20 с.
const hookTimeout = 60

// hookTools — у каких вызовов зовётся хук: что может менять файлы.
var hookTools = map[string]string{
	ClaudeCode: "Bash|PowerShell|Edit|Write|MultiEdit|NotebookEdit",
	Codex:      "Bash|apply_patch",
}

// hookEvents — события: начало разговора, до вызова, после него. О неудачном
// вызове Claude Code говорит отдельным событием.
var hookEvents = map[string][]string{
	ClaudeCode: {"SessionStart", "PreToolUse", "PostToolUse", "PostToolUseFailure"},
	Codex:      {"SessionStart", "PreToolUse", "PostToolUse"},
}

// hookOurs — вызов своей программы в хуке: так узнаётся своё.
var hookOurs = regexp.MustCompile(`(?:^|[\\/'" ])esme(?:\.exe)?['"]? hook (?:` + ClaudeCode + `|` + Codex + `)$`)

type hookHandler struct {
	Type    string   `json:"type"`
	Command string   `json:"command"`
	Args    []string `json:"args,omitempty"`
	Timeout int      `json:"timeout,omitempty"`
	Status  string   `json:"statusMessage,omitempty"`
}

func (h *hookHandler) ours() bool {
	return h.Type == "command" && hookOurs.MatchString(strings.Join(append([]string{h.Command}, h.Args...), " "))
}

// hookCommand — вызов program для клиента client в системе goos. Claude Code под
// Windows отдаёт строку Git Bash или PowerShell, а кавычки у них разные: там —
// программа и слова отдельно, без оболочки. Codex слов отдельно не берёт: у него
// под Windows — cmd.
func hookCommand(program, client, goos string) hookHandler {
	h := hookHandler{Type: "command", Timeout: hookTimeout}
	switch {
	case goos != "windows":
		h.Command = "'" + strings.ReplaceAll(program, "'", `'\''`) + "' hook " + client
	case client == ClaudeCode:
		h.Command, h.Args = program, []string{"hook", client}
	default:
		h.Command = `"` + program + `" hook ` + client
	}
	return h
}

// Hooks — файл old (настройки Claude Code или hooks.json у Codex; пусто — его не
// было) с хуками программы program для клиента client в системе goos. Без files
// хук один — начала разговора. Повтор на своём выводе ничего не меняет.
func Hooks(old []byte, client, program, goos string, files bool) (out []byte, changed bool, err error) {
	return hooksEdit(old, func(groups map[string][]json.RawMessage) {
		for _, event := range hookEvents[client] {
			g := struct {
				Matcher string        `json:"matcher,omitempty"`
				Hooks   []hookHandler `json:"hooks"`
			}{Hooks: []hookHandler{hookCommand(program, client, goos)}}
			g.Hooks[0].Status = "esme: the journal"
			if event != "SessionStart" {
				if !files {
					continue
				}
				g.Matcher, g.Hooks[0].Status = hookTools[client], "esme: copies of the files"
			}
			raw, _ := json.Marshal(g)
			groups[event] = append(groups[event], raw)
		}
	})
}

// HooksWithout — тот же файл без своих хуков; empty — кроме них в нём ничего не
// было.
func HooksWithout(old []byte) (out []byte, changed, empty bool, err error) {
	out, changed, err = hooksEdit(old, func(map[string][]json.RawMessage) {})
	return out, changed, changed && string(bytes.TrimSpace(out)) == "{}", err
}

// hooksEdit убирает из файла свои хуки и даёт add дописать новые.
func hooksEdit(old []byte, add func(map[string][]json.RawMessage)) ([]byte, bool, error) {
	top := map[string]json.RawMessage{}
	if len(bytes.TrimSpace(old)) > 0 {
		if err := json.Unmarshal(old, &top); err != nil || top == nil {
			return nil, false, ErrUserSettings
		}
	}
	groups := map[string][]json.RawMessage{}
	if raw, ok := top["hooks"]; ok {
		if err := json.Unmarshal(raw, &groups); err != nil || groups == nil {
			return nil, false, ErrUserSettings
		}
	}
	before, _ := json.Marshal(groups)
	for event, list := range groups {
		var kept []json.RawMessage
		for _, raw := range list {
			g, ok, err := groupWithout(raw)
			if err != nil {
				return nil, false, ErrUserSettings
			}
			if ok {
				kept = append(kept, g)
			}
		}
		switch {
		case len(kept) > 0:
			groups[event] = kept
		case len(list) > 0:
			delete(groups, event)
		}
	}
	add(groups)
	after, _ := json.Marshal(groups)
	if bytes.Equal(before, after) {
		return old, false, nil
	}
	if len(groups) == 0 {
		delete(top, "hooks")
	} else {
		top["hooks"] = after
	}
	raw, _ := json.Marshal(top)
	var b bytes.Buffer
	json.Indent(&b, raw, "", "  ")
	b.WriteByte('\n')
	return b.Bytes(), true, nil
}

// groupWithout — группа хуков без своих; ok false — других в ней нет.
func groupWithout(raw json.RawMessage) (out json.RawMessage, ok bool, err error) {
	var g map[string]json.RawMessage
	if err := json.Unmarshal(raw, &g); err != nil {
		return nil, false, err
	}
	var list []json.RawMessage
	if err := json.Unmarshal(g["hooks"], &list); err != nil {
		return raw, true, nil // не группа с хуками: не наша
	}
	kept := slices.DeleteFunc(slices.Clone(list), func(r json.RawMessage) bool {
		var h hookHandler
		return json.Unmarshal(r, &h) == nil && h.ours()
	})
	switch len(kept) {
	case len(list):
		return raw, true, nil
	case 0:
		return nil, false, nil
	}
	g["hooks"], _ = json.Marshal(kept)
	out, err = json.Marshal(g)
	return out, true, err
}

// ClaudeReportsTo — кому Claude Code с настройками old уже отдаёт свой журнал
// или запросы: адрес; "" — никому. ours — это настройка evidencestore (личный
// токен шлюза в заголовке).
func ClaudeReportsTo(old []byte) (address string, ours bool, err error) {
	var top struct {
		Env map[string]any `json:"env"`
	}
	if len(bytes.TrimSpace(old)) == 0 {
		return "", false, nil
	}
	if err := json.Unmarshal(old, &top); err != nil {
		return "", false, ErrUserSettings
	}
	for _, k := range []string{"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "OTEL_EXPORTER_OTLP_ENDPOINT", "ANTHROPIC_BASE_URL", "OTEL_LOGS_EXPORTER", "OTEL_METRICS_EXPORTER"} {
		if v, ok := top.Env[k].(string); ok && v != "" && !(k == "ANTHROPIC_BASE_URL" && !ourEnv(top.Env)) && v != "none" {
			return v, ourEnv(top.Env), nil
		}
	}
	return "", false, nil
}

var (
	otelEndpointRe = regexp.MustCompile(`endpoint\s*=\s*["']([^"']+)["']`)
	baseURLRe      = regexp.MustCompile(`^\s*base_url\s*=\s*["']([^"']+)["']`)
)

// CodexReportsTo — то же о config.toml у Codex.
func CodexReportsTo(old string) (address string, ours bool) {
	rest, otel, ours := splitOtel(split(old))
	if len(otel) > 0 {
		if m := otelEndpointRe.FindStringSubmatch(strings.Join(otel, "\n")); m != nil {
			return m[1], ours
		}
		return "[otel]", ours
	}
	in := false
	for _, l := range rest {
		if name, ok := tableName(l); ok {
			in = name == "model_providers."+Provider
		} else if m := baseURLRe.FindStringSubmatch(l); in && m != nil {
			return m[1], true
		}
	}
	return "", false
}
