package main

// Слова сотруднику из чата в настройках шлюза (DECISIONS п. 109, P-785,
// P-795): chat_language, chat_contact, chat_note.

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// -check называет язык коротких слов чату, контакт и пометку; chat_note без
// маршрута, который уводит личное к локальной модели, — предупреждение:
// пометка не появится ни в одном ответе.
func TestCheckChatWords(t *testing.T) {
	route := `"routes": [{"path": "/cloud", "api": "openai", "upstream": "https://api.openai.com/v1", "private": "http://127.0.0.1:4000/v1"}], "private": {"key": "litellm.key"}, `
	for name, c := range map[string]struct {
		add   string
		lines []string
		warn  bool
	}{
		"words, a contact and the note": {route + `"chat_language": "ru", "chat_contact": "IT, вн. 204", "chat_note": true, "listen"`, []string{
			`the chat's people get short refusals in ru, with the contact "IT, вн. 204"`,
			"a question of the chat the local model answered instead of the cloud ends with a note, in ru"}, false},
		"words only": {`"chat_language": "en", "listen"`, []string{"the chat's people get short refusals in en"}, false},
		"the note in English": {route + `"chat_note": true, "listen"`, []string{
			"a question of the chat the local model answered instead of the cloud ends with a note, in en"}, false},
		"the note without a local model": {`"chat_note": true, "listen"`, []string{
			"a question of the chat the local model answered instead of the cloud ends with a note, in en"}, true},
		"nothing": {`"listen"`, nil, false},
	} {
		_, path := checkBench(t, func(body string) string { return strings.Replace(body, `"listen"`, c.add, 1) })
		cfg, err := loadConfig(path)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		warnings, lines, err := check(cfg, path)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if strings.Join(lines, "\n") != strings.Join(c.lines, "\n") {
			t.Errorf("%s: lines %q, want %q", name, lines, c.lines)
		}
		if got := strings.Contains(warnings, "no answer gets the note"); got != c.warn {
			t.Errorf("%s: warnings %q", name, warnings)
		}
	}
}

// Язык, которого у шлюза нет, и контакт, который не встанет в одну строку
// отказа, — ошибка настроек: служба не запускается.
func TestConfigChatRefusals(t *testing.T) {
	const paths = `"listen": "127.0.0.1:1", "receipts": "/var/lib/esgate/r.jsonl", "key": "/etc/esgate/k"`
	for _, c := range []struct{ name, body, want string }{
		{"a language the gateway has no words for", `{"chat_language": "kk", ` + paths + `}`, `chat_language "kk": en or ru`},
		{"a contact without a language", `{"chat_contact": "IT", ` + paths + `}`, "chat_contact without chat_language"},
		{"a contact of two lines", `{"chat_language": "ru", "chat_contact": "IT\nвн. 204", ` + paths + `}`, "control character"},
		{"a long contact", `{"chat_language": "ru", "chat_contact": "` + strings.Repeat("я", 201) + `", ` + paths + `}`, "longer than 200"},
		{"the note as a word", `{"chat_note": "yes", ` + paths + `}`, "chat_note"},
		{"an assistant without rules", `{"chat_agents": [{"model": "a", "servers": ["pg-shop"]}], ` + paths + `}`, "chat_agents without policy"},
		{"an assistant without systems", `{"chat_agents": [{"model": "a"}], ` + paths + `}`, "chat_agents[0]: servers: name the connections"},
		{"an assistant with a slip", `{"chat_agents": [{"modle": "a", "servers": ["pg-shop"]}], ` + paths + `}`, "modle"},
		{"too many steps", `{"chat_steps": 1025, ` + paths + `}`, "chat_steps 1025: 0 to 1024"},
	} {
		_, err := loadConfig(writeConfig(t, c.body))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error naming %q", c.name, err, c.want)
		}
	}
}

// Пример окружения Open WebUI (п. 109): строки KEY=VALUE, подключения — к
// маршрутам примера шлюза для чата, по одному ключу и одним заголовкам на
// каждое; баннер — то, что Open WebUI 0.14.0 примет (BannerModel), не
// закрываемый.
func TestOpenWebUIChatEnvExample(t *testing.T) {
	raw, err := os.ReadFile("../../configs/open-webui.chat.env.example")
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{}
	for i, line := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || k == "" || strings.ContainsAny(k, " \t") || strings.HasPrefix(v, `"`) {
			t.Fatalf("line %d is not KEY=VALUE as docker --env-file takes it: %q", i+1, line)
		}
		env[k] = v
	}
	for k, want := range map[string]string{"ENABLE_FORWARD_USER_INFO_HEADERS": "true", "BYPASS_MODEL_ACCESS_CONTROL": "false", "DEFAULT_USER_ROLE": "pending"} {
		if env[k] != want {
			t.Errorf("%s=%q, want %q", k, env[k], want)
		}
	}
	// Свои инструменты чата выключены: их описания занимают всё окно малой
	// модели (P-907). Документы и знания тогда кладёт в вопрос сам чат: без
	// file_context и legacy они до модели не доходят, и никто об этом не скажет.
	var meta struct {
		Capabilities map[string]bool `json:"capabilities"`
	}
	if err := json.Unmarshal([]byte(env["DEFAULT_MODEL_METADATA"]), &meta); err != nil {
		t.Errorf("DEFAULT_MODEL_METADATA: %v", err)
	} else if on, named := meta.Capabilities["builtin_tools"]; !named || on || !meta.Capabilities["file_context"] || !meta.Capabilities["usage"] {
		t.Errorf("DEFAULT_MODEL_METADATA=%s, want builtin_tools off, file_context and usage on", env["DEFAULT_MODEL_METADATA"])
	}
	var params map[string]string
	if err := json.Unmarshal([]byte(env["DEFAULT_MODEL_PARAMS"]), &params); err != nil || params["function_calling"] != "legacy" {
		t.Errorf("DEFAULT_MODEL_PARAMS=%s (%v), want function_calling legacy", env["DEFAULT_MODEL_PARAMS"], err)
	}
	urls, keys := strings.Split(env["OPENAI_API_BASE_URLS"], ";"), strings.Split(env["OPENAI_API_KEYS"], ";")
	var configs map[string]struct {
		Enable  bool              `json:"enable"`
		Headers map[string]string `json:"headers"`
	}
	if err := json.Unmarshal([]byte(env["OPENAI_API_CONFIGS"]), &configs); err != nil {
		t.Fatalf("OPENAI_API_CONFIGS: %v", err)
	}
	if len(urls) != 2 || len(keys) != 2 || len(configs) != 2 {
		t.Fatalf("connections: %d URLs, %d keys, %d configs", len(urls), len(keys), len(configs))
	}
	for i, want := range []string{"/local", "/cloud"} {
		u, err := url.Parse(urls[i])
		if err != nil || u.Scheme != "https" || u.Path != want {
			t.Errorf("connection %d: %q, want the route %s", i, urls[i], want)
		}
		c := configs[strconv.Itoa(i)]
		if !c.Enable || c.Headers["x-es-token"] == "" || c.Headers["X-OpenWebUI-Task"] != "{{TASK}}" ||
			c.Headers["X-OpenWebUI-User-Groups"] != "{{USER_GROUPS}}" || c.Headers["X-OpenWebUI-User-Group-Ids"] != "{{USER_GROUP_IDS}}" {
			t.Errorf("connection %d: %+v", i, c)
		}
	}
	var banners []struct {
		ID          *string `json:"id"`
		Type        *string `json:"type"`
		Content     *string `json:"content"`
		Dismissible *bool   `json:"dismissible"`
		Timestamp   *int64  `json:"timestamp"`
	}
	dec := json.NewDecoder(strings.NewReader(env["WEBUI_BANNERS"]))
	if err := dec.Decode(&banners); err != nil || len(banners) != 1 {
		t.Fatalf("WEBUI_BANNERS: %v %d", err, len(banners))
	}
	b := banners[0]
	if b.ID == nil || *b.ID == "" || b.Type == nil || *b.Type != "info" || b.Content == nil || *b.Content == "" ||
		b.Dismissible == nil || *b.Dismissible || b.Timestamp == nil {
		t.Errorf("the banner: %s", env["WEBUI_BANNERS"])
	}
}

// ⭐ Помощник чата и шаги его заданий (п. 157): -check называет помощника, его системы и
// сколько шагов на вопрос не в счёте предела; до шлюза доходит то же самое. Без
// chat_steps — умолчание, а не ноль: шаги не должны съедать предел и там, где настройки
// писали раньше.
func TestCheckChatAgent(t *testing.T) {
	const assistant = `"chat_agents": [{"model": "office-agent", "servers": ["pg-shop", "jira"]}], `
	const about = "the chat's assistant office-agent works with pg-shop, jira: a question that comes without a tool of any of them is not asked, and an answer says which it did not reach"
	const steps = "the limit of a day counts the questions of the chat's people: a request with the results of tools is a step of its question, up to "
	for name, c := range map[string]struct {
		add   string
		lines []string
		n     int
	}{
		"an assistant":         {assistant, []string{about, steps + "30 for each"}, 30},
		"another number":       {assistant + `"chat_steps": 7, `, []string{about, steps + "7 for each"}, 7},
		"every request counts": {`"chat_steps": 0, `, []string{"every request of the chat counts toward the limit of a day, those with the results of tools too"}, 0},
		"nothing about a chat": {"", nil, 30},
	} {
		_, path := policyBench(t)
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(strings.Replace(string(body), `"users_file"`, c.add+`"users_file"`, 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := loadConfig(path)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_, lines, err := check(cfg, path)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var got []string
		for _, l := range lines {
			if strings.Contains(l, "chat") {
				got = append(got, l)
			}
		}
		if strings.Join(got, "\n") != strings.Join(c.lines, "\n") {
			t.Errorf("%s: lines %q, want %q", name, got, c.lines)
		}
		if gc := gateConfig(cfg, nil, nil, nil); gc.ChatSteps != c.n || len(gc.ChatAgents) != strings.Count(c.add, "office-agent") {
			t.Errorf("%s: %d steps and %d assistants reach the gateway", name, gc.ChatSteps, len(gc.ChatAgents))
		}
	}
}

// ⭐ Служба, которой в список вписали домен публичной почты (руками или прежним
// установщиком), работает как раньше, но -check говорит, что по нему войдёт кто угодно
// (P-1164). О домене компании — ни слова.
func TestCheckPublicMailDomain(t *testing.T) {
	const warning = "a service lets in everybody with a mailbox of a public mail service"
	for domain, want := range map[string]bool{"gmail.com": true, "Yandex.ru": true, "office.example": false, "": false} {
		dir, path := policyBench(t)
		list := filepath.Join(dir, "users.json")
		raw, err := os.ReadFile(list)
		if err != nil {
			t.Fatal(err)
		}
		if domain != "" {
			raw = []byte(strings.Replace(string(raw), `"vouches"`, `"domain": "`+domain+`", "vouches"`, 1))
		}
		if err := os.WriteFile(list, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := loadConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		warnings, lines, err := check(cfg, path)
		if err != nil {
			t.Fatalf("%s: %v", domain, err)
		}
		if got := strings.Contains(warnings, warning) && strings.Contains(warnings, "service=webui domain="+strings.ToLower(domain)); got != want || !want && strings.Contains(warnings, warning) {
			t.Errorf("%q: %s", domain, warnings)
		}
		if !strings.Contains(strings.Join(lines, "\n"), "service webui names the person by email") {
			t.Errorf("%q: %q", domain, lines)
		}
	}
}
