package main

// Слова сотруднику из чата в настройках шлюза (DECISIONS п. 109, P-785,
// P-795): chat_language, chat_contact, chat_note.

import (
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
	} {
		_, err := loadConfig(writeConfig(t, c.body))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error naming %q", c.name, err, c.want)
		}
	}
}
