package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Метки вместо личного (DECISIONS, п. 163): настройка маршрута, что о ней говорит -check
// и чему она мешает.
func TestConfigLabels(t *testing.T) {
	load := func(api, more string) (*Config, error) {
		return loadConfig(writeConfig(t, `{"listen": "127.0.0.1:8787", "receipts": "r.jsonl", "key": "k", "chat_note": true, "private": {"mark": false},
			"routes": [{"path": "/cloud", "api": "`+api+`", "upstream": "https://api.example.com/v1"`+more+`}]}`))
	}
	for more, want := range map[string]string{
		`, "labels": true`: "route /cloud -> https://api.example.com/v1, labels in place of private data; a request with what no label can stand for is refused: no local model",
		`, "labels": true, "private": "http://127.0.0.1:11434/v1", "private_model": "qwen3:4b", "when_down": "local"`: "route /cloud -> https://api.example.com/v1, labels in place of private data; what no label can stand for -> http://127.0.0.1:11434/v1 as qwen3:4b, and every request while api.example.com does not answer",
		`, "labels": false`: "route /cloud -> https://api.example.com/v1, not checked for private data",
	} {
		c, err := load("openai", more)
		if err != nil {
			t.Fatalf("%s: %v", more, err)
		}
		if got := routeText(c, c.routes[0]); got != want {
			t.Errorf("-check says %q, want %q", got, want)
		}
		on := strings.Contains(more, "true")
		if c.routes[0].Labels != on || labelsUsed(c) != on || privateUnused(c) == on {
			t.Errorf("%s: labels %v, unused %v", more, c.routes[0].Labels, privateUnused(c))
		}
		if on && !strings.Contains(noLocalModelNote(c), "a label stands for what is found") {
			t.Errorf("-scan says: %s", noLocalModelNote(c))
		}
	}
	for _, c := range []struct{ api, more, want string }{
		{"anthropic", `, "labels": true`, "labels are for Chat Completions"},
		{"openai", `, "labels": true, "local": true`, "a local route needs no labels"},
		{"openai", `, "labels": "yes"`, "labels"},
	} {
		if _, err := load(c.api, c.more); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s%s: %v, want an error naming %q", c.api, c.more, err, c.want)
		}
	}
	// chat_note без своей модели, но с метками — о них и говорит: предупреждать не о чем.
	for _, labels := range []bool{true, false} {
		_, path := checkBench(t, func(body string) string {
			more := ""
			if labels {
				more = `, "labels": true`
			}
			return strings.Replace(body, `"listen"`, `"chat_note": true, "routes": [{"path": "/cloud", "api": "openai", "upstream": "https://api.example.com/v1"`+more+`}], "listen"`, 1)
		})
		cfg, err := loadConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		if warnings, _, err := check(cfg, path); err != nil || strings.Contains(warnings, "chat_note is on, but") == labels {
			t.Errorf("labels %v: %v, warnings %q", labels, err, warnings)
		}
	}
}

// Правило требует меток от маршрута; policy говорит о них словами.
func TestPolicyLabels(t *testing.T) {
	dir, path := checkBench(t, func(body string) string {
		return strings.Replace(body, `"listen"`, `"policy": "rules.json", "routes": [{"path": "/cloud", "api": "openai", "upstream": "https://api.example.com/v1", "labels": true}], "listen"`, 1)
	})
	rules := `{"rules": [{"service": "llm", "who": "*", "route": "/cloud", "limit": "50/day", "private": "labels"}]}`
	file := filepath.Join(dir, "rules.json")
	if err := os.WriteFile(file, []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errs := policyRun("show", "-config", path); code != 0 || !strings.Contains(out, "rule 1: everyone the gateway lets in -> /cloud, 50 requests a day each, private -> labels in the cloud") {
		t.Errorf("show: %d\n%s\n%s", code, out, errs)
	}
	can := func(want string) {
		t.Helper()
		if code, out, errs := policyRun("can", "-config", path, "-name", "ivanov"); code != 0 || !strings.Contains(out, "  /cloud: rule 1, 50 requests a day, labels stand for what is found private; "+want+"\n") {
			t.Errorf("can: %d\n%s\n%s", code, out, errs)
		}
	}
	can("a request with what they cannot stand for is refused")
	config, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, []byte(strings.Replace(string(config), `"labels": true`, `"labels": true, "private": "http://127.0.0.1:11434/v1", "private_model": "qwen3:4b"`, 1)), 0o600)
	can("what they cannot stand for goes to the local model")
	os.WriteFile(path, config, 0o600)
	os.WriteFile(file, []byte(strings.Replace(rules, `"labels"`, `"local"`, 1)), 0o600)
	if code, _, errs := policyRun("show", "-config", path); code != 1 || !strings.Contains(errs, "the route /cloud has no private upstream") {
		t.Errorf("a rule that asks for a local model: %d %s", code, errs)
	}
}
