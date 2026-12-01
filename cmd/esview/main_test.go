package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testKey = "271704270ccdd12b385c08e2b17395b6e896921ec57de723e4bda52a71e4a81c"

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "view.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Страница показывает тексты сотрудников: не на петле — только с TLS.
func TestConfigChecks(t *testing.T) {
	tok := strings.Repeat("a", 64)
	for name, c := range map[string]struct {
		body, err string
	}{
		"plain http outside loopback": {`{"listen":"0.0.0.0:8096","receipts":["r/gate.jsonl"],"gateway_key":"` + testKey + `","token_sha256":"` + tok + `"}`, "not a loopback address"},
		"no gateway key":              {`{"listen":"127.0.0.1:8096","receipts":["r/gate.jsonl"],"token_sha256":"` + tok + `"}`, "gateway_key"},
		"both key forms":              {`{"listen":"127.0.0.1:8096","receipts":["r/gate.jsonl"],"gateway_key":"` + testKey + `","gateway_keys":["` + testKey + `"],"token_sha256":"` + tok + `"}`, "one or the other"},
		"no token":                    {`{"listen":"127.0.0.1:8096","receipts":["r/gate.jsonl"],"gateway_key":"` + testKey + `"}`, "token_sha256"},
		"no receipts":                 {`{"listen":"127.0.0.1:8096","gateway_key":"` + testKey + `","token_sha256":"` + tok + `"}`, "receipts"},
		"a typo":                      {`{"listen":"127.0.0.1:8096","receipt":["r/gate.jsonl"],"gateway_key":"` + testKey + `","token_sha256":"` + tok + `"}`, "unknown field"},
	} {
		if _, _, err := loadConfig(writeConfig(t, c.body)); err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: %v, want an error naming %q", name, err, c.err)
		}
	}
	p := writeConfig(t, `{"listen":"127.0.0.1:8096","receipts":["r/gate.jsonl*"],"gateway_key":"`+testKey+`","token_sha256":"`+tok+`"}`)
	cfg, keys, err := loadConfig(p)
	if err != nil || keys == nil || cfg.Receipts[0] != filepath.Join(filepath.Dir(p), "r", "gate.jsonl*") {
		t.Fatalf("a good config: %v, %+v", err, cfg)
	}
}
