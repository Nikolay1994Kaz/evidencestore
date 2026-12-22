package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// checkBench — каталог с настройками, с которыми шлюз запускается: ключ,
// сертификат, список сотрудников. edit меняет текст настроек.
func checkBench(t *testing.T, edit func(string) string) (dir, path string) {
	t.Helper()
	dir = t.TempDir()
	if _, err := gateway.GenerateKey(filepath.Join(dir, "gate.key")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "gate.key"), filepath.Join(dir, "gate.key.sign")); err != nil { // gate.key — имя ключа TLS у esgate cert
		t.Fatal(err)
	}
	if err := certIssue([]string{"gate.office.example"}, dir, io.Discard); err != nil {
		t.Fatal(err)
	}
	_, sum := users.NewToken()
	if err := os.WriteFile(filepath.Join(dir, "users.json"), []byte(`{"users": [{"name": "ivanov", "token_sha256": "`+sum+`", "access": ["llm"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "litellm.key"), []byte("\xEF\xBB\xBFsk-local\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := `{"listen": "0.0.0.0:8443", "tls_cert": "gate.crt", "tls_key": "gate.key", "users_file": "users.json", "receipts": "receipts/gate.jsonl", "key": "gate.key.sign", "collector_spools": ["spool"]}`
	if edit != nil {
		body = edit(body)
	}
	path = filepath.Join(dir, "gate.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, path
}

// ⭐ P-736: -check отказывает на том же, на чём не запустилась бы служба.
// -pubkey, которым настройки советовали проверять, кончает раньше этих
// проверок: ключ печатался, а служба не вставала.
func TestCheckRefusesWhatTheStartRefuses(t *testing.T) {
	run := func(edit func(string) string, after func(dir string)) (string, error) {
		t.Helper()
		dir, path := checkBench(t, edit)
		if after != nil {
			after(dir)
		}
		cfg, err := loadConfig(path)
		if err != nil {
			return "", err
		}
		warnings, _, err := check(cfg, path)
		return warnings, err
	}
	warnings, err := run(nil, nil)
	if err != nil || warnings != "" {
		t.Fatalf("settings the gateway starts with: %v, warnings %q", err, warnings)
	}
	set := func(old, new string) func(string) string {
		return func(body string) string {
			if !strings.Contains(body, old) {
				t.Fatalf("no %s in %s", old, body)
			}
			return strings.Replace(body, old, new, 1)
		}
	}
	for name, c := range map[string]struct {
		edit  func(string) string
		after func(dir string)
		want  string
	}{
		"a broken users file":        {nil, func(dir string) { os.WriteFile(filepath.Join(dir, "users.json"), []byte(`{"users": [`), 0o600) }, "users.json"},
		"no users file":              {nil, func(dir string) { os.Remove(filepath.Join(dir, "users.json")) }, "users.json"},
		"no certificate":             {nil, func(dir string) { os.Remove(filepath.Join(dir, "gate.crt")) }, "gate.crt"},
		"no TLS key":                 {nil, func(dir string) { os.Remove(filepath.Join(dir, "gate.key")) }, "gate.key"},
		"no signing key":             {nil, func(dir string) { os.Remove(filepath.Join(dir, "gate.key.sign")) }, "gate.key.sign"},
		"max_text":                   {set(`"listen"`, `"max_text": 99999999, "listen"`), nil, "max text"},
		"token_header":               {set(`"listen"`, `"token_header": "Authorization", "listen"`), nil, "token header"},
		"the head with the receipts": {set(`"listen"`, `"head": "receipts/gate.head", "listen"`), nil, "head"},
	} {
		if _, err := run(c.edit, c.after); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error that names %q", name, err, c.want)
		}
	}
	// Проверка ничего не создаёт: каталога квитанций как не было, так и нет.
	dir, path := checkBench(t, nil)
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := check(cfg, path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "receipts")); !os.IsNotExist(err) {
		t.Errorf("the check made the receipts directory: %v", err)
	}
}

// P-735: проверка личного выключена (mark: false), а маршрута с локальной
// моделью нет — запросы никто не проверяет. Шлюз говорит это при запуске,
// -check — в предупреждениях. Без mark личное на таком маршруте помечается
// (п. 125): предупреждать не о чем, и строка маршрута говорит, что с ним будет.
// P-737: ключ локальной модели, сохранённый с меткой BOM, — без метки.
func TestCheckWarnsOfAnUnusedPrivateSection(t *testing.T) {
	private := `"private": {"key": "litellm.key", "terms": ["Ромашка"]}, "listen"`
	off := strings.Replace(private, `"key"`, `"mark": false, "key"`, 1)
	routes := `"routes": [{"path": "/anthropic", "api": "anthropic", "upstream": "https://api.anthropic.com"%s}], `
	for name, c := range map[string]struct {
		add    string
		unused bool
	}{
		"a private section and no route":     {private, false},
		"a private section, a route without": {strings.Replace(routes, "%s", "", 1) + private, false},
		"marking off, no route":              {off, true},
		"marking off, a route without":       {strings.Replace(routes, "%s", "", 1) + off, true},
		"marking off, a route with a model":  {strings.Replace(routes, "%s", `, "private": "http://127.0.0.1:4000"`, 1) + off, false},
		"a private section and its route":    {strings.Replace(routes, "%s", `, "private": "http://127.0.0.1:4000"`, 1) + private, false},
		"no private section":                 {`"listen"`, false},
	} {
		_, path := checkBench(t, func(body string) string { return strings.Replace(body, `"listen"`, c.add, 1) })
		cfg, err := loadConfig(path)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if cfg.private != nil && cfg.private.Key != "sk-local" {
			t.Errorf("%s: the key of the local model is %q", name, cfg.private.Key)
		}
		warnings, _, err := check(cfg, path)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := privateUnused(cfg); got != c.unused || strings.Contains(warnings, "requests are not checked") != c.unused {
			t.Errorf("%s: unused %v, warnings %q", name, got, warnings)
		}
		if want := map[bool]string{true: "not checked for private data", false: "is marked and goes there"}[strings.HasPrefix(name, "marking off")]; !strings.Contains(marksText(cfg), want) {
			t.Errorf("%s: the line of a route says %q, want %q", name, marksText(cfg), want)
		}
	}
	// Без списка сотрудников на своей машине — тоже предупреждение, как при запуске.
	_, path := checkBench(t, func(body string) string {
		return `{"listen": "127.0.0.1:8787", "receipts": "receipts/gate.jsonl", "key": "gate.key.sign"}`
	})
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if warnings, _, err := check(cfg, path); err != nil || !strings.Contains(warnings, "no users file") || !strings.Contains(warnings, "collector_spools") {
		t.Errorf("a trial on one machine: %v, warnings %q", err, warnings)
	}
}

// -check называет доверенные службы списка, которых пускает шлюз (DECISIONS
// п. 105): в каком заголовке служба называет человека и с каких адресов.
// Службу, которой в шлюз нельзя, не называет.
func TestCheckNamesTheServicesThatVouch(t *testing.T) {
	dir, path := checkBench(t, nil)
	_, sumW := users.NewToken()
	_, sumD := users.NewToken()
	_, sumI := users.NewToken()
	list := `{"users": [{"name": "webui", "token_sha256": "` + sumW + `", "access": ["llm", "pg-shop"], "vouches": "X-OpenWebUI-User-Email", "from": ["10.0.0.5", "10.0.1.0/24"]},` +
		`{"name": "dbsvc", "token_sha256": "` + sumD + `", "access": ["pg-shop"], "vouches": "X-User", "from": ["10.0.0.6"]},` +
		`{"name": "ivanov", "token_sha256": "` + sumI + `", "access": ["llm"], "email": "ivanov@office.kz"}]}`
	if err := os.WriteFile(filepath.Join(dir, "users.json"), []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	warnings, services, err := check(cfg, path)
	if err != nil || warnings != "" {
		t.Fatalf("%v, warnings %q", err, warnings)
	}
	if len(services) != 1 || services[0] != "service webui names the person by email in X-OpenWebUI-User-Email, from 10.0.0.5, 10.0.1.0/24" {
		t.Fatalf("services: %q", services)
	}
}
