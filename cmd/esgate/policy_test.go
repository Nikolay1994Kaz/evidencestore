package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// policyRules — правила из примера справки: pilots — в облако 50 раз в сутки,
// sales — 10, личное — к локальной модели; правило базы шлюз пропускает;
// каждый — к своей модели.
const policyRules = `{
  "groups": [
    {"name": "pilots", "people": ["nikolay"]},
    {"name": "sales", "departments": ["Продажи"]}
  ],
  "rules": [
    {"service": "llm", "who": "pilots", "route": "/cloud", "limit": "50/day", "private": "local"},
    {"service": "pg-shop", "who": "sales", "tables": ["orders"], "mode": "read"},
    {"service": "llm", "who": "sales", "route": "/cloud", "limit": "10/day", "private": "local"},
    {"service": "llm", "who": "*", "route": "/local"}
  ]
}`

// policyBench — настройки шлюза с облачным и локальным маршрутами, списком
// сотрудников и файлом правил rules.json.
func policyBench(t *testing.T) (dir, path string) {
	t.Helper()
	dir, path = checkBench(t, func(s string) string {
		return strings.Replace(s, `"users_file"`, `"routes": [
  {"path": "/cloud", "api": "openai", "upstream": "https://api.openai.com/v1", "private": "http://127.0.0.1:4000/v1"},
  {"path": "/local", "api": "openai", "upstream": "http://127.0.0.1:11434/v1", "local": true}],
  "policy": "rules.json", "users_file"`, 1)
	})
	_, sumW := users.NewToken()
	_, sumN := users.NewToken()
	_, sumT := users.NewToken()
	_, sumB := users.NewToken()
	_, sumO := users.NewToken()
	_, sumI := users.NewToken()
	list := `{"users": [{"name": "webui", "token_sha256": "` + sumW + `", "access": ["llm"], "vouches": "X-OpenWebUI-User-Email", "from": ["10.0.0.5"]},` +
		`{"name": "nikolay", "token_sha256": "` + sumN + `", "access": ["llm"], "email": "nikolay@office.kz", "department": "Разработка"},` +
		`{"name": "tkp", "token_sha256": "` + sumT + `", "access": ["llm"], "email": "tkp@office.kz", "department": "Продажи"},` +
		`{"name": "ivan", "token_sha256": "` + sumI + `", "access": ["llm"], "department": "Склад"},` +
		`{"name": "base", "token_sha256": "` + sumB + `", "access": ["pg-shop"]},` +
		`{"name": "old", "token_sha256": "` + sumO + `", "access": ["llm"], "expires": "2020-01-01"}]}`
	if err := os.WriteFile(filepath.Join(dir, "users.json"), []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rules.json"), []byte(policyRules), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, path
}

func policyRun(args ...string) (code int, stdout, stderr string) {
	var out, errb bytes.Buffer
	code = policyCmd(args, &out, &errb)
	return code, out.String(), errb.String()
}

// ⭐ -check и esgate policy show печатают правила, которые шлюз читает:
// версию файла (SHA-256 — sha256sum его узнает), группы и каждое правило
// шлюза с номером по месту в файле; правило другой службы — только счётом.
func TestPolicyShow(t *testing.T) {
	dir, path := policyBench(t)
	sum := sha256.Sum256([]byte(policyRules))
	rulesPath := filepath.Join(dir, "rules.json")
	want := []string{
		"rules " + rulesPath + ", version " + hex.EncodeToString(sum[:]) + ": 3 rules of llm (and 1 of other services, which the gateway skips)",
		"group pilots: people nikolay",
		"group sales: departments Продажи",
		"rule 1: group pilots -> /cloud, 50 requests a day each, private -> the local model",
		"rule 3: group sales -> /cloud, 10 requests a day each, private -> the local model",
		"rule 4: everyone the users list lets in -> /local",
		"a request no rule lets through is refused",
	}
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	warnings, lines, err := check(cfg, path)
	if err != nil || strings.Contains(warnings, "rules") { // предупреждение — только о сроке токена old
		t.Fatalf("%v, warnings %q", err, warnings)
	}
	if len(lines) < len(want) {
		t.Fatalf("-check: %d lines, want at least %d:\n%s", len(lines), len(want), strings.Join(lines, "\n"))
	}
	if got := strings.Join(lines[len(lines)-len(want):], "\n"); got != strings.Join(want, "\n") {
		t.Errorf("-check:\n%s\nwant:\n%s", got, strings.Join(want, "\n"))
	}
	code, out, errs := policyRun("show", "-config", path)
	if code != 0 || out != strings.Join(want, "\n")+"\n" || errs != "" {
		t.Errorf("show: %d\n%s\n%s", code, out, errs)
	}

	// -file: новая версия проверяется теми же маршрутами до того, как
	// заменит старую.
	next := filepath.Join(dir, "rules-next.json")
	os.WriteFile(next, []byte(strings.Replace(policyRules, `"/local"`, `"/nowhere"`, 1)), 0o600)
	code, out, errs = policyRun("show", "-config", path, "-file", next)
	if code != 1 || out != "" || !strings.Contains(errs, "rule 4: route /nowhere: the gateway has no such route (it has /cloud, /local)") || !strings.Contains(errs, next) {
		t.Errorf("show -file broken: %d\n%s\n%s", code, out, errs)
	}
	os.WriteFile(next, []byte(strings.Replace(policyRules, `"50/day"`, `"20/day"`, 1)), 0o600)
	code, out, _ = policyRun("show", "-config", path, "-file", next)
	if code != 0 || !strings.Contains(out, "rule 1: group pilots -> /cloud, 20 requests a day each") {
		t.Errorf("show -file: %d\n%s", code, out)
	}
	// Шлюз с такими правилами не запустился бы — -check отказывает так же.
	os.WriteFile(rulesPath, []byte(strings.Replace(policyRules, `"/local"`, `"/nowhere"`, 1)), 0o600)
	if _, _, err := check(cfg, path); err == nil || !strings.Contains(err.Error(), "route /nowhere") {
		t.Errorf("-check with a route the gateway has not: %v", err)
	}
}

// esgate policy can — что правила позволяют человеку на каждом маршруте
// шлюза; человек — по имени или по почте из списка. Кого шлюз не пустит
// раньше правил (нет в списке, нет llm, срок вышел, служба) — так и сказано,
// с кодом 1.
func TestPolicyCan(t *testing.T) {
	_, path := policyBench(t)
	for _, c := range []struct {
		name string
		code int
		out  string
	}{
		{"nikolay", 0, "nikolay (department Разработка), rules version %s:\n" +
			"  /cloud: rule 1, 50 requests a day, what is found private goes to the local model\n" +
			"  /local: rule 4, the model on the office's own server\n"},
		{"TKP@office.kz", 0, "tkp (department Продажи), rules version %s:\n" +
			"  /cloud: rule 3, 10 requests a day, what is found private goes to the local model\n" +
			"  /local: rule 4, the model on the office's own server\n"},
		{"ivan", 0, "ivan (department Склад), rules version %s:\n" +
			"  /cloud: refused: no rule lets ivan use it\n" +
			"  /local: rule 4, the model on the office's own server\n"},
		{"webui", 1, "webui is a service that names people (X-OpenWebUI-User-Email): the rules apply to the people it names, not to it\n"},
		{"stranger", 1, "stranger is not on the users list %u: the gateway refuses them before the rules\n"},
		{"base", 1, "base may not use llm (access on the users list): the gateway refuses them before the rules\n"},
		{"old", 1, "old: the term of their token ended at 2020-01-02 00:00: the gateway refuses them before the rules\n"}, // срок 2020-01-01 — до конца того дня
	} {
		code, out, errs := policyRun("can", "-config", path, "-name", c.name)
		cfg, _ := loadConfig(path)
		sum := sha256.Sum256([]byte(policyRules))
		want := strings.ReplaceAll(strings.ReplaceAll(c.out, "%s", hex.EncodeToString(sum[:])[:12]), "%u", cfg.UsersFile)
		if code != c.code || out != want || errs != "" {
			t.Errorf("%s: %d\n%s%s\nwant %d\n%s", c.name, code, out, errs, c.code, want)
		}
	}
	// Правила, по которым человеку нельзя ни один маршрут, — код 1.
	only := filepath.Join(filepath.Dir(path), "only-pilots.json")
	os.WriteFile(only, []byte(`{"groups": [{"name": "pilots", "people": ["nikolay"]}], "rules": [{"service": "llm", "who": "pilots", "route": "*"}]}`), 0o600)
	code, out, _ := policyRun("can", "-config", path, "-file", only, "-name", "ivan")
	if code != 1 || !strings.Contains(out, "/cloud: refused") || !strings.Contains(out, "/local: refused") {
		t.Errorf("nothing allowed: %d\n%s", code, out)
	}
	// Личное уводит маршрут, а не правило: правило без private на маршруте
	// с private — то же самое.
	plain := filepath.Join(filepath.Dir(path), "plain.json")
	os.WriteFile(plain, []byte(`{"groups": [{"name": "sales", "departments": ["Продажи"]}], "rules": [{"service": "llm", "who": "sales", "route": "/cloud"}, {"service": "llm", "who": "*", "route": "/local"}]}`), 0o600)
	code, out, _ = policyRun("can", "-config", path, "-file", plain, "-name", "tkp")
	if code != 0 || !strings.Contains(out, "  /cloud: rule 1, what is found private goes to the local model\n") ||
		!strings.Contains(out, "  /local: rule 2, the model on the office's own server\n") {
		t.Errorf("a rule without private on a route with it: %d\n%s", code, out)
	}
}

// Ошибки команды: не та команда — 2; нет файла правил ни в настройках, ни в
// -file — 1 со словами, что правил нет.
func TestPolicyUsage(t *testing.T) {
	_, path := policyBench(t)
	for _, args := range [][]string{nil, {"list"}, {"can", "-config", path}, {"show", "-config", path, "extra"}} {
		if code, _, _ := policyRun(args...); code != 2 {
			t.Errorf("%q: %d", args, code)
		}
	}
	_, plain := checkBench(t, nil)
	if code, _, errs := policyRun("show", "-config", plain); code != 1 || !strings.Contains(errs, "names no rules file (policy)") {
		t.Errorf("no rules: %d %s", code, errs)
	}
	_, noUsers := checkBench(t, func(s string) string {
		return strings.Replace(strings.Replace(s, `"users_file": "users.json", `, ``, 1), `0.0.0.0:8443`, `127.0.0.1:8443`, 1)
	})
	if code, _, errs := policyRun("show", "-config", noUsers, "-file", "rules.json"); code != 1 || !strings.Contains(errs, "names no users file") {
		t.Errorf("no users file: %d %s", code, errs)
	}
}

// Правила без списка сотрудников — ошибка настроек: имя отправителя без
// списка — слово клиента, и правила о нём ничего не решают.
func TestPolicyNeedsUsersFile(t *testing.T) {
	_, path := checkBench(t, func(s string) string {
		return strings.Replace(strings.Replace(s, `"users_file": "users.json", `, `"policy": "rules.json", `, 1), `0.0.0.0:8443`, `127.0.0.1:8443`, 1)
	})
	if _, err := loadConfig(path); err == nil || !strings.Contains(err.Error(), "policy without users_file") {
		t.Errorf("%v", err)
	}
}

// Правила, которые читает esgate, доходят до шлюза: gateConfig отдаёт их в
// llmgate.Config.
func TestGateConfigCarriesRules(t *testing.T) {
	dir, path := policyBench(t)
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := loadRules(cfg, filepath.Join(dir, "rules.json"), nil)
	if err != nil || rules == nil {
		t.Fatal(err)
	}
	if g := gateConfig(cfg, nil, rules, nil); g.Rules != rules {
		t.Error("gateConfig drops the rules")
	}
	if r, err := loadRules(cfg, "", nil); r != nil || err != nil {
		t.Errorf("no rules file: %v %v", r, err)
	}
}
