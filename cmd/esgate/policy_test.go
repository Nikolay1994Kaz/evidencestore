package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/policy"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// policyRules — правила из примера справки: pilots — в облако 50 раз в сутки,
// sales — 10, личное — к локальной модели; каждый — к своей модели. Правила
// базы pg-shop (п. 118) шлюз пропускает: sales в ней читают, pilots меняют.
const policyRules = `{
  "groups": [
    {"name": "pilots", "people": ["nikolay"]},
    {"name": "sales", "departments": ["Продажи"]}
  ],
  "rules": [
    {"service": "llm", "who": "pilots", "route": "/cloud", "limit": "50/day", "private": "local"},
    {"service": "pg-shop", "who": "sales", "access": "read"},
    {"service": "llm", "who": "sales", "route": "/cloud", "limit": "10/day", "private": "local"},
    {"service": "llm", "who": "*", "route": "/local"},
    {"service": "pg-shop", "who": "pilots", "access": "write", "row_limit": 10, "window_rows": 100, "window": "1h", "undo": true}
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
		`{"name": "nikolay", "token_sha256": "` + sumN + `", "access": ["llm", "pg-shop"], "email": "nikolay@office.kz", "department": "Разработка"},` +
		`{"name": "tkp", "token_sha256": "` + sumT + `", "access": ["llm", "pg-shop"], "email": "tkp@office.kz", "department": "Продажи"},` +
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
// шлюза с номером по месту в файле; правила другой службы -check — только
// счётом, а show — и их, как их прочтёт сервер базы (п. 118).
func TestPolicyShow(t *testing.T) {
	dir, path := policyBench(t)
	sum := sha256.Sum256([]byte(policyRules))
	rulesPath := filepath.Join(dir, "rules.json")
	want := []string{
		"rules " + rulesPath + ", version " + hex.EncodeToString(sum[:]) + ": 3 rules of llm (and 2 of other services, which the gateway skips)",
		"group pilots: people nikolay",
		"group sales: departments Продажи",
		"rule 1: group pilots -> /cloud, 50 requests a day each, private -> the local model",
		"rule 3: group sales -> /cloud, 10 requests a day each, private -> the local model",
		"rule 4: everyone the gateway lets in -> /local",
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
	db := []string{
		"rules of pg-shop (an MCP server, esmcp):",
		"rule 2: group sales -> read: reads of up to 200 rows",
		"rule 5: group pilots -> write: 10 rows an action, 100 rows in 1h, 10 actions a minute, reads of up to 200 rows, undo of their actions",
		"a call no rule lets through is refused",
	}
	code, out, errs := policyRun("show", "-config", path)
	if code != 0 || out != strings.Join(append(want, db...), "\n")+"\n" || errs != "" {
		t.Errorf("show: %d\n%s\n%s", code, out, errs)
	}
	// Ошибка в правилах базы шлюз не останавливает (их он пропускает), а
	// show говорит о ней и кончается кодом 1: сервер базы такую версию не
	// возьмёт.
	broken := filepath.Join(dir, "rules-broken.json")
	os.WriteFile(broken, []byte(strings.Replace(policyRules, `"row_limit": 10, `, ``, 1)), 0o600)
	code, out, errs = policyRun("show", "-config", path, "-file", broken)
	if code != 1 || !strings.Contains(out, "rule 4: everyone the gateway lets in -> /local") || strings.Contains(out, "rules of pg-shop") ||
		!strings.Contains(errs, "error: the rules of pg-shop (its server keeps the version it read before): ") || !strings.Contains(errs, "needs row_limit") {
		t.Errorf("show with a broken rule of the database: %d\n%s\n%s", code, out, errs)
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
	// Предел токенов (п. 173) — в обеих командах.
	os.WriteFile(next, []byte(strings.Replace(policyRules, `"50/day"`, `"50/day", "tokens": "300000/day"`, 1)), 0o600)
	if code, out, _ = policyRun("show", "-config", path, "-file", next); code != 0 || !strings.Contains(out, "rule 1: group pilots -> /cloud, 50 requests a day each, 300000 tokens a day each, private -> the local model") {
		t.Errorf("show with tokens: %d\n%s", code, out)
	}
	if code, out, _ = policyRun("can", "-config", path, "-file", next, "-name", "nikolay"); code != 0 || !strings.Contains(out, "  /cloud: rule 1, 50 requests a day, 300000 tokens a day, what is found private goes to the local model\n") {
		t.Errorf("can with tokens: %d\n%s", code, out)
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
			"  /local: rule 4, the model on the office's own server\n" +
			"  pg-shop: rule 5, write: 10 rows an action, 100 rows in 1h, 10 actions a minute, reads of up to 200 rows, undo of their actions\n"},
		{"TKP@office.kz", 0, "tkp (department Продажи), rules version %s:\n" +
			"  /cloud: rule 3, 10 requests a day, what is found private goes to the local model\n" +
			"  /local: rule 4, the model on the office's own server\n" +
			"  pg-shop: rule 2, read: reads of up to 200 rows\n"},
		{"ivan", 0, "ivan (department Склад), rules version %s:\n" +
			"  /cloud: refused: no rule lets ivan use it\n" +
			"  /local: rule 4, the model on the office's own server\n" +
			"  pg-shop: refused before the rules: pg-shop is not in the access of ivan on the users list\n"},
		// Служба сама ничего не может — ни у шлюза, ни у серверов баз (п. 156);
		// базы у webui в доступе нет.
		{"webui", 1, "webui is a service that names people (X-OpenWebUI-User-Email): the rules apply to the people it names, not to it\n" +
			"  pg-shop: closed to them: pg-shop is not in the access of webui on the users list\n"},
		{"stranger", 1, "stranger is not on the users list %u: the gateway refuses them before the rules\n"},
		// Шлюз base не пускает, а база пускает — но ни одно правило базы не
		// для него.
		{"base", 1, "base (no department), rules version %s:\n" +
			"  llm: refused before the rules: llm is not in the access of base on the users list\n" +
			"  pg-shop: refused: no rule lets base use it\n"},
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

// Правила других служб берутся из той же версии файла, что и правила шлюза:
// файл сменился между двумя чтениями — ошибка «запустите ещё раз», а не
// правила двух разных версий под одним отпечатком (п. 118).
func TestPolicyOtherServicesOfOneVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	v1 := `{"rules": [{"service": "llm", "who": "*", "route": "*"}, {"service": "pg-shop", "who": "*", "access": "read"}]}`
	if err := os.WriteFile(path, []byte(v1), 0o600); err != nil {
		t.Fatal(err)
	}
	rs, err := policy.Parse([]byte(v1), "llm", policy.LLM)
	if err != nil {
		t.Fatal(err)
	}
	others, err := otherServices(rs.OtherServices(), rs.Version(), path)
	if err != nil || len(others) != 1 || others[0].service != "pg-shop" || others[0].err != nil || others[0].rules.Kind() != policy.DB {
		t.Fatalf("the rules of pg-shop: %+v, %v", others, err)
	}
	v2 := strings.Replace(v1, `"access": "read"`, `"access": "read", "max_rows": 10`, 1)
	if err := os.WriteFile(path, []byte(v2), 0o600); err != nil {
		t.Fatal(err)
	}
	if others, err := otherServices(rs.OtherServices(), rs.Version(), path); err == nil || !strings.Contains(err.Error(), "changed while it was read") {
		t.Fatalf("a file changed after the gateway's rules were read: %+v, %v", others, err)
	}
}

// dbOnlyRules — файл правил, каким его заводит install-mcp.sh (п. 118):
// правила одной базы, правил шлюза нет — их дописывает установщик чата.
const dbOnlyRules = `{
  "groups": [{"name": "pg-shop-writers", "people": ["nikolay"]}],
  "rules": [
    {"service": "pg-shop", "who": "pg-shop-writers", "access": "write", "row_limit": 100, "window_rows": 1000, "window": "1h", "actions_per_minute": 10},
    {"service": "pg-shop", "who": "*", "access": "read"}
  ]
}`

// ⭐ Файл без правил шлюза (P-841): show и can показывают правила баз и
// говорят, что шлюз с ним не запустится. Ошибка (код 1) — только когда
// этот файл шлюза: policy его настроек; -file с другим файлом — код 0.
func TestPolicyWithoutGatewayRules(t *testing.T) {
	dir, path := policyBench(t)
	file := filepath.Join(dir, "db-rules.json")
	if err := os.WriteFile(file, []byte(dbOnlyRules), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(dbOnlyRules))
	version := hex.EncodeToString(sum[:])
	db := []string{
		"group pg-shop-writers: people nikolay",
		"no rule is for llm: the gateway does not start with this file as its rules (policy); the MCP servers read theirs from it",
		"rules of pg-shop (an MCP server, esmcp):",
		"rule 1: group pg-shop-writers -> write: 100 rows an action, 1000 rows in 1h, 10 actions a minute, reads of up to 200 rows",
		"rule 2: everyone the server lets in -> read: reads of up to 200 rows",
		"a call no rule lets through is refused",
	}
	want := "rules " + file + ", version " + version + ": no rule of llm (and 2 of other services)\n" + strings.Join(db, "\n") + "\n"
	if code, out, errs := policyRun("show", "-config", path, "-file", file); code != 0 || out != want || errs != "" {
		t.Errorf("show -file:  %d\n%s\nwant\n%s\n%s", code, out, want, errs)
	}
	code, out, errs := policyRun("can", "-config", path, "-file", file, "-name", "tkp")
	wantCan := "tkp (department Продажи), rules version " + version[:12] + ":\n" +
		"  llm: no rule is for llm: the gateway does not start with this file as its rules (policy); the MCP servers read theirs from it\n" +
		"  pg-shop: rule 2, read: reads of up to 200 rows\n"
	if code != 0 || out != wantCan || errs != "" {
		t.Errorf("can -file: %d\n%s\nwant\n%s\n%s", code, out, wantCan, errs)
	}
	if code, out, _ := policyRun("can", "-config", path, "-file", file, "-name", "nikolay"); code != 0 || !strings.Contains(out, "  pg-shop: rule 1, write: 100 rows an action") {
		t.Errorf("can nikolay: %d\n%s", code, out)
	}
	// ivan в доступе только llm: базе он не виден, шлюзу правил нет — нельзя ничего.
	if code, out, _ := policyRun("can", "-config", path, "-file", file, "-name", "ivan"); code != 1 || !strings.Contains(out, "  pg-shop: refused before the rules: pg-shop is not in the access of ivan") {
		t.Errorf("can ivan: %d\n%s", code, out)
	}

	// Тот же файл — файл шлюза: правила баз видны, но это ошибка.
	if err := os.WriteFile(filepath.Join(dir, "rules.json"), []byte(dbOnlyRules), 0o600); err != nil {
		t.Fatal(err)
	}
	own := filepath.Join(dir, "rules.json")
	code, out, errs = policyRun("show", "-config", path)
	if code != 1 || !strings.Contains(out, "rules "+own+", version "+version+": no rule of llm (and 2 of other services)\n") ||
		!strings.Contains(out, "no rule is for llm: the gateway keeps the rules it read before and does not start with this file\n") ||
		!strings.Contains(out, "rule 2: everyone the server lets in -> read") || errs != "error: "+own+", the gateway's rules file, has no rules for llm\n" {
		t.Errorf("show of the gateway's file: %d\n%s\n%s", code, out, errs)
	}
	// Тот же файл, названный по-другому (-file с относительным путём), — тоже
	// он. Не filepath.Rel от рабочего каталога: под Windows временный
	// каталог бывает на другом диске.
	t.Chdir(dir)
	if code, _, errs := policyRun("show", "-config", path, "-file", "rules.json"); code != 1 || !strings.Contains(errs, "the gateway's rules file, has no rules for llm") {
		t.Errorf("show -file of the gateway's file by another path: %d %s", code, errs)
	}
	code, out, errs = policyRun("can", "-config", path, "-name", "tkp")
	if code != 1 || !strings.Contains(out, "  pg-shop: rule 2, read") || errs != "error: the gateway's rules file has no rules for llm\n" {
		t.Errorf("can with the gateway's file: %d\n%s\n%s", code, out, errs)
	}

	// Правил нет ни у кого — показывать нечего.
	empty := filepath.Join(dir, "empty.json")
	os.WriteFile(empty, []byte(`{"rules": []}`), 0o600)
	if code, out, errs := policyRun("show", "-config", path, "-file", empty); code != 1 || !strings.Contains(out, "no rule of llm (and 0 of other services)") || !strings.Contains(errs, "has no rules of any service") {
		t.Errorf("show of an empty file: %d\n%s\n%s", code, out, errs)
	}
	// Ошибка в правиле базы — как и с правилами шлюза: код 1 и что не так.
	broken := filepath.Join(dir, "db-broken.json")
	os.WriteFile(broken, []byte(strings.Replace(dbOnlyRules, `"row_limit": 100, `, ``, 1)), 0o600)
	if code, _, errs := policyRun("show", "-config", path, "-file", broken); code != 1 || !strings.Contains(errs, "error: the rules of pg-shop (its server keeps the version it read before): ") || !strings.Contains(errs, "needs row_limit") {
		t.Errorf("show of a broken rule of the database: %d\n%s", code, errs)
	}
	// Ошибка в самом файле (не JSON) — прежняя ошибка, правил не показать.
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte(`{"rules": [`), 0o600)
	if code, out, errs := policyRun("show", "-config", path, "-file", bad); code != 1 || out != "" || !strings.HasPrefix(errs, "error: "+bad+": ") {
		t.Errorf("show of a file that is not JSON: %d\n%s\n%s", code, out, errs)
	}
}

// ⭐ Служба чата с базой в доступе (п. 156): база открыта людям, которых она
// назовёт, и правило «всем» — о них, а не о ней. У человека can говорит, придёт ли
// он в базу и через чат: без почты в списке чат его не назовёт.
func TestPolicyCanServiceInTheDatabases(t *testing.T) {
	dir, path := policyBench(t)
	raw, err := os.ReadFile(filepath.Join(dir, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	raw = []byte(strings.Replace(string(raw), `"access": ["llm"], "vouches"`, `"access": ["llm", "pg-shop"], "vouches"`, 1))
	if err := os.WriteFile(filepath.Join(dir, "users.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	rules := strings.Replace(policyRules, `{"service": "pg-shop", "who": "sales", "access": "read"},`, `{"service": "pg-shop", "who": "*", "access": "read"},`, 1)
	if err := os.WriteFile(filepath.Join(dir, "rules.json"), []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := policyRun("can", "-config", path, "-name", "webui")
	want := "webui is a service that names people (X-OpenWebUI-User-Email): the rules apply to the people it names, not to it\n" +
		"  pg-shop: open to those of them who are on the users list with pg-shop in their own access, each by the rules of their own name and department\n"
	if code != 0 || out != want || errs != "" {
		t.Errorf("can webui: %d\n%s\nwant\n%s\n%s", code, out, want, errs)
	}
	for name, want := range map[string]string{
		"tkp":  "  pg-shop: rule 2, read: reads of up to 200 rows\n    through webui too, which names them by the email tkp@office.kz\n",
		"base": "  pg-shop: rule 2, read: reads of up to 200 rows\n    not through webui: it names people by email, and base has none on the users list\n",
	} {
		if code, out, _ := policyRun("can", "-config", path, "-name", name); code != 0 || !strings.HasSuffix(out, want) {
			t.Errorf("can %s: %d\n%s\nwant at its end\n%s", name, code, out, want)
		}
	}
	// Срок службы вышел — людей она больше не приводит никуда.
	if err := os.WriteFile(filepath.Join(dir, "users.json"), []byte(strings.Replace(string(raw), `"vouches"`, `"expires": "2020-01-01", "vouches"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := policyRun("can", "-config", path, "-name", "webui"); code != 1 || !strings.Contains(out, "the term of its token ended at 2020-01-02 00:00: every service refuses the people it names\n") || strings.Contains(out, "pg-shop") {
		t.Errorf("can webui past its term: %d\n%s", code, out)
	}
	if code, out, _ := policyRun("can", "-config", path, "-name", "tkp"); code != 0 || strings.Contains(out, "webui") {
		t.Errorf("can tkp when the term of webui ended: %d\n%s", code, out)
	}
	if err := os.WriteFile(filepath.Join(dir, "users.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// Правил баз в файле нет — пускать службу некуда: код 1.
	gateOnly := `{"groups": [{"name": "pilots", "people": ["nikolay"]}], "rules": [{"service": "llm", "who": "pilots", "route": "/cloud", "limit": "50/day", "private": "local"}, {"service": "llm", "who": "*", "route": "/local"}]}`
	if err := os.WriteFile(filepath.Join(dir, "rules.json"), []byte(gateOnly), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs = policyRun("can", "-config", path, "-name", "webui")
	if want := "webui is a service that names people (X-OpenWebUI-User-Email): the rules apply to the people it names, not to it\n"; code != 1 || out != want || errs != "" {
		t.Errorf("can webui without the rules of the databases: %d\n%s\nwant\n%s\n%s", code, out, want, errs)
	}
}

// ⭐ П. 147: где правило просит одобрения, can говорит, кто его даст, а некому —
// почему. С этой команды начинают, когда у директора появился свой агент.
func TestPolicyCanSaysWhoDecides(t *testing.T) {
	dir, path := policyBench(t)
	entry := func(line string) string {
		_, sum := users.NewToken()
		return strings.Replace(line, `", "access"`, `", "token_sha256": "`+sum+`", "access"`, 1)
	}
	put := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	director, agent := entry(`{"name": "director", "access": ["view", "approve"], "sees": ["*"]}`), entry(`{"name": "director-agent", "access": ["pg-shop"], "owner": "director"}`)
	ivanov, deputy := entry(`{"name": "ivanov", "access": ["pg-shop"], "department": "Продажи"}`), entry(`{"name": "deputy", "access": ["approve"], "sees": ["Продажи"]}`)
	kim := entry(`{"name": "kim", "access": ["pg-shop"], "department": "Склад"}`)
	put("users.json", `{"users": [`+strings.Join([]string{director, agent, ivanov, deputy, kim}, ", ")+`]}`)
	put("rules.json", `{"groups": [{"name": "staff", "people": ["ivanov", "director-agent", "kim"]}], "rules": [
	  {"service": "pg-shop", "who": "staff", "access": "write", "row_limit": 500, "approve_over": 50, "window_rows": 1000, "window": "1h"},
	  {"service": "llm", "who": "*", "route": "/local"}]}`)
	const rule = "  pg-shop: rule 1, write: 500 rows an action and more than 50 with a person's approval, 1000 rows in 1h, 10 actions a minute, reads of up to 200 rows\n"
	can := func(name, want string) {
		t.Helper()
		if code, out, errs := policyRun("can", "-config", path, "-name", name); code != 0 || !strings.HasSuffix(out, want) || errs != "" {
			t.Errorf("can %s: %d\n%s%s\nwant\n%s", name, code, out, errs, want)
		}
	}
	can("ivanov", rule+"    changes of more than 50 rows may be allowed by director, deputy\n")
	can("kim", rule+"    changes of more than 50 rows may be allowed by director\n")
	can("director-agent", rule+`    nobody can decide on changes of more than 50 rows: director has approve, but it is their own agent; deputy has approve, but the agent has no department, and "*" is not in their sees`+"\n")
	// Правило без approve_over ничьего одобрения не ждёт.
	put("rules.json", `{"rules": [{"service": "pg-shop", "who": "*", "access": "write", "row_limit": 100, "window_rows": 1000, "window": "1h"}, {"service": "llm", "who": "*", "route": "/local"}]}`)
	can("director-agent", "  pg-shop: rule 1, write: 100 rows an action, 1000 rows in 1h, 10 actions a minute, reads of up to 200 rows\n")
}
