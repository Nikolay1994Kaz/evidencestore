package main

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/llmgate"
	"github.com/Nikolay1994Kaz/evidencestore/internal/metrics"
	"github.com/Nikolay1994Kaz/evidencestore/internal/policy"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "gate.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// routesOf — маршруты строкой: "/путь api адрес" через запятую.
func routesOf(rs []llmgate.Route) string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Path+" "+string(r.API)+" "+r.Upstream.String())
	}
	return strings.Join(out, ", ")
}

func TestConfigDefaults(t *testing.T) {
	path := writeConfig(t, `{"listen": "127.0.0.1:8787", "receipts": "receipts/gate.jsonl", "key": "keys/gate.key", "log": "log/esgate.log"}`)
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(path)
	if c.UserHeader != defaultUserHeader || c.Gateway != defaultGateway {
		t.Errorf("defaults: header %s, gateway %s", c.UserHeader, c.Gateway)
	}
	// Без списка сотрудников токен не читается, но заголовок у шлюза свой
	// всегда: его он снимает до пересылки.
	if c.UsersFile != "" || c.TokenHeader != "x-es-token" || c.Service != "llm" {
		t.Errorf("defaults: users_file %q, token header %s, service %s", c.UsersFile, c.TokenHeader, c.Service)
	}
	withUsers, err := loadConfig(writeConfig(t, `{"listen": "127.0.0.1:8787", "receipts": "r.jsonl", "key": "k", "users_file": "users.json"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(withUsers.UsersFile) || filepath.Base(withUsers.UsersFile) != "users.json" {
		t.Errorf("users_file is not taken from the config's directory: %s", withUsers.UsersFile)
	}
	// Без маршрутов в настройках — три обычных: Claude Code, API OpenAI,
	// Codex по подписке ChatGPT.
	const want = "/anthropic anthropic https://api.anthropic.com, /openai openai https://api.openai.com/v1, " +
		"/chatgpt openai https://chatgpt.com/backend-api/codex"
	if got := routesOf(c.routes); got != want {
		t.Errorf("routes:\n got %s\nwant %s", got, want)
	}
	// Пути — от каталога файла настроек; голова цепочки — рядом с ключом, не
	// с квитанциями.
	if c.Receipts != filepath.Join(dir, "receipts/gate.jsonl") || c.Key != filepath.Join(dir, "keys/gate.key") || c.Log != filepath.Join(dir, "log/esgate.log") {
		t.Errorf("paths: %s, %s, %s", c.Receipts, c.Key, c.Log)
	}
	if c.Head != gateway.DefaultHead(c.Key, c.Receipts, c.Gateway) || filepath.Dir(c.Head) != filepath.Dir(c.Key) {
		t.Errorf("head %s", c.Head)
	}
	// Файл квитанций шлюз поворачивает всегда; сборщиков, по которым он
	// чистит повёрнутые, по умолчанию нет.
	if c.RotateMB != 64 || c.CollectorSpools != nil {
		t.Errorf("rotate_mb %d, collector_spools %v", c.RotateMB, c.CollectorSpools)
	}
	if c.MaxRequests != 256 {
		t.Errorf("max_requests %d", c.MaxRequests)
	}
}

// Шаг 3.2: предел одновременных запросов к модели.
func TestConfigMaxRequests(t *testing.T) {
	const paths = `"listen": "127.0.0.1:8787", "receipts": "r.jsonl", "key": "k"`
	for body, want := range map[string]int{`"max_requests": 1`: 1, `"max_requests": 65536`: 65536, `"max_requests": 0`: 256} {
		c, err := loadConfig(writeConfig(t, `{`+paths+`, `+body+`}`))
		if err != nil {
			t.Errorf("%s: %v", body, err)
			continue
		}
		if c.MaxRequests != want {
			t.Errorf("%s: max_requests %d", body, c.MaxRequests)
		}
	}
	for _, body := range []string{`"max_requests": -1`, `"max_requests": 65537`} {
		if _, err := loadConfig(writeConfig(t, `{`+paths+`, `+body+`}`)); err == nil || !strings.Contains(err.Error(), "max_requests") {
			t.Errorf("%s: %v", body, err)
		}
	}
}

// P-652: предел запросов одного человека — по умолчанию 16, но не больше
// max_requests; больше max_requests или меньше 1 — отказ.
func TestConfigMaxRequestsPerPerson(t *testing.T) {
	const paths = `"listen": "127.0.0.1:8787", "receipts": "r.jsonl", "key": "k"`
	for body, want := range map[string]int{
		``:                               16,
		`, "max_requests": 4`:            4,
		`, "max_requests_per_person": 1`: 1,
		`, "max_requests": 8, "max_requests_per_person": 8`:    8,
		`, "max_requests": 100, "max_requests_per_person": 30`: 30,
	} {
		c, err := loadConfig(writeConfig(t, `{`+paths+body+`}`))
		if err != nil {
			t.Errorf("%s: %v", body, err)
			continue
		}
		if g := gateConfig(c, nil, nil, nil); c.MaxRequestsPerPerson != want || g.MaxPerPerson != want || g.MaxRequests != c.MaxRequests {
			t.Errorf("%s: max_requests_per_person %d, to the gateway %d of %d", body, c.MaxRequestsPerPerson, g.MaxPerPerson, g.MaxRequests)
		}
	}
	for _, body := range []string{`, "max_requests_per_person": -1`, `, "max_requests": 8, "max_requests_per_person": 9`} {
		if _, err := loadConfig(writeConfig(t, `{`+paths+body+`}`)); err == nil || !strings.Contains(err.Error(), "max_requests_per_person") {
			t.Errorf("%s: %v", body, err)
		}
	}
}

// Шаг 2.4: предел файла квитанций и сборщики, по которым чистятся
// повёрнутые файлы.
func TestConfigRotation(t *testing.T) {
	const paths = `"listen": "127.0.0.1:8787", "receipts": "r.jsonl", "key": "k"`
	for body, want := range map[string]int{
		`"rotate_mb": 1`:    1,
		`"rotate_mb": 4096`: 4096,
		`"rotate_mb": 0`:    64,
	} {
		c, err := loadConfig(writeConfig(t, `{`+paths+`, `+body+`}`))
		if err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		if c.RotateMB != want {
			t.Errorf("%s: rotate_mb %d", body, c.RotateMB)
		}
	}
	for _, body := range []string{`"rotate_mb": -1`, `"rotate_mb": 4097`} {
		if _, err := loadConfig(writeConfig(t, `{`+paths+`, `+body+`}`)); err == nil || !strings.Contains(err.Error(), "rotate_mb") {
			t.Errorf("%s: %v", body, err)
		}
	}
	path := writeConfig(t, `{`+paths+`, "collector_spools": ["spool-gate", "/var/lib/escollect/gate"]}`)
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	abs := filepath.FromSlash("/var/lib/escollect/gate")
	if !filepath.IsAbs(abs) {
		abs = filepath.Join(filepath.Dir(path), abs)
	}
	if len(c.CollectorSpools) != 2 || c.CollectorSpools[0] != filepath.Join(filepath.Dir(path), "spool-gate") || c.CollectorSpools[1] != abs {
		t.Errorf("collector_spools %v: from the config's folder", c.CollectorSpools)
	}
	if _, err := loadConfig(writeConfig(t, `{`+paths+`, "collector_spools": [""]}`)); err == nil || !strings.Contains(err.Error(), "collector_spools[0]") {
		t.Errorf("an empty spool: %v", err)
	}
}

func TestConfigExample(t *testing.T) {
	c, err := loadConfig("../../configs/esgate.example.json")
	if err != nil {
		t.Fatal(err)
	}
	// Путь без буквы диска на Windows не абсолютный: loadConfig относит его к
	// каталогу настроек, как и прочие пути.
	usersFile := filepath.FromSlash("/etc/evidencestore/users.json")
	if !filepath.IsAbs(usersFile) {
		usersFile = filepath.Join("../../configs", usersFile)
	}
	if c.TLSCert == "" || len(c.routes) != 3 || c.routes[2].Upstream.Host != "chatgpt.com" ||
		c.UsersFile != usersFile || c.Service != defaultService || c.TokenHeader != defaultTokenHeader ||
		c.RotateMB != 64 || len(c.CollectorSpools) != 1 {
		t.Errorf("example: %+v", c)
	}
}

// Пример чата (configs/esgate.chat.example.json и rules.chat.example.json,
// DECISIONS п. 108): /local — своя модель, /cloud — облако, личное и
// служебные запросы чата с него — к локальной модели. Правила примера
// проходят проверку его маршрутами: группа «Сотрудники» из Open WebUI —
// облако 50 вопросов в сутки на человека и своя модель без предела,
// человек без группы — только своя модель.
func TestConfigChatExample(t *testing.T) {
	raw, err := os.ReadFile("../../configs/esgate.chat.example.json")
	if err != nil {
		t.Fatal(err)
	}
	// Ключ локальной модели loadConfig читает сразу: файл примера — свой.
	key := filepath.Join(t.TempDir(), "litellm.key")
	if err := os.WriteFile(key, []byte("sk-local\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	quoted, _ := json.Marshal(key)
	c, err := loadConfig(writeConfig(t, strings.Replace(string(raw), `"/etc/esgate/litellm.key"`, string(quoted), 1)))
	if err != nil {
		t.Fatal(err)
	}
	if got := routesOf(c.routes); got != "/local openai http://127.0.0.1:4000/v1, /cloud openai https://api.openai.com/v1" {
		t.Errorf("routes: %s", got)
	}
	if !c.routes[0].Local || c.routes[1].Local || c.routes[1].Private == nil || c.routes[1].Private.String() != "http://127.0.0.1:4000/v1" ||
		c.private == nil || c.private.Key != "sk-local" || c.Policy == "" || c.UsersFile == "" ||
		c.ChatLanguage != "ru" || c.ChatContact != "IT, ext. 204" || !c.ChatNote {
		t.Errorf("example: %+v %+v", c, c.private)
	}
	if g := gateConfig(c, nil, nil, nil); g.ChatLanguage != "ru" || g.ChatContact != "IT, ext. 204" || !g.ChatNote {
		t.Errorf("the chat's words do not reach the gateway: %+v", g)
	}
	// Общий файл с правилами баз (configs/rules.example.json, п. 118)
	// шлюз читает так же: правила баз он пропускает.
	shared, err := os.ReadFile("../../configs/rules.example.json")
	if err != nil {
		t.Fatal(err)
	}
	if rs, err := policy.Parse(shared, defaultService, policy.LLM); err != nil || llmgate.RulesCheck(c.routes)(rs) != nil || rs.Others() != 4 {
		t.Fatalf("configs/rules.example.json: %v", err)
	}
	rulesRaw, err := os.ReadFile("../../configs/rules.chat.example.json")
	if err != nil {
		t.Fatal(err)
	}
	rs, err := policy.Parse(rulesRaw, defaultService, policy.LLM)
	if err != nil {
		t.Fatal(err)
	}
	if err := llmgate.RulesCheck(c.routes)(rs); err != nil {
		t.Fatal(err)
	}
	staff := policy.Person{Name: "ivanov", Groups: []string{"Сотрудники"}}
	guest := policy.Person{Name: "guest"}
	for _, w := range []struct {
		who          policy.Person
		route        string
		rule, perDay int
	}{
		{staff, "/cloud", 1, 50},
		{staff, "/local", 2, 0},
		{guest, "/cloud", 0, 0},
		{guest, "/local", 2, 0},
	} {
		if d := rs.Decide(w.who, w.route); d.Rule != w.rule || d.PerDay != w.perDay {
			t.Errorf("%s %v on %s: %+v, want rule %d, %d a day", w.who.Name, w.who.Groups, w.route, d, w.rule, w.perDay)
		}
	}
}

// Приставки номеров задач (п. 125) доходят до шлюза, ошибка в них — ошибка
// настроек, а -check говорит, что ищет шлюз.
func TestConfigTickets(t *testing.T) {
	const base = `{"listen": "127.0.0.1:8787", "receipts": "receipts/r.jsonl", "key": "keys/k"`
	c, err := loadConfig(writeConfig(t, base+`, "tickets": ["PAY", "CRM"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if g := gateConfig(c, nil, nil, nil); !slices.Equal(g.Tickets, []string{"PAY", "CRM"}) {
		t.Errorf("tickets do not reach the gateway: %q", g.Tickets)
	}
	if err := os.MkdirAll(filepath.Dir(c.Key), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := gateway.GenerateKey(c.Key); err != nil {
		t.Fatal(err)
	}
	_, lines, err := check(c, filepath.Join(filepath.Dir(filepath.Dir(c.Key)), "gate.json"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(lines, "\n"); !strings.Contains(got, "such as PAY-142") || !strings.Contains(got, "prefixes PAY, CRM") {
		t.Errorf("-check: %s", got)
	}
	for _, bad := range []string{`["PAY-"]`, `[""]`, `["PAY", "pay"]`, `"PAY"`} {
		if _, err := loadConfig(writeConfig(t, base+`, "tickets": `+bad+`}`)); err == nil || !strings.Contains(err.Error(), "tickets") {
			t.Errorf("tickets %s: %v", bad, err)
		}
	}
}

func TestConfigRoutes(t *testing.T) {
	const paths = `"listen": "127.0.0.1:8787", "receipts": "/var/lib/esgate/r.jsonl", "key": "/etc/esgate/k"`
	// Свой список маршрутов: только Claude Code и своя модель на этой же
	// машине (сервер с API в формате OpenAI); косая черта в конце адреса
	// снимается.
	c, err := loadConfig(writeConfig(t, `{`+paths+`, "routes": [`+
		`{"path": "/anthropic", "api": "anthropic", "upstream": "https://api.anthropic.com"},`+
		`{"path": "/local", "api": "openai", "upstream": "http://127.0.0.1:8000/v1/"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := routesOf(c.routes); got != "/anthropic anthropic https://api.anthropic.com, /local openai http://127.0.0.1:8000/v1" {
		t.Errorf("routes: %s", got)
	}
	for _, r := range []struct{ name, routes, want string }{
		{"no upstream", `[{"path": "/openai", "api": "openai"}]`, "names its path, api and upstream"},
		{"no path", `[{"api": "openai", "upstream": "https://api.openai.com/v1"}]`, "names its path, api and upstream"},
		{"unknown api", `[{"path": "/g", "api": "gemini", "upstream": "https://g.example"}]`, "api"},
		{"a path of two segments", `[{"path": "/a/b", "api": "openai", "upstream": "https://api.openai.com/v1"}]`, "/a/b"},
		{"a path twice", `[{"path": "/a", "api": "openai", "upstream": "https://x.example"}, {"path": "/a", "api": "openai", "upstream": "https://y.example"}]`, "twice"},
		{"the liveness check", `[{"path": "/healthz", "api": "openai", "upstream": "https://x.example"}]`, "liveness"},
		// В каждом запросе — текст сотрудника и его токен: открытым текстом
		// по сети они не идут.
		{"plain HTTP to another machine", `[{"path": "/local", "api": "openai", "upstream": "http://10.0.0.7:8000/v1"}]`, "loopback"},
		{"upstream without a scheme", `[{"path": "/openai", "api": "openai", "upstream": "api.openai.com/v1"}]`, "upstream"},
		{"upstream with a query", `[{"path": "/openai", "api": "openai", "upstream": "https://api.openai.com/v1?key=1"}]`, "query"},
		{"no routes at all", `[]`, "no routes"},
	} {
		_, err := loadConfig(writeConfig(t, `{`+paths+`, "routes": `+r.routes+`}`))
		if err == nil || !strings.Contains(err.Error(), r.want) {
			t.Errorf("%s: %v, want an error naming %q", r.name, err, r.want)
		}
	}
}

func TestConfigRefusals(t *testing.T) {
	const paths = `"receipts": "/var/lib/esgate/r.jsonl", "key": "/etc/esgate/k"`
	for _, c := range []struct{ name, body, want string }{
		{"no listen", `{` + paths + `}`, "listen"},
		{"listen without a port", `{"listen": "localhost", ` + paths + `}`, "listen"},
		// В каждом запросе — токен входа клиента: открытым текстом он по сети
		// офиса не идёт.
		{"plain HTTP on every interface", `{"listen": ":8080", ` + paths + `}`, "loopback"},
		{"plain HTTP on an office address", `{"listen": "10.0.0.5:8080", ` + paths + `}`, "loopback"},
		{"a certificate without its key", `{"listen": ":8443", "tls_cert": "c.pem", ` + paths + `}`, "go together"},
		// Без списка сотрудников имя отправителя — слово клиента: по сети офиса
		// так шлюз не слушает, только на своей машине для пробы.
		{"TLS on every interface without users", `{"listen": ":8443", "tls_cert": "c.pem", "tls_key": "k.pem", ` + paths + `}`, "users_file"},
		{"TLS on an office address without users", `{"listen": "10.0.0.5:8443", "tls_cert": "c.pem", "tls_key": "k.pem", ` + paths + `}`, "users_file"},
		{"no receipts", `{"listen": "127.0.0.1:1", "key": "/k"}`, "receipts"},
		{"no key", `{"listen": "127.0.0.1:1", "receipts": "/r"}`, "key"},
		{"gateway name", `{"listen": "127.0.0.1:1", "gateway": "my gate", ` + paths + `}`, "gateway"},
		{"negative max_text", `{"listen": "127.0.0.1:1", "max_text": -1, ` + paths + `}`, "max_text"},
		{"a service name with a space", `{"listen": "127.0.0.1:1", "service": "llm office", ` + paths + `}`, "service"},
		{"an unknown key", `{"listen": "127.0.0.1:1", "rules": [], ` + paths + `}`, "unknown field"},
		// Один адрес модели на весь шлюз был до маршрутов.
		{"the upstream of the first version", `{"listen": "127.0.0.1:1", "upstream": "https://api.anthropic.com", ` + paths + `}`, "unknown field"},
	} {
		_, err := loadConfig(writeConfig(t, c.body))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error naming %q", c.name, err, c.want)
		}
	}
	// На своей машине — можно и без TLS (проба).
	for _, body := range []string{
		`{"listen": "127.0.0.1:8787", ` + paths + `}`,
		`{"listen": "[::1]:8787", ` + paths + `}`,
		`{"listen": "localhost:8787", ` + paths + `}`,
		`{"listen": "0.0.0.0:8443", "tls_cert": "c.pem", "tls_key": "k.pem", "users_file": "users.json", ` + paths + `}`,
	} {
		if _, err := loadConfig(writeConfig(t, body)); err != nil {
			t.Errorf("%s: %v", body, err)
		}
	}
}

// Служба Windows пишет журнал рядом с настройками, если log не назван; не
// служба — в stderr.
func TestServiceLog(t *testing.T) {
	cfg := filepath.Join("C:", "ProgramData", "esgate", "gate.json")
	if got := serviceLog(true, "", cfg); got != filepath.Join(filepath.Dir(cfg), "esgate.log") {
		t.Errorf("a service without log: %s", got)
	}
	if got := serviceLog(true, "/var/log/esgate.log", cfg); got != "/var/log/esgate.log" {
		t.Errorf("a service with log: %s", got)
	}
	if got := serviceLog(false, "", cfg); got != "" {
		t.Errorf("not a service: %s", got)
	}
}

// Личное — к локальной модели (п. 60): адрес у маршрута, ключ — файлом рядом
// с настройками; по HTTP — только к своей машине; без файла ключа — отказ.
func TestConfigPrivate(t *testing.T) {
	const paths = `"listen": "127.0.0.1:8787", "receipts": "r.jsonl", "key": "k"`
	path := writeConfig(t, `{`+paths+`, "routes": [`+
		`{"path": "/anthropic", "api": "anthropic", "upstream": "https://api.anthropic.com", "private": "http://127.0.0.1:4000"},`+
		`{"path": "/openai", "api": "openai", "upstream": "https://api.openai.com/v1"}],`+
		`"private": {"key": "litellm.key", "terms": ["Ромашка"], "sticky_hours": 2}}`)
	if err := os.WriteFile(filepath.Join(filepath.Dir(path), "litellm.key"), []byte("sk-local\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.routes[0].Private == nil || c.routes[0].Private.String() != "http://127.0.0.1:4000" || c.routes[1].Private != nil {
		t.Errorf("routes: %+v %+v", c.routes[0], c.routes[1])
	}
	if p := c.private; p == nil || p.Key != "sk-local" || len(p.Terms) != 1 || p.Sticky.Hours() != 2 {
		t.Errorf("private: %+v", p)
	}
	for name, body := range map[string]string{
		"plain HTTP away":                    `{` + paths + `, "routes": [{"path": "/a", "api": "anthropic", "upstream": "https://api.anthropic.com", "private": "http://10.0.0.5:4000"}]}`,
		"no key file":                        `{` + paths + `, "private": {"key": "nope.key"}}`,
		"unknown field":                      `{` + paths + `, "private": {"keys": "x"}}`,
		"a model's name without the address": `{` + paths + `, "routes": [{"path": "/a", "api": "openai", "upstream": "https://api.openai.com/v1", "private_model": "qwen3:4b"}]}`,
		"a model's name that cannot be sent": `{` + paths + `, "routes": [{"path": "/a", "api": "openai", "upstream": "https://api.openai.com/v1", "private": "http://127.0.0.1:11434/v1", "private_model": " qwen3"}]}`,
	} {
		if _, err := loadConfig(writeConfig(t, body)); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	// Отказ называет ключ настроек, а не поле маршрута шлюза.
	_, err = loadConfig(writeConfig(t, `{`+paths+`, "routes": [{"path": "/a", "api": "openai", "upstream": "https://api.openai.com/v1", "private_model": "qwen3:4b"}]}`))
	if err == nil || !strings.Contains(err.Error(), "private_model") {
		t.Errorf("a model's name without the address: %v", err)
	}
	// Имя модели у локальной модели (п. 116): под ним к ней уходит запрос.
	c, err = loadConfig(writeConfig(t, `{`+paths+`, "routes": [{"path": "/cloud", "api": "openai", "upstream": "https://api.openai.com/v1", "private": "http://127.0.0.1:11434/v1", "private_model": "qwen3:4b"}]}`))
	if err != nil || c.routes[0].PrivateModel != "qwen3:4b" {
		t.Errorf("private_model: %v %+v", err, c)
	}
}

// Шаг 3.3: страница /metrics шлюза — на своём адресе.
func TestMetricsPage(t *testing.T) {
	const paths = `"listen": "127.0.0.1:8787", "receipts": "r.jsonl", "key": "k"`
	if _, err := loadConfig(writeConfig(t, `{`+paths+`, "metrics_listen": "9466"}`)); err == nil || !strings.Contains(err.Error(), "metrics_listen") {
		t.Fatalf("an address without a host: %v", err)
	}
	c, err := loadConfig(writeConfig(t, `{`+paths+`, "metrics_listen": "127.0.0.1:9466"}`))
	if err != nil || c.MetricsListen != "127.0.0.1:9466" {
		t.Fatalf("%v %+v", err, c)
	}
	stop, addr, err := metrics.Listen("127.0.0.1:0", func() []metrics.Family {
		return []metrics.Family{metrics.One("esgate_up", "1 while the gateway runs", metrics.Gauge, 1)}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	resp, err := http.Get("http://" + addr + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain; version=0.0.4") || !strings.Contains(string(body), "esgate_up 1\n") {
		t.Fatalf("%d %s %s", resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}
	if _, _, err := metrics.Listen(addr, nil); err == nil {
		t.Fatal("a taken address is taken again")
	}
}
