package main

// Программа внутри deploy/linux/install-chat.sh (DECISIONS п. 114, 157). Установщику
// нужны root, systemd и Docker, и целиком его проверяют scripts/linux-check.py и
// scripts/chat-live.py. Но что записать чату, шлюзу и в список сотрудников, решает
// программа на Python внутри него, а ей хватает файлов: её этот тест и спрашивает
// обычным пользователем. Настройки шлюза, которые она написала, читает сам шлюз
// (loadConfig), а её помощника принимает чат, подставленный по API Open WebUI 0.14.

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/llmgate"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// chatBench — машина для программы установщика: папка с его файлами.
type chatBench struct {
	t      *testing.T
	dir    string
	helper string
	mu     sync.Mutex // guard
}

func newChatBench(t *testing.T) *chatBench {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("install-chat.sh is for Linux")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("no python3 on this machine")
	}
	raw, err := os.ReadFile("../../deploy/linux/install-chat.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(raw), "cat >\"$py\" <<'PY'\n")
	prog, _, ok2 := strings.Cut(rest, "\nPY\n")
	if !ok || !ok2 {
		t.Fatal("no program between <<'PY' and PY in install-chat.sh")
	}
	// Сервер перечитывает список сотрудников раз в 10 секунд, и установщик ждёт его 25:
	// здесь ждать нечего.
	const wait = "end = time.time() + 25"
	if strings.Count(prog, wait) != 1 {
		t.Fatalf("no %q in the program", wait)
	}
	b := &chatBench{t: t, dir: t.TempDir()}
	b.helper = b.file("helper.py", strings.Replace(prog, wait, "end = time.time() + 1", 1)+"\n")
	b.file("server.json", `{"gateway": "https://gate.office.example:8443", "names": ["gate.office.example"], "servers": {"pg-shop": 8444, "jira": 8446}}`)
	b.file("token", "estk_"+strings.Repeat("A", 43)+"\n")
	b.file("session.key", "the key of sessions\n")
	return b
}

// guard — обработчик h, который видит записанное тестом до запуска программы, а тест
// после него — записанное обработчиком: между ними чужой процесс, и иного порядка
// детектор гонок не знает.
func (b *chatBench) guard(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		defer b.mu.Unlock()
		h.ServeHTTP(w, r)
	})
}

func (b *chatBench) order() {
	b.mu.Lock()
	defer b.mu.Unlock()
}

func (b *chatBench) path(name string) string { return filepath.Join(b.dir, name) }

func (b *chatBench) file(name, body string) string {
	b.t.Helper()
	if err := os.WriteFile(b.path(name), []byte(body), 0o600); err != nil {
		b.t.Fatal(err)
	}
	return b.path(name)
}

func (b *chatBench) read(name string) string {
	b.t.Helper()
	raw, err := os.ReadFile(b.path(name))
	if err != nil {
		b.t.Fatal(err)
	}
	return string(raw)
}

func (b *chatBench) json(name string) map[string]any {
	b.t.Helper()
	var v map[string]any
	if err := json.Unmarshal([]byte(b.read(name)), &v); err != nil {
		b.t.Fatalf("%s: %v", name, err)
	}
	return v
}

// run — программа с args: что напечатала и чем кончила. Имя файла папки — по @.
func (b *chatBench) run(args ...string) (out, errs string, code int) {
	b.t.Helper()
	all := []string{"-I", b.helper}
	for _, a := range args {
		if name, ok := strings.CutPrefix(a, "@"); ok {
			a = b.path(name)
		}
		all = append(all, a)
	}
	return b.python(all...)
}

func (b *chatBench) python(args ...string) (out, errs string, code int) {
	b.t.Helper()
	cmd := exec.Command("python3", args...)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	b.order()
	err := cmd.Run()
	b.order()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		b.t.Fatal(err)
	}
	if strings.Contains(e.String(), "Traceback") {
		b.t.Fatalf("python3 %q:\n%s", args[1:], e.String())
	}
	return o.String(), e.String(), cmd.ProcessState.ExitCode()
}

// must — то же, что run, и команда удалась.
func (b *chatBench) must(args ...string) string {
	b.t.Helper()
	out, errs, code := b.run(args...)
	if code != 0 {
		b.t.Fatalf("%q: exit %d, %s%s", args, code, out, errs)
	}
	return out
}

// plan — один запуск установщика с параметрами pairs: записанное прошлым — chat.json,
// и новый план ложится на его место.
func (b *chatBench) plan(pairs ...string) (errs string, code int) {
	b.t.Helper()
	_, errs, code = b.run(append([]string{"plan", "@chat.json", "@plan.json", "@server.json"}, pairs...)...)
	if code == 0 {
		if err := os.Rename(b.path("plan.json"), b.path("chat.json")); err != nil {
			b.t.Fatal(err)
		}
	}
	return errs, code
}

func (b *chatBench) planned(pairs ...string) {
	b.t.Helper()
	if errs, code := b.plan(pairs...); code != 0 {
		b.t.Fatalf("plan %q: exit %d, %s", pairs, code, errs)
	}
}

// plainChat — чат, поставленный без баз.
var plainChat = []string{"admin=admin@office.example", "local_model=http://127.0.0.1:11434", "models+=qwen3:8b"}

// ⭐ Базы чата складываются от запуска к запуску: --database добавляет, --no-database
// снимает, без них всё остаётся; сервера, которого на машине нет, чату не дают, и чат,
// поставленный прежней версией, баз не получает.
func TestInstallChatDatabases(t *testing.T) {
	b := newChatBench(t)
	b.file("chat.json", `{"admin": "admin@office.example", "local_model": "http://127.0.0.1:11434", "image": "ghcr.io/open-webui/open-webui:v0.14.0"}`)
	for _, c := range []struct {
		name  string
		pairs []string
		want  string
		fail  string
	}{
		{"a chat of an earlier version", nil, "", ""},
		{"one server", []string{"database+=pg-shop"}, "pg-shop", ""},
		{"no option: it stays", nil, "pg-shop", ""},
		{"one more, and one again", []string{"database+=jira", "database+=pg-shop", "database+=jira"}, "pg-shop,jira", ""},
		{"no such server", []string{"database+=erp"}, "", "--database erp: no MCP server of this name runs on this machine (there are pg-shop, jira). install-mcp.sh --name erp"},
		{"on and off at once", []string{"database+=jira", "no_database+=jira"}, "", "--database jira and --no-database jira together"},
		{"a server off", []string{"no_database+=pg-shop"}, "jira", ""},
		{"off once more", []string{"no_database+=pg-shop"}, "", "--no-database pg-shop: this script has not given the chat a server of this name (it has jira)"},
	} {
		errs, code := b.plan(c.pairs...)
		if c.fail != "" {
			if code == 0 || !strings.Contains(errs, c.fail) {
				t.Errorf("%s: exit %d, %s, want %q", c.name, code, errs, c.fail)
			}
			continue
		}
		if code != 0 {
			t.Fatalf("%s: exit %d, %s", c.name, code, errs)
		}
		if got := strings.Join(strings.Fields(b.must("databases", "@chat.json", "@server.json")), ","); got != c.want {
			t.Errorf("%s: the chat has %q, want %q", c.name, got, c.want)
		}
	}
	if got := b.json("chat.json")["agent_steps"]; got != "30" {
		t.Errorf("agent_steps is %v, want 30", got)
	}

	// Сервер с машины сняли: чат идёт дальше без него, об этом сказано, а имя помнится
	// до его возвращения.
	b.file("server.json", `{"gateway": "https://gate.office.example:8443", "names": ["gate.office.example"], "servers": {"pg-shop": 8444}}`)
	errs, code := b.plan()
	if code != 0 || !strings.Contains(errs, "WARNING: the chat's server jira is not on this machine any more") {
		t.Fatalf("a server that is gone: exit %d, %s", code, errs)
	}
	if got := b.must("databases", "@chat.json", "@server.json"); strings.TrimSpace(got) != "" {
		t.Errorf("the chat still gets %q", got)
	}
	if got := b.json("chat.json")["databases"]; !reflect.DeepEqual(got, []any{"jira"}) {
		t.Errorf("the chat's servers: %v", got)
	}

	for _, c := range []struct{ pair, want string }{
		{"agent_steps=0", "--agent-steps 0: a number from 1 to 1000"},
		{"agent_steps=1001", "--agent-steps 1001: a number from 1 to 1000"},
		{"agent_steps=many", "--agent-steps many: a number"},
		{"agent_model=qwen3\n8b", "--agent-model"},
	} {
		if errs, code := b.plan(c.pair); code == 0 || !strings.Contains(errs, c.want) {
			t.Errorf("%q: exit %d, %s", c.pair, code, errs)
		}
	}
}

// ⭐ Настройки, которые установщик пишет шлюзу, читает сам шлюз: помощник чата с его
// базами и столько же шагов на вопрос, сколько кругов стоит чату. Помощники, вписанные
// руками, остаются, второй запуск ничего не меняет, а без баз от помощника не остаётся
// следа.
func TestInstallChatGatewaySettings(t *testing.T) {
	b := newChatBench(t)
	own := `"chat_agents": [{"model": "own", "servers": ["crm"]}, {"model": "office-agent", "servers": ["old"]}], `
	b.file("gate.json", `{"listen": "127.0.0.1:0", "receipts": "/var/lib/esgate/r.jsonl", "key": "/etc/esgate/k", "users_file": "users.json", `+own+`"chat_steps": 5}`)
	gate := func() *Config {
		t.Helper()
		b.must("gate", "@gate.json", "@chat.json", b.path("rules.json"), "", "@before.json", "@others.json", "@server.json")
		cfg, err := loadConfig(b.path("gate.json"))
		if err != nil {
			t.Fatalf("the gateway does not take what the installer wrote: %v\n%s", err, b.read("gate.json"))
		}
		return cfg
	}
	mine := llmgate.ChatAgent{Model: "own", Servers: []string{"crm"}}

	b.planned(append(slices.Clone(plainChat), "database+=pg-shop", "database+=jira", "agent_steps=12")...)
	cfg := gate()
	if want := []llmgate.ChatAgent{mine, {Model: "office-agent", Servers: []string{"pg-shop", "jira"}}}; !reflect.DeepEqual(cfg.ChatAgents, want) || cfg.chatSteps() != 12 {
		t.Errorf("the assistants %+v and %d steps, want %+v and 12", cfg.ChatAgents, cfg.chatSteps(), want)
	}
	if cfg.Policy != b.path("rules.json") {
		t.Errorf("the rules are %q", cfg.Policy)
	}
	was := b.read("gate.json")
	gate()
	if now := b.read("gate.json"); now != was {
		t.Errorf("one more run changes the settings:\n%s\n%s", was, now)
	}

	// Свои помощники остаются, а с ними и число шагов, которое теперь ничьё.
	b.planned("no_database+=pg-shop", "no_database+=jira")
	if cfg = gate(); !reflect.DeepEqual(cfg.ChatAgents, []llmgate.ChatAgent{mine}) || cfg.chatSteps() != 12 {
		t.Errorf("without a database: %+v and %d steps", cfg.ChatAgents, cfg.chatSteps())
	}
	b.file("gate.json", strings.Replace(b.read("gate.json"), `"own"`, `"office-agent"`, 1))
	gate()
	for k := range b.json("gate.json") {
		if k == "chat_agents" || k == "chat_steps" {
			t.Errorf("%s stays without a database", k)
		}
	}
}

// ⭐ Окружение чата: подключение на сервер с токеном службы, адресом из server.json,
// заголовками, по которым сервер ждёт решения и узнаёт ответ, данный заново, и видимое
// всем; модель названа шлюзу; кругов — сколько велено. Обычные разговоры при этом те же:
// без своих инструментов и в режиме legacy.
func TestInstallChatEnvironment(t *testing.T) {
	b := newChatBench(t)
	env := func() map[string]string {
		t.Helper()
		if out := b.must("env", "@open-webui.env", "@chat.json", "@server.json", "@token", "@session.key", "", "", "/etc/evidencestore/chat/ca/bundle.crt"); out != "https://gate.office.example\n" {
			t.Errorf("the chat's address is %q", out)
		}
		m := map[string]string{}
		for line := range strings.Lines(b.read("open-webui.env")) {
			if k, v, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "="); ok && !strings.HasPrefix(line, "#") {
				m[k] = v
			}
		}
		return m
	}
	b.planned(plainChat...)
	plain := env()
	if v, ok := plain["TOOL_SERVER_CONNECTIONS"]; ok {
		t.Errorf("a chat without databases has the connections %s", v)
	}

	b.planned("database+=pg-shop", "database+=jira", "agent_steps=12")
	got := env()
	if got["CHAT_RESPONSE_MAX_TOOL_CALL_ITERATIONS"] != "12" {
		t.Errorf("the chat goes round %s times, want 12", got["CHAT_RESPONSE_MAX_TOOL_CALL_ITERATIONS"])
	}
	type grant struct {
		Type string `json:"principal_type"`
		ID   string `json:"principal_id"`
		May  string `json:"permission"`
	}
	type connection struct {
		Type    string            `json:"type"`
		URL     string            `json:"url"`
		Auth    string            `json:"auth_type"`
		Key     string            `json:"key"`
		Headers map[string]string `json:"headers"`
		Info    struct{ ID, Name string }
		Config  struct {
			Enable bool    `json:"enable"`
			Grants []grant `json:"access_grants"`
		} `json:"config"`
	}
	var tools []connection
	if err := json.Unmarshal([]byte(got["TOOL_SERVER_CONNECTIONS"]), &tools); err != nil || len(tools) != 2 {
		t.Fatalf("TOOL_SERVER_CONNECTIONS: %v, %s", err, got["TOOL_SERVER_CONNECTIONS"])
	}
	for i, want := range []struct{ id, url string }{{"pg-shop", "https://gate.office.example:8444/mcp"}, {"jira", "https://gate.office.example:8446/mcp"}} {
		c := tools[i]
		if c.Type != "mcp" || c.URL != want.url || c.Auth != "bearer" || c.Key != strings.TrimSpace(b.read("token")) || c.Info.ID != want.id || !c.Config.Enable {
			t.Errorf("the connection %d: %+v, want %+v", i, c, want)
		}
		if !slices.Contains(c.Config.Grants, grant{"user", "*", "read"}) {
			t.Errorf("%s: people do not see the connection: %+v", want.id, c.Config.Grants)
		}
		if c.Headers["X-OpenWebUI-User-Message-Parent-Id"] != "{{USER_MESSAGE_PARENT_ID}}" || c.Headers["X-ES-Wait"] != "86400" {
			t.Errorf("%s: the headers %v", want.id, c.Headers)
		}
	}
	var configs map[string]struct {
		Headers map[string]string `json:"headers"`
	}
	if err := json.Unmarshal([]byte(got["OPENAI_API_CONFIGS"]), &configs); err != nil || configs["0"].Headers["X-OpenWebUI-Model-Id"] != "{{MODEL_ID}}" {
		t.Errorf("the gateway does not learn the model: %v, %s", err, got["OPENAI_API_CONFIGS"])
	}
	// Остальное — как у чата без баз.
	for _, k := range []string{"TOOL_SERVER_CONNECTIONS", "CHAT_RESPONSE_MAX_TOOL_CALL_ITERATIONS"} {
		delete(got, k)
		delete(plain, k)
	}
	if !maps.Equal(got, plain) {
		t.Errorf("a server of the chat changes other settings:\n%v\n%v", plain, got)
	}
	if !strings.Contains(got["DEFAULT_MODEL_METADATA"], `"builtin_tools":false`) || got["DEFAULT_MODEL_PARAMS"] != `{"function_calling":"legacy"}` {
		t.Errorf("ordinary conversations: %s, %s", got["DEFAULT_MODEL_METADATA"], got["DEFAULT_MODEL_PARAMS"])
	}
}

// Доступ службы чата в списке сотрудников: базы чата добавлены, снятая ушла, вписанное
// руками осталось; нечего менять — код 3. Кому базы открыты и кого чат назвать не может,
// сказано по именам, а служба и агент сотрудника — не люди чата.
func TestInstallChatAccess(t *testing.T) {
	b := newChatBench(t)
	b.planned(append(slices.Clone(plainChat), "database+=pg-shop", "database+=jira")...)
	for _, c := range []struct {
		name, access, before, want string
		code                       int
	}{
		{"a new service", `[]`, `{}`, "llm,pg-shop,jira", 0},
		{"the databases join", `["llm"]`, `{}`, "llm,pg-shop,jira", 0},
		{"one goes, a word written by hand stays", `["llm", "erp", "crm", "pg-shop"]`, `{"databases": ["erp", "pg-shop"]}`, "llm,crm,pg-shop,jira", 0},
		{"nothing to change", `["pg-shop", "llm", "jira"]`, `{"databases": ["pg-shop"]}`, "pg-shop,llm,jira", 3},
	} {
		b.file("users.json", `{"users": [{"name": "ivanov", "access": ["view"]}, {"name": "webui", "vouches": "X-OpenWebUI-User-Email", "access": `+c.access+`}]}`)
		b.file("before.json", c.before)
		out, errs, code := b.run("service-access", "@users.json", "webui", "@chat.json", "@before.json")
		if strings.TrimSpace(out) != c.want || code != c.code {
			t.Errorf("%s: %q, exit %d, %s; want %q and %d", c.name, out, code, errs, c.want, c.code)
		}
	}

	b.file("users.json", `{"users": [
 {"name": "ivanov", "email": "ivanov@office.example", "access": ["llm", "pg-shop"]},
 {"name": "petrov", "access": ["pg-shop", "jira"]},
 {"name": "sidorov", "email": "sidorov@office.example", "access": ["llm"]},
 {"name": "ivanov-agent", "owner": "ivanov", "email": "agent@office.example", "access": ["pg-shop"]},
 {"name": "webui", "vouches": "X-OpenWebUI-User-Email", "access": ["llm", "pg-shop"]}]}`)
	want := "Who may use them:  ivanov (pg-shop)\nNo email yet:      petrov (pg-shop, jira): the chat names people by email, so it cannot name them: esgate users set -name petrov -email …\n"
	if out := b.must("agent-people", "@users.json", "@chat.json", "@server.json"); out != want {
		t.Errorf("the people of the databases:\n%s\nwant\n%s", out, want)
	}
	b.file("users.json", `{"users": []}`)
	if out := b.must("agent-people", "@users.json", "@chat.json", "@server.json"); !strings.Contains(out, "nobody yet") || !strings.Contains(out, "esgate users access -name ivanov -access llm,pg-shop,jira") {
		t.Errorf("a list without people: %s", out)
	}
}

// ⭐ На какой модели работает помощник: на названной, иначе на той, с которой начинается
// разговор, иначе на единственной, что умеет говорить; выбрать не из чего — вопрос
// администратору, а не догадка. И каким маршрутом её спрашивать: облаком — только ту,
// что в облаке.
func TestInstallChatAssistantModel(t *testing.T) {
	b := newChatBench(t)
	ids := []string{"bge-m3:latest", "qwen3:8b"}
	local := httptest.NewServer(b.guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			http.NotFound(w, r)
			return
		}
		var data []map[string]string
		for _, id := range ids {
			data = append(data, map[string]string{"id": id})
		}
		json.NewEncoder(w).Encode(map[string]any{"data": data})
	})))
	defer local.Close()
	people := []string{"admin=admin@office.example", "local_model=" + local.URL}
	cloud := []string{"cloud=https://api.openai.com/v1", "private_model=qwen3:8b"}
	for _, c := range []struct {
		name  string
		pairs []string
		more  string // ещё одна модель у локальной
		want  string
		fail  string
		route string
	}{
		{"no database", nil, "", "", "", ""},
		{"the only one that talks", []string{"database+=jira", "embeddings=bge-m3"}, "", "qwen3:8b", "", "local"},
		{"two of them", []string{"database+=jira", "embeddings=bge-m3"}, "llama4:8b", "", "--agent-model ID: the model the assistant with the databases works on", ""},
		{"the one of a new conversation", []string{"database+=jira", "models+=llama4:8b", "models+=qwen3:8b"}, "llama4:8b", "llama4:8b", "", "local"},
		{"the one named", []string{"database+=jira", "models+=llama4:8b", "models+=qwen3:8b", "agent_model=qwen3:8b"}, "llama4:8b", "qwen3:8b", "", "local"},
		{"one the chat does not show", []string{"database+=jira", "models+=qwen3:8b", "agent_model=llama4:8b"}, "llama4:8b", "", "--agent-model llama4:8b: not a model the chat shows; it shows qwen3:8b", ""},
		{"one of the cloud", append(slices.Clone(cloud), "database+=jira", "cloud_models+=gpt-5", "agent_model=gpt-5"), "", "gpt-5", "", "cloud"},
		{"the office's own beside the cloud", append(slices.Clone(cloud), "database+=jira", "cloud_models+=gpt-5", "agent_model=qwen3:8b"), "", "qwen3:8b", "", "local"},
		{"a cloud whose models are not named", append(slices.Clone(cloud), "database+=jira", "agent_model=gpt-5"), "", "gpt-5", "", "cloud"},
		{"the same, the office's own", append(slices.Clone(cloud), "database+=jira", "agent_model=qwen3:8b"), "", "qwen3:8b", "", "local"},
	} {
		os.Remove(b.path("chat.json"))
		ids = []string{"bge-m3:latest", "qwen3:8b"}
		if c.more != "" {
			ids = append(ids, c.more)
		}
		b.planned(append(slices.Clone(people), c.pairs...)...)
		_, errs, code := b.run("models-check", "@chat.json", "")
		if c.fail != "" {
			if code == 0 || !strings.Contains(errs, c.fail) {
				t.Errorf("%s: exit %d, %s, want %q", c.name, code, errs, c.fail)
			}
			continue
		}
		if code != 0 {
			t.Errorf("%s: exit %d, %s", c.name, code, errs)
			continue
		}
		got, _ := b.json("chat.json")["agent_model"].(string)
		if got != c.want {
			t.Errorf("%s: the assistant works on %q, want %q", c.name, got, c.want)
		}
		if c.route != "" {
			if route := strings.TrimSpace(b.must("agent-route", "@chat.json", "", got)); route != c.route {
				t.Errorf("%s: %s is asked by the route %q, want %q", c.name, got, route, c.route)
			}
		}
	}
}

// fakeChat — чат для программы установщика: то, что Open WebUI 0.14 отвечает на его
// запросы о модели. Вход проверяется, как его проверяет чат: подпись ключом сеансов.
type fakeChat struct {
	t      *testing.T
	models map[string]map[string]any
	writes []string
	broken bool // чат другой версии: на вопрос о модели отвечает ошибкой
	hidden bool // модель сохранена, а в списке её нет
}

func (f *fakeChat) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if err := sessionOf(token, "the key of sessions", "id-first"); err != nil {
		f.t.Errorf("%s: %v", r.URL.Path, err)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	body := func() map[string]any {
		var v map[string]any
		if err := json.NewDecoder(r.Body).Decode(&v); err != nil {
			f.t.Errorf("%s: %v", r.URL.Path, err)
		}
		f.writes = append(f.writes, r.URL.Path)
		return v
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /api/v1/models/model":
		if f.broken {
			http.Error(w, `{"detail":"no such endpoint"}`, http.StatusInternalServerError)
			return
		}
		if m := f.models[r.URL.Query().Get("id")]; m != nil {
			json.NewEncoder(w).Encode(m)
			return
		}
		http.Error(w, `{"detail":"We could not find what you're looking for :/"}`, http.StatusNotFound)
	case "POST /api/v1/models/create", "POST /api/v1/models/model/update":
		m := body()
		id, _ := m["id"].(string)
		if (f.models[id] == nil) != strings.HasSuffix(r.URL.Path, "/create") {
			f.t.Errorf("%s for %q, which the chat has: %v", r.URL.Path, id, f.models[id] != nil)
		}
		f.models[id] = m
		json.NewEncoder(w).Encode(m)
	case "GET /api/models":
		data := []map[string]any{{"id": "qwen3:8b"}}
		for id, m := range f.models {
			if m["is_active"] == true && !f.hidden {
				data = append(data, map[string]any{"id": id})
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"data": data})
	default:
		f.t.Errorf("%s %s: the installer asks what the chat does not have", r.Method, r.URL)
	}
}

// sessionOf — вход token: подпись ключом key, человек id, не дольше пяти минут.
func sessionOf(token, key, id string) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return fmt.Errorf("a session of %d parts", len(parts))
	}
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(parts[0] + "." + parts[1]))
	if sign, err := base64.RawURLEncoding.DecodeString(parts[2]); err != nil || !hmac.Equal(sign, mac.Sum(nil)) {
		return fmt.Errorf("the session is not signed with the chat's key (%v)", err)
	}
	var head struct{ Alg string }
	var v struct {
		ID, Typ, JTI string
		Stamp        string `json:"session_stamp"`
		Iat, Exp     int64
	}
	for i, to := range []any{&head, &v} {
		raw, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err == nil {
			err = json.Unmarshal(raw, to)
		}
		if err != nil {
			return err
		}
	}
	if left := time.Until(time.Unix(v.Exp, 0)); head.Alg != "HS256" || v.ID != id || v.Typ != "session" || v.Stamp != "stamp-"+id || v.JTI == "" || left <= 0 || left > 5*time.Minute {
		return fmt.Errorf("the session %+v %+v", head, v)
	}
	return nil
}

// chatDB — база чата с людьми rows: номер, роль, когда заведён.
func (b *chatBench) chatDB(rows ...string) string {
	b.t.Helper()
	os.Remove(b.path("webui.db"))
	_, errs, code := b.python(append([]string{"-I", "-c", `
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute("CREATE TABLE user (id TEXT, role TEXT, created_at INTEGER)")
c.execute("CREATE TABLE auth (id TEXT, session_stamp TEXT)")
for row in sys.argv[2:]:
    id, role, at = row.split()
    c.execute("INSERT INTO user VALUES (?, ?, ?)", (id, role, int(at)))
    c.execute("INSERT INTO auth VALUES (?, ?)", (id, "stamp-" + id))
c.commit()`, b.path("webui.db")}, rows...)...)
	if code != 0 {
		b.t.Fatal(errs)
	}
	return b.path("webui.db")
}

// ⭐ Помощник в чате: заведён с режимом Native, базами чата и текстом документов, без
// собственных инструментов чата, виден всем. Второй запуск ничего не пишет. Что
// поправил администратор чата — слова, имя, модель, свой инструмент — остаётся, --force
// возвращает слова установщика; базы добавляются и снимаются; без баз помощник
// выключен, а не удалён. Чат ответил не то — установка идёт дальше, и прежняя запись о
// помощнике цела.
func TestInstallChatAssistant(t *testing.T) {
	b := newChatBench(t)
	chat := &fakeChat{t: t, models: map[string]map[string]any{}}
	srv := httptest.NewTLSServer(b.guard(chat))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	b.chatDB("id-user user 1", "id-second admin 9", "id-first admin 5")
	run := func(given, force string) (string, int) {
		t.Helper()
		out, errs, code := b.run("assistant", u.Port(), "@chat.json", "@server.json", "@webui.db", "@session.key", "@chat.json", given, force)
		return out + errs, code
	}
	made := func(what string) (m, meta, params map[string]any) {
		t.Helper()
		if m = chat.models["office-agent"]; m == nil {
			t.Fatalf("%s: the chat has no assistant", what)
		}
		return m, m["meta"].(map[string]any), m["params"].(map[string]any)
	}

	// Без баз помощника нет, и чат ни о чём не спрошен.
	b.planned(plainChat...)
	if out, code := run("0", "0"); code != 0 || out != "" || len(chat.writes) != 0 {
		t.Fatalf("a chat without databases: exit %d, %s, %v", code, out, chat.writes)
	}

	b.planned("database+=pg-shop", "database+=jira", "agent_model=qwen3:8b")
	out, code := run("0", "0")
	if code != 0 || !strings.Contains(out, `"Assistant with the databases" (office-agent): qwen3:8b with pg-shop, jira`) {
		t.Fatalf("the assistant is not made: exit %d, %s", code, out)
	}
	m, meta, params := made("the first run")
	if m["base_model_id"] != "qwen3:8b" || m["is_active"] != true || params["function_calling"] != "native" || !strings.Contains(fmt.Sprint(params["system"]), "Take data only from the answers of the tools") {
		t.Errorf("the assistant: %v", m)
	}
	if !reflect.DeepEqual(meta["toolIds"], []any{"server:mcp:pg-shop", "server:mcp:jira"}) {
		t.Errorf("its tools: %v", meta["toolIds"])
	}
	if c := meta["capabilities"].(map[string]any); c["builtin_tools"] != false || c["file_context"] != true {
		t.Errorf("its features: %v", c)
	}
	if g := fmt.Sprint(m["access_grants"]); !strings.Contains(g, "principal_id:*") || !strings.Contains(g, "permission:read") {
		t.Errorf("who sees it: %v", g)
	}
	if out, code = run("0", "0"); code != 0 || !strings.Contains(out, ", as before") || len(chat.writes) != 1 {
		t.Errorf("one more run: exit %d, %s, %v", code, out, chat.writes)
	}

	// Администратор чата поправил своё, а установщика попросили о другом.
	params["system"], m["name"], m["base_model_id"] = "The words of the administrator", "Our assistant", "llama4:8b"
	meta["toolIds"], params["temperature"] = append(meta["toolIds"].([]any), "their-own-tool"), 0.2
	b.planned("no_database+=pg-shop")
	if out, code = run("0", "0"); code != 0 || !strings.Contains(out, "its system prompt, name, model: set in the chat, and stays") {
		t.Errorf("what the administrator changed: exit %d, %s", code, out)
	}
	m, meta, params = made("after the administrator")
	if params["system"] != "The words of the administrator" || params["temperature"] != 0.2 || m["name"] != "Our assistant" || m["base_model_id"] != "llama4:8b" || meta["description"] != "Finds and changes records in the company's systems under your name" {
		t.Errorf("the administrator's own is lost: %v", m)
	}
	if !reflect.DeepEqual(meta["toolIds"], []any{"their-own-tool", "server:mcp:jira"}) {
		t.Errorf("the tools without pg-shop: %v", meta["toolIds"])
	}

	// Названная сейчас модель главнее правленной, слова — только по --force.
	if _, code = run("1", "0"); code != 0 || chat.models["office-agent"]["base_model_id"] != "qwen3:8b" || chat.models["office-agent"]["name"] != "Our assistant" {
		t.Errorf("--agent-model: exit %d, %v", code, chat.models["office-agent"])
	}
	if _, code = run("0", "1"); code != 0 {
		t.Fatalf("--force: exit %d", code)
	}
	if m, _, params = made("--force"); m["name"] != "Assistant with the databases" || !strings.HasPrefix(fmt.Sprint(params["system"]), "You are the assistant") || params["temperature"] != 0.2 {
		t.Errorf("--force: %v", m)
	}

	// Чат другой версии: слова об этом, код 1, а записанное о помощнике — прежнее.
	was := b.read("chat.json")
	chat.broken = true
	if out, code = run("0", "0"); code != 1 || !strings.Contains(out, "500") || b.read("chat.json") != was {
		t.Errorf("a chat that does not answer: exit %d, %s", code, out)
	}
	chat.broken, chat.hidden = false, true
	if out, code = run("0", "0"); code != 1 || !strings.Contains(out, "it is saved, and the chat does not list it") || b.read("chat.json") != was {
		t.Errorf("a chat that does not list it: exit %d, %s", code, out)
	}
	chat.hidden = false

	// Последняя база ушла: помощник выключен, его слова целы, вернётся база — включён.
	b.planned("no_database+=jira")
	if out, code = run("0", "0"); code != 0 || !strings.Contains(out, "is switched off") {
		t.Errorf("no database left: exit %d, %s", code, out)
	}
	m, meta, params = made("no database left")
	if m["is_active"] != false || !reflect.DeepEqual(meta["toolIds"], []any{"their-own-tool"}) || params["system"] == "" {
		t.Errorf("no database left: %v", m)
	}
	b.planned("database+=pg-shop")
	if out, code = run("0", "0"); code != 0 || chat.models["office-agent"]["is_active"] != true {
		t.Errorf("a database again: exit %d, %s, %v", code, out, chat.models["office-agent"])
	}

	// В базе чата нет администратора — войти некому.
	b.chatDB("id-user user 1")
	if out, code = run("0", "0"); code != 1 || !strings.Contains(out, "no administrator yet") {
		t.Errorf("a chat without an administrator: exit %d, %s", code, out)
	}
}

// Есть ли в чате люди: до них пароль первого администратора ещё может понадобиться
// (P-1161). База, которую не прочесть, — с людьми: пароля, которого чат не заведёт,
// показывать нельзя.
func TestInstallChatHasPeople(t *testing.T) {
	b := newChatBench(t)
	has := func(what string, want bool) {
		t.Helper()
		if _, errs, code := b.run("has-people", "@webui.db"); (code == 0) != want {
			t.Errorf("%s: exit %d, %s, want people: %v", what, code, errs, want)
		}
	}
	has("no database", false)
	b.chatDB()
	has("a database without people", false)
	b.chatDB("id-user user 1")
	has("one person", true)
	b.file("webui.db", strings.Repeat("not a database ", 100))
	has("a database that cannot be read", true)
	os.Remove(b.path("webui.db"))
	if _, errs, code := b.python("-I", "-c", "import sqlite3, sys; sqlite3.connect(sys.argv[1]).execute('CREATE TABLE config (id INTEGER)')", b.path("webui.db")); code != 0 {
		t.Fatal(errs)
	}
	has("a start cut off before the table of people", false)
}

// ⭐ Доходит ли чат до своих серверов. Токен верен, когда сервер отказывает словами «не
// назвал человека» (их пишет internal/users); прежний сервер, который пускает чат под
// его же именем, чужой токен и молчание — недошедшие, и названы они по одному.
func TestInstallChatReachesItsServers(t *testing.T) {
	b := newChatBench(t)
	answer, status := "", 0
	var got http.Header
	srv := httptest.NewTLSServer(b.guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		if r.URL.Path != "/mcp" || r.Method != http.MethodPost {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		http.Error(w, answer, status)
	})))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	b.file("bundle.crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
	b.file("server.json", `{"gateway": "https://127.0.0.1:8443", "names": ["gate.office.example"], "servers": {"pg-shop": `+u.Port()+`}}`)
	b.planned(append(slices.Clone(plainChat), "database+=pg-shop")...)

	unnamed := (&users.VouchError{Kind: users.ErrNotNamed, Service: "pg-shop", Via: "webui", Header: "X-OpenWebUI-User-Email"}).Error()
	stranger := (&users.VouchError{Kind: users.ErrNoAccess, Service: "pg-shop", Via: "webui"}).Error()
	for _, c := range []struct {
		name   string
		status int
		answer string
		says   string
		failed bool
	}{
		{"the server knows the chat", 403, unnamed, "the server answers and knows the chat", false},
		{"no access to the server", 403, stranger, "does NOT take the chat's token: 403 " + stranger, true},
		{"a foreign token", 401, "unauthorized", "does NOT take the chat's token: 401 unauthorized", true},
		{"a server of an earlier version", 200, `{"jsonrpc":"2.0","id":1,"result":{}}`, "it is older than this script", true},
	} {
		answer, status = c.answer, c.status
		out, errs, code := b.run("reach", "@server.json", "@chat.json", "@token", "@bundle.crt")
		if code != 0 || !strings.Contains(out, c.says) || (strings.TrimSpace(errs) == "pg-shop") != c.failed {
			t.Errorf("%s: exit %d, %q, %q", c.name, code, out, errs)
		}
		if got.Get("Authorization") != "Bearer "+strings.TrimSpace(b.read("token")) || got.Get("X-OpenWebUI-User-Email") != "" {
			t.Errorf("%s: the headers %v", c.name, got)
		}
	}
	// Чужой сертификат: чат такому серверу не поверит, и установщик тоже.
	answer, status, got = unnamed, 403, nil
	if out, errs, _ := b.run("reach", "@server.json", "@chat.json", "@token", "@no-bundle.crt"); !strings.Contains(out, "NO answer") || !strings.Contains(out, "certificate") || strings.TrimSpace(errs) != "pg-shop" || got != nil {
		t.Errorf("a certificate nobody vouches for: %q, %q, %v", out, errs, got)
	}
	srv.Close()
	if out, errs, _ := b.run("reach", "@server.json", "@chat.json", "@token", "@bundle.crt"); !strings.Contains(out, "NO answer from https://127.0.0.1:"+u.Port()+"/mcp") || strings.TrimSpace(errs) != "pg-shop" {
		t.Errorf("a server that is down: %q, %q", out, errs)
	}
}

// Чего установщик не смог сам, то он говорит шагами с теми же именами, какие потом ждёт
// шлюз; слова помощнику есть на обоих языках и коротки: у малой модели окно 4096
// токенов, а рядом с ними ещё описания инструментов и сам вопрос.
func TestInstallChatByHand(t *testing.T) {
	b := newChatBench(t)
	for _, c := range []struct{ language, name, words string }{
		{"en", "Assistant with the databases", "You are the assistant"},
		{"ru", "Помощник с базами", "Ты помощник сотрудника"},
	} {
		b.planned(append(slices.Clone(plainChat), "database+=pg-shop", "agent_model=qwen3:8b", "language="+c.language)...)
		out := b.must("by-hand", "@chat.json", "@server.json", "https://chat.office.example", "/etc/evidencestore/chat/assistant.txt")
		for _, want := range []string{"https://chat.office.example/workspace/models/create", "Model Name: " + c.name + ". Model ID: office-agent,", "Base Model (From): qwen3:8b",
			"/etc/evidencestore/chat/assistant.txt", "Function Calling: Native", "Tools: pg-shop\n", "Preload files on, Builtin Tools off", "Public"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: the steps by hand do not say %q:\n%s", c.language, want, out)
			}
		}
		b.must("agent-words", "@chat.json", "@words.txt")
		words := b.read("words.txt")
		if !strings.HasPrefix(words, c.words) || len([]rune(words)) > 1500 {
			t.Errorf("%s: the words are %d characters long and begin with %.40q", c.language, len([]rune(words)), words)
		}
		if got := strings.TrimSpace(b.must("assistant-name", "@chat.json")); got != c.name {
			t.Errorf("%s: the assistant is called %q", c.language, got)
		}
	}
}
