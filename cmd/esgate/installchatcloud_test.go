package main

// Чат офиса без своей модели (DECISIONS, п. 163): что установщик пишет шлюзу, в правила и
// чату, когда из моделей есть только облако.

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/llmgate"
	"github.com/Nikolay1994Kaz/evidencestore/internal/policy"
)

// cloudChat — чат, у которого есть только облако.
var cloudChat = []string{"admin=admin@office.example", "cloud=https://api.openai.com/v1/", "cloud_models+=gpt-5.2", "cloud_models+=gpt-5.2-mini"}

// gateOf — настройки шлюза и правила, которые установщик пишет по chat.json: их читает сам
// шлюз.
func (b *chatBench) gateOf() (*Config, []policy.Numbered) {
	b.t.Helper()
	b.must("gate", "@gate.json", "@chat.json", b.path("rules.json"), "", "@before.json", "@others.json", "@server.json")
	cfg, err := loadConfig(b.path("gate.json"))
	if err != nil {
		b.t.Fatalf("the gateway does not take what the installer wrote: %v\n%s", err, b.read("gate.json"))
	}
	b.must("rules", "@rules.json", "@chat.json", "@gate.json")
	rs, err := policy.Parse([]byte(b.read("rules.json")), "llm", policy.LLM)
	if err == nil {
		err = llmgate.RulesCheck(cfg.routes)(rs)
	}
	if err != nil {
		b.t.Fatalf("the gateway does not take the rules: %v\n%s", err, b.read("rules.json"))
	}
	return cfg, rs.Own()
}

func routeAt(cfg *Config, path string) *llmgate.Route {
	for i := range cfg.routes {
		if cfg.routes[i].Path == path {
			return &cfg.routes[i]
		}
	}
	return nil
}

// ⭐ Своей модели нет: маршрут в облако ставит метки, открыт он всем, кого чат называет, с
// пределом, а чат знает одни модели облака, не просит у них заголовков разговора и не
// берёт картинок.
func TestInstallChatWithoutAnOwnModel(t *testing.T) {
	b := newChatBench(t)
	b.file("gate.json", `{"listen": "127.0.0.1:0", "receipts": "/var/lib/esgate/r.jsonl", "key": "/etc/esgate/k", "users_file": "users.json"}`)
	b.file("rules.json", "")
	b.file("cloud.key", "sk-cloud\n")
	b.planned(append(slices.Clone(cloudChat), "terms+=Ромашка", "language=ru")...)
	cfg, rules := b.gateOf()
	cloud := routeAt(cfg, "/cloud")
	if cloud == nil || !cloud.Labels || cloud.Private != nil || cloud.WhenDown != "" || cloud.Upstream.String() != "https://api.openai.com/v1" || routeAt(cfg, "/local") != nil {
		t.Errorf("the routes: %s", b.read("gate.json"))
	}
	if !cfg.ChatNote || cfg.ChatLanguage != "ru" || cfg.private == nil || !slices.Equal(cfg.private.Terms, []string{"Ромашка"}) || len(cfg.private.Finds) != 0 {
		t.Errorf("the gateway's settings: %s", b.read("gate.json"))
	}
	if r := rules[0]; r.Route != "/cloud" || r.Who != "*" || r.PerDay != 50 || r.Private != policy.PrivateLabels || len(rules) != len(cfg.routes) {
		t.Errorf("the rules: %s", b.read("rules.json"))
	}
	env := b.env("https://gate.office.example")
	var configs map[string]struct {
		Models []string `json:"model_ids"`
	}
	if err := json.Unmarshal([]byte(env["OPENAI_API_CONFIGS"]), &configs); err != nil || len(configs) != 1 || !slices.Equal(configs["0"].Models, []string{"gpt-5.2", "gpt-5.2-mini"}) {
		t.Errorf("the chat's connections: %v %s", err, env["OPENAI_API_CONFIGS"])
	}
	for k, want := range map[string]string{
		"OPENAI_API_BASE_URLS": "https://gate.office.example:8443/cloud", "OPENAI_API_KEYS": "sk-cloud", "DEFAULT_MODELS": "gpt-5.2",
		"ENABLE_TITLE_GENERATION": "False", "ENABLE_TAGS_GENERATION": "False", "ENABLE_FOLLOW_UP_GENERATION": "False",
		"DEFAULT_MODEL_METADATA": `{"capabilities":{"builtin_tools":false,"file_context":true,"usage":true,"vision":false}}`, "DEFAULT_MODEL_PARAMS": `{"function_calling":"legacy"}`,
	} {
		if env[k] != want {
			t.Errorf("%s=%s, want %s", k, env[k], want)
		}
	}
	for _, m := range []string{"gpt-5.2", "gpt-6"} { // другой модели, кроме облака, здесь нет и спросить её не у кого
		if got := strings.TrimSpace(b.must("agent-route", "@chat.json", "", m)); got != "cloud" {
			t.Errorf("%s is asked by the route %q", m, got)
		}
	}
	// Помощник с базами — на той же модели, с какой начинается разговор.
	b.planned("database+=pg-shop")
	b.must("models-check", "@chat.json", "")
	if got := b.json("chat.json")["agent_model"]; got != "gpt-5.2" {
		t.Errorf("the assistant works on %v", got)
	}
	// Второй запуск ничего не меняет.
	was := b.read("gate.json") + b.read("rules.json")
	b.planned()
	if b.gateOf(); b.read("gate.json")+b.read("rules.json") == was {
		t.Errorf("the assistant's database is not in the gateway's settings")
	}
	was = b.read("gate.json") + b.read("rules.json")
	b.planned()
	if b.gateOf(); b.read("gate.json")+b.read("rules.json") != was {
		t.Errorf("one more run changes the settings:\n%s\n%s", was, b.read("gate.json"))
	}
}

// ⭐ --cloud-tokens (п. 173): предел в правиле рядом с пределом вопросов, со своей моделью и без неё;
// следующий запуск его помнит, ноль снимает. Правила, написанные руками, сверяются и с ним.
func TestInstallChatTokens(t *testing.T) {
	for name, plan := range map[string][]string{
		"the cloud alone":   cloudChat,
		"beside an own one": append([]string{"cloud=https://api.openai.com/v1", "cloud_models+=gpt-5.2", "private_model=qwen3:8b", "cloud_group=Staff"}, plainChat...),
	} {
		b := newChatBench(t)
		b.file("gate.json", `{"listen": "127.0.0.1:0", "receipts": "/var/lib/esgate/r.jsonl", "key": "/etc/esgate/k", "users_file": "users.json"}`)
		b.file("rules.json", "")
		b.file("cloud.key", "sk-cloud\n")
		for _, c := range []struct {
			pairs []string
			want  int64
		}{{plan, 0}, {[]string{"cloud_tokens=300000"}, 300000}, {nil, 300000}, {[]string{"cloud_limit=7"}, 300000}, {[]string{"cloud_tokens=0"}, 0}, {nil, 0}} {
			b.planned(c.pairs...)
			_, rules := b.gateOf()
			if r := rules[0]; r.Route != "/cloud" || r.TokensPerDay != c.want || r.PerDay == 0 {
				t.Errorf("%s, %q: %s", name, c.pairs, b.read("rules.json"))
			}
		}
		for pair, want := range map[string]string{"cloud_tokens=500": "--cloud-tokens 500: a number from 1000 to 10000000000", "cloud_tokens=many": "--cloud-tokens many", "cloud_tokens=10000000001": "--cloud-tokens"} {
			if errs, code := b.plan(pair); code == 0 || !strings.Contains(errs, want) {
				t.Errorf("%s: exit %d, %s", pair, code, errs)
			}
		}
	}
	b := newChatBench(t)
	if errs, code := b.plan(append([]string{"cloud_tokens=300000"}, plainChat...)...); code == 0 || !strings.Contains(errs, "--cloud-limit and --cloud-tokens go with --cloud") {
		t.Errorf("without a cloud: exit %d, %s", code, errs)
	}
}

// Картинки пускает в облако только --cloud-pictures; виды находок, названные в настройках
// шлюза руками, остаются. Сами виды — те же, что у шлюза по умолчанию.
func TestInstallChatCloudPictures(t *testing.T) {
	b := newChatBench(t)
	b.file("gate.json", `{"listen": "127.0.0.1:0", "receipts": "/var/lib/esgate/r.jsonl", "key": "/etc/esgate/k", "users_file": "users.json"}`)
	b.file("rules.json", "")
	b.file("cloud.key", "sk-cloud\n")
	finds := func(want []string, vision bool, pairs ...string) {
		t.Helper()
		b.planned(pairs...)
		cfg, _ := b.gateOf()
		var got []string
		if cfg.private != nil {
			got = cfg.private.Finds
		}
		if !slices.Equal(got, want) {
			t.Errorf("%q: the gateway looks for %v, want %v", pairs, got, want)
		}
		if env := b.env("https://gate.office.example"); strings.Contains(env["DEFAULT_MODEL_METADATA"], `"vision":false`) == vision {
			t.Errorf("%q: the chat's models: %s", pairs, env["DEFAULT_MODEL_METADATA"])
		}
	}
	finds(nil, false, cloudChat...)
	finds(llmgate.DefaultFinds, true, "cloud_pictures=1")
	finds(llmgate.DefaultFinds, true)
	finds(nil, false, "cloud_pictures=0")
	own := strings.Replace(b.read("gate.json"), `"routes"`, `"private": {"finds": ["iin", "attachment"]}, "routes"`, 1)
	b.file("gate.json", own)
	finds([]string{"iin", "attachment"}, true, "cloud_pictures=1")
	finds([]string{"iin", "attachment"}, false, "cloud_pictures=0")
}

// ⭐ Своя модель появилась — личное идёт к ней, меток больше нет; не стало её — чат живёт
// дальше с одним облаком.
func TestInstallChatOwnModelComesAndGoes(t *testing.T) {
	b := newChatBench(t)
	b.file("gate.json", `{"listen": "127.0.0.1:0", "receipts": "/var/lib/esgate/r.jsonl", "key": "/etc/esgate/k", "users_file": "users.json"}`)
	b.file("rules.json", "")
	b.file("cloud.key", "sk-cloud\n")
	b.planned(append(slices.Clone(cloudChat), "cloud_pictures=1")...)
	b.gateOf()

	b.planned("local_model=http://127.0.0.1:11434", "private_model=qwen3:8b", "models+=qwen3:8b")
	cfg, rules := b.gateOf()
	cloud := routeAt(cfg, "/cloud")
	if cloud.Labels || cloud.Private == nil || cloud.PrivateModel != "qwen3:8b" || cloud.WhenDown != llmgate.WhenDownLocal || routeAt(cfg, "/local") == nil || cfg.private != nil && cfg.private.Finds != nil {
		t.Errorf("with an own model: %s", b.read("gate.json"))
	}
	if rules[0].Who != "*" || rules[0].Private != policy.PrivateLocal || rules[1].Route != "/local" {
		t.Errorf("with an own model: %s", b.read("rules.json"))
	}
	env := b.env("https://gate.office.example")
	if env["OPENAI_API_BASE_URLS"] != "https://gate.office.example:8443/local;https://gate.office.example:8443/cloud" || env["OPENAI_API_KEYS"] != "none;sk-cloud" || env["DEFAULT_MODELS"] != "qwen3:8b" ||
		env["ENABLE_TITLE_GENERATION"] != "" || strings.Contains(env["DEFAULT_MODEL_METADATA"], "vision") {
		t.Errorf("the chat with an own model: %v", env)
	}

	b.planned("cloud_group=Staff", "default_model=qwen3:8b", "agent_model=qwen3:8b")
	b.gateOf()
	was := []string{b.read("gate.json"), b.read("rules.json")}
	b.planned("no_local_model=1")
	cfg, rules = b.gateOf()
	if cloud = routeAt(cfg, "/cloud"); !cloud.Labels || cloud.Private != nil || routeAt(cfg, "/local") != nil {
		t.Errorf("without the own model again: %s", b.read("gate.json"))
	}
	if rules[0].Who != "cloud" || rules[0].Private != policy.PrivateLabels || !strings.Contains(b.read("rules.json"), `"Staff"`) {
		t.Errorf("the group stays: %s", b.read("rules.json"))
	}
	left := b.json("chat.json")
	for _, k := range []string{"local_model", "private_model", "models", "when_down", "default_model", "agent_model", "no_local_model"} {
		if v, ok := left[k]; ok {
			t.Errorf("%s stays in chat.json: %v", k, v)
		}
	}
	if env = b.env("https://gate.office.example"); env["DEFAULT_MODELS"] != "gpt-5.2" {
		t.Errorf("a new conversation starts with %q", env["DEFAULT_MODELS"])
	}
	// Группа снята: облако — всем.
	b.planned("cloud_group=")
	if _, rules = b.gateOf(); rules[0].Who != "*" || reflect.DeepEqual(b.json("rules.json")["groups"], []any{}) == false {
		t.Errorf("without a group: %s", b.read("rules.json"))
	}
	if out, errs, code := b.run("cloud-rule", "@rules.json", "@chat.json"); code != 0 {
		t.Errorf("the rule for everybody is not the plan's: exit %d %s%s", code, out, errs)
	}
	// Помощник и новый разговор на модели облака: уход своей модели их не касается.
	b.planned("local_model=http://127.0.0.1:11434", "private_model=qwen3:8b", "models+=qwen3:8b", "agent_model=gpt-5.2", "default_model=gpt-5.2")
	b.planned("no_local_model=1")
	if left = b.json("chat.json"); left["agent_model"] != "gpt-5.2" || left["default_model"] != "gpt-5.2" {
		t.Errorf("the models of the cloud: %v", left)
	}
	// Своя модель вернулась — шлюз и правила те же, буква в букву.
	b.gateOf()
	b.planned("local_model=http://127.0.0.1:11434", "private_model=qwen3:8b", "models+=qwen3:8b", "cloud_group=Staff")
	b.gateOf()
	if now := []string{b.read("gate.json"), b.read("rules.json")}; !slices.Equal(now, was) {
		t.Errorf("the own model is back:\n%s\nwant\n%s", now, was)
	}
}

// Чего без своей модели не бывает, и чего без облака.
func TestInstallChatCloudAloneRefusals(t *testing.T) {
	for _, c := range []struct {
		name  string
		pairs []string
		want  string
	}{
		{"neither a model nor a cloud", cloudChat[:1], "--local-model URL: the office's own model, such as http://127.0.0.1:11434 (Ollama). An office without one gives --cloud URL"},
		{"a model of the own one", append(slices.Clone(cloudChat), "models+=qwen3:8b"), "go with --local-model"},
		{"what is private to a model that is not there", append(slices.Clone(cloudChat), "private_model=qwen3:8b"), "go with --local-model"},
		{"a model that is not there answers for the cloud", append(slices.Clone(cloudChat), "when_down=1"), "go with --local-model"},
		{"pictures and an own model", append(slices.Clone(plainChat), "cloud=https://api.openai.com/v1", "cloud_pictures=1"), "--cloud-pictures and --no-cloud-pictures go with the cloud alone"},
		{"both at once", append(slices.Clone(plainChat), "no_local_model=1"), "--local-model and --no-local-model together"},
		{"the last model goes", []string{"admin=admin@office.example", "no_local_model=1"}, "An office without one gives --cloud URL"},
	} {
		b := newChatBench(t)
		if errs, code := b.plan(c.pairs...); code == 0 || !strings.Contains(errs, c.want) {
			t.Errorf("%s: exit %d, %s, want %q", c.name, code, errs, c.want)
		}
	}
	b := newChatBench(t)
	b.planned(cloudChat...)
	for pair, want := range map[string]string{"default_model=qwen3:8b": "--default-model qwen3:8b: not a model the chat shows; it shows gpt-5.2, gpt-5.2-mini", "agent_model=gpt-4": "--agent-model gpt-4: not a model the chat shows"} {
		b.must("plan", "@chat.json", "@plan.json", "@server.json", pair)
		if _, errs, code := b.run("models-check", "@plan.json", ""); code == 0 || !strings.Contains(errs, want) {
			t.Errorf("%s: exit %d, %s, want %q", pair, code, errs, want)
		}
	}
	// Моделей не назвали: помощнику не на чем работать.
	b = newChatBench(t)
	b.planned(cloudChat[0], cloudChat[1], "database+=pg-shop")
	if _, errs, code := b.run("models-check", "@chat.json", ""); code == 0 || !strings.Contains(errs, "--agent-model ID: the model of the cloud") {
		t.Errorf("an assistant without a model: exit %d, %s", code, errs)
	}
}
