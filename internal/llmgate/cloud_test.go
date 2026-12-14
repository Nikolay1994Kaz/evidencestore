package llmgate

import (
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// Повышение из локальной модели в облако через чат (DECISIONS п. 108):
// служебные запросы Open WebUI — к локальной модели и не в счёт предела,
// личное — к локальной модели и не отказ.

// askChat — запрос Open WebUI за человека email из группы «Сотрудники» в
// разговоре chat; task — класс служебного запроса (X-OpenWebUI-Task), "" —
// вопрос сотрудника.
func (rb *rulesBench) askChat(email, chat, task, route, body string) (int, string) {
	rb.t.Helper()
	h := asWebUI(rb.tk.webui, email, encStaff, idStaff)
	h["X-OpenWebUI-Chat-Id"] = chat
	if task != "" {
		h["X-OpenWebUI-Task"] = task
	}
	resp, raw := rb.post(route+"/chat/completions", body, h)
	return resp.StatusCode, string(raw)
}

// ⭐ На один вопрос Open WebUI шлёт ещё заголовок разговора, метки и
// продолжения (P-789). Облако получает только вопросы, служебные запросы —
// у локальной модели маршрута, без учётных данных клиента и заголовков
// Open WebUI, и в счёт предела не идут: при пределе 2 — два вопроса, а не
// половина одного. Вопрос сверх предела — отказ, а заголовок, посланный
// вместе с ним, — у локальной модели, не второй отказ.
func TestChatTasksGoToTheLocalModel(t *testing.T) {
	rb := newRulesBenchWebUI(t, groupsRules, webuiGroups)
	for _, task := range []string{"", "title_generation", "tags_generation", "follow_up_generation", ""} {
		if c, raw := rb.askChat("friend@office.kz", "chat-1", task, "/cloud", chatAsk); c != http.StatusOK || raw != chatAnswer {
			t.Fatalf("%q: %d %s", task, c, raw)
		}
	}
	if c, raw := rb.askChat("friend@office.kz", "chat-2", "", "/cloud", chatAsk); c != http.StatusForbidden || !strings.Contains(raw, "the 2 requests a day that rule 1 allows on /cloud") {
		t.Fatalf("the third question: %d %s", c, raw)
	}
	if c, raw := rb.askChat("friend@office.kz", "chat-2", "title_generation", "/cloud", chatAsk); c != http.StatusOK || raw != chatAnswer {
		t.Fatalf("the title of the refused question: %d %s", c, raw)
	}
	if rb.hits.Load() != 2 || rb.priv.Load() != 4 || rb.loc.Load() != 0 {
		t.Fatalf("cloud %d, local model of /cloud %d, /local %d; want 2, 4, 0", rb.hits.Load(), rb.priv.Load(), rb.loc.Load())
	}
	h := rb.privHeaders.Load()
	if h == nil || h.Get("Authorization") != "" || h.Get("X-OpenWebUI-Task") != "" || h.Get("X-OpenWebUI-User-Email") != "" || h.Get("x-es-token") != "" {
		t.Errorf("the local model got the client's key or the chat's headers: %v", h)
	}

	recs := rb.chain()
	reqs := requests(recs)
	if len(reqs) != 7 {
		t.Fatalf("%d request receipts", len(reqs))
	}
	type want struct {
		class string
		task  bool
		count int
		err   string
	}
	for i, w := range []want{
		{"", false, 1, ""},
		{"title_generation", true, 0, ""},
		{"tags_generation", true, 0, ""},
		{"follow_up_generation", true, 0, ""},
		{"", false, 2, ""},
		{"", false, 0, "refused"},
		{"title_generation", true, 0, ""},
	} {
		q := reqs[i].Request
		p := policyOf(t, reqs[i])
		if q.Class != w.class || q.Task != w.task || p.Count != w.count || p.Rule != 1 || p.Limit != 2 || q.Via != "webui" {
			t.Errorf("request %d: class %q task %v policy %+v via %q; want %+v", i+1, q.Class, q.Task, p, q.Via, w)
		}
		// Куда ушёл служебный запрос — хост локальной модели; проверка
		// личного у него была и ничего не нашла.
		if w.task && (q.Upstream != rb.privHost || !q.Checked || q.Private != nil) {
			t.Errorf("request %d: upstream %s checked %v private %+v", i+1, q.Upstream, q.Checked, q.Private)
		}
		if !w.task && w.err == "" && q.Upstream == rb.privHost {
			t.Errorf("request %d: a question went to the local model", i+1)
		}
		if a := responseTo(t, recs, q.Req); a.Error != w.err {
			t.Errorf("request %d: answer %+v", i+1, a)
		}
	}
	m := rb.g.Metrics()
	if metricOf(m, "esgate_requests_total", "route", "/cloud", "to", "local") != 4 || metricOf(m, "esgate_requests_total", "route", "/cloud", "to", "cloud") != 2 ||
		metricOf(m, "esgate_refused_total", "why", "limit") != 1 {
		t.Errorf("metrics: %v", m)
	}
}

// Служебный запрос, в котором нашлось личное, уходит к локальной модели
// по личному: причина в квитанции — найденное, task нет, и разговор
// держится у локальной модели, как после вопроса с личным.
func TestChatTaskWithPrivate(t *testing.T) {
	rb := newRulesBenchWebUI(t, groupsRules, webuiGroups)
	withIIN := `{"model":"gpt-cloud","messages":[{"role":"user","content":"Придумай заголовок: клиент с ИИН 900101300017"}]}`
	if c, raw := rb.askChat("friend@office.kz", "chat-1", "title_generation", "/cloud", withIIN); c != http.StatusOK {
		t.Fatalf("the title: %d %s", c, raw)
	}
	if c, raw := rb.askChat("friend@office.kz", "chat-1", "", "/cloud", chatAsk); c != http.StatusOK {
		t.Fatalf("the question after it: %d %s", c, raw)
	}
	if rb.priv.Load() != 2 || rb.hits.Load() != 0 {
		t.Fatalf("local %d, cloud %d; want 2 and 0", rb.priv.Load(), rb.hits.Load())
	}
	reqs := requests(rb.chain())
	if len(reqs) != 2 || reqs[0].Request.Private.Reasons() != "iin" || reqs[0].Request.Task || reqs[0].Request.Checked ||
		reqs[1].Request.Private.Reasons() != "sticky" || policyOf(t, reqs[1]).Count != 0 {
		t.Errorf("receipts: %+v", reqs)
	}
}

// Служебным запрос делает только доверенная служба: X-OpenWebUI-Task с
// личным токеном — слово клиента, такой запрос идёт в облако и в счёт.
// И класс Claude Code (X-Claude-Code-Request-Class) главнее заголовка Open
// WebUI: квитанция называет класс, по которому шлюз и решал.
func TestChatTaskOnlyFromTheService(t *testing.T) {
	rb := newRulesBench(t, sampleRules)
	for i := 1; i <= 2; i++ {
		resp, raw := rb.post("/cloud/chat/completions", chatAsk, map[string]string{"x-es-token": rb.tk.nikolay, "X-OpenWebUI-Task": "title_generation"})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("nikolay %d: %d %s", i, resp.StatusCode, raw)
		}
	}
	resp, _ := rb.post("/cloud/chat/completions", chatAsk, map[string]string{"x-es-token": rb.tk.nikolay, "X-OpenWebUI-Task": "title_generation"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("over the limit: %d", resp.StatusCode)
	}
	both := newRulesBenchWebUI(t, groupsRules, webuiGroups)
	h := asWebUI(both.tk.webui, "friend@office.kz", encStaff, idStaff)
	h["X-OpenWebUI-Task"], h["X-Claude-Code-Request-Class"] = "title_generation", "main"
	if resp, raw := both.post("/cloud/chat/completions", chatAsk, h); resp.StatusCode != http.StatusOK {
		t.Fatalf("both classes: %d %s", resp.StatusCode, raw)
	}
	if rb.hits.Load() != 2 || rb.priv.Load() != 0 || both.hits.Load() != 1 || both.priv.Load() != 0 {
		t.Errorf("cloud %d and %d, the local model %d and %d; want 2, 1, 0, 0", rb.hits.Load(), both.hits.Load(), rb.priv.Load(), both.priv.Load())
	}
	for i, r := range requests(rb.chain()) {
		if r.Request.Task || r.Request.Class != "title_generation" || (i < 2 && policyOf(t, r).Count != i+1) {
			t.Errorf("request %d: %+v %+v", i+1, r.Request, r.Request.Policy)
		}
	}
	if r := requests(both.chain()); len(r) != 1 || r[0].Request.Task || r[0].Request.Class != "main" || policyOf(t, r[0]).Count != 1 {
		t.Errorf("both classes: %+v", r)
	}
}

// На маршруте к своей модели служебный запрос туда и идёт и в счёт предела
// не идёт: предел считает вопросы. Пометки task нет — шлюз его никуда не
// уводил.
func TestChatTaskOnALocalRoute(t *testing.T) {
	rb := newRulesBenchWebUI(t, `{"rules": [{"service": "llm", "who": "*", "route": "/local", "limit": "1/day"}]}`, webuiGroups)
	for _, task := range []string{"", "title_generation", "tags_generation"} {
		if c, raw := rb.askChat("friend@office.kz", "chat-1", task, "/local", chatAsk); c != http.StatusOK {
			t.Fatalf("%q: %d %s", task, c, raw)
		}
	}
	if c, _ := rb.askChat("friend@office.kz", "chat-1", "", "/local", chatAsk); c != http.StatusForbidden {
		t.Fatalf("the second question: %d", c)
	}
	if rb.loc.Load() != 3 || rb.priv.Load() != 0 {
		t.Errorf("/local %d, the local model of /cloud %d; want 3 and 0", rb.loc.Load(), rb.priv.Load())
	}
	for i, r := range requests(rb.chain()) {
		p := policyOf(t, r)
		if r.Request.Task || !r.Request.Local || (i == 0) != (p.Count == 1) || (i == 3) != (p.Refused == refusedLimit) {
			t.Errorf("request %d: %+v %+v", i+1, r.Request, p)
		}
	}
}

// Маршрут в облако без локальной модели: служебный запрос уводить некуда —
// он уходит в облако и в счёте, как всякий запрос туда. Иначе предел не
// держал бы того, что ушло в облако, а текст вопроса, не пропущенного
// пределом, ушёл бы туда в запросе заголовка.
func TestChatTaskWithoutALocalModel(t *testing.T) {
	rules := `{"groups": [{"name": "staff", "service_groups": ["Сотрудники"]}],
	  "rules": [{"service": "llm", "who": "staff", "route": "/cloud", "limit": "1/day"}]}`
	rb := newRulesBenchWebUI(t, rules, webuiGroups, func(c *Config) { c.Routes[0].Private = nil })
	if c, raw := rb.askChat("friend@office.kz", "chat-1", "", "/cloud", chatAsk); c != http.StatusOK {
		t.Fatalf("the question: %d %s", c, raw)
	}
	if c, raw := rb.askChat("friend@office.kz", "chat-1", "title_generation", "/cloud", chatAsk); c != http.StatusForbidden || !strings.Contains(raw, "the 1 requests a day") {
		t.Fatalf("its title: %d %s", c, raw)
	}
	if rb.hits.Load() != 1 || rb.priv.Load() != 0 {
		t.Errorf("cloud %d, local %d", rb.hits.Load(), rb.priv.Load())
	}
	reqs := requests(rb.chain())
	if len(reqs) != 2 || reqs[1].Request.Task || policyOf(t, reqs[1]).Refused != refusedLimit {
		t.Errorf("receipts: %+v", reqs)
	}
}

// ⭐ Личное при повышении (п. 106, этап 4): найденное уходит к локальной
// модели, а не в отказ, — и тогда, когда облачный предел исчерпан, — и в
// счёт не идёт. Разговор, где нашлось личное, держится у локальной модели:
// следующий вопрос в нём тоже не отказ. Отказ — вопросу без личного в
// другом разговоре.
func TestChatPrivateIsRedirectedNotRefused(t *testing.T) {
	rb := newRulesBenchWebUI(t, strings.Replace(groupsRules, `"2/day"`, `"1/day"`, 1), webuiGroups)
	withIIN := `{"model":"gpt-cloud","messages":[{"role":"user","content":"найди клиента с ИИН 900101300017"}]}`
	steps := []struct {
		chat, body string
		code       int
	}{
		{"chat-a", chatAsk, http.StatusOK},        // в облако, первый в счёте
		{"chat-a", withIIN, http.StatusOK},        // личное: к локальной, хоть предел и исчерпан
		{"chat-a", chatAsk, http.StatusOK},        // тот же разговор: к локальной
		{"chat-b", chatAsk, http.StatusForbidden}, // другой разговор: предел
		{"chat-b", withIIN, http.StatusOK},        // личное в нём — к локальной, не отказ
	}
	for i, s := range steps {
		if c, raw := rb.askChat("friend@office.kz", s.chat, "", "/cloud", s.body); c != s.code {
			t.Fatalf("step %d: %d %s", i+1, c, raw)
		}
	}
	if rb.hits.Load() != 1 || rb.priv.Load() != 3 {
		t.Fatalf("cloud %d, local %d; want 1 and 3", rb.hits.Load(), rb.priv.Load())
	}
	reqs := requests(rb.chain())
	for i, w := range []struct {
		private string
		count   int
		refused string
	}{{"", 1, ""}, {"iin", 0, ""}, {"sticky", 0, ""}, {"", 0, refusedLimit}, {"iin", 0, ""}} {
		q := reqs[i].Request
		p := policyOf(t, reqs[i])
		if q.Private.Reasons() != w.private || p.Count != w.count || p.Refused != w.refused || q.Task {
			t.Errorf("request %d: private %q policy %+v task %v; want %+v", i+1, q.Private.Reasons(), p, q.Task, w)
		}
	}
}

// ⭐ Локальная модель, которая отвечает только на свои имена (Ollama без
// LiteLLM перед ней): то, что шлюз уводит к ней с маршрута облака, — личное
// и служебный запрос чата — уходит под её именем (PrivateModel маршрута),
// остальное тело — байт в байт. В квитанции — и имя, которое назвал клиент,
// и имя, под которым ушло. В облако тело идёт как есть; сжатое тело и тело
// без имени модели — тоже как есть (DECISIONS п. 116).
func TestPrivateModelNamesTheLocalModel(t *testing.T) {
	rb := newRulesBenchWebUI(t, groupsRules, webuiGroups, func(c *Config) { c.Routes[0].PrivateModel = "qwen3:4b" })
	sent := func(p *atomic.Pointer[[]byte]) string {
		if b := p.Load(); b != nil {
			return string(*b)
		}
		return ""
	}
	// Вопрос без личного — в облако, как есть.
	if c, raw := rb.askChat("friend@office.kz", "chat-1", "", "/cloud", chatAsk); c != http.StatusOK {
		t.Fatalf("the question: %d %s", c, raw)
	}
	if rb.hits.Load() != 1 || sent(&rb.upBody) != chatAsk {
		t.Fatalf("the cloud got %d requests, the last %s", rb.hits.Load(), sent(&rb.upBody))
	}
	// Служебный запрос чата — к локальной модели под её именем.
	if c, raw := rb.askChat("friend@office.kz", "chat-1", "title_generation", "/cloud", chatAsk); c != http.StatusOK {
		t.Fatalf("the title: %d %s", c, raw)
	}
	if want := strings.Replace(chatAsk, `"qwen"`, `"qwen3:4b"`, 1); sent(&rb.privBody) != want {
		t.Fatalf("the title at the local model: %s", sent(&rb.privBody))
	}
	// Личное: имя модели — не первым ключом и с пробелами; слово "model" в
	// тексте вопроса и во вложенном объекте — не имя модели.
	private := `{ "messages":[{"role":"user","content":"ИИН 900101300017, \"model\":\"x\""}], "metadata":{"model":"inner"},` + "\n" + ` "model" : "gpt-cloud" , "stream":false }`
	if c, raw := rb.askChat("friend@office.kz", "chat-2", "", "/cloud", private); c != http.StatusOK {
		t.Fatalf("the private question: %d %s", c, raw)
	}
	if want := strings.Replace(private, `"gpt-cloud"`, `"qwen3:4b"`, 1); sent(&rb.privBody) != want {
		t.Fatalf("the private question at the local model: %s", sent(&rb.privBody))
	}
	// Сжатое тело шлюз не разбирает: к локальной модели — как есть.
	h := asWebUI(rb.tk.webui, "friend@office.kz", encStaff, idStaff)
	h["X-OpenWebUI-Chat-Id"], h["Content-Encoding"] = "chat-3", "zstd"
	const packed = "\x28\xb5\x2f\xfd-сжато"
	if resp, raw := rb.post("/cloud/chat/completions", packed, h); resp.StatusCode != http.StatusOK || sent(&rb.privBody) != packed {
		t.Fatalf("the compressed request: %d %s; the local model got %q", resp.StatusCode, raw, sent(&rb.privBody))
	}
	// Тело без имени модели — как есть.
	const nameless = `{"messages":[{"role":"user","content":"ИИН 900101300017"}]}`
	if c, raw := rb.askChat("friend@office.kz", "chat-4", "", "/cloud", nameless); c != http.StatusOK || sent(&rb.privBody) != nameless {
		t.Fatalf("the request without a model: %d %s; the local model got %s", c, raw, sent(&rb.privBody))
	}
	if rb.hits.Load() != 1 || rb.priv.Load() != 4 {
		t.Fatalf("cloud %d, local %d; want 1 and 4", rb.hits.Load(), rb.priv.Load())
	}

	reqs := requests(rb.chain())
	if len(reqs) != 5 {
		t.Fatalf("%d request receipts", len(reqs))
	}
	type want struct{ model, sent, upstream string }
	cloud := rb.upHost()
	for i, w := range []want{
		{"qwen", "", cloud},
		{"qwen", "qwen3:4b", rb.privHost},
		{"gpt-cloud", "qwen3:4b", rb.privHost},
		{"", "", rb.privHost},
		{"", "", rb.privHost},
	} {
		if q := reqs[i].Request; q.Model != w.model || q.ModelSent != w.sent || q.Upstream != w.upstream {
			t.Errorf("request %d: model %q, sent as %q, to %s; want %+v", i+1, q.Model, q.ModelSent, q.Upstream, w)
		}
	}
	// Хэш в квитанции — тела, которое прислал клиент.
	if q := reqs[2].Request; q.SHA256 != sum([]byte(private)) || q.Bytes != int64(len(private)) {
		t.Errorf("the private request's receipt: sha256 %s, %d bytes", q.SHA256, q.Bytes)
	}
}

// Имя модели локальной модели без её адреса — ошибка настроек, как и имя,
// которое нельзя послать.
func TestPrivateModelNeedsThePrivateUpstream(t *testing.T) {
	u, _ := url.Parse("https://api.example/v1")
	l, _ := url.Parse("http://127.0.0.1:11434/v1")
	for _, c := range []struct {
		r    Route
		want string
	}{
		{Route{Path: "/cloud", API: APIOpenAI, Upstream: u, PrivateModel: "qwen3:4b"}, "a private model without a private upstream"},
		{Route{Path: "/cloud", API: APIOpenAI, Upstream: u, Private: l, PrivateModel: " qwen3"}, "the model's name at the local model"},
		{Route{Path: "/cloud", API: APIOpenAI, Upstream: u, Private: l, PrivateModel: "qwen\n3"}, "the model's name at the local model"},
		{Route{Path: "/cloud", API: APIOpenAI, Upstream: u, Private: l, PrivateModel: strings.Repeat("m", 201)}, "the model's name at the local model"},
	} {
		if _, err := CheckRoutes([]Route{c.r}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v; want %q", c.r.PrivateModel, err, c.want)
		}
	}
	if _, err := CheckRoutes([]Route{{Path: "/cloud", API: APIOpenAI, Upstream: u, Private: l, PrivateModel: "hf.co/org/Модель-7B:Q4_K_M"}}); err != nil {
		t.Errorf("a usual name: %v", err)
	}
}

// withModel меняет значение ключа "model" верхнего объекта и больше ничего.
func TestWithModel(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`{"model":"a"}`, `{"model":"NEW"}`},
		{`{"model":"a","stream":true}`, `{"model":"NEW","stream":true}`},
		{"{\n  \"x\": 1,\n  \"model\" :\t\"a\\\"b\\u0041\" ,\n  \"y\": [ {\"model\":\"in\"} ]\n}\n", "{\n  \"x\": 1,\n  \"model\" :\t\"NEW\" ,\n  \"y\": [ {\"model\":\"in\"} ]\n}\n"},
		{`{"messages":[{"content":"\"model\":\"a\""}],"model":"a"}`, `{"messages":[{"content":"\"model\":\"a\""}],"model":"NEW"}`},
		{`{"model":null,"n":1}`, `{"model":"NEW","n":1}`},
		{`{"model":17}`, `{"model":"NEW"}`},
		{`{"model":{"id":"a"},"n":[1,2]}`, `{"model":"NEW","n":[1,2]}`},
		{`{"model":"a","n":1,"model":"b"}`, `{"model":"NEW","n":1,"model":"NEW"}`},
		{`{"model":"a"}`, `{"model":"NEW"}`},
	} {
		if got, ok := withModel([]byte(c.in), "NEW"); !ok || string(got) != c.want {
			t.Errorf("%s: %s, %v; want %s", c.in, got, ok, c.want)
		}
	}
	for _, in := range []string{``, `[]`, `["model","a"]`, `"model"`, `{"n":1}`, `{"Model":"a"}`, `{"model":"a"`, `{"model":"a"} {"model":"b"}`, `{"model":"a"}x`, `{"model":}`, `{"n":{"model":"a"}}`} {
		if got, ok := withModel([]byte(in), "NEW"); ok {
			t.Errorf("%s: changed to %s", in, got)
		}
	}
	// Имя с кавычкой и не латиницей уходит строкой JSON.
	if got, _ := withModel([]byte(`{"model":"a"}`), `м"1`); string(got) != `{"model":"м\"1"}` {
		t.Errorf("a name with a quote: %s", got)
	}
}
