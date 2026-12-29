package llmgate

// Помощник чата с базами (chatagent.go): шаги задания не в счёт предела, вопрос
// помощнику без баз модели не уходит.

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// Разговор, как его шлёт Open WebUI 0.14 в режиме Native: вопрос, просьба модели,
// результат.
const (
	msgAsk    = `{"role":"user","content":"подними цену чая"}`
	msgCall   = `{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"pg-shop_execute","arguments":"{}"}}]}`
	msgResult = `{"role":"tool","tool_call_id":"call_1","content":"{\"action_id\":\"20261227T090000Z-0123456789ab\",\"outcome\":\"committed\"}"}`
	msgAnswer = `{"role":"assistant","content":"Готово."}`
	msgStop   = `{"role":"user","content":"Tool use has stopped for this response. Use the results already available to answer the user. Explain any unfinished work briefly. Do not request or describe additional tool calls."}`
)

// agentBody — тело запроса чата: сообщения msgs и инструменты tools.
func agentBody(tools []string, msgs ...string) string {
	var list []string
	for _, n := range tools {
		list = append(list, `{"type":"function","function":{"name":"`+n+`","parameters":{"type":"object"}}}`)
	}
	body := `{"model":"qwen","messages":[{"role":"system","content":"Ты помощник."},` + strings.Join(msgs, ",") + `]`
	if tools != nil {
		body += `,"tools":[` + strings.Join(list, ",") + `]`
	}
	return body + "}"
}

// ⭐ Вопрос человека — один в счёте, сколько бы шагов ни прошёл помощник: предел в два
// вопроса пускает задание из многих запросов. Но шагов не в счёт — не больше ChatSteps
// на вопрос: дальше считается и шаг, а кончился предел — отказ. Счёт переживает
// перезапуск.
func TestStepsOfATaskAreNotQuestions(t *testing.T) {
	rb := newRulesBenchWebUI(t, groupsRules, webuiGroups, func(c *Config) { c.ChatSteps = 3 })
	question, step := agentBody(nil, msgAsk), agentBody(nil, msgAsk, msgCall, msgResult)
	type want struct{ count, uncounted int }
	ask := func(body string, w want) {
		t.Helper()
		code, raw := rb.askChat("friend@office.kz", "chat-1", "", "/cloud", body)
		rs := requests(rb.chain())
		p := policyOf(t, rs[len(rs)-1])
		if w == (want{}) {
			if code != http.StatusForbidden || p.Refused != refusedLimit || p.Count != 0 || p.Uncounted != 0 {
				t.Fatalf("over the limit: %d %+v %s", code, p, raw)
			}
			return
		}
		if code != http.StatusOK || p.Count != w.count || p.Uncounted != w.uncounted || p.Limit != 2 || p.Refused != "" {
			t.Fatalf("%d %+v, want %+v: %s", code, p, w, raw)
		}
	}
	ask(question, want{count: 1})
	for i := 1; i <= 3; i++ {
		ask(step, want{uncounted: i})
	}
	ask(step, want{count: 2}) // четвёртый шаг на один вопрос — уже вопрос
	ask(step, want{uncounted: 4})
	ask(question, want{}) // вопросов на сегодня нет, а задание идёт дальше
	ask(agentBody(nil, msgAsk, msgCall, msgResult, msgStop), want{uncounted: 5})
	restart := func() {
		t.Helper()
		rb.g.Wait()
		g, err := New(rb.g.cfg, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		rb.g, rb.front = g, httptest.NewServer(g)
		t.Cleanup(rb.front.Close)
	}
	restart()
	ask(step, want{uncounted: 6})
	ask(step, want{})
	// Другой человек — своим счётом; его шаг без вопроса — вопрос.
	if code, raw := rb.askChat("other@office.kz", "chat-2", "", "/cloud", step); code != http.StatusOK {
		t.Fatalf("%d %s", code, raw)
	}
	rs := requests(rb.chain())
	if p := policyOf(t, rs[len(rs)-1]); p.Count != 1 || p.Uncounted != 0 {
		t.Errorf("a step without a question today: %+v", p)
	}
	// Полночь посреди задания: в новых сутках его шаг — первый вопрос.
	rb.clock.add(24 * time.Hour)
	ask(step, want{count: 1})
	ask(step, want{uncounted: 1})
	restart()
	ask(step, want{uncounted: 2})
}

// Шагу верят только у службы: клиент с личным токеном написал бы «результат
// инструмента» сам, и у него в счёт идёт каждый запрос, как и раньше. ChatSteps 0 —
// у службы тоже.
func TestStepsCountForOthers(t *testing.T) {
	rb := newRulesBench(t, sampleRules, func(c *Config) { c.ChatSteps = 30 })
	step := agentBody(nil, msgAsk, msgCall, msgResult)
	for i := 1; i <= 2; i++ {
		if code, raw := rb.ask(rb.tk.nikolay, "/cloud", step); code != http.StatusOK {
			t.Fatalf("%d: %d %s", i, code, raw)
		}
	}
	if code, _ := rb.ask(rb.tk.nikolay, "/cloud", step); code != http.StatusForbidden {
		t.Errorf("the third step with a personal token: %d", code)
	}
	rb = newRulesBenchWebUI(t, groupsRules, webuiGroups)
	for i, want := range []int{http.StatusOK, http.StatusOK, http.StatusForbidden} {
		if code, _ := rb.askChat("friend@office.kz", "chat-1", "", "/cloud", step); code != want {
			t.Errorf("chat_steps 0, step %d: %d, want %d", i+1, code, want)
		}
	}
}

// Шаг — запрос, где после слов модели только результаты инструментов: свои слова чат
// в него дописывает, а новый вопрос человека делает его вопросом.
func TestWhatIsAStep(t *testing.T) {
	const images = `{"role":"user","content":[{"type":"text","text":"Here are the images from the tool results above. Please analyze them."},{"type":"image_url","image_url":{"url":"data:,"}}]}`
	for name, x := range map[string]struct {
		body string
		want bool
	}{
		"a question":                             {agentBody(nil, msgAsk), false},
		"a picture without a word":               {agentBody(nil, `{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:,"}}]}`), false},
		"the result of a tool":                   {agentBody(nil, msgAsk, msgCall, msgResult), true},
		"two results at once":                    {agentBody(nil, msgAsk, msgCall, msgResult, msgResult), true},
		"the last answer":                        {agentBody(nil, msgAsk, msgCall, msgResult, msgStop), true},
		"images of a tool":                       {agentBody(nil, msgAsk, msgCall, msgResult, images), true},
		"a question after the answer":            {agentBody(nil, msgAsk, msgCall, msgResult, msgAnswer, msgAsk), false},
		"a question after a stopped answer":      {agentBody(nil, msgAsk, msgCall, msgResult, msgAsk), false},
		"a question next to the chat's words":    {agentBody(nil, msgAsk, msgCall, msgResult, msgStop, msgAsk), false},
		"not JSON":                               {"{", false},
		"a question that quotes the chat inside": {agentBody(nil, msgAsk, msgCall, msgResult, `{"role":"user","content":"что значит «Tool use has stopped for this response.»?"}`), false},
	} {
		p := parseRequest(kindChat, []byte(x.body), defaultMaxText)
		if got := p.step(); got != x.want {
			t.Errorf("%s: %v, want %v", name, got, x.want)
		}
	}
	long := parseRequest(kindChat, []byte(agentBody(nil, msgAsk, msgCall, msgResult, msgStop)), 40)
	if long.step() {
		t.Error("a text that did not fit is taken for the chat's words")
	}
}

// Место шага возвращается, как и место вопроса: квитанция не легла или облако запроса
// не приняло. В восстановленном счёте — тоже.
func TestAStepIsGivenBack(t *testing.T) {
	var c dayCounts
	c.take("d", "a", "/cloud", 5)
	if n, ok := c.step("d", "a", "/cloud", 1); n != 1 || !ok {
		t.Fatal(n, ok)
	}
	if n, ok := c.step("d", "a", "/cloud", 1); ok {
		t.Fatal("two steps for one question", n)
	}
	c.undo(taken{day: "d", step: true}, "a", "/cloud")
	c.undo(taken{day: "yesterday"}, "a", "/cloud")
	c.undo(taken{}, "a", "/cloud")
	if n, ok := c.step("d", "a", "/cloud", 1); n != 1 || !ok || !c.full("d", "a", "/cloud", 1) {
		t.Fatal("the place of the step was not given back, or the question's was", n, ok)
	}

	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	j := newJournal(t)
	at := now.Add(-time.Hour)
	j.add(j.line(at, "ivanov", StepRequest, asked{Req: "1", Route: "/cloud", Policy: &PolicyNote{Version: "v", Rule: 1, Count: 1, Limit: 2}}))
	for i := 1; i <= 3; i++ {
		j.add(j.line(at, "ivanov", StepRequest, asked{Req: fmt.Sprint("s", i), Route: "/cloud", Policy: &PolicyNote{Version: "v", Rule: 1, Uncounted: i, Limit: 2}}))
	}
	j.add(j.line(at, "ivanov", StepRequest, asked{Req: "r", Route: "/cloud", Down: &DownNote{Why: "unreachable", Of: "s3"}}))
	j.flush(time.Time{})
	g := &Gateway{cfg: Config{ReceiptsPath: j.path, Now: func() time.Time { return now }}, loc: time.UTC, log: slog.New(slog.DiscardHandler)}
	if _, err := g.restoreCounts(); err != nil {
		t.Fatal(err)
	}
	if k := (countKey{"ivanov", "/cloud"}); g.counts.n[k] != 1 || g.counts.steps[k] != 2 {
		t.Errorf("%d questions and %d steps are read back, want 1 and 2", g.counts.n[k], g.counts.steps[k])
	}
}

// Облако не взяло шаг задания, и ответила своя модель: в счёте шага не остаётся, а в
// квитанции замены нет ни вопроса, ни шага. О базах, которых у помощника нет, в конце
// ответа сказано и тогда.
func TestAStepTheOwnModelAnswers(t *testing.T) {
	cloud := newFakeModel(t, "cloud")
	rb := agentBench(t, func(c *Config) {
		c.Routes[0].Upstream, c.Routes[0].WhenDown = mustURL(cloud.srv.URL+"/v1"), WhenDownLocal
	})
	tools := []string{"pg-shop_query"}
	question, step := agentBody(tools, msgAsk), agentBody(tools, msgAsk, msgCall, msgResult)
	for _, x := range []struct {
		body, model string
		status      int64 // что отвечает облако; 0 — ответ
	}{{question, "I am cloud", 0}, {step, "12 штук", 529}, {step, "I am cloud", 0}} {
		cloud.status.Store(x.status)
		if code, raw := rb.asks("ivanov@office.kz", "office-agent", x.body); code != http.StatusOK || !strings.Contains(raw, x.model) || !strings.Contains(raw, "Без jira: связи сейчас нет") {
			t.Fatalf("%d %s, want an answer of %q with the note", code, raw, x.model)
		}
	}
	rs := requests(rb.chain()) // вопрос, шаг, его замена, следующий шаг
	if len(rs) != 4 {
		t.Fatalf("%d requests in the receipts, want 4", len(rs))
	}
	tried, instead, next := policyOf(t, rs[1]), policyOf(t, rs[2]), policyOf(t, rs[3])
	if d := rs[2].Request.Down; tried.Uncounted != 1 || tried.Count != 0 || d == nil || d.Of != rs[1].Request.Req || instead.Uncounted != 0 || instead.Count != 0 {
		t.Errorf("the attempt %+v, the answer in its place %+v %+v", tried, instead, d)
	}
	if next.Uncounted != 1 {
		t.Errorf("the step after it: %+v, want the first one that does not count", next)
	}
}

// agentBench — шлюз с помощником office-agent над pg-shop и jira: ivanov можно в обе,
// petrova — в pg-shop, а friend@office.kz в списке нет.
func agentBench(t *testing.T, opts ...func(*Config)) *rulesBench {
	t.Helper()
	webui, sumW := users.NewToken()
	own, sumI := users.NewToken()
	_, sumP := users.NewToken()
	path := filepath.Join(t.TempDir(), "users.json")
	if err := os.WriteFile(path, []byte(`{"users": [`+
		`{"name": "webui", "token_sha256": "`+sumW+`", "access": ["llm", "pg-shop", "jira"], "vouches": "X-OpenWebUI-User-Email", "from": ["127.0.0.1", "::1"]`+webuiGroups+`},`+
		`{"name": "ivanov", "token_sha256": "`+sumI+`", "access": ["llm", "pg-shop", "jira"], "email": "ivanov@office.kz"},`+
		`{"name": "petrova", "token_sha256": "`+sumP+`", "access": ["llm", "pg-shop"], "email": "petrova@office.kz"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := users.Load(path, users.Options{Service: "llm"})
	if err != nil {
		t.Fatal(err)
	}
	rb := newRulesBenchWebUI(t, strings.Replace(groupsRules, "2/day", "50/day", 1), webuiGroups, append([]func(*Config){func(c *Config) {
		c.Users, c.ChatSteps, c.ChatLanguage, c.ChatContact = list, 30, "ru", chatContact
		c.ChatAgents = []ChatAgent{{Model: "other", Servers: []string{"crm"}}, {Model: "office-agent", Servers: []string{"pg-shop", "jira"}}}
	}}, opts...)...)
	rb.tk.webui, rb.tk.nikolay = webui, own
	return rb
}

// asks — вопрос помощнику model от email; more — ещё заголовки, парами.
func (rb *rulesBench) asks(email, model, body string, more ...string) (int, string) {
	rb.t.Helper()
	h := asWebUI(rb.tk.webui, email, encStaff, idStaff)
	h["X-OpenWebUI-Chat-Id"], h[headerWebUIModel] = "chat-1", model
	for i := 0; i+1 < len(more); i += 2 {
		h[more[i]] = more[i+1]
	}
	resp, raw := rb.post("/cloud/chat/completions", body, h)
	return resp.StatusCode, string(raw)
}

// ⭐ Помощник, которому чат не дал ни одного инструмента его баз, модели не
// спрашивает: она ответила бы по памяти. Человеку — почему: базы ему не открыты или до
// них нет связи. В квитанции — отказ, в счёт предела он не идёт. Нет некоторых — ответ
// есть, и в конце сказано, чего в нём нет.
func TestAssistantWithoutItsSystems(t *testing.T) {
	rb := agentBench(t)
	shop, jira := "pg-shop_query", "jira_get_issue"
	const gone, shut = "Помощник сейчас не может подключиться к своим системам (%s), а отвечать за них по памяти он не должен. Попробуйте через несколько минут. Не поможет — сообщите администратору: IT, вн. 204.",
		"Этот помощник работает с системами, которые вам не открыты: %s. Выберите другую модель или обратитесь к администратору: IT, вн. 204."
	const without = `12 штук\n\n*— Без %s: %s, и данных оттуда в ответе нет.*"`
	for _, x := range []struct {
		name, email, model string
		tools              []string
		refused, answer    string // слова отказа; конец ответа
	}{
		{"open to them, no connection", "ivanov@office.kz", "office-agent", nil, fmt.Sprintf(gone, "pg-shop, jira"), ""},
		{"one is open, no connection", "petrova@office.kz", "office-agent", []string{}, fmt.Sprintf(gone, "pg-shop"), ""},
		{"not on the list", "friend@office.kz", "office-agent", nil, fmt.Sprintf(shut, "pg-shop, jira"), ""},
		{"tools of somebody else", "ivanov@office.kz", "office-agent", []string{"web_search", "pg-shopping_list"}, fmt.Sprintf(gone, "pg-shop, jira"), ""},
		{"both are there", "ivanov@office.kz", "office-agent", []string{shop, jira}, "", `"12 штук"`},
		{"one is not open", "petrova@office.kz", "office-agent", []string{shop}, "", fmt.Sprintf(without, "jira", "вам это не открыто")},
		{"no connection to one", "ivanov@office.kz", "office-agent", []string{jira}, "", fmt.Sprintf(without, "pg-shop", "связи сейчас нет")},
		{"another model", "ivanov@office.kz", "qwen", nil, "", `"12 штук"`},
		{"another assistant", "ivanov@office.kz", "other", []string{shop}, fmt.Sprintf(shut, "crm"), ""},
	} {
		before := rb.hits.Load()
		code, raw := rb.asks(x.email, x.model, agentBody(x.tools, msgAsk))
		rs := requests(rb.chain())
		p := policyOf(t, rs[len(rs)-1])
		if x.refused != "" {
			if code != http.StatusForbidden || refusalOf(t, raw) != x.refused {
				t.Errorf("%s: %d\n got %s\nwant %s", x.name, code, raw, x.refused)
			}
			if rb.hits.Load() != before || p.Refused != refusedNoTools || p.Count != 0 || p.Rule != 1 {
				t.Errorf("%s: %d requests to the model, the receipt %+v", x.name, rb.hits.Load()-before, p)
			}
			if a := responseTo(t, rb.chain(), rs[len(rs)-1].Request.Req); a.Error != "refused" {
				t.Errorf("%s: the outcome %+v", x.name, a)
			}
			continue
		}
		if code != http.StatusOK || !strings.Contains(raw, x.answer) || rb.hits.Load() != before+1 {
			t.Errorf("%s: %d %s; want %s", x.name, code, raw, x.answer)
		}
		if p.Refused != "" {
			t.Errorf("%s: the receipt %+v", x.name, p)
		}
	}
	// Не пустили правила — слова о них, а не о базах.
	if code, raw := rb.asks("friend@office.kz", "office-agent", agentBody(nil, msgAsk), "X-OpenWebUI-User-Groups", "", "X-OpenWebUI-User-Group-Ids", ""); code != http.StatusForbidden || strings.Contains(raw, "работает с системами") {
		t.Errorf("a person no rule lets in: %d %s", code, raw)
	} else if rs := requests(rb.chain()); policyOf(t, rs[len(rs)-1]).Refused != refusedNoRule {
		t.Errorf("a person no rule lets in: the receipt %+v", policyOf(t, rs[len(rs)-1]))
	}
	if n := rb.log.count("came without a tool of any of its systems"); n != 5 {
		t.Errorf("%d lines in the log, want 5", n)
	}
	if n := rb.g.stats.refused[whyNoTools]; n != 5 {
		t.Errorf("%d are counted, want 5", n)
	}
}

// Служебный запрос чата (название разговора) помощником не считается, как и запрос с
// личным токеном, где заголовок — слова клиента. Шаг, в котором модель просит
// инструмент, строки в конце не получает: ответ ещё не кончился.
func TestAssistantOnlyForQuestions(t *testing.T) {
	calls := `{"id":"c1","choices":[{"index":0,"message":{"role":"assistant","content":"Смотрю","tool_calls":[{"id":"x","type":"function","function":{"name":"jira_get_issue","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}`
	rb := agentBench(t)
	if code, raw := rb.asks("friend@office.kz", "office-agent", agentBody(nil, msgAsk), "X-OpenWebUI-Task", "title_generation"); code != http.StatusOK || strings.Contains(raw, "Без ") {
		t.Errorf("the title of a conversation: %d %s", code, raw)
	}
	resp, raw := rb.post("/local/chat/completions", agentBody(nil, msgAsk), map[string]string{"x-es-token": rb.tk.nikolay, headerWebUIModel: "office-agent"})
	if resp.StatusCode != http.StatusOK {
		t.Errorf("a personal token: %d %s", resp.StatusCode, raw)
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, calls)
	}))
	defer up.Close()
	rb = agentBench(t, func(c *Config) { c.Routes[0].Upstream.Host = strings.TrimPrefix(up.URL, "http://") })
	if code, raw := rb.asks("petrova@office.kz", "office-agent", agentBody([]string{"pg-shop_query"}, msgAsk)); code != http.StatusOK || raw != calls {
		t.Errorf("a step that asks for a tool: %d %s", code, raw)
	}
}

// Обе строки разом: личное увело вопрос к своей модели, а одной из баз нет.
func TestAssistantNoteNextToTheOther(t *testing.T) {
	rb := agentBench(t, func(c *Config) { c.ChatNote = true })
	code, raw := rb.asks("petrova@office.kz", "office-agent", agentBody([]string{"pg-shop_query"}, `{"role":"user","content":"позвони +7 701 123 45 67"}`))
	first, second := strings.Index(raw, "Ответила наша модель"), strings.Index(raw, "Без jira")
	if code != http.StatusOK || first < 0 || second < first {
		t.Errorf("%d %s", code, raw)
	}
}

// ⭐ Имя одного сервера — начало имени другого: инструмент — того, чьё начало длиннее, в
// каком бы порядке их ни назвали (P-1187).
func TestWhoseToolItIs(t *testing.T) {
	for _, servers := range [][]string{{"shop", "shop_archive"}, {"shop_archive", "shop"}} {
		a := &ChatAgent{Model: "m", Servers: servers}
		for _, x := range []struct {
			tools []string
			lost  []string
		}{
			{[]string{"shop_query", "shop_archive_query"}, nil},
			{[]string{"shop_archive_query"}, []string{"shop"}},
			{[]string{"shop_query", "web_search"}, []string{"shop_archive"}},
			{[]string{"shop_archive"}, []string{"shop_archive"}}, // инструмент archive сервера shop
			{[]string{"shopping_list"}, servers},
			{nil, servers},
		} {
			if got := a.without([]byte(agentBody(x.tools, msgAsk))); !slices.Equal(got, x.lost) {
				t.Errorf("%v with the tools %v: lost %v, want %v", servers, x.tools, got, x.lost)
			}
		}
	}
}

func TestToolPrefix(t *testing.T) {
	for id, want := range map[string]string{"pg-shop": "pg-shop_", "1c.buh": "1c_buh_", "ЦРМ": "____", "a_b": "a_b_"} {
		if got := toolPrefix(id); got != want {
			t.Errorf("%s: %q, want %q", id, got, want)
		}
	}
	names := toolNames([]byte(`{"tools":[{"type":"function","function":{"name":"a"}},{"function":{}},7,{"type":"function","function":{"name":"b"}}]}`))
	if !slices.Equal(names, []string{"a", "b"}) || toolNames([]byte(`{"tools":7}`)) != nil || toolNames([]byte("{")) != nil {
		t.Errorf("%q", names)
	}
}

func TestCheckChatAgents(t *testing.T) {
	good := []ChatAgent{{Model: "office-agent", Servers: []string{"pg-shop", "jira"}}, {Model: "ai/buh", Servers: []string{"pg-shop"}}}
	for _, steps := range []int{0, 30, maxChatSteps} {
		if err := CheckChatAgents(good, steps); err != nil {
			t.Error(err)
		}
	}
	for want, x := range map[string]struct {
		agents []ChatAgent
		steps  int
	}{
		"the id of the assistant":        {[]ChatAgent{{Servers: []string{"a"}}}, 1},
		`model "a b"`:                    {[]ChatAgent{{Model: "a b", Servers: []string{"a"}}}, 1},
		`model "x" is named twice`:       {[]ChatAgent{{Model: "x", Servers: []string{"a"}}, {Model: "x", Servers: []string{"b"}}}, 1},
		"name the connections":           {[]ChatAgent{{Model: "x"}}, 1},
		`servers: "a b": the name of an`: {[]ChatAgent{{Model: "x", Servers: []string{"a b"}}}, 1},
		`servers: "a" is named twice`:    {[]ChatAgent{{Model: "x", Servers: []string{"a", "a"}}}, 1},
		"chat_steps -1: 0 to 1024":       {nil, -1},
		"chat_steps 1025: 0 to 1024":     {nil, maxChatSteps + 1},
	} {
		if err := CheckChatAgents(x.agents, x.steps); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
}
