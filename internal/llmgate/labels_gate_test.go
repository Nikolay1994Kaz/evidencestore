package llmgate

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/policy"
)

// labelRules — чат офиса без своей модели: облако «Сотрудникам» дважды в сутки, ещё
// одному — с личным токеном; маршрут к своей модели стенда — каждому.
const labelRules = `{
  "groups": [{"name": "staff", "service_groups": ["Сотрудники"]}, {"name": "programmers", "people": ["nikolay"]}],
  "rules": [
    {"service": "llm", "who": "staff", "route": "/cloud", "limit": "2/day"},
    {"service": "llm", "who": "programmers", "route": "/cloud"},
    {"service": "llm", "who": "*", "route": "/local"}
  ]
}`

// labelBench — rulesBench, у которого маршрут /cloud ставит метки, а облако отвечает
// тем, что ему прислали: «Вижу: …» — и, если дали инструмент, зовёт его с тем же.
type labelBench struct {
	*rulesBench
	mu    sync.Mutex
	asked []string // что получило облако, по порядку
}

func (b *labelBench) cloud() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.asked)
}

func newLabelBench(t *testing.T, own bool, opts ...func(*Config)) *labelBench {
	t.Helper()
	lb := &labelBench{}
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		lb.mu.Lock()
		lb.asked = append(lb.asked, string(raw))
		lb.mu.Unlock()
		var q struct {
			Stream   bool
			Tools    []any
			Messages []struct{ Role, Content string }
		}
		if json.Unmarshal(raw, &q) != nil || len(q.Messages) == 0 {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"id":"c1","output":[]}`)
			return
		}
		text := "Вижу: " + q.Messages[len(q.Messages)-1].Content
		args, _ := json.Marshal(map[string]string{"q": text})
		if !q.Stream {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"id":"c1","choices":[{"index":0,"message":{"role":"assistant","content":`+string(jsonText(text))+`},"finish_reason":"stop"}],"usage":{"prompt_tokens":9,"completion_tokens":3}}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		var ev []string
		for _, r := range text {
			ev = append(ev, `{"id":"c1","choices":[{"index":0,"delta":{"content":`+string(jsonText(string(r)))+`},"finish_reason":null}]}`)
		}
		stop := "stop"
		if len(q.Tools) > 0 {
			stop = "tool_calls"
			ev = append(ev, `{"id":"c1","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"a","type":"function","function":{"name":"find","arguments":`+string(jsonText(string(args)))+`}}]},"finish_reason":null}]}`)
		}
		io.WriteString(w, chunks(append(ev, `{"id":"c1","choices":[{"index":0,"delta":{},"finish_reason":"`+stop+`"}]}`)...))
	}))
	t.Cleanup(cloud.Close)
	up, _ := url.Parse(cloud.URL + "/v1")
	lb.rulesBench = newRulesBenchWebUI(t, labelRules, webuiGroups, append([]func(*Config){chatNoteRU, func(c *Config) {
		c.ChatContact = chatContact
		c.Routes[0].Labels, c.Routes[0].Upstream = true, up
		if !own {
			c.Routes[0].Private = nil
		}
	}}, opts...)...)
	return lb
}

// noValue — значения в тексте нет: ни цифрами, ни внутри JSON.
func noValue(t *testing.T, where, text string, values ...string) {
	t.Helper()
	for _, v := range values {
		if strings.Contains(text, v) {
			t.Errorf("%s holds %q: %s", where, v, text)
		}
	}
}

// ⭐ Офис без своей модели: облако получает метки, человек — настоящие значения и слова
// о том, что ушло, а в журнале — ни одного значения.
func TestLabelsGoToTheCloudInsteadOfValues(t *testing.T) {
	for _, stream := range []string{"false", "true"} {
		lb := newLabelBench(t, false)
		const phone = "+7 701 123 45 67"
		ask := `{"model":"gpt-cloud","stream":` + stream + `,"messages":[{"role":"user","content":"Проверь ИИН ` + testIIN + ` и телефон ` + phone + `"}]}`
		c, raw := lb.askChat("friend@office.kz", "chat-1", "", "/cloud", ask)
		if c != http.StatusOK {
			t.Fatalf("%d %s", c, raw)
		}
		sent := lb.cloud()
		if len(sent) != 1 || !strings.Contains(sent[0], `"content":"Проверь ИИН [ИИН-1] и телефон [ТЕЛЕФОН-1]"`) || !strings.Contains(sent[0], "Личные данные в этом разговоре заменены метками") {
			t.Fatalf("the cloud got: %s", sent)
		}
		noValue(t, "the request to the cloud", sent[0], testIIN, phone)
		want := "Вижу: Проверь ИИН " + testIIN + " и телефон " + phone + "\n\n*— Личное (ИИН, номер телефона) в облако не ушло: там вместо него стояли метки, а значения подставлены в ответ уже здесь.*"
		got := ""
		if stream == "true" {
			got = sseDeltas(t, raw)["0/content"]
		} else {
			var a struct {
				Choices []struct{ Message struct{ Content string } }
			}
			if err := json.Unmarshal([]byte(raw), &a); err != nil {
				t.Fatal(err)
			}
			got = a.Choices[0].Message.Content
		}
		if got != want {
			t.Errorf("stream %s: the answer %q, want %q", stream, got, want)
		}
		recs := lb.chain()
		q := requests(recs)[0]
		if q.Request.Prompt != "Проверь ИИН [ИИН-1] и телефон [ТЕЛЕФОН-1]" || (&PrivateNote{Found: q.Request.Labelled}).Reasons() != "iin,phone" ||
			q.Request.Private != nil || q.Request.Exposed != nil || q.Request.Checked || q.Request.Bytes != int64(len(sent[0])) || q.Request.SHA256 != sha(sent[0]) || q.Request.Messages != 1 {
			t.Errorf("the request's receipt: %+v", q.Request)
		}
		a := responseTo(t, recs, q.Request.Req)
		if a.Answer != "Вижу: Проверь ИИН [ИИН-1] и телефон [ТЕЛЕФОН-1]" || a.Restored != 2 || !a.Note || !a.Complete || a.Exposed != nil {
			t.Errorf("the answer's receipt: %+v", a)
		}
		for _, r := range recs {
			noValue(t, "a receipt", string(r.Body), testIIN, phone)
		}
		// Номер — целиком: три его цифры бывают и в номере запроса, и в порту.
		for _, v := range []string{testIIN, phone, "7011234567"} {
			if n := lb.log.count(v); n != 0 {
				t.Errorf("the log holds %q %d times", v, n)
			}
		}
		if m := metricOf(lb.g.Metrics(), "esgate_private_labelled_total", "kind", "iin"); m != 1 {
			t.Errorf("esgate_private_labelled_total{kind=iin} = %v", m)
		}
		if m := metricOf(lb.g.Metrics(), "esgate_private_to_cloud_total", "kind", "iin"); m != 0 {
			t.Errorf("esgate_private_to_cloud_total{kind=iin} = %v", m)
		}
	}
}

// Следующий вопрос того же разговора: личное прошлого хода закрыто так же, а пометки уже
// нет. Вопрос без личного уходит теми же байтами, и квитанция говорит, что он проверен.
func TestLabelsInALongerConversation(t *testing.T) {
	lb := newLabelBench(t, false)
	ask := `{"model":"gpt-cloud","messages":[{"role":"user","content":"ИИН ` + testIIN + `"},{"role":"assistant","content":"Вижу: ` + testIIN + `"},{"role":"user","content":"спасибо"}]}`
	if c, raw := lb.askChat("friend@office.kz", "chat-1", "", "/cloud", ask); c != http.StatusOK || strings.Contains(raw, "Личное") {
		t.Fatalf("%d %s", c, raw)
	}
	clean := `{"model":"gpt-cloud",  "messages":[{"role":"user","content":"привет"}]}`
	if c, raw := lb.askChat("friend@office.kz", "chat-2", "", "/cloud", clean); c != http.StatusOK || strings.Contains(raw, "Личное") {
		t.Fatalf("%d %s", c, raw)
	}
	sent := lb.cloud()
	noValue(t, "the request to the cloud", sent[0], testIIN)
	if strings.Count(sent[0], "[ИИН-1]") != 3 || sent[1] != clean { // дважды в разговоре и раз — в строке модели
		t.Errorf("the cloud got:\n%s", strings.Join(sent, "\n"))
	}
	recs := lb.chain()
	qs := requests(recs)
	if a := responseTo(t, recs, qs[0].Request.Req); a.Note || a.Restored != 0 {
		t.Errorf("the answer to the second question: %+v", a)
	}
	if q := qs[1].Request; !q.Checked || q.Labelled != nil || q.SHA256 != sha(clean) {
		t.Errorf("the receipt of a question without anything private: %+v", q)
	}
}

// ⭐ Помощник с инструментами: строки базы уходят в облако метками, а инструмент получает
// настоящее значение.
func TestLabelsReachTheToolsAsValues(t *testing.T) {
	lb := newLabelBench(t, false)
	row := `{"rows":[{"id":1,"iin":"` + testIIN + `","phone":"87011234567"}]}`
	ask := `{"model":"gpt-cloud","stream":true,"tools":[{"type":"function","function":{"name":"find"}}],"messages":[{"role":"user","content":"найди"},` +
		`{"role":"assistant","content":null,"tool_calls":[{"id":"x","type":"function","function":{"name":"find","arguments":"{\"iin\":\"` + testIIN + `\"}"}}]},` +
		`{"role":"tool","tool_call_id":"x","content":` + string(jsonText(row)) + `}]}`
	c, raw := lb.askChat("friend@office.kz", "chat-1", "", "/cloud", ask)
	if c != http.StatusOK {
		t.Fatalf("%d %s", c, raw)
	}
	sent := lb.cloud()[0]
	noValue(t, "the request to the cloud", sent, testIIN, "87011234567")
	if !strings.Contains(sent, `"arguments":"{\"iin\":\"[ИИН-1]\"}"`) || !strings.Contains(sent, `\"iin\":\"[ИИН-1]\",\"phone\":\"[ТЕЛЕФОН-1]\"`) {
		t.Errorf("the cloud got: %s", sent)
	}
	var args struct{ Q string }
	if err := json.Unmarshal([]byte(sseDeltas(t, raw)["0/call 0"]), &args); err != nil || args.Q != "Вижу: "+row {
		t.Errorf("the tool gets %q (%v)", args.Q, err)
	}
	recs := lb.chain()
	a := responseTo(t, recs, requests(recs)[0].Request.Req)
	if len(a.ToolCalls) != 1 || !strings.Contains(a.ToolCalls[0].Args, "[ИИН-1]") {
		t.Errorf("the call in the receipt: %+v", a.ToolCalls)
	}
	noValue(t, "the answer's receipt", a.ToolCalls[0].Args+a.Answer, testIIN, "87011234567")
}

// ⭐ Чего меткой не закрыть, а своей модели нет, — отказ: облако не получает ничего, в
// счёт предела вопрос не идёт, в журнале он есть, а значений в нём нет.
func TestLabelsRefuseWhatTheyCannotStandFor(t *testing.T) {
	lb := newLabelBench(t, false)
	ask := `{"model":"gpt-cloud","messages":[{"role":"user","content":"КОНФИДЕНЦИАЛЬНО. ИИН ` + testIIN + `"}]}`
	if m := metricOf(lb.g.Metrics(), "esgate_refused_total", "why", "private"); m != 0 {
		t.Errorf("before the first refusal esgate_refused_total{why=private} = %v, want 0", m)
	}
	for range 3 {
		c, raw := lb.askChat("friend@office.kz", "chat-1", "", "/cloud", ask)
		if want := "Вопрос не отправлен: в разговоре есть то, что не уходит в облако (гриф). Начните новый разговор без этого. Если это ошибка, сообщите администратору: " + chatContact + "."; c != http.StatusForbidden || refusalOf(t, raw) != want {
			t.Fatalf("%d %s, want %s", c, raw, want)
		}
	}
	if c, raw := lb.ask(lb.tk.nikolay, "/cloud", ask); c != http.StatusForbidden || !strings.Contains(raw, "no label can stand for there (a confidentiality mark)") {
		t.Errorf("with a personal token: %d %s", c, raw)
	}
	if sent := lb.cloud(); len(sent) != 0 {
		t.Fatalf("the cloud got: %s", sent)
	}
	if c, _ := lb.askChat("friend@office.kz", "chat-2", "", "/cloud", chatAsk); c != http.StatusOK {
		t.Errorf("the next question: %d", c)
	}
	recs := lb.chain()
	qs := requests(recs)
	if len(qs) != 5 || qs[4].Request.Policy.Count != 1 {
		t.Fatalf("%d requests; the count of the last: %+v", len(qs), qs[len(qs)-1].Request.Policy)
	}
	q := qs[0].Request
	if q.Private == nil || !q.Private.Refused || q.Private.Reasons() != "iin,marker" || q.Labelled != nil || q.Checked || q.Policy.Count != 0 || q.Prompt != "[marker]. ИИН [iin]" {
		t.Errorf("the receipt: %+v %+v", q, q.Private)
	}
	if a := responseTo(t, recs, q.Req); a.Error != "refused" || a.Status != 0 {
		t.Errorf("the outcome: %+v", a)
	}
	if m := metricOf(lb.g.Metrics(), "esgate_refused_total", "why", "private"); m != 4 {
		t.Errorf("esgate_refused_total{why=private} = %v, want 4", m)
	}
}

// Тело, в котором метку не поставить, — сжатое, не JSON, запрос Responses — без личного
// уходит, если его прочесть можно, а иначе отказ.
func TestLabelsOnlyInChatCompletions(t *testing.T) {
	lb := newLabelBench(t, false)
	post := func(path, body string, hdr ...string) int {
		h := map[string]string{"x-es-token": lb.tk.nikolay}
		for i := 0; i+1 < len(hdr); i += 2 {
			h[hdr[i]] = hdr[i+1]
		}
		resp, _ := lb.post("/cloud"+path, body, h)
		return resp.StatusCode
	}
	for _, c := range []struct {
		name string
		got  int
		want int
	}{
		{"responses without anything private", post("/responses", `{"model":"m","input":"привет"}`), http.StatusOK},
		{"responses with an IIN", post("/responses", `{"model":"m","input":"ИИН `+testIIN+`"}`), http.StatusForbidden},
		{"a compressed body", post("/chat/completions", chatAsk, "Content-Encoding", "gzip"), http.StatusForbidden},
		{"not JSON", post("/chat/completions", "привет"), http.StatusForbidden},
	} {
		if c.got != c.want {
			t.Errorf("%s: %d, want %d", c.name, c.got, c.want)
		}
	}
	if sent := lb.cloud(); len(sent) != 1 {
		t.Errorf("the cloud got: %s", sent)
	}
	// Отказ называет найденное, а не то, что меток такому запросу не поставить.
	if _, raw := lb.post("/cloud/responses", `{"model":"m","input":"ИИН `+testIIN+`"}`, map[string]string{"x-es-token": lb.tk.nikolay}); !strings.Contains(string(raw), "(an IIN)") {
		t.Errorf("the refusal: %s", raw)
	}
}

// Метки и слова о них — на языке чата; без chat_language — по-английски. Не дошедшее до
// облака закрытым не считается: оно никуда не ушло.
func TestLabelsSpeakTheLanguageOfTheChat(t *testing.T) {
	ask := `{"model":"gpt-cloud","messages":[{"role":"user","content":"IIN ` + testIIN + `"}]}`
	lb := newLabelBench(t, false, func(c *Config) { c.ChatLanguage, c.ChatContact = "", "" })
	if c, raw := lb.askChat("friend@office.kz", "chat-1", "", "/cloud", ask); c != http.StatusOK || !strings.Contains(raw, testIIN) || !strings.Contains(raw, "What is private (an IIN) did not go to the cloud") {
		t.Errorf("%d %s", c, raw)
	}
	if sent := lb.cloud(); len(sent) != 1 || !strings.Contains(sent[0], `"content":"IIN [IIN-1]"`) || !strings.Contains(sent[0], "Private data in this conversation is replaced with labels such as [IIN-1].") {
		t.Errorf("the cloud got: %s", sent)
	}
	gone := newLabelBench(t, false, func(c *Config) { c.Routes[0].Upstream = mustURL("http://127.0.0.1:1/v1") })
	if c, raw := gone.askChat("friend@office.kz", "chat-1", "", "/cloud", ask); c != http.StatusBadGateway {
		t.Errorf("the cloud is not there: %d %s", c, raw)
	}
	gone.chain()
	if m := metricOf(gone.g.Metrics(), "esgate_private_labelled_total", "kind", "iin"); m != 0 {
		t.Errorf("esgate_private_labelled_total{kind=iin} = %v for a request that did not leave", m)
	}
}

// Что в картинке и в звуке, шлюзу не прочесть: облаку они не уходят, пока администратор
// не назвал, что искать.
func TestLabelsAndPictures(t *testing.T) {
	picture := `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"что тут?"},{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgoAAAANSUhEUg=="}}]}]}`
	sound := `{"model":"m","messages":[{"role":"user","content":[{"type":"input_audio","input_audio":{"data":"UklGRiQAAABXQVZFZm10IBAAAAA=","format":"wav"}}]}]}`
	closed := newLabelBench(t, false)
	open := newLabelBench(t, false, func(c *Config) { c.Private = &Private{Finds: DefaultFinds} })
	for name, body := range map[string]string{"a picture": picture, "a sound": sound} {
		if c, raw := closed.askChat("friend@office.kz", "chat-1", "", "/cloud", body); c != http.StatusForbidden || !strings.Contains(refusalOf(t, raw), "(картинка, звук или файл)") {
			t.Errorf("%s: %d %s", name, c, raw)
		}
		if c, raw := open.askChat("friend@office.kz", "chat-1", "", "/cloud", body); c != http.StatusOK {
			t.Errorf("%s, and the settings name what to look for: %d %s", name, c, raw)
		}
	}
	if n, m := len(closed.cloud()), len(open.cloud()); n != 0 || m != 2 || open.cloud()[0] == "" {
		t.Errorf("the cloud got %d and %d requests, want 0 and 2", n, m)
	}
}

// Служебный запрос чата (заголовок разговора) без своей модели идёт в облако — тоже с
// метками, и заголовок возвращается со значением, без пометки.
func TestLabelsInTheTasksOfTheChat(t *testing.T) {
	lb := newLabelBench(t, false)
	ask := `{"model":"gpt-cloud","messages":[{"role":"user","content":"{\"title\":\"ИИН ` + testIIN + `\"}"}]}`
	c, raw := lb.askChat("friend@office.kz", "chat-1", "title_generation", "/cloud", ask)
	if c != http.StatusOK || !strings.Contains(raw, testIIN) || strings.Contains(raw, "Личное") {
		t.Fatalf("%d %s", c, raw)
	}
	noValue(t, "the request to the cloud", lb.cloud()[0], testIIN)
}

// Метки и своя модель вместе: закрытое меткой — в облако, остальное — к своей, и разговор
// остаётся у неё.
func TestLabelsWithAnOwnModel(t *testing.T) {
	lb := newLabelBench(t, true)
	iin := `{"model":"gpt-cloud","messages":[{"role":"user","content":"ИИН ` + testIIN + `"}]}`
	marked := `{"model":"gpt-cloud","messages":[{"role":"user","content":"КОНФИДЕНЦИАЛЬНО: ` + testIIN + `"}]}`
	for i, c := range []struct {
		chat, body  string
		cloud, priv int64
	}{{"chat-1", iin, 1, 0}, {"chat-1", marked, 1, 1}, {"chat-1", iin, 1, 2}, {"chat-1", chatAsk, 1, 3}, {"chat-2", iin, 2, 3}} {
		if code, raw := lb.askChat("friend@office.kz", c.chat, "", "/cloud", c.body); code != http.StatusOK {
			t.Fatalf("%d: %d %s", i, code, raw)
		}
		if got := int64(len(lb.cloud())); got != c.cloud || lb.priv.Load() != c.priv {
			t.Fatalf("question %d: cloud %d, own %d; want %d and %d", i+1, got, lb.priv.Load(), c.cloud, c.priv)
		}
	}
	if body := string(*lb.privBody.Load()); body != chatAsk {
		t.Errorf("the own model got %s", body)
	}
	// С картинкой уходит к своей модели и ИИН: причина — обе.
	picture := `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"ИИН ` + testIIN + `, на снимке?"},{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgoAAAANSUhEUg=="}}]}]}`
	if code, raw := lb.askChat("friend@office.kz", "chat-3", "", "/cloud", picture); code != http.StatusOK || lb.priv.Load() != 4 {
		t.Errorf("a picture: %d %s, own model %d", code, raw, lb.priv.Load())
	}
	qs := requests(lb.chain())
	for i, q := range qs {
		if own := i >= 1 && i != 4; (q.Request.Private != nil) != own || own && (q.Request.Labelled != nil || q.Request.Private.Refused) {
			t.Errorf("question %d: %+v %+v", i+1, q.Request, q.Request.Private)
		}
	}
	if got := qs[len(qs)-1].Request.Private.Reasons(); got != "attachment,iin" {
		t.Errorf("a picture went to the own model because of %s", got)
	}
}

// Облако не ответило, и отвечает своя модель: она видит настоящие значения, а её
// квитанция — без меток и с хэшем присланного.
func TestLabelsAndTheCloudIsDown(t *testing.T) {
	b := newDownBench(t, func(c *Config) { c.Routes[0].Labels, c.ChatLanguage = true, "ru" })
	ask := `{"model":"gpt-cloud","messages":[{"role":"user","content":"ИИН ` + testIIN + `"}]}`
	h := asWebUI(b.tk.webui, "friend@office.kz", encStaff, idStaff)
	b.cloud.status.Store(503)
	resp, raw := b.post("/cloud/chat/completions", ask, h)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	_, got := b.cloud.seen()
	noValue(t, "the request to the cloud", got, testIIN)
	if _, own := b.own.seen(); !strings.Contains(own, testIIN) || strings.Contains(own, "[ИИН-1]") {
		t.Errorf("the own model got %s", own)
	}
	qs := requests(b.chain())
	if len(qs) != 2 || qs[0].Request.Labelled == nil || qs[0].Request.SHA256 == sha(ask) {
		t.Fatalf("the receipts: %+v", qs)
	}
	if q := qs[1].Request; q.Down == nil || q.Labelled != nil || q.SHA256 != sha(ask) || q.Bytes != int64(len(ask)) || q.Prompt != "ИИН [ИИН-1]" {
		t.Errorf("the receipt of the own model: %+v", q)
	}
}

// checkRules — что шлюз с маршрутами routes говорит о правилах rules.
func checkRules(t *testing.T, rules string, routes []Route) error {
	t.Helper()
	rs, err := policy.Parse([]byte(rules), "llm", policy.LLM)
	if err != nil {
		return err
	}
	return RulesCheck(routes)(rs)
}

// Настройки: метки — у маршрута OpenAI в облако; правило требует того, что маршрут
// умеет.
func TestLabelsSettings(t *testing.T) {
	up := mustURL("https://api.example/v1")
	for _, c := range []struct {
		name  string
		route Route
		want  string
	}{
		{"openai", Route{Path: "/cloud", API: APIOpenAI, Upstream: up, Labels: true}, ""},
		{"with an own model", Route{Path: "/cloud", API: APIOpenAI, Upstream: up, Labels: true, Private: up, WhenDown: WhenDownLocal}, ""},
		{"anthropic", Route{Path: "/claude", API: APIAnthropic, Upstream: up, Labels: true}, "labels are for Chat Completions"},
		{"local", Route{Path: "/local", API: APIOpenAI, Upstream: up, Labels: true, Local: true}, "a local route needs no labels"},
	} {
		if _, err := CheckRoutes([]Route{c.route}); (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	for _, c := range []struct{ private, want string }{
		{"labels", ""}, {"local", "has no private upstream"}, {"block", `private "block": "local"`},
	} {
		rules := strings.Replace(labelRules, `"limit": "2/day"`, `"limit": "2/day", "private": "`+c.private+`"`, 1)
		rules = strings.Replace(rules, `"route": "/local"`, `"route": "/local", "private": "`+c.private+`"`, 1)
		err := checkRules(t, rules, []Route{{Path: "/cloud", API: APIOpenAI, Upstream: up, Labels: true}, {Path: "/local", API: APIOpenAI, Upstream: up, Local: true}})
		if (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("private %q: %v, want %q", c.private, err, c.want)
		}
	}
	if err := checkRules(t, strings.Replace(labelRules, `"limit": "2/day"`, `"private": "labels"`, 1), []Route{{Path: "/cloud", API: APIOpenAI, Upstream: up, Private: up}, {Path: "/local", API: APIOpenAI, Upstream: up, Local: true}}); err == nil || !strings.Contains(err.Error(), "puts no labels") {
		t.Errorf("labels on a route without them: %v", err)
	}
}
