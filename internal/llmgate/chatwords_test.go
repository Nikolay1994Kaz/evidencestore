package llmgate

// Слова сотруднику из чата (DECISIONS п. 109, P-785) и пометка в конце
// ответа своей модели (P-795) — на стенде с Open WebUI.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// chatAnswerStream — ответ потоком, как у OpenAI с include_usage: куски текста,
// кусок с причиной остановки, кусок с расходом без выборов, [DONE].
const chatAnswerStream = `data: {"id":"c1","object":"chat.completion.chunk","created":1765600000,"model":"qwen","choices":[{"index":0,"delta":{"role":"assistant","content":"12 "},"finish_reason":null}]}

data: {"id":"c1","object":"chat.completion.chunk","created":1765600000,"model":"qwen","choices":[{"index":0,"delta":{"content":"штук"},"finish_reason":null}]}

data: {"id":"c1","object":"chat.completion.chunk","created":1765600000,"model":"qwen","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}

data: {"id":"c1","object":"chat.completion.chunk","created":1765600000,"model":"qwen","choices":[],"usage":{"prompt_tokens":9,"completion_tokens":3,"total_tokens":12}}

data: [DONE]

`

const chatContact = "IT, вн. 204"

func chatRU(c *Config) { c.ChatLanguage, c.ChatContact = "ru", chatContact }

func chatNoteRU(c *Config) { c.ChatLanguage, c.ChatNote = "ru", true }

// refusalOf — слова отказа шлюза.
func refusalOf(t *testing.T, raw string) string {
	t.Helper()
	var e struct {
		Type  string
		Error struct{ Type, Message string }
	}
	if err := json.Unmarshal([]byte(raw), &e); err != nil || e.Type != "error" || e.Error.Type != "permission_error" {
		t.Fatalf("not a refusal of the gateway: %s", raw)
	}
	return e.Error.Message
}

// ⭐ Сотрудник в чате получает короткий отказ на языке настроек, с
// контактом: предел (с советом спросить свою модель — правила её открывают),
// модель не открыта, учётная запись не пущена, чат настроен неверно.
// Подробности — в журнале и квитанции, как были. Личный токен (Claude Code,
// Codex) — прежние подробные слова по-английски.
func TestChatRefusalsAreShort(t *testing.T) {
	rb := newRulesBenchWebUI(t, groupsRules, webuiGroups, chatRU)
	for i := 1; i <= 2; i++ {
		if c, raw := rb.askChat("friend@office.kz", "chat-1", "", "/cloud", chatAsk); c != http.StatusOK {
			t.Fatalf("question %d: %d %s", i, c, raw)
		}
	}
	cases := []struct {
		name string
		hdr  map[string]string
		path string
		want string
	}{
		{"over the limit", asWebUI(rb.tk.webui, "friend@office.kz", encStaff, idStaff), "/cloud",
			"Лимит облака на сегодня исчерпан: 2 вопроса в сутки. Задайте вопрос нашей модели — для неё этого лимита нет. Облако снова откроется завтра."},
		{"no rule", asWebUI(rb.tk.webui, "store@office.kz", encStore, idStore), "/cloud",
			"Эта модель вам недоступна. Выберите другую модель или обратитесь к администратору: IT, вн. 204."},
		{"a foreign domain", asWebUI(rb.tk.webui, "friend@mail.kz", encStaff, idStaff), "/cloud",
			"Для вашей учётной записи чата доступ к ИИ не открыт. Обратитесь к администратору: IT, вн. 204."},
		{"the service named nobody", asWebUI(rb.tk.webui, "", encStaff, idStaff), "/local",
			"Чат сейчас не может обратиться к ИИ. Сообщите администратору: IT, вн. 204."},
		{"the personal token", map[string]string{"x-es-token": rb.tk.nikolay}, "/cloud",
			"no rule lets nikolay use /cloud: ask your administrator"},
	}
	for _, c := range cases {
		resp, raw := rb.post(c.path+"/chat/completions", chatAsk, c.hdr)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: %d %s", c.name, resp.StatusCode, raw)
		}
		if got := refusalOf(t, string(raw)); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, c.want)
		}
	}
	// Подробности — где были: квитанция называет правило и предел, журнал —
	// причину отказа и того, кого не пустили.
	var refused []PolicyNote
	for _, r := range requests(rb.chain()) {
		if p := policyOf(t, r); p.Refused != "" {
			refused = append(refused, p)
		}
	}
	if len(refused) != 3 || refused[0].Refused != refusedLimit || refused[0].Rule != 1 || refused[0].Limit != 2 ||
		refused[1].Refused != refusedNoRule || refused[2].Refused != refusedNoRule {
		t.Errorf("refusals in the receipts: %+v", refused)
	}
	for s, n := range map[string]int{"a request is refused by the rules": 3, "why=limit": 1, "why=no-rule": 2,
		"may name only those with an email of office.kz": 1, "did not name the person: its X-OpenWebUI-User-Email header is missing or empty": 1} {
		if got := rb.log.count(s); got != n {
			t.Errorf("the log has %s %d times, want %d", s, got, n)
		}
	}
}

// Совета спросить свою модель нет, когда правила её человеку не открывают:
// открывают ли, решают те же правила — по имени, отделу и группам человека.
// Предел на маршруте к своей модели — своими словами. Число — в нужном
// падеже, по-английски — тоже. Контакта нет — фраза без двоеточия.
func TestChatLimitWords(t *testing.T) {
	const staff = `{"name": "staff", "service_groups": ["Сотрудники"]}`
	const cloud1 = `{"service": "llm", "who": "staff", "route": "/cloud", "limit": "1/day", "private": "local"}`
	cloudOnly := `{"groups": [` + staff + `], "rules": [` + cloud1 + `]}`
	localLimit := `{"rules": [{"service": "llm", "who": "*", "route": "/local", "limit": "5/day"}]}`
	byGroup := `{"groups": [` + staff + `], "rules": [` + cloud1 + `, {"service": "llm", "who": "staff", "route": "/local"}]}`
	byDepartment := `{"groups": [` + staff + `, {"name": "sales", "departments": ["Продажи"]}], "rules": [` + cloud1 + `, {"service": "llm", "who": "sales", "route": "/local"}]}`
	byName := `{"groups": [` + staff + `, {"name": "own", "people": ["friend"]}], "rules": [` + cloud1 + `, {"service": "llm", "who": "own", "route": "/local"}]}`
	const (
		ruCloud      = "Лимит облака на сегодня исчерпан: 1 вопрос в сутки. Облако снова откроется завтра."
		ruCloudLocal = "Лимит облака на сегодня исчерпан: 1 вопрос в сутки. Задайте вопрос нашей модели — для неё этого лимита нет. Облако снова откроется завтра."
	)
	cases := []struct {
		rules, lang, email, route string
		n                         int
		want                      string
	}{
		{cloudOnly, "ru", "friend@office.kz", "/cloud", 1, ruCloud},
		{localLimit, "ru", "friend@office.kz", "/local", 5, "Лимит этой модели на сегодня исчерпан: 5 вопросов в сутки. Она снова откроется завтра."},
		{cloudOnly, "en", "friend@office.kz", "/cloud", 1, "The cloud's limit for today is used up: 1 question a day. It opens again tomorrow."},
		{groupsRules, "en", "friend@office.kz", "/cloud", 2, "The cloud's limit for today is used up: 2 questions a day. Ask our own model: this limit is not for it. The cloud opens again tomorrow."},
		{byGroup, "ru", "friend@office.kz", "/cloud", 1, ruCloudLocal},
		{byDepartment, "ru", "tkp@office.kz", "/cloud", 1, ruCloudLocal},
		{byDepartment, "ru", "friend@office.kz", "/cloud", 1, ruCloud},
		{byName, "ru", "friend@office.kz", "/cloud", 1, ruCloudLocal},
		{byName, "ru", "other@office.kz", "/cloud", 1, ruCloud},
	}
	for _, c := range cases {
		rb := newRulesBenchWebUI(t, c.rules, webuiGroups, func(cfg *Config) { cfg.ChatLanguage = c.lang })
		for i := 1; i <= c.n; i++ {
			if code, raw := rb.askChat(c.email, "chat-1", "", c.route, chatAsk); code != http.StatusOK {
				t.Fatalf("%s %s %s, question %d: %d %s", c.lang, c.email, c.route, i, code, raw)
			}
		}
		code, raw := rb.askChat(c.email, "chat-1", "", c.route, chatAsk)
		if code != http.StatusForbidden || refusalOf(t, raw) != c.want {
			t.Errorf("%s %s %s: %d\n got %s\nwant %s", c.lang, c.email, c.route, code, raw, c.want)
		}
	}
	rb := newRulesBenchWebUI(t, cloudOnly, webuiGroups, func(cfg *Config) { cfg.ChatLanguage = "en" })
	resp, raw := rb.post("/cloud/chat/completions", chatAsk, asWebUI(rb.tk.webui, "store@office.kz", encStore, idStore))
	if want := "This model is not open to you. Choose another model or ask your administrator."; resp.StatusCode != http.StatusForbidden || refusalOf(t, string(raw)) != want {
		t.Errorf("no rule, no contact: %d %s", resp.StatusCode, raw)
	}
}

// Отказ самой службе (её токен не с её адреса, человека она не назвала, у
// неё нет доступа или вышел её срок) — «чат не может обратиться к ИИ»;
// отказ человеку, которого она назвала, — «учётной записи доступ не открыт».
// Языка нет — "": прежние слова.
func TestChatRefusalOfService(t *testing.T) {
	g := &Gateway{chat: chatLanguages["en"]}
	const service, account = "The chat cannot reach the AI right now. Tell your administrator.", "Your chat account has no access to the AI. Ask your administrator."
	for _, c := range []struct {
		err  error
		want string
	}{
		{&users.VouchError{Kind: users.ErrNotFrom, Via: "webui"}, service},
		{&users.VouchError{Kind: users.ErrNotNamed, Via: "webui"}, service},
		{&users.VouchError{Kind: users.ErrNoAccess, Via: "webui"}, service},
		{&users.VouchError{Kind: users.ErrTermEnded, Via: "webui"}, service},
		{&users.VouchError{Kind: users.ErrNoAccess, Via: "webui", Person: "friend"}, account},
		{&users.VouchError{Kind: users.ErrTermEnded, Via: "webui", Person: "friend"}, account},
		{&users.VouchError{Kind: users.ErrNotListed, Via: "webui", Named: "x@office.kz"}, account},
		{&users.VouchError{Kind: users.ErrForeignDomain, Via: "webui", Named: "x@mail.kz"}, account},
		{&users.VouchError{Kind: users.ErrBadName, Via: "webui", Named: "я@office.kz"}, account},
		{&users.VouchError{Kind: users.ErrNameTaken, Via: "webui", Named: "nikolay@office.kz"}, account},
	} {
		if got := g.chatRefusalOfService(c.err); got != c.want {
			t.Errorf("%v: %q, want %q", c.err, got, c.want)
		}
	}
	if got := (&Gateway{}).chatRefusalOfService(&users.VouchError{Kind: users.ErrNotNamed}); got != "" {
		t.Errorf("no language: %q", got)
	}
}

func TestPlural(t *testing.T) {
	for n, want := range map[int]string{0: "вопросов", 1: "вопрос", 2: "вопроса", 4: "вопроса", 5: "вопросов", 11: "вопросов", 12: "вопросов",
		14: "вопросов", 21: "вопрос", 22: "вопроса", 25: "вопросов", 101: "вопрос", 111: "вопросов", 112: "вопросов", 122: "вопроса"} {
		if got := plural(n, "вопрос", "вопроса", "вопросов"); got != want {
			t.Errorf("%d: %s, want %s", n, got, want)
		}
	}
}

func TestCheckChat(t *testing.T) {
	cases := []struct {
		lang, contact, err string
	}{
		{"", "", ""},
		{"ru", "", ""},
		{"en", "Help desk, ext. 204", ""},
		{"ru", strings.Repeat("я", maxChatContact), ""},
		{"de", "", `chat_language "de": en or ru`},
		{"RU", "", `chat_language "RU"`},
		{"", "IT", "chat_contact without chat_language"},
		{"ru", strings.Repeat("я", maxChatContact+1), "longer than 200 characters"},
		{"ru", "IT\nвн. 204", "control character"},
		{"ru", "IT\tвн. 204", "control character"},
		{"ru", " IT", "spaces at its ends"},
		{"ru", "IT ", "spaces at its ends"},
		{"ru", "IT \xff", "not UTF-8"},
	}
	for _, c := range cases {
		err := CheckChat(c.lang, c.contact)
		if (c.err == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), c.err) {
			t.Errorf("%q %q: %v, want %q", c.lang, c.contact, err, c.err)
		}
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	cfg := Config{Routes: DefaultRoutes(), UserHeader: "x-es-user", ReceiptsPath: filepath.Join(t.TempDir(), "gate.jsonl"), Key: key, Gateway: "g", ChatLanguage: "kk"}
	if _, err := New(cfg, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), `chat_language "kk"`) {
		t.Errorf("New takes a language it has no words for: %v", err)
	}
}

// ⭐ Вопрос из чата с личным ответила своя модель: в конце ответа —
// пометка, кто ответил и почему (виды найденного, без значений); квитанция
// ответа — ответ модели, как он пришёл (размер, хэш, текст), и note.
// Следующий вопрос того же разговора, уже без личного, — тоже у своей
// модели, и пометка о том, что разговор у неё.
func TestChatNote(t *testing.T) {
	rb := newRulesBenchWebUI(t, groupsRules, webuiGroups, chatNoteRU)
	ask := `{"model":"gpt-cloud","messages":[{"role":"user","content":"Клиент с ИИН ` + testIIN + `, карта 4111 1111 1111 1111: сколько ему вернуть?"}]}`
	c, raw := rb.askChat("friend@office.kz", "chat-1", "", "/cloud", ask)
	if c != http.StatusOK {
		t.Fatalf("%d %s", c, raw)
	}
	found := "\n\n*— Ответила наша модель: в разговоре есть то, что не отправляется в облако (номер карты, ИИН). Чтобы спросить облако, начните новый разговор без этих данных.*"
	if got := contentOf(t, raw); got != "12 штук"+found {
		t.Errorf("the answer: %q", got)
	}
	c, raw = rb.askChat("friend@office.kz", "chat-1", "", "/cloud", chatAsk)
	if c != http.StatusOK {
		t.Fatalf("%d %s", c, raw)
	}
	sticky := "\n\n*— Ответила наша модель: раньше в этом разговоре было то, что не отправляется в облако. Чтобы спросить облако, начните новый разговор.*"
	if got := contentOf(t, raw); got != "12 штук"+sticky {
		t.Errorf("the answer in the same conversation: %q", got)
	}
	if rb.priv.Load() != 2 || rb.hits.Load() != 0 {
		t.Fatalf("local %d, cloud %d; want 2 and 0", rb.priv.Load(), rb.hits.Load())
	}
	recs := rb.chain()
	sum := sha256.Sum256([]byte(chatAnswer))
	for i, q := range requests(recs) {
		a := responseTo(t, recs, q.Request.Req)
		if !a.Note || a.Answer != "12 штук" || a.Bytes != int64(len(chatAnswer)) || a.SHA256 != hex.EncodeToString(sum[:]) || !a.Complete {
			t.Errorf("answer %d: %+v", i+1, a)
		}
	}
}

// contentOf — текст ответа Chat Completions целиком; поля, кроме текста, —
// как у модели.
func contentOf(t *testing.T, raw string) string {
	t.Helper()
	var a struct {
		ID      string `json:"id"`
		Choices []struct {
			Message struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
		Usage struct {
			Prompt int `json:"prompt_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal([]byte(raw), &a); err != nil || len(a.Choices) != 1 {
		t.Fatalf("not an answer: %s", raw)
	}
	if a.ID != "c1" || a.Choices[0].Message.Role != "assistant" || a.Choices[0].FinishReason != "stop" || a.Usage.Prompt != 9 {
		t.Errorf("the rest of the answer changed: %s", raw)
	}
	return a.Choices[0].Message.Content
}

// ⭐ Потоком (так спрашивает Open WebUI): куски модели идут, как пришли, а
// перед [DONE] — кусок с пометкой. Квитанция — поток модели без него.
func TestChatNoteStream(t *testing.T) {
	rb := newRulesBenchWebUI(t, groupsRules, webuiGroups, chatNoteRU)
	ask := `{"model":"gpt-cloud","stream":true,"messages":[{"role":"user","content":"ИИН ` + testIIN + `"}]}`
	c, raw := rb.askChat("friend@office.kz", "chat-1", "", "/cloud", ask)
	if c != http.StatusOK {
		t.Fatalf("%d %s", c, raw)
	}
	head := strings.TrimSuffix(chatAnswerStream, "data: [DONE]\n\n")
	if !strings.HasPrefix(raw, head) || !strings.HasSuffix(raw, "\n\ndata: [DONE]\n\n") {
		t.Fatalf("the model's chunks changed:\n%s", raw)
	}
	var chunk struct {
		ID, Object, Model string
		Created           int64
		Choices           []struct {
			Index        int
			Delta        map[string]string
			FinishReason *string `json:"finish_reason"`
		}
	}
	line := strings.TrimSuffix(strings.TrimPrefix(raw, head), "\n\ndata: [DONE]\n\n")
	data, ok := strings.CutPrefix(line, "data: ")
	if !ok || strings.Contains(data, "\n") || json.Unmarshal([]byte(data), &chunk) != nil {
		t.Fatalf("the note is not one chunk: %q", line)
	}
	note := "\n\n*— Ответила наша модель: в разговоре есть то, что не отправляется в облако (ИИН). Чтобы спросить облако, начните новый разговор без этих данных.*"
	if chunk.ID != "c1" || chunk.Object != "chat.completion.chunk" || chunk.Model != "qwen" || chunk.Created != 1765600000 || len(chunk.Choices) != 1 ||
		chunk.Choices[0].Delta["content"] != note || len(chunk.Choices[0].Delta) != 1 || chunk.Choices[0].FinishReason != nil {
		t.Errorf("the note's chunk: %s", data)
	}
	recs := rb.chain()
	a := responseTo(t, recs, requests(recs)[0].Request.Req)
	sum := sha256.Sum256([]byte(chatAnswerStream))
	if !a.Note || a.Answer != "12 штук" || a.Bytes != int64(len(chatAnswerStream)) || a.SHA256 != hex.EncodeToString(sum[:]) || !a.Complete || a.Stop != "stop" {
		t.Errorf("the answer's receipt: %+v", a)
	}
}

// Пометки нет: chat_note выключен; служебный запрос чата с личным (его
// ответ — заголовок разговора); вопрос по маршруту к своей модели (облака
// там нет); вопрос не через Chat Completions; вопрос в облако без личного;
// вопрос с личным токеном.
func TestChatNoteOnlyForChatQuestions(t *testing.T) {
	withIIN := `{"model":"gpt-cloud","messages":[{"role":"user","content":"ИИН ` + testIIN + `"}]}`
	off := newRulesBenchWebUI(t, groupsRules, webuiGroups, chatRU)
	if c, raw := off.askChat("friend@office.kz", "chat-1", "", "/cloud", withIIN); c != http.StatusOK || raw != chatAnswer {
		t.Errorf("chat_note off: %d %s", c, raw)
	}
	rb := newRulesBenchWebUI(t, groupsRules, webuiGroups, chatNoteRU)
	if c, raw := rb.askChat("friend@office.kz", "chat-1", "title_generation", "/cloud", withIIN); c != http.StatusOK || raw != chatAnswer {
		t.Errorf("a title: %d %s", c, raw)
	}
	if c, raw := rb.askChat("friend@office.kz", "chat-2", "", "/local", withIIN); c != http.StatusOK || raw != chatAnswer {
		t.Errorf("the local model's own route: %d %s", c, raw)
	}
	h := asWebUI(rb.tk.webui, "friend@office.kz", encStaff, idStaff)
	h["X-OpenWebUI-Chat-Id"] = "chat-3"
	if resp, raw := rb.post("/cloud/responses", `{"model":"gpt-cloud","input":"ИИН `+testIIN+`"}`, h); resp.StatusCode != http.StatusOK || string(raw) != chatAnswer {
		t.Errorf("the Responses API: %d %s", resp.StatusCode, raw)
	}
	if c, raw := rb.askChat("friend@office.kz", "chat-4", "", "/cloud", chatAsk); c != http.StatusOK || raw != chatAnswer {
		t.Errorf("a question for the cloud: %d %s", c, raw)
	}
	if rb.priv.Load() != 2 || rb.loc.Load() != 1 || rb.hits.Load() != 1 {
		t.Errorf("local of /cloud %d, /local %d, cloud %d; want 2, 1, 1", rb.priv.Load(), rb.loc.Load(), rb.hits.Load())
	}
	for _, r := range rb.chain() {
		if r.Step == StepResponse && r.Response.Note {
			t.Errorf("an answer without the note has note in its receipt: %+v", r.Response)
		}
	}
	own := newRulesBench(t, sampleRules, chatNoteRU)
	if c, raw := own.ask(own.tk.nikolay, "/cloud", withIIN); c != http.StatusOK || raw != chatAnswer || own.priv.Load() != 1 {
		t.Errorf("the personal token: %d %s", c, raw)
	}
}

// Пометка без языка — по-английски: chat_note не требует chat_language.
func TestChatNoteInEnglish(t *testing.T) {
	rb := newRulesBenchWebUI(t, groupsRules, webuiGroups, func(c *Config) { c.ChatNote = true })
	ask := `{"model":"gpt-cloud","messages":[{"role":"user","content":"ИИН ` + testIIN + `"}]}`
	c, raw := rb.askChat("friend@office.kz", "chat-1", "", "/cloud", ask)
	note := "\n\n*— Answered by our own model: the conversation has what is not sent to the cloud (an IIN). To ask the cloud, start a new conversation without it.*"
	if c != http.StatusOK || contentOf(t, raw) != "12 штук"+note {
		t.Errorf("%d %s", c, raw)
	}
	// Отказы — прежние: языка нет.
	resp, out := rb.post("/cloud/chat/completions", chatAsk, asWebUI(rb.tk.webui, "store@office.kz", encStore, idStore))
	if resp.StatusCode != http.StatusForbidden || refusalOf(t, string(out)) != "no rule lets store use /cloud: ask your administrator" {
		t.Errorf("the refusal: %d %s", resp.StatusCode, out)
	}
}
