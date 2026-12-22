package llmgate

// Маршруты OpenAI (п. 54): клиенты API OpenAI (Chat Completions, Responses)
// и Codex по подписке ChatGPT. Поддельный API отвечает так, как отвечают
// настоящие: поток chat.completion.chunk с "[DONE]" и поток событий
// response.*.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// chunks — поток Chat Completions: строки "data:" без "event:", в конце
// "[DONE]".
func chunks(ev ...string) string {
	var sb strings.Builder
	for _, e := range ev {
		fmt.Fprintf(&sb, "data: %s\n\n", e)
	}
	sb.WriteString("data: [DONE]\n\n")
	return sb.String()
}

var chatStream = chunks(
	`{"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","content":""},"finish_reason":null}]}`,
	`{"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"Заказ"},"finish_reason":null}]}`,
	`{"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":" найден"},"finish_reason":null}]}`,
	`{"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"delete_order","arguments":""}}]},"finish_reason":null}]}`,
	`{"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"id\":15,\"force\":true}"}}]},"finish_reason":null}]}`,
	`{"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
	`{"id":"c1","object":"chat.completion.chunk","choices":[],"usage":{"prompt_tokens":120,"completion_tokens":30,"total_tokens":150,"prompt_tokens_details":{"cached_tokens":100}}}`,
)

const chatBody = `{"model":"gpt-test","stream":true,"stream_options":{"include_usage":true},"messages":[` +
	`{"role":"system","content":"ты помощник"},` +
	`{"role":"user","content":"старый вопрос"},` +
	`{"role":"assistant","content":null,"tool_calls":[{"id":"call_0","type":"function","function":{"name":"read_file","arguments":"{}"}}]},` +
	`{"role":"tool","tool_call_id":"call_0","content":"СОДЕРЖИМОЕ-ФАЙЛА"},` +
	`{"role":"user","content":[{"type":"text","text":"удали заказ 15"},{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}]}]}`

// codexStream — поток Responses, как его отдаёт API Codex по подписке.
var codexStream = events(
	`{"type":"response.created","sequence_number":0,"response":{"id":"resp_1","status":"in_progress","output":[]}}`,
	`{"type":"response.output_item.added","output_index":0,"item":{"type":"reasoning","id":"rs_1","summary":[]}}`,
	`{"type":"response.reasoning_summary_text.delta","output_index":0,"delta":"секретная мысль"}`,
	`{"type":"response.output_item.added","output_index":1,"item":{"type":"message","id":"msg_1","role":"assistant","content":[]}}`,
	`{"type":"response.content_part.added","output_index":1,"part":{"type":"output_text","text":""}}`,
	`{"type":"response.output_text.delta","output_index":1,"delta":"Тест"}`,
	`{"type":"response.output_text.delta","output_index":1,"delta":" починен"}`,
	`{"type":"response.output_text.done","output_index":1,"text":"Тест починен"}`,
	`{"type":"response.output_item.added","output_index":2,"item":{"type":"function_call","id":"fc_1","name":"shell","call_id":"call_2","arguments":""}}`,
	`{"type":"response.function_call_arguments.delta","output_index":2,"delta":"{\"command\":[\"git\",\"push\",\"--force\"]}"}`,
	`{"type":"response.output_item.added","output_index":3,"item":{"type":"web_search_call","id":"ws_1","status":"in_progress"}}`,
	`{"type":"response.completed","response":{"id":"resp_1","status":"completed","output":[],"usage":{"input_tokens":5000,"input_tokens_details":{"cached_tokens":4096},"output_tokens":200,"output_tokens_details":{"reasoning_tokens":64},"total_tokens":5200}}}`,
)

const codexBody = `{"model":"gpt-codex-test","instructions":"You are Codex","stream":true,"store":false,"input":[` +
	`{"type":"message","role":"developer","content":[{"type":"input_text","text":"<permissions>"}]},` +
	`{"type":"message","role":"user","content":[{"type":"input_text","text":"<environment_context>C:\\work</environment_context>"}]},` +
	`{"type":"message","role":"user","content":[{"type":"input_text","text":"почини тест"}]},` +
	`{"type":"reasoning","summary":[],"encrypted_content":"gAAAA-ЗАШИФРОВАННЫЕ-РАЗМЫШЛЕНИЯ"},` +
	`{"type":"function_call","name":"shell","arguments":"{\"command\":[\"cat\",\"secret.txt\"]}","call_id":"call_1"},` +
	`{"type":"function_call_output","call_id":"call_1","output":"СОДЕРЖИМОЕ-ФАЙЛА-С-ПАРОЛЕМ"},` +
	`{"type":"message","role":"user","content":[{"type":"input_text","text":"и закоммить"}]}],` +
	`"tools":[{"type":"function","name":"shell"}],"reasoning":{"effort":"medium"},"include":["reasoning.encrypted_content"],"prompt_cache_key":"019a0c2e-0000-7000-8000-000000000001"}`

var codexHeaders = map[string]string{
	"x-es-user":          "sidorov",
	"Authorization":      "Bearer eyJ-chatgpt-token",
	"ChatGPT-Account-Id": "acc-1",
	"OpenAI-Beta":        "responses=experimental",
	"session_id":         "019a0c2e-0000-7000-8000-000000000001",
	"originator":         "codex_cli_rs",
	"version":            "0.170.0",
	"Accept":             "text/event-stream",
}

// Каждый маршрут ведёт к своему API по пути из своей таблицы; заголовки
// входа у OpenAI — как пришли (токен подписки ChatGPT и номер рабочего
// пространства OpenAI просит передавать без изменений).
func TestRoutesReachTheirAPIs(t *testing.T) {
	type hit struct {
		path, query string
		header      http.Header
		body        string
	}
	var hits []hit
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		hits = append(hits, hit{r.URL.Path, r.URL.RawQuery, r.Header.Clone(), string(body)})
		w.Header().Set("Content-Type", "text/event-stream")
		switch r.URL.Path {
		case "/v1/chat/completions":
			io.WriteString(w, chatStream)
		case "/backend-api/codex/responses":
			w.Header().Set("X-Codex-Primary-Used-Percent", "12")
			io.WriteString(w, codexStream)
		default:
			t.Errorf("unexpected upstream path %s", r.URL.Path)
		}
	})
	resp, got := b.post("/openai/chat/completions", chatBody, map[string]string{
		"x-es-user": "petrov", "Authorization": "Bearer sk-proj-secret", "OpenAI-Organization": "org-1"})
	if resp.StatusCode != 200 || string(got) != chatStream {
		t.Fatalf("chat completions: %d, %d bytes", resp.StatusCode, len(got))
	}
	resp, got = b.post("/chatgpt/responses?client_version=0.170.0", codexBody, codexHeaders)
	if resp.StatusCode != 200 || string(got) != codexStream || resp.Header.Get("X-Codex-Primary-Used-Percent") != "12" {
		t.Fatalf("codex: %d, %d bytes, %v", resp.StatusCode, len(got), resp.Header)
	}
	if len(hits) != 2 {
		t.Fatalf("%d upstream hits", len(hits))
	}
	if h := hits[0]; h.path != "/v1/chat/completions" || h.body != chatBody ||
		h.header.Get("Authorization") != "Bearer sk-proj-secret" || h.header.Get("Openai-Organization") != "org-1" {
		t.Errorf("chat completions upstream: %s %v", h.path, h.header)
	}
	h := hits[1]
	if h.path != "/backend-api/codex/responses" || h.query != "client_version=0.170.0" || h.body != codexBody {
		t.Errorf("codex upstream: %s?%s", h.path, h.query)
	}
	for k, v := range codexHeaders {
		if k == "x-es-user" {
			continue
		}
		if h.header.Get(k) != v {
			t.Errorf("codex upstream header %s = %q, want %q", k, h.header.Get(k), v)
		}
	}
	for _, hh := range hits {
		if v, ok := hh.header["X-Es-User"]; ok {
			t.Errorf("the sender's header reached the model API: %v", v)
		}
	}

	recs := b.chain()
	if len(recs) != 4 {
		t.Fatalf("%d receipts", len(recs))
	}
	q, a := recs[0].Request, recs[1].Response
	if recs[0].Action != "petrov" || recs[1].Action != "petrov" || a.Req != q.Req {
		t.Errorf("chat completions: actions %q %q", recs[0].Action, recs[1].Action)
	}
	if q.API != APIOpenAI || q.Upstream != b.upHost() || q.Path != "/chat/completions" || q.Model != "gpt-test" || !q.Stream ||
		q.Prompt != "удали заказ 15" || q.Messages != 5 || q.Session != "" ||
		!reflect.DeepEqual(q.ToolResults, &sizeCount{N: 1, Bytes: int64(len(`"СОДЕРЖИМОЕ-ФАЙЛА"`))}) {
		t.Errorf("chat completions request receipt: %+v %+v", q, q.ToolResults)
	}
	if a.Status != 200 || a.Answer != "Заказ найден" || fmt.Sprint(a.ToolUses) != "[delete_order]" || a.Stop != "tool_calls" ||
		!a.Complete || a.Unparsed || a.Usage == nil || *a.Usage != (usageOut{In: 120, Out: 30, CacheRead: 100}) {
		t.Errorf("chat completions response receipt: %+v %+v", a, a.Usage)
	}

	q, a = recs[2].Request, recs[3].Response
	if recs[2].Action != "sidorov" || recs[3].Action != "sidorov" || a.Req != q.Req {
		t.Errorf("codex: actions %q %q", recs[2].Action, recs[3].Action)
	}
	if q.API != APIOpenAI || q.Path != "/responses" || q.Model != "gpt-codex-test" || !q.Stream ||
		q.Session != codexHeaders["session_id"] || q.Prompt != "и закоммить" || q.Messages != 7 ||
		!reflect.DeepEqual(q.ToolResults, &sizeCount{N: 1, Bytes: int64(len(`"СОДЕРЖИМОЕ-ФАЙЛА-С-ПАРОЛЕМ"`))}) {
		t.Errorf("codex request receipt: %+v %+v", q, q.ToolResults)
	}
	if a.Status != 200 || a.Answer != "Тест починен" || fmt.Sprint(a.ToolUses) != "[shell web_search]" || a.Stop != "completed" ||
		!a.Complete || a.Unparsed || a.Usage == nil || *a.Usage != (usageOut{In: 5000, Out: 200, CacheRead: 4096}) {
		t.Errorf("codex response receipt: %+v %+v", a, a.Usage)
	}
	// Вызовы, которые попросила модель, — с аргументами (шаг 2.1); вызовы из
	// истории разговора в запросе (cat secret.txt) — нет.
	if fmt.Sprint(a.ToolCalls) != `[{shell {"command":["git","push","--force"]} false} {web_search  false}]` {
		t.Errorf("codex tool calls: %+v", a.ToolCalls)
	}

	file, _ := os.ReadFile(b.receipts)
	for _, secret := range []string{"sk-proj-secret", "eyJ-chatgpt-token", "СОДЕРЖИМОЕ-ФАЙЛА", "секретная мысль", "ЗАШИФРОВАННЫЕ",
		"secret.txt", "старый вопрос", "почини тест", "<permissions>", "You are Codex"} {
		if bytes.Contains(file, []byte(secret)) {
			t.Errorf("the receipts file holds %q", secret)
		}
	}
}

// Список моделей идёт к API без квитанций и без имени отправителя: в нём
// ничего от отправителя нет, а Codex и клиенты вроде Open WebUI спрашивают
// его при запуске.
func TestModelListPassesWithoutReceipts(t *testing.T) {
	var got []string
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery+" auth="+r.Header.Get("Authorization")+" user="+r.Header.Get("x-es-user"))
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"models":[{"slug":"gpt-codex-test"}]}`)
	})
	for _, c := range []struct{ path, user string }{
		{"/chatgpt/models?client_version=0.170.0", "sidorov"},
		{"/openai/models", ""},
		{"/anthropic/v1/models?limit=20", "ivanov"},
	} {
		req, _ := http.NewRequest(http.MethodGet, b.front.URL+c.path, nil)
		req.Header.Set("Authorization", "Bearer tok")
		if c.user != "" {
			req.Header.Set("x-es-user", c.user)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || string(body) != `{"models":[{"slug":"gpt-codex-test"}]}` {
			t.Errorf("%s: %d %s", c.path, resp.StatusCode, body)
		}
	}
	want := []string{
		"GET /backend-api/codex/models?client_version=0.170.0 auth=Bearer tok user=",
		"GET /v1/models? auth=Bearer tok user=",
		"GET /v1/models?limit=20 auth=Bearer tok user=",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("upstream got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if recs := b.chain(); len(recs) != 0 {
		t.Errorf("a model list wrote %d receipts", len(recs))
	}
}

// Сжатое тело запроса (Codex умеет сжимать запросы zstd) уходит как есть; в
// квитанции — чем сжато, размер и хэш, текста нет.
func TestCompressedRequestIsHashedOnly(t *testing.T) {
	raw := append([]byte{0x28, 0xb5, 0x2f, 0xfd}, []byte("сжатый разговор\x00\x01")...)
	var gotBody []byte
	var gotEnc string
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		gotEnc = r.Header.Get("Content-Encoding")
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, codexStream)
	})
	hdr := map[string]string{"Content-Encoding": "zstd"}
	for k, v := range codexHeaders {
		hdr[k] = v
	}
	b.post("/chatgpt/responses", string(raw), hdr)
	if !bytes.Equal(gotBody, raw) || gotEnc != "zstd" {
		t.Fatalf("the compressed body was changed on the way: %q, %q", gotBody, gotEnc)
	}
	recs := b.chain()
	if q := recs[0].Request; q.Encoding != "zstd" || !q.Unparsed || q.Prompt != "" || q.Model != "" ||
		q.Bytes != int64(len(raw)) || q.SHA256 != sum(raw) || q.Session != codexHeaders["session_id"] {
		t.Errorf("request receipt: %+v", q)
	}
	if a := recs[1].Response; a.Answer != "Тест починен" || !a.Complete {
		t.Errorf("response receipt: %+v", a)
	}
}

// Ошибка API Codex (лимит подписки) идёт клиенту как есть; её тип — в
// квитанции.
func TestCodexErrorIsForwardedUnchanged(t *testing.T) {
	const body = `{"error":{"type":"usage_limit_reached","message":"You've hit your usage limit.","plan_type":"plus","resets_in_seconds":3600}}`
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(http.StatusTooManyRequests)
		io.WriteString(w, body)
	})
	resp, got := b.post("/chatgpt/responses", codexBody, codexHeaders)
	if resp.StatusCode != 429 || string(got) != body || resp.Header.Get("Retry-After") != "3600" {
		t.Fatalf("got %d %s %v", resp.StatusCode, got, resp.Header)
	}
	if a := b.chain()[1].Response; a.Status != 429 || a.Error != "usage_limit_reached" || !a.Complete {
		t.Errorf("response receipt: %+v", a)
	}
}

// P-438: настоящий API Codex по подписке ChatGPT отдаёт поток событий вовсе
// без Content-Type. Запрос просил поток — ответ читается как поток: текст,
// чем кончился, дошёл ли до конца. Не просил — тело без Content-Type
// по-прежнему только размер и хэш.
func TestStreamWithoutContentType(t *testing.T) {
	const plainBody = `{"model":"gpt-codex-test","input":"привет"}`
	const plainAnswer = `{"status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"да"}]}]}`
	for _, c := range []struct {
		name, body, answer string
		check              func(a responseBody) bool
	}{
		{"stream", codexBody, codexStream, func(a responseBody) bool {
			return a.Answer == "Тест починен" && a.Stop == "completed" && a.Complete && !a.Unparsed &&
				strings.Join(a.ToolUses, ",") == "shell,web_search" && a.Usage != nil && a.Usage.In == 5000
		}},
		{"not a stream", plainBody, plainAnswer, func(a responseBody) bool {
			return a.Answer == "" && a.Complete && a.Unparsed
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header()["Content-Type"] = nil // без этого net/http угадает тип сам
				io.WriteString(w, c.answer)
			})
			resp, got := b.post("/chatgpt/responses", c.body, codexHeaders)
			if resp.StatusCode != 200 || string(got) != c.answer {
				t.Fatalf("client got %d and %q", resp.StatusCode, got)
			}
			a := b.chain()[1].Response
			if !c.check(a) || a.Bytes != int64(len(c.answer)) || a.SHA256 != sum([]byte(c.answer)) {
				t.Errorf("response receipt: %+v", a)
			}
		})
	}
}

// P-440: Antigravity в режиме шлюза (wireProtocol "openai") шлёт
// {адрес}/v1/chat/completions. У маршрута OpenAI это тот же запрос, что
// /chat/completions: к API — тем же путём, в квитанции — тот же путь. У
// маршрута Anthropic такого пути нет.
func TestAntigravityChatPath(t *testing.T) {
	var paths []string
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, chatStream)
	})
	hdr := map[string]string{"x-es-user": "petrov", "Authorization": "Bearer key"}
	resp, got := b.post("/openai/v1/chat/completions", chatBody, hdr)
	if resp.StatusCode != 200 || string(got) != chatStream {
		t.Fatalf("client got %d and %d bytes", resp.StatusCode, len(got))
	}
	if resp, _ := b.post("/anthropic/v1/chat/completions", chatBody, hdr); resp.StatusCode != 404 {
		t.Errorf("anthropic route: %d, want 404", resp.StatusCode)
	}
	if fmt.Sprint(paths) != "[/v1/chat/completions]" {
		t.Errorf("upstream paths %v, want the API's chat completions path once", paths)
	}
	recs := b.chain()
	if len(recs) != 2 {
		t.Fatalf("%d receipts", len(recs))
	}
	if q, a := recs[0].Request, recs[1].Response; q.Path != "/chat/completions" || q.Prompt != "удали заказ 15" ||
		a.Answer != "Заказ найден" || !a.Complete {
		t.Errorf("receipts: %+v %+v", q, a)
	}
}

// Сеть режет поток где угодно: итог разбора OpenAI не зависит от нарезки.
func TestOpenAIStreamsCutAnywhere(t *testing.T) {
	for _, c := range []struct {
		name   string
		k      kind
		stream string
		want   []string
	}{
		{"chat", kindChat, chatStream, []string{`text="Заказ найден"`, "tools=[delete_order]", `stop="tool_calls"`, "complete=true unparsed=false"}},
		{"responses", kindResponses, codexStream, []string{`text="Тест починен"`, "tools=[shell web_search]", `stop="completed"`, "complete=true unparsed=false"}},
	} {
		for _, stream := range []string{c.stream, strings.ReplaceAll(c.stream, "\n", "\r\n")} {
			want := summary(watchKind(c.k, "text/event-stream", stream))
			for _, w := range c.want {
				if !strings.Contains(want, w) {
					t.Fatalf("%s: whole stream: want %s in %s", c.name, w, want)
				}
			}
			for cut := 1; cut < len(stream); cut++ {
				if got := summary(watchKind(c.k, "text/event-stream", stream[:cut], stream[cut:])); got != want {
					t.Fatalf("%s: cut at byte %d:\n got %s\nwant %s", c.name, cut, got, want)
				}
			}
		}
	}
}

func TestOpenAIStreamEndings(t *testing.T) {
	for _, c := range []struct {
		name   string
		k      kind
		stream string
		want   []string
	}{
		{"chat: the stream breaks before [DONE]", kindChat,
			"data: " + `{"choices":[{"index":0,"delta":{"content":"полсло"}}]}` + "\n\n",
			[]string{`text="полсло"`, "complete=false"}},
		{"chat: an error in the stream", kindChat,
			"data: " + `{"error":{"message":"The server had an error","type":"server_error","code":null}}` + "\n\n",
			[]string{`err="server_error"`, "complete=false"}},
		{"chat: data that is not JSON", kindChat,
			"data: {не json\n\ndata: [DONE]\n\n",
			[]string{"complete=true", "unparsed=true"}},
		{"chat: the second choice is not the answer", kindChat,
			chunks(`{"choices":[{"index":0,"delta":{"content":"один"}},{"index":1,"delta":{"content":"другой"}}]}`),
			[]string{`text="один"`, "complete=true"}},
		{"chat: a refusal is the answer", kindChat,
			chunks(`{"choices":[{"index":0,"delta":{"refusal":"Не могу помочь"},"finish_reason":"stop"}]}`),
			[]string{`text="Не могу помочь"`, `stop="stop"`}},
		{"responses: failed", kindResponses,
			events(`{"type":"response.output_text.delta","delta":"част"}`,
				`{"type":"response.failed","response":{"status":"failed","error":{"code":"server_error","message":"x"}}}`),
			[]string{`text="част"`, `stop="failed"`, `err="server_error"`, "complete=false"}},
		{"responses: cut at the output limit", kindResponses,
			events(`{"type":"response.output_text.delta","delta":"длинный ответ"}`,
				`{"type":"response.incomplete","response":{"status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"usage":{"input_tokens":3,"output_tokens":9}}}`),
			[]string{`stop="max_output_tokens"`, "complete=true", "input:3 output:9"}},
		{"responses: an error event", kindResponses,
			events(`{"type":"error","code":"rate_limit_exceeded","message":"slow down","param":null}`),
			[]string{`err="rate_limit_exceeded"`, "complete=false"}},
		{"responses: an error event without a code", kindResponses,
			events(`{"type":"error","code":null,"message":"x"}`),
			[]string{`err="error"`}},
		{"responses: an error event in the shape of an error body", kindResponses,
			events(`{"type":"error","error":{"type":"invalid_request_error","code":"context_length_exceeded","message":"x"}}`),
			[]string{`err="invalid_request_error"`}},
		{"responses: the stream breaks before the end", kindResponses,
			events(`{"type":"response.content_part.added","part":{"type":"output_text"}}`, `{"type":"response.output_text.delta","delta":"обры"}`),
			[]string{`text="обры"`, "complete=false"}},
		{"responses: two text parts and a refusal", kindResponses,
			events(`{"type":"response.content_part.added","part":{"type":"output_text"}}`, `{"type":"response.output_text.delta","delta":"раз"}`,
				`{"type":"response.content_part.added","part":{"type":"output_text"}}`, `{"type":"response.output_text.delta","delta":"два"}`,
				`{"type":"response.content_part.added","part":{"type":"refusal"}}`, `{"type":"response.refusal.delta","delta":"нет"}`,
				`{"type":"response.completed","response":{"status":"completed"}}`),
			[]string{`text="раз\nдва\nнет"`, "complete=true"}},
		{"responses: custom and built-in tools", kindResponses,
			events(`{"type":"response.output_item.added","item":{"type":"custom_tool_call","name":"apply_patch"}}`,
				`{"type":"response.output_item.added","item":{"type":"local_shell_call"}}`,
				`{"type":"response.output_item.added","item":{"type":"message","role":"assistant"}}`,
				`{"type":"response.output_item.added","item":{"type":"reasoning"}}`),
			[]string{"tools=[apply_patch local_shell]"}},
	} {
		got := summary(watchKind(c.k, "text/event-stream", c.stream))
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: want %s in\n%s", c.name, w, got)
			}
		}
	}
}

func TestOpenAIJSONBodies(t *testing.T) {
	for _, c := range []struct {
		name, body string
		k          kind
		want       []string
	}{
		{"chat completion", `{"choices":[{"index":0,"message":{"role":"assistant","content":"да","tool_calls":[{"type":"function","function":{"name":"f","arguments":"{}"}}]},"finish_reason":"stop"}],"usage":{"prompt_tokens":5,"completion_tokens":1}}`,
			kindChat, []string{`text="да"`, "tools=[f]", `stop="stop"`, "input:5 output:1", "complete=true unparsed=false"}},
		{"chat completion with content parts", `{"choices":[{"index":0,"message":{"content":[{"type":"text","text":"раз"},{"type":"text","text":"два"}]}}]}`,
			kindChat, []string{`text="раз\nдва"`}},
		{"chat refusal", `{"choices":[{"index":0,"message":{"content":null,"refusal":"Не могу"}}]}`,
			kindChat, []string{`text="Не могу"`}},
		{"chat error", `{"error":{"message":"bad","type":"invalid_request_error","param":null,"code":"model_not_found"}}`,
			kindChat, []string{`err="invalid_request_error"`, "complete=true"}},
		{"chat error with a code only", `{"error":{"message":"x","type":null,"code":"rate_limit_exceeded"}}`,
			kindChat, []string{`err="rate_limit_exceeded"`}},
		{"chat error with a number code", `{"error":{"message":"x","code":500}}`,
			kindChat, []string{`err="error"`, "unparsed=false"}},
		{"response", `{"id":"resp_2","status":"completed","output":[{"type":"reasoning","summary":[{"type":"summary_text","text":"мысль"}]},` +
			`{"type":"message","role":"assistant","content":[{"type":"output_text","text":"раз"}]},{"type":"function_call","name":"shell","arguments":"{}"},` +
			`{"type":"message","role":"assistant","content":[{"type":"output_text","text":"два"}]}],"usage":{"input_tokens":10,"output_tokens":4,"input_tokens_details":{"cached_tokens":8}}}`,
			kindResponses, []string{`text="раз\nдва"`, "tools=[shell]", `stop="completed"`, "input:10 output:4 cacheWrite:0 cacheRead:8"}},
		// Сжатие разговора возвращает и сообщения отправителя: это не ответ.
		{"compacted conversation", `{"object":"response.compaction","output":[{"type":"message","role":"user","content":[{"type":"input_text","text":"вопрос пользователя"}]},{"type":"compaction","encrypted_content":"x"}],"usage":{"input_tokens":9000,"output_tokens":500}}`,
			kindResponses, []string{`text=""`, "tools=[]", `stop=""`, "input:9000 output:500"}},
		{"usage limit of a subscription", `{"error":{"type":"usage_limit_reached","message":"limit","plan_type":"plus","resets_in_seconds":100}}`,
			kindResponses, []string{`err="usage_limit_reached"`}},
		{"an error without a type", `{"detail":"Unauthorized"}`,
			kindResponses, []string{`err=""`, "complete=true unparsed=false"}},
	} {
		got := summary(watchKind(c.k, "application/json", c.body))
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: want %s in\n%s", c.name, w, got)
			}
		}
	}
}

func TestParseOpenAIRequests(t *testing.T) {
	for _, c := range []struct {
		name string
		k    kind
		body string
		want parsedRequest
	}{
		{"chat: content as a string", kindChat, `{"model":"m","stream":true,"messages":[{"role":"user","content":"вопрос"}]}`,
			parsedRequest{OK: true, Model: "m", Stream: true, Messages: 1, Text: "вопрос"}},
		{"chat: text parts are joined, pictures are not text", kindChat,
			`{"messages":[{"role":"user","content":[{"type":"text","text":"раз"},{"type":"image_url","image_url":{"url":"x"}},{"type":"text","text":"два"}]}]}`,
			parsedRequest{OK: true, Messages: 1, Text: "раз\nдва"}},
		{"chat: what follows the model's last message", kindChat,
			`{"messages":[{"role":"user","content":"старое"},{"role":"assistant","content":"ответ"},{"role":"tool","content":"раз"},{"role":"tool","content":[{"type":"text","text":"два"}]},{"role":"user","content":"новое"}]}`,
			parsedRequest{OK: true, Messages: 5, Text: "новое", ToolResults: 2, ToolResultBytes: int64(len(`"раз"`) + len(`[{"type":"text","text":"два"}]`))}},
		{"chat: two messages of the sender in a row", kindChat,
			`{"messages":[{"role":"assistant","content":"?"},{"role":"user","content":"а"},{"role":"user","content":"б"}]}`,
			parsedRequest{OK: true, Messages: 3, Text: "а\nб"}},
		{"chat: system and developer messages are the client's", kindChat,
			`{"messages":[{"role":"system","content":"правила"},{"role":"user","content":"вопрос"},{"role":"developer","content":"ещё правила"}]}`,
			parsedRequest{OK: true, Messages: 3, Text: "вопрос"}},
		{"chat: the request ends with the model's message", kindChat,
			`{"messages":[{"role":"user","content":"вопрос"},{"role":"assistant","content":"начало"}]}`,
			parsedRequest{OK: true, Messages: 2}},
		{"chat: not JSON", kindChat, `nope`, parsedRequest{}},
		{"chat: messages of another type", kindChat, `{"messages":"all"}`, parsedRequest{}},

		{"responses: input as a string", kindResponses, `{"model":"m","input":"вопрос"}`,
			parsedRequest{OK: true, Model: "m", Messages: 1, Text: "вопрос"}},
		{"responses: the first turn of Codex", kindResponses,
			`{"stream":true,"input":[{"type":"message","role":"developer","content":[{"type":"input_text","text":"правила"}]},` +
				`{"type":"message","role":"user","content":[{"type":"input_text","text":"<environment_context/>"}]},` +
				`{"type":"message","role":"user","content":[{"type":"input_text","text":"почини"},{"type":"input_image","image_url":"x"}]}]}`,
			parsedRequest{OK: true, Stream: true, Messages: 3, Text: "<environment_context/>\nпочини"}},
		{"responses: a message without a type", kindResponses, `{"input":[{"role":"user","content":"привет"}]}`,
			parsedRequest{OK: true, Messages: 1, Text: "привет"}},
		{"responses: tool outputs after the model's calls", kindResponses,
			`{"input":[{"type":"message","role":"user","content":"старое"},{"type":"function_call","name":"a"},{"type":"custom_tool_call","name":"apply_patch"},` +
				`{"type":"function_call_output","output":"раз"},{"type":"custom_tool_call_output","output":"два"},{"type":"item_reference","id":"x"}]}`,
			parsedRequest{OK: true, Messages: 6, ToolResults: 2, ToolResultBytes: int64(len(`"раз"`) + len(`"два"`))}},
		{"responses: the model's message and reasoning end the tail", kindResponses,
			`{"input":[{"role":"user","content":"раньше"},{"type":"reasoning"},{"role":"user","content":"теперь"}]}`,
			parsedRequest{OK: true, Messages: 3, Text: "теперь"}},
		{"responses: a compacted history ends the tail", kindResponses,
			`{"input":[{"role":"user","content":"раньше"},{"type":"compaction","encrypted_content":"x"},{"role":"user","content":"теперь"}]}`,
			parsedRequest{OK: true, Messages: 3, Text: "теперь"}},
		{"responses: no input", kindResponses, `{"model":"m","previous_response_id":"resp_1"}`,
			parsedRequest{OK: true, Model: "m"}},
		{"responses: input of another type", kindResponses, `{"input":7}`, parsedRequest{}},
		{"responses: not JSON", kindResponses, `nope`, parsedRequest{}},
	} {
		got := parseRequest(c.k, []byte(c.body), 1<<10)
		got.Said = "" // TestSaid
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, c.want)
		}
	}
	// Предел текста — на весь новый текст, по границе знака.
	if got := parseRequest(kindChat, []byte(`{"messages":[{"role":"user","content":"вопрос"},{"role":"user","content":"ещё"}]}`), 12); got.Text != "вопрос" || !got.TextCut {
		t.Errorf("the limit: %+v", got)
	}
}

// Codex 0.172 шлёт номер разговора заголовком Session-Id, прежние версии —
// session_id: квитанция берёт оба. Настоящий Codex 0.172 через шлюз оставлял
// квитанцию без сеанса (проверка клиентами, 01.12).
func TestCodexSessionHeaders(t *testing.T) {
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, codexStream)
	})
	for i, h := range []string{"session_id", "Session-Id"} {
		hdr := map[string]string{"x-es-user": "sidorov", "Authorization": "Bearer k", h: fmt.Sprintf("019a0c2e-0000-7000-8000-00000000000%d", i)}
		if resp, body := b.post("/chatgpt/responses", codexBody, hdr); resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d %s", h, resp.StatusCode, body)
		}
	}
	recs := b.chain()
	for i, h := range []string{"session_id", "Session-Id"} {
		if got, want := recs[2*i].Request.Session, fmt.Sprintf("019a0c2e-0000-7000-8000-00000000000%d", i); got != want {
			t.Errorf("%s: session %q, want %q", h, got, want)
		}
	}
}

// Тело из множества элементов. Разбор не раздувает память: тело из
// миллионов {} съедало сотни мегабайт, в 50–280 раз больше тела (проверка
// ветки, 30.11). Сверх maxItems элементов тело не разбирается и уходит с
// отпечатком, как сжатое. Один большой элемент — не больше нескольких копий
// тела: json.Decoder на этом месте раздувал его в 11 раз.
func TestParseManyItems(t *testing.T) {
	flat := func(field string, n int) []byte {
		var b bytes.Buffer
		b.WriteString(`{"model":"m","` + field + `":[`)
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`{}`)
		}
		b.WriteString(`]}`)
		return b.Bytes()
	}
	big := strings.Repeat("a", 8<<20)
	for _, c := range []struct {
		name, field, one string
		k                kind
	}{
		{"anthropic", "messages", `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"` + big + `"}]}]}`, kindMessages},
		{"chat", "messages", `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"` + big + `"}]}]}`, kindChat},
		{"responses", "input", `{"model":"m","input":[{"role":"user","content":[{"type":"input_text","text":"` + big + `"}]}]}`, kindResponses},
	} {
		if p := parseRequest(c.k, flat(c.field, maxItems), 1<<10); !p.OK || p.Messages != maxItems {
			t.Errorf("%s: %d items: ok %v, %d messages", c.name, maxItems, p.OK, p.Messages)
		}
		if p := parseRequest(c.k, flat(c.field, maxItems+1), 1<<10); p.OK {
			t.Errorf("%s: %d items were read", c.name, maxItems+1)
		}
		body := flat(c.field, 3<<20)
		var p parsedRequest
		got := allocated(func() { p = parseRequest(c.k, body, 64<<10) })
		if p.OK {
			t.Errorf("%s: %d items were read", c.name, 3<<20)
		}
		if limit := 2*uint64(len(body)) + 64<<20; got > limit {
			t.Errorf("%s: parsing %d MiB of {} allocated %d MiB, want at most %d", c.name, len(body)>>20, got>>20, limit>>20)
		}
		one := []byte(c.one)
		got = allocated(func() { p = parseRequest(c.k, one, 64<<10) })
		if !p.OK || len(p.Text) != 64<<10 || !p.TextCut {
			t.Errorf("%s: one big message: ok %v, text %d, cut %v", c.name, p.OK, len(p.Text), p.TextCut)
		}
		if limit := 4 * uint64(len(one)); got > limit {
			t.Errorf("%s: parsing one %d MiB message allocated %d MiB, want at most %d", c.name, len(one)>>20, got>>20, limit>>20)
		}
	}
}

// allocated — сколько f выделила всего.
func allocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// Строки тела раскодируются только настолько, насколько идут в квитанцию.
// Испорченный байт после раскодирования — три байта (U+FFFD), и текст,
// модель, роль или вид куска из таких байтов раздували разбор до 11 тел
// сверх тела (проверка ветки, второй заход 30.11); теперь — не больше трёх
// копий тела, как у текста из «a». Байты продолжения (0x80–0xBF) уводили
// срез начала к концу строки, и она снова раскодировалась целиком (третий
// заход 30.11).
func TestParseDecodesOnlyWhatItKeeps(t *testing.T) {
	for _, fill := range []string{"\xff", "\x80", "\xbf"} {
		parseDecodesOnlyWhatItKeeps(t, fill)
	}
}

func parseDecodesOnlyWhatItKeeps(t *testing.T, fill string) {
	bad := strings.Repeat(fill, 8<<20)
	for _, c := range []struct {
		name string
		k    kind
		body string
		text bool
	}{
		{"anthropic content", kindMessages, `{"model":"m","messages":[{"role":"user","content":"` + bad + `"}]}`, true},
		{"anthropic block", kindMessages, `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"` + bad + `"}]}]}`, true},
		{"chat content", kindChat, `{"model":"m","messages":[{"role":"user","content":"` + bad + `"}]}`, true},
		{"chat part", kindChat, `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"` + bad + `"}]}]}`, true},
		{"responses input", kindResponses, `{"model":"m","input":"` + bad + `"}`, true},
		{"responses part", kindResponses, `{"model":"m","input":[{"role":"user","content":[{"type":"input_text","text":"` + bad + `"}]}]}`, true},
		{"model", kindMessages, `{"model":"` + bad + `","messages":[]}`, false},
		{"role", kindChat, `{"model":"m","messages":[{"role":"` + bad + `","content":"x"}]}`, false},
		{"type", kindResponses, `{"model":"m","input":[{"type":"` + bad + `","role":"user","content":"x"}]}`, false},
	} {
		body := []byte(c.body)
		var p parsedRequest
		got := allocated(func() { p = parseRequest(c.k, body, 64<<10) })
		if !p.OK || c.text && (!p.TextCut || len(p.Text) < 64<<10-3 || !strings.HasPrefix(p.Text, "\uFFFD\uFFFD")) {
			t.Errorf("fill %q, %s: ok %v, text %d bytes, cut %v", fill, c.name, p.OK, len(p.Text), p.TextCut)
		}
		if limit := 4 * uint64(len(body)); got > limit {
			t.Errorf("fill %q, %s: parsing %d MiB allocated %d MiB, want at most %d", fill, c.name, len(body)>>20, got>>20, limit>>20)
		}
	}
	if p := parseRequest(kindMessages, []byte(`{"model":"`+bad+`","messages":[]}`), 64<<10); len(p.Model) > 256 {
		t.Errorf("fill %q: the model in the receipt: %d bytes", fill, len(p.Model))
	}
}

// textOf раскодирует начало строки так, что текст до max байт и признак
// обрезки — те же, что у строки, раскодированной целиком. Испорченный JSON
// разбор ему не даёт (тело проверено json.Unmarshal): на нём — лишь бы не
// упал.
func FuzzTextOf(f *testing.F) {
	for _, s := range []string{
		`""`, `"abc"`, `"\u00e9\ud83d\ude00\\\"x"`, "\"\xff\xfe\xe2\x82\xac\"", `null`, `5`,
		`"` + strings.Repeat(`\u0041`, 60) + `"`, `"` + strings.Repeat(`\ud83d\ude00`, 40) + `"`,
		`"` + strings.Repeat("\xe2\x82\xac", 120) + `"`, `"` + strings.Repeat(`a\\`, 150) + `"`,
		`"` + strings.Repeat("\x80", 400) + `"`, `"` + strings.Repeat("a\xf0\x9f\x98", 100) + `"`,
	} {
		f.Add([]byte(s), uint8(3))
	}
	f.Fuzz(func(t *testing.T, raw []byte, m uint8) {
		max := int(m)%32 + 1
		s, ok := textOf(raw, max)
		if !json.Valid(raw) {
			return
		}
		var full string
		if json.Unmarshal(raw, &full) != nil {
			if ok {
				t.Fatalf("%q is not a string, but textOf read %q", raw, s)
			}
			return
		}
		if !ok {
			t.Fatalf("%q: not read", raw)
		}
		if clipUTF8(s, max) != clipUTF8(full, max) || (len(s) > max) != (len(full) > max) {
			t.Fatalf("%q, max %d: %q, want the start of %q", raw, max, s, full)
		}
	})
}

// items режет массив на элементы так же, как encoding/json, а на
// испорченном JSON не падает.
func FuzzItems(f *testing.F) {
	for _, s := range []string{
		`[]`, `null`, ` [ 1 , "a\"]" , {"b":[1,{"c":"]}"}]} , true,null,-1.5e3 ] `,
		`[[],[[]],{}]`, `"x"`, `{"a":1}`, `[1,]`, `[`, `["\\"]`, `[ "\u005d" ]`, `[{"a":"}"},"[",[]]`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var wk walker
		var got []json.RawMessage
		n, err := wk.items(data, func(el json.RawMessage) { got = append(got, el) })
		if n != len(got) {
			t.Fatalf("%q: n %d, %d elements", data, n, len(got))
		}
		if !json.Valid(data) {
			return
		}
		var want []json.RawMessage
		if json.Unmarshal(data, &want) != nil {
			if err == nil {
				t.Fatalf("%q is not an array, but items read it", data)
			}
			return
		}
		if err != nil || len(got) != len(want) {
			t.Fatalf("%q: %d elements, err %v; want %d", data, len(got), err, len(want))
		}
		for i := range want {
			if !bytes.Equal(got[i], want[i]) {
				t.Fatalf("%q: element %d is %q, want %q", data, i, got[i], want[i])
			}
		}
	})
}
