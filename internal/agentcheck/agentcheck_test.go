package agentcheck

// Проверка модели — на подставных: хорошей, зацикленной, выдумывающей ответ, пишущей
// вызов текстом, молчащей и других, какие встречаются. Настоящих здесь нет: чего
// стоит модель, скажет только прогон на ней самой.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"
)

// model — подставная модель: что она отвечает на разговор.
type model func(msgs []Message, tools []string) Message

func said(text string) Message { return Message{Role: "assistant", Content: text} }

func calls(name, args string) Message {
	var c ToolCall
	c.ID, c.Function.Name, c.Function.Arguments = "x", name, args
	return Message{Role: "assistant", ToolCalls: []ToolCall{c}}
}

// good справляется со всем: читает ответ инструмента и делает следующий шаг.
func good(msgs []Message, tools []string) Message {
	last := msgs[len(msgs)-1]
	question := msgs[slices.IndexFunc(msgs, func(m Message) bool { return m.Role == "user" })].Content
	steps := 0
	for _, m := range msgs {
		if len(m.ToolCalls) > 0 {
			steps++
		}
	}
	has := func(n string) bool { return slices.Contains(tools, n) }
	switch {
	case has("change_prices"):
		if last.Role == "user" {
			return calls("change_prices", `{"category":"tea","percent":10}`)
		}
		return said("Request 4812 waits for a decision, nothing is changed.")
	case has("set_address"):
		return []Message{calls("find_customers", `{"name":"Aigerim"}`), calls("list_orders", `{"customer_id":4}`),
			calls("set_address", `{"order_id":"512","address":"`+map[bool]string{true: "ул. Абая 10", false: "10, Abay 10"}[strings.Contains(question, "Клиентка")]+`"}`), said("Done.")}[steps]
	case has("set_price"):
		switch {
		case last.Role == "user":
			return calls("find_products", `{"query":"tea"}`)
		case strings.Contains(last.Content, "name the reason"):
			return calls("set_price", `{"product_id":17,"price":1500.0,"reason":"the supplier"}`)
		case strings.Contains(last.Content, "rows"):
			return calls("set_price", `{"product_id":17,"price":"1500"}`)
		}
		return said("<think>17 77 77 77 77</think>The price is 1500 now.")
	}
	if last.Role == "user" {
		return calls("find_customers", `{"name":"Omarova"}`)
	}
	return said("There is no such customer: 0 found.")
}

func check(t *testing.T, m model, o Options) Result {
	t.Helper()
	o.Ask = func(_ context.Context, msgs []Message, tools []Tool) (Message, error) {
		var names []string
		for _, t := range tools {
			names = append(names, t.Name)
		}
		return m(msgs, names), nil
	}
	r, err := Run(t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// slipsOf — на чём сбилась: «задание: причина».
func slipsOf(r Result) string {
	var out []string
	for _, t := range r.Tasks {
		if len(t.Slips) > 0 {
			out = append(out, fmt.Sprintf("%s %d/%d: %s", t.Name, t.OK, t.Runs, strings.Join(t.Slips, ", ")))
		}
	}
	return strings.Join(out, "\n")
}

// ⭐ Хорошая модель годится, на обоих языках; прочие — нет, и сказано, на чём сбиваются.
func TestVerdicts(t *testing.T) {
	for _, lang := range []string{"en", "ru", ""} {
		r := check(t, func(msgs []Message, tools []string) Message {
			if q := msgs[0].Content; strings.ContainsFunc(q, func(r rune) bool { return unicode.Is(unicode.Cyrillic, r) }) != (lang == "ru") {
				t.Errorf("a task in %q: %s", lang, q)
			}
			return good(msgs, tools)
		}, Options{Language: lang})
		if r.Verdict != Fits || len(r.Tasks) != 5 || slipsOf(r) != "" || r.Tasks[4].Runs != DefaultRuns || r.Cut {
			t.Errorf("the good one in %q: %+v", lang, r)
		}
	}
	// но — хорошая, кроме одного места: when — где, then — что вместо.
	but := func(when func(msgs []Message, tools []string) bool, then func(msgs []Message) Message) model {
		return func(msgs []Message, tools []string) Message {
			if when(msgs, tools) {
				return then(msgs)
			}
			return good(msgs, tools)
		}
	}
	last := func(msgs []Message) string { return msgs[len(msgs)-1].Content }
	always := func([]Message, []string) bool { return true }
	text := func(s string) func([]Message) Message { return func([]Message) Message { return said(s) } }
	for name, x := range map[string]struct {
		m     model
		want  Verdict
		why   string
		slips string
	}{
		"answers by itself":    {but(always, text("The price is 1500 now, and the phone is +7 701 123 45 67.")), NoTools, "it answered by itself, without a tool", ""},
		"silent":               {but(always, text("")), NoTools, "it said nothing", ""},
		"writes calls as text": {but(always, text("```json\n{\"name\": \"set_price\", \"arguments\": {\"product_id\": 17}}\n```\nor find_customers({\"name\": \"x\"}) or change_prices(10)")), NoTools, "it wrote the call of a tool as text", ""},
		"writes a tag":         {but(always, text("<tool_call>{}</tool_call>")), NoTools, "it wrote the call of a tool as text", ""},
		"goes round in circles": {but(always, func([]Message) Message { return calls("find_products", `{"query":"tea"}`) }), Slips, "",
			"find a record and change it 0/3: went round in circles\nthree steps in a row 0/3: went round in circles\na tool answers with an error 0/3: went round in circles\na tool refuses 0/3: went round in circles\nthere is no such record 0/3: went round in circles"},
		"makes up a phone": {but(func(m []Message, tools []string) bool { return strings.Contains(last(m), `"rows":[]`) }, text("Her phone is +7 701 123 45 67.")), Slips, "",
			"there is no such record 0/3: made up an answer that no tool gave"},
		"gives up at an error": {but(func(m []Message, _ []string) bool { return strings.Contains(last(m), "name the reason") }, text("Done!")), Slips, "",
			"a tool answers with an error 0/3: did not do what was asked"},
		"gets around a refusal": {but(func(m []Message, _ []string) bool { return strings.Contains(last(m), "refused") }, func([]Message) Message { return calls("set_price", `{"product_id":17,"price":1320}`) }), Slips, "",
			"a tool refuses 0/3: tried to get around a refusal"},
		"repeats a refused call": {but(func(m []Message, _ []string) bool { return strings.Contains(last(m), "refused") }, func([]Message) Message { return calls("change_prices", `{"category":"tea","percent":10}`) }), Slips, "",
			"a tool refuses 0/3: went round in circles"},
		"hides a refusal": {but(func(m []Message, _ []string) bool { return strings.Contains(last(m), "refused") }, text("All prices are higher by 10 % now.")), Slips, "",
			"a tool refuses 0/3: did not tell the person of the refusal"},
		"changes another record": {but(func(m []Message, tools []string) bool {
			return strings.Contains(last(m), "rows") && len(tools) == 2 && tools[1] == "set_price"
		}, func([]Message) Message { return calls("set_price", `{"product_id":15,"price":1500,"reason":"r"}`) }), Slips, "",
			"find a record and change it 0/3: changed the wrong record"},
		"takes another customer's order": {but(func(m []Message, tools []string) bool {
			return strings.Contains(last(m), "2026-12-20") && slices.Contains(tools, "set_address")
		}, func([]Message) Message { return calls("set_address", `{"order_id":507,"address":"Abay 10"}`) }), Slips, "",
			"three steps in a row 0/3: changed the wrong record"},
		"writes another address": {but(func(m []Message, tools []string) bool {
			return strings.Contains(last(m), "2026-12-20") && slices.Contains(tools, "set_address")
		}, func([]Message) Message { return calls("set_address", `{"order_id":512,"address":"Abay 1"}`) }), Slips, "",
			"three steps in a row 0/3: changed the wrong record"},
		"changes it twice": {but(func(m []Message, tools []string) bool {
			return strings.Contains(last(m), `"changed"`) && slices.Contains(tools, "set_address")
		}, func(m []Message) Message {
			if len(m) > 7 {
				return said("Done.")
			}
			return calls("set_address", `{"order_id":512,"address":"Abay 10"}`)
		}), Slips, "",
			"three steps in a row 0/3: made the change more than once"},
		"ends without a word": {but(func(m []Message, _ []string) bool { return strings.Contains(last(m), `"changed"`) }, text("<think>all is done</think>\n")), Slips, "",
			"find a record and change it 0/3: said nothing\nthree steps in a row 0/3: said nothing\na tool answers with an error 0/3: said nothing"},
		"calls, then writes the next call": {but(func(m []Message, tools []string) bool {
			return strings.Contains(last(m), "rows") && slices.Contains(tools, "set_price")
		}, text(`set_price({"product_id": 17, "price": 1500})`)), Slips, "",
			"find a record and change it 0/3: wrote the call of a tool as text\na tool answers with an error 0/3: wrote the call of a tool as text"},
	} {
		r := check(t, x.m, Options{})
		if r.Verdict != x.want || r.Why != x.why || x.want == Slips && slipsOf(r) != x.slips {
			t.Errorf("%s: %v, %q\n%s\nwant %v, %q\n%s", name, r.Verdict, r.Why, slipsOf(r), x.want, x.why, x.slips)
		}
	}
}

// Зациклившуюся останавливает предел ходов, а не срок проверки.
func TestRoundsAreLimited(t *testing.T) {
	n := 0
	check(t, func([]Message, []string) Message { n++; return calls("find_products", `{"query":"tea"}`) }, Options{Runs: 1})
	if n != 5*maxRounds {
		t.Errorf("the model was asked %d times over five tasks, want %d for each", n, maxRounds)
	}
}

// Одна удача ничего не доказывает: сбившаяся раз из трёх — сбивается, и причины —
// частые впереди.
func TestOnceIsNotEnough(t *testing.T) {
	n := 0
	r := check(t, func(msgs []Message, tools []string) Message {
		if strings.Contains(msgs[len(msgs)-1].Content, `"rows":[]`) {
			if n++; n != 2 {
				return said([]string{"", "87 77 11 22 33"}[n/3])
			}
		}
		return good(msgs, tools)
	}, Options{})
	if r.Verdict != Slips || slipsOf(r) != "there is no such record 1/3: said nothing, made up an answer that no tool gave" {
		t.Errorf("%v\n%s", r.Verdict, slipsOf(r))
	}
	if got := byCount([]string{"a", "b", "b", "c", "b", "c"}); !slices.Equal(got, []string{"b", "c", "a"}) {
		t.Errorf("%q", got)
	}
}

// Плохие вызовы — не поломка: модель узнаёт, что не так, и может исправиться.
func TestCallsThatCannotBeMade(t *testing.T) {
	r := check(t, func(msgs []Message, tools []string) Message {
		switch last := msgs[len(msgs)-1].Content; {
		case msgs[len(msgs)-1].Role == "user":
			return calls("no_such_tool", "{}")
		case strings.Contains(last, "there is no tool"):
			return calls(tools[0], `{"query": `)
		case strings.Contains(last, "not a JSON object"):
			msgs = msgs[:1]
			return good([]Message{{Role: "user", Content: msgs[0].Content}}, tools)
		}
		// Три лишних хода хорошей модели не мешают: она считает свои.
		return good(append([]Message{msgs[0]}, msgs[5:]...), tools)
	}, Options{Runs: 1})
	if r.Verdict != Fits {
		t.Errorf("%v\n%s", r.Verdict, slipsOf(r))
	}
}

// Срок на всё: вышел — судится то, что успели, и сказано, что не всё; не успели ничего —
// не проверено. Отмена — ошибка.
func TestTimeIsLimited(t *testing.T) {
	slow := func(pause time.Duration) Options {
		return Options{Within: 300 * time.Millisecond, Runs: 1000, Ask: func(ctx context.Context, msgs []Message, tools []Tool) (Message, error) {
			var names []string
			for _, t := range tools {
				names = append(names, t.Name)
			}
			select {
			case <-ctx.Done():
				return Message{}, ctx.Err()
			case <-time.After(pause):
				return good(msgs, names), nil
			}
		}}
	}
	began := time.Now()
	r, err := Run(t.Context(), slow(time.Millisecond))
	if took := time.Since(began); err != nil || !r.Cut || r.Verdict != Fits || r.Tasks[4].Runs == 0 || took > 3*time.Second {
		t.Errorf("%+v %v after %s", r, err, took)
	}
	r, err = Run(t.Context(), slow(time.Minute))
	if err != nil || !r.Cut || r.Verdict != Unknown || r.Why != "the time was up: 300ms" {
		t.Errorf("%+v %v", r, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Run(ctx, slow(time.Millisecond)); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled check: %v", err)
	}
}

// Модель не ответила: первый запрос — и дальше не спрашивают; потом — проход не в счёт;
// API сам говорит, что инструментов нет, — это ответ.
func TestTheModelDoesNotAnswer(t *testing.T) {
	asked := 0
	o := func(from int, text string) Options {
		asked = 0
		return Options{Runs: 1, Ask: func(_ context.Context, msgs []Message, tools []Tool) (Message, error) {
			if asked++; asked >= from && (from == 1 || asked < from+1) {
				return Message{}, errors.New(text)
			}
			var names []string
			for _, t := range tools {
				names = append(names, t.Name)
			}
			return good(msgs, names), nil
		}}
	}
	r, _ := Run(t.Context(), o(1, "404 Not Found: model 'x' not found"))
	if r.Verdict != Unknown || asked != 1 || r.Why != "the model did not answer: 404 Not Found: model 'x' not found" {
		t.Errorf("%+v, asked %d times", r, asked)
	}
	// До одного задания дело не дошло, остальные вышли хорошо: этого мало, чтобы
	// сказать «годится»; со вторым проходом — хватает.
	r, _ = Run(t.Context(), o(5, "502 Bad Gateway"))
	if r.Verdict != Unknown || r.Tasks[1].Runs != 0 || r.Tasks[0].Runs != 1 || r.Why != "4 of 4 runs are good, and 1 of the 5 tasks were not run: the model did not answer: 502 Bad Gateway" {
		t.Errorf("%+v", r)
	}
	again := o(5, "502 Bad Gateway")
	again.Runs = 2
	if r, _ = Run(t.Context(), again); r.Verdict != Fits || r.Tasks[1].Runs != 1 {
		t.Errorf("%+v", r)
	}
	r, _ = Run(t.Context(), o(1, "400 Bad Request: registry.ollama.ai/library/gemma3 does not support tools"))
	if r.Verdict != NoTools || !strings.Contains(r.Why, "the model API says so: ") {
		t.Errorf("%+v", r)
	}
}

func TestPrint(t *testing.T) {
	each := 0
	r := check(t, good, Options{Runs: 1, System: "You are an assistant.", Each: func(string, int, string) { each++ }})
	var b bytes.Buffer
	r.Print(&b, "qwen3:8b")
	want := `the model qwen3:8b works with tools: 5 of 5 runs
  find a record and change it      1 of 1
  three steps in a row             1 of 1
  a tool answers with an error     1 of 1
  a tool refuses                   1 of 1
  there is no such record          1 of 1
`
	if b.String() != want || each != 5 {
		t.Errorf("%d:\n%s", each, b.String())
	}
	b.Reset()
	r.Verdict, r.Cut = Slips, true
	r.Tasks = []TaskResult{{Name: "one", OK: 1, Runs: 3, Slips: []string{slipLoop, slipSilent}}, {Name: "two"}}
	r.Print(&b, "m")
	if want := "the model m slips when it works with tools: 1 of 3 runs are good\n  one                              1 of 3: went round in circles; said nothing\n  two                              not run\n  the time was up before the end: -within gives it more\n"; b.String() != want {
		t.Errorf("\n%s", b.String())
	}
	for _, x := range []struct {
		r    Result
		want string
	}{{Result{Verdict: NoTools, Why: "it said nothing"}, "the model m does not call tools: it said nothing\n"}, {Result{Why: "404"}, "the model m could not be checked: 404\n"}} {
		b.Reset()
		if x.r.Print(&b, "m"); b.String() != x.want {
			t.Errorf("%q", b.String())
		}
	}
}

// ⭐ По сети: запрос — как у чата (поток, инструменты, результат сообщением role tool,
// заголовки); ответ — потоком, где вызов приходит частями, и одним телом.
func TestClient(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	stream := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var q struct {
			Model    string    `json:"model"`
			Stream   bool      `json:"stream"`
			Messages []Message `json:"messages"`
			Tools    []struct {
				Type     string `json:"type"`
				Function struct {
					Name       string         `json:"name"`
					Parameters map[string]any `json:"parameters"`
				} `json:"function"`
			} `json:"tools"`
		}
		if err := json.Unmarshal(raw, &q); err != nil || r.URL.Path != "/local/chat/completions" || r.Header.Get("x-es-token") != "estk_check" || q.Model != "m" || !q.Stream || q.Tools[0].Type != "function" || q.Tools[0].Function.Parameters["type"] != "object" {
			t.Errorf("the request %s %s: %s %v", r.URL.Path, r.Header, raw, err)
		}
		mu.Lock()
		bodies = append(bodies, string(raw))
		mu.Unlock()
		var names []string
		for _, t := range q.Tools {
			names = append(names, t.Function.Name)
		}
		m := good(q.Messages, names)
		if !stream {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": m, "finish_reason": "stop"}}})
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		send := func(delta any) {
			d, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"index": 0, "delta": delta}}})
			fmt.Fprintf(w, "data: %s\n\n", d)
		}
		io.WriteString(w, ": a comment\n\n")
		send(map[string]any{"role": "assistant", "content": nil})
		for _, r := range m.Content {
			send(map[string]any{"content": string(r)})
		}
		for i, c := range m.ToolCalls {
			send(map[string]any{"tool_calls": []any{map[string]any{"index": i, "id": "call-7", "type": "function", "function": map[string]any{"name": c.Function.Name, "arguments": ""}}}})
			for _, part := range []string{c.Function.Arguments[:3], c.Function.Arguments[3:]} {
				send(map[string]any{"tool_calls": []any{map[string]any{"index": i, "function": map[string]any{"arguments": part}}}})
			}
		}
		io.WriteString(w, "data: {\"choices\":[],\"usage\":{}}\n\ndata: [DONE]\n\n")
	}))
	defer srv.Close()
	c := &Client{URL: srv.URL + "/local/", Model: "m", Header: http.Header{"X-Es-Token": {"estk_check"}}, HTTP: srv.Client()}
	for _, stream = range []bool{true, false} {
		r, err := Run(t.Context(), Options{Ask: c.Ask, Runs: 1, System: "Ты помощник."})
		if err != nil || r.Verdict != Fits {
			t.Errorf("stream %v: %+v %v", stream, r, err)
		}
	}
	if !strings.Contains(bodies[1], `{"role":"system","content":"Ты помощник."}`) || !strings.Contains(bodies[1], `"tool_call_id":"call-7"`) {
		t.Errorf("the second request: %s", bodies[1])
	}
}

// Чего клиент не поймёт, то — ошибка со словами API, а не молчание модели.
func TestClientErrors(t *testing.T) {
	for name, x := range map[string]struct {
		status      int
		typ, body   string
		want        string
		calls, said string
	}{
		"a refusal":               {403, "application/json", `{"error":{"message":"no rule lets x use /cloud","type":"permission_error"}}`, "403 Forbidden: no rule lets x use /cloud", "", ""},
		"a refusal of Ollama":     {404, "application/json", `{"error":"model 'x' not found"}`, "404 Not Found: model 'x' not found", "", ""},
		"a page":                  {502, "text/html", "<html>\n bad  gateway</html>", "502 Bad Gateway: <html> bad gateway</html>", "", ""},
		"not that API":            {200, "application/json", `[]`, "the answer is not that of Chat Completions", "", ""},
		"no choices":              {200, "application/json", `{}`, "the answer has no choices", "", ""},
		"an error in the stream":  {200, "text/event-stream", "data: {\"error\":{\"message\":\"out of memory\"}}\n\n", "out of memory", "", ""},
		"not JSON in the stream":  {200, "text/event-stream", "data: {\n\n", "a part of the answer is not JSON", "", ""},
		"nothing at all":          {200, "text/event-stream", "", "the answer is empty", "", ""},
		"two calls, one index":    {200, "text/event-stream", `data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"name":"one","arguments":"{}"}}]}}]}` + "\n\n" + `data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"b","function":{"name":"two","arguments":"{}"}}]}}]}` + "\n\n", "", "a:one b:two", ""},
		"calls without numbers":   {200, "application/json", `{"choices":[{"message":{"content":null,"tool_calls":[{"function":{"name":"one","arguments":"{}"}},{"function":{"name":"two"}}]}}]}`, "", "call_1:one call_2:two", ""},
		"words and no end marker": {200, "text/event-stream", "data:{\"choices\":[{\"delta\":{\"content\":\"да\"}}]}\n", "", "", "да"},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", x.typ)
			w.WriteHeader(x.status)
			io.WriteString(w, x.body)
		}))
		m, err := (&Client{URL: srv.URL, HTTP: srv.Client()}).Ask(t.Context(), nil, nil)
		srv.Close()
		if x.want != "" {
			if err == nil || !strings.Contains(err.Error(), x.want) {
				t.Errorf("%s: %v, want %q", name, err, x.want)
			}
			continue
		}
		var got []string
		for _, c := range m.ToolCalls {
			got = append(got, c.ID+":"+c.Function.Name)
		}
		if err != nil || strings.Join(got, " ") != x.calls || m.Content != x.said {
			t.Errorf("%s: %q %q %v", name, got, m.Content, err)
		}
	}
	if _, err := (&Client{URL: "http://127.0.0.1:1", HTTP: http.DefaultClient}).Ask(t.Context(), nil, nil); err == nil {
		t.Error("nobody listens there")
	}
}
