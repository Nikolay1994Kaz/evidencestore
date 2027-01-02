package llmgate

// Время до первого куска ответа (DECISIONS, п. 169): first_ms в квитанции ответа и
// показатель esgate_first_token_seconds.

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// handClock — часы, которые переводит тест.
type handClock struct{ at atomic.Int64 }

func newHandClock() *handClock {
	c := &handClock{}
	c.at.Store(time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC).UnixNano())
	return c
}

func (c *handClock) now() time.Time          { return time.Unix(0, c.at.Load()).UTC() }
func (c *handClock) advance(d time.Duration) { c.at.Add(int64(d)) }

// slowly — ответ модели частями: следующая уходит, когда тест прочёл прежнюю и
// перевёл часы (следующий сигнал в next).
func slowly(parts []string, next <-chan struct{}) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		for i, p := range parts {
			if i > 0 {
				select {
				case <-next:
				case <-r.Context().Done():
					return
				}
			}
			io.WriteString(w, p)
			w.(http.Flusher).Flush()
		}
	}
}

// ⭐ Начало ответа — первый его кусок, а не первое событие: до него модель говорит, что
// запрос принят, и шлёт пинги. У каждого формата — слова, размышление или вызов
// инструмента, что придёт раньше.
func TestTimeToTheFirstPiece(t *testing.T) {
	line := func(s string) string { return "data: " + s + "\n\n" }
	role := line(`{"choices":[{"index":0,"delta":{"role":"assistant","content":"","refusal":null,"reasoning":null,"reasoning_content":""},"finish_reason":null}]}`)
	delta := func(s string) string { return line(`{"choices":[{"index":0,"delta":` + s + `}]}`) }
	end := line(`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`) + line("[DONE]")
	accepted := events(`{"type":"message_start","message":{"usage":{"input_tokens":5}}}`) + events(`{"type":"ping"}`)
	created := events(`{"type":"response.created","response":{"status":"in_progress"}}`, `{"type":"response.in_progress","response":{"status":"in_progress"}}`, `{"type":"codex.rate_limits","limits":{}}`)
	done := events(`{"type":"response.completed","response":{"status":"completed"}}`)
	stop := events(`{"type":"message_delta","delta":{"stop_reason":"end_turn"}}`, `{"type":"message_stop"}`)
	for _, c := range []struct {
		name, path, accepted, first, rest string
		none                              bool // начала у ответа нет
	}{
		{name: "anthropic: text", path: "/anthropic/v1/messages", accepted: accepted, first: events(`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`), rest: stop},
		{name: "anthropic: thinking", path: "/anthropic/v1/messages", accepted: accepted, first: events(`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"…"}}`), rest: stop},
		{name: "chat: text", path: "/openai/chat/completions", accepted: role, first: delta(`{"content":"При"}`), rest: end},
		{name: "chat: reasoning of vLLM", path: "/openai/chat/completions", accepted: role, first: delta(`{"reasoning_content":"думаю"}`), rest: delta(`{"content":"При"}`) + end},
		{name: "chat: reasoning of Ollama", path: "/openai/chat/completions", accepted: role, first: delta(`{"content":"","reasoning":"думаю"}`), rest: delta(`{"content":"При"}`) + end},
		{name: "chat: a call of a tool", path: "/openai/chat/completions", accepted: role, first: delta(`{"tool_calls":[{"index":0,"function":{"name":"find","arguments":""}}]}`), rest: end},
		{name: "chat: a refusal", path: "/openai/chat/completions", accepted: role, first: delta(`{"refusal":"не"}`), rest: end},
		{name: "responses: an item", path: "/openai/responses", accepted: created, first: events(`{"type":"response.output_item.added","output_index":0,"item":{"type":"reasoning"}}`), rest: done},
		{name: "responses: a piece without its item", path: "/openai/responses", accepted: created, first: events(`{"type":"response.reasoning_text.delta","delta":"думаю"}`), rest: done},
		{name: "an empty answer", path: "/openai/chat/completions", accepted: role, first: end, none: true},
		{name: "an error instead of an answer", path: "/anthropic/v1/messages", accepted: accepted, first: events(`{"type":"error","error":{"type":"overloaded_error"}}`), none: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			clock, next := newHandClock(), make(chan struct{})
			b := newBench(t, slowly([]string{c.accepted, c.first, c.rest}, next), func(cfg *Config) { cfg.Now = clock.now })
			req, _ := http.NewRequest(http.MethodPost, b.front.URL+c.path, strings.NewReader(`{"model":"m","stream":true,"messages":[{"role":"user","content":"вопрос"}]}`))
			for k, v := range askHeaders {
				req.Header.Set(k, v)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body := bufio.NewReader(resp.Body)
			read := func(part string) {
				t.Helper()
				got := make([]byte, len(part))
				if _, err := io.ReadFull(body, got); err != nil || string(got) != part {
					t.Fatalf("the client got %q (%v), want %q", got, err, part)
				}
			}
			read(c.accepted)
			clock.advance(3 * time.Second)
			next <- struct{}{}
			read(c.first)
			clock.advance(4 * time.Second)
			next <- struct{}{}
			read(c.rest)
			if _, err := body.ReadByte(); err != io.EOF {
				t.Fatalf("after the answer: %v", err)
			}
			recs := b.chain()
			if len(recs) != 2 {
				t.Fatalf("%d receipts", len(recs))
			}
			a, n := recs[1].Response, metricOf(b.g.Metrics(), "esgate_first_token_seconds_count", "route", recs[0].Request.Route, "to", "cloud")
			if a.Millis != 7000 {
				t.Errorf("ms %d, want 7000", a.Millis)
			}
			if c.none {
				if a.First != nil || n != -1 {
					t.Errorf("first_ms %v and %v times in the metric: no answer has begun", a.First, n)
				}
				return
			}
			if a.First == nil || *a.First != 3000 {
				t.Fatalf("first_ms %v, want 3000: %s", a.First, recs[1].Body)
			}
			if s := metricOf(b.g.Metrics(), "esgate_first_token_seconds_sum", "route", recs[0].Request.Route, "to", "cloud"); n != 1 || s != 3 {
				t.Errorf("the metric: %v times, %v seconds; want 1 and 3", n, s)
			}
		})
	}
}

// Ответ целиком, сжатый, с отказом и вопрос мимо шлюза начала не имеют: человек получил
// всё разом, или шлюз этого не видел. Начало, которое пришло сразу, — ноль, а не «неизвестно».
func TestNoFirstPieceWithoutAStream(t *testing.T) {
	var say http.HandlerFunc
	clock := newHandClock()
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) { say(w, r) }, func(c *Config) { c.Now = clock.now })
	for _, c := range []struct {
		name string
		say  http.HandlerFunc
		want string // first_ms в строке квитанции
	}{
		{"whole", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`)
		}, ""},
		{"compressed", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Content-Encoding", "gzip")
			io.WriteString(w, chatStream)
		}, ""},
		{"a stream with a refusal", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusTooManyRequests)
			io.WriteString(w, chatStream)
		}, "0"},
		{"at once", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, chatStream)
		}, "0"},
	} {
		say = c.say
		b.post("/openai/chat/completions", chatBody, askHeaders)
		recs := b.chain()
		var raw struct {
			First json.RawMessage `json:"first_ms"`
		}
		if err := json.Unmarshal(recs[len(recs)-1].Body, &raw); err != nil || string(raw.First) != c.want {
			t.Errorf("%s: first_ms %q (%v), want %q", c.name, raw.First, err, c.want)
		}
	}
	// Показатель — только об ответах без ошибки, как и время ответа целиком.
	if n := metricOf(b.g.Metrics(), "esgate_first_token_seconds_count", "route", "/openai", "to", "cloud"); n != 1 {
		t.Errorf("the metric counts %v answers, want 1", n)
	}
	tb := newTelBench(t)
	tb.logs(promptBatch("s1", "p1", "первый", 1))
	tb.logs(promptBatch("s1", "p2", "второй", 5)) // первый закрыт
	if n := metricOf(tb.g.Metrics(), "esgate_first_token_seconds_count", "route", TelemetryRoute, "to", "cloud"); n != -1 {
		t.Errorf("a question past the gateway is among the times: %v", n)
	}
}

// Облако не ответило, и ответила своя модель: человек ждал обеих, и показатель считает от
// его вопроса, а квитанция — от своего запроса, как и ms.
func TestFirstPieceOfAnAnswerInstead(t *testing.T) {
	clock := newHandClock()
	b := newDownBench(t, func(c *Config) { c.Now = clock.now })
	b.cloud.behave(func(w http.ResponseWriter, _ *http.Request) {
		clock.advance(2 * time.Second)
		w.WriteHeader(http.StatusBadGateway)
	})
	b.own.behave(func(w http.ResponseWriter, _ *http.Request) {
		clock.advance(3 * time.Second)
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, chatStream)
	})
	if code, raw := b.chat("", strings.Replace(downAsk, `"messages"`, `"stream":true,"messages"`, 1)); code != http.StatusOK {
		t.Fatalf("%d %s", code, raw)
	}
	p := b.pairs()
	if len(p) != 2 || p[0].a.First != nil || p[1].a.First == nil || *p[1].a.First != 3000 {
		t.Fatalf("first_ms: %+v", p)
	}
	if s := metricOf(b.g.Metrics(), "esgate_first_token_seconds_sum", "route", "/cloud", "to", "local"); s != 7 { // облако спрошено дважды
		t.Errorf("the person waited %v s by the metric, want 7", s)
	}
}
