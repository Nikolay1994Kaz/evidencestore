package llmgate

// Облако недоступно — своя модель: края правила (P-1105…P-1109, P-1123…P-1130).
// Само правило — down_test.go.

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/policy"
)

const (
	claudeStart = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":5}}}\n\n"
	claudePing  = "event: ping\ndata: {\"type\":\"ping\"}\n\n"
	claudeWord  = "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"слово\"}}\n\n"
	claudeStop  = "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	claudeBusy  = "event: error\ndata: " + overloaded + "\n\n"

	opus = "claude-opus-5-6"
)

func noRules(c *Config) { c.Rules = nil }

// sse пишет события потока, и сразу — в сеть.
func sse(w http.ResponseWriter, events ...string) {
	w.Header().Set("Content-Type", "text/event-stream")
	for _, e := range events {
		io.WriteString(w, e)
	}
	w.(http.Flusher).Flush()
}

// claudeStream — запрос Claude Code потоком: ответ, пока он идёт.
func (b *downBench) claudeStream(session string) *http.Response {
	b.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, b.front.URL+"/claude/v1/messages", strings.NewReader(strings.Replace(claudeAsk, `{"model"`, `{"stream":true,"model"`, 1)))
	req.Header.Set("x-es-token", b.tk.nikolay)
	req.Header.Set(headerSession, session)
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	b.t.Cleanup(func() { resp.Body.Close() })
	return resp
}

// question — вопрос Chat Completions без правил и пометок; body — вместо
// обычного.
func (b *downBench) question(body string, hdr ...string) (int, string) {
	b.t.Helper()
	h := map[string]string{"x-es-token": b.tk.nikolay}
	for i := 0; i < len(hdr); i += 2 {
		h[hdr[i]] = hdr[i+1]
	}
	resp, raw := b.post("/codex/chat/completions", cmp.Or(body, downAsk), h)
	return resp.StatusCode, string(raw)
}

// quiet — ни один запрос не идёт: их квитанции легли.
func (b *downBench) quiet() {
	b.t.Helper()
	eventually(b.t, "no request is under way", func() bool { return b.g.stats.inFlight.Load() == 0 })
}

// door — дверь, у которой ждут обработчики, и чем её открыть. Тест упал раньше —
// она откроется в конце, и остановка сервера их не ждёт.
func door(t *testing.T) (shut <-chan struct{}, open func()) {
	c := make(chan struct{})
	open = sync.OnceFunc(func() { close(c) })
	t.Cleanup(open)
	return c, open
}

// ⭐ Субагент — разговор сам по себе (P-1106): история у него своя, а сеанс общий.
// Отказала его модель, и ответила ему своя — у неё остаётся он один, а не
// разговор, из которого его позвали. И наоборот.
func TestDownASubagentIsAConversationOfItsOwn(t *testing.T) {
	b := newDownBench(t, noRules)
	b.times(func(d *downTimes) { d.agents = 0 })
	sub := func(id string) []string { return []string{headerClass, "subagent", headerAgentID, id} }
	ask := func(what, name string, status int64, hdr ...string) {
		t.Helper()
		b.cloud.status.Store(status)
		code, raw := b.claude("s", hdr...)
		want(t, what, name, code, raw)
	}
	ask("the conversation begins", "cloud", 0)
	ask("the cloud refuses its subagent", "own", 529, sub("agent-7")...)
	ask("the conversation goes on", "cloud", 0)
	ask("the subagent goes on", "own", 0, sub("agent-7")...)
	ask("another subagent", "cloud", 0, sub("agent-8")...)
	ask("the cloud refuses the conversation", "own", 529)
	ask("the conversation stays", "own", 0)
	ask("its next subagent", "cloud", 0, sub("agent-9")...)
	p := b.pairs()
	if first, own := p[1], p[2]; first.q.AgentID != "agent-7" || own.q.AgentID != "agent-7" || own.q.Down == nil || own.q.Down.Of != first.q.Req {
		t.Errorf("the refused request of a subagent and its replacement: %+v; %+v", first.q, own.q)
	}
}

// ⭐ Разговор остаётся у своей модели с первым словом её ответа, не раньше
// (P-1107): ответа, которого не было, в истории разговора нет, и облако её
// примет.
func TestDownAConversationStaysFromTheFirstWord(t *testing.T) {
	broken := func(events ...string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			sse(w, events...)
			panic(http.ErrAbortHandler)
		}
	}
	slow := func(events ...string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			sse(w, events...)
			<-r.Context().Done()
		}
	}
	for _, c := range []struct {
		name  string
		own   http.HandlerFunc
		reads string // клиент дочитывает до этого и уходит; "" — читает всё
		stays bool
	}{
		{"an error instead of an answer", func(w http.ResponseWriter, r *http.Request) {
			sse(w, claudeStart, "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"api_error\",\"message\":\"out of memory\"}}\n\n")
		}, "", false},
		{"a break before the first word", broken(claudeStart, claudePing), "", false},
		{"a person who did not wait for the first word", slow(claudeStart), claudeStart, false},
		{"a break after the first word", broken(claudeStart, claudeWord), "", true},
		{"a person who has read the first word", slow(claudeStart, claudeWord), claudeStart + claudeWord, true},
		{"a stream that is no JSON", func(w http.ResponseWriter, r *http.Request) { sse(w, "data: слово\n\n") }, "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newDownBench(t, noRules)
			b.times(func(d *downTimes) { d.agents = 0 })
			b.net.Store(netRefused)
			b.own.behave(c.own)
			resp := b.claudeStream("s")
			if c.reads == "" {
				io.Copy(io.Discard, resp.Body)
			} else if _, err := io.CopyN(io.Discard, resp.Body, int64(len(c.reads))); err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			b.quiet()
			b.own.answer.Store(nil)
			b.net.Store(netOK)
			eventually(t, "the cloud is up", func() bool { return b.why("/claude") == "" })
			who := "cloud"
			if c.stays {
				who = "own"
			}
			code, raw := b.claude("s")
			want(t, "the next request of the conversation", who, code, raw)
		})
	}
}

// ⭐ Сеть пропала, а запрос ещё ждёт по старому соединению. Рвётся и оно — это не
// весть о том, что облако вернулось, и не отказ модели (P-1105).
func TestDownAnOldConnectionBreaksDuringAnOutage(t *testing.T) {
	for name, events := range map[string][]string{"before the headers": nil, "a stream without an answer yet": {claudeStart}} {
		t.Run(name, func(t *testing.T) {
			b := newDownBench(t, noRules)
			b.times(func(d *downTimes) { d.agents, d.tell = time.Second, 50*time.Millisecond })
			shut, open := door(t)
			b.cloud.behave(func(w http.ResponseWriter, r *http.Request) {
				if events != nil {
					sse(w, events...)
				}
				<-shut
				panic(http.ErrAbortHandler)
			})
			first := make(chan string, 1)
			go func() { code, raw := b.claude("s"); first <- fmt.Sprint(code, " ", raw) }()
			eventually(t, "a request is at the cloud", func() bool { return b.cloud.asked.Load() == 1 })
			b.net.Store(netRefused)
			eventually(t, "the administrator is told", func() bool {
				b.g.cloudLost(b.g.routes["/claude"]) // сети нет: узнают другие запросы, и после заголовков этого
				return len(b.events()) == 1
			})
			open()
			if got := <-first; !strings.Contains(got, "I am own") {
				t.Errorf("the broken request: %s", got)
			}
			if b.why("/claude") != WhyUnreachable || b.g.clouds.has("/claude", opus) {
				t.Errorf("the network is still gone: the route is %q, the model is blamed: %v", b.why("/claude"), b.g.clouds.has("/claude", opus))
			}
			knocks := b.dials.Load()
			eventually(t, "the probe goes on", func() bool { return b.dials.Load() > knocks+2 })
			if e := b.events(); len(e) != 1 {
				t.Errorf("the administrator is told, and nothing has changed: %+v", e[1:])
			}
			b.cloud.answer.Store(nil)
			b.net.Store(netOK)
			eventually(t, "the return is told once", func() bool { e := b.events(); return len(e) == 2 && e[1].Up })
		})
	}
}

// ⭐ По HTTP/2 все запросы идут одним соединением: оборвалось оно — и обрывов
// столько, сколько было запросов. Это один отказ, а не три подряд (P-1105).
func TestDownBreaksThatCameTogetherAreOne(t *testing.T) {
	b := newDownBench(t, noRules)
	b.times(func(d *downTimes) { d.burst = time.Minute })
	shut, open := door(t)
	b.cloud.behave(func(w http.ResponseWriter, r *http.Request) {
		<-shut
		panic(http.ErrAbortHandler)
	})
	var wg sync.WaitGroup
	for i := range 5 {
		wg.Go(func() {
			code, raw := b.question("")
			if code != 200 || !strings.Contains(raw, "I am own") {
				t.Errorf("question %d: %d %s", i, code, raw)
			}
		})
	}
	eventually(t, "five questions are at the cloud", func() bool { return b.cloud.asked.Load() == 5 })
	open()
	wg.Wait()
	b.cloud.answer.Store(nil)
	code, raw := b.question("")
	want(t, "the next question", "cloud", code, raw)
	// Обрывы порознь — каждый в счёт; отказ, который облако сказало само, — всегда.
	cut := func(n int) {
		for range n {
			b.g.cloudRefused(b.g.routes["/codex"], "gpt-5.2", WhyUnreachable)
		}
	}
	for i := range 3 {
		if why := b.why("/codex"); why != "" {
			t.Errorf("after %d breaks: %q", i, why)
		}
		b.age("/codex", time.Minute)
		cut(4)
	}
	if b.why("/codex") != WhyUnreachable {
		t.Errorf("after three breaks a minute apart: %q", b.why("/codex"))
	}
	b.refuse("/plain", "gpt-5.2", 529, 529, 529)
	if b.why("/plain") != "status 529" {
		t.Errorf("after three refusals at once: %q", b.why("/plain"))
	}
}

// ⭐ Отказ, который шёл долго: 504 и 524 — это чей-то истёкший срок (P-1108).
// Вопрос чата его не повторяет, а модель, которая отказывает, проба ждёт недолго
// — но только заголовков, и только у потока: начатый ответ идёт, сколько ему
// нужно. Модель, которая работает, ждут без срока.
func TestDownSlowRefusals(t *testing.T) {
	b := newDownBench(t, noRules)
	b.times(func(d *downTimes) {
		d.slow, d.trial, d.retry, d.agents = 50*time.Millisecond, 300*time.Millisecond, 0, 500*time.Millisecond
	})
	stream := strings.Replace(downAsk, `{"model"`, `{"stream":true,"model"`, 1)
	accept := []string{"Accept", "text/event-stream"}
	// after — облако молчит d, потом отвечает; ушли раньше — не отвечает.
	after := func(d time.Duration, h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(d):
				h(w, r)
			case <-r.Context().Done():
			}
		}
	}
	refuses := func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(524) }
	answers := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"type":"message","content":[{"type":"text","text":"I am cloud"}],"choices":[{"index":0,"message":{"role":"assistant","content":"I am cloud"},"finish_reason":"stop"}]}`)
	}
	b.cloud.behave(after(100*time.Millisecond, refuses))
	for i := range 3 {
		code, raw := b.question("", accept...)
		want(t, "the cloud refuses slowly", "own", code, raw)
		if n := b.cloud.asked.Load(); n != int64(i+1) {
			t.Fatalf("after question %d the cloud was asked %d times: a slow refusal is not repeated", i+1, n)
		}
	}
	// Модель недоступна, вопрос её пробует, а она молчит.
	b.cloud.behave(after(5*time.Second, answers))
	code, raw := b.question(stream)
	if code != 200 || !strings.Contains(raw, "штук") {
		t.Errorf("a trial of a silent model: %d %s; want the stream of the own model", code, raw)
	}
	code, raw = b.question("", accept...)
	want(t, "the same, and only the header asks for a stream", "own", code, raw)
	// Без потока заголовки приходят с последним словом: срока нет.
	b.cloud.behave(after(600*time.Millisecond, answers))
	code, raw = b.question("")
	want(t, "a question that asks for no stream", "cloud", code, raw)
	code, raw = b.question("", accept...)
	want(t, "a model that is not down", "cloud", code, raw)
	// Заголовки пришли в срок, ответ идёт дольше.
	b.refuse("/codex", "gpt-5.2", 529, 529, 529)
	b.cloud.behave(func(w http.ResponseWriter, r *http.Request) {
		sse(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"I am \"}}]}\n\n")
		time.Sleep(600 * time.Millisecond)
		sse(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"cloud\"}}]}\n\ndata: [DONE]\n\n")
	})
	if code, raw = b.question(stream); code != 200 || !strings.HasSuffix(raw, "[DONE]\n\n") || b.why("/codex") != "" {
		t.Errorf("an answer longer than the trial: %d %q; the model is %q", code, raw, b.why("/codex"))
	}
	// Агент: первый отказ медленный, дальше у каждой попытки тот же срок.
	asked := b.cloud.asked.Load()
	b.cloud.behave(func(w http.ResponseWriter, r *http.Request) {
		if b.cloud.asked.Load() == asked+1 {
			after(100*time.Millisecond, refuses)(w, r)
			return
		}
		after(5*time.Second, answers)(w, r)
	})
	code, raw = b.claude("s", accept...)
	want(t, "an agent", "own", code, raw)
	if p := b.pairs(); p[4].a.Status != 524 || p[6].a.Status != 0 || p[6].a.Error != "upstream-broke-off" || p[7].q.Down == nil || p[7].q.Down.Of != p[6].q.Req {
		t.Errorf("a slow refusal: %+v; the trial and its replacement: %+v; %+v", p[4].a, p[6], p[7].q.Down)
	}
}

// Срок пробы вышел раньше, чем запрос ушёл, — в общем соединении HTTP/2 не
// нашлось места: это тоже «не отвечает», а не негодный запрос (P-1108).
func TestDownATrialThatEndedBeforeTheRequestLeft(t *testing.T) {
	w := newWire(NewTransport(), slog.New(slog.DiscardHandler))
	ask := func(cause error) fault {
		ctx, cancel := context.WithCancelCause(context.Background())
		cancel(cause)
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://127.0.0.1:9/", nil)
		_, err := w.RoundTrip(req)
		return faultOf(err)
	}
	if f := ask(errTrial); f != brokeOff {
		t.Errorf("the time of a trial is over: %v, want %v", f, brokeOff)
	}
	if f := ask(nil); f != notSent {
		t.Errorf("the client has left: %v, want %v", f, notSent)
	}
}

// ⭐ Ответы шли, и посреди них облако сказало о перегрузке — всем сразу. Модель
// отвечала: недоступной она от этого не становится (P-1123).
func TestDownOverloadInTheMiddleOfSeveralAnswers(t *testing.T) {
	b := newDownBench(t, noRules)
	shut, open := door(t)
	b.cloud.behave(func(w http.ResponseWriter, r *http.Request) {
		sse(w, claudeStart, claudeWord)
		<-shut
		sse(w, claudeBusy)
	})
	var wg sync.WaitGroup
	var begun atomic.Int64
	for i := range 4 {
		resp := b.claudeStream(fmt.Sprint("s", i))
		wg.Go(func() {
			if _, err := io.CopyN(io.Discard, resp.Body, int64(len(claudeStart+claudeWord))); err == nil {
				begun.Add(1)
			}
			if raw, err := io.ReadAll(resp.Body); err != nil || string(raw) != claudeBusy {
				t.Errorf("the rest of the answer: %q %v", raw, err)
			}
		})
	}
	eventually(t, "four answers have begun", func() bool { return begun.Load() == 4 })
	open()
	wg.Wait()
	b.quiet()
	if why := b.why("/claude"); why != "" || b.g.clouds.has("/claude", opus) {
		t.Errorf("answers that broke in the middle made the model %q", why)
	}
}

// ⭐ Модель думает, а облако держит соединение пингами: дольше downTimes.hold шлюз
// их не копит, и дальше клиент видит поток, каким он идёт (P-1109).
func TestDownTheBeginningIsNotHeldForever(t *testing.T) {
	read := func(t *testing.T, resp *http.Response, want string) {
		t.Helper()
		buf := make([]byte, len(want))
		if _, err := io.ReadFull(resp.Body, buf); err != nil || string(buf) != want {
			t.Fatalf("the client got %q, %v; want %q", buf, err, want)
		}
	}
	begin := func(t *testing.T) (b *downBench, resp *http.Response, says chan string) {
		b = newDownBench(t, noRules)
		b.times(func(d *downTimes) { d.hold = 100 * time.Millisecond })
		b.refuse("/claude", opus, 529, 529)
		says = make(chan string)
		b.cloud.behave(func(w http.ResponseWriter, r *http.Request) {
			sse(w, claudeStart, claudePing)
			for {
				select {
				case e, ok := <-says:
					if !ok {
						return
					}
					sse(w, e)
				case <-r.Context().Done():
					return
				}
			}
		})
		resp = b.claudeStream("s") // заголовки пришли, а ответ и не начинался
		read(t, resp, claudeStart+claudePing)
		says <- claudePing
		read(t, resp, claudePing)
		return b, resp, says
	}
	t.Run("the answer comes", func(t *testing.T) {
		b, resp, says := begin(t)
		says <- claudeWord
		read(t, resp, claudeWord)
		says <- claudeStop
		close(says)
		if rest, err := io.ReadAll(resp.Body); err != nil || string(rest) != claudeStop {
			t.Errorf("the end: %q %v", rest, err)
		}
		b.quiet()
		all := claudeStart + claudePing + claudePing + claudeWord + claudeStop
		if p := b.pairs(); len(p) != 1 || p[0].a.Answer != "слово" || !p[0].a.Complete || p[0].a.SHA256 != sum([]byte(all)) {
			t.Errorf("the receipt: %+v", p)
		}
		if b.g.clouds.has("/claude", opus) {
			t.Errorf("the model has answered, and its refusals are remembered")
		}
	})
	t.Run("an overload comes", func(t *testing.T) {
		b, resp, says := begin(t)
		says <- claudeBusy
		close(says)
		if rest, err := io.ReadAll(resp.Body); err != nil || string(rest) != claudeBusy {
			t.Errorf("the end: %q %v", rest, err)
		}
		if b.why("/claude") != WhyOverloaded {
			t.Errorf("the third refusal in a row, and the model is %q", b.why("/claude"))
		}
	})
	t.Run("the client leaves", func(t *testing.T) {
		b, resp, _ := begin(t)
		resp.Body.Close()
		b.quiet()
		if p := b.pairs(); len(p) != 1 || p[0].a.Status != 200 || p[0].a.Complete || p[0].a.Bytes != int64(len(claudeStart+claudePing+claudePing)) {
			t.Errorf("the receipt: %+v", p)
		}
	})
}

// lateBody — чтение кончается, когда тело закрыли, и не сразу.
type lateBody struct {
	closed chan struct{}
	read   atomic.Bool
}

func (b *lateBody) Read([]byte) (int, error) {
	<-b.closed
	time.Sleep(50 * time.Millisecond)
	b.read.Store(true)
	return 0, io.ErrClosedPipe
}

func (b *lateBody) Close() error { close(b.closed); return nil }

// Клиент получил начало потока и ушёл, а чтение ещё идёт: закрытие его дождалось —
// оно пишет туда, откуда сейчас возьмут квитанцию ответа.
func TestDownAHeldStreamIsClosedAfterItsRead(t *testing.T) {
	b := newDownBench(t)
	b.times(func(d *downTimes) { d.hold = time.Millisecond })
	body := &lateBody{closed: make(chan struct{})}
	ex := &exchange{g: b.g, kind: kindMessages, watch: newWatcher(kindMessages, "text/event-stream", "", true, 0)}
	resp := &http.Response{Body: body}
	if err := ex.begin(resp, body); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !body.read.Load() {
		t.Error("the body is closed, and its read goes on")
	}
}

// Поток, который кончился, не начав ответа, — обрыв, пусть и вежливый: клиент
// получает ответ своей модели, а не пустоту (P-1129). Пустой ответ чата — ответ.
func TestDownAStreamWithoutAnAnswer(t *testing.T) {
	b := newDownBench(t, noRules)
	b.times(func(d *downTimes) { d.agents = 0 })
	for i, events := range [][]string{nil, {claudeStart, claudePing}, {claudeStart}} {
		if b.why("/claude") != "" {
			t.Errorf("after %d streams without an answer: %q", i, b.why("/claude"))
		}
		b.cloud.behave(func(w http.ResponseWriter, r *http.Request) { sse(w, events...) })
		code, raw := b.claude(fmt.Sprint("s", i))
		want(t, fmt.Sprintf("the stream %q", events), "own", code, raw)
	}
	if b.why("/claude") != WhyUnreachable {
		t.Errorf("after three of them: %q", b.why("/claude"))
	}
	if p := b.pairs()[0]; p.a.Status != 0 || p.a.Error != "upstream-broke-off" {
		t.Errorf("the attempt: %+v", p.a)
	}
	const done, wrong = "data: [DONE]\n\n", "data: {\"error\":{\"type\":\"invalid_request_error\"}}\n\n"
	for _, c := range []struct {
		name, stream string
		answered     bool
	}{{"an empty answer", done, true}, {"an error of another kind", wrong + done, false}} {
		b.g.cloudAnswered(b.g.routes["/codex"], "gpt-5.2")
		b.refuse("/codex", "gpt-5.2", 529, 529)
		b.cloud.behave(func(w http.ResponseWriter, r *http.Request) { sse(w, c.stream) })
		if code, raw := b.question(""); code != 200 || raw != c.stream {
			t.Errorf("%s of the chat: %d %q; want it as it came", c.name, code, raw)
		}
		b.quiet()
		if answered := !b.g.clouds.has("/codex", "gpt-5.2"); answered != c.answered {
			t.Errorf("%s: the model has answered: %v, want %v", c.name, answered, c.answered)
		}
	}
}

// dayLimit — предел n в сутки на /claude вместо 20.
func dayLimit(t *testing.T, n int) func(*Config) {
	return func(c *Config) {
		path := filepath.Join(t.TempDir(), "rules.json")
		body := strings.Replace(downRules, `"route": "/claude", "limit": "20/day"`, fmt.Sprintf(`"route": "/claude", "limit": "%d/day"`, n), 1)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil || body == downRules {
			t.Fatal("the limit was not replaced: ", err)
		}
		f, err := policy.Load(path, policy.Options{Service: "llm", Check: RulesCheck(c.Routes)})
		if err != nil {
			t.Fatal(err)
		}
		c.Rules = f
	}
}

// ⭐ Предел суток исчерпан — ждать облака незачем и агенту (P-1124): вернётся оно
// — ему откажет предел.
func TestDownAgentOverTheLimitGoesAtOnce(t *testing.T) {
	for name, down := range map[string]func(b *downBench){
		"the model refuses": func(b *downBench) { b.refuse("/claude", opus, 529, 529, 529) },
		"no connection":     func(b *downBench) { b.net.Store(netRefused); b.g.cloudLost(b.g.routes["/claude"]) },
	} {
		t.Run(name, func(t *testing.T) {
			b := newDownBench(t, dayLimit(t, 1))
			b.times(func(d *downTimes) { d.agents = 30 * time.Second })
			code, raw := b.claude("first")
			want(t, "the only request of the day", "cloud", code, raw)
			down(b)
			start := time.Now()
			code, raw = b.claude("second")
			want(t, "the limit is used up", "own", code, raw)
			if d := time.Since(start); d > 20*time.Second {
				t.Errorf("the agent waited %v for a cloud it may not use today", d)
			}
			if p := b.pairs()[1]; p.q.Down == nil || p.q.Down.Of != "" || p.q.Policy.Count != 0 {
				t.Errorf("the receipt: %+v %+v", p.q.Down, p.q.Policy)
			}
		})
	}
}

// ⭐ Запрос ждал облако через полночь: место он берёт в счёте новых суток, и счёт
// остальных цел (P-1126).
func TestDownHeldOverMidnight(t *testing.T) {
	var clock atomic.Pointer[time.Time]
	set := func(d, h, m, s int) {
		at := time.Date(2026, 12, d, h, m, s, 0, time.UTC)
		clock.Store(&at)
	}
	set(27, 23, 59, 55)
	b := newDownBench(t, func(c *Config) {
		dayLimit(t, 1)(c)
		c.Location, c.Now = time.UTC, func() time.Time { return *clock.Load() }
	})
	b.times(func(d *downTimes) { d.agents, d.quick = 2*time.Minute, time.Hour }) // пойдёт, когда облако ответит другому
	b.refuse("/claude", opus, 529, 529, 529)
	done := make(chan string, 1)
	go func() { code, raw := b.claude("s"); done <- fmt.Sprint(code, " ", raw) }()
	eventually(t, "the agent waits for the cloud", func() bool { return b.g.stats.inFlight.Load() == 1 })
	time.Sleep(100 * time.Millisecond)
	set(28, 0, 0, 5)
	for i := range 3 {
		code, raw := b.chat("", downAsk)
		want(t, fmt.Sprint("question ", i+1, " of 3 of the new day"), "cloud", code, raw)
	}
	b.g.cloudAnswered(b.g.routes["/claude"], opus)
	if got := <-done; !strings.Contains(got, "I am cloud") {
		t.Fatalf("the agent: %s", got)
	}
	if code, raw := b.chat("", downAsk); code != http.StatusForbidden {
		t.Errorf("question 4 of 3: %d %s; the count of the new day is gone", code, raw)
	}
	if code, raw := b.claude("s2"); code != http.StatusForbidden {
		t.Errorf("the second request of the agent in the new day, and the limit is one: %d %s", code, raw)
	}
}

// ⭐ Своя модель не отвечает, и отказ называет, чего нет на самом деле (P-1125):
// разговор, который остался у неё, облако уже не ждёт — оно отвечает, а новый
// разговор пойдёт туда.
func TestDownWhatARefusalSaysWhenTheOwnModelIsGone(t *testing.T) {
	b := newDownBench(t, noRules)
	b.times(func(d *downTimes) { d.agents, d.probe, d.quick = 0, time.Hour, time.Hour })
	b.ownGone.Store(true)
	b.g.clouds.talks.mark(talkOf("nikolay", "s", ""), time.Now())
	says := func(what, session, text string) {
		t.Helper()
		if code, raw := b.claude(session); code != http.StatusBadGateway || !strings.Contains(raw, text) {
			t.Errorf("%s: %d %s; want %q", what, code, raw, text)
		}
	}
	says("the cloud answers", "s", ownGoneText)
	if b.cloud.asked.Load() != 0 {
		t.Errorf("a conversation of the own model went to the cloud")
	}
	b.net.Store(netRefused)
	b.g.cloudLost(b.g.routes["/claude"])
	says("the cloud is gone too", "s", localTooText)
	says("a new conversation, the cloud is gone", "s2", localTooText)
}

// ⭐ Сколько люди ждут ответа, показатель говорит вместе с ожиданием облака — знал
// ли шлюз о беде до запроса или узнал по нему (P-1127).
func TestDownTheWaitIsInTheTimeOfAnswers(t *testing.T) {
	for name, known := range map[string]bool{"the outage is known": true, "the request finds it out": false} {
		t.Run(name, func(t *testing.T) {
			b := newDownBench(t, noRules)
			b.times(func(d *downTimes) { d.agents = 700 * time.Millisecond })
			b.net.Store(netRefused)
			if known {
				b.g.cloudLost(b.g.routes["/claude"])
			}
			code, raw := b.claude("s")
			want(t, "the wait is over", "own", code, raw)
			b.quiet()
			waited := 0.0
			for _, f := range b.g.Metrics() {
				for _, s := range f.Samples {
					if f.Name == "esgate_answer_seconds" && strings.HasSuffix(s.Suffix, "sum") {
						waited += s.Value
					}
				}
			}
			if waited < 0.6 || waited > 20 {
				t.Errorf("the person waited 0.7 seconds and a little more, and the graph says %.3f", waited)
			}
		})
	}
}

// Модель, которую всю ночь никто не спрашивал: весть о том, что она отвечает,
// называет и последний отказ (P-1128). Соединение шлюз пробует сам.
func TestDownAnOutageOverTheNight(t *testing.T) {
	b := newDownBench(t)
	b.refuse("/codex", "gpt-5.2", 529, 529, 529)
	b.age("/codex", 2*time.Minute)
	b.refuse("/codex", "gpt-5.2", 529)
	b.age("/codex", 15*time.Hour)
	b.heard("/codex", "gpt-5.2", 200)
	e := b.events()
	if len(e) != 2 || !e[1].Up {
		t.Fatalf("events: %+v", e)
	}
	if since, last := e[1].At.Sub(e[1].Since), e[1].At.Sub(e[1].Last); since < 15*time.Hour+2*time.Minute || last < 15*time.Hour || last > 15*time.Hour+time.Minute {
		t.Errorf("the outage began %v ago, its last refusal was %v ago", since, last)
	}
	route := b.g.routes["/cloud"]
	b.net.Store(netRefused) // иначе проба шлюза, начатая этим же обрывом, успевает раньше теста
	b.g.cloudLost(route)
	b.age("/cloud", 2*time.Minute)
	b.g.cloudLost(route)
	b.g.cloudFound(route)
	if e = b.events(); len(e) != 4 || !e[3].Up || !e[3].Last.IsZero() {
		t.Errorf("no connection for two minutes: %+v", e[2:])
	}
}
