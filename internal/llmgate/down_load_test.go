package llmgate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/policy"
)

// loadPatience — сколько ждёт ответа тот, кто не уходит: ответ здесь должен быть, а не
// быть скоро. Квитанции ложатся на диск по очереди, и на машине с медленным диском
// (бывают такие и среди машин CI с Windows) в этой очереди стоят и по полминуты.
const loadPatience = 2 * time.Minute

// ⭐ Всё сразу и вразнобой: сеть то есть, то нет, облако отказывает, рвёт связь до
// ответа и посреди него, говорит о перегрузке в потоке, думает; люди и агенты
// спрашивают, часть уходит, не дождавшись, у части в вопросе личное. Что бы ни
// вышло:
//   - личное в облако не попало, ключи клиента — к своей модели;
//   - кто дождался, получил ответ, а не отказ облака: своя модель работает;
//   - у каждого запроса одна квитанция ответа, у попытки — не больше одной
//     замены, и меняют только ту, на которую облако не ответило;
//   - предел суток считает вопросы, а не попытки.
func TestDownUnderARandomLoad(t *testing.T) {
	const iin, private = "900101300017", "ИИН клиента 900101300017, проверь договор"
	b := newDownBench(t, func(c *Config) {
		path := filepath.Join(t.TempDir(), "rules.json")
		if err := os.WriteFile(path, []byte(strings.NewReplacer("3/day", "9999/day", "20/day", "9999/day").Replace(downRules)), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := policy.Load(path, policy.Options{Service: "llm", Check: RulesCheck(c.Routes)})
		if err != nil {
			t.Fatal(err)
		}
		c.Rules = f
	})
	b.times(func(d *downTimes) {
		d.agents, d.first, d.quick, d.probe, d.retry = 60*time.Millisecond, 3*time.Millisecond, 10*time.Millisecond, 20*time.Millisecond, 30*time.Millisecond
	})
	answer := func(m *fakeModel, w http.ResponseWriter, body []byte) {
		w.Header().Set("Content-Type", "application/json")
		if !bytes.Contains(body, []byte(`"stream":true`)) {
			fmt.Fprintf(w, `{"type":"message","content":[{"type":"text","text":"I am %[1]s"}],"choices":[{"index":0,"message":{"content":"I am %[1]s"},"finish_reason":"stop"}],"stop_reason":"end_turn"}`, m.name)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: {\"type\":\"response.created\"}\n\n")
		w.(http.Flusher).Flush()
		fmt.Fprintf(w, "data: {\"type\":\"response.output_text.delta\",\"delta\":\"I am %s\"}\n\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n", m.name)
	}
	var cut atomic.Int64 // ответов, оборванных посреди: их клиент видит
	guard := func(m *fakeModel, next func(http.ResponseWriter, *http.Request, []byte)) {
		h := func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if m.name == "cloud" && bytes.Contains(body, []byte(iin)) {
				t.Errorf("private data in the cloud: %s", body)
			}
			if r.Header.Get("X-Es-Token") != "" || r.Header.Get("X-Openwebui-User-Email") != "" || m.name == "own" && strings.Contains(r.Header.Get("Authorization"), "sk-") {
				t.Errorf("%s got headers that are not for it: %v", m.name, r.Header)
			}
			next(w, r, body)
		}
		m.srv.Config.Handler = http.HandlerFunc(h)
	}
	guard(b.own, func(w http.ResponseWriter, _ *http.Request, body []byte) { answer(b.own, w, body) })
	guard(b.cloud, func(w http.ResponseWriter, r *http.Request, body []byte) {
		switch rand.IntN(10) {
		case 0, 1, 2:
			w.WriteHeader([]int{503, 529, 530}[rand.IntN(3)])
			io.WriteString(w, overloaded)
		case 3: // оборвалось до заголовков
			panic(http.ErrAbortHandler)
		case 4: // посреди ответа
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", "1000")
			io.WriteString(w, `{"choices":[`)
			w.(http.Flusher).Flush()
			cut.Add(1)
			panic(http.ErrAbortHandler)
		case 5:
			w.Header().Set("Content-Type", "text/event-stream")
			if strings.HasSuffix(r.URL.Path, "/responses") {
				io.WriteString(w, "data: {\"type\":\"response.created\"}\n\ndata: {\"type\":\"response.failed\",\"response\":{\"error\":{\"code\":\"server_is_overloaded\"}}}\n\n")
				return
			}
			io.WriteString(w, "data: "+overloaded+"\n\n")
		case 6:
			time.Sleep(time.Duration(rand.IntN(40)) * time.Millisecond)
			answer(b.cloud, w, body)
		default:
			answer(b.cloud, w, body)
		}
	})

	stop := make(chan struct{})
	var flap, all sync.WaitGroup
	flap.Go(func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(time.Duration(10+rand.IntN(60)) * time.Millisecond):
				b.net.Store(int32(rand.IntN(2)))
			}
		}
	})
	ask := func(path, body string, hdr map[string]string) {
		stays, patience := rand.IntN(4) > 0, loadPatience
		if !stays { // не дождётся
			patience = time.Duration(1+rand.IntN(50)) * time.Millisecond
		}
		ctx, cancel := context.WithTimeout(context.Background(), patience)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, b.front.URL+path, strings.NewReader(body))
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			if stays {
				t.Errorf("%s: %v", path, err)
			}
			return
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		if !stays {
			return
		}
		if resp.StatusCode != 200 || bytes.Contains(raw, []byte("overloaded")) {
			t.Errorf("%s: %d %s", path, resp.StatusCode, raw)
		}
		if err != nil && !strings.Contains(string(raw), `{"choices":[`) {
			t.Errorf("%s: the answer broke off: %v %s", path, err, raw)
		}
	}
	for i := range 12 {
		all.Go(func() {
			for n := range 20 {
				if t.Failed() {
					return
				}
				hidden := func(body, text string) string {
					if rand.IntN(5) == 0 {
						return strings.Replace(body, text, private, 1)
					}
					return body
				}
				switch i % 3 {
				case 0:
					h := asWebUI(b.tk.webui, fmt.Sprintf("p%d@office.kz", i), encStaff, idStaff)
					h["Authorization"], h["X-OpenWebUI-Chat-Id"] = "Bearer sk-cloud-key", fmt.Sprintf("chat-%d-%d", i, n)
					ask("/cloud/chat/completions", hidden(downAsk, "сколько будет 2+2?"), h)
				case 1:
					ask("/claude/v1/messages", hidden(claudeAsk, "почини тест"), map[string]string{"x-es-token": b.tk.nikolay, "Authorization": "Bearer sk-ant-oat01-secret", headerSession: fmt.Sprintf("s-%d-%d", i, n/3)})
				default:
					ask("/codex/responses", hidden(`{"model":"gpt-5.2-codex","stream":true,"input":"почини тест"}`, "почини тест"), map[string]string{"x-es-token": b.tk.nikolay, "Authorization": "Bearer sk-proj-secret", "session-id": fmt.Sprintf("c-%d-%d", i, n/3)})
				}
			}
		})
	}
	all.Wait()
	close(stop)
	flap.Wait()
	b.front.Close() // запросы тех, кто ушёл, могли ещё не дойти до шлюза
	b.wait()

	type sent struct {
		q        requestBody
		a        responseBody
		user     string
		answered int
		replaced int
	}
	seen, order := map[string]*sent{}, []string{}
	for _, r := range b.chain() {
		if r.Step == StepRequest {
			seen[r.Request.Req] = &sent{q: r.Request, user: r.Action}
			order = append(order, r.Request.Req)
			continue
		}
		x := seen[r.Response.Req]
		x.a, x.answered = r.Response, x.answered+1
	}
	var again, moved, stuck int
	for _, id := range order {
		x := seen[id]
		if x.answered != 1 {
			t.Errorf("%s: %d receipts of the answer", id, x.answered)
		}
		if x.a.Tries > 1 {
			again++
		}
		d := x.q.Down
		if d == nil {
			continue
		}
		if x.q.Private != nil || x.a.Tries > 1 {
			t.Errorf("%s: an own model's answer with %+v, %d tries", id, x.q.Private, x.a.Tries)
		}
		if d.Sticky {
			stuck++
		}
		if d.Of == "" {
			continue
		}
		moved++
		of := seen[d.Of]
		if of == nil || of.q.Down != nil || of.q.Private != nil || of.user != x.user || of.q.Session != x.q.Session {
			t.Fatalf("%s: in place of a request that is not its own: %+v", id, of)
		}
		if of.replaced++; of.replaced > 1 {
			t.Errorf("%s: %d replacements", d.Of, of.replaced)
		}
		if why := of.a; !(why.Error == "upstream-unreachable" || why.Error == "upstream-broke-off" || downStatus(why.Status) || slices.Contains(overloads, why.Error)) || why.Complete && why.Status == 200 {
			t.Errorf("%s is replaced, and the cloud did answer it: %+v", d.Of, why)
		}
	}
	taken := map[countKey]int{}
	for _, x := range seen {
		if x.q.Policy != nil && x.q.Policy.Count > 0 && x.replaced == 0 {
			taken[countKey{x.user, x.q.Route}]++
		}
	}
	for k, n := range b.g.counts.n {
		if taken[k] != n {
			t.Errorf("%+v: %d taken of the day, %d questions in the journal", k, n, taken[k])
		}
	}
	if len(order) < 200 || again < 8 || moved < 8 || stuck < 2 || cut.Load() < 2 {
		t.Errorf("the load is not one: %d requests, %d asked again, %d answered by the own model instead, %d of conversations that stay, %d cut", len(order), again, moved, stuck, cut.Load())
	}
	t.Logf("%d requests, %d asked again, %d answered by the own model instead, %d of conversations that stay, %d cut", len(order), again, moved, stuck, cut.Load())
}

// flapping — посредник TCP: рвёт все соединения разом (cut) и не держит новых,
// пока сети нет (up).
type flapping struct {
	net.Listener
	to string
	up atomic.Bool
	mu sync.Mutex
	cs map[net.Conn]bool
}

func newFlapping(t *testing.T, to string) *flapping {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &flapping{Listener: l, to: to, cs: map[net.Conn]bool{}}
	f.up.Store(true)
	t.Cleanup(func() { l.Close(); f.cut() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go f.carry(c)
		}
	}()
	return f
}

func (f *flapping) carry(c net.Conn) {
	defer c.Close()
	if !f.up.Load() {
		return
	}
	s, err := net.Dial("tcp", f.to)
	if err != nil {
		return
	}
	defer s.Close()
	f.mu.Lock()
	f.cs[c], f.cs[s] = true, true
	f.mu.Unlock()
	var wg sync.WaitGroup
	for _, p := range [][2]net.Conn{{c, s}, {s, c}} {
		wg.Go(func() { io.Copy(p[0], p[1]); p[0].Close() })
	}
	wg.Wait()
	f.mu.Lock()
	delete(f.cs, c)
	delete(f.cs, s)
	f.mu.Unlock()
}

func (f *flapping) cut() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for c := range f.cs {
		c.Close()
	}
}

// ⭐ То же настоящим транспортом и по HTTP/2, где запросы идут одним соединением и
// рвутся вместе, а сроки пробы и начала потока выходят на ходу. Кто дождался —
// получил ответ, пусть и оборванный; у каждого запроса одна квитанция ответа;
// горутин не осталось.
func TestDownUnderALoadOverHTTP2(t *testing.T) {
	tr := NewTransport()
	cloud := http2Cloud(t, tr, func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("a request over %s", r.Proto)
		}
		body, _ := io.ReadAll(r.Body)
		stream := bytes.Contains(body, []byte(`"stream":true`))
		begin := func() { sse(w, "data: {\"type\":\"response.created\"}\n\n") }
		think := func(ms int) { time.Sleep(time.Duration(rand.IntN(ms)) * time.Millisecond) }
		say := func() {
			if !stream {
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, `{"type":"message","content":[{"type":"text","text":"I am cloud"}],"choices":[{"index":0,"message":{"content":"I am cloud"},"finish_reason":"stop"}],"stop_reason":"end_turn"}`)
				return
			}
			begin()
			think(20)
			sse(w, "data: {\"type\":\"response.output_text.delta\",\"delta\":\"I am cloud\"}\n\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n")
		}
		switch rand.IntN(12) {
		case 0, 1:
			w.WriteHeader(529)
		case 2:
			panic(http.ErrAbortHandler)
		case 3:
			if stream {
				begin()
			}
			panic(http.ErrAbortHandler)
		case 4: // GOAWAY после ответа
			w.Header().Set("Connection", "close")
			say()
		case 5: // отказ, которого ждут
			think(60)
			w.WriteHeader(524)
		case 6:
			think(60)
			say()
		default:
			say()
		}
	})
	own, line := newFakeModel(t, "own"), newFlapping(t, cloud.Listener.Addr().String())
	b := newBench(t, nil, func(c *Config) {
		c.Transport = tr
		at := "https://" + line.Addr().String()
		c.Routes = []Route{
			{Path: "/openai", API: APIOpenAI, Upstream: mustURL(at + "/v1"), Private: mustURL(own.srv.URL + "/v1"), WhenDown: WhenDownLocal},
			{Path: "/anthropic", API: APIAnthropic, Upstream: mustURL(at), Private: mustURL(own.srv.URL), WhenDown: WhenDownLocal},
		}
	})
	const ms = time.Millisecond
	b.g.clouds.times = downTimes{agents: 80 * ms, first: 3 * ms, quick: 10 * ms, probe: 20 * ms, answer: 200 * ms, retry: 30 * ms,
		tell: time.Hour, stale: time.Minute, list: time.Second, burst: 5 * ms, slow: 20 * ms, trial: 30 * ms, hold: 10 * ms}
	before := runtime.NumGoroutine()
	stop := make(chan struct{})
	var flap, all sync.WaitGroup
	flap.Go(func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(time.Duration(20+rand.IntN(80)) * ms):
				if up := rand.IntN(2) == 0; up != line.up.Swap(up) && !up {
					line.cut()
				}
			}
		}
	})
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 32}}
	var clouds, owns, broke, silent atomic.Int64
	for i := range 15 {
		all.Go(func() {
			for n := range 20 {
				path, body, hdr := "/openai/chat/completions", downAsk, map[string]string{"x-es-user": "ivanov"}
				switch i % 3 {
				case 1:
					path, body = "/anthropic/v1/messages", claudeAsk
					hdr[headerSession] = fmt.Sprintf("s-%d-%d", i, n)
				case 2:
					path, body = "/openai/responses", `{"model":"gpt-5.2-codex","stream":true,"input":"почини тест"}`
					hdr["session-id"] = fmt.Sprintf("c-%d-%d", i, n)
				}
				stays, patience := rand.IntN(5) > 0, loadPatience
				if !stays {
					patience = time.Duration(1+rand.IntN(60)) * ms
				}
				ctx, cancel := context.WithTimeout(context.Background(), patience)
				req, _ := http.NewRequestWithContext(ctx, http.MethodPost, b.front.URL+path, strings.NewReader(body))
				for k, v := range hdr {
					req.Header.Set(k, v)
				}
				var raw []byte
				resp, err := client.Do(req)
				status := 0
				if err == nil {
					raw, err = io.ReadAll(resp.Body)
					resp.Body.Close()
					status = resp.StatusCode
				}
				cancel()
				switch {
				case !stays:
				case status == 0 && errors.Is(err, io.EOF):
					// Сеть пропала между заголовками ответа и телом: прокси рвёт связь раньше,
					// чем 200 уйдёт клиенту. Тоже обрыв, но редкий: до ответа рвётся иначе.
					silent.Add(1)
				case status != 200:
					t.Errorf("%s: %d %s %v", path, status, raw, err)
				case err != nil: // сеть пропала посреди ответа: это клиент видит
					broke.Add(1)
				case bytes.Contains(raw, []byte("I am cloud")):
					clouds.Add(1)
				case bytes.Contains(raw, []byte("I am own")):
					owns.Add(1)
				default:
					t.Errorf("%s: neither the cloud nor the own model: %s", path, raw)
				}
			}
		})
	}
	all.Wait()
	close(stop)
	flap.Wait()
	b.front.Close() // запросы тех, кто ушёл, могли ещё не дойти до шлюза
	b.wait()
	asked, answers, again := map[string]bool{}, map[string]int{}, 0
	for _, r := range b.chain() {
		if r.Step == StepRequest {
			asked[r.Request.Req] = true
			continue
		}
		answers[r.Response.Req]++
		if r.Response.Tries > 1 {
			again++
		}
	}
	for req := range asked {
		if answers[req] != 1 {
			t.Errorf("%s: %d receipts of the answer", req, answers[req])
		}
	}
	client.CloseIdleConnections()
	tr.CloseIdleConnections()
	line.cut()
	after := 0
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * ms) {
		if after = runtime.NumGoroutine(); after <= before+4 {
			break
		}
	}
	if after > before+4 {
		buf := make([]byte, 1<<20)
		t.Errorf("%d goroutines before, %d after\n%s", before, after, buf[:runtime.Stack(buf, true)])
	}
	if n := silent.Load(); n > 5 {
		t.Errorf("%d people saw nothing but the end of the connection", n)
	}
	if clouds.Load() < 20 || owns.Load() < 20 || again < 8 {
		t.Errorf("the load is not one: %d answers of the cloud, %d of the own model, %d asked again", clouds.Load(), owns.Load(), again)
	}
	t.Logf("%d requests in the journal, %d asked again; answers: %d of the cloud, %d of the own model, %d broke off, %d without a status", len(asked), again, clouds.Load(), owns.Load(), broke.Load(), silent.Load())
}
