package llmgate

// Облако недоступно — своя модель (down.go; DECISIONS, п. 148).

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/policy"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// fakeModel — поддельная модель: отвечает своим именем в формате пути.
type fakeModel struct {
	name string
	srv  *httptest.Server
	// status — каким отказом отвечает на запрос к модели; 0 — отвечает.
	status atomic.Int64
	// asked — запросов к модели, heads — проб (HEAD), lists — запросов списка.
	asked, heads, lists atomic.Int64
	// deaf — на пробу (HEAD) не отвечает, пока та не уйдёт.
	deaf atomic.Bool
	// answer — своё поведение вместо обычного ответа; nil — обычный.
	answer atomic.Pointer[http.HandlerFunc]

	mu   sync.Mutex
	last *http.Request // последний запрос к модели и его тело
	body []byte
	head *http.Request // последняя проба
}

const overloaded = `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`

func newFakeModel(t *testing.T, name string) *fakeModel {
	m := &fakeModel{name: name}
	m.srv = httptest.NewServer(m)
	t.Cleanup(m.srv.Close)
	return m
}

func (m *fakeModel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	switch r.Method {
	case http.MethodHead:
		m.heads.Add(1)
		m.mu.Lock()
		m.head = r
		m.mu.Unlock()
		if m.deaf.Load() {
			<-r.Context().Done()
			return
		}
		w.WriteHeader(http.StatusNotFound)
		return
	case http.MethodGet:
		m.lists.Add(1)
	default:
		m.asked.Add(1)
		m.mu.Lock()
		m.last, m.body = r, body
		m.mu.Unlock()
	}
	if a := m.answer.Load(); a != nil {
		(*a)(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if s := m.status.Load(); s != 0 {
		w.WriteHeader(int(s))
		io.WriteString(w, overloaded)
		return
	}
	switch {
	case strings.HasSuffix(r.URL.Path, "/models"):
		fmt.Fprintf(w, `{"object":"list","data":[{"id":"%s-model"}]}`, m.name)
	case strings.HasSuffix(r.URL.Path, "/chat/completions"):
		if bytes.Contains(body, []byte(`"stream":true`)) {
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, chatAnswerStream)
			return
		}
		fmt.Fprintf(w, `{"id":"c1","choices":[{"index":0,"message":{"role":"assistant","content":"I am %s"},"finish_reason":"stop"}]}`, m.name)
	case strings.HasSuffix(r.URL.Path, countTokens):
		io.WriteString(w, `{"input_tokens":7}`)
	case strings.HasSuffix(r.URL.Path, "/v1/messages"):
		fmt.Fprintf(w, `{"type":"message","content":[{"type":"text","text":"I am %s"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`, m.name)
	default:
		fmt.Fprintf(w, `{"id":"r1","object":"response","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"I am %s"}]}]}`, m.name)
	}
}

// seen — последний запрос к модели и его тело.
func (m *fakeModel) seen() (*http.Request, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.last, string(m.body)
}

func (m *fakeModel) behave(h http.HandlerFunc) { m.answer.Store(&h) }

// roundTripper — транспорт из функции.
type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Что с сетью между шлюзом и облаком.
const (
	netOK      = iota
	netRefused // соединение не принимают
	netSilent  // чёрная дыра: ни соединения, ни отказа
)

// downBench — шлюз, облако за сетью, которую можно оборвать, и своя модель.
// Маршруты с when_down: /cloud — чат (предел 3 в сутки), /claude — Claude Code
// (предел 20), /codex — Codex; /plain — без when_down.
type downBench struct {
	*bench
	cloud, own *fakeModel
	net        atomic.Int32
	ownGone    atomic.Bool  // своя модель соединения не принимает
	dials      atomic.Int64 // соединений к облаку, пока сети нет
	conns      atomic.Int64 // соединений, которые открылись
	tk         rulesTokens
	log        *logLines
	talk       string // разговор чата

	mu   sync.Mutex
	told []CloudEvent
}

const downRules = `{
  "groups": [{"name": "cloud", "service_groups": ["Сотрудники"]}, {"name": "programmers", "people": ["nikolay"]}],
  "rules": [
    {"service": "llm", "who": "cloud", "route": "/cloud", "limit": "3/day", "private": "local"},
    {"service": "llm", "who": "programmers", "route": "/claude", "limit": "20/day"},
    {"service": "llm", "who": "programmers", "route": "/codex"},
    {"service": "llm", "who": "*", "route": "/plain"}
  ]
}`

func newDownBench(t *testing.T, opts ...func(*Config)) *downBench {
	t.Helper()
	b := &downBench{cloud: newFakeModel(t, "cloud"), own: newFakeModel(t, "own"), talk: "chat-1"}
	at := func(m *fakeModel, path string) *url.URL {
		u, _ := url.Parse(m.srv.URL + path)
		return u
	}
	dir := t.TempDir()
	var sums [2]string
	b.tk.nikolay, sums[0] = users.NewToken()
	b.tk.webui, sums[1] = users.NewToken()
	usersPath, rulesPath := filepath.Join(dir, "users.json"), filepath.Join(dir, "rules.json")
	for path, body := range map[string]string{
		usersPath: `{"users": [{"name": "nikolay", "token_sha256": "` + sums[0] + `", "access": ["llm"]},` +
			`{"name": "webui", "token_sha256": "` + sums[1] + `", "access": ["llm"], "vouches": "X-OpenWebUI-User-Email", "from": ["127.0.0.1", "::1"]` + webuiGroups + `}]}`,
		rulesPath: downRules,
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	list, err := users.Load(usersPath, users.Options{Service: "llm"})
	if err != nil {
		t.Fatal(err)
	}
	tr := NewTransport()
	tr.DisableKeepAlives = true // каждый запрос — своё соединение: сеть обрывается для всех
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	cloudHost, ownHost := at(b.cloud, "").Host, at(b.own, "").Host
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == ownHost && b.ownGone.Load() {
			return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.ECONNREFUSED}
		}
		if addr == cloudHost {
			switch b.net.Load() {
			case netRefused:
				b.dials.Add(1)
				return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.ECONNREFUSED}
			case netSilent:
				b.dials.Add(1)
				select {
				case <-ctx.Done():
				case <-time.After(10 * time.Second): // срок соединения, как у NewTransport
				}
				return nil, &net.OpError{Op: "dial", Net: network, Err: os.ErrDeadlineExceeded}
			}
			b.conns.Add(1)
		}
		return dialer.DialContext(ctx, network, addr)
	}
	b.bench = newBench(t, func(http.ResponseWriter, *http.Request) { t.Error("the bench's own upstream was asked") }, func(c *Config) {
		c.Transport = tr
		c.Routes = []Route{
			{Path: "/cloud", API: APIOpenAI, Upstream: at(b.cloud, "/v1"), Private: at(b.own, "/v1"), PrivateModel: "own-model", WhenDown: WhenDownLocal},
			{Path: "/claude", API: APIAnthropic, Upstream: at(b.cloud, ""), Private: at(b.own, ""), PrivateModel: "own-model", WhenDown: WhenDownLocal},
			{Path: "/codex", API: APIOpenAI, Upstream: at(b.cloud, "/v1"), Private: at(b.own, "/v1"), WhenDown: WhenDownLocal},
			{Path: "/plain", API: APIOpenAI, Upstream: at(b.cloud, "/v1")},
			{Path: "/own", API: APIOpenAI, Upstream: at(b.own, "/v1"), Local: true},
		}
		c.Users, c.TokenHeader = list, "x-es-token"
		f, err := policy.Load(rulesPath, policy.Options{Service: "llm", Check: RulesCheck(c.Routes)})
		if err != nil {
			t.Fatal(err)
		}
		c.Rules = f
		c.CloudDown = func(e CloudEvent) {
			b.mu.Lock()
			defer b.mu.Unlock()
			b.told = append(b.told, e)
		}
		for _, o := range opts {
			o(c)
		}
	})
	t.Cleanup(b.wait) // с шлюзом кончаются и его пробы
	b.log = b.logTo()
	b.times(func(d *downTimes) {
		d.first, d.quick, d.probe = 2*time.Millisecond, 20*time.Millisecond, 20*time.Millisecond
		d.burst = 0 // обрывы здесь идут один за другим, а не разом
	})
	return b
}

// times меняет сроки шлюза; до запросов.
func (b *downBench) times(f func(*downTimes)) { f(&b.g.clouds.times) }

// age — всё, что шлюз знает об облаке маршрута, стало старше на d.
func (b *downBench) age(route string, d time.Duration) {
	c := b.g.clouds.of[route]
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, o := range append(slices.Collect(maps.Values(c.models)), &c.lost) {
		for _, at := range []*time.Time{&o.since, &o.last, &o.cut, &o.asked} {
			if !at.IsZero() {
				*at = at.Add(-d)
			}
		}
	}
}

// why — почему облако маршрута недоступно: до него не дошли или отказала
// какая-то его модель; "" — отвечает.
func (b *downBench) why(route string) string {
	c := b.g.clouds.of[route]
	c.mu.Lock()
	defer c.mu.Unlock()
	why := c.lost.why
	for _, o := range c.models {
		why = cmp.Or(why, o.why)
	}
	return why
}

// refuse — облако отказало модели model столько раз, сколько статусов.
func (b *downBench) refuse(route, model string, statuses ...int) {
	for _, status := range statuses {
		b.g.cloudRefused(b.g.routes[route], model, statusWhy(status))
	}
}

// heard — облако маршрута ответило на вопрос чата к модели model статусами.
func (b *downBench) heard(route, model string, statuses ...int) {
	for _, status := range statuses {
		ex := &exchange{g: b.g, kind: kindChat, model: model, path: "/chat/completions", watch: newWatcher(kindChat, "application/json", "", false, 0)}
		b.g.cloudSaid(b.g.routes[route], ex, &http.Response{StatusCode: status, Body: http.NoBody}, http.NoBody)
	}
}

func (b *downBench) events() []CloudEvent {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.told)
}

// lines — журнал шлюза.
func (b *downBench) lines() string {
	b.log.mu.Lock()
	defer b.log.mu.Unlock()
	return b.log.buf.String()
}

// said — слова ответа Chat Completions.
func said(t *testing.T, raw string) string {
	t.Helper()
	var a struct {
		Choices []struct{ Message struct{ Content string } }
	}
	if err := json.Unmarshal([]byte(raw), &a); err != nil || len(a.Choices) != 1 {
		t.Fatalf("not an answer: %v\n%s", err, raw)
	}
	return a.Choices[0].Message.Content
}

// eventually ждёт, пока cond не станет верным.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("not in 10 seconds: %s", what)
}

const downAsk = `{"model":"gpt-5.2","messages":[{"role":"user","content":"сколько будет 2+2?"}]}`

// chat — вопрос из чата за человека friend@office.kz; task — служебный запрос.
func (b *downBench) chat(task, body string) (int, string) {
	b.t.Helper()
	h := asWebUI(b.tk.webui, "friend@office.kz", encStaff, idStaff)
	h["Authorization"], h["X-OpenWebUI-Chat-Id"] = "Bearer sk-cloud-key", b.talk
	if task != "" {
		h["X-OpenWebUI-Task"] = task
	}
	resp, raw := b.post("/cloud/chat/completions", body, h)
	return resp.StatusCode, string(raw)
}

const claudeAsk = `{"model":"claude-opus-5-6","max_tokens":10,"messages":[{"role":"user","content":"почини тест"}]}`

// claude — запрос Claude Code в сеансе session; hdr — пары имя, значение.
func (b *downBench) claude(session string, hdr ...string) (int, string) {
	b.t.Helper()
	h := map[string]string{"x-es-token": b.tk.nikolay, "Authorization": "Bearer sk-ant-oat01-secret"}
	if session != "" {
		h[headerSession] = session
	}
	for i := 0; i < len(hdr); i += 2 {
		h[hdr[i]] = hdr[i+1]
	}
	resp, raw := b.post("/claude/v1/messages", claudeAsk, h)
	return resp.StatusCode, string(raw)
}

// codex — запрос Codex в сеансе session.
func (b *downBench) codex(session string) (int, string) {
	b.t.Helper()
	resp, raw := b.post("/codex/responses", `{"model":"gpt-5.2-codex","input":[{"role":"user","content":[{"type":"input_text","text":"почини тест"}]}]}`,
		map[string]string{"x-es-token": b.tk.nikolay, headerCodexSession: session})
	return resp.StatusCode, string(raw)
}

// want проверяет, что ответила модель name.
func want(t *testing.T, what, name string, code int, raw string) {
	t.Helper()
	if code != http.StatusOK || !strings.Contains(raw, "I am "+name) {
		t.Fatalf("%s: %d %s; want the answer of the model %q", what, code, raw, name)
	}
}

// pair — запрос и ответ на него из квитанций.
type pair struct {
	q requestBody
	a responseBody
}

// pairs — пары по порядку квитанций запроса; у каждой есть ответ.
func (b *downBench) pairs() []pair {
	b.t.Helper()
	recs := b.chain()
	var out []pair
	for _, r := range recs {
		if r.Step == StepRequest {
			out = append(out, pair{r.Request, responseTo(b.t, recs, r.Request.Req)})
		}
	}
	if len(out)*2 != len(recs) {
		b.t.Fatalf("%d receipts for %d requests", len(recs), len(out))
	}
	return out
}

// ⭐ До облака не дошли: вопрос чата тут же отвечает своя модель — под своим
// именем модели, без ключа облака и заголовков чата. Пока облака нет,
// следующий вопрос идёт к ней сразу, без попытки соединиться. В журнале —
// попытка со своим исходом и ответ своей модели с тем, кого он сменил.
func TestDownChatGoesToTheOwnModel(t *testing.T) {
	b := newDownBench(t)
	b.times(func(d *downTimes) { d.quick, d.probe = time.Hour, time.Hour })
	code, raw := b.chat("", downAsk)
	want(t, "the cloud is up", "cloud", code, raw)
	b.net.Store(netRefused)
	code, raw = b.chat("", downAsk)
	want(t, "the cloud is down", "own", code, raw)
	eventually(t, "the first probe", func() bool { return b.dials.Load() == 2 })
	code, raw = b.chat("", downAsk)
	want(t, "the cloud is known to be down", "own", code, raw)
	if n := b.dials.Load(); n != 2 { // попытка запроса и первая проба
		t.Errorf("%d dials to the cloud that is down, want 2: the request that found it out and the probe", n)
	}
	r, body := b.own.seen()
	if r.URL.Path != "/v1/chat/completions" || body != strings.Replace(downAsk, "gpt-5.2", "own-model", 1) {
		t.Errorf("the own model got %s %s", r.URL.Path, body)
	}
	for _, h := range []string{"Authorization", "X-Es-Token", "X-Openwebui-User-Email", "X-Openwebui-Chat-Id", "X-Idempotency-Key"} {
		if v, ok := r.Header[h]; ok {
			t.Errorf("the own model got %s: %q", h, v)
		}
	}
	m := b.g.Metrics()
	for _, c := range []struct {
		name   string
		labels []string
		want   float64
	}{
		{"esgate_cloud_down", []string{"route", "/cloud"}, 1},
		{"esgate_cloud_down", []string{"route", "/claude"}, 0}, // у каждого маршрута — своё
		{"esgate_cloud_down", []string{"route", "/plain"}, 0},
		{"esgate_cloud_down", []string{"route", "/own"}, -1}, // своя модель — не облако
		{"esgate_down_to_local_total", []string{"route", "/cloud", "why", "unreachable"}, 2},
		{"esgate_requests_total", []string{"route", "/cloud", "to", "cloud"}, 2},
		{"esgate_requests_total", []string{"route", "/cloud", "to", "local"}, 2},
		{"esgate_upstream_failures_total", []string{"route", "/cloud"}, 1},
	} {
		if got := metricOf(m, c.name, c.labels...); got != c.want {
			t.Errorf("%s%v = %v, want %v", c.name, c.labels, got, c.want)
		}
	}

	p := b.pairs()
	if b.log.count("its requests go to the office's own model") != 1 || b.log.count("it goes to the office's own model") != 1 || b.log.count("down=unreachable") != 2 {
		t.Errorf("the log:\n%s", b.lines())
	}
	if len(p) != 4 {
		t.Fatalf("%d pairs of receipts, want 4", len(p))
	}
	if p[0].q.Down != nil || p[0].q.Upstream == b.g.routes["/cloud"].Private.Host {
		t.Errorf("a question the cloud answered: %+v", p[0].q)
	}
	try, own, next := p[1], p[2], p[3]
	if try.q.Down != nil || try.q.Upstream != b.g.routes["/cloud"].Upstream.Host || try.a.Error != "upstream-unreachable" || try.a.Status != 0 {
		t.Errorf("the attempt: %+v %+v", try.q, try.a)
	}
	if own.q.Down == nil || *own.q.Down != (DownNote{Why: "unreachable", Of: try.q.Req}) || own.a.Status != 200 || own.a.Answer != "I am own" {
		t.Errorf("the answer of the own model instead of it: %+v %+v", own.q.Down, own.a)
	}
	if next.q.Down == nil || *next.q.Down != (DownNote{Why: "unreachable"}) {
		t.Errorf("the next question: %+v", next.q.Down)
	}
	for _, x := range []pair{own, next} {
		if x.q.Upstream != b.g.routes["/cloud"].Private.Host || x.q.ModelSent != "own-model" || x.q.Model != "gpt-5.2" || !x.q.Checked || x.q.Private != nil || x.q.Local {
			t.Errorf("a request to the own model: %+v", x.q)
		}
		if x.q.Policy == nil || x.q.Policy.Count != 0 {
			t.Errorf("it counts toward the limit a day: %+v", x.q.Policy)
		}
	}
	// Всё прочее у замены — как у попытки.
	a, o := try.q, own.q
	a.Req, a.Upstream, a.ModelSent, a.Down, a.Policy = "", "", "", nil, nil
	o.Req, o.Upstream, o.ModelSent, o.Down, o.Policy = "", "", "", nil, nil
	was, _ := encodeBody(a)
	now, _ := encodeBody(o)
	if !bytes.Equal(was, now) {
		t.Errorf("the attempt and its replacement differ:\n%s\n%s", was, now)
	}
}

// ⭐ Шлюз сам видит, что облако вернулось: открывает соединение, без ключей и
// данных, — и следующий вопрос идёт туда. Пока облако доступно, проб нет.
func TestDownTheProbeSeesTheCloudReturn(t *testing.T) {
	b := newDownBench(t)
	b.net.Store(netRefused)
	code, raw := b.chat("", downAsk)
	want(t, "the cloud is down", "own", code, raw)
	eventually(t, "several probes", func() bool { return b.dials.Load() > 4 })
	b.net.Store(netOK)
	eventually(t, "the cloud is up again", func() bool { return b.why("/cloud") == "" })
	code, raw = b.chat("", downAsk)
	want(t, "the cloud is back", "cloud", code, raw)
	if metricOf(b.g.Metrics(), "esgate_cloud_down", "route", "/cloud") != 0 || b.log.count("answers again") != 1 {
		t.Errorf("the cloud is back, but not in the metrics or the log")
	}
	time.Sleep(100 * time.Millisecond)
	if n := b.conns.Load(); n != 2 { // открывшаяся проба и вопрос
		t.Errorf("%d connections to the cloud that is back, want 2: the probe goes on", n)
	}
	b.cloud.mu.Lock()
	defer b.cloud.mu.Unlock()
	if h := b.cloud.head; h != nil && (h.URL.Path != "/" || h.ContentLength != 0 || h.Header.Get("Authorization") != "" || h.Header.Get("X-Es-Token") != "") {
		t.Errorf("the probe: %s %+v", h.URL, h.Header)
	}
}

// Чёрная дыра: соединение не отвечает ничем. Первый вопрос ждёт срока
// соединения, остальные — нет.
func TestDownBlackHole(t *testing.T) {
	b := newDownBench(t, func(c *Config) {
		tr := c.Transport.(*http.Transport)
		dial := tr.DialContext
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond) // у шлюза — 10 с
			defer cancel()
			return dial(ctx, network, addr)
		}
	})
	b.net.Store(netSilent)
	start := time.Now()
	code, raw := b.chat("", downAsk)
	want(t, "the first question", "own", code, raw)
	if d := time.Since(start); d < 1400*time.Millisecond {
		t.Errorf("the first question took %v: it did not try the cloud", d)
	}
	for range 5 {
		code, raw = b.chat("", downAsk)
		want(t, "a question after it", "own", code, raw)
	}
	p := b.pairs()
	if len(p) != 7 || p[1].q.Down == nil || p[1].q.Down.Of != p[0].q.Req {
		t.Fatalf("%d pairs of receipts; want the attempt, its replacement and five more", len(p))
	}
	for i, x := range p[2:] {
		if x.q.Down == nil || *x.q.Down != (DownNote{Why: WhyUnreachable}) {
			t.Errorf("question %d after the first waited for the cloud: %+v", i+1, x.q.Down)
		}
	}
}

// ⭐ Облако отказывает статусом: отказа человек не видит — шлюз спросил ещё раз,
// и ответила своя модель. С третьего отказа подряд облако недоступно для всех:
// раз в полминуты его пробует один вопрос, остальные идут к своей модели сразу;
// ответило — все снова в облако.
func TestDownAfterThreeRefusals(t *testing.T) {
	b := newDownBench(t)
	b.cloud.status.Store(529)
	code, raw := b.chat("", downAsk)
	want(t, "the first question", "own", code, raw)
	if b.cloud.asked.Load() != 2 || b.why("/cloud") != "" || metricOf(b.g.Metrics(), "esgate_cloud_down", "route", "/cloud") != 0 {
		t.Fatalf("the cloud was asked %d times, want 2, and is %q: two refusals do not make it unavailable", b.cloud.asked.Load(), b.why("/cloud"))
	}
	code, raw = b.chat("", downAsk)
	want(t, "the third refusal in a row", "own", code, raw)
	if b.cloud.asked.Load() != 3 || metricOf(b.g.Metrics(), "esgate_cloud_down", "route", "/cloud") != 1 {
		t.Fatalf("the cloud was asked %d times, want 3; down: %q", b.cloud.asked.Load(), b.why("/cloud"))
	}
	for range 3 {
		code, raw = b.chat("", downAsk)
		want(t, "a question while the cloud refuses", "own", code, raw)
	}
	if b.cloud.asked.Load() != 3 || b.conns.Load() != 3 {
		t.Fatalf("the cloud was asked %d times over %d connections, want 3 and 3: a cloud that refuses is not probed", b.cloud.asked.Load(), b.conns.Load())
	}
	// Полминуты прошло: пробует один, и облако всё ещё отказывает — уже другим.
	b.age("/cloud", 31*time.Second)
	b.cloud.status.Store(503)
	for range 3 {
		code, raw = b.chat("", downAsk)
		want(t, "a question while the cloud refuses", "own", code, raw)
	}
	if b.cloud.asked.Load() != 4 {
		t.Fatalf("the cloud was asked %d times, want 4: one question in half a minute tries it", b.cloud.asked.Load())
	}
	b.cloud.status.Store(0)
	b.age("/cloud", 31*time.Second)
	code, raw = b.chat("", downAsk)
	want(t, "the cloud answers again", "cloud", code, raw)
	if b.why("/cloud") != "" {
		t.Errorf("the cloud has answered, and it is still down: %q", b.why("/cloud"))
	}

	p := b.pairs()
	for i, tries := range []int{2, 0} {
		try, own := p[2*i], p[2*i+1]
		if try.a.Status != 529 || try.a.Error != "overloaded_error" || try.a.Bytes != int64(len(overloaded)) || try.a.SHA256 != sum([]byte(overloaded)) || try.q.Down != nil || try.a.Tries != tries {
			t.Errorf("question %d, the refusal the client did not see: %+v, want %d tries", i+1, try.a, tries)
		}
		if own.q.Down == nil || *own.q.Down != (DownNote{Why: "status 529", Of: try.q.Req}) {
			t.Errorf("question %d, the own model instead of it: %+v", i+1, own.q.Down)
		}
	}
	if d := p[4].q.Down; d == nil || *d != (DownNote{Why: "status 529"}) {
		t.Errorf("the next question: %+v", d)
	}
	for why, want := range map[string]float64{"status 529": 5, "status 503": 3} {
		if got := metricOf(b.g.Metrics(), "esgate_down_to_local_total", "route", "/cloud", "why", why); got != want {
			t.Errorf("esgate_down_to_local_total, %s: %v, want %v", why, got, want)
		}
	}
}

// ⭐ Один отказ — ещё не беда: шлюз спрашивает снова, и клиент получает ответ
// облака, а об отказе не знает. Codex, которому отдали перегрузку из потока,
// сдаётся на первой же (P-1103).
func TestDownOneRefusalIsNotSeen(t *testing.T) {
	const (
		created = "data: {\"type\":\"response.created\"}\n\n"
		busy    = "data: {\"type\":\"response.failed\",\"response\":{\"error\":{\"code\":\"server_is_overloaded\"}}}\n\n"
		done    = "data: {\"type\":\"response.output_text.delta\",\"delta\":\"ответ\"}\n\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n"
	)
	b := newDownBench(t)
	var refusals atomic.Int64
	b.cloud.behave(func(w http.ResponseWriter, r *http.Request) {
		busyNow := refusals.Add(-1) >= 0
		if !strings.HasSuffix(r.URL.Path, "/responses") {
			w.Header().Set("Content-Type", "application/json")
			if busyNow {
				w.WriteHeader(529)
				io.WriteString(w, overloaded)
				return
			}
			io.WriteString(w, `{"type":"message","content":[{"type":"text","text":"I am cloud"}],"choices":[{"index":0,"message":{"content":"I am cloud"},"finish_reason":"stop"}]}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		if busyNow {
			io.WriteString(w, created+busy)
			return
		}
		io.WriteString(w, created+done)
	})
	for _, c := range []struct {
		name string
		n    int64
		ask  func() (int, string)
		want string
	}{
		{"the chat", 1, func() (int, string) { return b.chat("", downAsk) }, "I am cloud"},
		{"Claude Code", 2, func() (int, string) { return b.claude("s") }, "I am cloud"},
		{"Codex", 2, func() (int, string) { return b.codex("s") }, created + done},
	} {
		refusals.Store(c.n)
		if code, raw := c.ask(); code != 200 || !strings.Contains(raw, c.want) || strings.Contains(raw, "overloaded") {
			t.Errorf("%s: %d %s", c.name, code, raw)
		}
	}
	if n := b.own.asked.Load(); n != 0 {
		t.Errorf("the own model was asked %d times", n)
	}
	p := b.pairs()
	if len(p) != 3 {
		t.Fatalf("%d pairs, want 3: one for a question, however many times the cloud was asked", len(p))
	}
	for i, tries := range []int{2, 3, 3} {
		if x := p[i]; x.a.Tries != tries || x.a.Status != 200 || x.a.Error != "" || !x.a.Complete || x.q.Down != nil {
			t.Errorf("request %d: %+v, want %d tries", i+1, x.a, tries)
		}
	}
	for _, route := range []string{"/cloud", "/claude", "/codex"} {
		if o := b.g.clouds.of[route].models; len(o) != 0 {
			t.Errorf("%s: the model has answered, and its refusals are kept: %+v", route, o)
		}
	}
}

// Что делать запросу — по часам: next считает, wayOf только ждёт.
func TestDownNext(t *testing.T) {
	now, ms := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC), time.Millisecond
	times := defaultDownTimes
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	const m = "m"
	for _, c := range []struct {
		name   string
		model  *outage // что с моделью
		lost   *outage // что с соединением
		a      caller
		waited bool
		to     way
		why    string
		wait   time.Duration
	}{
		{name: "the chat, all is well", waited: true, to: toCloud},
		{name: "the chat, two refusals of others", model: &outage{fails: 2}, waited: true, to: toCloud},
		{name: "the chat, refused once", a: caller{tries: 1, quick: true}, to: toCloud, wait: time.Second},
		{name: "the chat, refused twice", a: caller{tries: 2, quick: true}, to: toOwn},
		{name: "the chat, cut off or refused slowly", a: caller{tries: 1}, to: toOwn},
		{name: "the chat, refused and down", model: &outage{why: "x", asked: ago(time.Hour)}, a: caller{tries: 1, quick: true}, to: toOwn, why: "x"},
		{name: "the chat, down", model: &outage{why: "x", asked: ago(29 * time.Second)}, waited: true, to: toOwn, why: "x"},
		{name: "the chat, down and not asked for long", model: &outage{why: "x", asked: ago(30 * time.Second)}, waited: true, to: toCloud, why: "x"},
		{name: "the chat, the same, the day is used up", model: &outage{why: "x", asked: ago(time.Hour)}, a: caller{full: true}, waited: true, to: toOwn, why: "x"},
		{name: "the chat, no connection", lost: &outage{why: "u", since: ago(0)}, waited: true, to: toOwn, why: "u"},
		{name: "the chat, no connection and a model that is down", lost: &outage{why: "u"}, model: &outage{why: "x"}, waited: true, to: toOwn, why: "u"},
		{name: "an agent, all is well", a: caller{talk: true}, waited: true, to: toCloud},
		{name: "an agent, refused once", a: caller{talk: true, tries: 1, missed: ago(0)}, to: toCloud, wait: time.Second},
		{name: "an agent, refused once, has waited", a: caller{talk: true, tries: 1, missed: ago(time.Second)}, waited: true, to: toCloud},
		{name: "an agent, twice", a: caller{talk: true, tries: 2, missed: ago(time.Second)}, to: toCloud, wait: 2 * time.Second},
		{name: "an agent, three times", a: caller{talk: true, tries: 3, missed: ago(3 * time.Second)}, to: toCloud, wait: 3 * time.Second},
		{name: "an agent, a hundred times", a: caller{talk: true, tries: 100, missed: ago(3 * time.Second)}, to: toCloud, wait: 3 * time.Second},
		{name: "an agent, the time is nearly up", a: caller{talk: true, tries: 9, missed: ago(19 * time.Second)}, to: toCloud, wait: time.Second},
		{name: "an agent, the time is up: the last attempt", a: caller{talk: true, tries: 9, missed: ago(20 * time.Second)}, waited: true, to: toCloud},
		{name: "an agent, after it", a: caller{talk: true, tries: 10, missed: ago(20 * time.Second)}, to: toOwn},
		{name: "an agent, down, somebody has just asked", model: &outage{why: "x", since: ago(5 * time.Second), asked: ago(500 * ms)}, a: caller{talk: true}, waited: true, to: toCloud, why: "x", wait: 2500 * ms},
		{name: "an agent, down, its turn", model: &outage{why: "x", since: ago(5 * time.Second), asked: ago(3 * time.Second)}, a: caller{talk: true}, waited: true, to: toCloud, why: "x"},
		{name: "an agent, down, the time ends first", model: &outage{why: "x", since: ago(19 * time.Second), asked: ago(0)}, a: caller{talk: true}, waited: true, to: toCloud, why: "x", wait: time.Second},
		{name: "an agent, down for long: its own last attempt", model: &outage{why: "x", since: ago(time.Hour), asked: ago(time.Second)}, a: caller{talk: true}, waited: true, to: toCloud, why: "x"},
		{name: "an agent, down for long, tried", model: &outage{why: "x", since: ago(time.Hour), asked: ago(time.Minute)}, a: caller{talk: true, tries: 1, missed: ago(0)}, to: toOwn, why: "x"},
		{name: "an agent, down just now, its own first miss is old", model: &outage{why: "x", since: ago(0), asked: ago(0)}, a: caller{talk: true, tries: 7, missed: ago(21 * time.Second)}, to: toOwn, why: "x"},
		{name: "an agent, down, the day is used up", model: &outage{why: "x", since: ago(5 * time.Second), asked: ago(time.Minute)}, a: caller{talk: true, full: true}, waited: true, to: toOwn, why: "x"},
		{name: "an agent, no connection, the day is used up", lost: &outage{why: "u", since: ago(0)}, a: caller{talk: true, full: true}, waited: true, to: toOwn, why: "u"},
		{name: "an agent, all is well, the day is used up", a: caller{talk: true, full: true}, waited: true, to: toCloud},
		{name: "an agent, no connection", lost: &outage{why: "u", since: ago(5 * time.Second)}, a: caller{talk: true, tries: 1, missed: ago(5 * time.Second)}, to: toCloud, why: "u", wait: 15 * time.Second},
		{name: "an agent, no connection for long", lost: &outage{why: "u", since: ago(20 * time.Second)}, a: caller{talk: true}, waited: true, to: toOwn, why: "u"},
		{name: "a count of tokens, the model is down", model: &outage{why: "x", since: ago(time.Hour)}, a: caller{talk: true, count: true}, waited: true, to: toCloud},
		{name: "a count of tokens, no connection", lost: &outage{why: "u", since: ago(time.Hour)}, a: caller{talk: true, count: true}, waited: true, to: toOwn, why: "u"},
	} {
		s := &cloudState{models: map[string]*outage{}}
		if c.lost != nil {
			s.lost = *c.lost
		}
		if c.model != nil {
			s.models[m] = c.model
		}
		was := s.models[m].copyAsked()
		c.a.model = m
		to, why, wait, _ := s.next(c.a, c.waited, &times, now)
		if to != c.to || why != c.why || wait != c.wait {
			t.Errorf("%s: %v %q %v; want %v %q %v", c.name, to, why, wait, c.to, c.why, c.wait)
		}
		// Чья очередь — тот её и занял: остальные подождут.
		if took := c.model != nil && !c.model.asked.Equal(was); took != (to == toCloud && wait == 0 && c.why == "x") {
			t.Errorf("%s: the turn is taken: %v", c.name, took)
		}
	}
}

// has — шлюз помнит отказ модели model.
func (cs *clouds) has(route, model string) bool {
	c := cs.of[route]
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.models[model] != nil
}

func (o *outage) copyAsked() time.Time {
	if o == nil {
		return time.Time{}
	}
	return o.asked
}

// Облако пробует один вопрос за раз: пока оно думает над ним, прочие ответа не
// ждут — им отвечает своя модель.
func TestDownOneQuestionAtATimeTriesTheCloud(t *testing.T) {
	b := newDownBench(t)
	ask := func() (int, string) { // у /codex предела нет: пробовать может каждый
		resp, raw := b.post("/codex/chat/completions", downAsk, map[string]string{"x-es-token": b.tk.nikolay})
		return resp.StatusCode, string(raw)
	}
	b.cloud.status.Store(529)
	for range 3 {
		ask()
	}
	b.age("/codex", 31*time.Second)
	asked, release := b.cloud.asked.Load(), make(chan struct{})
	b.cloud.behave(func(w http.ResponseWriter, _ *http.Request) {
		if b.cloud.asked.Load() == asked+1 {
			<-release
		}
		w.WriteHeader(529)
		io.WriteString(w, overloaded)
	})
	first := make(chan string, 1)
	go func() { code, raw := ask(); first <- fmt.Sprint(code, raw) }()
	eventually(t, "a question tries the cloud", func() bool { return b.cloud.asked.Load() == asked+1 })
	for range 2 {
		code, raw := ask()
		want(t, "a question while another tries the cloud", "own", code, raw)
	}
	if got := b.cloud.asked.Load() - asked; got != 1 {
		t.Errorf("%d questions tried the cloud at once, want 1", got)
	}
	close(release)
	if s := <-first; !strings.Contains(s, "I am own") {
		t.Errorf("the question that tried the cloud: %s", s)
	}
}

// Что — недоступность облака, а что — нет: 400–429 и 500 уходят клиенту как
// есть, сколько бы их ни было.
func TestDownStatuses(t *testing.T) {
	for status, down := range map[int]bool{
		400: false, 401: false, 403: false, 404: false, 408: false, 413: false, 429: false, 500: false, 501: false, 505: false,
		502: true, 503: true, 504: true, 520: true, 521: true, 522: true, 523: true, 524: true, 525: true, 526: true, 529: true, 530: true,
	} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			b := newDownBench(t)
			b.cloud.status.Store(int64(status))
			for i := range 4 {
				resp, raw := b.post("/codex/chat/completions", downAsk, map[string]string{"x-es-token": b.tk.nikolay})
				if down {
					want(t, fmt.Sprint("question ", i+1), "own", resp.StatusCode, string(raw))
				} else if resp.StatusCode != status || string(raw) != overloaded {
					t.Fatalf("request %d: %d %s; want the answer of the cloud as it is", i+1, resp.StatusCode, raw)
				}
			}
			asked := int64(4)
			if down {
				asked = 3 // первый вопрос спросили дважды, второй — однажды
			}
			if got := b.why("/codex") != ""; got != down || b.cloud.asked.Load() != asked {
				t.Errorf("status %d: down %v, want %v; the cloud was asked %d times, want %d", status, got, down, b.cloud.asked.Load(), asked)
			}
		})
	}
}

// Череду отказов прерывает только ответ модели. 400–429 и 500 — ни отказ, ни
// ответ: облако, которое всем отвечает 529, не вернулось оттого, что у одного
// негодный ключ или исчерпан лимит (P-1093).
func TestDownRefusalsInARow(t *testing.T) {
	const m = "gpt-5.2"
	b := newDownBench(t)
	for _, c := range []struct {
		name     string
		statuses []int
		why      string
	}{
		{"an answer between refusals", []int{529, 529, 200, 529, 529}, ""},
		{"500 is neither", []int{529, 500, 529, 500, 529}, "status 529"},
		{"nor are a refused key and a used up limit", []int{503, 401, 503, 429, 503}, "status 503"},
		{"different refusals", []int{502, 503, 504}, "status 504"},
		{"500 does not end it", []int{529, 529, 529, 500}, "status 529"},
		{"nor do 400, 401, 403, 404, 413 and 429", []int{529, 529, 529, 400, 401, 403, 404, 413, 429}, "status 529"},
		{"an answer does", []int{529, 529, 529, 200}, ""},
	} {
		b.heard("/plain", m, 200)
		b.heard("/plain", m, c.statuses...)
		if got := b.why("/plain"); got != c.why {
			t.Errorf("%s %v: %q, want %q", c.name, c.statuses, got, c.why)
		}
	}
	// Подряд — и тогда, когда спрашивают редко: до пяти минут от отказа до отказа
	// (P-1095).
	b.heard("/plain", m, 200)
	for i := range 3 {
		if got := b.why("/plain"); got != "" {
			t.Fatalf("after %d refusals: %q", i, got)
		}
		b.age("/plain", 4*time.Minute)
		b.heard("/plain", m, 529)
	}
	if got := b.why("/plain"); got != "status 529" {
		t.Errorf("three refusals, four minutes between them: %q", got)
	}
	b.heard("/plain", m, 200, 529, 529)
	b.age("/plain", 6*time.Minute)
	b.heard("/plain", m, 529, 529)
	if got := b.why("/plain"); got != "" {
		t.Errorf("two refusals and two more after six minutes: %q, want none", got)
	}
	b.heard("/plain", m, 529)
	if got := b.why("/plain"); got != "status 529" {
		t.Errorf("the third of the new ones: %q", got)
	}
	// Показатель гаснет, когда последний отказ старше пяти минут: никто не
	// спрашивал, и что с облаком — неизвестно.
	if metricOf(b.g.Metrics(), "esgate_cloud_down", "route", "/plain") != 1 {
		t.Error("the cloud refuses, and the metric does not say so")
	}
	b.age("/plain", 6*time.Minute)
	if metricOf(b.g.Metrics(), "esgate_cloud_down", "route", "/plain") != 0 {
		t.Error("the last refusal is six minutes old, and the metric still says the cloud is down")
	}
}

// ⭐ Отказы — у модели, а не у маршрута (P-1088): перегружена одна, а ответы
// другой и подсчёт токенов этого не отменяют; и наоборот, исправную модель
// сломанная с собой не уводит.
func TestDownOneModelOfTheRoute(t *testing.T) {
	b := newDownBench(t, func(c *Config) { c.Rules = nil })
	b.cloud.behave(func(w http.ResponseWriter, r *http.Request) {
		_, body := b.cloud.seen()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, countTokens):
			io.WriteString(w, `{"input_tokens":7}`)
		case strings.Contains(body, "broken"):
			w.WriteHeader(503)
			io.WriteString(w, overloaded)
		default:
			io.WriteString(w, `{"choices":[{"index":0,"message":{"content":"I am cloud"},"finish_reason":"stop"}]}`)
		}
	})
	broken, count := strings.Replace(downAsk, "gpt-5.2", "broken", 1), strings.Replace(claudeAsk, "claude-opus-5-6", "broken", 1)
	for range 6 {
		code, raw := b.chat("", broken)
		want(t, "the model that refuses", "own", code, raw)
		for range 2 {
			code, raw = b.chat("", downAsk)
			want(t, "another model of the route", "cloud", code, raw)
		}
	}
	if asked := b.cloud.asked.Load(); asked != 3+12 {
		t.Errorf("the cloud was asked %d times, want 15", asked)
	}
	// Подсчёт токенов — не ответ модели, и её отказы его не касаются.
	b.refuse("/claude", "broken", 529, 529, 529)
	resp, raw := b.post("/claude"+countTokens, count, map[string]string{"x-es-token": b.tk.nikolay})
	if resp.StatusCode != 200 || !strings.Contains(string(raw), "input_tokens") || b.why("/claude") != "status 529" || b.own.asked.Load() != 6 {
		t.Errorf("a count of tokens: %d %s; the model is %q", resp.StatusCode, raw, b.why("/claude"))
	}
	b.cloud.status.Store(529)
	b.cloud.answer.Store(nil)
	for range 4 {
		if resp, _ := b.post("/claude"+countTokens, claudeAsk, map[string]string{"x-es-token": b.tk.nikolay}); resp.StatusCode != 529 {
			t.Errorf("a refused count of tokens: %d", resp.StatusCode)
		}
	}
	b.cloud.behave(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
	for range 4 {
		if resp, _ := b.post("/claude"+countTokens, claudeAsk, map[string]string{"x-es-token": b.tk.nikolay}); resp.StatusCode != http.StatusBadGateway {
			t.Errorf("a count of tokens that broke off: %d", resp.StatusCode)
		}
	}
	if o := b.g.clouds.of["/claude"].models["claude-opus-5-6"]; o != nil {
		t.Errorf("counts of tokens without an answer are taken for refusals of the model: %+v", o)
	}
}

// Модели называет клиент: шлюз помнит отказы не больше чем о maxDownModels, и
// уходит та, о которой знать нечего, раньше той, что не отвечает.
func TestDownNamesOfModelsAreBounded(t *testing.T) {
	b := newDownBench(t)
	c := b.g.clouds.of["/plain"]
	b.refuse("/plain", "real", 529, 529, 529)
	for i := range 3 * maxDownModels {
		b.refuse("/plain", fmt.Sprint("made-up-", i), 503)
	}
	if o := c.models["real"]; len(c.models) != maxDownModels || o == nil || o.why == "" {
		t.Fatalf("%d models, want %d; the one that does not answer: %+v", len(c.models), maxDownModels, o)
	}
	// Все места заняты недоступными: самая давняя уходит, и кто её ждал — идёт
	// дальше.
	changed := c.models["real"].changed
	b.age("/plain", time.Second)
	for i := range maxDownModels {
		b.refuse("/plain", fmt.Sprint("down-", i), 503, 503, 503)
	}
	select {
	case <-changed:
	default:
		t.Error("the model is forgotten, and the requests that wait for it are not told")
	}
	if len(c.models) != maxDownModels {
		t.Errorf("%d models, want %d", len(c.models), maxDownModels)
	}
}

// ⭐ Агент: короткий обрыв его разговора к своей модели не уводит. Шлюз держит
// запрос и пробует облако сам; вернулось — клиент получает ответ облака и об
// обрыве не знает. В журнале это одна пара: сколько раз спросили — в tries.
func TestDownAgentWaitsOutAShortBreak(t *testing.T) {
	b := newDownBench(t)
	b.net.Store(netRefused)
	for name, ask := range map[string]func() (int, string){
		"/claude": func() (int, string) { return b.claude("s1") },
		"/codex":  func() (int, string) { return b.codex("s2") },
	} {
		b.net.Store(netRefused)
		done := make(chan struct{})
		var code int
		var raw string
		go func() { defer close(done); code, raw = ask() }()
		eventually(t, name+" is known to be down", func() bool { return b.why(name) != "" })
		// Второй запрос того же времени ждёт, ничего не пробуя и не записывая.
		second := make(chan string, 1)
		go func() { c, r := ask(); second <- fmt.Sprint(c, r) }()
		time.Sleep(150 * time.Millisecond)
		select {
		case <-done:
			t.Fatalf("%s: the request did not wait: %d %s", name, code, raw)
		case s := <-second:
			t.Fatalf("%s: the second request did not wait: %s", name, s)
		default:
		}
		b.net.Store(netOK)
		back := time.Now()
		<-done
		want(t, name+": the held request", "cloud", code, raw)
		if s := <-second; !strings.Contains(s, "I am cloud") {
			t.Fatalf("%s: the second request: %s; want the answer of the cloud", name, s)
		}
		if d := time.Since(back); d > defaultDownTimes.agents/2 {
			t.Errorf("%s: the cloud was back, and the requests waited %v more", name, d)
		}
		code, raw = ask()
		want(t, name+": the next request", "cloud", code, raw)
	}
	if b.own.asked.Load() != 0 {
		t.Errorf("the own model was asked %d times in a short break", b.own.asked.Load())
	}
	p := b.pairs()
	if len(p) != 6 {
		t.Fatalf("%d pairs, want 6: a request that was held has one", len(p))
	}
	for i, x := range p {
		tries := 0 // не названо: спросили один раз
		if i%3 == 0 {
			tries = 2
		}
		if x.q.Down != nil || x.a.Status != 200 || x.a.Error != "" || !x.a.Complete || x.a.Tries != tries {
			t.Errorf("pair %d: %+v %+v; want the answer of the cloud after %d tries", i, x.q.Down, x.a, tries)
		}
	}
	if b.log.count("the gateway asks it again") != 2 {
		t.Errorf("the log:\n%s", b.lines())
	}
}

// ⭐ Второй обрыв — новый: срок агента идёт заново (P-1090), а не с прошлого.
func TestDownASecondBreakIsANewOne(t *testing.T) {
	b := newDownBench(t)
	for i := range 3 {
		b.net.Store(netRefused)
		done := make(chan string, 1)
		go func() { code, raw := b.claude("s"); done <- fmt.Sprint(code, raw) }()
		eventually(t, "the cloud is known to be down", func() bool { return b.why("/claude") != "" })
		b.net.Store(netOK)
		if got := <-done; !strings.Contains(got, "I am cloud") {
			t.Fatalf("break %d: %s", i+1, got)
		}
		b.age("/claude", 45*time.Second)
	}
	if e := b.events(); len(e) != 0 {
		t.Errorf("the administrator is told of breaks of a second: %+v", e)
	}
}

// Сеть, которая то есть, то нет: срок запроса — его собственный, и через 20
// секунд ему отвечает своя модель, хоть каждый обрыв и новый.
func TestDownAFlappingCloudDoesNotHoldForever(t *testing.T) {
	b := newDownBench(t)
	b.times(func(d *downTimes) { d.agents, d.quick = 700*time.Millisecond, 10*time.Millisecond })
	c := b.g.cfg.Transport.(*http.Transport)
	dial := c.DialContext
	host := b.g.routes["/claude"].Upstream.Host
	var n atomic.Int64
	b.g.wire = newWire(func() *http.Transport { // проба открывается, а запрос — нет
		tr := c.Clone()
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == host && n.Add(1)%2 == 1 {
				return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.ECONNREFUSED}
			}
			return dial(ctx, network, addr)
		}
		return tr
	}(), b.g.log)
	b.g.proxy.Transport = b.g.wire
	start := time.Now()
	code, raw := b.claude("s")
	want(t, "the cloud that comes and goes", "own", code, raw)
	if d := time.Since(start); d < 600*time.Millisecond || d > 5*time.Second {
		t.Errorf("the request waited %v, want 0.7 s", d)
	}
	if p := b.pairs(); len(p) != 2 || p[0].a.Tries < 3 || p[1].q.Down == nil || p[1].q.Down.Of != p[0].q.Req {
		t.Errorf("receipts: %+v", p)
	}
}

// ⭐ Агент: облака нет дольше 20 секунд — ответила своя модель, и разговор
// остаётся у неё, хоть облако и вернулось; новый разговор идёт в облако.
func TestDownAgentConversationStays(t *testing.T) {
	for name, ask := range map[string]func(b *downBench, session string) (int, string){
		"/claude": func(b *downBench, s string) (int, string) { return b.claude(s) },
		"/codex":  func(b *downBench, s string) (int, string) { return b.codex(s) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newDownBench(t)
			// Срок — с запасом: на занятом диске квитанция ложится и секунду.
			b.times(func(d *downTimes) { d.agents = 4 * time.Second })
			b.net.Store(netRefused)
			start := time.Now()
			code, raw := ask(b, "old")
			want(t, "the cloud is down", "own", code, raw)
			if d := time.Since(start); d < 3900*time.Millisecond {
				t.Errorf("the own model answered after %v: the gateway did not wait for the cloud", d)
			}
			start = time.Now()
			code, raw = ask(b, "other")
			want(t, "another conversation, the cloud is known to be down", "own", code, raw)
			if d := time.Since(start); d > 3*time.Second {
				t.Errorf("another conversation waited %v", d)
			}
			b.net.Store(netOK)
			eventually(t, "the cloud is up again", func() bool { return b.why(name) == "" })
			// Разговор — это человек и номер сеанса, а помнится он месяц (P-1098).
			b.g.clouds.talks.mark(talkOf("petrova", "new", ""), time.Now())
			b.g.clouds.talks.mark(talkOf("nikolay", "weeks-ago", ""), time.Now().Add(-29*24*time.Hour))
			b.g.clouds.talks.mark(talkOf("nikolay", "long-ago", ""), time.Now().Add(-31*24*time.Hour))
			for _, c := range []struct{ session, model string }{{"old", "own"}, {"new", "cloud"}, {"other", "own"}, {"", "cloud"}, {"weeks-ago", "own"}, {"long-ago", "cloud"}} {
				code, raw = ask(b, c.session)
				want(t, "the conversation "+c.session, c.model, code, raw)
			}
			if got := metricOf(b.g.Metrics(), "esgate_down_to_local_total", "route", name, "why", "sticky"); got != 3 {
				t.Errorf("sticky = %v, want 3", got)
			}
			p := b.pairs()
			if d := p[1].q.Down; d == nil || *d != (DownNote{Why: "unreachable", Of: p[0].q.Req}) {
				t.Errorf("the first answer of the own model: %+v", d)
			}
			if d := p[3].q.Down; d == nil || *d != (DownNote{Sticky: true}) {
				t.Errorf("the conversation stays: %+v", d)
			}
		})
	}
}

// Без номера сеанса держать нечего; подсчёт токенов и служебный запрос клиента
// (заголовок разговора) разговора не привязывают, как и ответ с ошибкой.
func TestDownWhatMakesAConversationStay(t *testing.T) {
	b := newDownBench(t)
	b.times(func(d *downTimes) { d.agents = 0 })
	b.net.Store(netRefused)
	// Первый пробует облако и уходит к своей модели взамен попытки, остальные —
	// сразу к ней.
	for _, s := range []string{"title", "", "count", "refused"} {
		switch s {
		case "count":
			b.post("/claude/v1/messages/count_tokens", claudeAsk, map[string]string{"x-es-token": b.tk.nikolay, headerSession: s})
		case "title":
			b.claude(s, headerClass, "auxiliary")
		case "refused":
			b.own.status.Store(404)
			b.claude(s)
			b.own.status.Store(0)
		default:
			b.claude(s)
		}
	}
	b.claude("main", headerClass, "main")
	b.claude("part", headerClass, "subagent")
	if b.own.asked.Load() != 6 {
		t.Fatalf("the own model was asked %d times, want 6", b.own.asked.Load())
	}
	for s, stay := range map[string]bool{"": false, "title": false, "count": false, "refused": false, "main": true, "part": true} {
		if got := b.g.clouds.talks.has(talkOf("nikolay", s, ""), time.Now()); got != stay {
			t.Errorf("the conversation %q stays with the own model: %v, want %v", s, got, stay)
		}
	}
}

// ⭐ Агент и отказы статусом (P-1087): шлюз держит запрос с первого же и
// спрашивает облако сам. Claude Code с ключом API после трёх 529 сдался бы — за
// две секунды.
func TestDownAgentAndRefusals(t *testing.T) {
	b := newDownBench(t)
	b.times(func(d *downTimes) { d.agents, d.quick = 3*time.Second, 100*time.Millisecond })
	b.cloud.status.Store(529)
	// Облако вернулось, пока шлюз держал запрос: отвечает оно.
	done := make(chan string, 1)
	go func() { code, raw := b.claude("s"); done <- fmt.Sprint(code, " ", raw) }()
	eventually(t, "the gateway asks the cloud again by itself", func() bool { return b.cloud.asked.Load() >= 5 })
	b.cloud.status.Store(0)
	if got := <-done; !strings.HasPrefix(got, "200 ") || !strings.Contains(got, "I am cloud") {
		t.Fatalf("a request that was refused: %s; want the answer of the cloud that came back", got)
	}
	if b.why("/claude") != "" || b.own.asked.Load() != 0 {
		t.Fatalf("the cloud is %q, the own model was asked %d times", b.why("/claude"), b.own.asked.Load())
	}
	// Не вернулось: срок вышел, последняя попытка — и своя модель.
	b.cloud.status.Store(503)
	start := time.Now()
	code, raw := b.claude("s")
	want(t, "the cloud has refused for the whole time", "own", code, raw)
	if d := time.Since(start); d < 2900*time.Millisecond || d > 10*time.Second {
		t.Errorf("the own model answered after %v, want 3 s", d)
	}
	// Срок вышел — ждать нечего, но каждый разговор пробует облако сам.
	asked := b.cloud.asked.Load()
	start = time.Now()
	code, raw = b.claude("s2")
	want(t, "another conversation", "own", code, raw)
	if d := time.Since(start); b.cloud.asked.Load() != asked+1 || d > 2500*time.Millisecond {
		t.Errorf("another conversation asked the cloud %d times and waited %v; want once, at once", b.cloud.asked.Load()-asked, d)
	}
	b.cloud.status.Store(0)
	code, raw = b.claude("s")
	want(t, "the conversation stays", "own", code, raw)
	code, raw = b.claude("s3")
	want(t, "a new conversation", "cloud", code, raw)

	p := b.pairs()
	if x := p[0]; x.a.Status != 200 || x.a.Tries < 6 || x.q.Down != nil || x.a.Answer != "I am cloud" {
		t.Errorf("the request the cloud answered at last: %+v %+v", x.q, x.a)
	}
	if x, own := p[1], p[2]; x.a.Status != 503 || x.a.Error != "overloaded_error" || x.a.Tries < 5 || x.a.SHA256 != sum([]byte(overloaded)) ||
		own.q.Down == nil || *own.q.Down != (DownNote{Why: "status 503", Of: x.q.Req}) || own.a.Tries != 0 {
		t.Errorf("the attempt and its replacement: %+v; %+v %+v", x.a, own.q.Down, own.a)
	}
	if p[0].q.Policy.Count != 1 || p[1].q.Policy.Count != 2 || p[2].q.Policy.Count != 0 || p[3].q.Policy.Count != 2 {
		t.Errorf("a question asked many times takes one place of the day: %d, %d, %d, %d", p[0].q.Policy.Count, p[1].q.Policy.Count, p[2].q.Policy.Count, p[3].q.Policy.Count)
	}
}

// Агентов ждёт много, а облако пробует один за раз: раз в quick — одним запросом
// больше, сколько бы их ни ждало. Последнюю попытку делает каждый.
func TestDownHeldAgentsTryOneAtATime(t *testing.T) {
	b := newDownBench(t, func(c *Config) { c.Rules = nil })
	b.times(func(d *downTimes) { d.agents, d.quick = 3*time.Second, 600*time.Millisecond })
	b.cloud.status.Store(529)
	b.refuse("/claude", "claude-opus-5-6", 529, 529, 529)
	var wg sync.WaitGroup
	for i := range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, raw := b.claude(fmt.Sprint("s", i))
			if code != 200 || !strings.Contains(raw, "I am own") {
				t.Errorf("request %d: %d %s", i, code, raw)
			}
		}()
	}
	time.Sleep(2300 * time.Millisecond)
	if n := b.cloud.asked.Load(); n < 2 || n > 4 {
		t.Errorf("ten agents wait 2.3 s, and the cloud was asked %d times; want once in 0.6 s", n)
	}
	wg.Wait()
	if n := b.cloud.asked.Load(); n < 10 || n > 15 {
		t.Errorf("the cloud was asked %d times; want the last attempt of each of the ten, and a few before", n)
	}
}

// ⭐ Отказ через много часов после прошлого — не продолжение вечернего (P-1095):
// срок агента идёт с него, и разговор из-за одного отказа не уходит.
func TestDownARefusalOfTheNextMorning(t *testing.T) {
	b := newDownBench(t)
	b.times(func(d *downTimes) { d.quick = 50 * time.Millisecond })
	b.refuse("/claude", "claude-opus-5-6", 529, 529, 529)
	b.refuse("/cloud", "gpt-5.2", 529, 529, 529)
	b.age("/claude", 14*time.Hour)
	b.age("/cloud", 14*time.Hour)
	b.cloud.status.Store(529)
	done := make(chan string, 1)
	go func() { code, raw := b.claude("morning"); done <- fmt.Sprint(code, " ", raw) }()
	eventually(t, "the agent asks", func() bool { return b.cloud.asked.Load() >= 3 })
	b.cloud.status.Store(0)
	if got := <-done; !strings.Contains(got, "I am cloud") {
		t.Errorf("one refusal in the morning: %s; want the cloud, which answers again", got)
	}
	// Вопрос чата тогда же отвечает своя модель: облако так и не ответило.
	b.cloud.status.Store(529)
	code, raw := b.chat("", downAsk)
	want(t, "a question of the chat", "own", code, raw)
	if e := b.events(); len(e) != 0 {
		t.Errorf("the administrator is told that the cloud has been down since the evening: %+v", e)
	}
}

// ⭐ Перегрузка внутри потока (P-1091): облако ответило 200 и сказало о ней уже
// событием. Пока ответа в потоке не было, это такой же отказ.
func TestDownOverloadInsideTheStream(t *testing.T) {
	const (
		messages = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":5}}}\n\nevent: ping\ndata: {\"type\":\"ping\"}\n\n"
		busy     = "event: error\ndata: " + overloaded + "\n\n"
		created  = "data: {\"type\":\"response.created\",\"response\":{\"status\":\"in_progress\"}}\n\ndata: {\"type\":\"response.in_progress\"}\n\n"
	)
	failed := func(code string) string {
		return "data: {\"type\":\"response.failed\",\"response\":{\"status\":\"failed\",\"error\":{\"code\":\"" + code + "\",\"message\":\"busy\"}}}\n\n"
	}
	stream := func(b *downBench, parts ...string) {
		b.cloud.behave(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			for _, p := range parts { // началось — и только потом перегрузка
				io.WriteString(w, p)
				w.(http.Flusher).Flush()
				time.Sleep(5 * time.Millisecond)
			}
		})
	}
	chat := func(b *downBench) (int, string) {
		resp, raw := b.post("/codex/chat/completions", downAsk, map[string]string{"x-es-token": b.tk.nikolay})
		return resp.StatusCode, string(raw)
	}
	for _, c := range []struct {
		name  string
		route string
		parts []string
		ask   func(*downBench) (int, string)
		down  bool
	}{
		{"Claude Code", "/claude", []string{messages, busy}, func(b *downBench) (int, string) { return b.claude("s") }, true},
		{"Codex", "/codex", []string{created, failed("server_is_overloaded")}, func(b *downBench) (int, string) { return b.codex("s") }, true},
		{"Codex, slow down", "/codex", []string{created, failed("slow_down")}, func(b *downBench) (int, string) { return b.codex("s") }, true},
		{"the chat", "/codex", []string{"data: " + overloaded + "\n\n"}, chat, true},
		{"another error", "/codex", []string{created, failed("invalid_prompt")}, func(b *downBench) (int, string) { return b.codex("s") }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newDownBench(t)
			b.times(func(d *downTimes) { d.agents, d.quick = 300*time.Millisecond, 50*time.Millisecond })
			stream(b, c.parts...)
			for i := range 4 {
				code, raw := c.ask(b)
				if c.down {
					want(t, fmt.Sprint("request ", i+1), "own", code, raw)
				} else if code != 200 || raw != strings.Join(c.parts, "") {
					t.Fatalf("request %d: %d %q; want the stream of the cloud as it is", i+1, code, raw)
				}
			}
			why := ""
			if c.down {
				why = WhyOverloaded
			}
			if got := b.why(c.route); got != why {
				t.Errorf("the cloud is %q, want %q", got, why)
			}
			if !c.down {
				return
			}
			p := b.pairs()
			if x, own := p[0], p[1]; x.a.Status != 200 || !slices.Contains(overloads, x.a.Error) || x.a.Complete || own.q.Down == nil || *own.q.Down != (DownNote{Why: WhyOverloaded, Of: x.q.Req}) {
				t.Errorf("the attempt and its replacement: %+v; %+v", x.a, own.q.Down)
			}
			if got := metricOf(b.g.Metrics(), "esgate_down_to_local_total", "route", c.route, "why", WhyOverloaded); got < 1 {
				t.Errorf("esgate_down_to_local_total{why=%q} = %v", WhyOverloaded, got)
			}
		})
	}
	// Ответ уже начался — перегрузка посреди него клиенту видна, как была, и
	// череды не продолжает: модель отвечала.
	b := newDownBench(t)
	begun := []string{messages, "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"нача\"}}\n\n", busy}
	stream(b, begun...)
	for range 4 {
		if code, raw := b.claude("s"); code != 200 || raw != strings.Join(begun, "") {
			t.Fatalf("an overload in the middle of an answer: %d %q", code, raw)
		}
	}
	if b.why("/claude") != "" || b.own.asked.Load() != 0 {
		t.Errorf("answers that began and broke off made the cloud %q", b.why("/claude"))
	}
	// Маршрут без when_down: поток идёт как есть, а о перегрузке шлюз знает.
	stream(b, "data: "+overloaded+"\n\n")
	for range 3 {
		if resp, raw := b.post("/plain/chat/completions", downAsk, map[string]string{"x-es-token": b.tk.nikolay}); resp.StatusCode != 200 || !strings.Contains(string(raw), "overloaded_error") {
			t.Fatalf("a route without when_down: %d %s", resp.StatusCode, raw)
		}
	}
	if b.why("/plain") != WhyOverloaded {
		t.Errorf("three overloads inside the stream, and the cloud is %q", b.why("/plain"))
	}
}

// Поток, который держится до начала ответа, приходит клиенту весь — сколько бы
// кусков в нём ни было, и оборванный тоже; начало длиннее maxBegin не ждут.
func TestDownTheBeginningOfAStreamIsNotLost(t *testing.T) {
	b := newDownBench(t)
	long := "data: {\"type\":\"response.created\",\"response\":{\"instructions\":\"" + strings.Repeat("x", 70<<10) + "\"}}\n\n"
	rest := "data: {\"type\":\"response.output_text.delta\",\"delta\":\"отв\"}\n\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"ет\"}\n\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n"
	b.cloud.behave(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, long)
		w.(http.Flusher).Flush()
		io.WriteString(w, rest)
	})
	if code, raw := b.codex("s"); code != 200 || raw != long+rest {
		t.Errorf("%d, %d bytes of %d", code, len(raw), len(long+rest))
	}
	if p := b.pairs()[0]; p.a.Answer != "ответ" || !p.a.Complete || p.a.SHA256 != sum([]byte(long+rest)) || p.a.Bytes != int64(len(long+rest)) {
		t.Errorf("the receipt: %+v", p.a)
	}
	// Одно начало, без конца: клиент получает его, не дожидаясь остального.
	stop := make(chan struct{})
	defer close(stop)
	huge := strings.Repeat(long, maxBegin/len(long)+2)
	b.cloud.behave(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, huge)
		w.(http.Flusher).Flush()
		select {
		case <-stop:
		case <-time.After(10 * time.Second):
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, b.front.URL+"/codex/responses", strings.NewReader(`{"model":"gpt-5.2-codex","input":"x"}`))
	req.Header.Set("x-es-token", b.tk.nikolay)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("a beginning of %d bytes is held: %v", len(huge), err)
	}
	defer resp.Body.Close()
	if n, err := io.CopyN(io.Discard, resp.Body, int64(len(huge))); err != nil {
		t.Errorf("%d bytes of %d: %v", n, len(huge), err)
	}
}

// ⭐ Соединение открывается, а на вопрос облако рвёт его, не ответив. Облако
// доступно, и ждать пробы незачем. Вопрос чата второй раз не задают: он мог и
// выполниться. А три обрыва подряд — то же, что три отказа.
func TestDownTheCloudHangsUpOnQuestions(t *testing.T) {
	b := newDownBench(t, func(c *Config) { c.Rules = nil })
	b.times(func(d *downTimes) { d.agents, d.quick = 400*time.Millisecond, 50*time.Millisecond })
	b.cloud.behave(func(w http.ResponseWriter, r *http.Request) { panic(http.ErrAbortHandler) })
	for i := range 4 {
		code, raw := b.chat("", downAsk)
		want(t, fmt.Sprint("question ", i+1), "own", code, raw)
		if got, down := b.why("/cloud") != "", i >= 2; got != down {
			t.Errorf("after %d broken questions the cloud is %q", i+1, b.why("/cloud"))
		}
	}
	if n := b.cloud.asked.Load(); n != 3 {
		t.Errorf("the cloud was asked %d times, want 3: the fourth goes to the own model at once", n)
	}
	code, raw := b.claude("s")
	want(t, "an agent", "own", code, raw)
	if c := b.g.clouds.of["/claude"]; c.lost.why != "" || c.probing {
		t.Errorf("a cloud that can be reached is probed: %+v", c.lost)
	}
	p := b.pairs()
	if x := p[len(p)-2]; x.a.Error != "upstream-unreachable" || x.a.Status != 0 || x.a.Tries < 3 {
		t.Errorf("the attempt: %+v", x.a)
	}
	if d := p[len(p)-1].q.Down; d == nil || *d != (DownNote{Why: WhyUnreachable, Of: p[len(p)-2].q.Req}) {
		t.Errorf("its replacement: %+v", d)
	}
}

// Заголовки пришли, а поток оборвался раньше ответа: клиенту не ушло ничего, и
// это тот же обрыв. Квитанция говорит, что ответа не было.
func TestDownTheStreamBreaksBeforeTheAnswer(t *testing.T) {
	b := newDownBench(t)
	b.cloud.behave(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		if strings.HasSuffix(r.URL.Path, "/responses") {
			io.WriteString(w, "data: {\"type\":\"response.created\"}\n\n")
		}
		io.WriteString(w, ": processing\n\n")
		w.(http.Flusher).Flush()
		time.Sleep(5 * time.Millisecond)
		panic(http.ErrAbortHandler)
	})
	b.times(func(d *downTimes) { d.agents = 200 * time.Millisecond })
	code, raw := b.chat("", strings.Replace(downAsk, `{"model"`, `{"stream":true,"model"`, 1))
	if code != 200 || !strings.Contains(raw, "штук") {
		t.Errorf("a question whose stream broke before the answer: %d %s", code, raw)
	}
	code, raw = b.codex("s")
	want(t, "an agent", "own", code, raw)
	// Поток кончился сам, не сказав ничего, — то же (P-1129). Квитанции читаются
	// после этого вопроса: их чтение останавливает шлюз (P-1140).
	b.g.cloudAnswered(b.g.routes["/codex"], "gpt-5.2-codex")
	b.cloud.behave(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: {\"type\":\"response.created\"}\n\n")
	})
	code, raw = b.codex("s2")
	want(t, "a stream without an answer", "own", code, raw)
	p := b.pairs()
	if len(p) != 6 {
		t.Fatalf("%d pairs, want 6", len(p))
	}
	for _, x := range []pair{p[0], p[2], p[4]} {
		if x.q.Down != nil || x.a.Error != "upstream-unreachable" || x.a.Status != 0 || x.a.Bytes != 0 {
			t.Errorf("the attempt: %+v %+v", x.q.Down, x.a)
		}
	}
}

// Клиент ушёл — второй попытки нет, и того, чего не было, в журнале нет.
func TestDownTheClientLeaves(t *testing.T) {
	b := newDownBench(t)
	leave := func(path, body string, hdr map[string]string, when func() bool) {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, b.front.URL+path, strings.NewReader(body))
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		done := make(chan error, 1)
		go func() { _, err := http.DefaultClient.Do(req); done <- err }()
		eventually(t, "the request is on its way", when)
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("the client left: %v", err)
		}
	}
	chat := asWebUI(b.tk.webui, "friend@office.kz", encStaff, idStaff)
	agent := map[string]string{"x-es-token": b.tk.nikolay, headerSession: "s"}
	// Чат ждал соединения.
	b.net.Store(netSilent)
	leave("/cloud/chat/completions", downAsk, chat, func() bool { return b.dials.Load() > 0 })
	// Агент ждал, вернётся ли облако: первый — после попытки, второй — до неё.
	b.net.Store(netRefused)
	leave("/claude/v1/messages", claudeAsk, agent, func() bool { return b.log.count("does not answer") > 0 })
	eventually(t, "the first one is over", func() bool { return b.g.stats.inFlight.Load() == 0 })
	leave("/claude/v1/messages", claudeAsk, agent, func() bool { return b.g.stats.inFlight.Load() > 0 })
	// Облако отказало, а клиент ушёл, пока шлюз дочитывал отказ.
	eventually(t, "the second one is over", func() bool { return b.g.stats.inFlight.Load() == 0 })
	b.net.Store(netOK)
	b.refuse("/codex", "gpt-5.2", 503, 503)
	stop := make(chan struct{})
	b.cloud.behave(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(503)
		io.WriteString(w, "busy")
		w.(http.Flusher).Flush()
		<-stop
	})
	leave("/codex/chat/completions", downAsk, map[string]string{"x-es-token": b.tk.nikolay}, func() bool { return b.why("/codex") != "" })
	// Облако отказало, и клиент ушёл в паузе перед повтором.
	eventually(t, "the third one is over", func() bool { return b.g.stats.inFlight.Load() == 0 })
	b.times(func(d *downTimes) { d.first = time.Hour })
	b.cloud.behave(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(529); io.WriteString(w, overloaded) })
	asked := b.cloud.asked.Load()
	leave("/codex/chat/completions", strings.Replace(downAsk, "gpt-5.2", "other", 1), map[string]string{"x-es-token": b.tk.nikolay}, func() bool {
		return b.cloud.asked.Load() > asked && b.g.clouds.has("/codex", "other")
	})
	// Облако прислало заголовки и ещё не начало отвечать.
	begun := make(chan struct{}, 1)
	b.cloud.behave(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":5}}}\n\n")
		w.(http.Flusher).Flush()
		begun <- struct{}{}
		<-stop
	})
	b.g.cloudFound(b.g.routes["/claude"])
	leave("/claude/v1/messages", claudeAsk, map[string]string{"x-es-token": b.tk.nikolay, headerSession: "s2"}, func() bool {
		select {
		case <-begun:
			time.Sleep(50 * time.Millisecond)
			return true
		default:
			return false
		}
	})
	b.wait()
	close(stop)
	if b.own.asked.Load() != 0 {
		t.Errorf("the own model was asked for a client that left")
	}
	if b.why("/cloud") != "" {
		t.Errorf("a client that left made the cloud unavailable")
	}
	p := b.pairs()
	if len(p) != 5 || p[0].a.Error != "client-gone" || p[1].a.Error != "upstream-unreachable" || p[2].a.Status != 503 || p[3].a.Status != 529 || p[3].a.Tries != 0 {
		t.Fatalf("receipts: %+v", p)
	}
	// Что облако успело сказать, в журнале есть: и счёт токенов.
	if x := p[4].a; x.Status != 200 || x.Error != "" || x.Complete || x.Usage == nil || x.Usage.In != 5 {
		t.Errorf("a client that left before the answer began: %+v", x)
	}
	if b.why("/claude") != "" {
		t.Errorf("a client that left made the cloud %q", b.why("/claude"))
	}
	if b.log.count("went nowhere") != 1 {
		t.Errorf("the log says nothing of the request that went nowhere:\n%s", b.lines())
	}
}

// Ответ облака уже пошёл клиенту и оборвался: переключения нет.
func TestDownABrokenAnswerIsNotRepeated(t *testing.T) {
	b := newDownBench(t)
	b.cloud.behave(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"нача\"}}]}\n\n")
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	})
	req, _ := http.NewRequest(http.MethodPost, b.front.URL+"/cloud/chat/completions", strings.NewReader(downAsk))
	for k, v := range asWebUI(b.tk.webui, "friend@office.kz", encStaff, idStaff) {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err == nil || !strings.Contains(string(raw), "нача") {
		t.Errorf("the client got %q, %v; want the beginning and an error", raw, err)
	}
	p := b.pairs()
	if len(p) != 1 || p[0].a.Complete || p[0].a.Status != 200 || b.own.asked.Load() != 0 || b.why("/cloud") != "" {
		t.Errorf("a broken answer: %+v; the own model was asked %d times; down %q", p, b.own.asked.Load(), b.why("/cloud"))
	}
}

// ⭐ Не отвечает и своя модель: 502 со словами об обеих. Запрос с личным в
// облако не уходит никогда — ни пока облако доступно, а своя модель нет, ни
// когда нет обеих.
func TestDownTheOwnModelIsDownToo(t *testing.T) {
	b := newDownBench(t)
	b.ownGone.Store(true)
	private := strings.Replace(downAsk, "сколько будет 2+2?", "ИИН клиента 900101300017", 1)
	if code, raw := b.chat("", private); code != http.StatusBadGateway {
		t.Fatalf("a private question, only the own model is down: %d %s", code, raw)
	}
	b.net.Store(netRefused)
	if code, raw := b.chat("", private); code != http.StatusBadGateway {
		t.Fatalf("a private question, both are down: %d %s", code, raw)
	}
	if b.dials.Load() != 0 || b.why("/cloud") != "" {
		t.Fatalf("a private question tried the cloud: %d dials; or the own model's silence is taken for the cloud's: %q", b.dials.Load(), b.why("/cloud"))
	}
	b.talk = "chat-2" // в первом разговоре было личное
	for range 2 {
		if code, raw := b.chat("", downAsk); code != http.StatusBadGateway || !strings.Contains(raw, localTooText) {
			t.Fatalf("both are down: %d %s", code, raw)
		}
	}
	if b.cloud.asked.Load() != 0 {
		t.Errorf("the cloud got %d requests", b.cloud.asked.Load())
	}
	p := b.pairs()
	if len(p) != 5 {
		t.Fatalf("%d pairs, want 5", len(p))
	}
	for i, x := range p {
		if x.a.Error != "upstream-unreachable" || (x.q.Private != nil) != (i < 2) || (x.q.Down != nil) != (i > 2) {
			t.Errorf("pair %d: %+v %+v", i, x.q, x.a)
		}
	}
}

// Личное, служебный запрос чата и сжатое тело идут к своей модели по своим
// причинам — недоступное облако их не меняет.
func TestDownOtherReasonsStay(t *testing.T) {
	b := newDownBench(t)
	b.net.Store(netRefused)
	code, raw := b.chat("", downAsk)
	want(t, "a question", "own", code, raw)
	code, raw = b.chat("title_generation", downAsk)
	want(t, "a title", "own", code, raw)
	code, raw = b.chat("", strings.Replace(downAsk, "2+2", "карта 4111 1111 1111 1111", 1))
	want(t, "a private question", "own", code, raw)
	h := asWebUI(b.tk.webui, "friend@office.kz", encStaff, idStaff)
	h["Content-Encoding"] = "gzip"
	resp, got := b.post("/cloud/chat/completions", "\x1f\x8bnot really", h)
	want(t, "a compressed body", "own", resp.StatusCode, string(got))
	if _, body := b.own.seen(); body != "\x1f\x8bnot really" {
		t.Errorf("a compressed body was changed: %q", body)
	}
	p := b.pairs()
	if len(p) != 5 {
		t.Fatalf("%d pairs, want 5", len(p))
	}
	if x := p[2].q; !x.Task || x.Down != nil {
		t.Errorf("the title: %+v", x)
	}
	if x := p[3].q; x.Private == nil || x.Private.Reasons() != "card" || x.Down != nil {
		t.Errorf("the private question: %+v", x)
	}
	if x := p[4].q; x.Private == nil || x.Private.Reasons() != reasonCompressed+",sticky" && x.Private.Reasons() != reasonCompressed || x.Down != nil {
		t.Errorf("the compressed body: %+v", x)
	}
}

// ⭐ Пометка в чате: ответила своя модель, облако не отвечает — потоком и
// целиком, по-русски и по-английски. Программам с личным токеном её нет.
func TestDownChatNote(t *testing.T) {
	for lang, words := range map[string]string{
		"ru": "\n\n*— Ответила наша модель: облако сейчас не отвечает. Как только оно ответит, следующие вопросы снова пойдут туда.*",
		"en": "\n\n*— Answered by our own model: the cloud does not answer right now. Your next questions go to the cloud again as soon as it does.*",
	} {
		b := newDownBench(t, func(c *Config) { c.ChatLanguage, c.ChatNote = lang, true })
		code, raw := b.chat("", downAsk)
		if want(t, "the cloud is up", "cloud", code, raw); strings.Contains(raw, "our own model") || strings.Contains(raw, "наша модель") {
			t.Errorf("the cloud's answer has the note: %s", raw)
		}
		b.net.Store(netRefused)
		for range 2 { // после попытки и без неё
			code, raw = b.chat("", downAsk)
			if want(t, "the cloud is down", "own", code, raw); said(t, raw) != "I am own"+words {
				t.Errorf("%s: %q", lang, said(t, raw))
			}
		}
		stream := strings.Replace(downAsk, `{"model"`, `{"stream":true,"model"`, 1)
		if code, raw = b.chat("", stream); code != 200 || !strings.Contains(raw, "штук") || strings.Count(raw, strings.Trim(words, "\n")) != 1 {
			t.Errorf("%s stream: %d %s", lang, code, raw)
		}
		code, raw = b.chat("title_generation", downAsk)
		if want(t, "a title", "own", code, raw); said(t, raw) != "I am own" {
			t.Errorf("a title has the note: %s", raw)
		}
		resp, got := b.post("/codex/chat/completions", downAsk, map[string]string{"x-es-token": b.tk.nikolay})
		if want(t, "a program", "own", resp.StatusCode, string(got)); said(t, string(got)) != "I am own" {
			t.Errorf("a program's answer has the note: %s", got)
		}
		p := b.pairs()
		if !p[2].a.Note || p[2].a.Answer != "I am own" || p[1].a.Note {
			t.Errorf("the receipt of an answer with the note: %+v", p[2].a)
		}
	}
}

// ⭐ Предел в сутки: ответ своей модели его не тратит, исчерпанный предел своей
// модели не мешает, и счёт после перезапуска тот же.
func TestDownLimitOfTheDay(t *testing.T) {
	b := newDownBench(t)
	b.times(func(d *downTimes) { d.quick, d.probe = time.Hour, time.Hour })
	left := func() int {
		b.g.counts.mu.Lock()
		defer b.g.counts.mu.Unlock()
		return b.g.counts.n[countKey{"friend", "/cloud"}]
	}
	code, raw := b.chat("", downAsk)
	want(t, "the first question", "cloud", code, raw)
	b.net.Store(netRefused)
	for range 3 {
		code, raw = b.chat("", downAsk)
		want(t, "the cloud is down", "own", code, raw)
	}
	if left() != 1 {
		t.Fatalf("the person has used %d questions, want 1", left())
	}
	// Перезапуск: счёт — из квитанций.
	g2, err := New(b.g.cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if n := g2.counts.n[countKey{"friend", "/cloud"}]; n != 1 {
		t.Errorf("after a restart the person has used %d questions, want 1", n)
	}
	b.net.Store(netOK)
	b.g.cloudFound(b.g.routes["/cloud"])
	for range 2 {
		code, raw = b.chat("", downAsk)
		want(t, "the cloud is back", "cloud", code, raw)
	}
	if code, raw = b.chat("", downAsk); code != http.StatusForbidden || left() != 3 {
		t.Fatalf("the limit is used up: %d %s, %d", code, raw, left())
	}
	// Облака нет, предел исчерпан: своя модель отвечает и этому человеку — и
	// тогда, когда облако отказывает и пробовать его выпало ему.
	b.net.Store(netRefused)
	b.g.cloudLost(b.g.routes["/cloud"])
	code, raw = b.chat("", downAsk)
	want(t, "the limit is used up and the cloud is down", "own", code, raw)
	b.net.Store(netOK)
	b.g.cloudFound(b.g.routes["/cloud"])
	b.refuse("/cloud", "gpt-5.2", 503, 503, 503)
	b.age("/cloud", time.Minute)
	asked := b.cloud.asked.Load()
	code, raw = b.chat("", downAsk)
	want(t, "the limit is used up, and it is this person's turn to try the cloud", "own", code, raw)
	if b.cloud.asked.Load() != asked {
		t.Error("a question over the limit went to the cloud")
	}
	if p := b.pairs(); p[len(p)-1].q.Down == nil || p[len(p)-1].q.Down.Why != "status 503" || p[len(p)-1].q.Policy.Refused != "" {
		t.Errorf("its receipt: %+v", p[len(p)-1].q)
	}
	// Свой черёд пробовать облако он не потратил: следующий, у кого предел не
	// вышел, его пробует (P-1096).
	h := asWebUI(b.tk.webui, "other@office.kz", encStaff, idStaff)
	resp, got := b.post("/cloud/chat/completions", downAsk, h)
	want(t, "another person right after it", "cloud", resp.StatusCode, string(got))
}

// ⭐ Предел кончился, пока агент ждал своей очереди спросить облако: последнее
// место занял другой разговор того же человека. Отвечает своя модель, а не отказ.
func TestDownLimitRunsOutWhileAnAgentWaits(t *testing.T) {
	b := newDownBench(t)
	b.times(func(d *downTimes) { d.agents, d.quick = 10*time.Second, time.Second })
	take := func() { b.g.counts.take(b.g.dayOf(b.g.cfg.Now()), "nikolay", "/claude", 20) }
	for range 19 {
		take()
	}
	b.refuse("/claude", "claude-opus-5-6", 529, 529, 529)
	done := make(chan string, 1)
	go func() { code, raw := b.claude("s"); done <- fmt.Sprint(code, " ", raw) }()
	eventually(t, "the request is at the gateway", func() bool { return b.g.stats.inFlight.Load() == 1 })
	time.Sleep(200 * time.Millisecond) // место ещё было, и он ждёт своей очереди
	take()
	if got := <-done; !strings.HasPrefix(got, "200 ") || !strings.Contains(got, "I am own") {
		t.Fatalf("the limit ran out while the request waited: %s", got)
	}
	p := b.pairs()
	if len(p) != 1 || p[0].q.Down == nil || *p[0].q.Down != (DownNote{Why: "status 529"}) || p[0].q.Policy.Refused != "" || p[0].q.Policy.Count != 0 {
		t.Errorf("its receipt: %+v", p[0].q)
	}
	if b.cloud.asked.Load() != 0 {
		t.Error("a request over the limit went to the cloud")
	}
}

// ⭐ Счёт предела после перезапуска — тот же, что в памяти, и тогда, когда
// вопросы шли разом и место первого вернулось (P-1100).
func TestDownLimitAfterARestart(t *testing.T) {
	b := newDownBench(t)
	release := make(chan struct{})
	b.cloud.behave(func(w http.ResponseWriter, r *http.Request) {
		if b.cloud.asked.Load() == 1 {
			<-release
			panic(http.ErrAbortHandler)
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"choices":[{"index":0,"message":{"content":"I am cloud"},"finish_reason":"stop"}]}`)
	})
	first := make(chan string, 1)
	go func() { code, raw := b.chat("", downAsk); first <- fmt.Sprint(code, raw) }()
	eventually(t, "the first question is at the cloud", func() bool { return b.cloud.asked.Load() == 1 })
	code, raw := b.chat("", downAsk)
	want(t, "the second question", "cloud", code, raw)
	close(release)
	if got := <-first; !strings.Contains(got, "I am own") {
		t.Fatalf("the first question: %s", got)
	}
	used := func(g *Gateway) int { return g.counts.n[countKey{"friend", "/cloud"}] }
	restarted := func() int {
		g, err := New(b.g.cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatal(err)
		}
		return used(g)
	}
	if now, after := used(b.g), restarted(); now != 1 || after != 1 {
		t.Errorf("the person has used %d questions, and %d after a restart; want 1", now, after)
	}
	// Вернувшееся место занял третий вопрос: номер у него тот же, что у второго.
	code, raw = b.chat("", downAsk)
	want(t, "the third question", "cloud", code, raw)
	if now, after := used(b.g), restarted(); now != 2 || after != 2 {
		t.Errorf("after the third question the person has used %d, and %d after a restart; want 2", now, after)
	}
	// Часть квитанций пропала: меньше, чем говорит номер последней, счёт не
	// станет.
	file, err := os.ReadFile(b.receipts)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(string(file), "\n")
	if err := os.WriteFile(b.receipts, []byte(strings.Join(lines[len(lines)-3:], "")), 0o600); err != nil {
		t.Fatal(err)
	}
	if after := restarted(); after != 2 {
		t.Errorf("only the receipts of the last question are left: %d used, want 2, its own number", after)
	}
}

// Отказ правил — отказ и при недоступном облаке: своя модель маршрута — только
// тем, кому открыт маршрут.
func TestDownRulesStillRefuse(t *testing.T) {
	b := newDownBench(t)
	b.net.Store(netRefused)
	code, raw := b.chat("", downAsk)
	want(t, "the cloud is down", "own", code, raw)
	b.g.cloudLost(b.g.routes["/claude"])
	start := time.Now()
	for path, hdr := range map[string]map[string]string{
		"/cloud/chat/completions": {"x-es-token": b.tk.nikolay},
		"/claude/v1/messages":     asWebUI(b.tk.webui, "friend@office.kz", encStaff, idStaff),
	} {
		if resp, got := b.post(path, downAsk, hdr); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s, a person no rule lets in: %d %s", path, resp.StatusCode, got)
		}
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("the refusals waited %v for the cloud", d)
	}
	for _, p := range b.pairs()[2:] {
		if p.q.Policy == nil || p.q.Policy.Refused == "" || p.q.Down != nil {
			t.Errorf("the receipt of a refusal: %+v", p.q)
		}
	}
}

// ⭐ Отказ диска между попыткой и заменой: квитанция второго запроса не легла —
// к своей модели он не уходит, и клиент получает 503.
func TestDownNoReceiptNoSecondAttempt(t *testing.T) {
	b := newDownBench(t)
	b.net.Store(netRefused)
	n := 0
	appendHead = func(path, head string, key ed25519.PrivateKey, name string, d gateway.Draft) (gateway.Appended, error) {
		if n++; n > 2 { // запрос и ответ попытки легли
			return gateway.Appended{}, errors.New("no space left on device")
		}
		return gateway.AppendHead(path, head, key, name, d)
	}
	t.Cleanup(func() { appendHead = gateway.AppendHead })
	if code, raw := b.chat("", downAsk); code != http.StatusServiceUnavailable || !strings.Contains(raw, "could not record the request") {
		t.Fatalf("%d %s", code, raw)
	}
	if b.own.asked.Load() != 0 {
		t.Error("the request went to the own model without its receipt")
	}
	b.wait()
	appendHead = gateway.AppendHead
	if p := b.pairs(); len(p) != 1 || p[0].a.Error != "upstream-unreachable" {
		t.Errorf("receipts: %+v", p)
	}
	if metricOf(b.g.Metrics(), "esgate_down_to_local_total", "route", "/cloud", "why", "unreachable") != 0 {
		t.Error("the request is counted as one that went to the own model")
	}
}

// ⭐ Остановка, пока агенты ждут облако: они сразу получают отказ, пробы
// кончаются, и остановка никого не ждёт.
func TestDownStopWhileAgentsWait(t *testing.T) {
	b := newDownBench(t)
	b.net.Store(netRefused)
	var wg sync.WaitGroup
	codes := make([]int, 8)
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i], _ = b.claude(fmt.Sprint("s", i))
		}()
	}
	eventually(t, "the requests wait", func() bool { return b.g.stats.inFlight.Load() == int64(len(codes)) && b.why("/claude") != "" })
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	b.wait()
	if d := time.Since(start); d > 15*time.Second {
		t.Errorf("the gateway stopped in %v", d)
	}
	wg.Wait()
	for i, c := range codes {
		if c != http.StatusBadGateway {
			t.Errorf("request %d: %d", i, c)
		}
	}
	n := b.dials.Load()
	time.Sleep(100 * time.Millisecond)
	if b.dials.Load() != n {
		t.Error("the probe goes on after the gateway has stopped")
	}
	for _, p := range b.pairs() {
		if p.q.Down != nil || p.a.Error != "upstream-unreachable" {
			t.Errorf("receipts: %+v %+v", p.q, p.a)
		}
	}
}

// API, которое на HEAD молчит, а на вопросы отвечает, иначе осталось бы
// недоступным, пока его не спросит кто-то живой: пробе хватает соединения
// (P-1097).
func TestDownACloudThatIsSilentToTheProbe(t *testing.T) {
	b := newDownBench(t)
	b.cloud.deaf.Store(true)
	b.net.Store(netRefused)
	b.chat("", downAsk)
	b.net.Store(netOK)
	start := time.Now()
	eventually(t, "the probe has got a connection", func() bool { return b.why("/cloud") == "" })
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("the probe took %v: it waits for more than a connection", d)
	}
	code, raw := b.chat("", downAsk)
	want(t, "the next question", "cloud", code, raw)
}

// Пока агенты ждут, вернётся ли облако, шлюз пробует его часто, потом — редко;
// ответа проба ждёт не дольше срока.
func TestDownHowOftenTheProbeKnocks(t *testing.T) {
	b := newDownBench(t)
	b.times(func(d *downTimes) { d.quick, d.probe, d.answer = 10*time.Millisecond, time.Hour, 50*time.Millisecond })
	b.net.Store(netSilent) // соединение само отказало бы через 10 секунд
	b.g.cloudLost(b.g.routes["/cloud"])
	eventually(t, "the probes go one after another", func() bool { return b.dials.Load() >= 4 })
	b.age("/cloud", 21*time.Second)
	eventually(t, "the probes become rare", func() bool {
		n := b.dials.Load()
		time.Sleep(200 * time.Millisecond)
		return b.dials.Load() == n
	})
	if b.why("/cloud") != WhyUnreachable {
		t.Errorf("the cloud is %q", b.why("/cloud"))
	}
}

// Остановка ждёт и пробу: после неё шлюз ничего не делает.
func TestDownStopWaitsForTheProbe(t *testing.T) {
	var over atomic.Bool
	b := newDownBench(t, func(c *Config) {
		tr := c.Transport
		c.Transport = roundTripper(func(r *http.Request) (*http.Response, error) {
			if r.Method != http.MethodHead {
				return tr.RoundTrip(r)
			}
			<-r.Context().Done()
			time.Sleep(200 * time.Millisecond)
			over.Store(true)
			return nil, r.Context().Err()
		})
	})
	b.net.Store(netRefused)
	code, raw := b.chat("", downAsk)
	want(t, "the cloud is down", "own", code, raw)
	b.wait()
	if !over.Load() {
		t.Error("the gateway has stopped, and its probe goes on")
	}
}

// ⭐ Полсотни вопросов разом, когда облако пропало: каждый получает ответ своей
// модели, у каждого — целые пары квитанций, проба одна.
func TestDownFiftyAtOnce(t *testing.T) {
	b := newDownBench(t, func(c *Config) { c.Rules = nil })
	b.times(func(d *downTimes) { d.quick, d.probe = time.Hour, time.Hour })
	b.net.Store(netRefused)
	var wg sync.WaitGroup
	bad := make(chan string, 50)
	for i := range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body := strings.Replace(downAsk, "2+2", fmt.Sprint(i, "+", i), 1)
			if code, raw := b.chat("", body); code != 200 || !strings.Contains(raw, "I am own") {
				bad <- fmt.Sprint(i, ": ", code, " ", raw)
			}
		}()
	}
	wg.Wait()
	close(bad)
	for s := range bad {
		t.Error(s)
	}
	p := b.pairs()
	tries, of := map[string]bool{}, 0
	for _, x := range p {
		if x.q.Down == nil {
			if x.a.Error != "upstream-unreachable" {
				t.Errorf("an attempt: %+v", x.a)
			}
			tries[x.q.Req] = true
		}
	}
	for _, x := range p {
		if x.q.Down == nil {
			continue
		}
		if x.a.Answer != "I am own" {
			t.Errorf("an answer of the own model: %+v", x.a)
		}
		if x.q.Down.Of != "" {
			if of++; !tries[x.q.Down.Of] {
				t.Errorf("the attempt %s is not among the receipts, or two requests replace it", x.q.Down.Of)
			}
			delete(tries, x.q.Down.Of)
		}
	}
	if len(p)-of != 50 || len(tries) != 0 {
		t.Errorf("%d pairs, %d of them replace an attempt, %d attempts without a replacement", len(p), of, len(tries))
	}
	if n := b.dials.Load(); n != int64(of)+1 { // каждая попытка и одна проба
		t.Errorf("%d dials for %d attempts, want one probe more", n, of)
	}
}

// ⭐ Маршрут без when_down: запросы ведут себя, как прежде, а показатель и
// журнал говорят, что облака нет.
func TestDownWithoutWhenDown(t *testing.T) {
	b := newDownBench(t)
	ask := func() (int, string) {
		resp, raw := b.post("/plain/chat/completions", downAsk, map[string]string{"x-es-token": b.tk.nikolay})
		return resp.StatusCode, string(raw)
	}
	b.net.Store(netRefused)
	for range 2 {
		if code, raw := ask(); code != http.StatusBadGateway || !strings.Contains(raw, unreachableText) {
			t.Fatalf("%d %s", code, raw)
		}
	}
	if metricOf(b.g.Metrics(), "esgate_cloud_down", "route", "/plain") != 1 || b.log.count("has no \\\"when_down\\\"") != 1 {
		t.Errorf("the metric or the log does not say the cloud is down:\n%s", b.lines())
	}
	b.net.Store(netOK)
	eventually(t, "the cloud is up again", func() bool { return b.why("/plain") == "" })
	b.cloud.status.Store(529)
	for range 4 {
		if code, raw := ask(); code != 529 || raw != overloaded {
			t.Fatalf("%d %s", code, raw)
		}
	}
	if b.why("/plain") != "status 529" || b.own.asked.Load() != 0 {
		t.Errorf("down %q, the own model was asked %d times", b.why("/plain"), b.own.asked.Load())
	}
}

// ⭐ Администратору — один раз, когда облака нет дольше минуты, и ещё раз,
// когда оно вернулось. О коротком обрыве — ничего.
func TestDownTellsTheAdministrator(t *testing.T) {
	b := newDownBench(t)
	b.times(func(d *downTimes) { d.quick, d.probe = 10*time.Millisecond, 10*time.Millisecond })
	b.net.Store(netRefused)
	b.chat("", downAsk)
	b.net.Store(netOK)
	eventually(t, "the cloud is up again", func() bool { return b.why("/cloud") == "" })
	if e := b.events(); len(e) != 0 {
		t.Fatalf("told of a short break: %+v", e)
	}
	b.net.Store(netRefused)
	b.chat("", downAsk)
	b.age("/cloud", 61*time.Second)
	eventually(t, "the administrator is told", func() bool { return len(b.events()) > 0 })
	time.Sleep(50 * time.Millisecond)
	b.chat("", downAsk)
	e := b.events()
	host := b.g.routes["/cloud"].Upstream.Host
	if len(e) != 1 || e[0].Up || e[0].Route != "/cloud" || e[0].Upstream != host || e[0].Model != "" || e[0].Why != "unreachable" || !e[0].Local || e[0].At.Sub(e[0].Since) < time.Minute {
		t.Fatalf("told: %+v", e)
	}
	b.net.Store(netOK)
	eventually(t, "the administrator is told of the return", func() bool { return len(b.events()) == 2 })
	if u := b.events()[1]; !u.Up || u.Why != "unreachable" || !u.Since.Equal(e[0].Since) {
		t.Errorf("the return: %+v", u)
	}
	// Отказы статусом — от запросов: и о них, и у маршрута без when_down.
	b.cloud.status.Store(503)
	for range 3 {
		b.post("/plain/chat/completions", downAsk, map[string]string{"x-es-token": b.tk.nikolay})
	}
	b.age("/plain", 61*time.Second)
	b.post("/plain/chat/completions", downAsk, map[string]string{"x-es-token": b.tk.nikolay})
	b.post("/plain/chat/completions", downAsk, map[string]string{"x-es-token": b.tk.nikolay})
	if e = b.events(); len(e) != 3 || e[2].Route != "/plain" || e[2].Model != "gpt-5.2" || e[2].Why != "status 503" || e[2].Local || e[2].Up {
		t.Fatalf("told of refusals: %+v", e)
	}
	b.cloud.status.Store(0)
	b.post("/plain/chat/completions", downAsk, map[string]string{"x-es-token": b.tk.nikolay})
	if e = b.events(); len(e) != 4 || !e[3].Up || e[3].Model != "gpt-5.2" || e[3].Why != "status 503" || !e[3].Since.Equal(e[2].Since) {
		t.Errorf("told of the model's return: %+v", e)
	}
}

// ⭐ Обрыв посреди отказов — другая беда, и отказов он не отменяет (P-1094): до
// облака снова доходят, а модель так и не ответила. Весть администратору одна.
func TestDownABreakAmongRefusals(t *testing.T) {
	b := newDownBench(t, func(c *Config) { c.Rules = nil })
	b.cloud.status.Store(529)
	for range 3 {
		b.chat("", downAsk)
	}
	b.age("/cloud", 2*time.Minute)
	b.chat("", downAsk) // пробует облако: снова отказ, и администратору сказано
	b.age("/cloud", 40*time.Second)
	b.net.Store(netRefused)
	code, raw := b.chat("", downAsk)
	want(t, "the question that broke", "own", code, raw)
	c := b.g.clouds.of["/cloud"]
	lost := func() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.lost.why != "" }
	b.net.Store(netOK)
	eventually(t, "the cloud can be reached", func() bool { return !lost() })
	asked := b.cloud.asked.Load()
	code, raw = b.chat("", downAsk)
	want(t, "the next question", "own", code, raw)
	if b.why("/cloud") != "status 529" || b.cloud.asked.Load() != asked {
		t.Errorf("the model is %q; the cloud was asked %d times more, want 0: the question that broke has just tried it", b.why("/cloud"), b.cloud.asked.Load()-asked)
	}
	if e := b.events(); len(e) != 1 || e[0].Up || e[0].Why != "status 529" {
		t.Errorf("the administrator is told: %+v; want one message, that the model refuses", e)
	}
	// Ответ 500 — уже не «не дошли», и отказов он не отменяет.
	b.net.Store(netRefused)
	b.times(func(d *downTimes) { d.quick, d.probe = time.Hour, time.Hour })
	b.g.cloudLost(b.g.routes["/cloud"])
	b.heard("/cloud", "gpt-5.2", 500)
	if lost() || b.why("/cloud") != "status 529" {
		t.Errorf("the cloud answered 500: lost %v, %q", lost(), b.why("/cloud"))
	}
}

// Соединение открылось не у пробы, а у чьего-то запроса: спящая проба просыпается
// и кончается, а новый обрыв начинает свою — сразу, а не через остаток её сна
// (P-1090).
func TestDownTheProbeDoesNotOversleep(t *testing.T) {
	b := newDownBench(t)
	b.times(func(d *downTimes) { d.quick, d.probe = time.Hour, time.Hour })
	c := b.g.clouds.of["/cloud"]
	probing := func() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.probing }
	b.net.Store(netRefused)
	b.chat("", downAsk)
	eventually(t, "the first probe", func() bool { return b.dials.Load() == 2 })
	b.net.Store(netOK)
	b.models("/cloud", "chat")
	if b.why("/cloud") != "" {
		t.Fatalf("a list came, and the cloud is %q", b.why("/cloud"))
	}
	eventually(t, "the probe that slept is over", func() bool { return !probing() })
	b.net.Store(netRefused)
	b.chat("", downAsk)
	eventually(t, "the probe of the second break", func() bool { return b.dials.Load() == 4 })
}

// Ошибка, которую вызвал сам запрос, — не облако (P-1089): заголовки длиннее, чем
// оно берёт, и просьба о другом протоколе. Список моделей шлюз отдаёт и без
// токена: прислать такое может любой, кто дошёл до порта.
func TestDownACrookedRequestIsNotTheCloud(t *testing.T) {
	tr := NewTransport()
	cloud := http2Cloud(t, tr, func(w http.ResponseWriter, r *http.Request) {
		if v := r.Header.Get("Upgrade"); v != "" {
			t.Errorf("the cloud got Upgrade: %q", v)
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"choices":[{"index":0,"message":{"content":"I am cloud"},"finish_reason":"stop"}]}`)
	}, func(s *http.Server) { s.MaxHeaderBytes = 64 << 10 })
	own := newFakeModel(t, "own")
	b := newBench(t, nil, func(c *Config) {
		c.Transport = tr
		c.Routes = []Route{{Path: "/cloud", API: APIOpenAI, Upstream: mustURL(cloud.URL + "/v1"), Private: mustURL(own.srv.URL + "/v1"), WhenDown: WhenDownLocal}}
	})
	log := b.logTo()
	good := func(what string) {
		t.Helper()
		resp, raw := b.post("/cloud/chat/completions", downAsk, map[string]string{"x-es-user": "ivanov"})
		want(t, what, "cloud", resp.StatusCode, string(raw))
	}
	good("a question")
	send := func(method, path, body string, h map[string]string) int {
		t.Helper()
		req, _ := http.NewRequest(method, b.front.URL+path, strings.NewReader(body))
		for k, v := range h {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}
	big := strings.Repeat("a", 100<<10)
	for range 5 {
		if code := send("GET", "/cloud/models", "", map[string]string{"X-Big": big, "Authorization": "Bearer other"}); code != http.StatusBadGateway {
			t.Errorf("a list with headers the cloud does not take: %d", code)
		}
		if code := send("POST", "/cloud/chat/completions", downAsk, map[string]string{"x-es-user": "ivanov", "X-Big": big}); code != http.StatusBadGateway {
			t.Errorf("a question with headers the cloud does not take: %d", code)
		}
		if code := send("POST", "/cloud/chat/completions", downAsk, map[string]string{"x-es-user": "ivanov", "Connection": "Upgrade", "Upgrade": "h2c"}); code != 200 {
			t.Errorf("a question that asks for h2c: %d", code)
		}
		if code := send("GET", "/cloud/models", "", map[string]string{"Connection": "Upgrade", "Upgrade": "\xff"}); code != 200 {
			t.Errorf("a list that asks for a protocol without a name: %d", code)
		}
	}
	good("a question after them")
	if log.count("does not answer") != 0 || own.asked.Load() != 0 || metricOf(b.g.Metrics(), "esgate_cloud_down", "route", "/cloud") != 0 {
		t.Errorf("requests the cloud never saw made it unavailable; the own model was asked %d times", own.asked.Load())
	}
}

// Отказ, который клиенту не уходит, не кончается: шлюз ждёт его две секунды, а
// не вечно.
func TestDownARefusalThatDoesNotEnd(t *testing.T) {
	b := newDownBench(t)
	b.refuse("/cloud", "gpt-5.2", 503, 503)
	stop := make(chan struct{})
	defer close(stop)
	b.cloud.behave(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(503)
		io.WriteString(w, "busy")
		w.(http.Flusher).Flush()
		select {
		case <-stop:
		case <-time.After(12 * time.Second):
		}
	})
	start := time.Now()
	code, raw := b.chat("", downAsk)
	want(t, "the third refusal", "own", code, raw)
	if d := time.Since(start); d > 8*time.Second {
		t.Errorf("the answer took %v", d)
	}
}

// Настройка маршрута: только "local" и только с адресом своей модели.
func TestWhenDownNeedsThePrivateUpstream(t *testing.T) {
	up, _ := url.Parse("https://api.example.com/v1")
	own, _ := url.Parse("http://127.0.0.1:11434/v1")
	for _, c := range []struct {
		r   Route
		err string
	}{
		{Route{WhenDown: "local", Private: own}, ""},
		{Route{Private: own}, ""},
		{Route{WhenDown: "local"}, "without a private upstream"},
		{Route{WhenDown: "cloud", Private: own}, `when down "cloud"`},
		{Route{WhenDown: "local", Local: true}, "without a private upstream"},
	} {
		c.r.Path, c.r.API, c.r.Upstream = "/cloud", APIOpenAI, up
		_, err := CheckRoutes([]Route{c.r})
		if (err == nil) != (c.err == "") || err != nil && !strings.Contains(err.Error(), c.err) {
			t.Errorf("%+v: %v, want %q", c.r, err, c.err)
		}
	}
}
