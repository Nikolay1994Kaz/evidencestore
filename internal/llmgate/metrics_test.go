package llmgate

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/metrics"
)

// metricOf — значение показателя name с метками labels (пары имя, значение), у
// Histogram — и с хвостом имени (_count); -1 — такого нет.
func metricOf(fams []metrics.Family, name string, labels ...string) float64 {
	for _, f := range fams {
	next:
		for _, s := range f.Samples {
			if f.Name+s.Suffix != name || len(s.Labels)*2 != len(labels) {
				continue
			}
			for i, l := range s.Labels {
				if l[0] != labels[2*i] || l[1] != labels[2*i+1] {
					continue next
				}
			}
			return s.Value
		}
	}
	return -1
}

// ⭐ Шаг 3.3: показатели шлюза — сколько запросов ушло и куда, сколько
// отказано и почему, сколько квитанций не легло; страница — в формате
// Prometheus.
func TestMetricsCountRequestsRefusalsAndReceipts(t *testing.T) {
	b := newBench(t, plainAPI, func(c *Config) { c.MaxBody = int64(len(askBody)) + 64 })
	b.ask()
	b.ask()
	if resp, _ := b.post("/nowhere/v1/messages", askBody, askHeaders); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("an unknown path: %d", resp.StatusCode)
	}
	if resp, _ := b.post(msgPath, askBody, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("no sender: %d", resp.StatusCode)
	}
	big := strings.Replace(askBody, `"max_tokens":1024`, `"max_tokens":1024,"pad":"`+strings.Repeat("x", 200)+`"`, 1)
	if resp, _ := b.post(msgPath, big, askHeaders); resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("a body over the limit: %d", resp.StatusCode)
	}
	m := b.g.Metrics()
	for _, c := range []struct {
		name   string
		labels []string
		want   float64
	}{
		{"esgate_up", nil, 1},
		{"esgate_requests_total", []string{"route", "/anthropic", "to", "cloud"}, 2},
		{"esgate_refused_total", []string{"why", "path"}, 1},
		{"esgate_refused_total", []string{"why", "sender"}, 1},
		{"esgate_refused_total", []string{"why", "body"}, 1},
		{"esgate_refused_total", []string{"why", "receipt"}, 0},
		{"esgate_receipts_unwritten_total", []string{"step", "request"}, 0},
		{"esgate_requests_in_flight", nil, 0},
		{"esgate_requests_limit", nil, 0},
		{"esgate_response_receipts_owed", nil, 0},
	} {
		if got := metricOf(m, c.name, c.labels...); got != c.want {
			t.Errorf("%s%v = %v, want %v", c.name, c.labels, got, c.want)
		}
	}
	var page bytes.Buffer
	if err := metrics.Write(&page, m); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		`esgate_requests_total{route="/anthropic",to="cloud"} 2`,
		`esgate_refused_total{why="body"} 1`,
		"# TYPE esgate_refused_total counter",
	} {
		if !strings.Contains(page.String(), line+"\n") {
			t.Errorf("the page has no line %q:\n%s", line, page.String())
		}
	}
}

// Квитанция запроса не легла — отказ «receipt» и незаписанная квитанция
// запроса; модель не ответила — сбой у маршрута.
func TestMetricsCountUnwrittenReceiptsAndUpstreamFailures(t *testing.T) {
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) { t.Error("the request reached the model API") },
		func(c *Config) {
			c.ReceiptsPath = filepath.Join(filepath.Dir(c.ReceiptsPath), "dir")
			if err := os.Mkdir(c.ReceiptsPath, 0o700); err != nil {
				t.Fatal(err)
			}
		})
	if resp, _ := b.post(msgPath, askBody, askHeaders); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("no receipt: %d", resp.StatusCode)
	}
	m := b.g.Metrics()
	if metricOf(m, "esgate_refused_total", "why", "receipt") != 1 || metricOf(m, "esgate_receipts_unwritten_total", "step", "request") != 1 ||
		metricOf(m, "esgate_requests_total", "route", "/anthropic", "to", "cloud") != 0 {
		t.Fatalf("a request whose receipt was not written: %+v", m)
	}

	u := newBench(t, func(w http.ResponseWriter, r *http.Request) {})
	u.up.Close()
	if resp, _ := u.post(msgPath, askBody, askHeaders); resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("the model API is down: %d", resp.StatusCode)
	}
	u.g.Wait()
	m = u.g.Metrics()
	if metricOf(m, "esgate_upstream_failures_total", "route", "/anthropic") != 1 || metricOf(m, "esgate_requests_total", "route", "/anthropic", "to", "cloud") != 1 {
		t.Fatalf("an upstream failure: %+v", m)
	}
}

// Ответы моделей — по маршруту, куда ходил запрос и статусу; токены — по виду;
// время — только у ответов без ошибки. Модель, которая не ответила, — не ответ.
func TestMetricsCountAnswersAndTokens(t *testing.T) {
	fail := false
	b := newBench(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if fail {
			w.WriteHeader(http.StatusTooManyRequests)
			io.WriteString(w, `{"type":"error","error":{"type":"rate_limit_error","message":"slow down"}}`)
			return
		}
		time.Sleep(20 * time.Millisecond)
		io.WriteString(w, `{"content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":100,"output_tokens":7,"cache_read_input_tokens":30,"cache_creation_input_tokens":5}}`)
	})
	b.ask()
	b.ask()
	fail = true
	if resp, _ := b.post(msgPath, askBody, askHeaders); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("the refusal of the model: %d", resp.StatusCode)
	}
	b.up.Close()
	b.post(msgPath, askBody, askHeaders)
	b.g.Wait()
	m := b.g.Metrics()
	at := func(more ...string) []string { return append([]string{"route", "/anthropic", "to", "cloud"}, more...) }
	for _, c := range []struct {
		name   string
		labels []string
		want   float64
	}{
		{"esgate_answers_total", at("status", "200"), 2},
		{"esgate_answers_total", at("status", "429"), 1},
		{"esgate_answers_total", at("status", "502"), 0},
		{"esgate_answers_total", at("status", "0"), -1},
		{"esgate_tokens_total", at("kind", "in"), 200},
		{"esgate_tokens_total", at("kind", "out"), 14},
		{"esgate_tokens_total", at("kind", "cache"), 70},
		{"esgate_answer_seconds_count", at(), 2},
		{"esgate_answer_seconds_bucket", at("le", "+Inf"), 2},
		{"esgate_upstream_failures_total", []string{"route", "/anthropic"}, 1},
	} {
		if got := metricOf(m, c.name, c.labels...); got != c.want {
			t.Errorf("%s%v = %v, want %v", c.name, c.labels, got, c.want)
		}
	}
	if s := metricOf(m, "esgate_answer_seconds_sum", at()...); s < 0.04 || s > 30 {
		t.Errorf("two answers of 20 ms took %v s", s)
	}
	if free, size := metricOf(m, "esgate_disk_free_bytes"), metricOf(m, "esgate_disk_size_bytes"); size <= 0 || free < 0 || free > size {
		t.Errorf("the disk: %v free of %v", free, size)
	}
}

// У OpenAI взятое из кэша уже входит в счёт прочитанного (prompt_tokens,
// input_tokens): дважды оно не считается. Codex отдаёт из кэша почти весь
// разговор, и график показал бы вдвое больше, чем было.
func TestMetricsCountCachedTokensOnce(t *testing.T) {
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		if strings.HasSuffix(r.URL.Path, "/responses") {
			io.WriteString(w, events(`{"type":"response.completed","response":{"id":"resp_1","status":"completed","output":[],"usage":{"input_tokens":5000,"input_tokens_details":{"cached_tokens":4096},"output_tokens":200}}}`))
			return
		}
		io.WriteString(w, chatStream)
	})
	for path, body := range map[string]string{"/openai/chat/completions": chatBody, "/openai/responses": `{"model":"gpt-test","stream":true,"input":"привет"}`} {
		if resp, got := b.post(path, body, askHeaders); resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d %s", path, resp.StatusCode, got)
		}
	}
	b.g.Wait()
	m := b.g.Metrics()
	for kind, want := range map[string]float64{"in": 20 + 904, "cache": 100 + 4096, "out": 30 + 200} {
		if got := metricOf(m, "esgate_tokens_total", "route", "/openai", "to", "cloud", "kind", kind); got != want {
			t.Errorf("%s: %v tokens, want %v", kind, got, want)
		}
	}
}

// Своя модель — своим рядом: и маршрут к ней, и личное с облачного маршрута.
func TestMetricsTellTheOwnModelApart(t *testing.T) {
	rb := newRulesBench(t, `{"rules": [{"service": "llm", "who": "*", "route": "/cloud", "private": "local"}, {"service": "llm", "who": "*", "route": "/local"}]}`)
	ask := func(text string) string {
		return `{"model":"gpt-test","messages":[{"role":"user","content":"` + text + `"}]}`
	}
	for _, x := range [][2]string{{"/cloud", "какая погода"}, {"/cloud", "позвони клиенту +7 701 123 45 67"}, {"/local", "привет"}} {
		if code, body := rb.ask(rb.tk.nikolay, x[0], ask(x[1])); code != http.StatusOK {
			t.Fatalf("%v: %d %s", x, code, body)
		}
	}
	rb.g.Wait()
	m := rb.g.Metrics()
	for _, c := range []struct {
		route, to string
		want      float64
	}{{"/cloud", "cloud", 1}, {"/cloud", "local", 1}, {"/local", "local", 1}, {"/local", "cloud", -1}} {
		answers := metricOf(m, "esgate_answers_total", "route", c.route, "to", c.to, "status", "200")
		times := metricOf(m, "esgate_answer_seconds_count", "route", c.route, "to", c.to)
		if answers != c.want || times != c.want {
			t.Errorf("on %s from %s: %v answers and %v times, want %v", c.route, c.to, answers, times, c.want)
		}
	}
}

// ⭐ Каждый ряд, который бывает, есть и нулём — с запуска: иначе после
// перезапуска шлюза база показателей не увидела бы второго такого же события, а
// первые большие числа приняла бы за начальные. Ряда, которого не бывает
// (своя модель у маршрута без неё), нет.
func TestMetricsStartAtZero(t *testing.T) {
	b := newDownBench(t)
	m := b.g.Metrics()
	zero := func(name string, labels ...string) {
		t.Helper()
		if got := metricOf(m, name, labels...); got != 0 {
			t.Errorf("%s %v = %v before the first event, want 0", name, labels, got)
		}
	}
	for _, r := range b.g.cfg.Routes {
		for _, to := range []string{"cloud", "local"} {
			way := []string{"route", r.Path, "to", to}
			if there := to == "cloud" && !r.Local || to == "local" && (r.Local || r.Private != nil); !there {
				if got := metricOf(m, "esgate_requests_total", way...); got != -1 {
					t.Errorf("%v: %v requests, and the route does not lead there", way, got)
				}
				continue
			}
			zero("esgate_requests_total", way...)
			for _, status := range []string{"200", "401", "429", "500", "529"} {
				zero("esgate_answers_total", append(way, "status", status)...)
			}
			for _, kind := range []string{"in", "cache", "out"} {
				zero("esgate_tokens_total", append(way, "kind", kind)...)
			}
		}
		zero("esgate_upstream_failures_total", "route", r.Path)
		if r.WhenDown != "" {
			zero("esgate_down_to_local_total", "route", r.Path, "why", WhyUnreachable)
			zero("esgate_down_to_local_total", "route", r.Path, "why", "sticky")
			zero("esgate_down_to_local_total", "route", r.Path, "why", "status 529")
		} else if got := metricOf(m, "esgate_down_to_local_total", "route", r.Path, "why", WhyUnreachable); got != -1 {
			t.Errorf("%s: %v requests in place of the cloud, and the route never does that", r.Path, got)
		}
	}
	for _, r := range []string{TelemetryRoute, BrowserRoute} {
		zero("esgate_requests_total", "route", r, "to", "cloud")
	}
	for _, why := range []string{"path", "sender", "vouch", "busy", "person", "body", "receipt", "rule", "limit"} {
		zero("esgate_refused_total", "why", why)
	}
	for _, kind := range allFinds {
		zero("esgate_private_to_cloud_total", "kind", kind)
	}
	zero("esgate_private_to_cloud_requests_total")
	zero("esgate_receipts_unwritten_total", "step", "request")
	zero("esgate_receipts_unwritten_total", "step", "response")
}

// Статус и токены в рассказе клиента пишет клиент. Статус — метка: число,
// которого у HTTP нет, своего ряда не заводит. А числом токенов счёт не
// переполнить.
func TestMetricsOfWhatAClientMakesUp(t *testing.T) {
	tb := newTelBench(t)
	huge := "9223372036854775807"
	for i, status := range []string{"200", "777777", "-1", "99", "600"} {
		p := string(rune('a' + i))
		tb.logs(telBatchOf(telRec("user_prompt", "s", p, 10*i+1, "prompt", "вопрос"),
			telRec("api_request", "s", p, 10*i+2, "http.response.status_code", status, "input_tokens", huge, "output_tokens", huge),
			telRec("api_error", "s", p, 10*i+3, "error", "overloaded", "status_code", status),
			telRec("api_request", "s", p, 10*i+4, "input_tokens", "5", "output_tokens", "7")))
	}
	// И тот, на котором вопрос кончился: он и пошёл бы в метку.
	for i, status := range []string{"777777", "-1", "99", "600"} {
		p := string(rune('m' + i))
		tb.logs(telBatchOf(telRec("user_prompt", "s", p, 10*i+61, "prompt", "вопрос"),
			telRec("api_error", "s", p, 10*i+62, "error", "overloaded", "status_code", status)))
	}
	tb.logs(telBatchOf(telRec("user_prompt", "s", "z", 199, "prompt", "ещё вопрос"))) // прежний закрыт
	m := tb.g.Metrics()
	for _, f := range m {
		for _, s := range f.Samples {
			if s.Value < 0 {
				t.Errorf("%s%v = %v", f.Name, s.Labels, s.Value)
			}
			if f.Name == "esgate_answers_total" && s.Labels[0][1] == TelemetryRoute && s.Value > 0 && s.Labels[2][1] != "200" {
				t.Errorf("a status made up by a client has a row of its own: %v", s.Labels)
			}
		}
	}
	if in, out := metricOf(m, "esgate_tokens_total", "route", TelemetryRoute, "to", "cloud", "kind", "in"), metricOf(m, "esgate_tokens_total", "route", TelemetryRoute, "to", "cloud", "kind", "out"); in != 25 || out != 35 {
		t.Errorf("tokens: %v in, %v out; want 25 and 35: a number no model gives is not counted", in, out)
	}
	var s stats
	for range 3 {
		s.answered("/cloud", "cloud", APIAnthropic, 200, &usageOut{In: 1<<63 - 1, Out: 1<<63 - 1}, time.Second, time.Second)
	}
	for k, n := range s.tokens {
		if n != 3*maxTokens {
			t.Errorf("%v: %d", k, n)
		}
	}
}

// Вопрос мимо шлюза (наблюдение) — тоже ответ облака, с токенами клиента. Времени
// у него нет: от вопроса до последнего события идёт весь ход агента, а не ответ
// модели, и «сколько ждут ответа» показывало бы десятки минут. Имени человека в
// показателях нет.
func TestMetricsOfTelemetry(t *testing.T) {
	tb := newTelBench(t)
	tb.logs(promptBatch("s1", "p1", "первый", 1))
	tb.advance(3 * time.Second)
	tb.logs(promptBatch("s1", "p1", "первый", 3))
	tb.logs(promptBatch("s1", "p2", "второй", 5)) // первый закрыт
	m := tb.g.Metrics()
	at := func(more ...string) []string {
		return append([]string{"route", TelemetryRoute, "to", "cloud"}, more...)
	}
	if got := metricOf(m, "esgate_answers_total", at("status", "200")...); got != 1 {
		t.Errorf("answers: %v", got)
	}
	if in, out := metricOf(m, "esgate_tokens_total", at("kind", "in")...), metricOf(m, "esgate_tokens_total", at("kind", "out")...); in != 10 || out != 14 {
		t.Errorf("tokens: %v in, %v out", in, out)
	}
	if got := metricOf(m, "esgate_answer_seconds_count", at()...); got != -1 {
		t.Errorf("a turn of an agent is among the answers of the models: %v", got)
	}
	var page bytes.Buffer
	if err := metrics.Write(&page, m); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(page.String(), "aigerim") {
		t.Errorf("the page names a person:\n%s", page.String())
	}
}

// Облако не ответило, и вместо него ответила своя модель (down.go). Ответ, время
// и токены — у неё, и считаются по формату маршрута: у Anthropic взятое из кэша в
// input_tokens не входит. Попытка, которая до облака не дошла, — не ответ, а
// отказ облака статусом — его ответ, хотя клиент о нём не узнал: один на вопрос,
// сколько бы раз шлюз его ни повторил.
func TestMetricsOfAnAnswerInstead(t *testing.T) {
	b := newDownBench(t)
	b.times(func(d *downTimes) { d.agents = 0 })
	b.own.behave(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/chat/completions") {
			io.WriteString(w, `{"id":"c1","choices":[{"index":0,"message":{"role":"assistant","content":"I am own"},"finish_reason":"stop"}],"usage":{"prompt_tokens":50,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":20}}}`)
			return
		}
		io.WriteString(w, `{"type":"message","content":[{"type":"text","text":"I am own"}],"stop_reason":"end_turn","usage":{"input_tokens":3,"cache_read_input_tokens":40,"output_tokens":7}}`)
	})
	b.net.Store(netRefused)
	code, raw := b.claude("s1")
	want(t, "the cloud cannot be reached", "own", code, raw)
	b.net.Store(netOK)
	b.cloud.status.Store(529)
	for range 3 { // первый облако спросит дважды, второй — раз, третий — ни разу
		code, raw = b.chat("", downAsk)
		want(t, "the cloud refuses", "own", code, raw)
	}
	b.g.Wait()
	m := b.g.Metrics()
	for _, c := range []struct {
		name  string
		label []string
		want  float64 // -1 — такого ряда нет
	}{
		{"esgate_answers_total", []string{"route", "/claude", "to", "local", "status", "200"}, 1},
		{"esgate_answers_total", []string{"route", "/claude", "to", "cloud", "status", "200"}, 0},
		{"esgate_upstream_failures_total", []string{"route", "/claude"}, 1},
		{"esgate_answer_seconds_count", []string{"route", "/claude", "to", "local"}, 1},
		{"esgate_answer_seconds_count", []string{"route", "/claude", "to", "cloud"}, -1},
		{"esgate_tokens_total", []string{"route", "/claude", "to", "local", "kind", "in"}, 3},
		{"esgate_tokens_total", []string{"route", "/claude", "to", "local", "kind", "cache"}, 40},
		{"esgate_answers_total", []string{"route", "/cloud", "to", "cloud", "status", "529"}, 2},
		{"esgate_answers_total", []string{"route", "/cloud", "to", "local", "status", "200"}, 3},
		{"esgate_answer_seconds_count", []string{"route", "/cloud", "to", "cloud"}, -1},
		{"esgate_tokens_total", []string{"route", "/cloud", "to", "local", "kind", "in"}, 90},
		{"esgate_tokens_total", []string{"route", "/cloud", "to", "local", "kind", "cache"}, 60},
	} {
		if got := metricOf(m, c.name, c.label...); got != c.want {
			t.Errorf("%s %v = %v, want %v", c.name, c.label, got, c.want)
		}
	}
}

// Агента шлюз держит и спрашивает облако, пока не выйдет срок: сколько бы раз
// связь ни оборвалась, без ответа остался один запрос — как в квитанциях.
func TestMetricsOfAQuestionAskedAgain(t *testing.T) {
	b := newDownBench(t)
	b.times(func(d *downTimes) { d.agents = 100 * time.Millisecond })
	b.cloud.behave(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
	code, raw := b.codex("s1")
	want(t, "the connection breaks each time", "own", code, raw)
	b.g.Wait()
	if p := b.pairs(); len(p) != 2 || p[0].a.Tries < 3 {
		t.Fatalf("the cloud was asked %d times, want several: %+v", p[0].a.Tries, p)
	}
	m := b.g.Metrics()
	if n, gone := metricOf(m, "esgate_requests_total", "route", "/codex", "to", "cloud"), metricOf(m, "esgate_upstream_failures_total", "route", "/codex"); n != 1 || gone != 1 {
		t.Errorf("requests to the cloud: %v, without an answer: %v; want 1 and 1", n, gone)
	}
}
