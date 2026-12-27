package llmgate

// Личное, ушедшее в облако (DECISIONS, п. 132): находка в квитанциях, скрытый
// текст, нетронутое тело, проверка, которая не держит запрос, и тревоги.

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

const testPhone = "+7 701 234 56 78"

// exposedBody — разговор Claude Code: телефон — в прочитанном раньше файле,
// ИИН — в новом вопросе.
const exposedBody = `{"model":"claude-test","messages":[{"role":"user","content":"прочитай файл"},{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Read","input":{}}]},` +
	`{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"Клиент Асель, ` + testPhone + `"}]},{"role":"assistant","content":"Прочитал"},` +
	`{"role":"user","content":"Составь письмо клиенту с ИИН ` + testIIN + `"}]}`

// watch — тревоги, поднятые шлюзом, и настройка, которая их ловит.
type watchExposed struct {
	mu   sync.Mutex
	seen []Exposure
}

func (w *watchExposed) opt(c *Config) {
	c.Exposed = func(x Exposure) {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.seen = append(w.seen, x)
	}
}

func (w *watchExposed) all() []Exposure {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]Exposure(nil), w.seen...)
}

// kinds — находки строкой: «iin 1, phone 2».
func kinds(f []FindCount) string {
	var s []string
	for _, c := range f {
		s = append(s, fmt.Sprint(c.Kind, " ", c.N))
	}
	return strings.Join(s, ", ")
}

func answerWith(text string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"text","text":%q}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`, text)
	}
}

// Маршрут без своей модели: запрос с личным уходит в облако как есть, до
// байта, а квитанции говорят, что в нём было: квитанция запроса — о новом
// вопросе, квитанция ответа — обо всём теле. В текстах квитанций — вид вместо
// значения, и в ответе, который его повторил. Тревога — одна, с обоими видами.
func TestExposedThroughARouteWithoutALocalModel(t *testing.T) {
	var got []byte
	var w watchExposed
	b := newBench(t, func(rw http.ResponseWriter, r *http.Request) {
		got, _ = io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(nil))
		answerWith("Письмо для ИИН "+testIIN+", телефон "+testPhone+" готово")(rw, r)
	}, w.opt)
	_, answer := b.post(msgPath, exposedBody, askHeaders)
	if string(got) != exposedBody {
		t.Fatal("the body that reached the model is not the client's")
	}
	if !bytes.Contains(answer, []byte(testIIN)) {
		t.Fatal("the answer the client got was changed")
	}
	recs := b.chain()
	if len(recs) != 2 {
		t.Fatalf("%d receipts, want 2", len(recs))
	}
	q, a := recs[0].Request, recs[1].Response
	if q.Prompt != "Составь письмо клиенту с ИИН [iin]" || kinds(q.Exposed) != "iin 1" || q.Checked || q.Private != nil || q.Upstream != b.upHost() {
		t.Errorf("request receipt: %+v", q)
	}
	if a.Answer != "Письмо для ИИН [iin], телефон [phone] готово" || kinds(a.Exposed) != "iin 1, phone 1" || a.Checked {
		t.Errorf("response receipt: %+v", a)
	}
	file, _ := os.ReadFile(b.receipts)
	for _, v := range []string{testIIN, "234 56 78"} {
		if bytes.Contains(file, []byte(v)) {
			t.Errorf("%s is in the receipts", v)
		}
	}
	if x := w.all(); len(x) != 1 || x[0].User != "ivanov" || x[0].Client != "/anthropic" || x[0].Req != q.Req || kinds(x[0].Found) != "iin 1, phone 1" || x[0].More != 0 {
		t.Errorf("alerts: %+v", x)
	}
	if n := gateMetric(b.g, "esgate_private_to_cloud_total", "iin"); n != 1 {
		t.Errorf("the counter of iin: %v", n)
	}
	if n := metricOf(b.g.Metrics(), "esgate_private_to_cloud_requests_total"); n != 1 {
		t.Errorf("one request with two kinds counts as %v", n)
	}
}

// gateMetric — значение показателя шлюза с меткой label.
func gateMetric(g *Gateway, name, label string) float64 {
	for _, f := range g.Metrics() {
		if f.Name != name {
			continue
		}
		for _, s := range f.Samples {
			if len(s.Labels) == 1 && s.Labels[0][1] == label {
				return s.Value
			}
		}
	}
	return 0
}

// Что не помечается: запрос без личного (квитанция ответа говорит, что тело
// проверено), выключенная проверка (всё как прежде: текст как есть), маршрут к
// своей модели, сжатое тело, тело, которое не разобрать.
func TestExposedNothingToMark(t *testing.T) {
	plain := strings.NewReplacer(testIIN, "900101300019", testPhone, "без телефона").Replace(exposedBody)
	for _, c := range []struct {
		name, body, prompt string
		hdr                map[string]string
		opt                func(*Config)
		checked            bool
	}{
		{"nothing private", plain, "Составь письмо клиенту с ИИН 900101300019", nil, func(*Config) {}, true},
		{"marking is off", exposedBody, "Составь письмо клиенту с ИИН " + testIIN, nil, func(c *Config) { c.Private = &Private{NoMark: true} }, false},
		{"a model on the office's server", exposedBody, "Составь письмо клиенту с ИИН " + testIIN, nil, func(c *Config) { c.Routes[0].Local = true }, false},
		{"a compressed body", exposedBody, "", map[string]string{"Content-Encoding": "zstd"}, func(*Config) {}, false},
		{"not JSON", "не JSON", "", nil, func(*Config) {}, false},
	} {
		var w watchExposed
		b := newBench(t, answerWith("ок"), w.opt, c.opt)
		hdr := map[string]string{"x-es-user": "ivanov"}
		for k, v := range c.hdr {
			hdr[k] = v
		}
		b.post(msgPath, c.body, hdr)
		recs := b.chain()
		if len(recs) != 2 {
			t.Fatalf("%s: %d receipts", c.name, len(recs))
		}
		q, a := recs[0].Request, recs[1].Response
		if q.Prompt != c.prompt || q.Exposed != nil || a.Exposed != nil || a.Checked != c.checked || len(w.all()) != 0 {
			t.Errorf("%s: prompt %q, exposed %v / %v, checked %v (want %v), alerts %v", c.name, q.Prompt, q.Exposed, a.Exposed, a.Checked, c.checked, w.all())
		}
	}
}

// Запрос, который правила не пустили, никуда не ушёл: личное в тексте
// квитанции скрыто, а «ушло в облако» не сказано и тревоги нет. Так же — когда
// до модели не дошли: ответа нет, и личного она не получила.
func TestExposedOnlyWhatLeft(t *testing.T) {
	var w watchExposed
	rb := newRulesBench(t, `{"groups": [{"name": "pilots", "people": ["nikolay"]}],
		"rules": [{"service": "llm", "who": "pilots", "route": "/cloud", "limit": "1/day"}, {"service": "llm", "who": "*", "route": "/local"}]}`,
		w.opt, func(c *Config) { c.Routes[0].Private = nil })
	ask := func(token string) requestBody {
		t.Helper()
		rb.ask(token, "/cloud", `{"model":"gpt-test","messages":[{"role":"user","content":"ИИН `+testIIN+`"}]}`)
		recs := rb.chain()
		return recs[len(recs)-2].Request
	}
	if q := ask(rb.tk.nikolay); kinds(q.Exposed) != "iin 1" || len(w.all()) != 1 {
		t.Fatalf("the request the rules let through: %+v, alerts %v", q, w.all())
	}
	// Предел исчерпан — и правила нет вовсе.
	if q := ask(rb.tk.nikolay); q.Policy.Refused != refusedLimit || q.Prompt != "ИИН [iin]" || q.Exposed != nil {
		t.Errorf("over the limit: %+v", q)
	}
	if q := ask(rb.tk.tkp); q.Policy.Refused == "" || q.Prompt != "ИИН [iin]" || q.Exposed != nil {
		t.Errorf("without a rule: %+v", q)
	}
	if x := w.all(); len(x) != 1 || x[0].Department != "Разработка" {
		t.Errorf("alerts: %+v", x)
	}

	w = watchExposed{}
	b := newBench(t, answerWith("ок"), w.opt)
	b.up.Close()
	b.post(msgPath, exposedBody, askHeaders)
	recs := b.chain()
	if len(recs) != 2 || recs[1].Response.Error != "upstream-unreachable" || kinds(recs[0].Request.Exposed) != "iin 1" {
		t.Fatalf("receipts: %+v", recs)
	}
	if x := w.all(); len(x) != 0 {
		t.Errorf("alerts about a request that reached nobody: %+v", x)
	}
}

// Проверка тела не держит ни запрос, ни ответ: пока она занята, клиент ответ
// получил до конца потока, а квитанция ответа и место человека ждут её конца.
// Остановка (Wait) ждёт их тоже.
func TestExposedCheckHoldsNobody(t *testing.T) {
	var w watchExposed
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-test\"}}\n\n")
		w.(http.Flusher).Flush()
		_, _ = io.WriteString(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
	}, w.opt, func(c *Config) { c.MaxRequests, c.MaxPerPerson = 1, 1 })
	free := sync.OnceFunc(func() {
		for range cap(b.g.scans) {
			<-b.g.scans
		}
	})
	defer free() // и при отказе ниже: иначе закрытие сервера ждало бы проверку
	for range cap(b.g.scans) {
		b.g.scans <- struct{}{}
	}
	// ask — запрос с пределом: конец потока, отложенный до конца проверки,
	// клиент ждал бы, сколько та идёт.
	ask := func() (int, error) {
		req, _ := http.NewRequest(http.MethodPost, b.front.URL+msgPath, strings.NewReader(exposedBody))
		for k, v := range askHeaders {
			req.Header.Set(k, v)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		_, err = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, err
	}
	if code, err := ask(); code != http.StatusOK || err != nil {
		t.Fatalf("status %d, %v: the answer waits for the check", code, err)
	}
	lines := func() int { data, _ := os.ReadFile(b.receipts); return bytes.Count(data, []byte("\n")) }
	if n := lines(); n != 1 {
		t.Fatalf("%d receipts while the body is not checked, want the request's only", n)
	}
	// Тело ещё в памяти, и место занято: второй запрос того же человека ждёт.
	// Спрашиваем, когда обработка первого уже вернулась (она ждёт проверку до
	// scanGrace): до того место занято и без проверки.
	time.Sleep(scanGrace + 100*time.Millisecond)
	if code, err := ask(); code != http.StatusTooManyRequests || err != nil {
		t.Errorf("a second request while the first body is in memory: %d, %v, want 429", code, err)
	}
	stopped := make(chan struct{})
	go func() { b.g.Wait(); close(stopped) }()
	select {
	case <-stopped:
		t.Fatal("the gateway stopped before the receipt of an answer")
	case <-time.After(50 * time.Millisecond):
	}
	free()
	<-stopped
	recs := b.chain()
	if len(recs) != 2 || kinds(recs[1].Response.Exposed) != "iin 1, phone 1" || !recs[1].Response.Complete || len(w.all()) != 1 {
		t.Fatalf("after the check: %d receipts, %v, alerts %v", len(recs), recs[len(recs)-1].Response.Exposed, w.all())
	}
	if n := len(b.g.slots); n != 0 {
		t.Errorf("%d places are still taken", n)
	}
}

// Большие тела проверяются по одному и друг друга не запирают: все запросы
// получают ответ, и у каждого — квитанция с найденным.
func TestExposedBigBodies(t *testing.T) {
	b := newBench(t, answerWith("ок"), func(c *Config) { c.MaxBody = 8 << 20 })
	body := strings.Replace(exposedBody, "прочитай файл", strings.Repeat("строка журнала ", bigScan/27+1), 1)
	if len(body) <= bigScan {
		t.Fatalf("the body is %d bytes, want over %d", len(body), bigScan)
	}
	// Пока идёт проверка большого тела, занято каждое место: рядом не идёт
	// никакая другая.
	most := 0
	for one := b.g.scanBehind([]byte(body)); !one.ready(100 * time.Microsecond); {
		most = max(most, len(b.g.scans))
	}
	if most != cap(b.g.scans) {
		t.Errorf("a big body took %d places of %d", most, cap(b.g.scans))
	}
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Go(func() {
			text := body
			if i%2 == 1 {
				text = exposedBody
			}
			if resp, _ := b.post(msgPath, text, askHeaders); resp.StatusCode != http.StatusOK {
				t.Errorf("request %d: status %d", i, resp.StatusCode)
			}
		})
	}
	wg.Wait()
	n := 0
	for _, r := range b.chain() {
		if r.Step == StepResponse {
			if n++; kinds(r.Response.Exposed) != "iin 1, phone 1" {
				t.Errorf("a response receipt: %v", r.Response.Exposed)
			}
		}
	}
	if n != 6 || len(b.g.scans) != 0 {
		t.Errorf("%d response receipts, %d places of the check still taken", n, len(b.g.scans))
	}
}

// Маршрут со своей моделью — как прежде: личное уводится к ней, и «ушло в
// облако» нет.
func TestExposedNotWhereTheLocalModelAnswers(t *testing.T) {
	var w watchExposed
	b := newBench(t, answerWith("ок"), w.opt, func(c *Config) {
		u, _ := url.Parse(c.Routes[0].Upstream.String() + "/local")
		c.Routes[0].Private = u
	})
	b.post(msgPath, exposedBody, askHeaders)
	recs := b.chain()
	if len(recs) != 2 || recs[0].Request.Private == nil || recs[0].Request.Exposed != nil || recs[1].Response.Exposed != nil || recs[1].Response.Checked || len(w.all()) != 0 {
		t.Fatalf("receipts %+v, alerts %v", recs, w.all())
	}
}

// Когда тревога поднимается: один разговор и вид — раз; новый вид в том же
// разговоре — ещё раз; о том же человеке и виде в других разговорах — не чаще
// ExposedEvery, и следующая говорит, сколько пропущено. Другой человек и вид
// не из списка настроек — сами по себе.
func TestExposeOnce(t *testing.T) {
	var w watchExposed
	b := newBench(t, answerWith("ок"), w.opt, func(c *Config) {
		c.ExposedEvery = time.Hour
		c.ExposedKinds = []string{FindIIN, FindCard}
	})
	at := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	step := func(after time.Duration, user, talk string, want string, found ...FindCount) {
		t.Helper()
		at = at.Add(after)
		before := len(w.all())
		b.g.expose(Exposure{At: at, Req: "r" + talk, User: user, Found: found}, talk)
		got := ""
		if x := w.all(); len(x) > before {
			got = fmt.Sprint(kinds(x[len(x)-1].Found), " +", x[len(x)-1].More)
		}
		if got != want {
			t.Errorf("%s of %s: alert %q, want %q", talk, user, got, want)
		}
	}
	iin, card, phone := FindCount{FindIIN, 1}, FindCount{FindCard, 2}, FindCount{FindPhone, 1}
	step(0, "ivanov", "t1", "iin 1 +0", iin, phone)                  // телефон не из списка — в тревогу не идёт
	step(time.Minute, "ivanov", "t1", "", iin)                       // тот же разговор
	step(time.Minute, "ivanov", "t1", "", iin, phone)                // и вид не из списка его не будит
	step(time.Minute, "ivanov", "t1", "iin 1, card 2 +0", iin, card) // новый вид
	step(time.Minute, "ivanov", "t2", "", iin)                       // другой разговор, но часа не прошло
	step(time.Minute, "ivanov", "t2", "", iin)                       // он же — второй раз не в счёт
	step(time.Minute, "ivanov", "t3", "", iin)                       //
	step(time.Minute, "petrova", "t9", "iin 1 +0", iin)              // другой человек
	step(time.Hour, "ivanov", "t4", "iin 1 +2", iin)                 // час прошёл: и сколько пропущено
	step(time.Hour, "ivanov", "t5", "iin 1 +0", iin)                 //
	step(2*time.Hour, "ivanov", "", "iin 1 +0", iin)                 // без разговора — запрос сам по себе
	step(24*time.Hour, "ivanov", "t1", "iin 1 +0", iin)              // сутки спустя — снова
	step(time.Hour, "ivanov", "t6", "", phone)                       // только вид не из списка
}

// «Могло уйти» не закрывает собой «ушло» (P-1068): оборвавшийся запрос клиент шлёт
// ещё раз, и о том, что дошло, сказать надо. Обратное закрывает: о том же личном
// уже сказано больше. Счёт часа у каждого слова свой.
func TestExposeMaybeThenForSure(t *testing.T) {
	var w watchExposed
	b := newBench(t, answerWith("ок"), w.opt, func(c *Config) { c.ExposedEvery = time.Hour })
	start := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	for i, s := range []struct {
		min        int
		user, talk string
		broke      bool
		want       string // "" — тревоги нет
	}{
		{0, "ivanov", "t1", true, "maybe +0"},
		{1, "ivanov", "t1", true, ""},         // тот же разговор
		{2, "ivanov", "t1", false, "sure +0"}, // повтор дошёл
		{3, "ivanov", "t1", true, ""},         // о нём уже сказано больше
		{4, "ivanov", "t1", false, ""},        //
		{5, "ivanov", "t2", true, ""},         // другой разговор, часа не прошло
		{6, "ivanov", "t3", false, ""},        //
		{61, "ivanov", "t4", true, ""},        // последняя тревога — на второй минуте
		{62, "ivanov", "t5", true, "maybe +3"},
		{63, "ivanov", "t6", false, "sure +0"}, // «ушло» последний раз было на второй минуте
		{63, "petrova", "t1", false, "sure +0"},
		{64, "petrova", "t2", true, ""}, // об этом человеке и виде сказано минуту назад
	} {
		before := len(w.all())
		b.g.expose(Exposure{At: start.Add(time.Duration(s.min) * time.Minute), Req: fmt.Sprint(i), User: s.user, Found: []FindCount{{FindIIN, 1}}, BrokeOff: s.broke}, s.talk)
		got := ""
		if x := w.all(); len(x) > before {
			got = map[bool]string{true: "maybe", false: "sure"}[x[len(x)-1].BrokeOff] + fmt.Sprint(" +", x[len(x)-1].More)
		}
		if got != s.want {
			t.Errorf("minute %d, %s of %s, broke off: %v: alert %q, want %q", s.min, s.talk, s.user, s.broke, got, s.want)
		}
	}
}

// Память о сказанном ограничена: сверх предела забывается старое, а всё свежее
// — разом.
func TestExposedMemoryIsBounded(t *testing.T) {
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	s := exposures{talks: map[string]saidAt{}, last: map[string]saidAt{}}
	for i := range maxExposed + 1 {
		s.talks[fmt.Sprint(i)] = saidAt{at: now.Add(-exposedKeep / 2)}
		s.last[fmt.Sprint(i)] = saidAt{at: now}
	}
	s.talks["fresh"] = saidAt{at: now}
	s.prune(now)
	if len(s.talks) != 1 || len(s.last) != 0 {
		t.Fatalf("after the prune: %d talks (want the fresh one), %d last (want none)", len(s.talks), len(s.last))
	}
}

// Мимо шлюза: тревога поднимается по ходу вопроса, а не в его конце, — о
// вопросе, и ещё раз о виде, который агент прочёл из файла. Из браузера — о
// сайте.
func TestExposedPastTheGateway(t *testing.T) {
	var w watchExposed
	tb := newTelBench(t, w.opt)
	ask := func(name string, seq int, kv ...string) telEvent {
		m := map[string]string{"prompt.id": "p1"}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return telEvent{name, seq, time.Time{}, m}
	}
	tb.logs(batchOf(t, "claude-code", "s1", ask("user_prompt", 1, "prompt", "Письмо клиенту с ИИН "+testIIN)))
	tb.logs(batchOf(t, "claude-code", "s1", ask("api_request_body", 2, "body", exposedBody)))
	tb.logs(batchOf(t, "claude-code", "s1", ask("api_request_body", 3, "body", exposedBody)))
	x := w.all()
	if len(x) != 2 || kinds(x[0].Found) != "iin 1" || kinds(x[1].Found) != "iin 1, phone 1" || x[1].User != "aigerim" || x[1].Client != "claude-code 1.0.0" {
		t.Fatalf("alerts: %+v", x)
	}
	if n := tb.lines(); n != 1 {
		t.Fatalf("%d receipts: the question is still open", n)
	}
	if n := gateMetric(tb.g, "esgate_private_to_cloud_total", "phone"); n != 0 {
		t.Errorf("an open question is counted: %v", n)
	}
	r := httptest.NewRequest(http.MethodPost, BrowserSent, strings.NewReader(`{"site":"chatgpt.com","page":"/c/1","text":"Карта 4111 1111 1111 1111"}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("x-es-token", tb.aigerim)
	rw := httptest.NewRecorder()
	if tb.g.Browser(rw, r); rw.Code != http.StatusNoContent {
		t.Fatalf("the browser event: %d %s", rw.Code, rw.Body)
	}
	x = w.all()
	if len(x) != 3 || x[2].Client != "chatgpt.com" || kinds(x[2].Found) != "card 1" {
		t.Fatalf("alerts after the browser: %+v", x)
	}
	recs := tb.chain()
	if len(recs) != 4 || x[0].Req != recs[0].Request.Req || x[2].Req != recs[1].Request.Req {
		t.Errorf("the alerts name %s and %s", x[0].Req, x[2].Req)
	}
	if a, b := gateMetric(tb.g, "esgate_private_to_cloud_total", "phone"), gateMetric(tb.g, "esgate_private_to_cloud_total", "card"); a != 1 || b != 1 {
		t.Errorf("counters: phone %v, card %v; want 1 and 1", a, b)
	}
	if n := metricOf(tb.g.Metrics(), "esgate_private_to_cloud_requests_total"); n != 2 {
		t.Errorf("a question and what was sent from the browser count as %v requests", n)
	}
}

// Агент без человека (п. 124): тревога называет того, кто за него отвечает, —
// через шлюз, мимо него и из браузера; у человека ответственного нет.
func TestExposedNamesWhoAnswersForAnAgent(t *testing.T) {
	path := t.TempDir() + "/users.json"
	tok := map[string]string{}
	var lines []string
	for name, rest := range map[string]string{"ivanov": "", "nightly": `, "owner": "ivanov"`} {
		token, sum := users.NewToken()
		tok[name] = token
		lines = append(lines, `{"name": "`+name+`", "token_sha256": "`+sum+`", "access": ["llm"]`+rest+`}`)
	}
	if err := os.WriteFile(path, []byte(`{"users": [`+strings.Join(lines, ",")+`]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := users.Load(path, users.Options{Service: "llm"})
	if err != nil {
		t.Fatal(err)
	}
	for name, owner := range map[string]string{"ivanov": "", "nightly": "ivanov"} {
		var w watchExposed
		b := newBench(t, answerWith("ок"), w.opt, func(c *Config) { c.Users, c.TokenHeader, c.ExposedEvery = list, "x-es-token", time.Nanosecond })
		send := func(h http.HandlerFunc, path string, body []byte) {
			t.Helper()
			r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("x-es-token", tok[name])
			rw := httptest.NewRecorder()
			if h(rw, r); rw.Code >= 300 {
				t.Fatalf("%s: %d %s", path, rw.Code, rw.Body)
			}
		}
		b.post(msgPath, exposedBody, map[string]string{"x-es-token": tok[name]})
		b.chain() // ответ записан — тревога поднята
		send(b.g.Telemetry, "/otel/v1/logs", batchOf(t, "claude-code", "s1", telEvent{"user_prompt", 1, time.Time{}, map[string]string{"prompt.id": "p1", "prompt": "ИИН " + testIIN}}))
		send(b.g.Browser, BrowserSent, []byte(`{"site":"chatgpt.com","page":"/c/1","text":"Карта 4111 1111 1111 1111"}`))
		x := w.all()
		if len(x) != 3 {
			t.Fatalf("%s: alerts %+v", name, x)
		}
		for _, e := range x {
			if e.User != name || e.Owner != owner {
				t.Errorf("%s through %s: owner %q, want %q", e.User, e.Client, e.Owner, owner)
			}
		}
	}
}

// Вид, которого проверка не знает, — ошибка настроек, а не тревога, которая
// никогда не придёт.
func TestExposedSettings(t *testing.T) {
	b := newBench(t, answerWith("ок"))
	cfg := b.g.cfg
	cfg.ExposedKinds = []string{"iin", "инн"}
	if _, err := New(cfg, nil); err == nil || !strings.Contains(err.Error(), `"инн"`) {
		t.Errorf("an unknown kind: %v", err)
	}
	cfg.ExposedKinds, cfg.ExposedEvery = nil, -time.Second
	if _, err := New(cfg, nil); err == nil {
		t.Error("a negative time between alerts is taken")
	}
	if b.g.cfg.ExposedEvery != DefaultExposedEvery {
		t.Errorf("the default is %s", b.g.cfg.ExposedEvery)
	}
}
