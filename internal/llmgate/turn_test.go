package llmgate

// Очередь к своей модели (turn.go; DECISIONS, п. 171).

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/policy"
)

// inLine — запрос в очереди: ждёт в стороне, end — чем кончилось.
type inLine struct {
	name string
	who  comer
	end  chan turnEnd
	quit context.CancelFunc
}

// ended — чем кончилось ожидание p.
func (p *inLine) ended(t *testing.T) turnEnd {
	t.Helper()
	select {
	case end := <-p.end:
		return end
	case <-time.After(10 * time.Second):
		t.Fatalf("%s still waits", p.name)
		return 0
	}
}

// someone — кто держит место с самого начала.
var someone = comer{"first", turnQuestion}

// lineUp ставит в очередь q запросы по порядку: «имя:ступень». Каждый следующий — когда
// прежний уже стоит.
func lineUp(t *testing.T, q *turns, who ...string) []*inLine {
	t.Helper()
	var out []*inLine
	for _, x := range who {
		name, rank, _ := strings.Cut(x, ":")
		user := strings.TrimRight(name, "0123456789")
		ctx, quit := context.WithCancel(context.Background())
		t.Cleanup(quit)
		p := &inLine{name, comer{user, turnRank(strings.Index("pqs", rank))}, make(chan turnEnd, 1), quit}
		inLine := func() (n int) {
			q.mu.Lock()
			defer q.mu.Unlock()
			for _, w := range q.waiting {
				if w.user == user {
					n++
				}
			}
			return n
		}
		before := inLine()
		go func() {
			p.end <- q.wait(ctx, context.Background(), p.who, time.Hour)
		}()
		eventually(t, name+" is in line", func() bool { return inLine() > before })
		out = append(out, p)
	}
	return out
}

// called — кого позвали из line, пока место освобождается n раз: по порядку. at — кто
// его держит: сначала отдаёт, под конец — последний из позванных.
func called(t *testing.T, q *turns, at *comer, line []*inLine, n int) string {
	t.Helper()
	var out []string
	for range n {
		q.done(*at, 0)
		eventually(t, "the next one is called", func() bool {
			for _, p := range line {
				select {
				case end := <-p.end:
					if end == turnMine {
						*at, out = p.who, append(out, p.name)
						return true
					}
				default:
				}
			}
			return false
		})
	}
	return strings.Join(out, " ")
}

// ⭐ Личное — первым, служебное чата — последним; внутри ступени люди чередуются, сколько
// бы запросов ни прислал один и кто бы ни начал раньше. С личным вперёд проходят по одному.
func TestTurnsGoToThePrivateFirstAndToEachPersonInTurn(t *testing.T) {
	for _, c := range []struct {
		name string
		line string
		want string
	}{
		{"by their rank", "a:s b:q c:p d:s e:q f:p", "c f b e a d"},
		{"one person after another", "agent1:q agent2:q agent3:q agent4:q ivan1:q anna1:q ivan2:q", "agent1 ivan1 anna1 agent2 ivan2 agent3 agent4"},
		{"one private request of each goes ahead", "agent1:p agent2:p agent3:p ivan1:p anna1:q", "agent1 ivan1 anna1 agent2 agent3"},
		{"the ordinary ones of the same person do not hold it back", "agent1:q agent2:q agent3:p ivan1:p ivan2:q", "agent3 ivan1 agent1 agent2 ivan2"},
		{"and hold back its second private one", "agent1:q agent2:q agent3:p agent4:p ivan1:q ivan2:q ivan3:q", "agent3 agent1 ivan1 agent2 ivan2 ivan3 agent4"},
		{"neither do the titles of the chat hold back the next question", "ivan1:s ivan2:s ivan3:s anna1:q anna2:q ivan4:q anna3:s", "anna1 ivan4 anna2 ivan1 anna3 ivan2 ivan3"},
	} {
		t.Run(c.name, func(t *testing.T) {
			q, at := newTurns(1, 100), someone
			if end := q.wait(t.Context(), t.Context(), at, time.Hour); end != turnMine {
				t.Fatalf("a free model: %v", end)
			}
			line := lineUp(t, q, strings.Fields(c.line)...)
			if got := called(t, q, &at, line, len(line)); got != c.want {
				t.Errorf("called: %s\nwant:   %s", got, c.want)
			}
		})
	}
}

// ⭐ Сколько может ждать, шлюз считает сам: модель отвечает по пять секунд — за минуту
// дождутся одиннадцать, по сорок — один. Остальные узнают об этом сразу, а не через
// минуту. Служебные запросы короче вопросов, и ждут их дольше.
func TestTurnsOfThoseWhoWillGetOne(t *testing.T) {
	for _, c := range []struct {
		name           string
		places, warmup int
		took           time.Duration
		rank           turnRank
		most           time.Duration
		want           int
	}{
		{"before the first answer, as with fifteen seconds", 1, 0, 0, turnQuestion, time.Minute, 4},
		{"five seconds", 1, 100, 5 * time.Second, turnQuestion, time.Minute, 12},
		{"five seconds, four at once", 4, 100, 5 * time.Second, turnQuestion, time.Minute, 47},
		{"forty seconds", 1, 100, 40 * time.Second, turnQuestion, time.Minute, 2},
		{"five minutes: one for each place all the same", 2, 100, 5 * time.Minute, turnQuestion, time.Minute, 2},
		{"titles of a second each", 1, 100, time.Second, turnService, serviceWait, 593},
	} {
		t.Run(c.name, func(t *testing.T) {
			q := newTurns(c.places, 0)
			for range c.warmup {
				q.join(comer{"before", c.rank}, 0)
				q.done(comer{"before", c.rank}, c.took)
			}
			for i := range c.places {
				q.join(comer{fmt.Sprint("busy", i), turnQuestion}, 0)
			}
			n := 0
			for ; n < 1000; n++ {
				if w, end := q.join(comer{fmt.Sprint("p", n), c.rank}, c.most); w == nil {
					if end != turnFull {
						t.Fatalf("number %d: %v", n, end)
					}
					break
				}
			}
			if n != c.want {
				t.Errorf("%d wait, want %d; an answer takes %v", n, c.want, q.held)
			}
		})
	}
	// Личный вопрос встаёт первым, сколько бы вопросов ни ждало; ждать же за всеми он не
	// обещал никому, и никого из них не выгоняет.
	q := newTurns(1, 0)
	q.join(someone, time.Hour)
	for i := range 4 {
		q.join(comer{fmt.Sprint("p", i), turnQuestion}, time.Minute)
	}
	if w, end := q.join(comer{"late", turnQuestion}, time.Minute); w != nil || end != turnFull {
		t.Errorf("the fifth question: %v", end)
	}
	if w, _ := q.join(comer{"ivan", turnPrivate}, time.Minute); w == nil || q.waiting[0] != w || len(q.waiting) != 5 {
		t.Errorf("a private question: %v, %d wait", w, len(q.waiting))
	}
}

// Сколько длится ответ, шлюз помнит по последним, а не по первым: модель заменили — и
// очередь стала другой. Но и не по одному: короткий ответ среди долгих счёта не меняет. Кто места
// не занимал, не в счёте.
func TestTurnsLearnHowLongAnAnswerTakes(t *testing.T) {
	q := newTurns(1, 0)
	for range 20 {
		q.join(someone, 0)
		q.done(someone, 40*time.Second)
	}
	if q.held[0].Round(time.Second) != 40*time.Second || q.held[1] != firstHeld[1] {
		t.Errorf("after twenty answers of 40 s: %v", q.held)
	}
	q.join(someone, 0)
	if q.done(someone, time.Second); q.held[0].Round(time.Second) != 30*time.Second {
		t.Errorf("after one short answer: %v", q.held)
	}
	for range 20 {
		q.join(someone, 0)
		q.done(someone, 2*time.Second)
		q.join(comer{"title", turnService}, 0)
		q.done(comer{"title", turnService}, time.Second)
	}
	for range 20 {
		q.join(someone, 0)
		q.done(someone, 0)
	}
	if q.held[0].Round(time.Second) != 2*time.Second || q.held[1].Round(time.Second) != time.Second {
		t.Errorf("after twenty of 2 s: %v", q.held)
	}
}

// На какой ступени запрос: у служебных запросов чата — по тому, ждёт ли человек их ответа.
// Запрос к поиску и выбор инструмента идут раньше самого ответа, и он их ждёт.
func TestTurnsOfEachKindOfRequest(t *testing.T) {
	for class, want := range map[string]turnRank{
		"title_generation": turnService, "tags_generation": turnService, "follow_up_generation": turnService, "emoji_generation": turnService, "autocomplete_generation": turnService,
		"query_generation": turnQuestion, "image_prompt_generation": turnQuestion, "function_calling": turnQuestion, "moa_response_generation": turnQuestion,
		"": turnQuestion, "main": turnQuestion, "subagent": turnQuestion, classAuxiliary: turnQuestion,
	} {
		ex := &exchange{class: class}
		if got := rankOf(ex); got != want {
			t.Errorf("%q: %d, want %d", class, got, want)
		}
		ex.private = &PrivateNote{}
		if want == turnQuestion {
			want = turnPrivate
		}
		if got := rankOf(ex); got != want {
			t.Errorf("%q with something private: %d, want %d", class, got, want)
		}
	}
}

// Кто пришёл позже, прошлого не навёрстывает: агент уже получил пять ответов, и новый
// человек со своими пятью чередуется с ним, а не идёт весь вперёд.
func TestTurnsDoNotMakeUpForThePast(t *testing.T) {
	q, at := newTurns(1, 100), someone
	q.join(at, time.Hour)
	old := lineUp(t, q, "agent1:q", "agent2:q", "agent3:q", "agent4:q", "agent5:q", "agent6:q", "agent7:q", "agent8:q")
	if got := called(t, q, &at, old, 5); got != "agent1 agent2 agent3 agent4 agent5" {
		t.Fatal(got)
	}
	line := append(old, lineUp(t, q, "ivan1:q", "ivan2:q", "ivan3:q", "ivan4:q")...)
	if got := called(t, q, &at, line, 7); got != "ivan1 agent6 ivan2 agent7 ivan3 agent8 ivan4" {
		t.Errorf("called: %s", got)
	}
	if len(q.has) != 1 || q.has[comer{"ivan", turnQuestion}] != 1 {
		t.Errorf("who has requests here: %v", q.has)
	}
}

// ⭐ Очередь полна: отказ получает тот, кому идти последним, — и тот, кто уже ждёт. Кто сам
// последний, узнаёт сразу.
func TestTurnsPushOutTheLast(t *testing.T) {
	q, at := newTurns(1, 3), someone
	q.join(at, time.Hour)
	line := lineUp(t, q, "title:s", "agent1:q", "agent2:q")
	if w, end := q.join(comer{"tags", turnService}, time.Hour); w != nil || end != turnFull {
		t.Fatalf("the queue is full, and a title of somebody else got a place: %v", end)
	}
	line = append(line, lineUp(t, q, "ivan:p")...)
	if end := line[0].ended(t); end != turnFull {
		t.Fatalf("a private question came, and the title did not leave the queue: %v", end)
	}
	line = append(line, lineUp(t, q, "anna:q")...)
	if end := line[2].ended(t); end != turnFull {
		t.Fatalf("another person came, and the second request of the agent did not leave the queue: %v", end)
	}
	if got := called(t, q, &at, line, 3); got != "ivan agent1 anna" {
		t.Errorf("called: %s", got)
	}
}

// Кто ушёл, не дождался или стоял в очереди, когда шлюз остановили, места не держит; а
// если его позвали тем же мигом, место не пропадает.
func TestTurnsOfThoseWhoLeave(t *testing.T) {
	q := newTurns(1, 10)
	q.join(someone, time.Hour)
	patient, done := context.WithTimeout(t.Context(), 10*time.Second)
	defer done()
	if end := q.wait(patient, t.Context(), comer{"late", turnQuestion}, time.Millisecond); end != turnLate {
		t.Errorf("not called in time: %v", end)
	}
	gone, leave := context.WithCancel(t.Context())
	leave()
	if end := q.wait(gone, t.Context(), comer{"gone", turnQuestion}, 10*time.Second); end != turnGone {
		t.Errorf("the client has left: %v", end)
	}
	if end := q.wait(t.Context(), gone, comer{"stop", turnQuestion}, 10*time.Second); end != turnStop {
		t.Errorf("the gateway stops: %v", end)
	}
	if busy, waiting := q.load(); busy != 1 || waiting != 0 || len(q.has) != 1 {
		t.Fatalf("%d at the model, %d waiting, %v", busy, waiting, q.has)
	}
	// Позвали тем же мигом: кто ушёл, отдаёт место следующему, а кто не дождался, берёт
	// его. Вытеснили — отказ, что бы ни случилось ещё.
	for range 100 {
		for _, c := range []struct {
			ctx  context.Context
			most time.Duration
			want turnEnd
		}{{gone, 10 * time.Second, turnGone}, {patient, 0, turnMine}} {
			q := newTurns(1, 1)
			q.join(someone, time.Hour)
			w, _ := q.join(comer{"second", turnQuestion}, time.Hour)
			q.done(someone, 0) // место — его
			time.Sleep(10 * time.Microsecond)
			end := q.await(c.ctx, t.Context(), w, c.most)
			if busy, _ := q.load(); end != turnMine && end != c.want || (end == turnMine) != (busy == 1) || len(q.has) != busy {
				t.Fatalf("called at the moment of %v: %v, %d at the model, %v", c.want, end, busy, q.has)
			}
			q = newTurns(1, 1)
			q.join(someone, time.Hour)
			w, _ = q.join(comer{"second", turnQuestion}, time.Hour)
			q.join(comer{"third", turnPrivate}, time.Hour)
			if end := q.await(c.ctx, t.Context(), w, c.most); end != turnFull {
				t.Fatalf("pushed out at the moment of %v: %v", c.want, end)
			}
		}
	}
}

// Сколько бы ни приходило, уходило и не дожидалось, у модели не больше стольких, сколько
// можно; пока кто-то ждёт, свободных мест нет; а под конец не остаётся никого.
func TestTurnsNeverLoseAPlace(t *testing.T) {
	q := newTurns(3, 6)
	var wg sync.WaitGroup
	var mu sync.Mutex
	at, most, ends := 0, 0, map[turnEnd]int{}
	for i := range 400 {
		wg.Go(func() {
			r := rand.New(rand.NewPCG(uint64(i), 1))
			time.Sleep(time.Duration(r.IntN(40)) * time.Millisecond)
			ctx, quit := context.WithTimeout(context.Background(), time.Duration(1+r.IntN(20))*time.Millisecond)
			defer quit()
			who := comer{fmt.Sprint("p", r.IntN(7)), turnRank(r.IntN(3))}
			end := q.wait(ctx, context.Background(), who, time.Duration(1+r.IntN(10))*time.Millisecond)
			mu.Lock()
			ends[end]++
			if end == turnMine {
				at++
				most = max(most, at)
			}
			mu.Unlock()
			if b, w := q.load(); b > 3 || w > 6 || w > 0 && b < 3 {
				t.Errorf("%d at the model, %d waiting", b, w)
			}
			if end == turnMine {
				time.Sleep(time.Duration(r.IntN(10)) * time.Millisecond)
				mu.Lock()
				at--
				mu.Unlock()
				q.done(who, 0)
			}
		})
	}
	wg.Wait()
	if b, w := q.load(); b != 0 || w != 0 || len(q.has) != 0 {
		t.Errorf("after all: %d at the model, %d waiting, %v", b, w, q.has)
	}
	if most != 3 || ends[turnFull] == 0 || ends[turnLate] == 0 || ends[turnMine] == 0 {
		t.Errorf("at most %d at once; ends %v", most, ends)
	}
}

func TestServerOf(t *testing.T) {
	for raw, want := range map[string]string{
		"http://127.0.0.1:11434": "127.0.0.1:11434", "http://localhost:11434/v1": "127.0.0.1:11434", "http://[::1]:11434/v1": "127.0.0.1:11434",
		"https://LLM.office.kz/v1": "llm.office.kz:443", "https://llm.office.kz:443": "llm.office.kz:443", "http://10.0.0.5": "10.0.0.5:80", "https://[2001:db8::1]": "[2001:db8::1]:443",
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := serverOf(u); got != want {
			t.Errorf("%s: %s, want %s", raw, got, want)
		}
	}
}

// Очередь есть у каждой своей модели: и у той, куда уходит личное, и у той, к которой ведёт
// весь маршрут, — а у облака её нет.
func TestServerOfEachRoute(t *testing.T) {
	at := func(raw string) *url.URL {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	got := ownServers([]Route{
		{Path: "/cloud", Upstream: at("https://api.office.example/v1"), Private: at("http://127.0.0.1:4000/v1")},
		{Path: "/marks", Upstream: at("https://api.office.example/v1")},
		{Path: "/same", Upstream: at("http://localhost:4000/v1"), Local: true},
		{Path: "/chat", Upstream: at("http://127.0.0.1:11434/v1"), Local: true},
	})
	if want := []string{"127.0.0.1:4000", "127.0.0.1:11434"}; !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

// ⭐ Чат просит заголовок вместе с первым вопросом и чуть раньше него. Свободная модель
// отвечает сначала на вопрос.
func TestATitleGivesWayToTheQuestion(t *testing.T) {
	b := newTurnBench(t, 1, 0, time.Minute)
	b.g.grace = 300 * time.Millisecond
	title := b.ask("vera", "/own", "заголовок", "title_generation")
	time.Sleep(50 * time.Millisecond)
	question := b.ask("vera", "/own", "вопрос", "")
	if got := b.next(); !strings.Contains(got, "вопрос") {
		t.Errorf("the model got first: %s", got)
	}
	b.lined(1)
	b.let()
	if got := b.next(); !strings.Contains(got, "заголовок") {
		t.Errorf("and then: %s", got)
	}
	b.let()
	for _, r := range []<-chan reply{title, question} {
		if r := <-r; r.code != http.StatusOK {
			t.Errorf("%+v", r)
		}
	}
	// Одному заголовку ждать, кроме вежливости, нечего, а ушедший клиент её не дожидается.
	alone := b.ask("vera", "/own", "заголовок", "title_generation")
	b.next()
	b.let()
	if r := <-alone; r.code != http.StatusOK {
		t.Errorf("a title alone: %+v", r)
	}
	b.g.grace = time.Hour
	ctx, leave := context.WithCancel(t.Context())
	time.AfterFunc(20*time.Millisecond, leave)
	start := time.Now()
	b.g.giveWay(ctx)
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("the client left, and its title gave way for %v more", d)
	}
}

// turnBench — downBench с очередью: своя модель держит каждый запрос, пока тест не
// отпустит (free), и говорит, чей пришёл (came).
type turnBench struct {
	*downBench
	came chan string
	free chan struct{}
}

func newTurnBench(t *testing.T, limit, queue int, wait time.Duration, opts ...func(*Config)) *turnBench {
	t.Helper()
	b := &turnBench{came: make(chan string, 100), free: make(chan struct{})}
	b.downBench = newDownBench(t, append([]func(*Config){func(c *Config) {
		c.Rules = nil
		c.MaxLocal, c.LocalQueue, c.LocalWait = limit, queue, wait
		c.ChatLanguage = "ru"
	}}, opts...)...)
	if b.g.grace != graceAfter {
		t.Fatalf("a title gives way for %v, want %v", b.g.grace, graceAfter)
	}
	b.g.grace = 0
	b.own.behave(func(w http.ResponseWriter, r *http.Request) {
		_, body := b.own.seen()
		b.came <- body
		select {
		case <-b.free:
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"c1","choices":[{"index":0,"message":{"role":"assistant","content":"I am own"},"finish_reason":"stop"}]}`)
	})
	return b
}

// next — чей запрос пришёл к своей модели: ждёт его, но не вечно.
func (b *turnBench) next() string {
	b.t.Helper()
	select {
	case body := <-b.came:
		return body
	case <-time.After(20 * time.Second):
		b.t.Fatal("no request came to the own model")
		return ""
	}
}

// let — своя модель отвечает на один из запросов, которые держит.
func (b *turnBench) let() {
	b.t.Helper()
	select {
	case b.free <- struct{}{}:
	case <-time.After(20 * time.Second):
		b.t.Fatal("the own model has no request to answer")
	}
}

// reply — что получил клиент.
type reply struct {
	code  int
	raw   string
	after string // Retry-After
}

// ask — вопрос text из чата за человека who по маршруту route; task — служебный запрос.
// Ответ — в канале.
func (b *turnBench) ask(who, route, text, task string) <-chan reply {
	h := asWebUI(b.tk.webui, who+"@office.kz", encStaff, idStaff)
	h["X-OpenWebUI-Chat-Id"] = "chat-of-" + who
	if task != "" {
		h["X-OpenWebUI-Task"] = task
	}
	out := make(chan reply, 1)
	body, _ := json.Marshal(map[string]any{"model": "m", "messages": []any{map[string]any{"role": "user", "content": text}}})
	go func() {
		req, _ := http.NewRequest(http.MethodPost, b.front.URL+route+"/chat/completions", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range h {
			req.Header.Set(k, v)
		}
		resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
		if err != nil {
			out <- reply{raw: err.Error()}
			return
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		out <- reply{resp.StatusCode, string(raw), resp.Header.Get("Retry-After")}
	}()
	return out
}

func (b *turnBench) waiting() float64 {
	return metricOf(b.g.Metrics(), "esgate_local_waiting", "server", serverOf(b.g.cfg.Routes[0].Private))
}

// lined ждёт, пока в очереди не станет n запросов.
func (b *turnBench) lined(n float64) {
	b.t.Helper()
	eventually(b.t, fmt.Sprintf("%v requests wait", n), func() bool { return b.waiting() == n })
}

const withIIN = "найди клиента 900101300017"

// ⭐ Через шлюз: у модели один запрос, остальные ждут, и первым идёт вопрос с личным,
// последним — заголовок разговора. Облаку это не мешает. Сколько кто ждал — в квитанции
// и в показателях.
func TestThePrivateIsAnsweredFirst(t *testing.T) {
	b := newTurnBench(t, 1, 10, time.Minute)
	first := b.ask("anna", "/own", "первый", "")
	if got := b.next(); !strings.Contains(got, "первый") {
		t.Fatalf("the first: %s", got)
	}
	var replies []<-chan reply
	for i, x := range []struct{ who, route, text, task string }{
		{"boris", "/own", "заголовок", "title_generation"},
		{"vera", "/own", "второй", ""},
		{"gleb", "/cloud", withIIN, ""},
		{"vera", "/own", "запрос к поиску", "query_generation"},
	} {
		replies = append(replies, b.ask(x.who, x.route, x.text, x.task))
		b.lined(float64(i + 1))
	}
	if r := <-b.ask("dina", "/cloud", "привет", ""); r.code != http.StatusOK || !strings.Contains(r.raw, "I am cloud") {
		t.Errorf("the cloud, while the own model is busy: %+v", r)
	}
	m := b.g.Metrics()
	server := serverOf(b.g.cfg.Routes[0].Private)
	if busy, limit := metricOf(m, "esgate_local_in_flight", "server", server), metricOf(m, "esgate_local_limit", "server", server); busy != 1 || limit != 1 {
		t.Errorf("at the model: %v of %v", busy, limit)
	}
	time.Sleep(30 * time.Millisecond)
	var order []string
	for range 4 {
		b.let()
		order = append(order, b.next())
	}
	b.let()
	for i, word := range []string{"900101300017", "второй", "запрос к поиску", "заголовок"} {
		if !strings.Contains(order[i], word) {
			t.Errorf("call %d: %s\nwant the one with %q", i+1, order[i], word)
		}
	}
	for _, r := range append(replies, first) {
		if r := <-r; r.code != http.StatusOK || !strings.Contains(r.raw, "I am own") {
			t.Errorf("%+v", r)
		}
	}
	waited := 0
	for _, p := range b.pairs() {
		switch {
		case p.q.Waited == 0:
		case p.q.Waited < 30 || p.q.Waited > 30_000 || p.q.Upstream != b.g.cfg.Routes[0].Private.Host:
			t.Errorf("%s waited %d ms for %s", p.q.Prompt, p.q.Waited, p.q.Upstream)
		default:
			waited++
		}
		if p.a.Millis < p.q.Waited {
			t.Errorf("ms %d is less than the wait, %d: it counts from the request", p.a.Millis, p.q.Waited)
		}
	}
	if waited != 4 {
		t.Errorf("%d receipts say how long the request waited, want 4", waited)
	}
	m = b.g.Metrics()
	for _, c := range []struct {
		turn string
		n    float64
	}{{"private", 1}, {"question", 3}, {"service", 1}} {
		if got := metricOf(m, "esgate_local_wait_seconds_count", "turn", c.turn); got != c.n {
			t.Errorf("%s: %v waits, want %v", c.turn, got, c.n)
		}
	}
	if s := metricOf(m, "esgate_local_wait_seconds_sum", "turn", "private"); s < 0.03 {
		t.Errorf("the private question waited %v s", s)
	}
	if busy := metricOf(m, "esgate_local_in_flight", "server", server); busy != 0 || b.waiting() != 0 {
		t.Errorf("after all: %v at the model, %v waiting", busy, b.waiting())
	}
}

// ⭐ Мест в очереди нет или ждать пришлось дольше срока: 503 с Retry-After, словами чата и
// без квитанции; показатель говорит почему, в журнале — кто. Почему ему отвечает не
// облако, человек узнаёт здесь же.
func TestTheOwnModelIsBusy(t *testing.T) {
	for _, c := range []struct {
		name, route, text, want string
		down                    bool
	}{
		{name: "the route to the own model", route: "/own", text: "привет", want: "Наша модель сейчас занята. Задайте вопрос ещё раз через минуту."},
		{name: "a private question", route: "/cloud", text: withIIN, want: "На это может ответить только наша модель: в разговоре есть то, что не отправляется в облако. Сейчас она занята. Задайте вопрос ещё раз через минуту."},
		{name: "the cloud is down", route: "/cloud", text: "привет", down: true, want: "Облако сейчас не отвечает, а наша модель занята. Задайте вопрос ещё раз через минуту."},
	} {
		for _, late := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, late %v", c.name, late), func(t *testing.T) {
				wait := time.Minute
				if late {
					wait = 50 * time.Millisecond
				}
				b := newTurnBench(t, 1, 1, wait)
				if c.down {
					b.net.Store(netRefused)
				}
				first := b.ask("anna", "/own", "первый", "")
				b.next()
				if !late { // единственное место в очереди занимает тот, кто пришёл раньше
					b.ask("boris", "/cloud", withIIN, "")
					b.lined(1)
				}
				asked := b.ask("vera", c.route, c.text, "")
				r := <-asked
				var e struct {
					Error struct{ Type, Message string }
				}
				if err := json.Unmarshal([]byte(r.raw), &e); err != nil || r.code != http.StatusServiceUnavailable || r.after != "15" || e.Error.Type != "overloaded_error" || e.Error.Message != c.want {
					t.Errorf("%+v %v\nwant 503, 15 s, %s", r, err, c.want)
				}
				if n := metricOf(b.g.Metrics(), "esgate_refused_total", "why", "local-busy"); n != 1 {
					t.Errorf("local-busy = %v", n)
				}
				if lines := b.lines(); !strings.Contains(lines, "the office's own model is busy") || !strings.Contains(lines, "user=vera") {
					t.Errorf("the log: %s", lines)
				}
				if !late {
					b.let()
					b.next()
				}
				b.let()
				<-first
				for _, p := range b.pairs() {
					if p.q.Via != "" && b.nameOf(p.q) == "vera" {
						// Попытка в облако, которой не стало, — в журнале; отказ — нет.
						if p.q.Down != nil || p.q.Upstream != b.g.cfg.Routes[0].Upstream.Host {
							t.Errorf("a request that went nowhere has a receipt: %+v", p.q)
						}
					}
				}
			})
		}
	}
}

// nameOf — чей это запрос: имя стоит в action, а не в теле; у человека без записи есть
// почта.
func (b *turnBench) nameOf(q requestBody) string { n, _, _ := strings.Cut(q.Email, "@"); return n }

// Программе, а не человеку в чате, — подробные слова; и она не узнаёт из них ничего о
// других.
func TestTheOwnModelIsBusyForAnAgent(t *testing.T) {
	b := newTurnBench(t, 1, 1, 50*time.Millisecond)
	first := b.ask("anna", "/own", "первый", "")
	b.next()
	h := map[string]string{"x-es-token": b.tk.nikolay, headerSession: "s1"}
	post := func(path, body string) (int, string) {
		resp, raw := b.post(path, body, h)
		return resp.StatusCode, string(raw)
	}
	b.times(func(d *downTimes) { d.agents = 0 })
	b.net.Store(netRefused)
	if code, raw := post("/claude/v1/messages", claudeAsk); code != http.StatusServiceUnavailable || !strings.Contains(raw, "the model API does not answer, and the office's own model is busy: this request has waited") {
		t.Errorf("the cloud is down too: %d %s", code, raw)
	}
	private := strings.Replace(claudeAsk, "почини тест", withIIN, 1)
	if code, raw := post("/claude/v1/messages", private); code != http.StatusServiceUnavailable || !strings.Contains(raw, "the office's own model is busy: this request has waited 0s for its turn; try again in a minute") {
		t.Errorf("late: %d %s", code, raw)
	}
	b.g.cfg.LocalWait = time.Minute
	b.ask("boris", "/cloud", withIIN, "")
	b.lined(1)
	if code, raw := post("/claude/v1/messages", private); code != http.StatusServiceUnavailable || !strings.Contains(raw, `"the office's own model is busy: it answers 1 at once, and 1 more wait already; try again in a minute"`) {
		t.Errorf("full: %d %s", code, raw)
	}
	// Подсчёт токенов делает не модель: очереди он не ждёт.
	done := make(chan int, 1)
	go func() {
		code, _ := post("/claude/v1/messages/count_tokens", private)
		done <- code
	}()
	if got := b.next(); !strings.Contains(got, "900101300017") {
		t.Errorf("counting the tokens: %s", got)
	}
	if b.waiting() != 1 {
		t.Errorf("%v wait", b.waiting())
	}
	for range 3 {
		b.let()
	}
	<-first
	if code := <-done; code != http.StatusOK {
		t.Errorf("counting the tokens: %d", code)
	}
}

// Облако оборвало запрос, а своя модель занята: человек получает отказ, попытка остаётся в
// журнале одна. Место нашлось — ответ и квитанция с ожиданием.
func TestTheCloudBreaksAndTheOwnModelIsBusy(t *testing.T) {
	b := newTurnBench(t, 1, 1, 50*time.Millisecond)
	first := b.ask("anna", "/own", "первый", "")
	b.next()
	b.cloud.behave(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
	if r := <-b.ask("vera", "/cloud", "привет", ""); r.code != http.StatusServiceUnavailable || !strings.Contains(r.raw, "Облако сейчас не отвечает, а наша модель занята") {
		t.Errorf("%+v", r)
	}
	b.g.cfg.LocalWait = time.Minute
	second := b.ask("vera", "/cloud", "привет ещё раз", "")
	b.lined(1)
	time.Sleep(20 * time.Millisecond)
	b.let()
	<-first
	b.next()
	b.let()
	if r := <-second; r.code != http.StatusOK || !strings.Contains(r.raw, "I am own") {
		t.Errorf("%+v", r)
	}
	var of []string
	p := b.pairs()
	for _, x := range p {
		of = append(of, fmt.Sprintf("%s down=%s waited=%v", x.q.Upstream, x.q.Down.Reason(), x.q.Waited >= 20))
	}
	cloud, own := b.g.cfg.Routes[0].Upstream.Host, b.g.cfg.Routes[0].Private.Host
	want := []string{own + " down= waited=false", cloud + " down= waited=false", cloud + " down= waited=false", own + " down=unreachable waited=true"}
	if !slices.Equal(of, want) {
		t.Errorf("the journal:\n%s\nwant:\n%s", strings.Join(of, "\n"), strings.Join(want, "\n"))
	}
}

// ⭐ Место возвращается, чем бы ответ ни кончился: отказом модели, обрывом, ушедшим
// клиентом или квитанцией, которая не легла. Иначе своя модель отвечала бы всё меньшему
// числу людей, пока не замолчала бы совсем.
func TestAPlaceAlwaysComesBack(t *testing.T) {
	b := newTurnBench(t, 1, 1, 20*time.Millisecond)
	server := serverOf(b.g.cfg.Routes[0].Private)
	empty := func(after string) {
		t.Helper()
		eventually(t, after+": the place is free again", func() bool { return metricOf(b.g.Metrics(), "esgate_local_in_flight", "server", server) == 0 })
	}
	held := *b.own.answer.Load()
	b.own.answer.Store(nil)
	for _, status := range []int64{500, 503, 404} {
		b.own.status.Store(status)
		<-b.ask("anna", "/own", "вопрос", "")
		empty(fmt.Sprint(status))
	}
	b.own.status.Store(0)
	b.own.behave(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
	if r := <-b.ask("anna", "/own", "вопрос", ""); r.code != http.StatusBadGateway {
		t.Errorf("the model broke off: %+v", r)
	}
	empty("the model broke off")
	b.ownGone.Store(true)
	<-b.ask("anna", "/own", "вопрос", "")
	empty("no connection to the model")
	b.ownGone.Store(false)

	// Клиент ушёл посреди ответа — и раньше, чем дошла его очередь.
	b.own.behave(held)
	b.g.cfg.LocalWait = time.Minute
	leave := func(text string) context.CancelFunc {
		ctx, quit := context.WithCancel(t.Context())
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, b.front.URL+"/own/chat/completions", strings.NewReader(`{"model":"m","messages":[{"role":"user","content":"`+text+`"}]}`))
		req.Header.Set("x-es-token", b.tk.nikolay)
		go func() {
			if resp, err := http.DefaultClient.Do(req); err == nil {
				resp.Body.Close()
			}
		}()
		return quit
	}
	quit := leave("посреди ответа")
	b.next()
	quitWaiting := leave("в очереди")
	b.lined(1)
	quitWaiting()
	b.lined(0)
	quit()
	empty("the client left")
	if b.log.count("it went nowhere") != 1 || b.log.count("waited_ms=") == 0 {
		t.Errorf("the log of the one who left the queue: %s", b.lines())
	}

	// Квитанция не легла — запрос не ушёл.
	back := swapReceipts(t, b.receipts)
	if r := <-b.ask("anna", "/own", "вопрос", ""); r.code != http.StatusServiceUnavailable || r.after != "" {
		t.Errorf("no receipt: %+v", r)
	}
	empty("the receipt was not written")
	back()
	last := b.ask("anna", "/own", "вопрос", "")
	b.next()
	b.let()
	if r := <-last; r.code != http.StatusOK {
		t.Errorf("after all that: %+v", r)
	}
	for _, p := range b.pairs() {
		if p.q.Prompt == "в очереди" {
			t.Errorf("a request that never left the queue has a receipt: %+v", p.q)
		}
	}
}

// Остановка очереди не ждёт: кто в ней стоит, получает отказ сразу, а кому отвечают,
// получает ответ.
func TestTheGatewayStopsWhileRequestsWait(t *testing.T) {
	b := newTurnBench(t, 1, 5, time.Minute)
	first := b.ask("anna", "/own", "первый", "")
	b.next()
	chat := b.ask("boris", "/own", "второй", "")
	b.lined(1)
	agent := make(chan string, 1)
	go func() {
		resp, raw := b.post("/own/chat/completions", downAsk, map[string]string{"x-es-token": b.tk.nikolay})
		agent <- fmt.Sprint(resp.StatusCode, " ", string(raw))
	}()
	b.lined(2)
	b.g.Stop()
	if r := <-chat; r.code != http.StatusServiceUnavailable || !strings.Contains(r.raw, "ИИ сейчас перезапускается. Задайте вопрос ещё раз через минуту.") {
		t.Errorf("the chat: %+v", r)
	}
	if got := <-agent; !strings.HasPrefix(got, "503 ") || !strings.Contains(got, "the gateway is stopping; try again in a minute") {
		t.Errorf("an agent: %s", got)
	}
	b.let()
	if r := <-first; r.code != http.StatusOK {
		t.Errorf("the one being answered: %+v", r)
	}
	if n := len(b.pairs()); n != 1 {
		t.Errorf("%d requests in the journal, want 1", n)
	}
}

// Отказ за очередь возвращает место в суточном пределе: вопроса не было.
func TestABusyModelDoesNotCostAQuestion(t *testing.T) {
	path := t.TempDir() + "/rules.json"
	if err := os.WriteFile(path, []byte(`{"rules": [{"service": "llm", "who": "*", "route": "/own", "limit": "2/day"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	b := newTurnBench(t, 1, 1, 20*time.Millisecond, func(c *Config) {
		f, err := policy.Load(path, policy.Options{Service: "llm", Check: RulesCheck(c.Routes)})
		if err != nil {
			t.Fatal(err)
		}
		c.Rules = f
	})
	first := b.ask("anna", "/own", "первый", "")
	b.next()
	for range 3 {
		if r := <-b.ask("vera", "/own", "вопрос", ""); r.code != http.StatusServiceUnavailable {
			t.Fatalf("%+v", r)
		}
	}
	b.let()
	<-first
	for range 2 {
		asked := b.ask("vera", "/own", "вопрос", "")
		b.next()
		b.let()
		if r := <-asked; r.code != http.StatusOK {
			t.Errorf("her questions of the day were used up by refusals: %+v", r)
		}
	}
}

// ⭐ Клиент, который перестал брать длинный ответ (закрыли крышку ноутбука), места у модели
// не держит: его ответ обрывается через минуту, а не когда сдастся TCP. Модель, которая
// молчит дольше, никого не обрывает: срок — у клиента. Кусок покрупнее упирается в клиента
// при записи, слово за словом — при отправке (Flush), а под HTTP/2 срок живёт сам по себе.
func TestAClientThatDoesNotReadGivesItsPlaceUp(t *testing.T) {
	for _, c := range []struct {
		name  string
		piece int
		pause time.Duration
		http2 bool
	}{{"large pieces", 32 << 10, 0, false}, {"word by word", 200, time.Millisecond, false}, {"over HTTP/2", 1 << 10, 0, true}} {
		t.Run(c.name, func(t *testing.T) {
			b := newTurnBench(t, 1, 5, time.Minute)
			b.g.stall = 300 * time.Millisecond
			front := httptest.NewUnstartedServer(b.g)
			front.Listener = narrow{front.Listener}
			if front.EnableHTTP2 = c.http2; c.http2 {
				front.StartTLS()
			} else {
				front.Start()
			}
			t.Cleanup(front.Close)
			piece := "data: " + strings.Repeat("x", c.piece) + "\n\n"
			b.own.behave(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				if _, body := b.own.seen(); !strings.Contains(body, "много") {
					io.WriteString(w, "data: {}\n\n")
					w.(http.Flusher).Flush()
					time.Sleep(3 * b.g.stall)
					io.WriteString(w, "data: [DONE]\n\n")
					return
				}
				for r.Context().Err() == nil {
					if _, err := io.WriteString(w, piece); err != nil {
						return
					}
					w.(http.Flusher).Flush()
					time.Sleep(c.pause)
				}
			})
			ask := func(text string) *http.Response {
				t.Helper()
				req, _ := http.NewRequest(http.MethodPost, front.URL+"/own/chat/completions", strings.NewReader(`{"model":"m","stream":true,"messages":[{"role":"user","content":"`+text+`"}]}`))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("x-es-token", b.tk.nikolay)
				client := *front.Client()
				client.Timeout = 30 * time.Second
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { resp.Body.Close() })
				if c.http2 != (resp.ProtoMajor == 2) {
					t.Fatalf("the answer came over %s", resp.Proto)
				}
				return resp
			}
			ask("много") // ответ пошёл, и его никто не читает
			start := time.Now()
			resp := ask("мало")
			raw, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != http.StatusOK || string(raw) != "data: {}\n\ndata: [DONE]\n\n" {
				t.Errorf("the next one: %d %.100s %v", resp.StatusCode, raw, err)
			}
			if d := time.Since(start); d > 20*time.Second {
				t.Errorf("the next one got the place after %v", d)
			}
			var ends []bool
			for _, p := range b.pairs() {
				ends = append(ends, p.a.Complete)
			}
			if !slices.Equal(ends, []bool{false, true}) {
				t.Errorf("complete answers: %v; want the first one broken off", ends)
			}
		})
	}
}

// timedWriter помнит, был ли у записи и у отправки срок.
type timedWriter struct {
	*httptest.ResponseRecorder
	until time.Time
	did   []string
}

func (w *timedWriter) SetWriteDeadline(t time.Time) error { w.until = t; return nil }

func (w *timedWriter) saw(what string) {
	if left := time.Until(w.until); left <= 0 || left > time.Minute {
		what += " without a limit"
	}
	w.did = append(w.did, what)
}

func (w *timedWriter) Write(p []byte) (int, error) {
	w.saw("write " + string(p))
	return len(p), nil
}

func (w *timedWriter) FlushError() error { w.saw("flush"); return nil }

// ⭐ Срок — и у записи, и у отправки: короткие слова копятся в буфере, и клиент, который их не берёт,
// держит не запись, а отправку. Между ними срока нет.
func TestEachPieceOfAnAnswerHasItsTime(t *testing.T) {
	w := &timedWriter{ResponseRecorder: httptest.NewRecorder()}
	to := &taking{w, http.NewResponseController(w), time.Minute}
	for _, word := range []string{"раз", "два"} {
		if n, err := io.WriteString(to, word); n != len(word) || err != nil {
			t.Errorf("%d, %v", n, err)
		}
		if !w.until.IsZero() {
			t.Error("the limit goes on while the model is silent")
		}
		if err := http.NewResponseController(to).Flush(); err != nil || !w.until.IsZero() {
			t.Errorf("after the flush: %v, limit %v", err, w.until)
		}
	}
	if got := strings.Join(w.did, ", "); got != "write раз, flush, write два, flush" {
		t.Error(got)
	}
}

// narrow — соединения с малым запасом у системы: клиент, который не читает, виден не через
// мегабайты.
type narrow struct{ net.Listener }

func (l narrow) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if t, ok := c.(*net.TCPConn); ok {
		_ = t.SetWriteBuffer(4 << 10)
	}
	return c, err
}

// Без предела очереди нет: своей модели уходит всё, что пришло, — как раньше. С пределом
// без своей модели — тоже нечему.
func TestNoTurnsWithoutALimit(t *testing.T) {
	b := newTurnBench(t, 0, 0, 0)
	var replies []<-chan reply
	for _, who := range []string{"anna", "boris", "vera"} {
		replies = append(replies, b.ask(who, "/own", "привет", ""))
	}
	for range replies {
		b.next()
	}
	close(b.free)
	for _, r := range replies {
		if r := <-r; r.code != http.StatusOK {
			t.Errorf("%+v", r)
		}
	}
	for _, name := range []string{"esgate_local_in_flight", "esgate_local_waiting", "esgate_local_limit", "esgate_local_wait_seconds"} {
		for _, f := range b.g.Metrics() {
			if f.Name == name {
				t.Errorf("%s is there without a limit", name)
			}
		}
	}
	for _, p := range b.pairs() {
		if p.q.Waited != 0 {
			t.Errorf("waited %d ms", p.q.Waited)
		}
	}
	cloudOnly := newBench(t, plainAPI, func(c *Config) { c.MaxLocal = 1 })
	cloudOnly.ask()
	if cloudOnly.g.turns != nil {
		t.Error("a queue to a model that is not there")
	}
}

func TestTurnSettings(t *testing.T) {
	b := newTurnBench(t, 3, 0, 0)
	if q := b.g.turns[serverOf(b.g.cfg.Routes[0].Private)]; q.places != 3 || q.room != 0 || b.g.cfg.LocalWait != time.Minute || len(b.g.turns) != 1 {
		t.Errorf("the defaults: %+v, wait %v, %d queues", q, b.g.cfg.LocalWait, len(b.g.turns))
	}
	if b.g.stall != time.Minute {
		t.Errorf("a client may not read for %v", b.g.stall)
	}
	for _, c := range []struct {
		limit, queue int
		wait         time.Duration
		want         string
	}{
		{-1, 0, 0, "negative"}, {1, -1, 0, "negative"}, {1, 1, -1, "negative"}, {0, 5, 0, "needs its limit"}, {0, 0, time.Second, "needs its limit"},
	} {
		cfg := b.g.cfg
		cfg.MaxLocal, cfg.LocalQueue, cfg.LocalWait = c.limit, c.queue, c.wait
		if _, err := New(cfg, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v", c, err)
		}
	}
}
