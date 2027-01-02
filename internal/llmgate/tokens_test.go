package llmgate

// Токены за сутки (tokens.go; DECISIONS, п. 173): счёт, прикидка, предел.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/policy"
)

// tokenRules — pilots в облако: limit — слова предела; своя модель — всем.
func tokenRules(limit string) string {
	return `{"groups": [{"name": "pilots", "people": ["nikolay"]}],
  "rules": [{"service": "llm", "who": "pilots", "route": "/cloud", ` + limit + `"private": "local"}, {"service": "llm", "who": "*", "route": "/local"}]}`
}

// counted — ответ облака с этим расходом; in < 0 — без него.
func counted(in, out int) string {
	usage := fmt.Sprintf(`,"usage":{"prompt_tokens":%d,"completion_tokens":%d}`, in, out)
	if in < 0 {
		usage = ""
	}
	return `{"id":"c1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"12 штук"},"finish_reason":"stop"}]` + usage + `}`
}

// cloud — как отвечает облако стенда; зовётся до первого запроса или между ними.
func (rb *rulesBench) cloud(f func(w http.ResponseWriter, r *http.Request)) {
	rb.up.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { rb.hits.Add(1); f(w, r) })
}

// answers — облако отвечает так; тип — JSON или поток.
func (rb *rulesBench) answers(body string) {
	rb.cloud(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		if strings.HasPrefix(body, "data:") {
			w.Header().Set("Content-Type", "text/event-stream")
		}
		_, _ = io.WriteString(w, body)
	})
}

// spentOf — счёт токенов человека по маршруту и сколько занято под ответы, которых нет.
func (rb *rulesBench) spentOf(user, route string) (used, held int64) {
	c := &rb.g.counts
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.used[countKey{user, route}], c.held[countKey{user, route}]
}

// use — человек потратил за сутки n токенов.
func (rb *rulesBench) use(user, route string, n int64) {
	rb.g.counts.mu.Lock()
	defer rb.g.counts.mu.Unlock()
	rb.g.counts.used[countKey{user, route}] = n
}

func usageText(u *usageOut) string {
	raw, _ := json.Marshal(u)
	return string(raw)
}

// ⭐ Потрачено меньше предела — запрос идёт и договаривает до конца; предел исчерпан — отказ с
// квитанциями, которые говорят, сколько потрачено. Своя модель открыта и тогда, и личное по-прежнему
// уходит к ней. В полночь по часам шлюза счёт начинается заново.
func TestTokensOfADay(t *testing.T) {
	rb := newRulesBench(t, tokenRules(`"tokens": "1000/day", `))
	rb.answers(counted(400, 299))
	for i := range 2 {
		if code, raw := rb.ask(rb.tk.nikolay, "/cloud", chatAsk); code != http.StatusOK {
			t.Fatalf("question %d: %d %s", i+1, code, raw)
		}
		rb.wait()
	}
	code, raw := rb.ask(rb.tk.nikolay, "/cloud", chatAsk)
	if code != http.StatusForbidden || !strings.Contains(raw, "nikolay has used the 1000 tokens a day that rule 1 allows on /cloud (1398 so far today") || rb.hits.Load() != 2 {
		t.Fatalf("over the limit: %d %s; %d requests reached the cloud", code, raw, rb.hits.Load())
	}
	if code, raw := rb.ask(rb.tk.nikolay, "/local", chatAsk); code != http.StatusOK {
		t.Errorf("the office's own model: %d %s", code, raw)
	}
	if code, raw := rb.ask(rb.tk.nikolay, "/cloud", `{"model":"qwen","messages":[{"role":"user","content":"ИИН `+testIIN+`"}]}`); code != http.StatusOK || rb.priv.Load() != 1 {
		t.Errorf("private data: %d %s", code, raw)
	}
	recs := rb.chain()
	for i, want := range []struct {
		pol    PolicyNote
		usage  string
		spent  *SpentNote
		status int
	}{
		{PolicyNote{Rule: 1, TokensLimit: 1000}, `{"in":400,"out":299}`, &SpentNote{"/cloud", 699}, 200},
		{PolicyNote{Rule: 1, Tokens: 699, TokensLimit: 1000}, `{"in":400,"out":299}`, &SpentNote{"/cloud", 1398}, 200},
		{PolicyNote{Rule: 1, Tokens: 1398, TokensLimit: 1000, Refused: "tokens"}, `null`, nil, 0},
		{PolicyNote{Rule: 2}, `{"in":9,"out":3}`, &SpentNote{"/local", 12}, 200},
		{PolicyNote{Rule: 1}, `{"in":9,"out":3}`, nil, 200},
	} {
		q := requests(recs)[i]
		got, a := policyOf(t, q), responseTo(t, recs, q.Request.Req)
		got.Version = ""
		if got != want.pol || usageText(a.Usage) != want.usage || fmt.Sprint(a.Spent) != fmt.Sprint(want.spent) || a.Status != want.status {
			t.Errorf("request %d: %+v, %s, %+v, %d; want %+v, %s, %+v, %d", i+1, got, usageText(a.Usage), a.Spent, a.Status, want.pol, want.usage, want.spent, want.status)
		}
	}
	if rb.g.stats.refused[whyTokens] != 1 || rb.log.count("why=tokens") != 1 {
		t.Errorf("refused: %v", rb.g.stats.refused)
	}
	rb.clock.add(24 * time.Hour)
	if code, raw := rb.ask(rb.tk.nikolay, "/cloud", chatAsk); code != http.StatusOK {
		t.Errorf("the next day: %d %s", code, raw)
	}
	rb.wait()
	if used, held := rb.spentOf("nikolay", "/cloud"); used != 699 || held != 0 {
		t.Errorf("the next day's count: %d, %d held", used, held)
	}
	// Остался один токен — запрос ещё идёт; не осталось — уже нет.
	rb.use("nikolay", "/cloud", 999)
	if code, raw := rb.ask(rb.tk.nikolay, "/cloud", chatAsk); code != http.StatusOK {
		t.Errorf("one token is left: %d %s", code, raw)
	}
	rb.wait()
	rb.use("nikolay", "/cloud", 1000)
	if code, _ := rb.ask(rb.tk.nikolay, "/cloud", chatAsk); code != http.StatusForbidden {
		t.Errorf("none is left: %d", code)
	}
}

// ⭐ Ответ начат до полуночи, а кончился после: он — в прежних сутках, и новым не мешает, спросил в
// них кто-то раньше его конца или нет. Квитанция его — уже в новых, и счёта прежних в ней нет: после
// перезапуска он стал бы счётом новых.
func TestTokensOfAnAnswerAtMidnight(t *testing.T) {
	for _, asked := range []bool{false, true} {
		rb := newRulesBench(t, tokenRules(`"tokens": "1000/day", `))
		release := make(chan struct{})
		rb.cloud(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			if rb.hits.Load() == 1 {
				<-release
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, counted(400, 200))
		})
		long := make(chan int, 1)
		go func() { code, _ := rb.ask(rb.tk.nikolay, "/cloud", chatAsk); long <- code }()
		eventually(t, "the first is on its way", func() bool { return rb.hits.Load() == 1 })
		rb.clock.add(24 * time.Hour)
		next := func() {
			t.Helper()
			if code, raw := rb.ask(rb.tk.nikolay, "/cloud", chatAsk); code != http.StatusOK {
				t.Errorf("the next day: %d %s", code, raw)
			}
		}
		if asked {
			next()
		}
		close(release)
		if code := <-long; code != http.StatusOK {
			t.Errorf("the answer of the day before: %d", code)
		}
		rb.wait()
		if !asked {
			next()
		}
		rb.wait()
		if used, held := rb.spentOf("nikolay", "/cloud"); used != 600 || held != 0 {
			t.Errorf("asked %v: %d used in the new day, %d held", asked, used, held)
		}
		recs, spent := rb.chain(), []string{}
		for _, q := range requests(recs) {
			spent = append(spent, fmt.Sprint(responseTo(t, recs, q.Request.Req).Spent))
		}
		if fmt.Sprint(spent) != fmt.Sprint([]string{"<nil>", "&{/cloud 600}"}) {
			t.Errorf("asked %v: the receipts say %v", asked, spent)
		}
	}
}

// ⭐ Счёт переживает перезапуск, а предел, который появился среди дня, считает с полуночи: и то, что
// потрачено до него.
func TestTokensSurviveARestartAndANewLimit(t *testing.T) {
	rb := newRulesBench(t, tokenRules(""), func(c *Config) { c.RotateBytes = 1 })
	rb.answers(counted(400, 200))
	rb.clock.add(-9 * time.Hour) // час ночи
	rb.ask(rb.tk.nikolay, "/cloud", chatAsk)
	rb.clock.add(9 * time.Hour)
	rb.ask(rb.tk.nikolay, "/cloud", chatAsk)
	rb.wait()
	for _, c := range []struct {
		name   string
		reborn bool
	}{{"the same gateway", false}, {"after a restart", true}} {
		if c.reborn {
			rb.reborn()
			rb.log = rb.logTo()
		}
		if used, _ := rb.spentOf("nikolay", "/cloud"); used != 1200 {
			t.Errorf("%s: %d tokens are counted, want 1200", c.name, used)
		}
	}
	if err := os.WriteFile(rb.rulesPath, []byte(tokenRules(`"tokens": "1000/day", `)), 0o600); err != nil {
		t.Fatal(err)
	}
	rb.clock.add(time.Minute)
	if code, raw := rb.ask(rb.tk.nikolay, "/cloud", chatAsk); code != http.StatusForbidden || !strings.Contains(raw, "(1200 so far today") {
		t.Errorf("a limit that has come at noon: %d %s", code, raw)
	}
	// Ответ прошлых суток в счёт новых не идёт, в каком бы файле он ни лежал.
	rb.wait()
	rb.clock.add(14 * time.Hour)
	rb.reborn()
	if used, _ := rb.spentOf("nikolay", "/cloud"); used != 0 {
		t.Errorf("the next day after a restart: %d tokens", used)
	}
}

// ⭐ Ответы, которые кончились разом, ложатся в квитанции как придётся: после перезапуска счёт —
// наибольший, а не последний, у каждого человека и маршрута — свой, и только этих суток.
func TestTokensAreReadInAnyOrder(t *testing.T) {
	loc := time.FixedZone("+05", 5*3600)
	now := time.Date(2026, 12, 27, 15, 0, 0, 0, loc)
	j := newJournal(t)
	for i, a := range []struct {
		ago    time.Duration
		who    string
		route  string
		tokens int64
	}{
		{16 * time.Hour, "u1", "/a", 9000}, // вчера
		{3 * time.Hour, "u1", "/a", 600}, {3 * time.Hour, "u1", "/a", 1500}, {3 * time.Hour, "u1", "/a", 1200},
		{2 * time.Hour, "u1", "/b", 70}, {2 * time.Hour, "u2", "/a", 5}, {2 * time.Hour, "u1", "/a", 1400},
	} {
		at := now.Add(-a.ago)
		j.add(j.line(at, a.who, StepResponse, map[string]any{"req": fmt.Sprintf("%016x", i+1), "status": 200, "spent": SpentNote{a.route, a.tokens}}))
		if i == 3 {
			j.flush(at)
		}
	}
	j.flush(time.Time{})
	g := &Gateway{cfg: Config{ReceiptsPath: j.path, Now: func() time.Time { return now }}, loc: loc, log: slog.New(slog.DiscardHandler)}
	if _, err := g.restoreCounts(); err != nil {
		t.Fatal(err)
	}
	if want := map[countKey]int64{{"u1", "/a"}: 1500, {"u1", "/b"}: 70, {"u2", "/a"}: 5}; !maps.Equal(g.counts.used, want) {
		t.Errorf("%v, want %v", g.counts.used, want)
	}
}

// ⭐ Запросы, посланные разом, предела не обходят: под каждый, пока ответа нет, занято столько, на
// сколько он тянет сам. Ответы пришли — в счёте то, что сказала модель.
func TestTokensOfRequestsSentAtOnce(t *testing.T) {
	rb := newRulesBench(t, tokenRules(`"tokens": "1000/day", `))
	var came sync.WaitGroup
	came.Add(2)
	open := make(chan struct{})
	rb.cloud(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		came.Done()
		<-open
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, counted(100, 20))
	})
	long := `{"model":"qwen","messages":[{"role":"user","content":"` + strings.Repeat("да ", 480) + `"}]}` // около 600 токенов
	codes := make(chan int, 2)
	for range 2 {
		go func() { code, _ := rb.ask(rb.tk.nikolay, "/cloud", long); codes <- code }()
		eventually(t, "the next request is counted", func() bool { _, held := rb.spentOf("nikolay", "/cloud"); return held > 500 })
		if _, held := rb.spentOf("nikolay", "/cloud"); held < 1000 {
			eventually(t, "the first is on its way", func() bool { return rb.hits.Load() == 1 })
		}
	}
	came.Wait()
	if _, held := rb.spentOf("nikolay", "/cloud"); held < 1200 || held > 1300 {
		t.Errorf("%d tokens are held for two requests of about 600", held)
	}
	if code, raw := rb.ask(rb.tk.nikolay, "/cloud", long); code != http.StatusForbidden || !strings.Contains(raw, "1000 tokens a day") {
		t.Errorf("the third at once: %d %s", code, raw)
	}
	close(open)
	for range 2 {
		if code := <-codes; code != http.StatusOK {
			t.Errorf("one of the two: %d", code)
		}
	}
	rb.wait()
	if used, held := rb.spentOf("nikolay", "/cloud"); used != 240 || held != 0 {
		t.Errorf("after the answers: %d used, %d held", used, held)
	}
	came.Add(1)
	if code, raw := rb.ask(rb.tk.nikolay, "/cloud", long); code != http.StatusOK {
		t.Errorf("after the answers: %d %s", code, raw)
	}
}

// tokenDownBench — облако, которое пропадает; предел — тысяча токенов.
func tokenDownBench(t *testing.T) *downBench {
	return newDownBench(t, func(c *Config) {
		path := filepath.Join(t.TempDir(), "rules.json")
		rules := strings.NewReplacer(`"3/day"`, `"3/day", "tokens": "1000/day"`, `"20/day"`, `"20/day", "tokens": "1000/day"`).Replace(downRules)
		if err := os.WriteFile(path, []byte(rules), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := policy.Load(path, policy.Options{Service: "llm", Check: RulesCheck(c.Routes)})
		if err != nil {
			t.Fatal(err)
		}
		c.Rules = f
	})
}

// use — человек потратил за сутки n токенов.
func (b *downBench) use(k countKey, n int64) {
	b.g.counts.mu.Lock()
	defer b.g.counts.mu.Unlock()
	b.g.counts.used[k] = n
}

// lastOf — последняя пара квитанций и счёт токенов человека после неё.
func (b *downBench) lastOf(k countKey) (pair, int64) {
	b.t.Helper()
	b.wait()
	p := b.pairs()
	b.g.counts.mu.Lock()
	defer b.g.counts.mu.Unlock()
	if held := b.g.counts.held[k]; held != 0 {
		b.t.Errorf("%d tokens are held for an answer that has come", held)
	}
	return p[len(p)-1], b.g.counts.used[k]
}

// ⭐ Облака нет, и отвечает своя модель: её токены — не токены облака, а исчерпанный предел ей не
// помеха.
func TestTokensWhenTheCloudIsDown(t *testing.T) {
	b, friend := tokenDownBench(t), countKey{"friend", "/cloud"}
	b.times(func(d *downTimes) { d.quick, d.probe = time.Hour, time.Hour })
	code, raw := b.chat("", downAsk)
	want(t, "the cloud answers", "cloud", code, raw)
	p, used := b.lastOf(friend)
	if used == 0 || p.a.Spent == nil || *p.a.Spent != (SpentNote{"/cloud", used}) || p.q.Policy.TokensLimit != 1000 {
		t.Errorf("%d used: %+v, %+v", used, p.q.Policy, p.a.Spent)
	}
	// Облако не приняло: первая пара — его, вторая — своей модели.
	b.net.Store(netRefused)
	code, raw = b.chat("", downAsk)
	want(t, "the cloud is down", "own", code, raw)
	if p, n := b.lastOf(friend); n != used || p.q.Down == nil || p.q.Down.Of == "" || p.q.Policy.TokensLimit != 0 || p.q.Policy.Tokens != 0 || p.a.Spent != nil || p.a.Usage.total(APIOpenAI) == 0 {
		t.Errorf("%d used, want %d: %+v, %+v, %+v", n, used, p.q.Policy, p.a.Spent, p.a.Usage)
	}
	b.use(friend, 1000)
	b.g.cloudLost(b.g.routes["/cloud"])
	code, raw = b.chat("", downAsk)
	want(t, "the tokens are used up and the cloud is down", "own", code, raw)
	if p, n := b.lastOf(friend); n != 1000 || p.q.Policy.Refused != "" || p.a.Spent != nil {
		t.Errorf("%d used: %+v, %+v", n, p.q.Policy, p.a.Spent)
	}
	b.net.Store(netOK)
	b.g.cloudFound(b.g.routes["/cloud"])
	if code, raw = b.chat("", downAsk); code != http.StatusForbidden || !strings.Contains(raw, "token") {
		t.Errorf("the tokens are used up and the cloud answers: %d %s", code, raw)
	}
	// Облако отказывает, и пробовать его выпало этому человеку: отвечает своя модель, а пробует
	// следующий, у кого токены есть.
	b.refuse("/cloud", "gpt-5.2", 503, 503, 503)
	b.age("/cloud", time.Minute)
	asked := b.cloud.asked.Load()
	code, raw = b.chat("", downAsk)
	want(t, "the tokens are used up, and it is this person's turn to try the cloud", "own", code, raw)
	if b.cloud.asked.Load() != asked {
		t.Error("a question over the limit went to the cloud")
	}
	resp, got := b.post("/cloud/chat/completions", downAsk, asWebUI(b.tk.webui, "other@office.kz", encStaff, idStaff))
	want(t, "another person right after it", "cloud", resp.StatusCode, string(got))
}

// ⭐ То же, когда предел — токенов или запросов — кончился, пока агент ждал своей очереди спросить
// облако.
func TestTokensRunOutWhileAnAgentWaits(t *testing.T) {
	nikolay := countKey{"nikolay", "/claude"}
	for _, c := range []struct {
		name string
		used int64
		runs int // сколько ещё запросов прошло
	}{{"the tokens", 1000, 0}, {"the requests", 7, 20}} {
		t.Run(c.name, func(t *testing.T) {
			b := tokenDownBench(t)
			b.times(func(d *downTimes) { d.agents, d.quick = 10*time.Second, time.Second })
			b.refuse("/claude", "claude-opus-5-6", 529, 529, 529)
			done := make(chan string, 1)
			go func() { code, raw := b.claude("s"); done <- fmt.Sprint(code, " ", raw) }()
			eventually(t, "the request is at the gateway", func() bool { return b.g.stats.inFlight.Load() == 1 })
			time.Sleep(200 * time.Millisecond) // ждёт своей очереди
			b.use(nikolay, c.used)
			for range c.runs {
				b.g.counts.take(b.g.dayOf(b.g.cfg.Now()), nikolay.user, nikolay.route, 20)
			}
			if got := <-done; !strings.HasPrefix(got, "200 ") || !strings.Contains(got, "I am own") || b.cloud.asked.Load() != 0 {
				t.Fatalf("the limit ran out while the request waited: %s", got)
			}
			if p, n := b.lastOf(nikolay); n != c.used || p.q.Down == nil || p.q.Policy.Refused != "" || p.a.Spent != nil {
				t.Errorf("%d used: %+v, %+v", n, p.q.Policy, p.a.Spent)
			}
		})
	}
}

// Место под запрос, который никуда не ушёл, освобождается: отказал предел запросов, не легла
// квитанция.
func TestTokensOfARequestThatWentNowhere(t *testing.T) {
	rb := newRulesBench(t, tokenRules(`"limit": "1/day", "tokens": "1000/day", `))
	rb.answers(counted(10, 10))
	ask := func(want int) {
		t.Helper()
		if code, raw := rb.ask(rb.tk.nikolay, "/cloud", chatAsk); code != want {
			t.Errorf("%d %s, want %d", code, raw, want)
		}
		rb.wait()
		if used, held := rb.spentOf("nikolay", "/cloud"); used != 20 || held != 0 {
			t.Errorf("%d used, %d held", used, held)
		}
	}
	ask(http.StatusOK)
	ask(http.StatusForbidden) // предел запросов

	// И наоборот: отказал предел токенов — вопрос суток цел, и о его счёте квитанция молчит.
	both := newRulesBench(t, tokenRules(`"limit": "5/day", "tokens": "1000/day", `))
	both.use("nikolay", "/cloud", 1000)
	if code, raw := both.ask(both.tk.nikolay, "/cloud", chatAsk); code != http.StatusForbidden {
		t.Errorf("no tokens are left: %d %s", code, raw)
	}
	if n := both.g.counts.n[countKey{"nikolay", "/cloud"}]; n != 0 {
		t.Errorf("a refused question took %d of the day", n)
	}
	if p := policyOf(t, requests(both.chain())[0]); p.Refused != refusedTokens || p.Count != 0 || p.Limit != 5 || p.Tokens != 1000 {
		t.Errorf("its receipt: %+v", p)
	}

	nowhere := newRulesBench(t, tokenRules(`"tokens": "1000/day", `))
	if err := os.Remove(nowhere.receipts); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.MkdirAll(nowhere.receipts+"/x", 0o700); err != nil { // на месте файла — папка: квитанция не ляжет
		t.Fatal(err)
	}
	if code, raw := nowhere.ask(nowhere.tk.nikolay, "/cloud", chatAsk); code != http.StatusServiceUnavailable || nowhere.hits.Load() != 0 {
		t.Errorf("no receipt: %d %s", code, raw)
	}
	if used, held := nowhere.spentOf("nikolay", "/cloud"); used != 0 || held != 0 {
		t.Errorf("no receipt: %d used, %d held", used, held)
	}
}

// ⭐ Шаги задания из чата в счёт запросов не идут, а токены тратят настоящие. Человек из чата узнаёт
// о пределе на своём языке, и своя модель, если она ему открыта, — совет.
func TestTokensInTheChat(t *testing.T) {
	rules := strings.Replace(groupsRules, `"limit": "2/day"`, `"limit": "50/day", "tokens": "200000/day"`, 1)
	rb := newRulesBenchWebUI(t, rules, webuiGroups, chatRU, func(c *Config) { c.ChatSteps = 30 })
	rb.answers(counted(60_000, 10_000))
	step := `{"model":"qwen","messages":[{"role":"user","content":"подними цену"},{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"query","arguments":"{}"}}]},{"role":"tool","tool_call_id":"c1","content":"100"}]}`
	for i, body := range []string{chatAsk, step, step} {
		if code, raw := rb.askChat("friend@office.kz", "chat-1", "", "/cloud", body); code != http.StatusOK {
			t.Fatalf("request %d: %d %s", i+1, code, raw)
		}
		rb.wait()
	}
	code, raw := rb.askChat("friend@office.kz", "chat-1", "", "/cloud", step)
	if want := "Лимит облака на сегодня исчерпан: 200\u00a0000 токенов в сутки. Токены — весь текст, который оно читает и пишет для вас, а длинный разговор читается заново с каждым вопросом. Задайте вопрос нашей модели — для неё этого лимита нет. Облако снова откроется завтра."; code != http.StatusForbidden || refusalOf(t, raw) != want {
		t.Errorf("%d %s\nwant %s", code, raw, want)
	}
	recs := requests(rb.chain())
	if p := policyOf(t, recs[2]); p.Count != 0 || p.Uncounted != 2 || p.Tokens != 140_000 {
		t.Errorf("the second step: %+v", p)
	}
	for _, c := range []struct{ lang, rules, route, want string }{
		{"ru", `{"rules": [{"service": "llm", "who": "*", "route": "/cloud", "tokens": "1000/day", "private": "local"}]}`, "/cloud",
			"Лимит облака на сегодня исчерпан: 1\u00a0000 токенов в сутки. Токены — весь текст, который оно читает и пишет для вас, а длинный разговор читается заново с каждым вопросом. Облако снова откроется завтра."},
		{"en", `{"rules": [{"service": "llm", "who": "*", "route": "/cloud", "tokens": "1000000/day", "private": "local"}, {"service": "llm", "who": "*", "route": "/local"}]}`, "/cloud",
			"The cloud's limit for today is used up: 1\u00a0000\u00a0000 tokens a day. Tokens are all the text it reads and writes for you, and a long conversation is read anew with every question. Ask our own model: this limit is not for it. The cloud opens again tomorrow."},
		{"en", `{"rules": [{"service": "llm", "who": "*", "route": "/cloud", "tokens": "1000/day", "private": "local"}]}`, "/cloud",
			"The cloud's limit for today is used up: 1\u00a0000 tokens a day. Tokens are all the text it reads and writes for you, and a long conversation is read anew with every question. It opens again tomorrow."},
		{"ru", `{"rules": [{"service": "llm", "who": "*", "route": "/local", "tokens": "1000/day"}]}`, "/local",
			"Лимит этой модели на сегодня исчерпан: 1\u00a0000 токенов в сутки. Токены — весь текст, который она читает и пишет для вас, а длинный разговор читается заново с каждым вопросом. Она снова откроется завтра."},
		{"en", `{"rules": [{"service": "llm", "who": "*", "route": "/local", "tokens": "1000/day"}]}`, "/local",
			"This model's limit for today is used up: 1\u00a0000 tokens a day. Tokens are all the text it reads and writes for you, and a long conversation is read anew with every question. It opens again tomorrow."},
	} {
		rb := newRulesBenchWebUI(t, c.rules, webuiGroups, func(cfg *Config) { cfg.ChatLanguage = c.lang })
		rb.g.counts.roll(rb.g.dayOf(rb.clock.now()))
		rb.g.counts.used[countKey{"friend", c.route}] = 1_000_000
		if code, raw := rb.askChat("friend@office.kz", "chat-1", "", c.route, chatAsk); code != http.StatusForbidden || refusalOf(t, raw) != c.want {
			t.Errorf("%s %s: %d\n got %s\nwant %s", c.lang, c.route, code, raw, c.want)
		}
	}
}

// ⭐ Сколько стоил ответ: как сказала модель, а не сказала — прикидка, и квитанция её так и зовёт.
// Отказ модели и ответ на вопрос «сколько здесь токенов» не стоят ничего. Взятое из кэша в счёт
// идёт один раз: у Anthropic оно названо отдельно, у OpenAI — уже внутри прочитанного.
func TestUsageOfAnAnswer(t *testing.T) {
	const chatPath = "/openai/chat/completions"
	const words = "двенадцать штук на складе" // 47 байт — 12 токенов
	chunk := func(delta string) string {
		return `data: {"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":` + delta + `,"finish_reason":null}]}` + "\n\n"
	}
	said := chunk(`{"role":"assistant","content":"` + words + `"}`)
	stop := `data: {"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}` + "\n\n"
	count := `data: {"id":"c1","object":"chat.completion.chunk","choices":[],"usage":{"prompt_tokens":9,"completion_tokens":3}}` + "\n\n"
	const done = "data: [DONE]\n\n"
	start := `data: {"type":"message_start","message":{"id":"m1","usage":{"input_tokens":40,"cache_read_input_tokens":1000,"output_tokens":1}}}` + "\n\n"
	claude := `data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}` + "\n\n" +
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"подумаю"}}` + "\n\n" +
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"` + words + `"}}` + "\n\n"
	ends := `data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":5}}` + "\n\n" + `data: {"type":"message_stop"}` + "\n\n"
	asked := `{"model":"m","messages":[{"role":"user","content":"сколько на складе?"}]}` // 5+1+8+4+4+7+32 = 61 байт — 15 токенов
	for _, c := range []struct {
		name, path, body string
		status           int
		answer           string
		want             string
		total            int64
	}{
		{"the model counted", chatPath, asked, 200, said + stop + count + done, `{"in":9,"out":3}`, 12},
		{"a part came from the cache", chatPath, asked, 200, said + stop + strings.Replace(count, `"completion_tokens":3`, `"completion_tokens":3,"prompt_tokens_details":{"cached_tokens":4}`, 1) + done, `{"in":9,"out":3,"cache_read":4}`, 12},
		{"not asked to count", chatPath, asked, 200, said + stop + done, `{"in":15,"out":12,"estimated":true}`, 27},
		{"a whole answer without a count", chatPath, asked, 200, counted(-1, 0), `{"in":15,"out":3,"estimated":true}`, 18},
		{"thoughts", chatPath, asked, 200, chunk(`{"reasoning_content":"`+words+`"}`) + said + stop + done, `{"in":15,"out":24,"estimated":true}`, 39},
		{"a call of a tool", chatPath, asked, 200, chunk(`{"tool_calls":[{"index":0,"id":"c1","function":{"name":"query","arguments":"{\"sql\":\"SELECT 1\"}"}}]}`) + stop + done, `{"in":15,"out":5,"estimated":true}`, 20},
		{"the stream broke off", msgPath, asked, 200, start + claude, `{"in":40,"out":16,"cache_read":1000,"estimated":true}`, 1056},
		{"Anthropic to the end", msgPath, asked, 200, start + claude + ends, `{"in":40,"out":5,"cache_read":1000}`, 1045},
		{"an error in the stream", chatPath, asked, 200, `data: {"error":{"type":"overloaded_error"}}` + "\n\n", `null`, 0},
		{"refused by the model", chatPath, asked, 429, `{"error":{"type":"rate_limit_error"}}`, `null`, 0},
		{"an error of a server in between", chatPath, asked, 502, `<html><body>502 Bad Gateway</body></html>`, `null`, 0},
		{"refused with a count", chatPath, asked, 400, `{"error":{"type":"x"},"usage":{"prompt_tokens":7,"completion_tokens":0}}`, `{"in":7,"out":0}`, 7},
		{"how many tokens is it", "/anthropic/v1/messages/count_tokens", asked, 200, `{"input_tokens":5000}`, `{"in":0,"out":0}`, 0},
	} {
		b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "application/json")
			if strings.HasPrefix(c.answer, "data:") {
				w.Header().Set("Content-Type", "text/event-stream")
			}
			w.WriteHeader(c.status)
			_, _ = io.WriteString(w, c.answer)
		})
		b.post(c.path, c.body, askHeaders)
		recs := b.chain()
		u := recs[len(recs)-1].Response.Usage
		if got, total := usageText(u), u.total(recs[0].Request.API); got != c.want || total != c.total {
			t.Errorf("%s: %s, %d in all; want %s, %d", c.name, got, total, c.want, c.total)
		}
		if recs[len(recs)-1].Response.Spent != nil {
			t.Errorf("%s: a count of the day without rules", c.name)
		}
	}
}

// Человек нажал «Стоп»: ответ не начался — модель прочла вопрос, а ответ оборван — и то, что успела
// написать.
func TestUsageOfAStoppedAnswer(t *testing.T) {
	for _, c := range []struct {
		name, began, want string
	}{{"before the first word", "", `{"in":16,"out":0,"estimated":true}`}, {"in the middle", "двенадцать штук на складе", `{"in":16,"out":12,"estimated":true}`}} {
		rb := newRulesBench(t, tokenRules(`"tokens": "1000/day", `))
		reached := make(chan struct{})
		rb.cloud(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			if c.began != "" {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{"content":"`+c.began+`"}}]}`+"\n\n")
				_ = http.NewResponseController(w).Flush()
			}
			close(reached)
			<-r.Context().Done()
		})
		ctx, stop := context.WithCancel(t.Context())
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, rb.front.URL+"/cloud/chat/completions", strings.NewReader(`{"model":"m","stream":true,"messages":[{"role":"user","content":"сколько на складе"}]}`))
		req.Header.Set("x-es-token", rb.tk.nikolay)
		over := make(chan struct{})
		go func() {
			defer close(over)
			resp, err := http.DefaultClient.Do(req)
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}()
		<-reached
		if c.began != "" {
			time.Sleep(50 * time.Millisecond) // слова дошли до клиента
		}
		stop()
		<-over
		recs := rb.chain()
		a := recs[len(recs)-1].Response
		if got := usageText(a.Usage); got != c.want || a.Spent == nil || a.Spent.Tokens != a.Usage.In+a.Usage.Out {
			t.Errorf("%s: %s, %+v, want %s", c.name, got, a.Spent, c.want)
		}
	}
}

// ⭐ На сколько токенов тянет тело: текст его строк вместе с именами полей, как его раскроет чтение
// JSON; вложение — по счёту, а не по размеру.
func TestTextTokens(t *testing.T) {
	r := rand.New(rand.NewPCG(173, 1))
	letters := []rune("abc \"\\/\n\tдаЖ€𝄞😀\u0000\u007fé")
	word := func() string {
		out := make([]rune, r.IntN(12))
		for i := range out {
			out[i] = letters[r.IntN(len(letters))]
		}
		return string(out)
	}
	var build func(depth int) (v any, size int)
	build = func(depth int) (any, int) {
		switch n := r.IntN(6); {
		case depth == 0 || n < 3:
			s := word()
			return s, len(s)
		case n == 3:
			return r.IntN(1000), 0
		case n == 4:
			list, size := []any{}, 0
			for range r.IntN(4) {
				v, n := build(depth - 1)
				list, size = append(list, v), size+n
			}
			return list, size
		}
		m, size := map[string]any{}, 0
		for range r.IntN(4) {
			k := word()
			if _, had := m[k]; had {
				continue
			}
			v, n := build(depth - 1)
			m[k], size = v, size+n+len(k)
		}
		return m, size
	}
	for range 3000 {
		v, size := build(3)
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		bodies := [][]byte{raw, ascii(raw)}
		if r.IntN(4) == 0 {
			bodies = append(bodies, bytes.ReplaceAll(raw, []byte(`/`), []byte(`\/`)))
		}
		for _, b := range bodies {
			if got := textTokens(b, false); got != int64(size/textPerToken) {
				t.Fatalf("%s: %d tokens, want %d (%d bytes of text)", b, got, size/textPerToken, size)
			}
		}
	}
	picture := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xff, 0xd8, 1, 2, 3, 4}, 100_000))
	for _, c := range []struct {
		name, body string
		packed     bool
		want       int64
	}{
		{"a picture", `{"url":"data:image/png;base64,` + picture + `"}`, false, 1000},
		{"a file without a name", `{"data":"` + picture + `"}`, false, 1001},
		{"a long text", `{"text":"` + strings.Repeat("слово ", 1000) + `"}`, false, (11000 + 4) / 4},
		{"a small picture", `["data:image/png;base64,` + picture[:400] + `"]`, false, (22 + 400) / 4},
		{"packed", strings.Repeat("\"x", 200), true, 100},
		{"cut short", `{"text":"word word wo`, false, 1},
		{"half of an escape", `["\u04`, false, 0},
		{"nothing", ``, false, 0},
	} {
		if got := textTokens([]byte(c.body), c.packed); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

// ascii — то же тело, где всё, кроме ASCII, записано как \uXXXX: так шлёт Open WebUI.
func ascii(raw []byte) []byte {
	var b bytes.Buffer
	for _, r := range string(raw) {
		switch {
		case r < 0x80:
			b.WriteRune(r)
		case r > 0xffff:
			r -= 0x10000
			fmt.Fprintf(&b, `\u%04x\u%04X`, 0xd800+r>>10, 0xdc00+r&0x3ff)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	return b.Bytes()
}
