package llmgate

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/policy"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// testClock — часы теста: по ним шлюз ставит время квитанций и считает
// сутки предела, а файл правил решает, пора ли сверяться.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// almaty — часы шлюза в тестах правил: сутки кончаются в 19:00 UTC.
var almaty = time.FixedZone("UTC+5", 5*3600)

// rulesTokens — токены списка rulesBench.
type rulesTokens struct{ nikolay, tkp, webui string }

// rulesBench — шлюз с правилами. /cloud ведёт к поддельному облаку
// (bench.up), найденное личное — к priv; /local — модель на своём сервере
// (loc). В списке: nikolay из «Разработки», tkp из «Продаж», служба webui
// (Open WebUI) с 127.0.0.1 и ::1.
type rulesBench struct {
	*bench
	tk        rulesTokens
	rulesPath string
	clock     *testClock
	priv, loc atomic.Int64
	log       *logLines
	upHeaders atomic.Pointer[http.Header] // заголовки последнего запроса, дошедшего до облака
	upBody    atomic.Pointer[[]byte]      // и его тело
	// privHeaders — заголовки последнего запроса, дошедшего до локальной
	// модели маршрута /cloud; privHost — её адрес (хост квитанции).
	privHeaders atomic.Pointer[http.Header]
	privHost    string
	// privBody — тело того же запроса.
	privBody atomic.Pointer[[]byte]
}

// sampleRules — правила из примера справки (docs/llm-gateway.md): pilots —
// в облако 2 раза в сутки, личное — к локальной модели; правило другой
// службы шлюз пропускает (оно третье по счёту); каждый — к своей модели.
const sampleRules = `{
  "groups": [
    {"name": "pilots", "people": ["nikolay"]},
    {"name": "sales", "departments": ["Продажи"]}
  ],
  "rules": [
    {"service": "llm", "who": "pilots", "route": "/cloud", "limit": "2/day", "private": "local"},
    {"service": "pg-shop", "who": "sales", "tables": ["orders"], "mode": "read"},
    {"service": "llm", "who": "*", "route": "/local"}
  ]
}`

func newRulesBench(t *testing.T, rules string, opts ...func(*Config)) *rulesBench {
	t.Helper()
	return newRulesBenchWebUI(t, rules, "", opts...)
}

// newRulesBenchWebUI — rulesBench, у службы webui в списке ещё webuiExtra:
// `, "domain": "office.kz"` (п. 107).
func newRulesBenchWebUI(t *testing.T, rules, webuiExtra string, opts ...func(*Config)) *rulesBench {
	t.Helper()
	rb := &rulesBench{clock: &testClock{t: time.Date(2026, 12, 13, 10, 0, 0, 0, almaty)}}
	// Модели стенда отвечают целиком, а на "stream":true — потоком
	// (chatAnswerStream).
	answer := func(n *atomic.Int64, hdr *atomic.Pointer[http.Header]) *httptest.Server {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if hdr != nil {
				h := r.Header.Clone()
				hdr.Store(&h)
				rb.privBody.Store(&body)
			}
			n.Add(1)
			if bytes.Contains(body, []byte(`"stream":true`)) {
				w.Header().Set("Content-Type", "text/event-stream")
				io.WriteString(w, chatAnswerStream)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, chatAnswer)
		}))
		t.Cleanup(s.Close)
		return s
	}
	priv, loc := answer(&rb.priv, &rb.privHeaders), answer(&rb.loc, nil)
	privURL, _ := url.Parse(priv.URL + "/v1")
	rb.privHost = privURL.Host
	locURL, _ := url.Parse(loc.URL + "/v1")

	var tk rulesTokens
	var sumN, sumT, sumW string
	tk.nikolay, sumN = users.NewToken()
	tk.tkp, sumT = users.NewToken()
	tk.webui, sumW = users.NewToken()
	rb.tk = tk
	dir := t.TempDir()
	usersPath := filepath.Join(dir, "users.json")
	body := `{"users": [` +
		`{"name": "webui", "token_sha256": "` + sumW + `", "access": ["llm"], "vouches": "X-OpenWebUI-User-Email", "from": ["127.0.0.1", "::1"]` + webuiExtra + `},` +
		`{"name": "nikolay", "token_sha256": "` + sumN + `", "access": ["llm"], "email": "nikolay@office.kz", "department": "Разработка"},` +
		`{"name": "tkp", "token_sha256": "` + sumT + `", "access": ["llm"], "email": "tkp@office.kz", "department": "Продажи"}]}`
	if err := os.WriteFile(usersPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := users.Load(usersPath, users.Options{Service: "llm"})
	if err != nil {
		t.Fatal(err)
	}
	rb.rulesPath = filepath.Join(dir, "rules.json")
	if err := os.WriteFile(rb.rulesPath, []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	rb.bench = newBench(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		rb.upBody.Store(&body)
		h := r.Header.Clone()
		rb.upHeaders.Store(&h)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, chatAnswer)
	}, func(c *Config) {
		cloud := c.Routes[1] // /openai: к поддельному облаку, путь /v1
		cloud.Path, cloud.Private = "/cloud", privURL
		c.Routes = []Route{cloud, {Path: "/local", API: APIOpenAI, Upstream: locURL, Local: true}}
		c.Users, c.TokenHeader = list, "x-es-token"
		c.Now, c.Location = rb.clock.now, almaty
		f, err := policy.Load(rb.rulesPath, policy.Options{Service: "llm", Check: RulesCheck(c.Routes), Now: rb.clock.now})
		if err != nil {
			t.Fatal(err)
		}
		c.Rules = f
		for _, o := range opts {
			o(c)
		}
	})
	rb.log = rb.logTo()
	return rb
}

// ask — вопрос сотрудника с личным токеном по маршруту route.
func (rb *rulesBench) ask(token, route, body string) (int, string) {
	rb.t.Helper()
	resp, raw := rb.post(route+"/chat/completions", body, map[string]string{"x-es-token": token})
	return resp.StatusCode, string(raw)
}

// policyOf — решение правил из квитанции запроса.
func policyOf(t *testing.T, r rec) PolicyNote {
	t.Helper()
	if r.Request.Policy == nil {
		t.Fatalf("request %s: no policy in the receipt", r.Request.Req)
	}
	return *r.Request.Policy
}

// responseTo — квитанция ответа на запрос req.
func responseTo(t *testing.T, recs []rec, req string) responseBody {
	t.Helper()
	for _, r := range recs {
		if r.Step == StepResponse && r.Response.Req == req {
			return r.Response
		}
	}
	t.Fatalf("no response receipt for %s", req)
	return responseBody{}
}

// ⭐ Три правила из примера (п. 106): pilots — в облако дважды в сутки,
// третий раз — отказ с квитанциями; tkp в облако не пускает ни одно
// правило; к своей модели — каждый, и квитанция называет маршрут локальным.
// Правило другой службы шлюз пропускает, но номер правил — по месту в файле.
// Отказ — 403 без передачи, с квитанцией запроса (что пытался отправить и
// почему не ушло) и квитанцией ответа «refused».
func TestRulesRouteAndLimit(t *testing.T) {
	rb := newRulesBench(t, sampleRules)
	version := sha(sampleRules)
	for i := 1; i <= 2; i++ {
		if code, raw := rb.ask(rb.tk.nikolay, "/cloud", chatAsk); code != http.StatusOK || raw != chatAnswer {
			t.Fatalf("nikolay, cloud %d: %d %s", i, code, raw)
		}
	}
	code, raw := rb.ask(rb.tk.nikolay, "/cloud", chatAsk)
	if code != http.StatusForbidden || !strings.Contains(raw, "permission_error") || !strings.Contains(raw, "the 2 requests a day that rule 1 allows on /cloud") {
		t.Fatalf("nikolay, cloud 3: %d %s", code, raw)
	}
	code, raw = rb.ask(rb.tk.tkp, "/cloud", chatAsk)
	if code != http.StatusForbidden || !strings.Contains(raw, "no rule lets tkp use /cloud") {
		t.Fatalf("tkp, cloud: %d %s", code, raw)
	}
	for _, tok := range []string{rb.tk.tkp, rb.tk.nikolay} {
		if code, raw := rb.ask(tok, "/local", chatAsk); code != http.StatusOK || raw != chatAnswer {
			t.Fatalf("local: %d %s", code, raw)
		}
	}
	if n := rb.hits.Load(); n != 2 {
		t.Errorf("the cloud got %d requests; want 2", n)
	}
	if rb.loc.Load() != 2 || rb.priv.Load() != 0 {
		t.Errorf("the local model got %d, the private one %d; want 2 and 0", rb.loc.Load(), rb.priv.Load())
	}

	recs := rb.chain()
	reqs := requests(recs)
	if len(reqs) != 6 || len(recs) != 12 {
		t.Fatalf("%d receipts, %d of requests", len(recs), len(reqs))
	}
	type want struct {
		user, route string
		local       bool
		pol         PolicyNote
		err         string
	}
	wants := []want{
		{"nikolay", "/cloud", false, PolicyNote{Version: version, Rule: 1, Count: 1, Limit: 2}, ""},
		{"nikolay", "/cloud", false, PolicyNote{Version: version, Rule: 1, Count: 2, Limit: 2}, ""},
		{"nikolay", "/cloud", false, PolicyNote{Version: version, Rule: 1, Limit: 2, Refused: "limit"}, "refused"},
		{"tkp", "/cloud", false, PolicyNote{Version: version, Refused: "no-rule"}, "refused"},
		{"tkp", "/local", true, PolicyNote{Version: version, Rule: 3}, ""},
		{"nikolay", "/local", true, PolicyNote{Version: version, Rule: 3}, ""},
	}
	for i, w := range wants {
		q := reqs[i]
		if q.Action != w.user || q.Request.Route != w.route || q.Request.Local != w.local || policyOf(t, q) != w.pol {
			t.Errorf("request %d: %s %s local %v policy %+v; want %+v", i+1, q.Action, q.Request.Route, q.Request.Local, policyOf(t, q), w)
		}
		// Текст того, что пытались отправить, — и у отказанного.
		if q.Request.Prompt != "какой остаток по товару 15" {
			t.Errorf("request %d: prompt %q", i+1, q.Request.Prompt)
		}
		a := responseTo(t, recs, q.Request.Req)
		if a.Error != w.err || (w.err != "" && a.Status != 0) || (w.err == "" && a.Status != 200) {
			t.Errorf("request %d: answer %+v", i+1, a)
		}
	}
	// Проверку личного проходит запрос, который правило пустило на маршрут
	// с ней, — и тот, что потом упёрся в предел: найденное в нём ушло бы к
	// локальной модели, мимо счёта. Запрос, который не пустило ни одно
	// правило, не проверяется: он никуда не уходит.
	if !reqs[0].Request.Checked || !reqs[1].Request.Checked || !reqs[2].Request.Checked || reqs[3].Request.Checked || reqs[4].Request.Checked {
		t.Errorf("checked: %v %v %v %v %v", reqs[0].Request.Checked, reqs[1].Request.Checked, reqs[2].Request.Checked, reqs[3].Request.Checked, reqs[4].Request.Checked)
	}
	m := rb.g.Metrics()
	if metricOf(m, "esgate_refused_total", "why", "limit") != 1 || metricOf(m, "esgate_refused_total", "why", "rule") != 1 {
		t.Errorf("refused: limit %v, rule %v", metricOf(m, "esgate_refused_total", "why", "limit"), metricOf(m, "esgate_refused_total", "why", "rule"))
	}
	if metricOf(m, "esgate_requests_total", "route", "/local", "to", "local") != 2 || metricOf(m, "esgate_requests_total", "route", "/cloud", "to", "cloud") != 2 {
		t.Errorf("forwarded: %v", m)
	}
	if n := rb.log.count("a request is refused by the rules"); n != 2 {
		t.Errorf("%d log lines of refusals; want 2", n)
	}
}

func sha(s string) string { return sum([]byte(s)) }

// Запрос, который проверка личного увела к локальной модели, в облако не
// попал и в счёт предела не идёт: после него можно столько же, сколько до.
func TestRulesPrivateIsNotCounted(t *testing.T) {
	rb := newRulesBench(t, strings.Replace(sampleRules, `"2/day"`, `"1/day"`, 1))
	withIIN := `{"model":"qwen","messages":[{"role":"user","content":"найди клиента с ИИН 900101300017"}]}`
	for i := 0; i < 2; i++ {
		if code, raw := rb.ask(rb.tk.nikolay, "/cloud", withIIN); code != http.StatusOK {
			t.Fatalf("private %d: %d %s", i, code, raw)
		}
	}
	if code, raw := rb.ask(rb.tk.nikolay, "/cloud", chatAsk); code != http.StatusOK {
		t.Fatalf("cloud: %d %s", code, raw)
	}
	if code, _ := rb.ask(rb.tk.nikolay, "/cloud", chatAsk); code != http.StatusForbidden {
		t.Fatalf("over the limit: %d", code)
	}
	if rb.priv.Load() != 2 || rb.hits.Load() != 1 {
		t.Fatalf("private %d, cloud %d; want 2 and 1", rb.priv.Load(), rb.hits.Load())
	}
	reqs := requests(rb.chain())
	for i, want := range []PolicyNote{{Rule: 1, Limit: 1}, {Rule: 1, Limit: 1}, {Rule: 1, Count: 1, Limit: 1}, {Rule: 1, Limit: 1, Refused: "limit"}} {
		got := policyOf(t, reqs[i])
		got.Version = ""
		if got != want {
			t.Errorf("request %d: %+v; want %+v", i+1, got, want)
		}
	}
	if reqs[0].Request.Private.Reasons() != "iin" || reqs[0].Request.Checked {
		t.Errorf("private request: %+v", reqs[0].Request)
	}
}

// Счёт предела переживает перезапуск: новый шлюз на тех же квитанциях
// читает счёт этих суток (и из файла, повёрнутого сегодня), а сутки — по
// часам шлюза: в 19:00 UTC в Алматы новые сутки, и счёт с нуля.
func TestRulesCountsSurviveRestart(t *testing.T) {
	rb := newRulesBench(t, sampleRules, func(c *Config) { c.RotateBytes = 1 }) // поворот после каждой квитанции
	if code, _ := rb.ask(rb.tk.nikolay, "/cloud", chatAsk); code != http.StatusOK {
		t.Fatal(code)
	}
	rb.clock.add(time.Hour)
	if code, _ := rb.ask(rb.tk.nikolay, "/cloud", chatAsk); code != http.StatusOK {
		t.Fatal(code)
	}
	rb.g.Wait()
	rotated, _ := filepath.Glob(rb.receipts + ".*")
	if len(rotated) < 2 {
		t.Fatalf("rotated files: %v", rotated)
	}

	restart := func() {
		t.Helper()
		log := &logLines{}
		g, err := New(rb.g.cfg, slog.New(slog.NewTextHandler(log, nil)))
		if err != nil {
			t.Fatal(err)
		}
		rb.g = g
		rb.front = httptest.NewServer(g)
		t.Cleanup(rb.front.Close)
		if log.count("the counts of the rules' limits for today are read from the receipts") != 1 {
			t.Errorf("no log line of the counts read:\n%s", log.buf.String())
		}
	}
	restart()
	if code, raw := rb.ask(rb.tk.nikolay, "/cloud", chatAsk); code != http.StatusForbidden || !strings.Contains(raw, "rule 1") {
		t.Fatalf("after the restart: %d %s", code, raw)
	}
	// 18:59:59 UTC — ещё те же сутки в Алматы; 19:00 — новые.
	rb.clock.add(time.Date(2026, 12, 13, 18, 59, 59, 0, time.UTC).Sub(rb.clock.now()))
	if code, _ := rb.ask(rb.tk.nikolay, "/cloud", chatAsk); code != http.StatusForbidden {
		t.Fatalf("before midnight: %d", code)
	}
	rb.clock.add(time.Second)
	if code, raw := rb.ask(rb.tk.nikolay, "/cloud", chatAsk); code != http.StatusOK {
		t.Fatalf("after midnight: %d %s", code, raw)
	}
	// Перезапуск в новых сутках: вчерашних запросов в счёте нет.
	rb.g.Wait()
	restart()
	if code, raw := rb.ask(rb.tk.nikolay, "/cloud", chatAsk); code != http.StatusOK {
		t.Fatalf("second of the new day after a restart: %d %s", code, raw)
	}
	if code, _ := rb.ask(rb.tk.nikolay, "/cloud", chatAsk); code != http.StatusForbidden {
		t.Fatalf("third of the new day: %d", code)
	}
}

// Под правилами чистка не удаляет файлы квитанций, повёрнутые в эти сутки,
// хотя сборщик их уже отправил: из них при перезапуске восстанавливается счёт
// пределов. В новых сутках они удаляются, как всегда.
func TestRulesKeepTodaysRotatedFiles(t *testing.T) {
	rb := newRulesBench(t, sampleRules, func(c *Config) { c.RotateBytes = 1 }) // поворот после каждой квитанции
	for i := 0; i < 2; i++ {
		if code, _ := rb.ask(rb.tk.nikolay, "/cloud", chatAsk); code != http.StatusOK {
			t.Fatal(code)
		}
	}
	rb.g.Wait()
	rotated, _ := filepath.Glob(rb.receipts + ".*")
	if len(rotated) < 4 {
		t.Fatalf("rotated files: %v", rotated)
	}
	sentAll := func() []string {
		files, _ := filepath.Glob(rb.receipts + ".*")
		return []string{spool(t, files, nil)}
	}
	rb.g.cfg.Collectors = sentAll()
	rb.g.Tidy()
	for _, p := range rotated {
		if !exists(p) {
			t.Fatalf("a file rotated today is deleted under rules: %s", filepath.Base(p))
		}
	}
	g, err := New(rb.g.cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	rb.g = g
	rb.front = httptest.NewServer(g)
	t.Cleanup(rb.front.Close)
	if code, raw := rb.ask(rb.tk.nikolay, "/cloud", chatAsk); code != http.StatusForbidden || !strings.Contains(raw, "rule 1") {
		t.Fatalf("after the collector sent the day's files and a restart: %d %s", code, raw)
	}
	rb.g.Wait()
	rb.clock.add(24 * time.Hour)
	rb.g.cfg.Collectors = sentAll()
	rb.g.Tidy()
	for _, p := range rotated {
		if exists(p) {
			t.Errorf("a file rotated the day before and sent is kept: %s", filepath.Base(p))
		}
	}
}

// Квитанции вчерашних суток в счёт не идут и тогда, когда лежат в одном
// файле с сегодняшними (файл без поворота): после полуночи — с нуля.
func TestRulesCountsOnlyToday(t *testing.T) {
	rb := newRulesBench(t, sampleRules)
	rb.clock.add(time.Date(2026, 12, 13, 18, 30, 0, 0, time.UTC).Sub(rb.clock.now())) // 23:30 в Алматы
	for i := 0; i < 2; i++ {
		if code, _ := rb.ask(rb.tk.nikolay, "/cloud", chatAsk); code != http.StatusOK {
			t.Fatal(code)
		}
	}
	rb.clock.add(40 * time.Minute) // 00:10 следующих суток
	rb.g.Wait()
	g, err := New(rb.g.cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	rb.g = g
	rb.front = httptest.NewServer(g)
	t.Cleanup(rb.front.Close)
	for i := 1; i <= 2; i++ {
		if code, raw := rb.ask(rb.tk.nikolay, "/cloud", chatAsk); code != http.StatusOK {
			t.Fatalf("request %d of the new day: %d %s", i, code, raw)
		}
	}
	if code, _ := rb.ask(rb.tk.nikolay, "/cloud", chatAsk); code != http.StatusForbidden {
		t.Fatalf("third of the new day: %d", code)
	}
}

// Группа по отделу берёт отдел из записи человека в списке — и у того, кто
// пришёл со своим токеном, и у того, кого назвала доверенная служба (Open
// WebUI).
func TestRulesByDepartment(t *testing.T) {
	rules := `{"groups": [{"name": "sales", "departments": ["Продажи"]}],
  "rules": [{"service": "llm", "who": "sales", "route": "/cloud"}, {"service": "llm", "who": "*", "route": "/local"}]}`
	rb := newRulesBench(t, rules)
	ask := func(email, route string) int {
		resp, _ := rb.post(route+"/chat/completions", chatAsk, webUIHeaders(rb.tk.webui, email))
		return resp.StatusCode
	}
	if c := ask("tkp@office.kz", "/cloud"); c != http.StatusOK {
		t.Errorf("tkp: %d", c)
	}
	if c := ask("nikolay@office.kz", "/cloud"); c != http.StatusForbidden {
		t.Errorf("nikolay: %d", c)
	}
	if c := ask("nikolay@office.kz", "/local"); c != http.StatusOK {
		t.Errorf("nikolay, local: %d", c)
	}
	if c, raw := rb.ask(rb.tk.tkp, "/cloud", chatAsk); c != http.StatusOK {
		t.Errorf("tkp with a personal token: %d %s", c, raw)
	}
	reqs := requests(rb.chain())
	if len(reqs) != 4 || reqs[1].Action != "nikolay" || reqs[1].Request.Via != "webui" || policyOf(t, reqs[1]).Refused != "no-rule" ||
		reqs[3].Action != "tkp" || reqs[3].Request.Via != "" || policyOf(t, reqs[3]).Rule != 1 {
		t.Fatalf("receipts: %+v", reqs)
	}
}

// Новая версия файла правил идёт в работу без перезапуска, в пределах
// policy.Every; битая — нет: работает прежняя, и в журнале причина. Номер
// версии — в квитанции каждого запроса.
func TestRulesReload(t *testing.T) {
	rb := newRulesBench(t, sampleRules)
	if code, _ := rb.ask(rb.tk.tkp, "/cloud", chatAsk); code != http.StatusForbidden {
		t.Fatalf("tkp before: %d", code)
	}
	opened := strings.Replace(sampleRules, `"who": "pilots", "route": "/cloud", "limit": "2/day"`, `"who": "*", "route": "/cloud"`, 1)
	if err := os.WriteFile(rb.rulesPath, []byte(opened), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _ := rb.ask(rb.tk.tkp, "/cloud", chatAsk); code != http.StatusForbidden {
		t.Fatalf("tkp before the check: %d", code)
	}
	rb.clock.add(policy.Every)
	if code, raw := rb.ask(rb.tk.tkp, "/cloud", chatAsk); code != http.StatusOK {
		t.Fatalf("tkp after: %d %s", code, raw)
	}
	// Битая версия и версия с маршрутом, которого у шлюза нет, — в работе
	// остаётся последняя удачная.
	for _, broken := range []string{`{"rules": [`, strings.Replace(opened, `"/local"`, `"/nowhere"`, 1)} {
		if err := os.WriteFile(rb.rulesPath, []byte(broken), 0o600); err != nil {
			t.Fatal(err)
		}
		rb.clock.add(policy.Every)
		if code, _ := rb.ask(rb.tk.tkp, "/cloud", chatAsk); code != http.StatusOK {
			t.Fatalf("tkp with a broken file: %d", code)
		}
	}
	reqs := requests(rb.chain())
	versions := []string{sha(sampleRules), sha(sampleRules), sha(opened), sha(opened), sha(opened)}
	for i, v := range versions {
		if got := policyOf(t, reqs[i]).Version; got != v {
			t.Errorf("request %d: version %s; want %s", i+1, got, v)
		}
	}
}

// Без файла правил шлюз — как раньше: решения правил в квитанции нет,
// кому список дал шлюз, тому можно любой маршрут.
func TestNoRulesAsBefore(t *testing.T) {
	rb := newRulesBench(t, sampleRules, func(c *Config) { c.Rules = nil })
	for i := 0; i < 3; i++ {
		if code, _ := rb.ask(rb.tk.tkp, "/cloud", chatAsk); code != http.StatusOK {
			t.Fatalf("request %d: %d", i, code)
		}
	}
	for _, q := range requests(rb.chain()) {
		if q.Request.Policy != nil {
			t.Fatalf("policy without rules: %+v", q.Request.Policy)
		}
	}
}

// Шлюз не запускается с правилами, которые не сходятся с его маршрутами и
// списком: маршрута нет, private у маршрута без локальной модели, правила
// без списка сотрудников.
func TestRulesMustFitTheGateway(t *testing.T) {
	routes := []Route{
		{Path: "/cloud", API: APIOpenAI, Upstream: mustURL("https://api.example.com/v1")},
		{Path: "/local", API: APIOpenAI, Upstream: mustURL("http://127.0.0.1:11434/v1"), Local: true},
	}
	check := RulesCheck(routes)
	for _, c := range []struct{ rules, err string }{
		{`{"rules": [{"service": "llm", "who": "*", "route": "/nowhere"}]}`, "rule 1: route /nowhere: the gateway has no such route (it has /cloud, /local)"},
		{`{"rules": [{"service": "llm", "who": "*", "route": "/cloud", "private": "local"}]}`, `rule 1: private "local", but the route /cloud has no private upstream`},
		{`{"rules": [{"service": "llm", "who": "*", "route": "*", "private": "local"}]}`, "the route /cloud has no private upstream"},
	} {
		rs, err := policy.Parse([]byte(c.rules), "llm", policy.LLM)
		if err != nil {
			t.Fatal(err)
		}
		if err := check(rs); err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: %v", c.rules, err)
		}
	}
	// К маршруту со своей моделью private подходит: личное и так не выходит.
	rs, _ := policy.Parse([]byte(`{"rules": [{"service": "llm", "who": "*", "route": "/local", "private": "local"}]}`), "llm", policy.LLM)
	if err := check(rs); err != nil {
		t.Errorf("local route: %v", err)
	}
	// Своей модели проверка личного не нужна: Private с Local — ошибка.
	bad := append([]Route(nil), routes...)
	bad[1].Private = mustURL("http://127.0.0.1:4000/v1")
	if _, err := CheckRoutes(bad); err == nil || !strings.Contains(err.Error(), "a local route needs no private upstream") {
		t.Errorf("local with private: %v", err)
	}

	path := filepath.Join(t.TempDir(), "rules.json")
	os.WriteFile(path, []byte(`{"rules": [{"service": "llm", "who": "*", "route": "*"}]}`), 0o600)
	f, err := policy.Load(path, policy.Options{Service: "llm"})
	if err != nil {
		t.Fatal(err)
	}
	keyed := newBench(t, plainAPI)
	cfg := keyed.g.cfg
	cfg.Rules, cfg.Users = f, nil
	if _, err := New(cfg, nil); err == nil || !strings.Contains(err.Error(), "rules need a users list") {
		t.Errorf("rules without users: %v", err)
	}
}

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}

// Квитанция запроса с решением правил читается строго: поля PolicyNote —
// те, что пишет шлюз.
func TestPolicyNoteJSON(t *testing.T) {
	raw, _ := json.Marshal(PolicyNote{Version: "v", Rule: 2, Count: 3, Limit: 50})
	if string(raw) != `{"version":"v","rule":2,"count":3,"limit":50}` {
		t.Errorf("%s", raw)
	}
	raw, _ = json.Marshal(PolicyNote{Version: "v", Refused: "no-rule"})
	if string(raw) != `{"version":"v","refused":"no-rule"}` {
		t.Errorf("%s", raw)
	}
}
