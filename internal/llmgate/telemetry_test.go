package llmgate

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// telBench — шлюз со списком сотрудников и приёмом телеметрии; модель не
// нужна: запросы шли мимо шлюза.
type telBench struct {
	*bench
	tel     *httptest.Server
	aigerim string
	mu      sync.Mutex
	now     time.Time
}

func newTelBench(t *testing.T, opts ...func(*Config)) *telBench {
	t.Helper()
	list, aigerim, _ := usersFile(t)
	tb := &telBench{aigerim: aigerim, now: time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)}
	tb.bench = newBench(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("a request reached the model: %s", r.URL.Path)
	}, func(c *Config) {
		c.Users, c.TokenHeader = list, "x-es-token"
		c.Now = tb.clock
		for _, o := range opts {
			o(c)
		}
	})
	tb.tel = httptest.NewServer(http.HandlerFunc(tb.g.Telemetry))
	t.Cleanup(tb.tel.Close)
	return tb
}

func (tb *telBench) clock() time.Time {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	return tb.now
}

func (tb *telBench) advance(d time.Duration) time.Time {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	tb.now = tb.now.Add(d)
	return tb.now
}

// send — пачка телеметрии; ответ прочитан целиком.
func (tb *telBench) send(method, path, ctype string, body []byte, hdr map[string]string) (int, string) {
	tb.t.Helper()
	req, err := http.NewRequest(method, tb.tel.URL+path, bytes.NewReader(body))
	if err != nil {
		tb.t.Fatal(err)
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		tb.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func (tb *telBench) logs(body []byte) {
	tb.t.Helper()
	if code, raw := tb.send(http.MethodPost, TelemetryLogs, "application/json", body, map[string]string{"x-es-token": tb.aigerim}); code != http.StatusOK || raw != "{}" {
		tb.t.Fatalf("telemetry: %d %s", code, raw)
	}
}

// receipts — квитанции в файле сейчас, без ожидания (Wait закрыл бы вопросы).
func (tb *telBench) lines() int {
	data, err := os.ReadFile(tb.receipts)
	if os.IsNotExist(err) {
		return 0
	}
	if err != nil {
		tb.t.Fatal(err)
	}
	return bytes.Count(data, []byte("\n"))
}

func testdata(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Пачка настоящего Claude Code 2.1.282 (вопрос, чтение файла инструментом Read,
// два запроса к модели, ответ): пара квитанций с пометкой seen. В квитанции
// запроса — текст вопроса; в квитанции ответа — ответ, вызов инструмента с
// путём файла, модель, токены и что нашлось в теле второго запроса — ИИН и
// телефон из прочитанного файла, которых нет ни в вопросе, ни в ответе.
func TestTelemetryClaudeCode(t *testing.T) {
	tb := newTelBench(t)
	tb.logs(testdata(t, "otel-claude-code.json"))
	if n := tb.lines(); n != 1 {
		t.Fatalf("after the batch, %d receipts; want the request receipt only: the question is open", n)
	}
	recs := tb.chain()
	if len(recs) != 2 {
		t.Fatalf("%d receipts, want 2", len(recs))
	}
	q, a := recs[0], recs[1]
	if q.Step != StepRequest || q.Action != "aigerim" || a.Step != StepResponse || a.Response.Req != q.Request.Req {
		t.Fatalf("receipts: %s %s / %s %s", q.Step, q.Action, a.Step, a.Action)
	}
	rq := q.Request
	if rq.Route != TelemetryRoute || rq.API != APIAnthropic || rq.Upstream != "" || rq.TokenID == "" ||
		rq.Prompt != "Прочитай clients.txt и скажи, сколько там клиентов" || rq.PromptID == "" || rq.Session == "" {
		t.Errorf("request receipt: %+v", rq)
	}
	if s := rq.Seen; s == nil || s.By != "telemetry" || s.Client != "claude-code" || s.Version != "2.1.282" || s.At.IsZero() || len(s.Found) != 0 {
		t.Errorf("request seen: %+v", rq.Seen)
	}
	rs := a.Response
	if rs.Answer != "В файле один клиент: ТОО Ромашка." || rs.Status != http.StatusOK || !rs.Complete || rs.Error != "" {
		t.Errorf("response receipt: %+v", rs)
	}
	if len(rs.ToolCalls) != 1 || rs.ToolCalls[0].Name != "Read" || !strings.Contains(rs.ToolCalls[0].Args, "/home/user/clients.txt") || len(rs.ToolUses) != 1 {
		t.Errorf("tool calls: %+v", rs.ToolCalls)
	}
	if rs.Usage == nil || rs.Usage.In != 200 || rs.Usage.Out != 24 {
		t.Errorf("usage: %+v", rs.Usage)
	}
	s := rs.Seen
	if s == nil || s.Calls != 2 || s.Client != "claude-code" {
		t.Fatalf("response seen: %+v", s)
	}
	found := map[string]int{}
	for _, f := range s.Found {
		found[f.Kind] = f.N
	}
	if found[FindIIN] != 1 || found[FindPhone] != 1 {
		t.Errorf("found in the bodies: %+v; want iin 1 and phone 1 (from the file the agent read)", s.Found)
	}
}

// Пачка настоящего Codex 0.172.0: вопрос с ИИН в квитанции заменён видом, в
// seen — что нашлось; модель — из событий Codex.
func TestTelemetryCodex(t *testing.T) {
	tb := newTelBench(t)
	tb.logs(testdata(t, "otel-codex.json"))
	recs := tb.chain()
	if len(recs) != 2 {
		t.Fatalf("%d receipts, want 2", len(recs))
	}
	rq, rs := recs[0].Request, recs[1].Response
	if rq.API != APIOpenAI || rq.Model != "gpt-5.5" || rq.Session == "" || rq.Prompt != "Привет! Мой ИИН [iin], составь ТКП для ТОО Ромашка" {
		t.Errorf("request receipt: %+v", rq)
	}
	if rq.Seen == nil || rq.Seen.Client != "codex" || rq.Seen.Version != "0.172.0" || len(rq.Seen.Found) != 1 || rq.Seen.Found[0] != (FindCount{FindIIN, 1}) {
		t.Errorf("request seen: %+v", rq.Seen)
	}
	if strings.Contains(string(recs[0].Body), "900101300017") {
		t.Error("the IIN is in the request receipt")
	}
	if rs.Status != http.StatusOK || rs.Seen == nil || rs.Seen.Calls != 1 {
		t.Errorf("response receipt: %+v %+v", rs, rs.Seen)
	}
}

// promptBatch — пачка Claude Code с одним вопросом.
func promptBatch(session, promptID, prompt string, seq int) []byte {
	return []byte(fmt.Sprintf(`{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"claude-code"}},{"key":"service.version","value":{"stringValue":"2.1.282"}}]},
"scopeLogs":[{"logRecords":[
{"body":{"stringValue":"claude_code.user_prompt"},"attributes":[{"key":"event.name","value":{"stringValue":"user_prompt"}},{"key":"session.id","value":{"stringValue":%q}},{"key":"prompt.id","value":{"stringValue":%q}},{"key":"event.sequence","value":{"intValue":"%d"}},{"key":"prompt","value":{"stringValue":%q}}]},
{"body":{"stringValue":"claude_code.api_request"},"attributes":[{"key":"event.name","value":{"stringValue":"api_request"}},{"key":"session.id","value":{"stringValue":%q}},{"key":"prompt.id","value":{"stringValue":%q}},{"key":"event.sequence","value":{"intValue":"%d"}},{"key":"model","value":{"stringValue":"claude-test"}},{"key":"input_tokens","value":{"intValue":"5"}},{"key":"output_tokens","value":{"intValue":"7"}}]}
]}]}]}`, session, promptID, seq, prompt, session, promptID, seq+1))
}

// Следующий вопрос того же сеанса закрывает прежний сразу; молчание сеанса —
// через telemetryIdlePrompt (у Claude Code есть номер вопроса); остановка —
// все, что открыты.
func TestTelemetryTurnsClose(t *testing.T) {
	tb := newTelBench(t)
	tb.logs(promptBatch("s1", "p1", "первый", 1))
	tb.logs(promptBatch("s2", "p9", "другой сеанс", 1))
	if n := tb.lines(); n != 2 {
		t.Fatalf("%d receipts after two questions of two sessions, want 2", n)
	}
	tb.logs(promptBatch("s1", "p2", "второй", 3))
	if n := tb.lines(); n != 4 {
		t.Fatalf("%d receipts after the next question of s1, want 4: its first question is closed", n)
	}
	// Повтор той же пачки (экспортёр не дождался ответа) — не новый вопрос и
	// не новый счёт.
	tb.logs(promptBatch("s1", "p2", "второй", 3))
	now := tb.advance(telemetryIdlePrompt - time.Second)
	tb.g.closeIdle(now)
	if n := tb.lines(); n != 4 {
		t.Fatalf("%d receipts before the idle time, want 4", n)
	}
	tb.logs(promptBatch("s1", "p2", "второй", 5)) // тот же вопрос, новые события: s1 не молчит
	now = tb.advance(2 * time.Second)
	tb.g.closeIdle(now)
	if n := tb.lines(); n != 5 {
		t.Fatalf("%d receipts after the idle time, want 5: the silent s2 is closed", n)
	}
	recs := tb.chain()
	if len(recs) != 6 {
		t.Fatalf("%d receipts after the stop, want 6", len(recs))
	}
	asked := map[string]string{}
	for _, r := range recs {
		if r.Step == StepRequest {
			asked[r.Request.Req] = r.Request.Prompt
			continue
		}
		if asked[r.Response.Req] == "" {
			t.Errorf("a response receipt without its request: %s", r.Response.Req)
		}
		want := int64(5)
		if asked[r.Response.Req] == "второй" {
			want = 10 // два запроса к модели, повтор пачки не в счёте
		}
		if r.Response.Usage == nil || r.Response.Usage.In != want {
			t.Errorf("response of %q: usage %+v, want in %d", asked[r.Response.Req], r.Response.Usage, want)
		}
	}
}

// Отказы: без токена, не JSON, не OTLP, не тот метод и путь. Метрики и трассы
// принимаются и квитанций не дают; сжатая пачка — как обычная.
func TestTelemetryRefusals(t *testing.T) {
	tb := newTelBench(t)
	batch := promptBatch("s", "p", "вопрос", 1)
	tok := map[string]string{"x-es-token": tb.aigerim}
	for _, c := range []struct {
		name, method, path, ctype string
		body                      []byte
		hdr                       map[string]string
		want                      int
	}{
		{"no token", http.MethodPost, TelemetryLogs, "application/json", batch, nil, http.StatusForbidden},
		{"protobuf", http.MethodPost, TelemetryLogs, "application/x-protobuf", batch, tok, http.StatusUnsupportedMediaType},
		{"not OTLP", http.MethodPost, TelemetryLogs, "application/json", []byte(`{"resourceLogs": 5}`), tok, http.StatusBadRequest},
		{"GET", http.MethodGet, TelemetryLogs, "", nil, tok, http.StatusMethodNotAllowed},
		{"another path", http.MethodPost, "/otel/v1/other", "application/json", batch, tok, http.StatusNotFound},
		{"metrics", http.MethodPost, telemetryMetrics, "application/json", []byte(`{"resourceMetrics":[]}`), tok, http.StatusOK},
		{"traces", http.MethodPost, telemetryTraces, "application/x-protobuf", []byte{1, 2, 3}, tok, http.StatusOK},
	} {
		if code, raw := tb.send(c.method, c.path, c.ctype, c.body, c.hdr); code != c.want {
			t.Errorf("%s: %d %s, want %d", c.name, code, raw, c.want)
		}
	}
	if n := tb.lines(); n != 0 {
		t.Fatalf("%d receipts after refusals and metrics, want none", n)
	}
	var z bytes.Buffer
	zw := gzip.NewWriter(&z)
	zw.Write(batch)
	zw.Close()
	if code, raw := tb.send(http.MethodPost, TelemetryLogs, "application/json", z.Bytes(), map[string]string{"x-es-token": tb.aigerim, "Content-Encoding": "gzip"}); code != http.StatusOK {
		t.Fatalf("gzip: %d %s", code, raw)
	}
	if recs := tb.chain(); len(recs) != 2 || recs[0].Request.Prompt != "вопрос" {
		t.Fatalf("a gzip batch: %d receipts", len(recs))
	}
}

// Маршрут /otel — путь приёма телеметрии: так маршрут назвать нельзя.
func TestTelemetryRouteIsReserved(t *testing.T) {
	routes := DefaultRoutes()
	routes = append(routes, Route{Path: TelemetryRoute, API: APIOpenAI, Upstream: routes[0].Upstream})
	if _, err := CheckRoutes(routes); err == nil || !strings.Contains(err.Error(), "telemetry") {
		t.Fatalf("a route named %s: %v", TelemetryRoute, err)
	}
}

// telEvent — событие журнала клиента для пачки: имя, номер (0 — без номера),
// время по часам клиента и прочие поля.
type telEvent struct {
	name  string
	seq   int
	at    time.Time
	attrs map[string]string
}

// batchOf — пачка событий одного сеанса: клиент — claude-code или codex.
func batchOf(t *testing.T, client, session string, events ...telEvent) []byte {
	t.Helper()
	attr := func(k, v string) map[string]any {
		return map[string]any{"key": k, "value": map[string]string{"stringValue": v}}
	}
	key := "session.id"
	if client == "codex" {
		key = "conversation.id"
	}
	var recs []any
	for _, e := range events {
		attrs := []any{attr("event.name", e.name), attr(key, session)}
		if e.seq > 0 {
			attrs = append(attrs, attr("event.sequence", fmt.Sprint(e.seq)))
		}
		if !e.at.IsZero() {
			attrs = append(attrs, attr("event.timestamp", e.at.Format(time.RFC3339Nano)))
		}
		for k, v := range e.attrs {
			attrs = append(attrs, attr(k, v))
		}
		recs = append(recs, map[string]any{"attributes": attrs})
	}
	raw, err := json.Marshal(map[string]any{"resourceLogs": []any{map[string]any{
		"resource":  map[string]any{"attributes": []any{attr("service.name", client), attr("service.version", "1.0.0")}},
		"scopeLogs": []any{map[string]any{"logRecords": recs}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Настоящая пачка Claude Code 2.1.354: человек разрешил одну команду и
// запретил другую. В квитанции — обе: кто решил, словами клиента и шлюза,
// удалась ли выполненная; запрещённая — без исхода: её не выполняли. Заголовок
// разговора, который клиент придумал для себя, ответом человеку не стал, а в
// стоимость вопроса вошёл.
func TestTelemetryWhoAllowed(t *testing.T) {
	tb := newTelBench(t)
	tb.logs(testdata(t, "otel-claude-code-asked.json"))
	recs := tb.chain()
	if len(recs) != 2 {
		t.Fatalf("%d receipts, want 2", len(recs))
	}
	rs := recs[1].Response
	if len(rs.ToolCalls) != 2 || len(rs.ToolUses) != 2 {
		t.Fatalf("tool calls: %+v", rs.ToolCalls)
	}
	made, refused := rs.ToolCalls[0], rs.ToolCalls[1]
	if !strings.Contains(made.Args, "echo one > one.txt") || made.OK == nil || !*made.OK || made.Error != "" ||
		made.Verdict == nil || *made.Verdict != (toolVerdict{Decision: "allowed", By: byPerson, Mode: "default", Said: "accept user_temporary"}) {
		t.Errorf("the allowed command: %+v %+v", made, made.Verdict)
	}
	if !strings.Contains(refused.Args, "rm -r build") || refused.OK != nil ||
		refused.Verdict == nil || *refused.Verdict != (toolVerdict{Decision: "denied", By: byPerson, Mode: "default", Said: "reject user_reject"}) {
		t.Errorf("the refused command: %+v %+v", refused, refused.Verdict)
	}
	if rs.Answer != "" {
		t.Errorf("answer %q: the conversation title is not an answer to the person", rs.Answer)
	}
	if rs.Seen.Calls != 4 || rs.Usage == nil || rs.Usage.CostMicros != 4*320 {
		t.Errorf("calls %d, usage %+v; want 4 and 1280 micros", rs.Seen.Calls, rs.Usage)
	}
}

// Настоящая пачка Codex 0.179.0: команду разрешил человек (решение пришло
// следующей пачкой); разговор, которым Codex придумывает заголовок, — свой
// вопрос с классом служебного и с настройками, названными в его начале.
func TestTelemetryCodexWhoAllowed(t *testing.T) {
	tb := newTelBench(t)
	tb.logs(testdata(t, "otel-codex-asked.json"))
	var asked, title *requestBody
	calls := map[string]*responseBody{}
	recs := tb.chain()
	for i := range recs {
		r := &recs[i]
		switch {
		case r.Step == StepResponse:
			calls[r.Response.Req] = &r.Response
		case r.Request.Class == classAuxiliary:
			title = &r.Request
		default:
			asked = &r.Request
		}
	}
	if asked == nil || asked.Prompt != "Сделай файл" || title == nil || !strings.HasPrefix(title.Prompt, codexTitle) || !strings.HasSuffix(title.Prompt, "Сделай файл") {
		t.Fatalf("questions: %+v / %+v", asked, title)
	}
	rs := calls[asked.Req]
	if rs == nil || len(rs.ToolCalls) != 1 {
		t.Fatalf("response: %+v", rs)
	}
	c := rs.ToolCalls[0]
	if c.Name != "exec_command" || !strings.Contains(c.Args, "echo one > one.txt") || c.OK == nil || !*c.OK ||
		c.Verdict == nil || *c.Verdict != (toolVerdict{Decision: "allowed", By: byPerson, Said: "approved User"}) {
		t.Errorf("the allowed command: %+v %+v", c, c.Verdict)
	}
	if rs.Seen.Approval != "" || rs.Seen.Sandbox != "" {
		t.Errorf("the settings of another conversation: %+v", rs.Seen)
	}
	if s := calls[title.Req].Seen; s.Approval != "never" || s.Sandbox != "read-only" {
		t.Errorf("the settings of the conversation: %+v", s)
	}
}

// Слова клиентов о решении — чем кончилось, кто решил и на сколько.
func TestVerdictOf(t *testing.T) {
	for _, c := range []struct {
		decision, source, classifier string
		want                         *toolVerdict
	}{
		{"accept", "config", "", &toolVerdict{Decision: "allowed", By: bySettings, Said: "accept config"}},
		{"reject", "config", "", &toolVerdict{Decision: "denied", By: bySettings, Said: "reject config"}},
		{"accept", "config", "allow", &toolVerdict{Decision: "allowed", By: byReviewer, Said: "accept config allow"}},
		{"reject", "config", "block", &toolVerdict{Decision: "denied", By: byReviewer, Said: "reject config block"}},
		{"accept", "hook", "", &toolVerdict{Decision: "allowed", By: byHook, Said: "accept hook"}},
		{"accept", "user_permanent", "", &toolVerdict{Decision: "allowed", By: byPerson, Keep: "always", Said: "accept user_permanent"}},
		{"reject", "user_abort", "", &toolVerdict{Decision: "denied", By: byPerson, Said: "reject user_abort"}},
		{"approved", "Config", "", &toolVerdict{Decision: "allowed", By: bySettings, Said: "approved Config"}},
		{"approved_for_session", "User", "", &toolVerdict{Decision: "allowed", By: byPerson, Keep: "session", Said: "approved_for_session User"}},
		{"approved_with_amendment", "user", "", &toolVerdict{Decision: "allowed", By: byPerson, Keep: "always", Said: "approved_with_amendment user"}},
		{"denied", "User", "", &toolVerdict{Decision: "denied", By: byPerson, Said: "denied User"}},
		{"timed_out", "AutomatedReviewer", "", &toolVerdict{Decision: "denied", By: byReviewer, Said: "timed_out AutomatedReviewer"}},
		{"abort", "", "", &toolVerdict{Decision: "denied", Said: "abort"}},
		{"deferred", "someone", "", &toolVerdict{Said: "deferred someone"}},
		{"accept rm", "user", "", nil},
		{"", "config", "", nil},
	} {
		got := verdictOf(c.decision, c.source, map[string]string{"classifier_verdict": c.classifier})
		if (got == nil) != (c.want == nil) || got != nil && *got != *c.want {
			t.Errorf("%s %s %s: %+v, want %+v", c.decision, c.source, c.classifier, got, c.want)
		}
	}
}

// Разговор продолжили новым процессом (claude -c): сеанс тот же, а номера
// событий — с нуля. Вопрос человека в журнале есть, хоть прежний ещё открыт;
// повтор прежней пачки по-прежнему не считается (P-974).
func TestTelemetryResumedConversation(t *testing.T) {
	for name, named := range map[string]bool{"events name their question": true, "events without prompt.id": false} {
		t.Run(name, func(t *testing.T) {
			tb := newTelBench(t)
			at := tb.clock()
			ask := func(prompt, text string, seq int, at time.Time) []byte {
				q, r := map[string]string{"prompt": text}, map[string]string{"input_tokens": "5"}
				if named {
					q["prompt.id"], r["prompt.id"] = prompt, prompt
				}
				return batchOf(t, "claude-code", "s1", telEvent{"user_prompt", seq, at, q}, telEvent{"api_request", seq + 1, at.Add(time.Second), r})
			}
			first := ask("p1", "первый", 40, at)
			tb.logs(first)
			tb.logs(first)
			tb.logs(ask("p2", "второй", 7, at.Add(time.Minute)))
			var prompts []string
			for _, r := range tb.chain() {
				if r.Step == StepRequest {
					prompts = append(prompts, r.Request.Prompt)
				} else if r.Response.Usage == nil || r.Response.Usage.In != 5 {
					t.Errorf("usage %+v, want 5: a repeated batch is not counted", r.Response.Usage)
				}
			}
			if strings.Join(prompts, ",") != "первый,второй" {
				t.Fatalf("questions %q, want both", prompts)
			}
		})
	}
}

const asksRm = `{"content":[{"type":"text","text":"Удаляю."},{"type":"tool_use","id":"toolu_1","name":"Bash","input":{"command":"rm -r build"}}],"stop_reason":"tool_use"}`

// Модель попросила инструмент, и программа спрашивает человека: он отвечает и
// через десять минут, а вопрос всё тот же. Ответил «нет» или модель ответила
// сама — вопрос кончается обычным молчанием.
func TestTelemetryWaitsForThePerson(t *testing.T) {
	p := map[string]string{"prompt.id": "p1"}
	with := func(kv ...string) map[string]string {
		m := map[string]string{"prompt.id": "p1"}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	ask := []telEvent{
		{"user_prompt", 1, time.Time{}, with("prompt", "Удали папку")},
		{"api_request", 2, time.Time{}, p},
		{"api_response_body", 3, time.Time{}, with("body", asksRm, "query_source", "repl_main_thread")},
	}
	decide := func(decision, source string) telEvent {
		return telEvent{"tool_decision", 4, time.Time{}, with("tool_name", "Bash", "tool_use_id", "toolu_1", "decision", decision, "source", source)}
	}
	for _, c := range []struct {
		name   string
		more   []telEvent
		closed bool // закрыт ли вопрос после обычного молчания
	}{
		{"no answer yet", nil, false},
		{"the title is ready", []telEvent{{"api_response_body", 4, time.Time{}, with("body", `{"stop_reason":"end_turn"}`, "query_source", "generate_session_title")}}, false},
		{"the answer is cut before its stop reason", []telEvent{{"api_response_body", 4, time.Time{}, with("body", asksRm[:80], "query_source", "repl_main_thread")}}, false},
		{"allowed", []telEvent{decide("accept", "user_temporary")}, false},
		{"refused by the settings", []telEvent{decide("reject", "config")}, false},
		{"refused by the person", []telEvent{decide("reject", "user_reject")}, true},
		{"the last answer", []telEvent{decide("accept", "user_temporary"), {"api_response_body", 5, time.Time{}, with("body", `{"stop_reason":"end_turn"}`, "query_source", "repl_main_thread")}}, true},
	} {
		tb := newTelBench(t)
		tb.logs(batchOf(t, "claude-code", "s1", append(append([]telEvent{}, ask...), c.more...)...))
		tb.g.closeIdle(tb.advance(telemetryIdle))
		if got := tb.lines() == 2; got != c.closed {
			t.Errorf("%s: closed after %s of silence: %v, want %v", c.name, telemetryIdle, got, c.closed)
		}
		tb.g.closeIdle(tb.advance(telemetryAsk))
		if n := tb.lines(); n != 2 {
			t.Errorf("%s: %d receipts after %s, want 2", c.name, n, telemetryAsk)
		}
	}
}

// ⭐ Модель ответила и инструментов не просит — вопрос кончился, и ответ ложится
// в журнал через telemetryTail, а не через две минуты: человек, открывший
// страницу сразу, его увидит. Ответ подчинённого агента, сжатие истории и
// служебный запрос вопроса не кончают, а новый запрос к модели (скрипт
// заставил программу продолжать) и новый вызов открывают его снова.
func TestTelemetryEndsWithTheLastWord(t *testing.T) {
	p := map[string]string{"prompt.id": "p1"}
	with := func(kv ...string) map[string]string {
		m := map[string]string{"prompt.id": "p1"}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	last := func(seq int, source string) telEvent {
		return telEvent{"api_response_body", seq, time.Time{}, with("body", `{"stop_reason":"end_turn"}`, "query_source", source)}
	}
	said := func(kind string) telEvent {
		return telEvent{"agent_response", 0, time.Time{}, map[string]string{"response": "Готово.", "agent.type": kind}}
	}
	for _, c := range []struct {
		name, client string
		events       []telEvent
		over         bool
	}{
		{"the last answer", "claude-code", []telEvent{last(3, "repl_main_thread")}, true},
		{"the last answer in another style", "claude-code", []telEvent{last(3, "repl_main_thread:outputStyle:custom")}, true},
		{"the last answer of claude -p", "claude-code", []telEvent{last(3, "sdk"), {"assistant_response", 4, time.Time{}, with("response", "Готово.", "query_source", "sdk")}, last(5, "generate_session_title")}, true},
		{"a subagent's answer", "claude-code", []telEvent{last(3, "agent:builtin:general-purpose")}, false},
		{"the history is compacted", "claude-code", []telEvent{last(3, "compact")}, false},
		{"the title is ready", "claude-code", []telEvent{last(3, "generate_session_title")}, false},
		{"another request after it", "claude-code", []telEvent{last(3, "repl_main_thread"), {"api_request_body", 4, time.Time{}, with("body", "{}", "query_source", "repl_main_thread")}}, false},
		{"a title is asked for after it", "claude-code", []telEvent{last(3, "repl_main_thread"), {"api_request_body", 4, time.Time{}, with("body", "{}", "query_source", "generate_session_title")}}, true},
		{"the person said no", "claude-code", []telEvent{{"tool_decision", 3, time.Time{}, with("tool_name", "Bash", "tool_use_id", "t1", "decision", "reject", "source", "user_reject")}}, true},
		{"the settings said no", "claude-code", []telEvent{last(3, "repl_main_thread"), {"tool_decision", 4, time.Time{}, with("tool_name", "Bash", "tool_use_id", "t1", "decision", "reject", "source", "config")}}, false},
		{"a tool after it", "claude-code", []telEvent{last(3, "repl_main_thread"), {"tool_result", 4, time.Time{}, with("tool_name", "Bash", "tool_use_id", "t1", "success", "true")}}, false},
		{"Codex answered", "codex", []telEvent{said("main")}, true},
		{"Codex answered, and the count of its tokens came", "codex", []telEvent{said("main"), {"sse_event", 0, time.Time{}, map[string]string{"event.kind": "response.completed", "input_token_count": "5"}}}, true},
		{"a subagent of Codex answered", "codex", []telEvent{said("subagent")}, false},
		{"Codex went on", "codex", []telEvent{said("main"), {"tool_decision", 0, time.Time{}, map[string]string{"tool_name": "shell", "call_id": "c1", "decision": "approved", "source": "Config"}}}, false},
	} {
		tb := newTelBench(t)
		ask := []telEvent{{"user_prompt", 1, time.Time{}, with("prompt", "Почисти папку")}, {"api_request", 2, time.Time{}, p}}
		if c.client == "codex" {
			ask = []telEvent{{"user_prompt", 0, time.Time{}, map[string]string{"prompt": "Почисти папку"}}}
		}
		tb.logs(batchOf(t, c.client, "s1", append(ask, c.events...)...))
		tb.g.closeIdle(tb.advance(telemetryTail - time.Second))
		if n := tb.lines(); n != 1 {
			t.Errorf("%s: %d receipts before the tail has come", c.name, n)
		}
		tb.g.closeIdle(tb.advance(time.Second))
		if got := tb.lines() == 2; got != c.over {
			t.Errorf("%s: closed after %s of silence: %v, want %v", c.name, telemetryTail, got, c.over)
		}
	}
	// Настоящие программы: Claude Code 2.1.354 ждёт ответа человека, 2.1.282 в
	// разговоре без человека (claude -p) — ответил.
	for name, over := range map[string]bool{"otel-claude-code.json": true, "otel-claude-code-asked.json": true} {
		tb := newTelBench(t)
		tb.logs(testdata(t, name))
		tb.g.closeIdle(tb.advance(telemetryTail))
		if got := tb.lines() == 2; got != over {
			t.Errorf("%s: closed: %v, want %v", name, got, over)
		}
	}
}

// Человек ответил, когда квитанция ответа уже легла: решение и всё, что после
// него, — новая пара, и она говорит, чей вопрос продолжает. Хвост вопроса
// (тело ответа, стоимость) пары не открывает.
func TestTelemetryContinuesTheQuestion(t *testing.T) {
	for _, client := range []string{"claude-code", "codex"} {
		tb := newTelBench(t)
		p := map[string]string{}
		if client == "claude-code" {
			p["prompt.id"] = "p1"
		}
		with := func(kv ...string) map[string]string {
			m := map[string]string{}
			for k, v := range p {
				m[k] = v
			}
			for i := 0; i < len(kv); i += 2 {
				m[kv[i]] = kv[i+1]
			}
			return m
		}
		tb.logs(batchOf(t, client, "s1",
			telEvent{"conversation_starts", 0, time.Time{}, map[string]string{"approval_policy": "on-request", "sandbox_policy": "workspace-write"}},
			telEvent{"user_prompt", 1, time.Time{}, with("prompt", "Удали папку")}))
		tb.g.closeIdle(tb.advance(telemetryAsk))
		tb.logs(batchOf(t, client, "s1",
			telEvent{"api_response_body", 2, time.Time{}, with("body", "{}")},
			telEvent{"turn_cost", 3, time.Time{}, with("usage.estimated_usd", "0.5")}))
		if n := tb.lines(); n != 2 {
			t.Fatalf("%s: %d receipts after the tail of a closed question, want 2", client, n)
		}
		tb.logs(batchOf(t, client, "s1", telEvent{"tool_decision", 4, time.Time{}, with("tool_name", "Bash", "tool_use_id", "t1", "decision", "accept", "source", "user_temporary")}))
		tb.logs(batchOf(t, client, "s2", telEvent{"tool_decision", 1, time.Time{}, with("tool_name", "Bash", "tool_use_id", "t2", "decision", "accept", "source", "config")}))
		recs := tb.chain()
		if len(recs) != 6 {
			t.Fatalf("%s: %d receipts, want 6", client, len(recs))
		}
		first, more, other := recs[0].Request, recs[2].Request, recs[3].Request
		if first.Seen.Continues != "" || more.Seen.Continues != first.Req || more.Prompt != "" {
			t.Errorf("%s: the continuation %+v of %s", client, more.Seen, first.Req)
		}
		if other.Session != "s2" || other.Seen.Continues != "" {
			t.Errorf("%s: a question of another conversation continues %q", client, other.Seen.Continues)
		}
		for _, r := range recs[4:] {
			if r.Response.Req == more.Req && (r.Response.Seen.Approval != "on-request" || r.Response.Seen.Sandbox != "workspace-write") {
				t.Errorf("%s: the settings are lost in the continuation: %+v", client, r.Response.Seen)
			}
		}
	}
}

// Вызовов больше maxTurnTools: перечислены первые, прочие — счётом, каждый
// один раз; исход перечисленного находит его и после предела. Повтор пачки у
// Codex, где у событий нет номеров, вызовов не удваивает.
func TestTelemetryToolLimit(t *testing.T) {
	tb := newTelBench(t)
	events := []telEvent{{"user_prompt", 0, time.Time{}, map[string]string{"prompt": "Почини всё"}}}
	call := func(name string, i int, kv ...string) telEvent {
		m := map[string]string{"tool_name": "exec_command", "call_id": fmt.Sprint("call_", i)}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return telEvent{name, 0, time.Time{}, m}
	}
	const total = maxTurnTools + 5
	var more []telEvent
	for i := range total {
		more = append(more, call("tool_decision", i, "decision", "approved", "source", "Config"))
	}
	for i := range total {
		more = append(more, call("tool_result", i, "arguments", fmt.Sprintf(`{"cmd":"make %d"}`, i), "success", fmt.Sprint(i != 1)))
	}
	tb.logs(batchOf(t, "codex", "s1", append(events, more...)...))
	tb.logs(batchOf(t, "codex", "s1", more...))
	recs := tb.chain()
	if len(recs) != 2 {
		t.Fatalf("%d receipts, want 2", len(recs))
	}
	rs := recs[1].Response
	if len(rs.ToolCalls) != maxTurnTools || rs.Seen.ToolsMore != 5 {
		t.Fatalf("%d calls and %d more, want %d and 5", len(rs.ToolCalls), rs.Seen.ToolsMore, maxTurnTools)
	}
	for i, c := range rs.ToolCalls[:3] {
		if c.Args != fmt.Sprintf(`{"cmd":"make %d"}`, i) || c.Verdict == nil || c.Verdict.By != bySettings || c.OK == nil || *c.OK != (i != 1) {
			t.Errorf("call %d: %+v %+v", i, c, c.Verdict)
		}
	}
}

// Стоимость: Claude Code называет её у каждого запроса, Codex — у хода; не
// число и отрицательное — не стоимость.
func TestMicros(t *testing.T) {
	for s, want := range map[string]int64{"0.00032": 320, "1.5": 1_500_000, "0.0000004": 0, "": 0, "-1": 0, "NaN": 0, "+Inf": 0, "1e30": 0, "много": 0} {
		if got := micros(s); got != want {
			t.Errorf("micros(%q) = %d, want %d", s, got, want)
		}
	}
}
