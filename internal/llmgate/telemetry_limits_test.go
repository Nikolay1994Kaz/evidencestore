package llmgate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// telEvent — событие Claude Code для пачки: имя, сеанс, номер вопроса и
// события, прочие атрибуты строками.
func telEvent(name, session, promptID string, seq int, attrs ...string) string {
	kv := []string{
		fmt.Sprintf(`{"key":"event.name","value":{"stringValue":%q}}`, name),
		fmt.Sprintf(`{"key":"session.id","value":{"stringValue":%q}}`, session),
		fmt.Sprintf(`{"key":"event.sequence","value":{"intValue":"%d"}}`, seq),
	}
	if promptID != "" {
		kv = append(kv, fmt.Sprintf(`{"key":"prompt.id","value":{"stringValue":%q}}`, promptID))
	}
	for i := 0; i+1 < len(attrs); i += 2 {
		kv = append(kv, fmt.Sprintf(`{"key":%q,"value":{"stringValue":%q}}`, attrs[i], attrs[i+1]))
	}
	return fmt.Sprintf(`{"body":{"stringValue":"claude_code.%s"},"attributes":[%s]}`, name, strings.Join(kv, ","))
}

// telBatchOf — пачка Claude Code из событий.
func telBatchOf(events ...string) []byte {
	return []byte(`{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"claude-code"}},{"key":"service.version","value":{"stringValue":"2.1.282"}}]},"scopeLogs":[{"logRecords":[` +
		strings.Join(events, ",") + `]}]}]}`)
}

// Пачка из миллиона пустых объектов и пачка сверх maxTelemetryRecords событий
// — отказ до разбора событий: иначе одна пачка держала сотни мегабайт.
func TestTelemetryBatchSizeLimits(t *testing.T) {
	tb := newTelBench(t)
	tok := map[string]string{"x-es-token": tb.aigerim}
	empties := `{"resourceLogs":[` + strings.TrimSuffix(strings.Repeat("{},", maxTelemetryTokens), ",") + `]}`
	if code, raw := tb.send(http.MethodPost, TelemetryLogs, "application/json", []byte(empties), tok); code != http.StatusBadRequest || !strings.Contains(raw, "JSON tokens") {
		t.Fatalf("a batch of empty objects: %d %s", code, raw)
	}
	events := make([]string, maxTelemetryRecords+1)
	for i := range events {
		events[i] = `{}`
	}
	if code, raw := tb.send(http.MethodPost, TelemetryLogs, "application/json", telBatchOf(events...), tok); code != http.StatusBadRequest || !strings.Contains(raw, "events in one batch") {
		t.Fatalf("a batch over the events limit: %d %s", code, raw)
	}
	if n := tb.lines(); n != 0 {
		t.Fatalf("%d receipts after refused batches, want none", n)
	}
}

// Тел телеметрии и расширения в разборе — не больше maxReadsPerPerson у
// человека и maxReads на всех; освобождённое место снова свободно.
func TestReadSlots(t *testing.T) {
	var s readSlots
	for i := 0; i < maxReadsPerPerson; i++ {
		if !s.take("a") {
			t.Fatalf("body %d of one person is refused under the limit", i+1)
		}
	}
	if s.take("a") {
		t.Fatal("a body over the limit of one person is taken")
	}
	for i := maxReadsPerPerson; i < maxReads; i++ {
		if !s.take(fmt.Sprintf("u%d", i)) {
			t.Fatalf("body %d of the gateway is refused under the limit", i+1)
		}
	}
	if s.take("b") {
		t.Fatal("a body over the gateway's limit is taken")
	}
	s.release("a")
	if !s.take("b") {
		t.Fatal("a released place is not free again")
	}
}

// Места общие у телеметрии и расширения браузера: когда они заняты, и пачка,
// и событие — 503 с Retry-After до чтения тела, квитанций нет (P-971).
func TestReadSlotsRefuse(t *testing.T) {
	tb := newTelBench(t)
	tok := map[string]string{"x-es-token": tb.aigerim}
	for i := 0; i < maxReadsPerPerson; i++ {
		if !tb.g.reads.take("aigerim") {
			t.Fatal("no place")
		}
	}
	batch := telBatchOf(telEvent("user_prompt", "s", "p1", 1, "prompt", "вопрос"))
	if code, raw := tb.send(http.MethodPost, TelemetryLogs, "application/json", batch, tok); code != http.StatusServiceUnavailable || !strings.Contains(raw, "at once") {
		t.Fatalf("a batch over the limit: %d %s", code, raw)
	}
	srv := httptest.NewServer(http.HandlerFunc(tb.g.Browser))
	t.Cleanup(srv.Close)
	req, _ := http.NewRequest(http.MethodPost, srv.URL+BrowserSent, strings.NewReader(`{"site":"chatgpt.com","text":"вопрос"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-es-token", tb.aigerim)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("an event over the limit: %d %v", resp.StatusCode, resp.Header)
	}
	if n := tb.lines(); n != 0 {
		t.Fatalf("%d receipts while the places are taken", n)
	}
	tb.g.reads.release("aigerim")
	if code, raw := tb.send(http.MethodPost, TelemetryLogs, "application/json", batch, tok); code != http.StatusOK {
		t.Fatalf("a batch with a free place: %d %s", code, raw)
	}
}

// Пачка с тысячами вопросов открывает не больше maxNewTurnsPerBatch; у
// человека открытых вопросов не больше maxTurnsPerPerson, и сверх
// закрываются его же, а не чужие.
func TestTelemetryTurnLimits(t *testing.T) {
	tb := newTelBench(t)
	var events []string
	for i := 0; i < 3*maxNewTurnsPerBatch; i++ {
		events = append(events, telEvent("user_prompt", "s", fmt.Sprintf("p%d", i), i+1, "prompt", "вопрос"))
	}
	tb.logs(telBatchOf(events...))
	if n := tb.lines(); n > 2*maxNewTurnsPerBatch {
		t.Fatalf("%d receipts from one batch, want at most %d", n, 2*maxNewTurnsPerBatch)
	}

	tb2 := newTelBench(t)
	session := 0
	for tb2.g.tel.perUser["aigerim"] < maxTurnsPerPerson {
		var batch []string
		for i := 0; i < maxNewTurnsPerBatch; i++ {
			session++
			batch = append(batch, telEvent("user_prompt", fmt.Sprintf("s%d", session), "p", 1, "prompt", "вопрос"))
		}
		tb2.logs(telBatchOf(batch...))
	}
	tb2.logs(telBatchOf(telEvent("user_prompt", "one-more", "p", 1, "prompt", "ещё вопрос")))
	if n := tb2.g.tel.perUser["aigerim"]; n != maxTurnsPerPerson {
		t.Fatalf("%d open questions of one person, want %d", n, maxTurnsPerPerson)
	}
	if n := len(tb2.g.tel.turns); n != maxTurnsPerPerson {
		t.Fatalf("%d open questions, want %d", n, maxTurnsPerPerson)
	}
}

// Сеанс, продолженный новым процессом (claude -c): номера событий
// начинаются заново, и вопросы нового процесса — новые вопросы, а не повтор.
// Повтор пачки закрытого вопроса его заново не открывает.
func TestTelemetryResumedSession(t *testing.T) {
	tb := newTelBench(t)
	first := telBatchOf(
		telEvent("user_prompt", "s", "p1", 40, "prompt", "первый процесс"),
		telEvent("assistant_response", "s", "p1", 41, "response", "ответ первому"),
	)
	tb.logs(first)
	tb.logs(telBatchOf(
		telEvent("user_prompt", "s", "p2", 2, "prompt", "второй процесс, вопрос 1"),
		telEvent("assistant_response", "s", "p2", 3, "response", "ответ 1"),
	))
	tb.logs(telBatchOf(
		telEvent("user_prompt", "s", "p3", 4, "prompt", "второй процесс, вопрос 2"),
		telEvent("assistant_response", "s", "p3", 5, "response", "ответ 2"),
	))
	tb.logs(first) // экспортёр первого процесса повторил пачку
	recs := tb.chain()
	var asked []string
	answers := map[string]string{}
	for _, r := range recs {
		if r.Step == StepRequest {
			asked = append(asked, r.Request.Prompt)
		} else {
			answers[r.Response.Req] = r.Response.Answer
		}
	}
	want := []string{"первый процесс", "второй процесс, вопрос 1", "второй процесс, вопрос 2"}
	if strings.Join(asked, "|") != strings.Join(want, "|") {
		t.Fatalf("questions %q, want %q", asked, want)
	}
	if len(recs) != 6 {
		t.Fatalf("%d receipts, want 6: three questions, each with its answer", len(recs))
	}
}

// Внутри вопроса Claude Code молчит дольше telemetryIdle (сборка, тесты):
// вопрос не разрывается надвое — ответ ложится к своему вопросу.
func TestTelemetryLongSilenceInsideQuestion(t *testing.T) {
	tb := newTelBench(t)
	tb.logs(telBatchOf(telEvent("user_prompt", "s", "p1", 1, "prompt", "собери проект и прогони тесты")))
	tb.g.closeIdle(tb.advance(10 * time.Minute))
	tb.logs(telBatchOf(telEvent("assistant_response", "s", "p1", 2, "response", "готово, тесты прошли")))
	recs := tb.chain()
	if len(recs) != 2 || recs[0].Request.Prompt != "собери проект и прогони тесты" || recs[1].Response.Answer != "готово, тесты прошли" {
		for _, r := range recs {
			t.Logf("%s prompt=%q answer=%q", r.Step, r.Request.Prompt, r.Response.Answer)
		}
		t.Fatalf("%d receipts, want one question with its answer", len(recs))
	}
}

// Ошибка попытки, за которой клиент получил ответ, — не сбой вопроса: исход
// — по последнему запросу, неудачные попытки — в seen.errors.
func TestTelemetryRetriedError(t *testing.T) {
	tb := newTelBench(t)
	tb.logs(telBatchOf(
		telEvent("user_prompt", "s", "p1", 1, "prompt", "вопрос"),
		telEvent("api_error", "s", "p1", 2, "error", "overloaded", "status_code", "529", "attempt", "1"),
		telEvent("api_request", "s", "p1", 3, "model", "claude-test"),
		telEvent("assistant_response", "s", "p1", 4, "response", "ответ"),
		telEvent("user_prompt", "s", "p2", 5, "prompt", "вопрос 2"),
		telEvent("api_error", "s", "p2", 6, "error", "overloaded", "status_code", "529", "attempt", "10"),
	))
	recs := tb.chain()
	if len(recs) != 4 {
		t.Fatalf("%d receipts, want 4", len(recs))
	}
	ok, failed := recs[1].Response, recs[3].Response
	if !ok.Complete || ok.Error != "" || ok.Status != http.StatusOK || ok.Seen == nil || ok.Seen.Errors != 1 || ok.Seen.Calls != 1 {
		t.Errorf("a question answered after a retried error: %+v seen %+v", ok, ok.Seen)
	}
	if failed.Complete || failed.Error != "overloaded" || failed.Status != 529 || failed.Seen == nil || failed.Seen.Errors != 1 {
		t.Errorf("a question whose last call failed: %+v seen %+v", failed, failed.Seen)
	}
}

// Ответ вопроса в памяти шлюза — не больше MaxText, сколько бы событий
// ответа ни пришло.
func TestTelemetryAnswerHeldWithinMaxText(t *testing.T) {
	tb := newTelBench(t)
	long := strings.Repeat("я", 100<<10)
	tb.logs(telBatchOf(
		telEvent("user_prompt", "s", "p1", 1, "prompt", "вопрос"),
		telEvent("assistant_response", "s", "p1", 2, "response", long),
		telEvent("assistant_response", "s", "p1", 3, "response", long),
	))
	tb.g.tel.mu.Lock()
	var held int
	for _, turn := range tb.g.tel.turns {
		held += turn.answerBytes
	}
	tb.g.tel.mu.Unlock()
	if held > tb.g.cfg.MaxText {
		t.Fatalf("%d bytes of answers held, over MaxText %d", held, tb.g.cfg.MaxText)
	}
}

// Хэш текста — только когда в нём ничего не скрыто: рядом с текстом, где ИИН
// заменён на [iin], хэш подлинника позволял подобрать ИИН перебором (P-972).
// Так — у вопроса и ответа телеметрии и у текста из браузера.
func TestHashOnlyOfPlainText(t *testing.T) {
	hexOf := func(s string) string {
		h := sha256.Sum256([]byte(s))
		return hex.EncodeToString(h[:])
	}
	tb := newTelBench(t)
	tb.logs(telBatchOf(
		telEvent("user_prompt", "s", "p1", 1, "prompt", "проверь клиента, ИИН 900101300017"),
		telEvent("assistant_response", "s", "p1", 2, "response", "клиент с ИИН 900101300017 найден"),
		telEvent("user_prompt", "s", "p2", 3, "prompt", "а теперь без личного"),
		telEvent("assistant_response", "s", "p2", 4, "response", "хорошо"),
	))
	srv := httptest.NewServer(http.HandlerFunc(tb.g.Browser))
	t.Cleanup(srv.Close)
	for _, text := range []string{"ИИН 900101300017, кто это?", "просто вопрос"} {
		raw, _ := json.Marshal(map[string]any{"site": "chatgpt.com", "text": text})
		req, _ := http.NewRequest(http.MethodPost, srv.URL+BrowserSent, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("x-es-token", tb.aigerim)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("browser: %d", resp.StatusCode)
		}
	}
	recs := tb.chain()
	if len(recs) != 8 {
		t.Fatalf("%d receipts, want 8", len(recs))
	}
	// Квитанции по номеру запроса: вопрос телеметрии остаётся открытым до
	// Wait, и его ответ ложится последним.
	var lines []string
	prompt := map[string]string{}
	got := map[string]string{} // текст вопроса или «ответ на» вопрос → хэш
	for _, r := range recs {
		line, _ := json.Marshal(r.Request)
		if r.Step == StepResponse {
			line, _ = json.Marshal(r.Response)
			got["ответ на "+prompt[r.Response.Req]] = r.Response.SHA256
		} else {
			prompt[r.Request.Req] = r.Request.Route + " " + r.Request.Prompt
			got[r.Request.Route+" "+r.Request.Prompt] = r.Request.SHA256
		}
		lines = append(lines, string(line))
	}
	for k, want := range map[string]string{
		TelemetryRoute + " проверь клиента, ИИН [iin]":               "",
		"ответ на " + TelemetryRoute + " проверь клиента, ИИН [iin]": "",
		TelemetryRoute + " а теперь без личного":                     hexOf("а теперь без личного"),
		"ответ на " + TelemetryRoute + " а теперь без личного":       hexOf("хорошо"),
		BrowserRoute + " ИИН [iin], кто это?":                        "",
		BrowserRoute + " просто вопрос":                              hexOf("просто вопрос"),
	} {
		if h, ok := got[k]; !ok || h != want {
			t.Errorf("%s: sha256 %q (a receipt: %v), want %q", k, h, ok, want)
		}
	}
	for i, l := range lines {
		if strings.Contains(l, "900101300017") {
			t.Errorf("receipt %d keeps the IIN: %s", i+1, l)
		}
	}
}

// Квитанция вопроса не легла — телеметрия отвечает 503, а не 200: экспортёр
// пришлёт пачку снова, и вопрос записывается, когда диск снова пишет (P-932).
func TestTelemetryUnwrittenQuestionIsRepeated(t *testing.T) {
	tb := newTelBench(t)
	batch := telBatchOf(telEvent("user_prompt", "s", "p1", 1, "prompt", "вопрос"), telEvent("assistant_response", "s", "p1", 2, "response", "ответ"))
	tok := map[string]string{"x-es-token": tb.aigerim}
	appendHead = func(path, head string, key ed25519.PrivateKey, name string, d gateway.Draft) (gateway.Appended, error) {
		return gateway.Appended{}, errors.New("no space left on device")
	}
	code, raw := tb.send(http.MethodPost, TelemetryLogs, "application/json", batch, tok)
	appendHead = gateway.AppendHead
	if code != http.StatusServiceUnavailable {
		t.Fatalf("a batch whose question was not recorded: %d %s", code, raw)
	}
	tb.logs(batch)
	recs := tb.chain()
	if len(recs) != 2 || recs[0].Request.Prompt != "вопрос" || recs[1].Response.Answer != "ответ" {
		t.Fatalf("%d receipts after the batch came again", len(recs))
	}
}

// Ответ модели в 8 МиБ — в памяти шлюза до закрытия вопроса только то, что
// ляжет в квитанцию: начало строки держало бы всю строку (P-929).
func TestTelemetryKeepsOnlyWhatIsRecorded(t *testing.T) {
	tb := newTelBench(t)
	big := strings.Repeat("a", 8<<20)
	heap := func() uint64 {
		runtime.GC()
		runtime.GC() // и то, что ждало в sync.Pool
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	before := heap()
	for i := 0; i < 6; i++ {
		s, p := fmt.Sprintf("s%d", i), fmt.Sprintf("p%d", i)
		tb.logs(telBatchOf(telEvent("user_prompt", s, p, 1, "prompt", "вопрос"),
			telEvent("assistant_response", s, p, 2, "response", big),
			telEvent("tool_result", s, p, 3, "tool_name", "Bash", "tool_parameters", big),
			telEvent("api_error", s, p, 4, "error", big)))
	}
	// Строка в 8 МиБ хоть одна на вопрос — 48 МиБ; без копий их три (144).
	after := heap()
	if after > before && after-before > 40<<20 {
		t.Fatalf("six open questions hold %d MiB: each keeps its 8 MiB strings", (after-before)>>20)
	}
	// Начало аргументов — тоже копия: вызовов в вопросе до двухсот, и каждый
	// держал бы свои 256 КиБ строки.
	args := strings.Repeat("b", 300<<10)
	before = heap()
	for n := range 3 {
		evs := []string{telEvent("user_prompt", "many", "pm", 1, "prompt", "вопрос")}
		for i := range 60 {
			evs = append(evs, telEvent("tool_result", "many", "pm", 2+n*60+i, "tool_name", "Bash", "tool_parameters", args))
		}
		tb.logs(telBatchOf(evs...))
	}
	if after := heap(); after > before && after-before > 20<<20 {
		t.Fatalf("a question with 180 calls holds %d MiB", (after-before)>>20)
	}
}

// Два сеанса вперемешку и не по порядку в одной пачке: события каждого
// сеанса — по номеру, и ни одно не отброшено как повтор.
func TestTelemetryInterleavedSessions(t *testing.T) {
	recs, err := parseOTLPLogs(telBatchOf(
		telEvent("api_request", "A", "pa", 3, "model", "m"),
		telEvent("user_prompt", "B", "pb", 1, "prompt", "b"),
		telEvent("user_prompt", "A", "pa", 1, "prompt", "a"),
		telEvent("api_request", "B", "pb", 2, "model", "m"),
		telEvent("assistant_response", "A", "pa", 2, "response", "ra"),
	))
	if err != nil {
		t.Fatal(err)
	}
	last := map[string]int64{}
	for _, r := range recs {
		if r.seq < last[r.session] {
			t.Fatalf("session %s: event %d after %d", r.session, r.seq, last[r.session])
		}
		last[r.session] = r.seq
	}
}
