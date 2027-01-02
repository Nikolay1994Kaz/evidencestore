package llmgate

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// Пути шлюза у маршрута Anthropic.
const (
	msgPath   = "/anthropic/v1/messages"
	countPath = "/anthropic/v1/messages/count_tokens"
)

// bench — шлюз между тестом и поддельным API модели. Все маршруты ведут к
// нему, каждый со своим путём базового адреса, как у настоящих API.
type bench struct {
	t        *testing.T
	g        *Gateway
	front    *httptest.Server
	up       *httptest.Server
	pub      ed25519.PublicKey
	receipts string
	hits     atomic.Int64
}

func newBench(t *testing.T, upstream http.HandlerFunc, opts ...func(*Config)) *bench {
	t.Helper()
	b := &bench{t: t}
	b.up = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.hits.Add(1)
		upstream(w, r)
	}))
	t.Cleanup(b.up.Close)
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "state", "gate.key")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	pub, err := gateway.GenerateKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	key, err := gateway.LoadKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	b.pub = pub
	b.receipts = filepath.Join(dir, "receipts", "gate.jsonl")
	if err := os.MkdirAll(filepath.Dir(b.receipts), 0o700); err != nil {
		t.Fatal(err)
	}
	at := func(path string) *url.URL {
		u, _ := url.Parse(b.up.URL + path)
		return u
	}
	cfg := Config{
		Routes: []Route{
			{Path: "/anthropic", API: APIAnthropic, Upstream: at("")},
			{Path: "/openai", API: APIOpenAI, Upstream: at("/v1")},
			{Path: "/chatgpt", API: APIOpenAI, Upstream: at("/backend-api/codex")},
		},
		UserHeader:   "x-es-user",
		ReceiptsPath: b.receipts, HeadPath: gateway.DefaultHead(keyPath, b.receipts, "gate-test"),
		Key: key, Gateway: "gate-test",
	}
	for _, o := range opts {
		o(&cfg)
	}
	b.g, err = New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	b.front = httptest.NewServer(b.g)
	t.Cleanup(b.front.Close)
	return b
}

// upHost — хост поддельного API, как его пишет квитанция.
func (b *bench) upHost() string {
	u, _ := url.Parse(b.up.URL)
	return u.Host
}

// post — запрос клиента через шлюз; ответ прочитан целиком.
func (b *bench) post(path, body string, hdr map[string]string) (*http.Response, []byte) {
	b.t.Helper()
	req, err := http.NewRequest(http.MethodPost, b.front.URL+path, strings.NewReader(body))
	if err != nil {
		b.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	got, _ := io.ReadAll(resp.Body)
	return resp, got
}

type rec struct {
	gateway.Receipt
	Request  requestBody
	Response responseBody
}

// wait останавливает шлюз. Не остановился — тест падает, а не висит.
func (b *bench) wait() {
	b.t.Helper()
	stopped := make(chan struct{})
	go func() { b.g.Wait(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(30 * time.Second):
		b.t.Fatal("the gateway does not stop")
	}
}

// chain ждёт, пока идущие запросы кончатся, и читает файл квитанций:
// каждая строка — квитанция шлюза с его подписью, цепочка без разрывов.
func (b *bench) chain() []rec {
	b.t.Helper()
	b.wait()
	data, err := os.ReadFile(b.receipts)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		b.t.Fatal(err)
	}
	tracker := gateway.NewReceiptTracker(gateway.OneKey(b.pub))
	var out []rec
	for i, line := range bytes.Split(bytes.TrimRight(data, "\n"), []byte("\n")) {
		v := tracker.Check(line, time.Now())
		want := "linked"
		if i == 0 {
			want = "genesis"
		}
		if v.Signature != "valid" || v.Link != want || v.Problem != "" {
			b.t.Fatalf("receipt %d: signature %q, link %q (want %q), problem %q\n%s", i+1, v.Signature, v.Link, want, v.Problem, line)
		}
		r, err := gateway.ParseReceipt(line)
		if err != nil {
			b.t.Fatalf("receipt %d: %v", i+1, err)
		}
		e := rec{Receipt: r}
		switch r.Step {
		case StepRequest:
			err = strictJSON(r.Body, &e.Request)
		case StepResponse:
			err = strictJSON(r.Body, &e.Response)
		default:
			b.t.Fatalf("receipt %d: step %q", i+1, r.Step)
		}
		if err != nil {
			b.t.Fatalf("receipt %d body: %v\n%s", i+1, err, r.Body)
		}
		out = append(out, e)
	}
	return out
}

func strictJSON(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// events — поток событий, как его пишет API: "event:", "data:", пустая строка.
func events(ev ...string) string {
	var sb strings.Builder
	for _, e := range ev {
		var t struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal([]byte(e), &t); err != nil {
			panic(err)
		}
		fmt.Fprintf(&sb, "event: %s\ndata: %s\n\n", t.Type, e)
	}
	return sb.String()
}

var answerStream = events(
	`{"type":"message_start","message":{"id":"msg_1","model":"claude-test","usage":{"input_tokens":25,"cache_read_input_tokens":100,"output_tokens":1}}}`,
	`{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}`,
	`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"секретные размышления"}}`,
	`{"type":"content_block_stop","index":0}`,
	`{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}`,
	`{"type":"ping"}`,
	`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Привет"}}`,
	`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":", мир"}}`,
	`{"type":"content_block_stop","index":1}`,
	`{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"toolu_1","name":"Bash","input":{}}}`,
	`{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"command\":\"rm -rf /tmp/x\"}"}}`,
	`{"type":"content_block_stop","index":2}`,
	`{"type":"message_delta","delta":{"stop_reason":"tool_use","stop_sequence":null},"usage":{"output_tokens":17}}`,
	`{"type":"message_stop"}`,
)

const askBody = `{"model":"claude-test","max_tokens":1024,"stream":true,"system":[{"type":"text","text":"x-billing-header","cache_control":{"type":"ephemeral"}}],` +
	`"messages":[{"role":"user","content":"первый вопрос"},{"role":"assistant","content":[{"type":"text","text":"первый ответ"}]},` +
	`{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_0","content":"СОДЕРЖИМОЕ-ФАЙЛА-С-ПАРОЛЕМ"},{"type":"text","text":"удали заказ 15"}]}]}`

var askHeaders = map[string]string{
	"x-es-user":                   "ivanov",
	"Authorization":               "Bearer sk-ant-oat01-secret",
	"Anthropic-Version":           "2023-06-01",
	"Anthropic-Beta":              "oauth-2025-04-20,context-management-2025-06-27",
	"X-Claude-Code-Session-Id":    "5f0c2a1e-1111-2222-3333-444455556666",
	"X-Claude-Code-Request-Class": "main",
	"X-Claude-Code-Prompt-Id":     "0b9e7c52-aaaa-bbbb-cccc-ddddeeeeffff",
	"X-Forwarded-For":             "10.1.2.3",
}

func TestStreamPassesThroughAndIsRecorded(t *testing.T) {
	var gotBody []byte
	var gotHeader http.Header
	var gotPath, gotQuery string
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		gotHeader, gotPath, gotQuery = r.Header.Clone(), r.URL.Path, r.URL.RawQuery
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Anthropic-Ratelimit-Unified-Status", "allowed")
		w.Header().Set("Request-Id", "req_abc")
		io.WriteString(w, answerStream)
	})
	resp, got := b.post(msgPath+"?beta=true", askBody, askHeaders)

	// Клиент получил ответ модели как есть.
	if resp.StatusCode != 200 || string(got) != answerStream {
		t.Fatalf("client got %d and %d bytes, want the upstream stream of %d bytes", resp.StatusCode, len(got), len(answerStream))
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Errorf("Content-Type %q", ct)
	}
	if resp.Header.Get("Anthropic-Ratelimit-Unified-Status") != "allowed" || resp.Header.Get("Request-Id") != "req_abc" {
		t.Errorf("response headers of the model API are lost: %v", resp.Header)
	}

	// Модель получила запрос клиента как есть, без имени отправителя.
	if string(gotBody) != askBody {
		t.Errorf("the body was changed on the way:\n%s", gotBody)
	}
	if gotPath != "/v1/messages" || gotQuery != "beta=true" {
		t.Errorf("upstream path %q, query %q", gotPath, gotQuery)
	}
	for k, want := range map[string]string{
		"Authorization": askHeaders["Authorization"], "Anthropic-Version": "2023-06-01", "Anthropic-Beta": askHeaders["Anthropic-Beta"],
		"X-Claude-Code-Session-Id": askHeaders["X-Claude-Code-Session-Id"], "Content-Type": "application/json",
	} {
		if gotHeader.Get(k) != want {
			t.Errorf("upstream header %s = %q, want %q", k, gotHeader.Get(k), want)
		}
	}
	for _, k := range []string{"X-Es-User", "Accept-Encoding", "X-Forwarded-For", "Forwarded"} {
		if v, ok := gotHeader[k]; ok {
			t.Errorf("upstream got %s: %q", k, v)
		}
	}

	recs := b.chain()
	if len(recs) != 2 || recs[0].Step != StepRequest || recs[1].Step != StepResponse {
		t.Fatalf("want a request and a response receipt, got %d", len(recs))
	}
	// Действие — сотрудник: пакет по субъекту «ivanov» откроет обе.
	for _, r := range recs {
		if r.Action != "ivanov" || r.Gateway != "gate-test" {
			t.Errorf("receipt %d: action %q, gateway %q", r.Seq, r.Action, r.Gateway)
		}
	}
	q, a := recs[0].Request, recs[1].Response
	wantQ := requestBody{
		Req: q.Req, Route: "/anthropic", API: APIAnthropic, Upstream: b.upHost(), Path: "/v1/messages", Model: "claude-test", Stream: true,
		Session: askHeaders["X-Claude-Code-Session-Id"], Class: "main", PromptID: askHeaders["X-Claude-Code-Prompt-Id"],
		Prompt: "удали заказ 15", ToolResults: &sizeCount{N: 1, Bytes: int64(len(`"СОДЕРЖИМОЕ-ФАЙЛА-С-ПАРОЛЕМ"`))},
		Messages: 3, Bytes: int64(len(askBody)), SHA256: sum([]byte(askBody)),
		Client: &ClientNote{Name: "Go-http-client", Version: "1.1"},
	}
	if !reflect.DeepEqual(q.ToolResults, wantQ.ToolResults) {
		t.Errorf("tool results in the request receipt: %+v, want %+v", q.ToolResults, wantQ.ToolResults)
	}
	q.ToolResults, wantQ.ToolResults = nil, nil
	if len(q.Req) != 16 || !reflect.DeepEqual(q, wantQ) {
		t.Errorf("request receipt:\n got %+v\nwant %+v", q, wantQ)
	}
	if a.Req != q.Req || a.Status != 200 || a.Answer != "Привет, мир" || a.Stop != "tool_use" ||
		fmt.Sprint(a.ToolUses) != "[Bash]" || !a.Complete || a.Unparsed || a.Error != "" ||
		a.Bytes != int64(len(answerStream)) || a.SHA256 != sum([]byte(answerStream)) {
		t.Errorf("response receipt: %+v", a)
	}
	if a.Usage == nil || *a.Usage != (usageOut{In: 25, Out: 17, CacheRead: 100}) {
		t.Errorf("usage: %+v", a.Usage)
	}
	// Вызов инструмента — с аргументами: руководитель видит команду (шаг
	// 2.1; до него в квитанцию шло одно имя).
	if got := callsOf(a.ToolCalls); got != `Bash {"command":"rm -rf /tmp/x"}` {
		t.Errorf("tool calls: %s", got)
	}

	// В файл квитанций не попало то, что ему не положено: токен входа,
	// содержимое результатов инструментов, размышления.
	file, _ := os.ReadFile(b.receipts)
	for _, secret := range []string{"sk-ant-oat01-secret", "СОДЕРЖИМОЕ-ФАЙЛА", "секретные размышления", "первый вопрос"} {
		if bytes.Contains(file, []byte(secret)) {
			t.Errorf("the receipts file holds %q", secret)
		}
	}
}

// Ответ идёт клиенту по событию, а не когда кончится: иначе клиент ждёт
// молча и обрывает поток.
func TestStreamIsNotBuffered(t *testing.T) {
	first := events(`{"type":"message_start","message":{"usage":{"input_tokens":1}}}`)
	rest := events(`{"type":"message_stop"}`)
	release := make(chan struct{})
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, first)
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
		io.WriteString(w, rest)
	})
	req, _ := http.NewRequest(http.MethodPost, b.front.URL+msgPath, strings.NewReader(`{"messages":[]}`))
	req.Header.Set("x-es-user", "ivanov")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got := make(chan error, 1)
	go func() {
		buf := make([]byte, len(first))
		_, err := io.ReadFull(resp.Body, buf)
		if err == nil && string(buf) != first {
			err = fmt.Errorf("got %q", buf)
		}
		got <- err
	}()
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the first event did not reach the client while the upstream was still answering: the gateway buffers the stream")
	}
	close(release)
	tail, _ := io.ReadAll(resp.Body)
	if string(tail) != rest {
		t.Fatalf("tail %q", tail)
	}
	if recs := b.chain(); len(recs) != 2 || !recs[1].Response.Complete {
		t.Fatalf("receipts: %+v", recs)
	}
}

// Квитанция запроса лежит на диске до того, как запрос ушёл наружу.
func TestRequestReceiptIsWrittenBeforeForwarding(t *testing.T) {
	var atUpstream []byte
	var b *bench
	b = newBench(t, func(w http.ResponseWriter, r *http.Request) {
		atUpstream, _ = os.ReadFile(b.receipts)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"content":[],"usage":{"input_tokens":1,"output_tokens":0}}`)
	})
	b.post(msgPath, askBody, askHeaders)
	lines := bytes.Split(bytes.TrimRight(atUpstream, "\n"), []byte("\n"))
	if len(lines) != 1 {
		t.Fatalf("when the request reached the model API the receipts file held %d lines, want the request receipt alone", len(lines))
	}
	r, err := gateway.ParseReceipt(lines[0])
	if err != nil || r.Step != StepRequest || r.Verify(b.pub) != nil {
		t.Fatalf("the line is not a signed request receipt: %v, step %q", err, r.Step)
	}
}

// Квитанция запроса не легла — запрос наружу не уходит.
func TestNoReceiptNoForwarding(t *testing.T) {
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) { t.Error("the request reached the model API") },
		func(c *Config) {
			// Файл квитанций — каталог: записать в него нельзя.
			c.ReceiptsPath = filepath.Join(filepath.Dir(c.ReceiptsPath), "dir")
			if err := os.Mkdir(c.ReceiptsPath, 0o700); err != nil {
				t.Fatal(err)
			}
		})
	resp, body := b.post(msgPath, askBody, askHeaders)
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), `"api_error"`) {
		t.Fatalf("got %d %s", resp.StatusCode, body)
	}
	if resp.Header.Get("X-Should-Retry") != "" {
		t.Errorf("a refusal for a failed journal must leave the retry to the client")
	}
	b.g.Wait()
	if b.hits.Load() != 0 {
		t.Fatal("forwarded without a receipt")
	}
}

// Голова цепочки не записалась (каталог ключа пропал или только для
// чтения): с записью до квитанции нет и строки (DECISIONS, п. 91), запрос не
// передан и отказан, в файле — ничего. Каталог вернулся — шлюз снова пишет,
// и цепочка начинается целой.
func TestHeadFailureRefusesBeforeTheReceipt(t *testing.T) {
	var headDir string
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn"}`)
	},
		func(c *Config) {
			headDir = filepath.Join(filepath.Dir(filepath.Dir(c.ReceiptsPath)), "head")
			if err := os.Mkdir(headDir, 0o700); err != nil {
				t.Fatal(err)
			}
			c.HeadPath = filepath.Join(headDir, "gate.head")
		})
	if err := os.RemoveAll(headDir); err != nil {
		t.Fatal(err)
	}
	resp, body := b.post(msgPath, askBody, askHeaders)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("got %d %s", resp.StatusCode, body)
	}
	if recs := b.chain(); len(recs) != 0 {
		t.Fatalf("%d receipts without the head, want none", len(recs))
	}
	if m := b.g.Metrics(); metricOf(m, "esgate_receipts_unwritten_total", "step", "request") != 1 || metricOf(m, "esgate_refused_total", "why", "receipt") != 1 {
		t.Errorf("metrics: %+v", m)
	}
	if b.hits.Load() != 0 {
		t.Fatal("forwarded")
	}
	if err := os.Mkdir(headDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if resp, body := b.post(msgPath, askBody, askHeaders); resp.StatusCode != http.StatusOK {
		t.Fatalf("with the head back: %d %s", resp.StatusCode, body)
	}
	if recs := b.chain(); len(recs) != 2 || recs[0].Step != StepRequest || recs[1].Step != StepResponse {
		t.Fatalf("with the head back: %d receipts", len(recs))
	}
}

// swapReceipts ставит на место файла квитанций каталог: ни одна квитанция не
// ляжет, пока back не вернёт файл.
func swapReceipts(t *testing.T, path string) (back func()) {
	t.Helper()
	if err := os.Rename(path, path+".away"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".away", path); err != nil {
			t.Fatal(err)
		}
	}
}

// Квитанция ответа не легла (диск полон или отказал): шлюз держит её и
// кладёт первой при следующей квитанции, а не теряет — иначе квитанция
// запроса остаётся одна (проверка ветки, второй заход 30.11).
func TestUnwrittenOutcomeIsWrittenBeforeTheNextReceipt(t *testing.T) {
	var b *bench
	var back func()
	b = newBench(t, func(w http.ResponseWriter, r *http.Request) {
		if body, _ := io.ReadAll(r.Body); strings.Contains(string(body), "первый") {
			back = swapReceipts(t, b.receipts) // квитанция запроса уже легла
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn"}`)
	})
	hdr := map[string]string{"x-es-user": "ivanov"}
	if resp, body := b.post(msgPath, `{"messages":[{"role":"user","content":"первый"}]}`, hdr); resp.StatusCode != http.StatusOK {
		t.Fatalf("first: %d %s", resp.StatusCode, body)
	}
	b.g.Wait() // исход первого не лёг: файла нет
	back()
	if resp, body := b.post(msgPath, `{"messages":[{"role":"user","content":"второй"}]}`, hdr); resp.StatusCode != http.StatusOK {
		t.Fatalf("second: %d %s", resp.StatusCode, body)
	}
	recs := b.chain()
	if len(recs) != 4 {
		t.Fatalf("%d receipts, want 4", len(recs))
	}
	first, second := recs[0].Request.Req, recs[2].Request.Req
	if recs[0].Request.Prompt != "первый" || recs[1].Step != StepResponse || recs[1].Response.Req != first || recs[1].Response.Status != http.StatusOK {
		t.Fatalf("the first request's outcome is not right after its request: %+v", recs[1].Response)
	}
	if recs[2].Request.Prompt != "второй" || recs[3].Response.Req != second {
		t.Fatalf("the second request: %+v, %+v", recs[2].Request, recs[3].Response)
	}
}

// Отказанный запрос: строка квитанции запроса легла, голова цепочки — нет, и
// исход not-forwarded тоже не лёг (диск, общий у головы и квитанций, полон).
// Исход ложится, как только файл снова принимает строки, — до квитанции
// следующего запроса (проверка ветки, второй заход 30.11).
func TestNotForwardedOutcomeWaitsForTheDisk(t *testing.T) {
	var b *bench
	var back func()
	var calls atomic.Int32
	var sabotage atomic.Bool
	b = newBench(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn"}`)
	}, func(c *Config) {
		// Второй зов часов — за исходом, после квитанции запроса.
		c.Now = func() time.Time {
			if sabotage.Load() && calls.Add(1) == 2 {
				back = swapReceipts(t, b.receipts)
			}
			return time.Now()
		}
	})
	// Квитанция запроса легла, а сброс на диск отказал.
	appendHead = func(path, head string, key ed25519.PrivateKey, name string, d gateway.Draft) (gateway.Appended, error) {
		a, err := gateway.AppendHead(path, head, key, name, d)
		if err == nil && sabotage.Load() && d.Step == StepRequest {
			err = errors.New("the receipt could not be flushed to disk (a test)")
		}
		return a, err
	}
	t.Cleanup(func() { appendHead = gateway.AppendHead })
	sabotage.Store(true)
	hdr := map[string]string{"x-es-user": "ivanov"}
	if resp, body := b.post(msgPath, `{"messages":[{"role":"user","content":"первый"}]}`, hdr); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("first: %d %s", resp.StatusCode, body)
	}
	sabotage.Store(false)
	// Показатели (шаг 3.3): квитанция запроса не сохранилась целиком, исход не
	// лёг и ждёт в памяти.
	if m := b.g.Metrics(); metricOf(m, "esgate_receipts_unwritten_total", "step", "request") != 1 || metricOf(m, "esgate_receipts_unwritten_total", "step", "response") != 1 ||
		metricOf(m, "esgate_response_receipts_owed") != 1 || metricOf(m, "esgate_refused_total", "why", "receipt") != 1 {
		t.Errorf("metrics while the outcome waits: %+v", m)
	}
	back()
	if resp, body := b.post(msgPath, `{"messages":[{"role":"user","content":"второй"}]}`, hdr); resp.StatusCode != http.StatusOK {
		t.Fatalf("second: %d %s", resp.StatusCode, body)
	}
	if n := metricOf(b.g.Metrics(), "esgate_response_receipts_owed"); n != 0 {
		t.Errorf("owed after the disk took it: %v", n)
	}
	recs := b.chain()
	if len(recs) != 4 {
		t.Fatalf("%d receipts, want 4", len(recs))
	}
	if out := recs[1].Response; recs[1].Step != StepResponse || out.Req != recs[0].Request.Req || out.Error != "not-forwarded" {
		t.Fatalf("the refused request's outcome: %+v", out)
	}
	if recs[2].Request.Prompt != "второй" || recs[3].Response.Status != http.StatusOK {
		t.Fatalf("the second request: %+v, %+v", recs[2].Request, recs[3].Response)
	}
	if b.hits.Load() != 1 {
		t.Fatalf("the model API got %d requests, want the second only", b.hits.Load())
	}
}

// Остановка ждёт и запрос, который ещё читает тело: его квитанции лягут до
// выхода. Счёт запросов начинался после тела и квитанции запроса, и Wait
// отпускал остановку раньше (проверка ветки, 30.11).
func TestWaitCoversARequestStillReadingItsBody(t *testing.T) {
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn"}`)
	})
	// Первое чтение тела — знак, что обработчик шлюза уже читает тело.
	reading := make(chan struct{})
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = &readSignal{ReadCloser: r.Body, ch: reading}
		b.g.ServeHTTP(w, r)
	}))
	defer front.Close()
	conn, err := net.Dial("tcp", front.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Заголовки и начало тела: обработчик встаёт в чтение тела.
	fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: x\r\nX-Es-User: ivanov\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		msgPath, len(askBody), askBody[:10])
	select {
	case <-reading:
	case <-time.After(5 * time.Second):
		t.Fatal("the gateway did not start reading the body")
	}
	waited := make(chan struct{})
	go func() { b.g.Wait(); close(waited) }()
	select {
	case <-waited:
		t.Fatal("Wait returned while a request was still reading its body")
	case <-time.After(200 * time.Millisecond):
	}
	io.WriteString(conn, askBody[10:])
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	select {
	case <-waited:
	case <-time.After(5 * time.Second):
		t.Fatal("Wait did not return after the request had finished")
	}
	if recs := b.chain(); len(recs) != 2 || recs[1].Response.Status != http.StatusOK {
		t.Fatalf("got %d receipts", len(recs))
	}
}

// readSignal закрывает ch при первом чтении тела.
type readSignal struct {
	io.ReadCloser
	once sync.Once
	ch   chan struct{}
}

func (r *readSignal) Read(p []byte) (int, error) {
	r.once.Do(func() { close(r.ch) })
	return r.ReadCloser.Read(p)
}

func TestRefusals(t *testing.T) {
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) { t.Error("the request reached the model API") },
		func(c *Config) { c.MaxBody = 64 })
	do := func(method, path, body string, hdr map[string]string) (*http.Response, string) {
		req, _ := http.NewRequest(method, b.front.URL+path, strings.NewReader(body))
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		got, _ := io.ReadAll(resp.Body)
		return resp, string(got)
	}
	user := map[string]string{"x-es-user": "ivanov"}
	for _, c := range []struct {
		name, method, path, body string
		hdr                      map[string]string
		status                   int
		typ                      string
	}{
		{"no sender", "POST", msgPath, `{}`, nil, 403, "permission_error"},
		{"sender with a space", "POST", msgPath, `{}`, map[string]string{"x-es-user": "ivan ov"}, 403, "permission_error"},
		{"sender too long", "POST", msgPath, `{}`, map[string]string{"x-es-user": strings.Repeat("a", 129)}, 403, "permission_error"},
		{"no sender to Codex", "POST", "/chatgpt/responses", `{}`, nil, 403, "permission_error"},
		{"a path without a route", "POST", "/v1/messages", `{}`, user, 404, "not_found_error"},
		{"an unknown route", "POST", "/gemini/v1/messages", `{}`, user, 404, "not_found_error"},
		{"the route alone", "POST", "/openai", `{}`, user, 404, "not_found_error"},
		{"another API path", "POST", "/anthropic/v1/files", `{}`, user, 404, "not_found_error"},
		{"path prefix", "POST", "/anthropic/v1/messages/batches", `{}`, user, 404, "not_found_error"},
		{"a path of the other format", "POST", "/openai/v1/messages", `{}`, user, 404, "not_found_error"},
		// /v1/chat/completions — путь Antigravity, у маршрута OpenAI он принят (P-440);
		// у Responses такого псевдонима нет.
		{"responses under /v1 twice", "POST", "/openai/v1/responses", `{}`, user, 404, "not_found_error"},
		{"a response by id", "GET", "/openai/responses/resp_1", ``, user, 404, "not_found_error"},
		{"wrong method", "PUT", msgPath, `{}`, user, 405, "invalid_request_error"},
		{"a model list by POST", "POST", "/openai/models", `{}`, user, 405, "invalid_request_error"},
		{"a model list with a body", "GET", "/openai/models", `{"x":1}`, user, 400, "invalid_request_error"},
		{"body too large", "POST", msgPath, `{"messages":[` + strings.Repeat(" ", 64) + `]}`, user, 413, "request_too_large"},
	} {
		resp, body := do(c.method, c.path, c.body, c.hdr)
		if resp.StatusCode != c.status || !strings.Contains(body, `"`+c.typ+`"`) || !strings.Contains(body, `"type":"error"`) {
			t.Errorf("%s: got %d %s, want %d %s", c.name, resp.StatusCode, body, c.status, c.typ)
		}
		if resp.Header.Get("X-Should-Retry") != "false" {
			t.Errorf("%s: the client is not told not to retry", c.name)
		}
	}
	// Проба связи клиента: отказ без тела.
	if resp, _ := do("HEAD", "/api/hello", ``, nil); resp.StatusCode != 404 {
		t.Errorf("HEAD /api/hello: %d", resp.StatusCode)
	}
	if recs := b.chain(); len(recs) != 0 {
		t.Errorf("refusals before forwarding wrote %d receipts", len(recs))
	}
}

func TestJSONAnswerAndTokenCount(t *testing.T) {
	const answer = `{"id":"msg_2","type":"message","role":"assistant","model":"claude-test","content":[{"type":"text","text":"раз"},{"type":"tool_use","id":"t","name":"Read","input":{"file_path":"/etc/passwd"}},{"type":"text","text":"два"}],"stop_reason":"end_turn","usage":{"input_tokens":3,"output_tokens":2,"cache_creation_input_tokens":7}}`
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/messages/count_tokens" {
			io.WriteString(w, `{"input_tokens":42}`)
			return
		}
		io.WriteString(w, answer)
	})
	if _, got := b.post(msgPath, `{"model":"claude-test","messages":[{"role":"user","content":"привет"}]}`, map[string]string{"x-es-user": "petrov"}); string(got) != answer {
		t.Fatalf("client got %s", got)
	}
	if _, got := b.post(countPath, `{"model":"claude-test","messages":[{"role":"user","content":"привет"}]}`, map[string]string{"x-es-user": "petrov"}); string(got) != `{"input_tokens":42}` {
		t.Fatalf("client got %s", got)
	}
	recs := b.chain()
	if len(recs) != 4 {
		t.Fatalf("want 4 receipts, got %d", len(recs))
	}
	if q := recs[0].Request; q.Prompt != "привет" || q.Stream || q.Messages != 1 || q.Session != "" || recs[0].Action != "petrov" {
		t.Errorf("request receipt: %+v, action %q", q, recs[0].Action)
	}
	if a := recs[1].Response; a.Answer != "раз\nдва" || fmt.Sprint(a.ToolUses) != "[Read]" || a.Stop != "end_turn" || !a.Complete ||
		a.Usage == nil || *a.Usage != (usageOut{In: 3, Out: 2, CacheWrite: 7}) || a.SHA256 != sum([]byte(answer)) {
		t.Errorf("response receipt: %+v %+v", a, a.Usage)
	}
	if q := recs[2].Request; q.Path != "/v1/messages/count_tokens" {
		t.Errorf("token count request: %+v", q)
	}
	// Число токенов в ответе — не расход: считает модель даром.
	if a := recs[3].Response; a.Usage == nil || *a.Usage != (usageOut{}) || !a.Complete || a.Answer != "" {
		t.Errorf("token count response: %+v %+v", a, a.Usage)
	}
}

// Ошибка модели идёт клиенту как есть: по её телу и заголовкам он решает,
// повторять ли запрос.
func TestUpstreamErrorIsForwardedUnchanged(t *testing.T) {
	const body = `{"type":"error","error":{"type":"rate_limit_error","message":"This request would exceed your plan's limit"},"request_id":"req_1"}`
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", "7")
		w.Header().Set("X-Should-Retry", "true")
		w.Header().Set("Anthropic-Ratelimit-Unified-Reset", "1764500000")
		w.WriteHeader(http.StatusTooManyRequests)
		io.WriteString(w, body)
	})
	resp, got := b.post(msgPath, askBody, askHeaders)
	if resp.StatusCode != 429 || string(got) != body || resp.Header.Get("Retry-After") != "7" ||
		resp.Header.Get("X-Should-Retry") != "true" || resp.Header.Get("Anthropic-Ratelimit-Unified-Reset") != "1764500000" {
		t.Fatalf("got %d %s %v", resp.StatusCode, got, resp.Header)
	}
	recs := b.chain()
	if len(recs) != 2 {
		t.Fatalf("receipts: %d", len(recs))
	}
	if a := recs[1].Response; a.Status != 429 || a.Error != "rate_limit_error" || !a.Complete || a.Answer != "" {
		t.Errorf("response receipt: %+v", a)
	}
}

func TestUpstreamUnreachable(t *testing.T) {
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {})
	b.up.Close()
	resp, body := b.post(msgPath, askBody, askHeaders)
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), `"api_error"`) {
		t.Fatalf("got %d %s", resp.StatusCode, body)
	}
	if strings.Contains(string(body), "127.0.0.1") {
		t.Errorf("the refusal names the upstream address: %s", body)
	}
	recs := b.chain()
	if len(recs) != 2 {
		t.Fatalf("receipts: %d", len(recs))
	}
	if a := recs[1].Response; a.Status != 0 || a.Error != "upstream-unreachable" || a.Complete || a.Req != recs[0].Request.Req {
		t.Errorf("response receipt: %+v", a)
	}
}

// Поток оборвался посреди ответа: квитанция ответа ложится всё равно и
// говорит, что ответ не дошёл до конца.
func TestBrokenStreamIsRecordedAsIncomplete(t *testing.T) {
	head := events(
		`{"type":"message_start","message":{"usage":{"input_tokens":5}}}`,
		`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"начало отв"}}`,
	)
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, head)
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler) // соединение рвётся без конца потока
	})
	req, _ := http.NewRequest(http.MethodPost, b.front.URL+msgPath, strings.NewReader(askBody))
	req.Header.Set("x-es-user", "ivanov")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err == nil {
		t.Errorf("the client read the broken stream to a clean end: %q", got)
	}
	recs := b.chain()
	if len(recs) != 2 {
		t.Fatalf("receipts: %d", len(recs))
	}
	if a := recs[1].Response; a.Status != 200 || a.Complete || a.Answer != "начало отв" || a.Usage == nil || a.Usage.In != 5 {
		t.Errorf("response receipt: %+v %+v", a, a.Usage)
	}
}

// Тело, которое шлюз не понял, уходит как есть: шлюз не решает за модель,
// что годится, а в квитанции остаются размер и хэш.
func TestUnparsedBodyIsForwarded(t *testing.T) {
	const raw = " это не JSON \n" // и пробелы по краям — тоже как есть
	var gotBody string
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		d, _ := io.ReadAll(r.Body)
		gotBody = string(d)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(400)
		io.WriteString(w, `{"type":"error","error":{"type":"invalid_request_error","message":"bad"}}`)
	})
	resp, _ := b.post(msgPath, raw, map[string]string{"x-es-user": "ivanov"})
	if resp.StatusCode != 400 || gotBody != raw {
		t.Fatalf("got %d, upstream body %q", resp.StatusCode, gotBody)
	}
	recs := b.chain()
	if q := recs[0].Request; !q.Unparsed || q.SHA256 != sum([]byte(raw)) || q.Bytes != int64(len(raw)) || q.Prompt != "" {
		t.Errorf("request receipt: %+v", q)
	}
	if a := recs[1].Response; a.Status != 400 || a.Error != "invalid_request_error" {
		t.Errorf("response receipt: %+v", a)
	}
}

// Длинный текст режется по границе знака, и квитанция остаётся квитанцией.
func TestLongTextIsCut(t *testing.T) {
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, events(
			`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ответ длиннее"}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":" предела"}}`,
			`{"type":"message_stop"}`))
	}, func(c *Config) { c.MaxText = 11 })
	b.post(msgPath, `{"messages":[{"role":"user","content":"вопрос длиннее предела"}]}`, map[string]string{"x-es-user": "ivanov"})
	recs := b.chain()
	// 11 байт — пять с половиной русских букв: половина не остаётся.
	if q := recs[0].Request; q.Prompt != "вопро" || !q.PromptCut {
		t.Errorf("request receipt: %q cut=%v", q.Prompt, q.PromptCut)
	}
	if a := recs[1].Response; a.Answer != "ответ " || !a.AnswerCut || !a.Complete {
		t.Errorf("response receipt: %q cut=%v", a.Answer, a.AnswerCut)
	}
}

// Сжатый ответ (шлюз его не просил) идёт клиенту как есть, в квитанции —
// размер и хэш.
func TestCompressedAnswerIsHashedOnly(t *testing.T) {
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	io.WriteString(zw, answerStream)
	zw.Close()
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Content-Encoding", "gzip")
		w.Write(zipped.Bytes())
	})
	req, _ := http.NewRequest(http.MethodPost, b.front.URL+msgPath, strings.NewReader(askBody))
	req.Header.Set("x-es-user", "ivanov")
	req.Header.Set("Accept-Encoding", "gzip") // клиент читает сжатое сам
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !bytes.Equal(got, zipped.Bytes()) || resp.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("the compressed answer was changed on the way")
	}
	recs := b.chain()
	if a := recs[1].Response; !a.Unparsed || a.Answer != "" || a.SHA256 != sum(zipped.Bytes()) || !a.Complete {
		t.Errorf("response receipt: %+v", a)
	}
}

// Что клиент пишет в свои заголовки, в квитанцию как попало не идёт.
func TestClientHeadersAreNotTrusted(t *testing.T) {
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{}`)
	})
	b.post(msgPath, `{"messages":[]}`, map[string]string{
		"x-es-user":                   "ivanov",
		"X-Claude-Code-Session-Id":    "сеанс с пробелами",
		"X-Claude-Code-Request-Class": `main","user":"admin`,
		"X-Claude-Code-Agent-Id":      strings.Repeat("a", 200),
	})
	recs := b.chain()
	if recs[0].Action != "ivanov" || recs[1].Action != "ivanov" {
		t.Errorf("action %q", recs[0].Action)
	}
	if q := recs[0].Request; q.Session != "" || q.Class != "" || q.AgentID != "" {
		t.Errorf("request receipt: %+v", q)
	}
}

// Запросы идут разом — цепочка квитанций одна и без разрывов, у каждого
// запроса своя пара.
func TestParallelRequestsKeepOneChain(t *testing.T) {
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, answerStream)
	})
	const workers, each = 8, 5
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range each {
				resp, got := b.post(msgPath, askBody, map[string]string{"x-es-user": fmt.Sprintf("user%d", i)})
				if resp.StatusCode != 200 || string(got) != answerStream {
					t.Errorf("user%d: %d, %d bytes", i, resp.StatusCode, len(got))
				}
			}
		}()
	}
	wg.Wait()
	recs := b.chain() // подпись и сцепку каждой строки проверяет chain
	if len(recs) != 2*workers*each {
		t.Fatalf("want %d receipts, got %d", 2*workers*each, len(recs))
	}
	asked, answered := map[string]string{}, map[string]bool{}
	for _, r := range recs {
		switch r.Step {
		case StepRequest:
			asked[r.Request.Req] = r.Action
		case StepResponse:
			if asked[r.Response.Req] != r.Action || answered[r.Response.Req] {
				t.Errorf("response %s of %s: no request before it, or a second response", r.Response.Req, r.Action)
			}
			answered[r.Response.Req] = true
		}
	}
	if len(asked) != workers*each || len(answered) != workers*each {
		t.Errorf("%d requests, %d responses", len(asked), len(answered))
	}
}

// Базовый адрес API с путём (переводчик вроде LiteLLM, свой сервер модели):
// путь запроса ставится после него; косая черта в конце адреса не удваивается.
func TestUpstreamPathPrefix(t *testing.T) {
	var gotPath string
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{}`)
	}, func(c *Config) {
		u := *c.Routes[0].Upstream
		u.Path = "/proxy/anthropic/"
		c.Routes[0].Upstream = &u
	})
	resp, body := b.post(msgPath, `{}`, map[string]string{"x-es-user": "ivanov"})
	if gotPath != "/proxy/anthropic/v1/messages" {
		t.Errorf("upstream path %q (the client got %d %s)", gotPath, resp.StatusCode, body)
	}
}

func TestNewRefusesBadSettings(t *testing.T) {
	dir := t.TempDir()
	if _, err := gateway.GenerateKey(filepath.Join(dir, "k")); err != nil {
		t.Fatal(err)
	}
	key, _ := gateway.LoadKey(filepath.Join(dir, "k"))
	good := func() Config {
		return Config{Routes: DefaultRoutes(), UserHeader: "x-es-user", ReceiptsPath: filepath.Join(dir, "r.jsonl"), Key: key, Gateway: "g"}
	}
	upstream := func(s string) func(*Config) {
		return func(c *Config) { c.Routes[1].Upstream, _ = url.Parse(s) }
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, err := New(good(), log); err != nil {
		t.Fatalf("good settings: %v", err)
	}
	// Только приём журнала клиентов (esme): маршрутов нет, и это не ошибка.
	alone := good()
	alone.Routes, alone.ObserveOnly = nil, true
	if _, err := New(alone, log); err != nil {
		t.Errorf("no routes, only the clients' journal: %v", err)
	}
	for name, spoil := range map[string]func(*Config){
		"no routes":                      func(c *Config) { c.Routes = nil },
		"a bad route beside the journal": func(c *Config) { c.Routes[0].Path, c.ObserveOnly = "anthropic", true },
		"route without a slash":          func(c *Config) { c.Routes[0].Path = "anthropic" },
		"route of two segments":          func(c *Config) { c.Routes[0].Path = "/a/b" },
		"route in capitals":              func(c *Config) { c.Routes[0].Path = "/OpenAI" },
		"route of a slash":               func(c *Config) { c.Routes[0].Path = "/" },
		"route of dots":                  func(c *Config) { c.Routes[0].Path = "/.." },
		"route named twice":              func(c *Config) { c.Routes[2].Path = c.Routes[1].Path },
		"unknown api":                    func(c *Config) { c.Routes[0].API = "gemini" },
		"no upstream":                    func(c *Config) { c.Routes[0].Upstream = nil },
		"upstream scheme":                upstream("ftp://api.example.com"),
		"upstream query":                 upstream("https://api.example.com/?key=1"),
		"upstream empty query":           upstream("https://api.example.com/v1?"),
		"upstream fragment":              upstream("https://api.example.com/v1#x"),
		"upstream credentials":           upstream("https://u:p@api.example.com"),
		"upstream without host":          upstream("https:///v1"),
		"upstream relative path":         func(c *Config) { u, _ := url.Parse("https://api.example.com"); c.Routes[0].Upstream = u.JoinPath("v1") },
		"header with a space":            func(c *Config) { c.UserHeader = "x es user" },
		"header authorization":           func(c *Config) { c.UserHeader = "Authorization" },
		"header x-api-key":               func(c *Config) { c.UserHeader = "x-api-key" },
		"header anthropic-beta":          func(c *Config) { c.UserHeader = "anthropic-beta" },
		"header of claude code":          func(c *Config) { c.UserHeader = "x-claude-code-session-id" },
		"header of the account":          func(c *Config) { c.UserHeader = "ChatGPT-Account-Id" },
		"header openai-beta":             func(c *Config) { c.UserHeader = "openai-beta" },
		"header of codex":                func(c *Config) { c.UserHeader = "session_id" },
		"header of codex 0.172":          func(c *Config) { c.UserHeader = "Session-Id" },
		"header originator":              func(c *Config) { c.UserHeader = "originator" },
		"no receipts":                    func(c *Config) { c.ReceiptsPath = "" },
		"no key":                         func(c *Config) { c.Key = nil },
		"gateway name":                   func(c *Config) { c.Gateway = "шлюз" },
		"max text over a record":         func(c *Config) { c.MaxText = maxMaxText + 1 },
		"negative max text":              func(c *Config) { c.MaxText = -1 },
		"negative max body":              func(c *Config) { c.MaxBody = -1 },
	} {
		c := good()
		spoil(&c)
		if _, err := New(c, log); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Квитанция с текстами предельной длины влезает в запись хранилища при любом
// содержимом: управляющие знаки JSON пишет шестью байтами каждый.
func TestLargestReceiptFitsARecord(t *testing.T) {
	worst := strings.Repeat("\x01", maxMaxText)
	for _, body := range []any{
		requestBody{Req: strings.Repeat("f", 16), API: APIAnthropic, Upstream: strings.Repeat("h", 260), Path: "/v1/messages/count_tokens",
			Model: strings.Repeat("m", 256), Session: strings.Repeat("s", 128),
			Class: strings.Repeat("c", 128), PromptID: strings.Repeat("p", 128), AgentID: strings.Repeat("a", 128),
			Owner: strings.Repeat("o", 128), Client: &ClientNote{Name: strings.Repeat("n", maxClientName), Version: strings.Repeat("9", maxClientVersion)},
			Ticket: &TicketNote{ID: strings.Repeat("Ж", maxTicketPrefix) + "-" + strings.Repeat("9", 9), By: ticketBySession, Req: strings.Repeat("f", 16)},
			Prompt: worst, PromptCut: true, ToolResults: &sizeCount{N: 1 << 30, Bytes: 1 << 40, Actions: slicesRepeat(strings.Repeat("9", gateway.ActionIDLen), maxActions)}, Messages: 1 << 30,
			Encoding: strings.Repeat("e", 128), Bytes: 1 << 40, SHA256: strings.Repeat("0", 64)},
		responseBody{Req: strings.Repeat("f", 16), Status: 599, Error: strings.Repeat("e", 64),
			Answer: worst, AnswerCut: true, ToolUses: slicesRepeat(strings.Repeat("\x01", 128), maxTools), ToolCalls: worstCalls(), Stop: strings.Repeat("s", 64),
			Usage: &usageOut{1 << 50, 1 << 50, 1 << 50, 1 << 50, true, 1 << 50}, Spent: &SpentNote{Route: "/" + strings.Repeat("r", 64), Tokens: 1 << 60}, Bytes: 1 << 40, SHA256: strings.Repeat("0", 64), Millis: 1 << 40, Complete: true, Unparsed: true},
		worstTurn(worst),
	} {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		// Запас — на оболочку квитанции: имя шлюза, действие, подпись.
		if room := gateway.MaxReceiptLen - len(raw); room < 4096 {
			t.Errorf("%T: the largest body is %d bytes, %d short of a record", body, len(raw), room)
		}
	}
}

// callsOf — вызовы из ответа, прошедшего через шлюз: имя и аргументы. Решения
// и исхода у них нет — шлюз их не видел (п. 131), — и если они появились, это
// видно в строке.
func callsOf(calls []toolCallOut) string {
	var out []string
	for _, c := range calls {
		s := strings.TrimSpace(c.Name + " " + c.Args)
		if c.ArgsCut || c.Verdict != nil || c.OK != nil || c.Error != "" {
			s = fmt.Sprintf("%s (%+v)", s, c)
		}
		out = append(out, s)
	}
	return strings.Join(out, "; ")
}

// worstCalls — вызовы инструментов предельной длины: maxTools имён по 128
// байт и аргументы всех вместе — maxToolArgsTotal, из управляющих знаков.
func worstCalls() []toolCallOut {
	out := make([]toolCallOut, maxTools)
	room := maxToolArgsTotal
	for i := range out {
		n := min(maxToolArgs, room)
		room -= n
		out[i] = toolCallOut{Name: strings.Repeat("\x01", 128), Args: strings.Repeat("\x01", n), ArgsCut: true}
	}
	return out
}

// worstTurn — ответ на вопрос, о котором шлюз знает по телеметрии: вызовов
// maxTurnTools, у каждого — решение клиента, исход и вид ошибки предельной
// длины (clientWord), аргументы всех вместе — maxToolArgsTotal.
func worstTurn(answer string) responseBody {
	word, failed := strings.Repeat("w", 64), false
	calls := make([]toolCallOut, maxTurnTools)
	names := make([]string, maxTurnTools)
	room := maxToolArgsTotal
	for i := range calls {
		n := min(maxToolArgs, room)
		room -= n
		names[i] = strings.Repeat("n", 128)
		calls[i] = toolCallOut{Name: names[i], Args: strings.Repeat("\x01", n), ArgsCut: true, OK: &failed, Error: word,
			Verdict: &toolVerdict{Decision: "allowed", By: byReviewer, Keep: "session", Mode: word, Said: word + " " + word + " " + word}}
	}
	return responseBody{Req: strings.Repeat("f", 16), Status: 599, Error: strings.Repeat("e", 200), Answer: answer, AnswerCut: true,
		ToolUses: names, ToolCalls: calls, Usage: &usageOut{In: 1 << 50, Out: 1 << 50, CostMicros: 1 << 50}, Bytes: 1 << 40,
		SHA256: strings.Repeat("0", 64), Millis: 1 << 40,
		Seen: &SeenNote{By: seenBy, Client: word, Version: word, Calls: 1 << 30, Approval: word, Sandbox: word, ToolsMore: 1 << 30,
			Found: findCounts(map[string]int{"iin": 1 << 30, "secret": 1 << 30, "card": 1 << 30, "phone": 1 << 30})}}
}

func slicesRepeat(s string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = s
	}
	return out
}
