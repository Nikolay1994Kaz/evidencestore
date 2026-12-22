package llmgate

// Наблюдение по телеметрии клиента (DECISIONS п. 119). В режиме наблюдения
// Claude Code и Codex ходят к модели сами, мимо шлюза: шлюз упал или
// недоступен — работа идёт, только без записи. Что спросил человек, что
// ответила модель и какие инструменты вызывались, клиент шлёт шлюзу
// событиями своего журнала OpenTelemetry (OTLP/HTTP в JSON): Claude Code — по
// управляемым настройкам (OTEL_LOG_USER_PROMPTS, OTEL_LOG_TOOL_DETAILS,
// OTEL_LOG_ASSISTANT_RESPONSES, OTEL_LOG_RAW_API_BODIES), Codex — по таблице
// [otel] своего config.toml (clientsetup). Отправитель — тот же личный токен,
// что и у запросов через шлюз (sender): экспортёр шлёт его заголовком.
//
// ОДИН ВОПРОС — ПАРА КВИТАНЦИЙ, как у запроса через шлюз, и страница
// руководителя читает их так же. «request» — когда пришёл вопрос
// (user_prompt), с его текстом. «response» — когда вопрос кончился: пришёл
// следующий вопрос того же сеанса, сеанс молчал telemetryIdle или шлюз
// останавливается (Wait): ответы модели, вызванные инструменты, модель,
// токены, число запросов к модели. В теле обеих — seen: запрос шёл мимо шлюза,
// и шлюз знает о нём со слов клиента. Квитанция не говорит «ушло»: оно ушло
// до того, как шлюз узнал.
//
// ЛИЧНОЕ. Текст вопроса, ответа и аргументы инструментов проверяются, как
// аргументы вызовов в ответе модели (Gateway.args): найденное заменяется видом
// в скобках. Тела запросов к модели (api_request_body, только у Claude Code)
// проверяются и не хранятся: найденное в них — в счёт seen.found. Так видно и
// то, что агент прочёл из файла и отправил модели. Отказать или увести к
// своей модели наблюдение не может.
//
// ЧЕГО НЕ ВИДНО. Codex тел запросов не шлёт: прочитанное им из файлов в
// проверку не попадает. Клиент без этих настроек (приложение Claude по
// подписке, сайты в браузере) не шлёт ничего. Событий, которые клиент не
// донёс, пока шлюз лежал, у шлюза нет, а открытый вопрос, на котором шлюз
// упал, остаётся без квитанции ответа.

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Пути приёма телеметрии. Журнал — TelemetryLogs; метрики и трассы шлюз
// принимает и не хранит: экспортёр, которому их некуда слать, повторяет
// запрос и пишет об ошибке человеку в терминал.
const (
	TelemetryPrefix  = "/otel/"
	TelemetryLogs    = "/otel/v1/logs"
	telemetryMetrics = "/otel/v1/metrics"
	telemetryTraces  = "/otel/v1/traces"
)

// TelemetryRoute — маршрут шлюза в квитанциях наблюдения: запрос шёл мимо
// маршрутов, и этим именем маршрута быть не может (CheckRoutes).
const TelemetryRoute = "/otel"

const (
	// maxTelemetryBody — предел пачки событий: у Claude Code с телами
	// запросов событие до 60 КиБ, а в пачке их до 512.
	maxTelemetryBody = 32 << 20
	// telemetryIdle — столько молчания сеанса, и вопрос считается кончившимся.
	telemetryIdle = 2 * time.Minute
	// telemetrySweep — как часто шлюз ищет такие вопросы.
	telemetrySweep = 30 * time.Second
	// maxTurns — открытых вопросов не больше: сверх — первым закрывается
	// давнее всех молчащий.
	maxTurns = 10000
	// maxTurnTools — вызовов инструментов в квитанции одного вопроса не
	// больше (аргументы — ещё и не больше maxToolArgsTotal вместе).
	maxTurnTools = 200
	// maxSeenText — предел строки события, которую шлюз проверяет: тело
	// запроса у Claude Code и так обрезано до 60 КиБ.
	maxSeenText = 256 << 10
)

// SeenNote — квитанция о запросе, который шёл мимо шлюза: шлюз знает о нём
// по телеметрии клиента (telemetry.go).
type SeenNote struct {
	// By — чем шлюз видел: telemetry.
	By string `json:"by"`
	// Client — клиент: claude-code, codex; Version — его версия, со слов
	// клиента.
	Client  string `json:"client"`
	Version string `json:"version,omitempty"`
	// At — когда клиент записал событие, по его часам: у квитанции — время
	// шлюза, а события приходят пачками, через секунды.
	At time.Time `json:"at,omitzero"`
	// Found — что нашла проверка личного в тексте, который клиент отправил
	// модели: у квитанции запроса — в вопросе, у квитанции ответа — во всём
	// вопросе (теле запросов, аргументах инструментов, ответах). Число — у
	// вида наибольшее из одного текста: тело каждого следующего запроса несёт
	// весь разговор, и сумма росла бы с каждым шагом агента.
	Found []FindCount `json:"found,omitempty"`
	// Calls — сколько запросов к модели клиент сделал за вопрос (только в
	// квитанции ответа).
	Calls int `json:"calls,omitempty"`
}

// seenBy — значение SeenNote.By.
const seenBy = "telemetry"

// telemetry — открытые вопросы сеансов, о которых шлюз знает по телеметрии.
type telemetry struct {
	mu    sync.Mutex
	turns map[string]*telTurn
	// once — фоновая проверка молчащих сеансов запускается с первой пачкой;
	// stop останавливает её (Wait).
	once     sync.Once
	stop     chan struct{}
	stopOnce sync.Once
}

// telTurn — вопрос человека, от квитанции запроса до квитанции ответа.
type telTurn struct {
	key, req, user, client, version string
	session, promptID, model        string
	api                             API
	seq                             int64 // наибольший номер события сеанса, что взят
	start, last                     time.Time
	answers                         []string
	answerBytes                     int
	tools                           []toolCallOut
	toolRoom                        int
	in, out                         int64
	calls, errs, status             int
	errText                         string
	found                           map[string]int
}

// telRecord — событие журнала клиента.
type telRecord struct {
	client, version string
	event           string // без приставки claude_code. или codex.
	session         string
	promptID        string
	seq             int64
	order           int
	at              time.Time
	attrs           map[string]string
}

// Telemetry — приём журнала клиента (TelemetryLogs и соседи). Отправитель —
// как у запросов к модели; отказ — 403 с причиной, событий шлюз не пишет.
func (g *Gateway) Telemetry(w http.ResponseWriter, r *http.Request) {
	g.inflight.Add(1)
	defer g.inflight.Done()
	dropNamedInConnection(r.Header)
	switch r.URL.Path {
	case TelemetryLogs, telemetryMetrics, telemetryTraces:
	default:
		refuse(w, http.StatusNotFound, "not_found_error", "this gateway takes the clients' telemetry at "+TelemetryLogs)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		refuse(w, http.StatusMethodNotAllowed, "invalid_request_error", "use POST")
		return
	}
	who, ok := g.sender(w, r)
	if !ok {
		return
	}
	now := g.cfg.Now()
	g.tel.start(g)
	if r.URL.Path != TelemetryLogs {
		// Метрики и трассы не хранятся; тело читается до конца, чтобы
		// соединение пошло дальше.
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, maxTelemetryBody))
		g.closeIdle(now)
		otlpOK(w)
		return
	}
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		refuse(w, http.StatusUnsupportedMediaType, "invalid_request_error",
			"this gateway takes OTLP logs as JSON: OTEL_EXPORTER_OTLP_PROTOCOL=http/json for Claude Code, protocol = \"json\" for Codex")
		return
	}
	body, err := g.telemetryBody(w, r)
	if err != nil {
		g.log.Warn("the client's telemetry was not taken", "user", who.name, "remote", r.RemoteAddr, "why", err.Error())
		refuse(w, http.StatusBadRequest, "invalid_request_error", err.Error())
		return
	}
	recs, err := parseOTLPLogs(body)
	if err != nil {
		g.log.Warn("the client's telemetry is not OTLP logs in JSON", "user", who.name, "remote", r.RemoteAddr, "why", err.Error())
		refuse(w, http.StatusBadRequest, "invalid_request_error", "the body is not OTLP logs in JSON: "+err.Error())
		return
	}
	g.closeIdle(now)
	g.observeRecords(who, recs, now)
	otlpOK(w)
}

// telemetryBody — тело пачки, раскрытое, если сжато gzip; не больше
// maxTelemetryBody.
func (g *Gateway) telemetryBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	rc := http.NewResponseController(w)
	if rc.SetReadDeadline(time.Now().Add(g.cfg.BodyTimeout)) == nil {
		defer rc.SetReadDeadline(time.Time{})
	}
	var in io.Reader = http.MaxBytesReader(w, r.Body, maxTelemetryBody)
	switch enc := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding"))); enc {
	case "", "identity":
	case "gzip":
		zr, err := gzip.NewReader(in)
		if err != nil {
			return nil, fmt.Errorf("gzip: %w", err)
		}
		defer zr.Close()
		in = zr
	default:
		return nil, fmt.Errorf("content encoding %q: gzip or none", enc)
	}
	body, err := io.ReadAll(io.LimitReader(in, maxTelemetryBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxTelemetryBody {
		return nil, fmt.Errorf("a batch of telemetry is over %d MiB", maxTelemetryBody>>20)
	}
	return body, nil
}

// otlpOK — ответ OTLP/HTTP: принято всё.
func otlpOK(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("{}"))
}

// otlpValue — значение атрибута OTLP в JSON: числа int64 приходят строкой.
type otlpValue struct {
	String *string          `json:"stringValue"`
	Int    *json.RawMessage `json:"intValue"`
	Double *float64         `json:"doubleValue"`
	Bool   *bool            `json:"boolValue"`
}

func (v otlpValue) text() string {
	switch {
	case v.String != nil:
		return *v.String
	case v.Int != nil:
		return strings.Trim(string(*v.Int), `"`)
	case v.Double != nil:
		return strconv.FormatFloat(*v.Double, 'f', -1, 64)
	case v.Bool != nil:
		return strconv.FormatBool(*v.Bool)
	}
	return ""
}

type otlpKV struct {
	Key   string    `json:"key"`
	Value otlpValue `json:"value"`
}

type otlpLogs struct {
	ResourceLogs []struct {
		Resource struct {
			Attributes []otlpKV `json:"attributes"`
		} `json:"resource"`
		ScopeLogs []struct {
			LogRecords []struct {
				TimeUnixNano string    `json:"timeUnixNano"`
				EventName    string    `json:"eventName"`
				Body         otlpValue `json:"body"`
				Attributes   []otlpKV  `json:"attributes"`
			} `json:"logRecords"`
		} `json:"scopeLogs"`
	} `json:"resourceLogs"`
}

func attrMap(kv []otlpKV) map[string]string {
	m := make(map[string]string, len(kv))
	for _, a := range kv {
		s := a.Value.text()
		if len(s) > maxSeenText {
			s = clipUTF8(s, maxSeenText)
		}
		m[a.Key] = s
	}
	return m
}

// parseOTLPLogs — события пачки в порядке, в каком клиент их записал: по
// сеансу, номеру события (event.sequence у Claude Code) и порядку в пачке.
func parseOTLPLogs(body []byte) ([]telRecord, error) {
	var l otlpLogs
	if err := json.Unmarshal(body, &l); err != nil {
		return nil, err
	}
	var out []telRecord
	for _, rl := range l.ResourceLogs {
		res := attrMap(rl.Resource.Attributes)
		client, version := clientOf(res["service.name"]), clip(res["service.version"], 64)
		for _, sl := range rl.ScopeLogs {
			for _, lr := range sl.LogRecords {
				a := attrMap(lr.Attributes)
				ev := a["event.name"]
				if ev == "" {
					ev = lr.EventName
				}
				if ev == "" {
					ev = lr.Body.text()
				}
				ev = strings.TrimPrefix(strings.TrimPrefix(ev, "claude_code."), "codex.")
				rec := telRecord{client: client, version: version, event: ev, attrs: a, order: len(out)}
				rec.session = token(firstOf(a, "session.id", "conversation.id"))
				rec.promptID = token(a["prompt.id"])
				rec.seq, _ = strconv.ParseInt(a["event.sequence"], 10, 64)
				if t, err := time.Parse(time.RFC3339Nano, a["event.timestamp"]); err == nil {
					rec.at = t
				} else if ns, err := strconv.ParseInt(lr.TimeUnixNano, 10, 64); err == nil && ns > 0 {
					rec.at = time.Unix(0, ns)
				}
				out = append(out, rec)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.session != b.session {
			return a.order < b.order
		}
		if a.seq != b.seq {
			return a.seq < b.seq
		}
		return a.order < b.order
	})
	return out, nil
}

func firstOf(m map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := m[k]; v != "" {
			return v
		}
	}
	return ""
}

// clientOf — клиент по service.name: claude-code, codex или имя как есть
// (до 64 знаков имени).
func clientOf(service string) string {
	s := strings.ToLower(service)
	switch {
	case strings.HasPrefix(s, "claude"):
		return "claude-code"
	case strings.Contains(s, "codex"):
		return "codex"
	}
	return clip(token(service), 64)
}

func clip(s string, n int) string {
	if len(s) > n {
		return clipUTF8(s, n)
	}
	return s
}

// start запускает фоновую проверку молчащих сеансов (один раз).
func (t *telemetry) start(g *Gateway) {
	t.once.Do(func() {
		go func() {
			tick := time.NewTicker(telemetrySweep)
			defer tick.Stop()
			for {
				select {
				case <-t.stop:
					return
				case <-tick.C:
					g.closeIdle(g.cfg.Now())
				}
			}
		}()
	})
}

// closeIdle закрывает вопросы, сеанс которых молчит дольше telemetryIdle.
func (g *Gateway) closeIdle(now time.Time) {
	g.tel.mu.Lock()
	defer g.tel.mu.Unlock()
	for _, t := range g.tel.turns {
		if now.Sub(t.last) >= telemetryIdle {
			g.closeTurn(t, now)
		}
	}
}

// closeAll закрывает все открытые вопросы: шлюз останавливается.
func (g *Gateway) closeAll() {
	g.tel.stopOnce.Do(func() { close(g.tel.stop) })
	g.tel.mu.Lock()
	defer g.tel.mu.Unlock()
	now := g.cfg.Now()
	for _, t := range g.tel.turns {
		g.closeTurn(t, now)
	}
}

// observeRecords — события пачки одного отправителя.
func (g *Gateway) observeRecords(who person, recs []telRecord, now time.Time) {
	g.tel.mu.Lock()
	defer g.tel.mu.Unlock()
	for i := range recs {
		g.observe1(who, &recs[i], now)
	}
}

// observe1 — одно событие. Под g.tel.mu.
func (g *Gateway) observe1(who person, rec *telRecord, now time.Time) {
	switch rec.event {
	case "user_prompt", "api_request_body", "api_request", "api_error", "assistant_response", "agent_response", "tool_result", "sse_event", "conversation_starts":
	default:
		return
	}
	at := rec.at
	if at.IsZero() {
		at = now
	}
	key := who.name + "\x00" + rec.client + "\x00" + rec.session
	t := g.tel.turns[key]
	// Повтор: экспортёр шлёт пачку снова, если не дождался ответа шлюза. У
	// Claude Code события сеанса пронумерованы (event.sequence): номер не
	// больше уже взятого — событие уже в счёте. У Codex номеров нет, и повтор
	// пачки считается дважды.
	if t != nil && rec.seq > 0 && rec.seq <= t.seq {
		return
	}
	// Новый вопрос — у Claude Code свой prompt.id у каждого вопроса; у Codex
	// номера вопроса нет, и новый начинается с user_prompt.
	samePrompt := rec.promptID != "" && t != nil && rec.promptID == t.promptID
	newPrompt := rec.promptID != "" && t != nil && t.promptID != "" && rec.promptID != t.promptID
	if t != nil && ((rec.event == "user_prompt" && !samePrompt) || newPrompt) {
		g.closeTurn(t, now)
		t = nil
	}
	if rec.event == "conversation_starts" {
		// Codex называет модель в начале разговора, до вопроса.
		return
	}
	if t == nil {
		if len(g.tel.turns) >= maxTurns {
			g.closeOldest(now)
		}
		t = g.openTurn(who, rec, key, at, now)
		if t == nil {
			return
		}
	}
	t.last = now
	t.seq = max(t.seq, rec.seq)
	if t.client == "codex" && t.model == "" {
		t.model = clip(token(rec.attrs["model"]), 128)
	}
	switch rec.event {
	case "api_request_body":
		g.foundIn(t.found, rec.attrs["body"], true)
	case "api_request":
		t.calls++
		if m := clip(token(rec.attrs["model"]), 128); m != "" {
			t.model = m
		}
		if s, err := strconv.Atoi(rec.attrs["http.response.status_code"]); err == nil {
			t.status = s
			if s >= 400 {
				t.errs++
			}
		} else if rec.client == "claude-code" {
			t.status = http.StatusOK
		}
		t.in += num(rec.attrs["input_tokens"]) + num(rec.attrs["cache_read_tokens"]) + num(rec.attrs["cache_creation_tokens"])
		t.out += num(rec.attrs["output_tokens"])
	case "api_error":
		t.errs++
		if s, err := strconv.Atoi(firstOf(rec.attrs, "status_code", "http.response.status_code")); err == nil {
			t.status = s
		}
		t.errText = clip(g.args.redact(rec.attrs["error"]), 200)
	case "sse_event":
		if rec.attrs["event.kind"] == "response.completed" {
			t.in += num(rec.attrs["input_token_count"])
			t.out += num(rec.attrs["output_token_count"])
		}
	case "assistant_response", "agent_response":
		text := firstOf(rec.attrs, "response", "message", "text")
		if text != "" && t.answerBytes < g.cfg.MaxText {
			t.answers = append(t.answers, text)
			t.answerBytes += len(text)
		}
		g.foundIn(t.found, text, false)
	case "tool_result":
		name := clip(token(firstOf(rec.attrs, "tool_name", "tool.name")), 128)
		args := firstOf(rec.attrs, "tool_parameters", "tool_input", "arguments")
		g.foundIn(t.found, args, false)
		if name != "" && len(t.tools) < maxTurnTools {
			a, cut := g.args.redactClip(args, false, min(maxToolArgs, t.toolRoom), nil)
			t.toolRoom -= len(a)
			t.tools = append(t.tools, toolCallOut{Name: name, Args: a, ArgsCut: cut})
		}
	}
}

// num — число из атрибута; не число — 0.
func num(s string) int64 {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// foundIn добавляет в счёт найденное в тексте: у вида — наибольшее из одного
// текста. body — тело запроса к модели (JSON, у Claude Code обрезанный):
// целое проверяется как тело запроса через шлюз, обрезанное — как текст.
func (g *Gateway) foundIn(found map[string]int, text string, body bool) {
	if text == "" {
		return
	}
	var counts map[string]int
	ok := false
	if body {
		counts, ok = g.args.scanBody([]byte(text))
	}
	if !ok {
		counts = map[string]int{}
		g.args.count(counts, text, nil)
	}
	for k, n := range counts {
		if n > found[k] {
			found[k] = n
		}
	}
}

// findCounts — счёт по видам, по порядку видов.
func findCounts(m map[string]int) []FindCount {
	var out []FindCount
	for k, n := range m {
		if n > 0 {
			out = append(out, FindCount{Kind: k, N: n})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	return out
}

// openTurn — новый вопрос: квитанция запроса с его текстом. Не легла —
// вопроса нет (nil): квитанция ответа без запроса ничего бы не сказала.
func (g *Gateway) openTurn(who person, rec *telRecord, key string, at, now time.Time) *telTurn {
	t := &telTurn{
		key: key, req: newRequestID(), user: who.name, client: rec.client, version: rec.version,
		session: rec.session, promptID: rec.promptID, start: now, last: now,
		toolRoom: maxToolArgsTotal, found: map[string]int{},
	}
	t.api = APIOpenAI
	if rec.client == "claude-code" {
		t.api = APIAnthropic
	}
	prompt := ""
	if rec.event == "user_prompt" {
		prompt = rec.attrs["prompt"]
	}
	asked := map[string]int{}
	g.foundIn(asked, prompt, false)
	for k, n := range asked {
		t.found[k] = n
	}
	text, cut := g.args.redactClip(prompt, false, g.cfg.MaxText, nil)
	sum := sha256.Sum256([]byte(prompt))
	model := ""
	if rec.client == "codex" {
		model = clip(token(rec.attrs["model"]), 128)
		t.model = model
	}
	rb := requestBody{
		Req: t.req, TokenID: who.tokenID, Via: who.via, Email: who.email, Owner: who.owner,
		Route: TelemetryRoute, API: t.api, Model: model,
		Session: t.session, PromptID: t.promptID,
		Ticket: g.tickets.of(t.user, t.session, t.req, prompt, askedPerson, now),
		Prompt: text, PromptCut: cut,
		Bytes: int64(len(prompt)), SHA256: hex.EncodeToString(sum[:]),
		Seen: &SeenNote{By: seenBy, Client: t.client, Version: t.version, At: at, Found: findCounts(asked)},
	}
	if written, err := g.receipt(t.user, StepRequest, now, rb); err != nil || !written {
		if err == nil {
			err = errors.New("not written")
		}
		g.log.Error("the receipt of a question seen by telemetry was not written: the question is not recorded", "user", t.user, "client", t.client, "err", err)
		return nil
	}
	g.tel.turns[key] = t
	g.stats.forward(TelemetryRoute, "cloud")
	return t
}

// closeTurn — квитанция ответа вопроса, и вопрос закрыт. Под g.tel.mu.
func (g *Gateway) closeTurn(t *telTurn, now time.Time) {
	delete(g.tel.turns, t.key)
	answer := strings.Join(t.answers, "\n\n")
	text, cut := g.args.redactClip(answer, false, g.cfg.MaxText, nil)
	sum := sha256.Sum256([]byte(answer))
	var uses []string
	for _, c := range t.tools {
		uses = append(uses, c.Name)
	}
	status := t.status
	if status == 0 && t.calls > 0 {
		status = http.StatusOK
	}
	rb := responseBody{
		Req: t.req, Status: status, Error: t.errText,
		Answer: text, AnswerCut: cut, ToolUses: uses, ToolCalls: t.tools,
		Bytes: int64(len(answer)), SHA256: hex.EncodeToString(sum[:]),
		Millis:   t.last.Sub(t.start).Milliseconds(),
		Complete: t.errs == 0,
		Seen:     &SeenNote{By: seenBy, Client: t.client, Version: t.version, Found: findCounts(t.found), Calls: t.calls},
	}
	if t.in > 0 || t.out > 0 {
		rb.Usage = &usageOut{In: t.in, Out: t.out}
	}
	if rb.Error == "" && t.errs > 0 {
		rb.Error = "api_error"
	}
	ex := &exchange{g: g, req: t.req, user: t.user}
	g.outcome(ex, now, rb)
}

// closeOldest закрывает вопрос, который молчит дольше всех. Под g.tel.mu.
func (g *Gateway) closeOldest(now time.Time) {
	var old *telTurn
	for _, t := range g.tel.turns {
		if old == nil || t.last.Before(old.last) {
			old = t
		}
	}
	if old != nil {
		g.closeTurn(old, now)
	}
}
