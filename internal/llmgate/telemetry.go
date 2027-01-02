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
// (user_prompt), с его текстом. «response» — когда вопрос кончился: модель
// ответила и инструментов больше не просит, а сеанс молчит telemetryTail (over);
// пришёл следующий вопрос того же сеанса; сеанс молчал telemetryIdle; шлюз
// останавливается (Wait). В ней — ответы модели, вызванные инструменты, модель,
// токены, число запросов к модели. Пока модель ждёт инструмента — а программа,
// может быть, ответа человека на «выполнить?» — вопрос не кончен, и сеансу
// позволено молчать telemetryAsk. Что пришло по вопросу уже после его
// квитанции ответа — новая пара с continues: продолжение. В теле обеих —
// seen: запрос шёл мимо шлюза, и шлюз знает о нём со слов клиента. Квитанция
// не говорит «ушло»: оно ушло до того, как шлюз узнал.
//
// ЛИЧНОЕ. Текст вопроса, ответа и аргументы инструментов проверяются, как
// аргументы вызовов в ответе модели (Gateway.args): найденное заменяется видом
// в скобках. Тела запросов к модели (api_request_body, только у Claude Code)
// проверяются и не хранятся: найденное в них — в счёт seen.found. Так видно и
// то, что агент прочёл из файла и отправил модели. Отказать или увести к
// своей модели наблюдение не может.
//
// КТО РАЗРЕШИЛ (п. 131). У каждого вызова инструмента — кто его пропустил:
// человек в окне программы, её настройки или скрипт (hook), и удался ли он
// (toolVerdict). Вызов, который не пропустили, у клиента результата не имеет —
// он в квитанции по событию решения (tool_decision), иначе запрещённое «rm -rf»
// из журнала пропадало бы вместе с запретом. У Codex — ещё и то, как он был
// настроен спрашивать в начале разговора (conversation_starts). Всё это — со
// слов клиента: шлюз решения не видел.
//
// ЧЕГО НЕ ВИДНО. Codex тел запросов не шлёт: прочитанное им из файлов в
// проверку не попадает. Клиент без этих настроек (приложение Claude по
// подписке, сайты в браузере) не шлёт ничего. Событий, которые клиент не
// донёс, пока шлюз лежал, у шлюза нет, а открытый вопрос, на котором шлюз
// упал, остаётся без квитанции ответа.

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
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
	// telemetryTail — столько молчания после последнего слова модели (over):
	// клиенты шлют события раз в пять секунд, и хвост вопроса уже дошёл.
	telemetryTail = 10 * time.Second
	// telemetryIdle — столько молчания сеанса, и вопрос считается кончившимся,
	// хотя последнего слова модели шлюз не видел.
	telemetryIdle = 2 * time.Minute
	// telemetryAsk — столько молчания у вопроса, где модель попросила
	// инструмент и ещё не получила ответа: программа спросила человека, можно
	// ли, или команда идёт долго. Два вызова, разрешённые через пять минут,
	// — тот же вопрос, а не чужая строка без начала.
	telemetryAsk = 30 * time.Minute
	// telemetrySweep — как часто шлюз ищет такие вопросы.
	telemetrySweep = 5 * time.Second
	// maxTurns — открытых вопросов не больше: сверх — первым закрывается
	// давнее всех молчащий.
	maxTurns = 10000
	// maxTurnTools — вызовов инструментов в квитанции одного вопроса не
	// больше (аргументы — ещё и не больше maxToolArgsTotal вместе); сверх —
	// счётом (SeenNote.ToolsMore), и номеров вызовов вопрос помнит не больше
	// maxTurnToolIDs.
	maxTurnTools   = 200
	maxTurnToolIDs = 10000
	// maxSeenText — предел строки события, которую шлюз проверяет: тело
	// запроса у Claude Code и так обрезано до 60 КиБ.
	maxSeenText = 256 << 10
	// maxTelemetryTokens — лексем JSON в пачке не больше. Разбор целиком
	// выделяет память на каждый объект и массив, и пачка в 32 МиБ из мелких
	// событий (или пустых объектов) — это миллионы объектов и сотни мегабайт
	// на одну пачку. У настоящей пачки в 512 событий — около 100 тысяч лексем:
	// строка, даже тело запроса, — одна лексема.
	maxTelemetryTokens = 1 << 19
	// maxTelemetryRecords — событий в пачке не больше: экспортёр шлёт до 512
	// (OTEL_BLRP_MAX_EXPORT_BATCH_SIZE по умолчанию), запас — вчетверо.
	maxTelemetryRecords = 2048
	// maxNewTurnsPerBatch — новых вопросов из одной пачки не больше: каждый —
	// квитанция с записью на диск под замком телеметрии, и пачка из тысяч
	// вопросов держала бы замок, а с ним телеметрию всех, минутами. Человек
	// за секунды между пачками столько не спросит.
	maxNewTurnsPerBatch = 64
	// maxTurnsPerPerson — открытых вопросов у человека не больше: сверх —
	// закрывается его же давний, а не чужой (maxTurns — на всех).
	maxTurnsPerPerson = 256
	// telemetryIdlePrompt — молчание сеанса, после которого кончается вопрос
	// клиента с номером вопроса (prompt.id, Claude Code). Его вопрос
	// кончается следующим вопросом сеанса, а молчание — только запасной
	// конец: сборка, тесты или ожидание подтверждения идут дольше
	// telemetryIdle, и вопрос разрывался надвое.
	telemetryIdlePrompt = 30 * time.Minute
	// closedPerSession — сколько последних закрытых вопросов сеанса шлюз
	// помнит (номер вопроса и наибольший номер события), closedKeep — как
	// долго: повтор пачки экспортёром не должен открыть закрытый вопрос
	// заново, а события нового процесса того же сеанса (claude -c, --resume)
	// с меньшими номерами — пропасть как повтор.
	closedPerSession = 4
	closedKeep       = time.Hour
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
	// Errors — сколько из них не удались (только в квитанции ответа). Исход
	// вопроса — по последнему запросу: клиент повторяет неудачный (529, 429),
	// и ошибка попытки, за которой пришёл ответ, сбоем вопроса не считается.
	Errors int `json:"errors,omitempty"`
	// Model — модель последнего из них (только в квитанции ответа): Claude
	// Code называет её у каждого запроса, а с вопросом — нет.
	Model string `json:"model,omitempty"`
	// Approval, Sandbox — как Codex был настроен в начале разговора: когда
	// спрашивать человека (approval_policy: untrusted, on-request, never…) и
	// что позволено команде без него (sandbox_policy: read-only,
	// workspace-write, danger-full-access). Нет — клиент не Codex, или начала
	// разговора шлюз не видел. В самом разговоре человек мог это сменить.
	Approval string `json:"approval,omitempty"`
	Sandbox  string `json:"sandbox,omitempty"`
	// ToolsMore — вызовов инструментов сверх тех, что перечислены в
	// tool_calls (maxTurnTools).
	ToolsMore int `json:"tools_more,omitempty"`
	// Continues — продолжение вопроса: req пары, чья квитанция ответа легла,
	// пока он ещё шёл (только в квитанции запроса; своего текста у неё нет).
	Continues string `json:"continues,omitempty"`
}

// seenBy — значение SeenNote.By.
const seenBy = "telemetry"

// telemetry — открытые вопросы сеансов, о которых шлюз знает по телеметрии.
type telemetry struct {
	mu    sync.Mutex
	turns map[string]*telTurn
	// talks — что шлюз помнит о разговоре между вопросами.
	talks map[string]telTalk
	// perUser — открытых вопросов у человека; closed — последние закрытые
	// вопросы сеанса (closedPerSession). Под mu.
	perUser map[string]int
	closed  map[string][]closedPrompt
	// once — фоновая проверка молчащих сеансов запускается с первой пачкой;
	// stop останавливает её (Wait).
	once     sync.Once
	stop     chan struct{}
	stopOnce sync.Once
}

// closedPrompt — закрытый вопрос сеанса: номер вопроса, наибольший номер
// его события, когда закрыт.
type closedPrompt struct {
	id  string
	seq int64
	at  time.Time
}

// closedSeq — наибольший номер события закрытого вопроса id сеанса key;
// false — такого вопроса шлюз не помнит. Под mu.
func (t *telemetry) closedSeq(key, id string) (int64, bool) {
	for _, c := range t.closed[key] {
		if c.id == id {
			return c.seq, true
		}
	}
	return 0, false
}

// rememberClosed — вопрос id сеанса key закрыт на номере события seq. Под mu.
func (t *telemetry) rememberClosed(key, id string, seq int64, now time.Time) {
	if id == "" {
		return
	}
	if t.closed == nil {
		t.closed = map[string][]closedPrompt{}
	}
	if _, ok := t.closed[key]; !ok && len(t.closed) >= maxTurns {
		// Сеансов, которые шлюз помнит, не больше maxTurns: сверх —
		// забывается какой-нибудь, и его повтор посчитается дважды.
		for k := range t.closed {
			delete(t.closed, k)
			break
		}
	}
	list := append(t.closed[key], closedPrompt{id: id, seq: seq, at: now})
	if len(list) > closedPerSession {
		list = list[len(list)-closedPerSession:]
	}
	t.closed[key] = list
}

// forgetClosed — закрытые вопросы старше closedKeep забываются. Под mu.
func (t *telemetry) forgetClosed(now time.Time) {
	for k, list := range t.closed {
		keep := list[:0]
		for _, c := range list {
			if now.Sub(c.at) < closedKeep {
				keep = append(keep, c)
			}
		}
		if len(keep) == 0 {
			delete(t.closed, k)
			continue
		}
		t.closed[k] = keep
	}
}

// telTurn — вопрос человека, от квитанции запроса до квитанции ответа.
type telTurn struct {
	key, req, user, client, version string
	department, owner               string
	session, promptID, model        string
	api                             API
	seq                             int64     // наибольший номер события, что взят
	at                              time.Time // и наибольшее их время, по часам клиента
	start, last                     time.Time
	answers                         []string
	answerBytes                     int
	tools                           []toolCallOut
	toolAt                          map[string]int // место вызова в tools по его номеру у клиента
	toolRoom, toolsMore             int
	in, out, cost                   int64
	calls, errs, status             int
	errText                         string
	lastErr                         bool // последний запрос к модели не удался: исход вопроса — по нему (SeenNote.Errors)
	approval, sandbox               string
	waits                           bool // модель ждёт инструмента: вопрос не кончен
	over                            bool // модель сказала последнее слово: ждать только хвоста
	found                           map[string]int
	told                            int // о скольких видах находок уже сказано (expose)
}

// idle — сколько молчания значит, что вопрос кончился.
func (t *telTurn) idle() time.Duration {
	switch {
	case t.waits:
		return telemetryAsk
	case t.over:
		return telemetryTail
	case t.promptID != "":
		return telemetryIdlePrompt
	}
	return telemetryIdle
}

// telTalk — разговор между вопросами: как Codex настроен спрашивать человека
// (событие начала разговора приходит раньше вопроса) и последний вопрос с
// квитанцией ответа — продолжение называет его.
type telTalk struct {
	approval, sandbox string
	req, promptID     string
	at                time.Time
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
	// Место — до тела: разжатая пачка до 32 МиБ и её разбор держат память.
	if !g.reads.take(who.name) {
		g.refuseReading(w, "the exporter repeats this batch in a few seconds")
		return
	}
	defer g.reads.release(who.name)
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
	// Квитанция вопроса не легла (диск полон) — не 200: экспортёр счёл бы
	// пачку принятой и не прислал бы снова, а в наблюдении она — единственный
	// след вопроса (P-932). Повтор пачки события, уже взятые, не считает
	// дважды (event.sequence).
	if b := g.observeRecords(who, recs, now); b.failed > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(busyRetry))
		refuse(w, http.StatusServiceUnavailable, "api_error",
			"the gateway could not record a question of this batch; the exporter repeats it")
		return
	}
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
			// Копия: начало строки держало бы в памяти её всю, пока открыт
			// вопрос, — ответ модели в 30 МиБ ради 256 КиБ (P-929).
			s = strings.Clone(clipUTF8(s, maxSeenText))
		}
		m[a.Key] = s
	}
	return m
}

// parseOTLPLogs — события пачки в порядке, в каком клиент их записал: по
// сеансу, номеру события (event.sequence у Claude Code) и порядку в пачке.
func parseOTLPLogs(body []byte) ([]telRecord, error) {
	if err := jsonTokensWithin(body, maxTelemetryTokens); err != nil {
		return nil, err
	}
	var l otlpLogs
	if err := json.Unmarshal(body, &l); err != nil {
		return nil, err
	}
	n := 0
	for _, rl := range l.ResourceLogs {
		for _, sl := range rl.ScopeLogs {
			n += len(sl.LogRecords)
		}
	}
	if n > maxTelemetryRecords {
		return nil, fmt.Errorf("%d events in one batch, over %d", n, maxTelemetryRecords)
	}
	out := make([]telRecord, 0, n)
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
	// Сеансы — в порядке их первого события, события сеанса — по номеру.
	// Сравнение «разные сеансы — по месту в пачке, один — по номеру» не
	// транзитивно: сеанс, перемешанный с другим, оставался не по порядку, и
	// его события с меньшим номером отбрасывались как повтор.
	first := map[string]int{}
	for _, r := range out {
		if f, ok := first[r.client+"\x00"+r.session]; !ok || r.order < f {
			first[r.client+"\x00"+r.session] = r.order
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if fa, fb := first[a.client+"\x00"+a.session], first[b.client+"\x00"+b.session]; fa != fb {
			return fa < fb
		}
		if a.seq != b.seq {
			return a.seq < b.seq
		}
		return a.order < b.order
	})
	return out, nil
}

// jsonTokensWithin проверяет, что body — JSON не больше чем из limit
// лексем, не разбирая его в память: лексемы читаются по одной.
func jsonTokensWithin(body []byte, limit int) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	for n := 0; ; n++ {
		if n > limit {
			return fmt.Errorf("over %d JSON tokens", limit)
		}
		if _, err := dec.Token(); err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
	}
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
		// Копия: начало длинной строки держало бы её всю (P-929).
		return strings.Clone(clipUTF8(s, n))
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

// closeIdle закрывает вопросы, сеанс которых молчит дольше положенного (idle).
func (g *Gateway) closeIdle(now time.Time) {
	g.tel.mu.Lock()
	defer g.tel.mu.Unlock()
	for _, t := range g.tel.turns {
		if now.Sub(t.last) >= t.idle() {
			g.closeTurn(t, now)
		}
	}
	g.tel.forgetClosed(now)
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
func (g *Gateway) observeRecords(who person, recs []telRecord, now time.Time) telBatch {
	g.tel.mu.Lock()
	defer g.tel.mu.Unlock()
	b := telBatch{}
	for i := range recs {
		g.observe1(who, &recs[i], now, &b)
	}
	if b.skipped > 0 {
		g.log.Warn("a telemetry batch has more new questions than one batch may open: the rest are not recorded",
			"user", who.name, "limit", maxNewTurnsPerBatch, "events_skipped", b.skipped)
	}
	return b
}

// telBatch — счёт одной пачки: сколько вопросов она открыла, сколько
// событий пропущено за предел maxNewTurnsPerBatch и сколько событий не
// открыли вопроса, потому что его квитанция не легла (failed).
type telBatch struct {
	opened, skipped, failed int
}

// observe1 — одно событие. Под g.tel.mu.
func (g *Gateway) observe1(who person, rec *telRecord, now time.Time, b *telBatch) {
	switch rec.event {
	case "user_prompt", "api_request_body", "api_response_body", "api_request", "api_error", "assistant_response", "agent_response",
		"tool_decision", "tool_result", "sse_event", "turn_cost", "conversation_starts":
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
	// Claude Code события пронумерованы (event.sequence): номер не больше уже
	// взятого у того же вопроса — событие уже в счёте. Но номера — у процесса, а
	// не у разговора: продолженный (claude -c, --resume) считает их с нуля, и
	// событие другого вопроса с меньшим номером — не повтор, а новый вопрос. Где
	// номера вопроса в событии нет, повтор узнаётся ещё и по времени: оно не
	// позже уже взятых. Событие закрытого вопроса с номером не больше взятого —
	// повтор пачки, где он был. У Codex номеров нет, и повтор пачки считается
	// дважды — кроме вызовов инструментов: у них свои номера.
	if t != nil && (rec.promptID == "" || rec.promptID == t.promptID) {
		if rec.seq > 0 && rec.seq <= t.seq {
			if rec.promptID != "" || !rec.at.After(t.at) {
				return
			}
			t.seq = 0
		}
	} else if rec.promptID != "" {
		if seq, ok := g.tel.closedSeq(key, rec.promptID); ok && rec.seq <= seq {
			return
		}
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
		// Codex называет модель и свои разрешения в начале разговора, до
		// вопроса: вопроса это событие не открывает.
		g.tel.begin(key, clientWord(rec.attrs["approval_policy"]), clientWord(rec.attrs["sandbox_policy"]), now)
		return
	}
	if t == nil && (rec.event == "api_response_body" || rec.event == "turn_cost") {
		// Хвост вопроса, у которого уже есть квитанция ответа: продолжения
		// он не открывает.
		return
	}
	if t == nil {
		if b.opened >= maxNewTurnsPerBatch {
			b.skipped++
			return
		}
		if g.tel.perUser[who.name] >= maxTurnsPerPerson {
			g.closeOldestOf(who.name, now)
		}
		if len(g.tel.turns) >= maxTurns {
			g.closeOldest(now)
		}
		t = g.openTurn(who, rec, key, at, now)
		if t == nil {
			b.failed++
			return
		}
		b.opened++
	}
	defer g.exposeTurn(t, now)
	t.last = now
	t.seq = max(t.seq, rec.seq)
	if rec.at.After(t.at) {
		t.at = rec.at
	}
	if t.client == "codex" && t.model == "" {
		t.model = clip(token(rec.attrs["model"]), 128)
	}
	switch rec.event {
	case "api_request_body":
		g.foundIn(t.found, rec.attrs["body"], true)
		if !clientsOwn[rec.attrs["query_source"]] {
			t.over = false // пошёл следующий запрос: программу заставили продолжать
		}
	case "api_response_body":
		if src := rec.attrs["query_source"]; !clientsOwn[src] {
			t.waits = asksTool(rec.attrs["body"])
			t.over = !t.waits && mainThread(src)
		}
	case "api_request":
		t.calls++
		if m := clip(token(rec.attrs["model"]), 128); m != "" && !clientsOwn[rec.attrs["query_source"]] {
			t.model = m
		}
		if s, ok := statusOf(rec.attrs["http.response.status_code"]); ok {
			t.status = s
			t.lastErr = s >= 400
			if t.lastErr {
				t.errs++
			}
		} else if rec.client == "claude-code" {
			t.status = http.StatusOK
			t.lastErr = false
		}
		t.in += num(rec.attrs["input_tokens"]) + num(rec.attrs["cache_read_tokens"]) + num(rec.attrs["cache_creation_tokens"])
		t.out += num(rec.attrs["output_tokens"])
		t.cost += micros(rec.attrs["cost_usd"])
	case "turn_cost":
		t.cost += micros(rec.attrs["usage.estimated_usd"])
	case "api_error":
		t.errs++
		t.lastErr = true
		if s, ok := statusOf(firstOf(rec.attrs, "status_code", "http.response.status_code")); ok {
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
		// Служебный запрос самой программы (заголовок разговора) — не ответ
		// человеку.
		if room := g.cfg.MaxText - t.answerBytes; text != "" && room > 0 && !clientsOwn[rec.attrs["query_source"]] {
			kept := text
			if len(kept) > room {
				kept = strings.Clone(clipUTF8(kept, room))
			}
			t.answers = append(t.answers, kept)
			t.answerBytes += len(kept)
		}
		g.foundIn(t.found, text, false)
		if rec.event == "agent_response" {
			t.over = rec.attrs["agent.type"] == "main" // Codex: последний ответ хода
		}
	case "tool_decision":
		v := verdictOf(rec.attrs["decision"], rec.attrs["source"], rec.attrs)
		if c := g.toolSeen(t, rec); c != nil {
			c.Verdict = v
		}
		t.over = false
		if v != nil && v.Decision == "denied" && v.By == byPerson {
			t.waits, t.over = false, true // «нет» человека кончает ход: дальше — его слово
		}
	case "tool_result":
		t.over = false
		if c := g.toolSeen(t, rec); c != nil {
			// Событие решения могло не дойти, а у результата Claude Code
			// решение названо ещё раз.
			if c.Verdict == nil {
				c.Verdict = verdictOf(rec.attrs["decision_type"], rec.attrs["decision_source"], rec.attrs)
			}
			if ok, err := strconv.ParseBool(rec.attrs["success"]); err == nil {
				c.OK = &ok
				if !ok {
					c.Error = clientWord(rec.attrs["error_type"])
				}
			}
		}
	}
}

// exposeTurn — тревога о виде находки, которого в вопросе ещё не было: по ходу
// вопроса, а не в его конце — агент работает и час. Под g.tel.mu.
func (g *Gateway) exposeTurn(t *telTurn, now time.Time) {
	if len(t.found) <= t.told {
		return
	}
	t.told = len(t.found)
	g.expose(Exposure{At: now, Req: t.req, User: t.user, Department: t.department, Owner: t.owner, Client: clientName(t.client, t.version), Found: findCounts(t.found)}, t.session)
}

// codexTitle — начало запроса, которым Codex придумывает заголовок разговора:
// отдельным разговором, с вопросом человека внутри, и в его журнале это такой
// же user_prompt. Он остаётся в квитанциях, но с классом служебного: человек
// этого не писал.
const (
	codexTitle     = "Generate a concise, single-line task title"
	classAuxiliary = "auxiliary" // так служебные запросы называет и Claude Code
)

// clientsOwn — запросы, которые Claude Code делает для себя (query_source):
// заголовок разговора и проверки ключа. Ответ на них — не ответ человеку, и в
// его вопрос не идёт; в счёт запросов, токенов и стоимости — идёт.
var clientsOwn = map[string]bool{
	"generate_session_title": true,
	"model_validation":       true,
	"quota_check":            true,
	"verify_api_key":         true,
}

// toolSeen — вызов инструмента, о котором событие: прежний, если его номер у
// клиента уже был (решение, потом результат; повтор пачки), или новый. nil —
// без имени или сверх maxTurnTools.
func (g *Gateway) toolSeen(t *telTurn, rec *telRecord) *toolCallOut {
	name := clip(token(firstOf(rec.attrs, "tool_name", "tool.name")), 128)
	args := firstOf(rec.attrs, "tool_parameters", "tool_input", "arguments")
	g.foundIn(t.found, args, false)
	if name == "" {
		return nil
	}
	id := token(firstOf(rec.attrs, "tool_use_id", "call_id"))
	at, known := t.toolAt[id]
	if !known {
		at = len(t.tools)
		if at >= maxTurnTools {
			at = -1
			t.toolsMore++
		} else {
			t.tools = append(t.tools, toolCallOut{Name: name})
		}
		if id != "" && len(t.toolAt) < maxTurnToolIDs {
			t.toolAt[id] = at
		}
	}
	if at < 0 {
		return nil
	}
	c := &t.tools[at]
	if c.Args == "" && args != "" {
		a, cut := g.args.redactClip(args, false, min(maxToolArgs, t.toolRoom), nil)
		t.toolRoom -= len(a)
		// Копия: аргументы — начало строки атрибута (P-929).
		c.Args, c.ArgsCut = strings.Clone(a), cut
	}
	return c
}

// toolVerdict — чем кончилась у клиента проверка, можно ли выполнить вызов.
// Со слов клиента: Claude Code и Codex пишут это в свой журнал.
type toolVerdict struct {
	// Decision — allowed: вызов пропущен, denied: запрещён, и клиент его не
	// выполнял. Нет — клиент сказал словом, которого шлюз не знает (Said):
	// толковать его шлюз не берётся.
	Decision string `json:"decision,omitempty"`
	// By — кто решил: person — человек, в ответ на вопрос программы;
	// settings — её настройки или режим, человека не спрашивали; reviewer —
	// автоматическая проверка самой программы; hook — скрипт из её настроек.
	// Нет — как у Decision.
	By string `json:"by,omitempty"`
	// Keep — ответ человека и на следующие такие вызовы: session — до конца
	// сеанса, always — насовсем. Нет — на этот раз или клиент не сказал.
	Keep string `json:"keep,omitempty"`
	// Mode — режим разрешений Claude Code в этот миг: default, acceptEdits,
	// plan, auto, dontAsk, bypassPermissions.
	Mode string `json:"mode,omitempty"`
	// Said — решение и его источник словами клиента: «reject user_abort».
	Said string `json:"said"`
}

// Кто решил (toolVerdict.By).
const (
	byPerson   = "person"
	bySettings = "settings"
	byReviewer = "reviewer"
	byHook     = "hook"
)

// decisionOf — «можно» или «нельзя» по слову клиента: accept и reject у Claude
// Code; approved…, denied…, timed_out, abort у Codex.
func decisionOf(said string) string {
	switch {
	case said == "accept", strings.HasPrefix(said, "approved"):
		return "allowed"
	case said == "reject", strings.HasPrefix(said, "denied"), said == "timed_out", said == "abort":
		return "denied"
	}
	return ""
}

// verdictOf — решение клиента: decision и source из его события. nil —
// клиент решения не назвал. Claude Code: accept или reject; config, hook,
// user_permanent, user_temporary, user_abort, user_reject, а у проверки
// режима auto — ещё и classifier_verdict. Codex: approved…, denied, timed_out,
// abort; Config, User, AutomatedReviewer (в справке — строчными).
func verdictOf(decision, source string, attrs map[string]string) *toolVerdict {
	decision, source = clientWord(decision), clientWord(source)
	if decision == "" {
		return nil
	}
	verdict := clientWord(attrs["classifier_verdict"])
	v := &toolVerdict{Decision: decisionOf(decision), Mode: clientWord(attrs["permission_mode"]), Said: strings.Join(strings.Fields(decision+" "+source+" "+verdict), " ")}
	switch s := strings.ToLower(source); s {
	case "user", "user_temporary", "user_permanent", "user_reject", "user_abort":
		v.By = byPerson
		if s == "user_permanent" {
			v.Keep = "always"
		}
	case "config":
		v.By = bySettings
		if verdict != "" {
			v.By = byReviewer
		}
	case "hook":
		v.By = byHook
	case "automatedreviewer", "automated_reviewer":
		v.By = byReviewer
	}
	if v.By == byPerson {
		switch decision {
		case "approved_for_session":
			v.Keep = "session"
		case "approved_with_amendment", "approved_mcp_policy_amendment", "approved_with_network_policy_allow", "denied_with_network_policy_deny":
			v.Keep = "always"
		}
	}
	return v
}

// mainThread — запрос Claude Code самого разговора (query_source), а не
// подчинённого агента или сжатия истории: его последний ответ кончает ход.
func mainThread(source string) bool {
	return source == "sdk" || strings.HasPrefix(source, "repl_main_thread")
}

// asksTool — ответ модели просит инструмент: ход не кончен, за ним — решение,
// выполнение и следующий запрос. Тело длинного ответа клиент обрезает, и
// stop_reason в конце может не дойти: тогда — по самому вызову в начале.
func asksTool(body string) bool {
	var m struct {
		Stop string `json:"stop_reason"`
	}
	if json.Unmarshal([]byte(body), &m) == nil {
		return m.Stop == "tool_use"
	}
	return strings.Contains(body, `"type":"tool_use"`)
}

// begin запоминает, как настроен начатый разговор. Под tel.mu.
func (t *telemetry) begin(key, approval, sandbox string, now time.Time) {
	if open := t.turns[key]; open != nil {
		open.approval, open.sandbox = approval, sandbox
	}
	t.keep(key, telTalk{approval: approval, sandbox: sandbox, at: now})
}

// keep запоминает разговор; их не больше maxTurns: сверх — забывается самый
// давний. Под tel.mu.
func (t *telemetry) keep(key string, talk telTalk) {
	if _, ok := t.talks[key]; !ok && len(t.talks) >= maxTurns {
		oldest := ""
		for k, o := range t.talks {
			if oldest == "" || o.at.Before(t.talks[oldest].at) {
				oldest = k
			}
		}
		delete(t.talks, oldest)
	}
	t.talks[key] = talk
}

// clientWord — слово клиента (режим, решение, вид ошибки) для квитанции: до 64
// знаков имени; прочее — пусто.
func clientWord(s string) string { return token(clip(s, 64)) }

// micros — доллары США в миллионных: дробей в квитанциях нет. Не число — 0.
func micros(usd string) int64 {
	v, err := strconv.ParseFloat(usd, 64)
	if err != nil || !(v > 0 && v < 1e6) {
		return 0
	}
	return int64(math.Round(v * 1e6))
}

// maxTokens — больше токенов за один ответ не бывает: число пишет клиент, и
// переполнить им счёт (stats.tokens) нельзя.
const maxTokens = 10_000_000_000

// num — число токенов из атрибута; не число или больше maxTokens — 0.
func num(s string) int64 {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 || n > maxTokens {
		return 0
	}
	return n
}

// statusOf — статус ответа HTTP из атрибута. Его тоже пишет клиент, а в
// показателях статус — метка: каждое новое число заводило бы свой ряд.
func statusOf(s string) (int, bool) {
	n, err := strconv.Atoi(s)
	return n, err == nil && n >= 100 && n <= 599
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
		key: key, req: newRequestID(), user: who.name, department: who.department, owner: who.owner, client: rec.client, version: rec.version,
		session: rec.session, promptID: rec.promptID, start: now, last: now,
		toolRoom: maxToolArgsTotal, toolAt: map[string]int{}, found: map[string]int{},
	}
	talk := g.tel.talks[key]
	t.approval, t.sandbox = talk.approval, talk.sandbox
	t.api = APIOpenAI
	if rec.client == "claude-code" {
		t.api = APIAnthropic
	}
	prompt, continues, class := "", "", ""
	if rec.event == "user_prompt" {
		prompt = rec.attrs["prompt"]
		if rec.client == "codex" && strings.HasPrefix(prompt, codexTitle) {
			class = classAuxiliary
		}
	} else if rec.session != "" && talk.promptID == rec.promptID {
		// Не с вопроса: у вопроса этого разговора уже есть квитанция ответа.
		continues = talk.req
	}
	asked := map[string]int{}
	g.foundIn(asked, prompt, false)
	for k, n := range asked {
		t.found[k] = n
	}
	text, cut, sum := g.args.redactSum(prompt, g.cfg.MaxText)
	model := ""
	if rec.client == "codex" {
		model = clip(token(rec.attrs["model"]), 128)
		t.model = model
	}
	rb := requestBody{
		Req: t.req, TokenID: who.tokenID, Via: who.via, Email: who.email, Owner: who.owner,
		Route: TelemetryRoute, API: t.api, Model: model,
		Session: t.session, PromptID: t.promptID, Class: class,
		Ticket: g.tickets.of(t.user, t.session, t.req, prompt, askerOf(class, "", false), now),
		Prompt: text, PromptCut: cut,
		Bytes: int64(len(prompt)), SHA256: sum,
		Seen: &SeenNote{By: seenBy, Client: t.client, Version: t.version, At: at, Found: findCounts(asked), Continues: continues},
	}
	if written, err := g.receipt(t.user, StepRequest, now, rb); err != nil || !written {
		if err == nil {
			err = errors.New("not written")
		}
		g.log.Error("the receipt of a question seen by telemetry was not written: the question is not recorded", "user", t.user, "client", t.client, "err", err)
		return nil
	}
	g.tel.turns[key] = t
	g.tel.perUser[t.user]++
	g.stats.forward(TelemetryRoute, "cloud")
	return t
}

// closeTurn — квитанция ответа вопроса, и вопрос закрыт. Под g.tel.mu.
func (g *Gateway) closeTurn(t *telTurn, now time.Time) {
	delete(g.tel.turns, t.key)
	g.stats.expose(findCounts(t.found))
	g.tel.keep(t.key, telTalk{approval: t.approval, sandbox: t.sandbox, req: t.req, promptID: t.promptID, at: now})
	if g.tel.perUser[t.user]--; g.tel.perUser[t.user] <= 0 {
		delete(g.tel.perUser, t.user)
	}
	g.tel.rememberClosed(t.key, t.promptID, t.seq, now)
	answer := strings.Join(t.answers, "\n\n")
	text, cut, sum := g.args.redactSum(answer, g.cfg.MaxText)
	var uses []string
	for _, c := range t.tools {
		uses = append(uses, c.Name)
	}
	status := t.status
	if status == 0 && t.calls > 0 {
		status = http.StatusOK
	}
	rb := responseBody{
		Req: t.req, Status: status,
		Answer: text, AnswerCut: cut, ToolUses: uses, ToolCalls: t.tools,
		Bytes: int64(len(answer)), SHA256: sum,
		Millis:   t.last.Sub(t.start).Milliseconds(),
		Complete: !t.lastErr,
		Seen: &SeenNote{By: seenBy, Client: t.client, Version: t.version, Found: findCounts(t.found), Calls: t.calls, Errors: t.errs, Model: t.model,
			Approval: t.approval, Sandbox: t.sandbox, ToolsMore: t.toolsMore},
	}
	if t.in > 0 || t.out > 0 || t.cost > 0 {
		rb.Usage = &usageOut{In: t.in, Out: t.out, CostMicros: t.cost}
	}
	if t.lastErr {
		rb.Error = t.errText
		if rb.Error == "" {
			rb.Error = "api_error"
		}
	}
	if status != 0 {
		// Время не считается: это весь ход агента — десятки минут работы, а не
		// ожидание ответа.
		g.stats.answered(TelemetryRoute, "cloud", t.api, status, rb.Usage, -1, -1)
	}
	ex := &exchange{g: g, req: t.req, user: t.user}
	g.outcome(ex, now, rb)
}

// closeOldestOf закрывает вопрос человека user, который молчит дольше всех
// его вопросов. Под g.tel.mu.
func (g *Gateway) closeOldestOf(user string, now time.Time) {
	var old *telTurn
	for _, t := range g.tel.turns {
		if t.user == user && (old == nil || t.last.Before(old.last)) {
			old = t
		}
	}
	if old != nil {
		g.closeTurn(old, now)
	}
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
