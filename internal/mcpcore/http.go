package mcpcore

// Сетевой режим (DECISIONS, п. 67): MCP по HTTPS, транспорт Streamable HTTP.
//
// По stdio клиент MCP (Claude Code, Codex) запускает esmcp сам, у себя: на ПК
// сотрудника, рядом с агентом, с ключом шлюза и паролем роли сервера там же,
// где агент держит шелл. В сетевом режиме esmcp — одна служба на сервере
// рядом с базой, под своим пользователем: клиент ходит к ней по адресу с
// токеном, а ключ, пароль и файл квитанций до агента не доходят.
//
// Кто пришёл, говорит токен (Authorization: Bearer): у каждого агента свой, в
// настройках — его SHA-256. Имя агента — из записи токена, а не со слов
// клиента: оно идёт в квитанции и в счёт пределов. Одно исключение — чат
// (door.go, п. 156): токен доверенной службы списка называет не её, а человека
// из её заголовка. На агента — своё ядро
// (Core) с адаптером системы и тем же, что у stdio (у PostgreSQL —
// транзакция, намерение и исход, пределы, откат), и его вызовы идут по
// одному: ядро не для одновременных вызовов. Агенты между собой —
// одновременно, у каждого своё соединение с системой; простоявшее IdleClose
// закрывается.
//
// Две эпохи протокола, как и по stdio. Ревизия 2026-07-28 — без сеансов:
// версия — в _meta каждого запроса, а в заголовках — её копия
// (MCP-Protocol-Version), метод (Mcp-Method) и имя инструмента (Mcp-Name);
// заголовок, который расходится с телом или отсутствует, — 400 с ошибкой
// -32020 (HeaderMismatch): по заголовкам может решать посредник, а исполняет
// сервер тело. Прежние ревизии (2025-03-26 … 2025-11-25) — с initialize:
// сеанс сервер не заводит (Mcp-Session-Id не шлёт), а версию из
// MCP-Protocol-Version, если она есть, сверяет со своими. Ответ — один JSON;
// потоком SSE отвечает только вызов, который ждёт решения человека (await.go,
// п. 128): в нём уведомления о ходе и в конце сам ответ. GET и DELETE — 405:
// потока для сообщений сервера у него нет.
//
// Отмена (п. 68). Клиент, которому ответ больше не нужен, — обрывает
// соединение (ревизия 2026-07-28: только так, и сервер обязан считать обрыв
// отменой) или шлёт notifications/cancelled с id запроса (прежние ревизии:
// так делают TypeScript SDK 1.x — клиент MCP в Claude Code — и Python mcp, а
// соединение держат).
// Вызов, который ждёт очереди агента, уходит из неё, не начавшись; идущий
// останавливается до COMMIT (HandleContext). Ответа на отменённый вызов нет:
// клиенту, который держит соединение, — 202 без тела. Прежние ревизии
// советуют обрыв отменой не считать — ради возобновления потока, которого у
// сервера нет: ответ после обрыва до клиента не дойдёт никак, а действие, о
// котором агент не узнал, он повторит.
//
// Сеанс (п. 70). Клиенту прежней ревизии initialize выдаёт Mcp-Session-Id —
// только чтобы его notifications/cancelled искал вызов в своём сеансе, а не у
// другого клиента того же токена (P-527): состояния за сеансом нет, сервер
// его не проверяет и не заканчивает.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/quietlog"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// HTTPAgent — агент сетевого режима: имя (в квитанциях и в счёте пределов),
// SHA-256 его токена и, если назван, кто за него отвечает (п. 124).
type HTTPAgent struct {
	Name  string
	Token [sha256.Size]byte
	Owner string
}

// HTTPConfig — настройки сетевого режима.
type HTTPConfig struct {
	Agents []HTTPAgent
	// Users — общий список сотрудников (п. 71): токен, которого нет в Agents,
	// сверяется с ним, и агент — человек, у кого в access есть этот сервер, или
	// человек, которого назвала доверенная служба (vouches). nil — только Agents.
	Users *users.List
	// Origins — значения заголовка Origin, с которыми запрос принимается.
	// Клиенты-программы его не шлют; шлёт браузер. Пусто — запрос с Origin
	// отвергается (403): страница в браузере сотрудника не дотянется до
	// шлюза через его сеть (DNS rebinding; спецификация MCP требует проверки).
	Origins []string
	// IdleClose — соединение агента с системой, простоявшее дольше без
	// вызовов, закрывается: агентов много, соединений у базы мало, а сеанс, в
	// котором SQL агента оставил рекомендательный замок, не держит его часами.
	// 0 — не закрывать.
	IdleClose time.Duration
	// MaxOpen — у скольких агентов соединение с системой открыто разом (places.go): у
	// базы их мало, и нужны они не только агентам. 0 — без предела.
	MaxOpen int
	// Core даёт ядро одного агента с адаптером системы: настройки — как у
	// stdio, агент — agent.
	Core func(agent string) *Core
	Log  *slog.Logger
}

// MCPPath — адрес точки MCP на сервере.
const MCPPath = "/mcp"

// headerSession — сеанс клиента прежней ревизии (п. 70).
const headerSession = "Mcp-Session-Id"

// maxHTTPBody — предел тела запроса. Квитанция намерения с текстом SQL и так
// не больше мегабайта (gateway.MaxReceiptLen); тело больше — 413, не читая.
const maxHTTPBody = 4 << 20

// maxAgentCalls — сколько вызовов одного агента может быть на сервере сразу:
// читаются, ждут очереди или идут (P-526). Тело ждущего вызова лежит в памяти,
// и без предела агент своим токеном занял бы её всю — служба упала бы для
// всех агентов. Сверх — 429, тело не читается. Вызовы агента и так идут по
// одному; запас — на несколько сеансов сотрудника и вызовы, которые клиент
// шлёт разом.
const maxAgentCalls = 16

// HTTP — обработчик сетевого режима.
type HTTP struct {
	cfg HTTPConfig
	log *slog.Logger
	now func() time.Time
	// strangers — строки о тех, кого сервер не знает: без токена, с чужим, со
	// страницы другого сайта, с токеном службы не с её адреса. turnedAway —
	// о тех, кого он знает и не пускает. Счёт у них разный: незнакомцы не
	// прячут отказов своим.
	strangers, turnedAway quietlog.Log

	mu       sync.Mutex
	sessions map[string]*agentSession
	closed   bool
	// drain закрыт — служба останавливается (Drain): вызовы из очереди не
	// начинаются (P-528).
	drain     chan struct{}
	drainOnce sync.Once
	// places — у кого соединение с системой открыто (Config.MaxOpen); nil — без предела.
	// crowd — сколько вызовов ждёт места среди них (places.go).
	places chan struct{}
	crowd  atomic.Int32
}

// agentSession — ядро одного агента и его вызовы по одному.
//
// Ядро выбирается по имени агента, а не по тому, откуда он пришёл: вызовы
// человека из чата и из Claude Code идут одной очередью и считаются в одних
// пределах (п. 156). Отдельное ядро для чата пределы удвоило бы.
type agentSession struct {
	// turn — очередь вызовов агента: занят — вызов идёт. Канал, а не мьютекс:
	// вызов, от которого клиент отказался, пока ждал, уходит из очереди.
	turn chan struct{}
	// slots — вызовы агента на сервере: читаются, ждут или идут; не больше
	// maxAgentCalls (P-526).
	slots chan struct{}
	core  *Core
	used  time.Time // конец последнего вызова (под turn)
	open  bool      // место среди соединений (HTTP.places) — его (под turn)
	// front — второе ядро агента: отвечает на то, что ни системы, ни памяти
	// агента не трогает (answeredAtOnce), пока у первого идёт вызов; face — его
	// очередь.
	front *Core
	face  sync.Mutex
	// waiting — сколько вызовов агента ждут решения человека (hold), вне
	// очереди; не больше maxHeld.
	waiting atomic.Int32

	mu    sync.Mutex
	calls map[string][]*pendingCall // id запроса (как в JSON) → его ждущие и идущий вызовы
	// clients — клиенты прежних ревизий по сеансам, новые — в конце (remember).
	clients []sessionClient
}

// pendingCall — вызов агента, ждущий или идущий: его отменяет
// notifications/cancelled.
type pendingCall struct{ cancel context.CancelCauseFunc }

// answeredAtOnce — методы, ответ на которые — из настроек сервера и правил: ни
// системы, ни памяти агента они не трогают. Очереди вызовов они не ждут (P-1160): с них
// клиент начинает, и чат, у которого человек задал вопрос во втором разговоре, пока в
// первом идёт долгий вызов, ждал бы их те же минуты, а через 10 секунд решил бы, что
// сервера нет.
var answeredAtOnce = []string{"initialize", "server/discover", "ping", "tools/list"}

// errClientGone — клиент оборвал соединение, не дождавшись ответа.
var errClientGone = errors.New("the client closed the connection")

// NewHTTP собирает обработчик.
func NewHTTP(cfg HTTPConfig) *HTTP {
	log := cfg.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	h := &HTTP{cfg: cfg, log: log, now: time.Now, sessions: map[string]*agentSession{}, drain: make(chan struct{})}
	if cfg.MaxOpen > 0 {
		h.places = make(chan struct{}, cfg.MaxOpen)
	}
	return h
}

// HeaderMismatch — код ошибки JSON-RPC ревизии 2026-07-28: заголовки HTTP
// расходятся с телом или нужного нет.
const HeaderMismatch = -32020

func (h *HTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/healthz":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, "ok\n")
		return
	case MCPPath:
	default:
		http.NotFound(w, r)
		return
	}
	// Origin — раньше всего, даже раньше метода: страница в браузере не
	// должна узнать о сервере и того, какие методы он берёт.
	if o := r.Header.Get("Origin"); o != "" && !slices.Contains(h.cfg.Origins, o) {
		h.stranger("a request with a foreign Origin was refused", "origin", cutText(o, 200), "peer", r.RemoteAddr)
		writeRPC(w, http.StatusForbidden, reply(nil, nil, &rpcError{Code: -32600, Message: "forbidden: the Origin of this request is not allowed"}))
		return
	}
	if r.Method != http.MethodPost {
		// GET — поток для сообщений сервера, DELETE — конец сеанса: ни того,
		// ни другого у сервера нет.
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed: send each JSON-RPC message as a POST", http.StatusMethodNotAllowed)
		return
	}
	who, refused := h.callerOf(r)
	if refused != nil {
		refused.header(w)
		writeRPC(w, refused.status, reply(nil, nil, &rpcError{Code: -32600, Message: refused.text}))
		return
	}
	// Место для вызова — до чтения тела (P-526): иначе агент держал бы в
	// памяти сколько угодно тел, ждущих его очереди.
	s := h.session(who.agent)
	if s == nil {
		writeRPC(w, http.StatusServiceUnavailable, reply(nil, nil, &rpcError{Code: -32603, Message: "the server is shutting down"}))
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		h.log.Warn("too many calls of the agent at once: refused", who.with("limit", maxAgentCalls, "peer", r.RemoteAddr)...)
		w.Header().Set("Retry-After", "1")
		writeRPC(w, http.StatusTooManyRequests, reply(nil, nil, &rpcError{Code: -32000,
			Message: fmt.Sprintf("the agent has %d calls on the server already: wait for them to end", maxAgentCalls)}))
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxHTTPBody))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeRPC(w, http.StatusRequestEntityTooLarge, reply(nil, nil, &rpcError{Code: -32600, Message: "the request is larger than the server takes"}))
			return
		}
		writeRPC(w, http.StatusBadRequest, reply(nil, nil, &rpcError{Code: -32700, Message: "the request body could not be read"}))
		return
	}
	msg, modern, perr := envelopeOf(body)
	if perr != nil {
		writeRPC(w, http.StatusBadRequest, reply(msg.ID, nil, perr))
		return
	}
	if herr := checkHeaders(r.Header, msg, modern); herr != nil {
		writeRPC(w, http.StatusBadRequest, reply(msg.ID, nil, herr))
		return
	}
	sid := r.Header.Get(headerSession)
	if len(msg.ID) == 0 || string(msg.ID) == "null" {
		// Уведомление (notifications/initialized, notifications/cancelled
		// прежних ревизий): ответа нет.
		if msg.Method == "notifications/cancelled" {
			h.cancelCall(s, who, sid, body)
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}
	// Вызов отменяют обрыв соединения и notifications/cancelled с его id.
	// Свой контекст, а не r.Context(): у отмены — причина, она идёт в
	// квитанцию. С ним же идёт, кто назвал агента и какой клиент зовёт.
	ctx, cancel := context.WithCancelCause(s.of(who, r.Header))
	defer cancel(nil)
	stop := context.AfterFunc(r.Context(), func() { cancel(errClientGone) })
	defer stop()
	defer s.track(sid, msg.ID, cancel)()
	start := h.now()
	var out []byte
	// stream — ответ начат потоком: вызов ждал решения человека, и всё, что
	// клиенту ещё скажут, идёт туда же.
	var stream *sse
	answer := func(status int, msg []byte) {
		if stream != nil {
			stream.send(msg)
			return
		}
		writeRPC(w, status, msg)
	}
	atOnce := slices.Contains(answeredAtOnce, msg.Method)
	if !atOnce {
		err = h.take(ctx, s)
	} else if h.draining() {
		err = errStopping
	}
	if err == nil && !atOnce {
		if q := s.hold(body); q != nil {
			if stream, err = h.await(ctx, w, r, s, who, q); err == nil {
				// Решили, или срок ожидания вышел: вызов идёт, как только что
				// пришедший.
				err = h.take(ctx, s)
				ctx = withWaited(ctx, h.now().Sub(start))
			}
		}
	}
	if err == nil && !atOnce {
		// Кто пришёл, сверяется заново, когда вызов дождался своего: решения —
		// до часа, очереди за другими вызовами агента — минуты. Человека за это
		// время могли убрать из списка, а у чата — снять доступ.
		if refused = h.still(r, who); refused != nil {
			<-s.turn
			err = errAccess
		} else if err = h.enter(ctx, s); err != nil {
			<-s.turn
		}
	}
	switch {
	case err == nil && atOnce:
		out = s.greet(ctx, body)
	case err == nil:
		out = h.handle(ctx, s, body)
	case errors.Is(err, errCrowd):
		h.log.Warn("a call found no free connection to the system: the other agents hold them all", who.with("tool", msg.Params.Name, "max_agents", cap(h.places), "peer", r.RemoteAddr)...)
		answer(http.StatusServiceUnavailable, reply(msg.ID, nil, &rpcError{Code: -32000, Message: err.Error()}))
		return
	case errors.Is(err, errStopping):
		why := "the server is shutting down"
		if stream != nil {
			why = err.Error()
		}
		answer(http.StatusServiceUnavailable, reply(msg.ID, nil, &rpcError{Code: -32603, Message: why}))
		return
	case errors.Is(err, errAccess):
		h.log.Warn("a call that waited for its turn or for a person's decision was refused: whoever sent it has no access any more", who.with("tool", msg.Params.Name, "peer", r.RemoteAddr)...)
		if stream == nil {
			refused.header(w)
		}
		answer(refused.status, reply(msg.ID, nil, &rpcError{Code: -32600, Message: refused.text}))
		return
	}
	// Прочие ошибки — клиент отказался, пока вызов ждал очереди или решения:
	// вызов и не начинался (out пуст).
	if out == nil {
		h.log.Info("call cancelled", who.with("method", msg.Method, "tool", msg.Params.Name, "why", context.Cause(ctx),
			"ms", h.now().Sub(start).Milliseconds(), "peer", r.RemoteAddr)...)
		// На отменённый вызов не отвечают; 202 без тела — клиенту, который
		// прислал notifications/cancelled и ждёт на этом соединении. Начатый
		// поток просто кончается.
		if stream == nil {
			w.WriteHeader(http.StatusAccepted)
		}
		return
	}
	status := statusOf(out, modern)
	if msg.Method == "initialize" {
		id := newSessionID()
		s.remember(id, clientInfo(msg.Params.ClientInfo))
		w.Header().Set(headerSession, id)
	}
	if msg.Method == "tools/call" {
		h.log.Info("call", who.with("tool", msg.Params.Name, "status", status, "ms", h.now().Sub(start).Milliseconds(), "peer", r.RemoteAddr)...)
	}
	answer(status, out)
}

// take берёт очередь агента. Ошибка — вызов не начнётся: клиент отказался,
// пока вызов ждал (причина отмены ctx), или служба останавливается
// (errStopping) — вызов из очереди тогда не начинается (P-528).
func (h *HTTP) take(ctx context.Context, s *agentSession) error {
	select {
	case s.turn <- struct{}{}:
		if h.draining() {
			<-s.turn
			return errStopping
		}
		return nil
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-h.drain:
		return errStopping
	}
}

// hold — вызов, чья очередь взята, ждёт решения человека (Core.hold): очередь
// он освобождает, место среди ждущих занимает (его вернёт await). nil — ждать
// нечего или ждущих уже много, и очередь по-прежнему за вызовом.
func (s *agentSession) hold(body []byte) *held {
	q := s.core.hold(body)
	if q == nil {
		return nil
	}
	if s.waiting.Add(1) > maxHeld {
		s.waiting.Add(-1)
		return nil
	}
	<-s.turn
	return q
}

// await ждёт решения человека о вызове q агента who; очередь агента
// свободна. nil — решено или срок ожидания вышел. Клиенту, который берёт
// потоки, ответ начинается сразу, потоком SSE с уведомлениями о ходе: начала
// ответа Claude Code ждёт минуту, а вызов, о котором пять минут ничего не
// слышно, бросает. Поток — первым результатом: в него пойдёт и ответ.
func (h *HTTP) await(ctx context.Context, w http.ResponseWriter, r *http.Request, s *agentSession, who caller, q *held) (stream *sse, err error) {
	defer s.waiting.Add(-1)
	streams := strings.Contains(strings.Join(r.Header.Values("Accept"), ","), "text/event-stream")
	switch sec, err := strconv.Atoi(strings.TrimSpace(r.Header.Get(WaitHeader))); {
	case err == nil && sec >= 0 && sec < 1<<31:
		q.patient(time.Duration(sec) * time.Second)
	case streams && q.token != nil && (q.client == claudeCode || strings.HasPrefix(r.UserAgent(), claudeCode+"/")):
		q.patient(-1)
	}
	if q.limit <= 0 {
		return nil, nil
	}
	h.log.Info("a call waits for a person's decision", who.with("action", q.q.ID, "up_to", q.limit.String(), "peer", r.RemoteAddr)...)
	n := 0
	err = q.wait(ctx, h.drain, func() error {
		if !streams {
			return nil
		}
		if stream == nil {
			stream = openSSE(w)
		}
		n++
		if err := stream.beat(q.progress(n)); err != nil {
			return errClientGone
		}
		return nil
	})
	return stream, err
}

// sse — ответ на запрос потоком (Streamable HTTP): уведомления о ходе вызова,
// в конце — сам ответ.
type sse struct {
	w  http.ResponseWriter
	rc *http.ResponseController
}

func openSSE(w http.ResponseWriter) *sse {
	hdr := w.Header()
	hdr.Set("Content-Type", "text/event-stream")
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("X-Accel-Buffering", "no") // посреднику (nginx) — отдавать события сразу
	w.WriteHeader(http.StatusOK)
	return &sse{w: w, rc: http.NewResponseController(w)}
}

// send — сообщение JSON-RPC событием потока.
func (s *sse) send(msg []byte) error { return s.write("event: message\ndata: " + string(msg) + "\n\n") }

// beat — знак, что вызов жив: уведомление о ходе, а клиенту, который о нём не
// просил (progress пуст), — комментарий: он держит соединение у посредников.
func (s *sse) beat(progress []byte) error {
	if progress == nil {
		return s.write(": waiting\n\n")
	}
	return s.send(progress)
}

func (s *sse) write(text string) error {
	if _, err := io.WriteString(s.w, text); err != nil {
		return err
	}
	return s.rc.Flush()
}

// session — ядро агента; заводится при его первом вызове. nil — обработчик
// закрыт (Close).
func (h *HTTP) session(agent string) *agentSession {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil
	}
	s := h.sessions[agent]
	if s == nil {
		s = &agentSession{turn: make(chan struct{}, 1), slots: make(chan struct{}, maxAgentCalls), front: h.cfg.Core(agent), core: h.cfg.Core(agent),
			calls: map[string][]*pendingCall{}}
		h.sessions[agent] = s
	}
	return s
}

// handle — вызов агента, когда очередь его: очередь освобождается и тогда,
// когда вызов паникует (P-610), — иначе агент стоял бы до перезапуска
// сервера. Паника в вызове гасится в ядре (HandleContext); эта — мимо него.
func (h *HTTP) handle(ctx context.Context, s *agentSession, body []byte) []byte {
	defer func() {
		s.used = h.now()
		h.leave(s)
	}()
	return s.core.HandleContext(ctx, body)
}

// greet — ответ мимо очереди вызовов (answeredAtOnce).
func (s *agentSession) greet(ctx context.Context, body []byte) []byte {
	s.face.Lock()
	defer s.face.Unlock()
	return s.front.HandleContext(ctx, body)
}

// track записывает вызов агента с этим id в сеансе sid — ждущий очереди или
// идущий, — чтобы его нашёл notifications/cancelled; отдаёт, чем его
// вычеркнуть.
func (s *agentSession) track(sid string, id json.RawMessage, cancel context.CancelCauseFunc) (untrack func()) {
	key, c := callKey(sid, id), &pendingCall{cancel: cancel}
	s.mu.Lock()
	s.calls[key] = append(s.calls[key], c)
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if left := slices.DeleteFunc(s.calls[key], func(p *pendingCall) bool { return p == c }); len(left) > 0 {
			s.calls[key] = left
		} else {
			delete(s.calls, key)
		}
	}
}

// cancelCall — notifications/cancelled: клиент отказался от своего запроса
// requestId. Отменяется вызов этого агента с этим id в том же сеансе
// (Mcp-Session-Id; у клиента без сеанса — среди вызовов без сеанса), ждущий
// или идущий. Id, которого там нет или который там сейчас не один (два
// клиента без сеанса с одним токеном), уведомление не трогает: MCP разрешает
// его пропустить, а отменить чужой вызов хуже, чем не отменить свой.
//
// Вызовы ищутся у того, кто прислал уведомление: двое, кого назвал один чат,
// — двое (у каждого своё s), хотя токен у них один.
func (h *HTTP) cancelCall(s *agentSession, who caller, sid string, body []byte) {
	var n struct {
		Params struct {
			RequestID json.RawMessage `json:"requestId"`
			Reason    string          `json:"reason"`
		} `json:"params"`
	}
	json.Unmarshal(body, &n)
	id := n.Params.RequestID
	if len(id) == 0 || string(id) == "null" {
		return
	}
	var c *pendingCall
	s.mu.Lock()
	if list := s.calls[callKey(sid, id)]; len(list) == 1 {
		c = list[0]
	}
	s.mu.Unlock()
	if c == nil {
		h.log.Info("a cancellation for no single call of the agent was ignored", who.with("request", quote(string(id)))...)
		return
	}
	why := "the client sent notifications/cancelled"
	if r := cutText(n.Params.Reason, 200); r != "" {
		why += " (" + r + ")"
	}
	c.cancel(errors.New(why))
}

// callKey — вызов в учёте отмены: сеанс и id запроса (как в JSON).
func callKey(sid string, id json.RawMessage) string { return sid + "\n" + string(id) }

// newSessionID — Mcp-Session-Id: 16 случайных байт в base64url — видимый
// ASCII, как велит спецификация.
func newSessionID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// cutText — s не длиннее n байт и без битых знаков UTF-8: причину отмены
// пишет клиент, а она идёт в журнал и квитанцию.
func cutText(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	return strings.ToValidUTF8(s, "")
}

// CloseIdle закрывает соединения с системой агентов, у которых не было
// вызовов дольше IdleClose; агент, чей вызов идёт, не трогается. Следующий
// вызов откроет новое (у PostgreSQL — и снова проверит роль).
func (h *HTTP) CloseIdle() {
	if h.cfg.IdleClose <= 0 {
		return
	}
	now := h.now()
	for _, s := range h.list() {
		select {
		case s.turn <- struct{}{}:
		default:
			continue // вызов идёт
		}
		if !s.core.Idle() && now.Sub(s.used) >= h.cfg.IdleClose {
			h.shut(s)
		}
		<-s.turn
	}
}

// Drain — служба останавливается: вызовы, ждущие очереди агента, получают
// 503 и не начинаются, идущие доходят до конца (P-528). Без этого остановка
// ждала бы всю очередь, а вызов из неё мог начаться уже после SIGTERM.
func (h *HTTP) Drain() { h.drainOnce.Do(func() { close(h.drain) }) }

// draining — Drain уже был.
func (h *HTTP) draining() bool {
	select {
	case <-h.drain:
		return true
	default:
		return false
	}
}

// Close закрывает соединения всех агентов, дождавшись их вызовов; новые
// вызовы получают 503.
func (h *HTTP) Close() {
	h.mu.Lock()
	h.closed = true
	h.mu.Unlock()
	for _, s := range h.list() {
		s.turn <- struct{}{}
		h.shut(s)
		<-s.turn
	}
}

// envelope — то в сообщении, что сверяется с заголовками.
type envelope struct {
	ID     json.RawMessage
	Method string
	Params struct {
		Name string                     `json:"name"`
		URI  string                     `json:"uri"`
		Meta map[string]json.RawMessage `json:"_meta"`
		// ClientInfo — кто клиент прежней ревизии: только у initialize.
		ClientInfo json.RawMessage `json:"clientInfo"`
	}
}

// envelopeOf разбирает сообщение. modern — версия протокола в _meta (ревизия
// 2026-07-28); её значение сверяется с заголовком, а знает ли её сервер,
// решает Handle (-32022).
func envelopeOf(body []byte) (msg envelope, modern bool, err *rpcError) {
	var top struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	if json.Unmarshal(body, &top) != nil || top.JSONRPC != "2.0" || top.Method == "" {
		return msg, false, &rpcError{Code: -32700, Message: "parse error: the body must be one JSON-RPC 2.0 request or notification"}
	}
	msg.ID, msg.Method = top.ID, top.Method
	json.Unmarshal(top.Params, &msg.Params) // params не объект — сверять нечего, решит Handle
	_, modern = msg.Params.Meta[metaVersion]
	return msg, modern, nil
}

// checkHeaders сверяет заголовки HTTP с телом (спецификация 2026-07-28,
// «Server Validation»). Современному запросу заголовки обязательны; прежнему
// — нет, но присланные тоже должны сходиться с телом: на них мог решать
// посредник.
func checkHeaders(hdr http.Header, msg envelope, modern bool) *rpcError {
	mismatch := func(what string) *rpcError {
		return &rpcError{Code: HeaderMismatch, Message: "Header mismatch: " + what}
	}
	version, hasVersion := headerValue(hdr, "MCP-Protocol-Version")
	if modern {
		var body string
		json.Unmarshal(msg.Params.Meta[metaVersion], &body)
		switch {
		case !hasVersion:
			return mismatch("the MCP-Protocol-Version header is missing")
		case version != body:
			return mismatch("MCP-Protocol-Version " + quote(version) + " does not match the protocol version in _meta " + quote(body))
		}
	} else if hasVersion && msg.Method != "initialize" {
		// Прежняя ревизия: версию в заголовке клиент шлёт после initialize — на
		// нём самом версию решает тело.
		switch {
		case version == modernVersion:
			return mismatch("MCP-Protocol-Version " + modernVersion + " needs the protocol version in the request's _meta")
		case !slices.Contains(legacyVersions, version):
			return &rpcError{Code: -32022, Message: "Unsupported protocol version",
				Data: map[string]any{"supported": append([]string{modernVersion}, legacyVersions...), "requested": version}}
		}
	}
	method, hasMethod := headerValue(hdr, "Mcp-Method")
	switch {
	case modern && !hasMethod:
		return mismatch("the Mcp-Method header is missing")
	case hasMethod && method != msg.Method:
		return mismatch("Mcp-Method " + quote(method) + " does not match the method " + quote(msg.Method))
	}
	var want string
	switch msg.Method {
	case "tools/call", "prompts/get":
		want = msg.Params.Name
	case "resources/read":
		want = msg.Params.URI
	default:
		return nil
	}
	raw, hasName := headerValue(hdr, "Mcp-Name")
	switch {
	case modern && !hasName:
		return mismatch("the Mcp-Name header is missing")
	case !hasName:
		return nil
	}
	name, ok := decodeHeader(raw)
	switch {
	case !ok:
		return mismatch("the Mcp-Name header is not valid Base64 inside =?base64?…?=")
	case name != want:
		return mismatch("Mcp-Name " + quote(name) + " does not match " + quote(want))
	}
	return nil
}

// headerValue — значение заголовка, если он есть (единственный).
func headerValue(hdr http.Header, name string) (string, bool) {
	v := hdr.Values(name)
	if len(v) == 0 {
		return "", false
	}
	return strings.TrimSpace(v[0]), true
}

// decodeHeader снимает кодировку значения заголовка «=?base64?…?=»: так клиент
// шлёт имя, которое не уложить в ASCII заголовка.
func decodeHeader(v string) (string, bool) {
	inner, ok := strings.CutPrefix(v, "=?base64?")
	if !ok {
		return v, true
	}
	inner, ok = strings.CutSuffix(inner, "?=")
	if !ok {
		return "", false
	}
	b, err := base64.StdEncoding.DecodeString(inner)
	if err != nil {
		return "", false
	}
	return string(b), true
}

func quote(s string) string {
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	b, _ := json.Marshal(s)
	return string(b)
}

// statusOf — код HTTP ответа сервера. Ошибки разбора, версии и заголовков —
// 400, неизвестный метод в современной ревизии — 404 (у прежних — 200 с
// ошибкой JSON-RPC, как их клиенты и ждут); прочие ошибки JSON-RPC, ошибки
// инструментов и результаты — 200.
func statusOf(out []byte, modern bool) int {
	var m struct {
		Error *struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(out, &m) != nil || m.Error == nil {
		return http.StatusOK
	}
	switch m.Error.Code {
	case -32700, -32022, HeaderMismatch:
		return http.StatusBadRequest
	case -32601:
		if modern {
			return http.StatusNotFound
		}
	}
	return http.StatusOK
}

// writeRPC отдаёт сообщение JSON-RPC.
func writeRPC(w http.ResponseWriter, status int, msg []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	w.Write(append(msg, '\n'))
}
