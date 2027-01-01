package mcpcore

// ПРОТОКОЛ. JSON-RPC 2.0 по stdio, сообщение на строку; по сети — тот же
// Handle под транспортом Streamable HTTP (http.go, п. 67). Сервер двух эпох
// (спецификация MCP, «Versioning and Compatibility»): запрос с версией в _meta
// обслуживается без состояния по ревизии 2026-07-28 (server/discover,
// resultType, ошибка -32022 на чужую версию); запрос initialize включает
// прежний порядок с рукопожатием (ревизии 2024-11-05 … 2025-11-25).
//
// ОТМЕНА (п. 68). Клиент сетевого режима отказывается от вызова, оборвав
// соединение или прислав notifications/cancelled (HandleContext): адаптер
// останавливает вызов там, где это ещё ничего не фиксирует, и ответа нет.
// По stdio вызов идёт до конца, как прежде; отменить можно только ожидание
// решения человека (await.go): действие в нём ещё не началось.
//
// ПАНИКА (P-610). Паника в вызове — в адаптере или в ядре — не роняет сервер
// и не держит агента: вызов отвечает ошибкой JSON-RPC, в журнал сервера —
// ERROR со стеком, соединение адаптера с системой закрывается (Close): у
// PostgreSQL открытая транзакция действия откатывается вместе с ним, и
// следующий вызов не продолжит её.

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Версии протокола. Современная несёт версию в каждом запросе, прежние —
// договариваются один раз в initialize.
const (
	modernVersion = "2026-07-28"
	metaVersion   = "io.modelcontextprotocol/protocolVersion"
	metaClient    = "io.modelcontextprotocol/clientInfo"
	metaServer    = "io.modelcontextprotocol/serverInfo"
)

var legacyVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// noAnswer — от dispatch: вызов отменён клиентом (ErrCancelled), ответа нет.
var noAnswer = &rpcError{}

// ErrCancelled — клиент отказался от вызова (HandleContext): оборвал
// соединение или прислал notifications/cancelled. Вызов остановлен там, где
// это ещё ничего не фиксирует, и ответа на него нет.
var ErrCancelled = errors.New("the call was cancelled")

// Stopped — клиент отказался от вызова ctx: ErrCancelled и то, как он
// отказался (причина отмены ctx). nil — не отказывался; ctx nil — вызов не
// из HandleContext.
func Stopped(ctx context.Context) error {
	if ctx == nil || ctx.Err() == nil {
		return nil
	}
	if why := context.Cause(ctx); why != nil && !errors.Is(why, context.Canceled) {
		return fmt.Errorf("%w: %v", ErrCancelled, why)
	}
	return ErrCancelled
}

// UnknownTool — у адаптера нет инструмента с этим именем: агенту — ошибка
// JSON-RPC (-32602), а не результат с isError.
type UnknownTool string

func (e UnknownTool) Error() string { return "unknown tool: " + string(e) }

// Serve читает запросы из in и пишет ответы в out, пока in не закроют:
// закрытый ввод — сигнал клиента завершаться.
func (c *Core) Serve(in io.Reader, out io.Writer) error {
	turn := new(sync.Mutex)
	turn.Lock()
	return c.ServeTurn(in, out, turn)
}

// ServeTurn — Serve, у которого очередь вызовов видна зовущему: turn занят,
// пока вызов идёт, и свободен, пока сервер ждёт строку. Зовущий отдаёт его
// занятым; остановке сервера довольно взять его, чтобы идущий вызов дописал
// исход.
//
// Вызовы идут по одному, кроме тех, что ждут решения человека (await.go): они
// ждут рядом, сервер тем временем читает дальше, а решено — вызов берёт
// очередь, как прочие.
func (c *Core) ServeTurn(in io.Reader, out io.Writer, turn *sync.Mutex) error {
	ctx, cancel := context.WithCancel(context.Background())
	w := &stdioWaits{c: c, out: out, turn: turn, ctx: ctx, calls: map[string]context.CancelCauseFunc{}}
	defer func() {
		// Ввод закрыт — клиента нет: ждать решения некому, а вызов, который уже
		// пошёл, доходит до конца.
		cancel()
		turn.Unlock()
		w.running.Wait()
		turn.Lock()
	}()
	r := bufio.NewReaderSize(turnReader{in, turn}, 1<<20)
	for {
		line, err := r.ReadBytes('\n')
		if len(strings.TrimSpace(string(line))) > 0 {
			if h := c.hold(line); h == nil || !w.start(line, h) {
				if resp := c.Handle(line); resp != nil {
					if werr := w.write(resp); werr != nil {
						return werr
					}
				}
				w.cancelled(line)
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// turnReader — ввод сервера по stdio: пока он ждёт строку, очередь свободна;
// пока строка (вызов) обрабатывается и ответ пишется — занята.
type turnReader struct {
	r    io.Reader
	turn *sync.Mutex
}

func (t turnReader) Read(p []byte) (int, error) {
	t.turn.Unlock()
	defer t.turn.Lock()
	return t.r.Read(p)
}

// stdioWaits — вызовы сервера по stdio, которые ждут решения человека.
type stdioWaits struct {
	c       *Core
	turn    *sync.Mutex
	ctx     context.Context // жив, пока жив ввод
	running sync.WaitGroup

	// Замки разные: клиент, который не читает вывод, держит пишущего, а сервер
	// тем временем читает его строки — и отмену среди них.
	outMu sync.Mutex // строки вывода не перемешиваются
	out   io.Writer
	mu    sync.Mutex
	calls map[string]context.CancelCauseFunc // id запроса → его отмена
}

func (w *stdioWaits) write(msg []byte) error {
	w.outMu.Lock()
	defer w.outMu.Unlock()
	_, err := w.out.Write(append(msg, '\n'))
	return err
}

// start отправляет вызов line ждать решения; false — ждущих уже много или
// запрос с тем же id уже ждёт: вызов идёт сразу.
func (w *stdioWaits) start(line []byte, h *held) bool {
	name := cmp.Or(h.client, clientName(w.c.client))
	if name == claudeCode && h.token != nil {
		h.patient(-1)
	}
	id := string(h.id)
	ctx, cancel := context.WithCancelCause(w.ctx)
	w.mu.Lock()
	_, same := w.calls[id]
	full := len(w.calls) >= maxHeld
	if !same && !full {
		w.calls[id] = cancel
	}
	w.mu.Unlock()
	if same || full {
		cancel(nil)
		return false
	}
	w.running.Add(1)
	go func() {
		defer w.running.Done()
		defer cancel(nil)
		began, n := time.Now(), 0
		err := h.wait(ctx, nil, func() error {
			n++
			if msg := h.progress(n); msg != nil {
				return w.write(msg)
			}
			return nil
		})
		w.turn.Lock()
		defer w.turn.Unlock()
		w.mu.Lock()
		delete(w.calls, id)
		w.mu.Unlock()
		if err != nil || ctx.Err() != nil {
			return // клиент отказался или ушёл: ответа нет, изменения тоже
		}
		if resp := w.c.HandleContext(withWaited(context.Background(), time.Since(began)), line); resp != nil {
			w.write(resp)
		}
	}()
	return true
}

// cancelled — line отменяет ждущий вызов (notifications/cancelled): ожидание
// кончено, ответа на него не будет.
func (w *stdioWaits) cancelled(line []byte) {
	var n struct {
		Method string `json:"method"`
		Params struct {
			RequestID json.RawMessage `json:"requestId"`
		} `json:"params"`
	}
	if json.Unmarshal(line, &n) != nil || n.Method != "notifications/cancelled" {
		return
	}
	w.mu.Lock()
	cancel := w.calls[string(n.Params.RequestID)]
	w.mu.Unlock()
	if cancel != nil {
		cancel(errors.New("the client sent notifications/cancelled"))
	}
}

// clientName — имя клиента MCP из сведений о нём (clientInfo).
func clientName(info json.RawMessage) string {
	var c struct {
		Name string `json:"name"`
	}
	json.Unmarshal(info, &c)
	return c.Name
}

// Handle отвечает на одно сообщение. nil — отвечать нечего (уведомление).
func (c *Core) Handle(line []byte) []byte { return c.HandleContext(context.Background(), line) }

// HandleContext — Handle для вызова, от которого клиент может отказаться
// (сетевой режим, http.go): ctx отменён — вызов останавливается там, где это
// ещё ничего не фиксирует, — до фиксации действия, — и ответа нет (nil): на
// отменённый запрос MCP не отвечает. Отказ пришёл позже — вызов идёт до конца
// и отвечает как обычно: действие зафиксировано, и сказать надо правду.
func (c *Core) HandleContext(ctx context.Context, line []byte) (out []byte) {
	var req request
	defer func() {
		if p := recover(); p != nil {
			out = c.failed(req, p)
		}
	}()
	c.via, c.talk = viaOf(ctx), talkIn(ctx)
	if info, ok := clientOf(ctx); ok {
		c.client = info
	}
	// Правила — раз на запрос: весь вызов идёт по одному ответу (п. 118).
	if c.cfg.Rules != nil {
		g := c.cfg.Rules()
		c.grant = &g
		defer func() { c.grant = nil }()
	}
	if err := json.Unmarshal(line, &req); err != nil || req.JSONRPC != "2.0" || req.Method == "" {
		return reply(nil, nil, &rpcError{Code: -32700, Message: "parse error: expected one JSON-RPC 2.0 message per line"})
	}
	if len(req.ID) == 0 || string(req.ID) == "null" {
		return nil // уведомление: notifications/initialized, notifications/cancelled
	}
	var params struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	json.Unmarshal(req.Params, &params)
	modern := false
	if v, ok := params.Meta[metaVersion]; ok {
		var version string
		json.Unmarshal(v, &version)
		if version != modernVersion {
			return reply(req.ID, nil, &rpcError{Code: -32022, Message: "Unsupported protocol version",
				Data: map[string]any{"supported": append([]string{modernVersion}, legacyVersions...), "requested": version}})
		}
		modern = true
		if ci, ok := params.Meta[metaClient]; ok {
			c.client = clientInfo(ci)
		}
	}
	result, rerr := c.dispatch(ctx, req, modern)
	if rerr == noAnswer {
		return nil
	}
	if rerr != nil {
		return reply(req.ID, nil, rerr)
	}
	if modern {
		// Результат современной ревизии: вид результата и кто отвечает.
		result["resultType"] = "complete"
		result["_meta"] = map[string]any{metaServer: c.serverInfo()}
	}
	return reply(req.ID, result, nil)
}

func reply(id json.RawMessage, result any, e *rpcError) []byte {
	if id == nil {
		id = json.RawMessage("null")
	}
	msg := map[string]any{"jsonrpc": "2.0", "id": id}
	if e != nil {
		msg["error"] = e
	} else {
		msg["result"] = result
	}
	out, _ := json.Marshal(msg)
	return out
}

// ErrInternal — вызов оборвала паника внутри сервера (P-610).
var ErrInternal = errors.New("the server failed inside this call: an internal error, written to the server's log")

// failed — ответ на вызов req, который оборвала паника p. Сервер идёт
// дальше: ERROR со стеком в журнал сервера, соединение адаптера с системой
// закрывается — у PostgreSQL открытая транзакция действия откатывается, а не
// достаётся следующему вызову; агенту — ошибка JSON-RPC (-32603). Было ли это
// действием и дошло ли оно до системы, ядро не знает: агенту — не повторять.
func (c *Core) failed(req request, p any) []byte {
	var call struct {
		Name string `json:"name"`
	}
	if req.Method == "tools/call" {
		json.Unmarshal(req.Params, &call)
	}
	c.log.Error("a call failed inside the server: it is answered with an error, the connection to the system is closed, and the server goes on",
		"method", req.Method, "tool", call.Name, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
	c.adapter.Close()
	// Если это было действие, его намерение — без исхода: следующее действие
	// агента сначала спросит систему, чем оно кончилось (settle.go).
	return reply(req.ID, nil, &rpcError{Code: -32603, Message: ErrInternal.Error() +
		". If it was an action, its outcome is not known yet: do not repeat it; ask a person to check it"})
}

func (c *Core) serverInfo() map[string]string {
	info := c.adapter.Info()
	return map[string]string{"name": info.Name, "version": info.Version}
}

func (c *Core) dispatch(ctx context.Context, req request, modern bool) (map[string]any, *rpcError) {
	switch req.Method {
	case "server/discover":
		return map[string]any{
			"supportedVersions": append([]string{modernVersion}, legacyVersions...),
			"capabilities":      map[string]any{"tools": map[string]any{}},
			"instructions":      c.adapter.Info().Instructions,
			"ttlMs":             3_600_000, "cacheScope": "public",
		}, nil
	case "initialize":
		var p struct {
			ProtocolVersion string          `json:"protocolVersion"`
			ClientInfo      json.RawMessage `json:"clientInfo"`
		}
		json.Unmarshal(req.Params, &p)
		version := legacyVersions[0]
		if slices.Contains(legacyVersions, p.ProtocolVersion) {
			version = p.ProtocolVersion // знакомую версию клиента повторяем, иначе предлагаем свою последнюю
		}
		if len(p.ClientInfo) > 0 {
			c.client = clientInfo(p.ClientInfo)
		}
		return map[string]any{"protocolVersion": version, "capabilities": map[string]any{"tools": map[string]any{}},
			"serverInfo": c.serverInfo(), "instructions": c.adapter.Info().Instructions}, nil
	case "ping":
		if modern {
			break // в ревизии 2026-07-28 ping убран
		}
		return map[string]any{}, nil
	case "tools/list":
		res := map[string]any{"tools": c.tools()}
		if modern {
			res["ttlMs"], res["cacheScope"] = 3_600_000, "public"
			if c.cfg.Rules != nil {
				// Список — по правилу агента: у каждого свой, и правка файла
				// правил меняет его без перезапуска.
				res["ttlMs"], res["cacheScope"] = 60_000, "private"
			}
		}
		return res, nil
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || p.Name == "" {
			return nil, &rpcError{Code: -32602, Message: "tools/call: params need a tool name"}
		}
		result, done := resultFailed, c.cfg.Stats.call(p.Name, c.has(p.Name))
		defer func() { done(result) }() // и у вызова, который оборвала паника
		why := c.halt(p.Name, p.Arguments)
		if why == nil {
			why = c.gate(p.Name, p.Arguments)
		}
		if why != nil {
			result = resultError
			return map[string]any{"content": []map[string]string{{"type": "text", "text": why.Error()}}, "isError": true}, nil
		}
		text, err := c.adapter.Call(ctx, p.Name, p.Arguments)
		if errors.Is(err, ErrCancelled) {
			// Клиент отказался от вызова, и вызов остановлен: ответ ему не нужен.
			result = resultCancelled
			return nil, noAnswer
		}
		var unknown UnknownTool
		if errors.As(err, &unknown) {
			result = resultError
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		// Ошибка исполнения — результат с isError: её видит модель и может поправиться.
		if err != nil {
			result = resultError
			return map[string]any{"content": []map[string]string{{"type": "text", "text": err.Error()}}, "isError": true}, nil
		}
		result = resultOK
		return map[string]any{"content": []map[string]string{{"type": "text", "text": text}}, "isError": false}, nil
	}
	return nil, &rpcError{Code: -32601, Message: "method not found: " + req.Method}
}

// clientInfo — сведения о клиенте MCP для квитанции: имя и версия,
// каждое не длиннее 200 байт. Их шлёт сам агент, и в мегабайты они делали
// строку тревоги «слишком длинной» (dropped) вместо настоящей — как причина
// действия до своего предела (R1, R2, T заход 3).
func clientInfo(raw json.RawMessage) json.RawMessage {
	var c struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if json.Unmarshal(raw, &c) != nil {
		return nil
	}
	cut := func(s string) string {
		for len(s) > 200 {
			_, n := utf8.DecodeLastRuneInString(s)
			s = s[:len(s)-n]
		}
		return s
	}
	out, _ := json.Marshal(map[string]string{"name": cut(c.Name), "version": cut(c.Version)})
	return out
}

// tools — инструменты адаптера, которые правило даёт агенту (п. 118): без
// правила — ни одного; с access read — без инструментов записи; без undo —
// без отката.
func (c *Core) tools() []map[string]any {
	all := c.adapter.Tools()
	g, ok := c.Grant()
	if !ok {
		return all
	}
	out := []map[string]any{}
	for _, t := range all {
		name, _ := t["name"].(string)
		if c.refusal(g, name) == "" {
			out = append(out, t)
		}
	}
	return out
}

// refusal — почему правило g не даёт инструмент tool: CauseNoRule,
// CauseReadOnly, CauseNoUndo; "" — даёт.
func (c *Core) refusal(g Grant, tool string) string {
	info := c.adapter.Info()
	switch {
	case g.Rule == 0:
		return CauseNoRule
	case slices.Contains(info.WriteTools, tool) && !g.Write:
		return CauseReadOnly
	case slices.Contains(info.UndoTools, tool) && !g.Undo:
		return CauseNoUndo
	}
	return ""
}

// gate — пускает ли правило агента к инструменту tool (п. 118). Нет —
// квитанция отказа (что агент пытался сделать — из args, Adapter.Refusal) и
// ответ агенту: вызов не идёт. nil — пускает, правил нет или инструмента у
// адаптера нет (на это ответит сам адаптер: UnknownTool).
func (c *Core) gate(tool string, args json.RawMessage) error {
	g, ok := c.Grant()
	if !ok {
		return nil
	}
	cause := c.refusal(g, tool)
	if cause == "" || !c.has(tool) {
		return nil
	}
	agent := c.adapter.Settings().Agent
	var why error
	switch cause {
	case CauseNoRule:
		why = fmt.Errorf("refused: no rule of the rules file lets %s use this server, so nothing was done. Ask your administrator for access; do not retry", agent)
	case CauseReadOnly:
		why = fmt.Errorf("refused: rule %d lets %s only read here, and %s changes data, so nothing was done. Ask your administrator if a change is needed; do not retry", g.Rule, agent, tool)
	default:
		why = fmt.Errorf("refused: rule %d does not let %s undo actions, so nothing was done. Ask a person to undo it; do not retry", g.Rule, agent)
	}
	b := c.adapter.Refusal(tool, args)
	a := b.Common()
	a.Outcome, a.Cause = "refused", cause
	c.Note(tool, b, why)
	return fmt.Errorf("action %s was %w", a.ActionID, why)
}
