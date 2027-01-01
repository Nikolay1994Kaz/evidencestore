package mcpcore

// ОЖИДАНИЕ РЕШЕНИЯ ЧЕЛОВЕКА (DECISIONS, п. 128). Агент просит изменение больше
// approve_over, получает номер (Step.Ask) и сразу зовёт инструмент снова, уже с
// этим номером. Пока человек не решил, вызов ждёт здесь: транзакции нет, замка
// действий нет, и очередь агента свободна — прочие его вызовы идут. Решил —
// вызов проходит обычным путём, как только что пришедший: правило, пределы и
// само решение сверяет он (Step.UseApproval), а здесь не решается ничего.
//
// Сколько ждать, говорит настройка (Approvals.Wait) и терпение клиента: ответ,
// которого он уже не ждёт, пропал бы. Claude Code ждёт, пока ему идут
// уведомления о ходе, и через две минуты уводит вызов в фон; Codex и клиенты на
// MCP SDK по умолчанию бросают вызов через минуту — с ними ожидание короче, если
// клиент не сказал иного (WaitHeader). Не дождались — ответ «ещё не решено», и
// агент может позвать ещё раз.
//
// Клиент ушёл или отменил вызов — ожидание кончено, и изменения не будет: о нём
// никто бы не узнал. Запрос остаётся на странице esapprove.

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

const (
	// WaitHeader — заголовок запроса: сколько секунд клиент готов ждать ответа
	// на вызов. Его пишет essetup вместе с пределом вызова в настройках
	// клиента (tool_timeout_sec у Codex): сервер ждёт решения не дольше.
	WaitHeader = "X-ES-Wait"
	// shortWait — сколько ждать решения с клиентом, который не сказал, сколько
	// ждёт ответа сам: по умолчанию у Codex и у MCP SDK — минута.
	shortWait = 45 * time.Second
	// waitPoll — как часто ожидание смотрит, решено ли; waitBeat — как часто
	// клиенту и посредникам идёт знак, что вызов жив.
	waitPoll = time.Second
	waitBeat = 15 * time.Second
	// maxHeld — сколько вызовов одного агента ждут решения разом: место на
	// сервере у агента одно на все вызовы (maxAgentCalls), и ждущие не должны
	// занять его целиком. Сверх — ответ сразу.
	maxHeld = maxAgentCalls / 2
	// claudeCode — имя клиента Claude Code в clientInfo.
	claudeCode = "claude-code"
)

// errStopping — ожидание оборвала остановка сервера.
var errStopping = errors.New("the server is stopping, and nobody has decided yet: call again in the same way")

// waits — вызов с номером одобрения ждёт решения, а не отвечает сразу.
func (c *Core) waits() bool { return c.cfg.Approvals != nil && c.cfg.Approvals.Wait > 0 }

// held — вызов, который ждёт решения человека.
type held struct {
	q     ask
	id    json.RawMessage // id запроса JSON-RPC: по нему клиент вызов отменяет
	token json.RawMessage // progressToken: клиент просит говорить о ходе вызова
	// client — имя клиента из самого запроса (ревизия 2026-07-28); "" — в
	// запросе его нет.
	client string
	limit  time.Duration // ждать не дольше

	p    Approvals
	st   Settings
	seen os.FileInfo // файл решений, каким его уже прочли
}

// hold — вызов line пришёл с номером одобрения, о котором ещё не решено: его и
// ждать. nil — ждать нечего: вызов идёт обычным путём, и он же скажет, что с
// одобрением не так. Зовётся в очередь агента, как любой вызов ядра.
func (c *Core) hold(line []byte) (h *held) {
	if !c.waits() {
		return nil
	}
	defer func() {
		// Паника здесь ничего не начала: дальше — обычный путь, у него на неё
		// свой сторож (P-610).
		if p := recover(); p != nil {
			c.log.Error("a call with an approval failed before it could wait: it goes on without waiting", "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
			h = nil
		}
	}()
	var req request
	var call struct {
		Name      string                     `json:"name"`
		Arguments json.RawMessage            `json:"arguments"`
		Meta      map[string]json.RawMessage `json:"_meta"`
	}
	var args struct {
		Approval string `json:"approval"`
	}
	if json.Unmarshal(line, &req) != nil || req.Method != "tools/call" || len(req.ID) == 0 || string(req.ID) == "null" ||
		json.Unmarshal(req.Params, &call) != nil || json.Unmarshal(call.Arguments, &args) != nil || !gateway.IsActionID(args.Approval) {
		return nil
	}
	if c.cfg.Rules != nil {
		g := c.cfg.Rules()
		c.grant = &g
		defer func() { c.grant = nil }()
		if c.refusal(g, call.Name) != "" {
			return nil
		}
	}
	st := c.adapter.Settings()
	if !st.Limits.Approve {
		return nil
	}
	// То ли самое агент зовёт, о чём спросил: иначе он ждал бы решения, которое
	// ему не годится. Тело — то же, что у квитанции отказа: в нём весь текст. У
	// системы с HTTP API в отпечатке запроса есть и прежние значения записи, и
	// сверяется вызов (ask.Call): не поправил ли её кто, скажет обычный путь.
	b := c.adapter.Refusal(call.Name, call.Arguments)
	b.Common().Tool = call.Name
	sum, err := approval.Sum(b.JSON(false))
	if err != nil {
		return nil
	}
	s, err := c.current(c.now())
	if err != nil {
		return nil
	}
	q := s.asked(st.Agent, args.Approval)
	if q == nil || q.Used != "" || cmp.Or(q.Call, q.Sum) != sum {
		return nil
	}
	if d, err := c.decision(*q); d != nil || err != nil {
		return nil // уже решено или решений не прочесть: сказать это сразу
	}
	h = &held{q: *q, id: req.ID, p: *c.cfg.Approvals, st: st, limit: min(shortWait, c.cfg.Approvals.Wait)}
	if t := call.Meta["progressToken"]; len(t) > 0 && string(t) != "null" {
		h.token = t
	}
	var ci struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(call.Meta[metaClient], &ci) == nil {
		h.client = ci.Name
	}
	return h
}

// patient — клиент ждёт ответа said; меньше нуля — сколько угодно, пока ему
// идут уведомления о ходе. Дольше настройки сервера ожидание не идёт.
func (h *held) patient(said time.Duration) {
	h.limit = h.p.Wait
	if said >= 0 {
		h.limit = min(said, h.p.Wait)
	}
}

// wait ждёт решения. nil — решено или срок ожидания вышел: вызову идти дальше,
// и что с одобрением, скажет он сам. Ошибка — вызов не нужен: клиент отказался
// (причина отмены ctx), до него не дошёл знак (ошибка tell) или закрылся stop
// (errStopping). tell — знак клиенту, что вызов жив: сразу и потом раз в
// waitBeat.
func (h *held) wait(ctx context.Context, stop <-chan struct{}, tell func() error) error {
	beat := cmp.Or(h.p.beat, waitBeat)
	over := time.NewTimer(h.limit)
	defer over.Stop()
	look := time.NewTicker(cmp.Or(h.p.poll, waitPoll))
	defer look.Stop()
	for next := time.Now(); ; {
		if h.decided() {
			return nil
		}
		if now := time.Now(); !now.Before(next) {
			if err := tell(); err != nil {
				return err
			}
			next = now.Add(beat)
		}
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-stop:
			return errStopping
		case <-over.C:
			return nil
		case <-look.C:
		}
	}
}

// decided — о запросе решили: разрешили или запретили, — или агентов остановили, и ждать
// больше нечего. Файл решений читается, только когда он изменился.
func (h *held) decided() bool {
	if s, err := h.p.stopped(); s != nil && err == nil {
		return true
	}
	fi, err := os.Stat(h.p.Source.Path)
	if err != nil || h.seen != nil && os.SameFile(fi, h.seen) && fi.Size() == h.seen.Size() && fi.ModTime().Equal(h.seen.ModTime()) {
		return false // файла ещё нет или он тот же
	}
	d, err := h.p.Source.Find(h.q.ID)
	if err != nil {
		return false // не прочесть сейчас — прочтётся через секунду или скажет обычный путь
	}
	h.seen = fi
	return d != nil && h.q.decidedBy(d, h.st)
}

// progress — уведомление о ходе вызова: n растёт от одного к другому. nil —
// клиент о ходе не просил.
func (h *held) progress(n int) []byte {
	if h.token == nil {
		return nil
	}
	msg, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": "notifications/progress", "params": map[string]any{
		"progressToken": h.token, "progress": n, "message": "waiting for a person's decision on action " + h.q.ID + h.p.at(h.q.ID)}})
	return msg
}

type waitedKey struct{}

// withWaited — вызов ждал решения столько, прежде чем пойти обычным путём.
func withWaited(ctx context.Context, d time.Duration) context.Context {
	return context.WithValue(ctx, waitedKey{}, d)
}

// waitedFor — « in 45 s», « in 10 minutes»: сколько вызов прождал; "" — не ждал.
func waitedFor(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	d, _ := ctx.Value(waitedKey{}).(time.Duration)
	switch {
	case d <= 0:
		return ""
	case d < 2*time.Minute:
		return fmt.Sprintf(" in %d s", max(1, int(d.Round(time.Second)/time.Second)))
	}
	return " in " + minutes(d)
}
