package mcp1c

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/approval/approvaltest"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/llmgate"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore/coretest"
)

// fake1C — подставная 1С: HTTP-сервис расширения «Улики» по тому же
// договору, что в experiments/1c-journal/ext, в памяти.
type fake1C struct {
	sys *coretest.System // договор ядра: изменение дошло (Change), фиксация (Commit)
	srv *httptest.Server

	mu                 sync.Mutex
	user               string // кем 1С считает вошедшего
	admin, interactive bool
	levels             []string          // уровни журнала регистрации в /self; nil — поля нет (старое расширение)
	done               map[string]answer // зафиксированные и закрытые номера
	rows               int               // сколько строк считает действие; 0 — по числу операций
	fail               string            // 1С откатит действие с этой ошибкой
	down               bool              // связь потеряна: всё, что приходит, обрывается
	fenceDown          bool              // обрывается только fence: /self и остальное отвечают
	loseAnswer         bool              // действие фиксируется, ответ теряется
	dropBefore         bool              // запрос действия обрывается раньше, чем 1С за него взялась
	conflict           bool              // номер действия уже занят: 409 с прежним исходом committed
	wrongID            bool              // 1С отвечает о другом действии
	proxy              string            // "before" или "after" фиксации — веб-сервер отвечает 502 не от сервиса
	actions            []map[string]any  // что приходило в /action
	calls              []string          // все вызовы: метод и путь
}

func newFake(t *testing.T, sys *coretest.System) *fake1C {
	f := &fake1C{sys: sys, user: "esmcp", done: map[string]answer{}, levels: []string{"information", "warning", "error"}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

// hang — обрыв: соединение закрывается без ответа.
func hang(w http.ResponseWriter) {
	conn, _, err := w.(http.Hijacker).Hijack()
	if err == nil {
		conn.Close()
	}
}

func (f *fake1C) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	down, me := f.down, f.user
	f.mu.Unlock()
	if down {
		hang(w)
		return
	}
	if u, _, ok := r.BasicAuth(); !ok || u != "esmcp" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/hs/es")
	switch {
	case r.Method == http.MethodGet && path == "/self":
		f.mu.Lock()
		me := map[string]any{"service": "evidencestore-1c", "version": "1", "user": me, "admin": f.admin, "interactive": f.interactive}
		if f.levels != nil {
			me["log_levels"] = f.levels
		}
		writeJSON(w, 200, me)
		f.mu.Unlock()
	case r.Method == http.MethodPost && path == "/query":
		var req struct {
			Text  string `json:"text"`
			Limit int    `json:"limit"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		if !strings.HasPrefix(req.Text, "ВЫБРАТЬ") {
			writeJSON(w, 400, map[string]any{"error": "{(1, 1)}: Синтаксическая ошибка"})
			return
		}
		rows := [][]any{{"Хлеб"}, {"Молоко"}, {"Сыр"}}
		trunc := false
		if req.Limit < len(rows) {
			rows, trunc = rows[:req.Limit], true
		}
		writeJSON(w, 200, map[string]any{"columns": []string{"Наименование"}, "rows": rows, "truncated": trunc})
	case r.Method == http.MethodGet && path == "/schema":
		writeJSON(w, 200, map[string]any{"objects": []any{map[string]any{"type": "Справочник.Товары", "synonym": "Товары"}}})
	case r.Method == http.MethodPost && path == "/action":
		f.action(w, r)
	case r.Method == http.MethodPost && strings.HasPrefix(path, "/fence/"):
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.fenceDown {
			hang(w)
			return
		}
		id := strings.TrimPrefix(path, "/fence/")
		a, ok := f.done[id]
		if !ok {
			a = answer{ActionID: id, Outcome: "fenced"}
			f.done[id] = a
		}
		writeJSON(w, 200, a)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fake1C) action(w http.ResponseWriter, r *http.Request) {
	var req map[string]any
	json.NewDecoder(r.Body).Decode(&req)
	id, _ := req["action_id"].(string)
	budget := -1
	if b, ok := req["budget"].(float64); ok {
		budget = int(b)
	}
	ops, _ := req["ops"].([]any)
	f.mu.Lock()
	f.actions = append(f.actions, req)
	prev, used := f.done[id]
	drop, conflict, wrongID, proxy := f.dropBefore, f.conflict, f.wrongID, f.proxy
	f.mu.Unlock()
	if drop {
		hang(w)
		return
	}
	if proxy == "before" {
		w.WriteHeader(http.StatusBadGateway)
		w.Write([]byte("<html>502 Bad Gateway</html>"))
		return
	}
	if conflict {
		f.mu.Lock()
		f.done[id] = answer{ActionID: id, Outcome: "committed", Rows: 7}
		f.mu.Unlock()
		writeJSON(w, http.StatusConflict, answer{ActionID: id, Outcome: "committed", Rows: 7, Error: "this action_id has already been used"})
		return
	}
	if wrongID {
		writeJSON(w, 200, answer{ActionID: id + "-other", Outcome: "committed", Rows: 1})
		return
	}
	if used {
		prev.Error = "this action_id has already been used: the action was not run again"
		writeJSON(w, http.StatusConflict, prev)
		return
	}
	if f.sys != nil {
		if err := f.sys.Change(); err != nil {
			writeJSON(w, 200, answer{ActionID: id, Outcome: "failed", Error: err.Error()})
			return
		}
	}
	f.mu.Lock()
	rows, fail := f.rows, f.fail
	f.mu.Unlock()
	if rows == 0 {
		rows = len(ops)
	}
	if budget >= 0 && rows > budget {
		writeJSON(w, 200, answer{ActionID: id, Outcome: "refused", Rows: rows, Budget: &budget, Error: "the action changes more rows than its budget"})
		return
	}
	if fail != "" {
		writeJSON(w, 200, answer{ActionID: id, Outcome: "failed", Error: fail})
		return
	}
	if f.sys != nil {
		if err := f.sys.Commit(); err != nil {
			f.mu.Lock()
			f.down = true
			f.mu.Unlock()
			hang(w)
			return
		}
	}
	f.mu.Lock()
	f.done[id] = answer{ActionID: id, Outcome: "committed", Rows: rows}
	lose := f.loseAnswer
	f.mu.Unlock()
	if lose {
		hang(w)
		return
	}
	if proxy == "after" {
		w.WriteHeader(http.StatusBadGateway)
		w.Write([]byte("<html>502 Bad Gateway</html>"))
		return
	}
	writeJSON(w, 200, answer{ActionID: id, Outcome: "committed", Rows: rows,
		Changes: []Change{{Op: "create", Type: "Справочник.Товары", Ref: "59876596-f19d-11f1-877d-fe6b02300d51", Presentation: "Хлеб"}}})
}

func (f *fake1C) sent() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]any(nil), f.actions...)
}

// env — сервер над подставной 1С с файлом квитанций.
type env struct {
	f   *fake1C
	s   *Server
	key ed25519.PrivateKey
	rp  string
}

func newEnv(t *testing.T, cfg Config) env {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := newFake(t, nil)
	rp := filepath.Join(t.TempDir(), "receipts.jsonl")
	cfg.Agent, cfg.URL, cfg.User = "support-bot", f.srv.URL+"/hs/es", "esmcp"
	cfg.ReceiptsPath, cfg.HeadPath, cfg.Key, cfg.Gateway = rp, rp+".head", key, "esmcp-1c"
	return env{f: f, s: New(cfg, nil), key: key, rp: rp}
}

// call — tools/call инструмента name: текст ответа и isError; nil-ответ — "", false, false.
func (e env) call(t *testing.T, ctx context.Context, name, args string) (string, bool, bool) {
	t.Helper()
	out := e.s.Core().HandleContext(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+name+`","arguments":`+args+`}}`))
	if out == nil {
		return "", false, false
	}
	var m struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal(out, &m); err != nil || len(m.Result.Content) != 1 {
		t.Fatalf("not a result of tools/call: %v %s", err, out)
	}
	return m.Result.Content[0].Text, m.Result.IsError, true
}

// bodies — тела квитанций для сообщений тестов.
func bodies(rs []rec) string {
	var b strings.Builder
	for _, r := range rs {
		b.WriteString(r.Step + " " + string(r.Body) + "\n")
	}
	return b.String()
}

type rec struct {
	gateway.Receipt
	body Receipt
}

func (e env) receipts(t *testing.T) []rec {
	t.Helper()
	data, err := os.ReadFile(e.rp)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	var out []rec
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		r, err := gateway.ParseReceipt([]byte(line))
		if err != nil || r.Verify(e.key.Public().(ed25519.PublicKey)) != nil {
			t.Fatalf("not a receipt of the server: %v %s", err, line)
		}
		x := rec{Receipt: r}
		if err := json.Unmarshal(r.Body, &x.body); err != nil {
			t.Fatal(err)
		}
		out = append(out, x)
	}
	return out
}

const ops = `{"ops":[{"op":"create","type":"Справочник.Товары","fields":{"Наименование":"Хлеб"}}],"reason":"a new product"}`

func TestCoreContract(t *testing.T) {
	coretest.Run(t, coretest.Adapter{
		New: func(t *testing.T, agent string, r mcpcore.Receipts, lim mcpcore.Limits, log *slog.Logger, sys *coretest.System) *mcpcore.Core {
			f := newFake(t, sys)
			return New(Config{Agent: agent, URL: f.srv.URL + "/hs/es", User: "esmcp", Approvals: sys.Approvals,
				ReceiptsPath: r.Path, HeadPath: r.Head, Key: r.Key, Gateway: r.Gateway,
				RowLimit: lim.RowLimit, ActionsPerMinute: lim.ActionsPerMinute, WindowRows: lim.WindowRows, Window: lim.Window}, log).Core()
		},
		Tool: "execute", Args: ops, OneCall: true,
	})
}

func TestExecuteCommitted(t *testing.T) {
	e := newEnv(t, Config{Source: "1c-journal"})
	text, isErr, _ := e.call(t, context.Background(), "execute", ops)
	if isErr {
		t.Fatal(text)
	}
	var ans struct {
		ActionID string   `json:"action_id"`
		Outcome  string   `json:"outcome"`
		Rows     int      `json:"rows"`
		Changes  []Change `json:"changes"`
	}
	json.Unmarshal([]byte(text), &ans)
	if ans.Outcome != "committed" || ans.Rows != 1 || len(ans.Changes) != 1 || ans.ActionID == "" {
		t.Fatalf("the answer: %s", text)
	}
	sent := e.f.sent()
	if len(sent) != 1 || sent[0]["action_id"] != ans.ActionID || sent[0]["agent"] != "support-bot" || sent[0]["budget"] != float64(-1) {
		t.Fatalf("1C got %v", sent)
	}
	rs := e.receipts(t)
	if len(rs) != 2 || rs[0].Step != alert.StepIntent || len(rs[0].Refs) != 1 ||
		rs[0].Refs[0] != (gateway.Ref{Source: "1c-journal", Subject: ans.ActionID}) || rs[0].body.Outcome != mcpcore.OutcomePending ||
		string(rs[0].body.Ops) == "" || rs[0].body.Reason != "a new product" || rs[0].body.User != "esmcp" {
		t.Fatalf("the intent: %s", bodies(rs))
	}
	if o := rs[1]; o.Step != alert.StepOutcome || o.body.Outcome != "committed" || o.body.Rows != 1 || len(o.body.Changes) != 1 ||
		o.body.Changes[0].Presentation != "Хлеб" {
		t.Fatalf("the outcome: %+v", o.body)
	}
}

func TestBudget(t *testing.T) {
	t.Run("row limit", func(t *testing.T) {
		e := newEnv(t, Config{RowLimit: 2})
		e.f.rows = 3
		text, isErr, _ := e.call(t, context.Background(), "execute", ops)
		if !isErr || !strings.Contains(text, "at most 2") || strings.Count(text, "nothing changed") != 1 {
			t.Fatalf("%v %s", isErr, text)
		}
		if b := e.f.sent()[0]["budget"]; b != float64(2) {
			t.Fatalf("the budget sent to 1C: %v", b)
		}
		rs := e.receipts(t)
		if o := rs[len(rs)-1].body; o.Outcome != "refused" || o.Cause != mcpcore.CauseRowLimit || o.Rows != 3 {
			t.Fatalf("the outcome: %+v", o.Action)
		}
	})
	t.Run("window", func(t *testing.T) {
		e := newEnv(t, Config{WindowRows: 5, Window: 10 * 60e9})
		e.f.rows = 4
		if text, isErr, _ := e.call(t, context.Background(), "execute", ops); isErr {
			t.Fatal(text)
		}
		text, isErr, _ := e.call(t, context.Background(), "execute", ops)
		if !isErr || !strings.Contains(text, "more than 5 rows") {
			t.Fatalf("%v %s", isErr, text)
		}
		if b := e.f.sent()[1]["budget"]; b != float64(1) {
			t.Fatalf("the budget of the second action: %v; want 5-4", b)
		}
		rs := e.receipts(t)
		if o := rs[len(rs)-1].body; o.Outcome != "refused" || o.Cause != mcpcore.CauseWindowRows {
			t.Fatalf("the outcome: %+v", o.Action)
		}
	})
}

func TestLostAnswer(t *testing.T) {
	t.Run("committed before the answer was lost", func(t *testing.T) {
		e := newEnv(t, Config{})
		e.f.loseAnswer = true
		text, isErr, _ := e.call(t, context.Background(), "execute", ops)
		if isErr {
			t.Fatalf("the fence says committed, the answer says: %s", text)
		}
		rs := e.receipts(t)
		if o := rs[len(rs)-1].body; o.Outcome != "committed" || o.Rows != 1 {
			t.Fatalf("the outcome: %+v", o.Action)
		}
	})
	t.Run("lost before 1C took it", func(t *testing.T) {
		e := newEnv(t, Config{})
		e.f.dropBefore = true
		text, isErr, _ := e.call(t, context.Background(), "execute", ops)
		if !isErr || !strings.Contains(text, "did not run and will not") {
			t.Fatalf("%v %s", isErr, text)
		}
		rs := e.receipts(t)
		if o := rs[len(rs)-1].body; o.Outcome != "failed" || o.Cause != "" {
			t.Fatalf("the outcome: %+v", o.Action)
		}
		// Номер закрыт: то же действие, дойди оно до 1С позже, не пойдёт.
		e.f.dropBefore = false
		if a := e.f.done[rs[0].body.ActionID]; a.Outcome != "fenced" {
			t.Fatalf("the action id was not fenced: %+v", a)
		}
	})
	t.Run("1C stopped before the action was sent", func(t *testing.T) {
		e := newEnv(t, Config{RowLimit: 5, WindowRows: 10, Window: time.Hour})
		// Соединения нет — ничего не ушло: исход известен, людей не зовут, и
		// в счёт окна действие не идёт. Раньше исход был unknown.
		e.s.beforeSend = e.f.srv.Close
		text, isErr, _ := e.call(t, context.Background(), "execute", ops)
		if !isErr || !strings.Contains(text, "1C could not be reached, so nothing was sent and nothing changed") || strings.Contains(text, "may have been committed") {
			t.Fatalf("%v %s", isErr, text)
		}
		if o := lastOutcome(t, e); o.Outcome != "failed" || o.Cause != "" || o.Rows != 0 {
			t.Fatalf("the outcome: %+v", o.Action)
		}
	})
	t.Run("1C is gone", func(t *testing.T) {
		e := newEnv(t, Config{})
		e.f.dropBefore, e.f.down = true, false
		// Обрыв на действии, и на закрытие номера 1С тоже не отвечает.
		e.f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/self") {
				e.f.serve(w, r)
				return
			}
			hang(w)
		})
		text, isErr, _ := e.call(t, context.Background(), "execute", ops)
		if !isErr || !strings.Contains(text, "Do not repeat it") {
			t.Fatalf("%v %s", isErr, text)
		}
		// Тревоги о квитанциях 1С нет (вход сборщика для 1С их не читает):
		// агенту — позвать человека, а не «операторы оповещены» (P-636).
		if !strings.Contains(text, "ask a person to check the action") || strings.Contains(text, "alert") {
			t.Fatalf("the agent is promised an alert: %s", text)
		}
		rs := e.receipts(t)
		if o := rs[len(rs)-1].body; o.Outcome != "unknown" || o.Cause != mcpcore.CauseUnknown {
			t.Fatalf("the outcome: %+v", o.Action)
		}
	})
}

// Соединение с 1С — своё на каждый запрос: простаивающее веб-сервер мог уже
// закрыть, и действие, которое до 1С не дошло, выглядело бы оборванным (P-1014).
func TestAConnectionForEachRequest(t *testing.T) {
	for _, given := range []bool{false, true} {
		cfg := Config{}
		if given { // клиент из настроек esmcp (свой CA)
			cfg.HTTP = &http.Client{Transport: new(http.Transport)}
		}
		e := newEnv(t, cfg)
		var mu sync.Mutex
		seen, kept := 0, []string{}
		e.f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			if seen++; !r.Close {
				kept = append(kept, r.URL.Path)
			}
			mu.Unlock()
			e.f.serve(w, r)
		})
		if text, isErr, _ := e.call(t, context.Background(), "execute", ops); isErr {
			t.Fatal(text)
		}
		if mu.Lock(); seen < 2 || len(kept) > 0 {
			t.Fatalf("given %v: %d requests, the connection is kept after %v", given, seen, kept)
		}
		mu.Unlock()
	}
}

// Описание execute с пределом строк не обещает агенту тревоги людям: у 1С её
// нет (P-636).
func TestToolsPromiseNoAlert(t *testing.T) {
	e := newEnv(t, Config{RowLimit: 10, WindowRows: 100, Window: time.Hour, ActionsPerMinute: 5})
	raw, _ := json.Marshal(e.s.Tools())
	if !strings.Contains(string(raw), "One action may change at most 10 rows") || strings.Contains(string(raw), "alert") {
		t.Fatalf("%s", raw)
	}
}

func TestSharedUser(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(f *fake1C)
		want string
	}{
		{"admin", func(f *fake1C) { f.admin = true }, "administrative rights"},
		{"interactive", func(f *fake1C) { f.interactive = true }, "can start a 1C client"},
		{"another user", func(f *fake1C) { f.user = "Администратор" }, `not as "esmcp"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, Config{})
			c.set(e.f)
			text, isErr, _ := e.call(t, context.Background(), "execute", ops)
			if !isErr || !strings.Contains(text, c.want) {
				t.Fatalf("%v %s", isErr, text)
			}
			if len(e.f.sent()) != 0 {
				t.Fatal("the action went to 1C")
			}
			read, isErr, _ := e.call(t, context.Background(), "query", `{"text":"ВЫБРАТЬ 1"}`)
			if !isErr || !strings.Contains(read, c.want) {
				t.Fatalf("query: %v %s", isErr, read)
			}
			rs := e.receipts(t)
			for i, said := range []string{text, read} { // номер квитанции — в словах модели (P-1186)
				if raw, _ := json.Marshal(said); !slices.Equal(llmgate.ActionsIn(raw), []string{rs[i].body.ActionID}) {
					t.Errorf("call %d names no receipt %s: %s", i+1, rs[i].body.ActionID, said)
				}
			}
			if len(rs) != 2 || rs[0].body.Cause != mcpcore.CauseRole || !rs[0].body.Alerted || rs[1].body.Cause != mcpcore.CauseRole {
				t.Fatalf("receipts: %s", bodies(rs))
			}
		})
	}
}

func TestCancelBeforeSend(t *testing.T) {
	e := newEnv(t, Config{})
	ctx, cancel := context.WithCancelCause(context.Background())
	e.s.beforeSend = func() { cancel(errors.New("the client closed the connection")) }
	if _, _, answered := e.call(t, ctx, "execute", ops); answered {
		t.Fatal("a cancelled call was answered")
	}
	if len(e.f.sent()) != 0 {
		t.Fatal("the action went to 1C after the client gave up")
	}
	rs := e.receipts(t)
	if len(rs) != 2 || rs[1].body.Outcome != "failed" || rs[1].body.Cause != mcpcore.CauseCancelled {
		t.Fatalf("receipts: %s", bodies(rs))
	}
}

// Людям понадобилось остановить агентов, когда намерение уже записано, а в 1С ещё ничего не
// ушло: не уходит (DECISIONS, п. 164).
func TestStopBeforeSend(t *testing.T) {
	desk := approvaltest.New(t)
	src := desk.Source()
	e := newEnv(t, Config{Approvals: &mcpcore.Approvals{Source: src, Stops: src.Stops()}})
	e.s.beforeSend = func() { desk.Stop(t, "director", "", true, time.Now()) }
	if text, isErr, _ := e.call(t, context.Background(), "execute", ops); !isErr || !strings.Contains(text, "director has stopped all agents") {
		t.Fatalf("%v %s", isErr, text)
	}
	if len(e.f.sent()) != 0 {
		t.Fatal("the action went to 1C after the agents were stopped")
	}
	rs := e.receipts(t)
	if len(rs) != 2 || rs[1].body.Outcome != "refused" || rs[1].body.Cause != mcpcore.CauseStopped {
		t.Fatalf("receipts: %s", bodies(rs))
	}
}

func TestQuery(t *testing.T) {
	e := newEnv(t, Config{MaxRows: 2})
	text, isErr, _ := e.call(t, context.Background(), "query", `{"text":"ВЫБРАТЬ Наименование ИЗ Справочник.Товары","limit":50}`)
	if isErr {
		t.Fatal(text)
	}
	var res struct {
		Columns   []string
		Rows      [][]any
		Truncated bool
	}
	json.Unmarshal([]byte(text), &res)
	if len(res.Rows) != 2 || !res.Truncated || res.Columns[0] != "Наименование" {
		t.Fatalf("%s", text)
	}
	// 1С отдала больше, чем просили: агенту — не больше предела.
	e.f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/query") {
			writeJSON(w, http.StatusOK, map[string]any{"columns": []string{"Наименование"}, "rows": [][]any{{"1"}, {"2"}, {"3"}, {"4"}}})
			return
		}
		e.f.serve(w, r)
	})
	text, isErr, _ = e.call(t, context.Background(), "query", `{"text":"ВЫБРАТЬ 1"}`)
	res.Rows, res.Truncated = nil, false
	json.Unmarshal([]byte(text), &res)
	if isErr || len(res.Rows) != 2 || !res.Truncated {
		t.Fatalf("1C answered more rows than asked: %v %s", isErr, text)
	}
	e.f.srv.Config.Handler = http.HandlerFunc(e.f.serve)
	if text, isErr, _ := e.call(t, context.Background(), "query", `{"text":"SELECT 1"}`); !isErr || !strings.Contains(text, "Синтаксическая ошибка") {
		t.Fatalf("%v %s", isErr, text)
	}
	if text, isErr, _ := e.call(t, context.Background(), "schema", `{}`); isErr || !strings.Contains(text, "Справочник.Товары") {
		t.Fatalf("%v %s", isErr, text)
	}
	// Чтение действием не считается: квитанций нет (как у PostgreSQL).
	if rs := e.receipts(t); len(rs) != 0 {
		t.Fatalf("receipts of reads: %s", bodies(rs))
	}
	// Пользователь сверен один раз за checkEvery, а не на каждый вызов.
	n := 0
	for _, c := range e.f.calls {
		if strings.HasSuffix(c, "/self") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d checks of the user in %v", n, e.f.calls)
	}
}

func TestUnauthorized(t *testing.T) {
	e := newEnv(t, Config{})
	e.s.c.user = "nobody"
	text, isErr, _ := e.call(t, context.Background(), "execute", ops)
	if !isErr || !strings.Contains(text, `did not accept the server's user "nobody" (401)`) {
		t.Fatalf("%v %s", isErr, text)
	}
	if len(e.f.sent()) != 0 {
		t.Fatal("the action went to 1C")
	}
}

func TestOps(t *testing.T) {
	e := newEnv(t, Config{})
	for _, args := range []string{`{"ops":[],"reason":"x"}`, `{"ops":{"op":"create"},"reason":"x"}`, `{"reason":"x"}`} {
		if text, isErr, _ := e.call(t, context.Background(), "execute", args); !isErr || !strings.Contains(text, "non-empty array") {
			t.Fatalf("%s: %v %s", args, isErr, text)
		}
	}
	// Лишний аргумент назван, и что инструмент берёт — тоже (P-909).
	for tool, c := range map[string][2]string{
		"execute": {`{"operations":[{"op":"create"}],"reason":"x"}`, "The call has \"operations\", and `execute` has no such argument: it takes ops, reason"},
		"query":   {`{"query":"ВЫБРАТЬ 1"}`, "text is empty: give the text of a query in the 1C query language. The call has \"query\", and `query` has no such argument: it takes limit, params, text"},
	} {
		if text, isErr, _ := e.call(t, context.Background(), tool, c[0]); !isErr || !strings.Contains(text, c[1]) {
			t.Errorf("%s: %v %s", tool, isErr, text)
		}
	}
	long := `{"ops":[{"op":"create","type":"Справочник.Товары"}],"reason":"` + strings.Repeat("x", maxReason+1) + `"}`
	if text, isErr, _ := e.call(t, context.Background(), "execute", long); !isErr || !strings.Contains(text, "at most 2000") {
		t.Fatalf("a long reason: %v %s", isErr, text)
	}
	if len(e.receipts(t)) != 0 || len(e.f.sent()) != 0 {
		t.Fatal("a call without operations left a receipt or went to 1C")
	}
}

func TestOutcomeBodyShort(t *testing.T) {
	big := make([]map[string]any, 300)
	for i := range big {
		big[i] = map[string]any{"op": "create", "type": "Справочник.Товары", "fields": map[string]any{"Наименование": strings.Repeat("х", 20)}}
	}
	opsJSON, _ := json.Marshal(big)
	rc := Receipt{Ops: opsJSON, Changes: make([]Change, 300)}
	var out Receipt
	json.Unmarshal(rc.JSON(true), &out)
	if out.Ops != nil || len(out.OpsSHA256) != 64 || len(out.Changes) != maxChangesInOutcome || out.ChangesMore != 200 {
		t.Fatalf("the outcome body: ops %d, sha %q, changes %d, more %d", len(out.Ops), out.OpsSHA256, len(out.Changes), out.ChangesMore)
	}
	json.Unmarshal(rc.JSON(false), &out)
	if len(out.Ops) == 0 || len(out.Changes) != 300 {
		t.Fatal("the intent body lost its operations")
	}
}

// TestAnswersNotTaken — ответ 1С, которому верить нельзя: номер уже был
// (409), ответ о другом действии, 502 веб-сервера до и после фиксации.
func TestAnswersNotTaken(t *testing.T) {
	last := func(e env) Receipt {
		rs := e.receipts(t)
		return rs[len(rs)-1].body
	}
	t.Run("the request reached 1C twice", func(t *testing.T) {
		// 409 со своим номером и committed — тот же запрос, повторённый по
		// дороге: действие зафиксировано первым разом. Исход — из ответа, без
		// fence: номер уже решён.
		e := newEnv(t, Config{})
		e.f.conflict = true
		if text, isErr, _ := e.call(t, context.Background(), "execute", ops); isErr {
			t.Fatalf("%s", text)
		}
		if o := last(e); o.Outcome != "committed" || o.Rows != 7 || e.fenced() {
			t.Fatalf("%+v, fence %v", o.Action, e.fenced())
		}
	})
	t.Run("an answer about another action", func(t *testing.T) {
		e := newEnv(t, Config{})
		e.f.wrongID = true
		text, isErr, _ := e.call(t, context.Background(), "execute", ops)
		if !isErr || !strings.Contains(text, "did not run and will not") {
			t.Fatalf("%v %s", isErr, text)
		}
		if o := last(e); o.Outcome != "failed" {
			t.Fatalf("%+v", o.Action)
		}
	})
	t.Run("502 before the commit", func(t *testing.T) {
		e := newEnv(t, Config{})
		e.f.proxy = "before"
		text, isErr, _ := e.call(t, context.Background(), "execute", ops)
		if !isErr || !strings.Contains(text, "did not run and will not") {
			t.Fatalf("%v %s", isErr, text)
		}
	})
	t.Run("502 after the commit", func(t *testing.T) {
		e := newEnv(t, Config{})
		e.f.proxy = "after"
		text, isErr, _ := e.call(t, context.Background(), "execute", ops)
		if isErr {
			t.Fatalf("1C committed, the web server answered 502, and the action was taken as not done: %s", text)
		}
		if o := last(e); o.Outcome != "committed" || o.Rows != 1 {
			t.Fatalf("%+v", o.Action)
		}
	})
}

// TestSwitchingProtocols — на ответ 101 net/http отдаёт само соединение, и срок
// запроса на его чтение не действует: вызов висел бы вечно, держа замок
// действий агента. Это не ответ 1С: исход выясняет fence, как при обрыве.
func TestSwitchingProtocols(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.Read(make([]byte, 64<<10))
		io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		io.Copy(io.Discard, conn)
	}()
	c := &client{base: "http://" + ln.Addr().String(), http: &http.Client{}}
	done := make(chan error, 1)
	go func() {
		_, err := c.call(context.Background(), time.Second, http.MethodPost, "/execute", map[string]any{}, nil)
		done <- err
	}()
	select {
	case err := <-done:
		if lost := new(lostError); !errors.As(err, &lost) || !strings.Contains(err.Error(), "1C answered 101") {
			t.Errorf("%v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the call hangs")
	}
}

// TestFencedID — номер закрыт fence раньше, чем дошёл запрос действия: 409 с
// fenced — действие не шло.
func TestFencedID(t *testing.T) {
	e := newEnv(t, Config{})
	e.f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/action") {
			var req map[string]any
			json.NewDecoder(r.Body).Decode(&req)
			writeJSON(w, http.StatusConflict, answer{ActionID: req["action_id"].(string), Outcome: "fenced"})
			return
		}
		e.f.serve(w, r)
	})
	text, isErr, _ := e.call(t, context.Background(), "execute", ops)
	if !isErr || !strings.Contains(text, "closed the action") {
		t.Fatalf("%v %s", isErr, text)
	}
	rs := e.receipts(t)
	if o := rs[len(rs)-1].body; o.Outcome != "failed" {
		t.Fatalf("%+v", o.Action)
	}
}

// onAction — подставная 1С отвечает на /action функцией fn (номер действия —
// из запроса); прочие вызовы — как обычно.
func (e env) onAction(fn func(w http.ResponseWriter, id string)) {
	e.f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/action") {
			var req map[string]any
			json.NewDecoder(r.Body).Decode(&req)
			e.f.mu.Lock()
			e.f.calls = append(e.f.calls, r.Method+" "+r.URL.Path)
			e.f.mu.Unlock()
			id, _ := req["action_id"].(string)
			fn(w, id)
			return
		}
		e.f.serve(w, r)
	})
}

func (e env) fenced() bool {
	e.f.mu.Lock()
	defer e.f.mu.Unlock()
	for _, c := range e.f.calls {
		if strings.Contains(c, "/fence/") {
			return true
		}
	}
	return false
}

func lastOutcome(t *testing.T, e env) Receipt {
	t.Helper()
	rs := e.receipts(t)
	if len(rs) == 0 {
		t.Fatal("no receipts")
	}
	return rs[len(rs)-1].body
}

// TestAnswers — прочие ответы 1С на действие: что агенту и что в квитанции.
func TestAnswers(t *testing.T) {
	t.Run("1C rolled the action back", func(t *testing.T) {
		// Откат сверяется fence: номер закрыт, другой раз действие не пойдёт.
		e := newEnv(t, Config{})
		e.f.fail = "Товары: значение поля Цена не помещается"
		text, isErr, _ := e.call(t, context.Background(), "execute", ops)
		if !isErr || !strings.Contains(text, "1C: Товары: значение поля Цена не помещается") {
			t.Fatalf("%v %s", isErr, text)
		}
		if o := lastOutcome(t, e); o.Outcome != "failed" || o.Rows != 0 || !e.fenced() {
			t.Fatalf("%+v, fence %v", o.Action, e.fenced())
		}
	})
	t.Run("1C did not take the action", func(t *testing.T) {
		// 400 с ошибкой сервиса: 1С за действие не бралась — не fence.
		e := newEnv(t, Config{})
		e.onAction(func(w http.ResponseWriter, id string) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "ops[0]: no type Справочник.Нет"})
		})
		text, isErr, _ := e.call(t, context.Background(), "execute", ops)
		if !isErr || !strings.Contains(text, "1C: ops[0]: no type Справочник.Нет") || e.fenced() {
			t.Fatalf("%v %s, fence %v", isErr, text, e.fenced())
		}
		if o := lastOutcome(t, e); o.Outcome != "failed" {
			t.Fatalf("%+v", o.Action)
		}
	})
	t.Run("the user may not call the action", func(t *testing.T) {
		e := newEnv(t, Config{})
		e.onAction(func(w http.ResponseWriter, id string) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "Нарушение прав доступа!"})
		})
		text, isErr, _ := e.call(t, context.Background(), "execute", ops)
		if !isErr || !strings.Contains(text, "1C refused (403): Нарушение прав доступа!") || e.fenced() {
			t.Fatalf("%v %s", isErr, text)
		}
	})
	t.Run("409 about another action", func(t *testing.T) {
		e := newEnv(t, Config{})
		e.onAction(func(w http.ResponseWriter, id string) {
			writeJSON(w, http.StatusConflict, answer{ActionID: id + "-other", Outcome: "committed", Rows: 3})
		})
		text, isErr, _ := e.call(t, context.Background(), "execute", ops)
		if !isErr || !strings.Contains(text, "did not run and will not") {
			t.Fatalf("%v %s", isErr, text)
		}
		if o := lastOutcome(t, e); o.Outcome != "failed" || o.Rows != 0 {
			t.Fatalf("%+v", o.Action)
		}
	})
	t.Run("an outcome 1C does not have", func(t *testing.T) {
		e := newEnv(t, Config{})
		e.onAction(func(w http.ResponseWriter, id string) {
			writeJSON(w, http.StatusOK, answer{ActionID: id, Outcome: "maybe"})
		})
		text, isErr, _ := e.call(t, context.Background(), "execute", ops)
		if !isErr || !strings.Contains(text, "did not run and will not") || !e.fenced() {
			t.Fatalf("%v %s", isErr, text)
		}
	})
	t.Run("the answer broke off after the commit", func(t *testing.T) {
		// Заголовок пришёл, тело оборвалось: исход — от fence.
		e := newEnv(t, Config{})
		e.onAction(func(w http.ResponseWriter, id string) {
			e.f.mu.Lock()
			e.f.done[id] = answer{ActionID: id, Outcome: "committed", Rows: 2}
			e.f.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", "1000")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"action_id":"` + id + `","outc`))
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		})
		text, isErr, _ := e.call(t, context.Background(), "execute", ops)
		if isErr {
			t.Fatalf("%s", text)
		}
		if o := lastOutcome(t, e); o.Outcome != "committed" || o.Rows != 2 {
			t.Fatalf("%+v", o.Action)
		}
	})
	for _, c := range []struct {
		name  string
		fence answer
	}{
		{"the fence answers an outcome it does not have", answer{Outcome: "none"}},
		{"the fence answers about another action", answer{ActionID: "other", Outcome: "committed", Rows: 1}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, Config{})
			e.f.loseAnswer = true
			e.f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.Contains(r.URL.Path, "/fence/") {
					a := c.fence
					if a.ActionID == "" {
						a.ActionID = strings.TrimPrefix(r.URL.Path, "/hs/es/fence/")
					}
					writeJSON(w, http.StatusOK, a)
					return
				}
				e.f.serve(w, r)
			})
			text, isErr, _ := e.call(t, context.Background(), "execute", ops)
			if !isErr || !strings.Contains(text, "Do not repeat it") {
				t.Fatalf("%v %s", isErr, text)
			}
			if o := lastOutcome(t, e); o.Outcome != "unknown" {
				t.Fatalf("%+v", o.Action)
			}
		})
	}
}

// TestCancelAfterSend — клиент ушёл, пока 1С делала действие: сервер ждёт
// ответа 1С, а не бросает вызов (тогда — fence и, у долгого действия,
// unknown, P-590); ответ потерян — номер всё равно закрывается.
func TestCancelAfterSend(t *testing.T) {
	for _, lose := range []bool{false, true} {
		name := "the answer comes"
		if lose {
			name = "the answer is lost"
		}
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, Config{})
			ctx, cancel := context.WithCancelCause(context.Background())
			defer cancel(nil)
			e.onAction(func(w http.ResponseWriter, id string) {
				cancel(errors.New("the client closed the connection"))
				time.Sleep(50 * time.Millisecond) // 1С ещё делает действие
				e.f.mu.Lock()
				e.f.done[id] = answer{ActionID: id, Outcome: "committed", Rows: 1}
				e.f.mu.Unlock()
				if lose {
					hang(w)
					return
				}
				writeJSON(w, http.StatusOK, answer{ActionID: id, Outcome: "committed", Rows: 1})
			})
			e.call(t, ctx, "execute", ops)
			if o := lastOutcome(t, e); o.Outcome != "committed" || o.Rows != 1 {
				t.Fatalf("%+v", o.Action)
			}
			if !lose && e.fenced() {
				t.Fatal("the server did not wait for the answer of 1C: it gave up the call with the client and asked the fence")
			}
		})
	}
}

// TestNotTheService — по адресу сервера отвечает не расширение «Улики».
func TestNotTheService(t *testing.T) {
	e := newEnv(t, Config{})
	e.f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/self") {
			writeJSON(w, http.StatusOK, map[string]any{"service": "something-else", "user": "esmcp"})
			return
		}
		e.f.serve(w, r)
	})
	text, isErr, _ := e.call(t, context.Background(), "execute", ops)
	if !isErr || !strings.Contains(text, "is not the service of the evidencestore extension") || len(e.f.sent()) != 0 {
		t.Fatalf("%v %s", isErr, text)
	}
}

// TestRecheck — права пользователя 1С меняет администратор: сервер сверяет
// его снова не позже чем через checkEvery.
func TestRecheck(t *testing.T) {
	e := newEnv(t, Config{})
	t0 := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	now := t0
	e.s.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	at := func(d time.Duration) { mu.Lock(); now = t0.Add(d); mu.Unlock() }
	q := `{"text":"ВЫБРАТЬ 1"}`
	if text, isErr, _ := e.call(t, context.Background(), "query", q); isErr {
		t.Fatal(text)
	}
	e.f.mu.Lock()
	e.f.admin = true
	e.f.mu.Unlock()
	at(checkEvery / 2)
	if text, isErr, _ := e.call(t, context.Background(), "query", q); isErr {
		t.Fatalf("checked again before checkEvery: %s", text)
	}
	at(checkEvery + time.Second)
	if text, isErr, _ := e.call(t, context.Background(), "query", q); !isErr || !strings.Contains(text, "administrative rights") {
		t.Fatalf("not checked again after checkEvery: %v %s", isErr, text)
	}
}
