package mcphttp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore/coretest"
)

// webhook — ключ подставной CRM: лежит в адресе, как у вебхука Битрикс24.
const webhook = "s3cr3t+w3bh00k"

// crmFile — описание подставной CRM.
const crmFile = `{
  "name": "crm", "about": "Deals of the sales department.", "error": "/error_description",
  "refused": {"/error": ["QUERY_LIMIT_EXCEEDED"]}, "key_refused": {"X-Login-Reason": ["FAILED", "DENIED"]},
  "tools": {
    "get_deal": {
      "kind": "read", "about": "Read a deal by its number", "args": {"id": "integer"},
      "request": {"method": "POST", "path": "crm.deal.get", "body": {"id": "{id}"}},
      "result": "/result", "show": ["ID", "TITLE", "STAGE_ID", "OPPORTUNITY", "OPENED", "CLOSEDATE", "COMMENTS"]
    },
    "list_deals": {
      "kind": "read", "args": {"stage": {"type": "string", "optional": true}, "start": {"type": "integer", "optional": true}},
      "request": {"method": "POST", "path": "crm.deal.list", "body": {"filter": {"STAGE_ID": "{stage}"}, "start": "{start}"}},
      "result": "/result", "more": "/next", "show": ["ID", "TITLE"]
    },
    "update_deal": {
      "kind": "update", "about": "Change a deal", "read": "get_deal",
      "args": {"id": "integer", "fields": {"TITLE": "string", "STAGE_ID": {"type": "string", "about": "The stage"}, "OPPORTUNITY": "number",
        "OPENED": "boolean", "CLOSEDATE": "date", "COMMENTS": {"type": "string", "absent_when_empty": true}}},
      "request": {"method": "POST", "path": "crm.deal.update", "body": {"id": "{id}", "fields": "{fields}"}},
      "ok": {"/result": true}
    }
  }
}`

// crm — подставная CRM с привычками Битрикс24: числа отдаёт строками, флаги —
// Y и N, дату — с временем, незнакомое поле молча пропускает. mode — где и как
// ломается изменение.
type crm struct {
	t   *testing.T
	srv *httptest.Server
	sys *coretest.System // договор ядра; nil — нет

	mu      sync.Mutex
	deal    map[string]any
	mode    string
	getCode int // чем ответить на чтение вместо записи; 0 — записью
	// stranger — заголовок X-Login-Reason каждого ответа. Кроме OK, это «ключ не
	// принят», и CRM отвечает как незнакомцу: сделки нет, список пуст, код 200.
	stranger string
	next     any                   // место next в ответе со списком; nil — его нет
	updates  int                   // сколько изменений пришло
	reads    int                   // сколько чтений
	bodies   []string              // тела изменений, как пришли
	onRead   func(n int) (ok bool) // перед n-м чтением: false — оборвать ответ
}

func newCRM(t *testing.T, sys *coretest.System) *crm {
	c := &crm{t: t, sys: sys, deal: map[string]any{"ID": "410", "TITLE": "Ромашка", "STAGE_ID": "NEW", "OPPORTUNITY": "1000.00",
		"OPENED": "N", "CLOSEDATE": "2026-12-25T03:00:00+05:00", "PHONE": "+7 700 000 00 00"}}
	c.srv = httptest.NewServer(http.HandlerFunc(c.serve))
	t.Cleanup(c.srv.Close)
	return c
}

func (c *crm) set(k string, v any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deal[k] = v
}

// turnAway — с этого ответа ключ не принимают (who — слово заголовка); "" и OK —
// снова принимают.
func (c *crm) turnAway(who string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stranger = who
}

func (c *crm) count() (reads, updates int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reads, c.updates
}

// apply — изменение дошло до записи: значения ложатся, как их хранит CRM.
func (c *crm) apply(fields map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, v := range fields {
		switch x := v.(type) {
		case bool:
			v = map[bool]string{true: "Y", false: "N"}[x]
		case json.Number:
			f, _ := x.Float64()
			v = fmt.Sprintf("%.2f", f)
		}
		if k == "CLOSEDATE" && v != nil {
			v = fmt.Sprint(v) + "T03:00:00+05:00"
		}
		c.deal[k] = v
	}
}

// cut обрывает соединение без ответа.
func cut(w http.ResponseWriter) {
	if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
		conn.Close()
	}
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func readBody(r *http.Request) (map[string]any, string) {
	var b strings.Builder
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	dec.UseNumber()
	var v map[string]any
	_ = dec.Decode(&v)
	_ = json.NewEncoder(&b).Encode(v)
	return v, strings.TrimSpace(b.String())
}

func (c *crm) serve(w http.ResponseWriter, r *http.Request) {
	path, ok := strings.CutPrefix(r.URL.Path, "/rest/1/"+webhook+"/")
	if !ok {
		reply(w, 401, map[string]any{"error": "NO_AUTH_FOUND", "error_description": "Wrong authorization data in " + r.URL.Path})
		return
	}
	body, raw := readBody(r)
	fields, _ := body["fields"].(map[string]any)
	c.mu.Lock()
	who, next := c.stranger, c.next
	c.mu.Unlock()
	if who != "" {
		w.Header().Set("x-login-reason", who)
	}
	if who != "" && who != "OK" {
		if path == "crm.deal.list" {
			reply(w, 200, map[string]any{"result": []any{}})
		} else {
			reply(w, 404, map[string]any{"error": "", "error_description": "the deal does not exist or you may not see it"})
		}
		return
	}
	switch path {
	case "crm.deal.get":
		c.mu.Lock()
		c.reads++
		n, hook := c.reads, c.onRead
		c.mu.Unlock()
		if hook != nil && !hook(n) {
			cut(w)
			return
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.getCode != 0 {
			reply(w, c.getCode, map[string]any{"error": "", "error_description": "no deal for you"})
			return
		}
		if fmt.Sprint(body["id"]) != fmt.Sprint(c.deal["ID"]) {
			reply(w, 400, map[string]any{"error": "", "error_description": "Not found"})
			return
		}
		reply(w, 200, map[string]any{"result": maps.Clone(c.deal), "time": map[string]any{"duration": 0.01}})
	case "crm.deal.list":
		list := []any{}
		for i := range 5 {
			list = append(list, map[string]any{"ID": fmt.Sprint(i + 1), "TITLE": fmt.Sprintf("deal %d %v", i+1, body["filter"]), "SECRET": "x"})
		}
		out := map[string]any{"result": list}
		if next != nil {
			out["next"] = next
		}
		reply(w, 200, out)
	case "crm.deal.update":
		c.mu.Lock()
		c.updates++
		c.bodies = append(c.bodies, raw)
		mode := c.mode
		c.mu.Unlock()
		if c.sys != nil {
			if err := c.sys.Change(); err != nil {
				reply(w, 400, map[string]any{"error": "", "error_description": err.Error()})
				return
			}
			if err := c.sys.Commit(); err != nil {
				cut(w)
				return
			}
		}
		c.update(w, r, mode, fields)
	default:
		reply(w, 404, map[string]any{"error": "ERROR_METHOD_NOT_FOUND", "error_description": "Method not found!"})
	}
}

// update — изменение: mode говорит, где оно ломается.
func (c *crm) update(w http.ResponseWriter, r *http.Request, mode string, fields map[string]any) {
	done := map[string]any{"result": true}
	switch mode {
	case "drop before": // связь оборвалась раньше, чем запись изменилась
		cut(w)
		return
	case "drop after": // изменилась, а ответа нет
		c.apply(fields)
		cut(w)
		return
	case "late": // прокси оборвал ответ, а запрос дошёл позже
		go func() { time.Sleep(250 * time.Millisecond); c.apply(fields) }()
		cut(w)
		return
	case "slow": // изменилась, а ответ не дождались
		c.apply(fields)
		<-r.Context().Done()
		return
	case "500 before":
		reply(w, 502, map[string]any{"message": "upstream timeout"})
		return
	case "500 after":
		c.apply(fields)
		w.WriteHeader(504)
		fmt.Fprint(w, "<html>Gateway Timeout</html>")
		return
	case "refused":
		reply(w, 403, map[string]any{"error": "ACCESS_DENIED", "error_description": "Access denied"})
		return
	case "refused with 200":
		reply(w, 200, map[string]any{"error": "ERROR_CORE", "error_description": "The amount is\n wrong"})
		return
	case "limit": // отказ с кодом 503: изменения точно нет
		reply(w, 503, map[string]any{"error": "QUERY_LIMIT_EXCEEDED", "error_description": "Too many requests"})
		return
	case "408 after": // не дождался сам, а запрос принял
		c.apply(fields)
		reply(w, 408, map[string]any{"error": "TIMEOUT"})
		return
	case "ignored": // поля пропущены, а ответ — успех
		reply(w, 200, done)
		return
	case "lagging": // успех, а запись меняется чуть позже
		go func() { time.Sleep(250 * time.Millisecond); c.apply(fields) }()
		reply(w, 200, done)
		return
	case "one by one": // успех, а поля ложатся в запись по одному
		sum := fields["OPPORTUNITY"]
		delete(fields, "OPPORTUNITY")
		c.apply(fields)
		go func() { time.Sleep(20 * time.Millisecond); c.apply(map[string]any{"OPPORTUNITY": sum}) }()
		reply(w, 200, done)
		return
	case "done and refused": // и признак успеха, и признак отказа
		reply(w, 200, map[string]any{"result": true, "error": "QUERY_LIMIT_EXCEEDED"})
		return
	case "robot": // робот CRM сразу двинул стадию дальше
		c.apply(fields)
		c.set("STAGE_ID", "PREPARATION")
		reply(w, 200, done)
		return
	case "partly": // одно поле CRM не дала изменить и промолчала
		delete(fields, "OPPORTUNITY")
		c.apply(fields)
		reply(w, 200, done)
		return
	case "robot, drop": // и робот, и потерянный ответ
		c.apply(fields)
		c.set("STAGE_ID", "PREPARATION")
		cut(w)
		return
	case "result false":
		reply(w, 200, map[string]any{"result": false})
		return
	case "not JSON":
		c.apply(fields)
		fmt.Fprint(w, "<b>Warning</b>: mysqli::query()")
		return
	case "the key dies": // ключ отозвали между чтением и изменением
		c.turnAway("FAILED")
		w.Header().Set("X-Login-Reason", "FAILED")
		reply(w, 404, map[string]any{"error": "", "error_description": "the deal does not exist or you may not see it"})
		return
	case "a stranger may": // и незнакомцу менять можно: сделано, но не нами
		c.apply(fields)
		c.turnAway("FAILED")
		w.Header().Set("X-Login-Reason", "FAILED")
		reply(w, 200, done)
		return
	case "a stranger may, once": // то же, и следующий запрос ключ принимают
		c.apply(fields)
		w.Header().Set("X-Login-Reason", "FAILED")
		reply(w, 200, done)
		return
	case "the key dies, 408": // не дождался сам, а запрос принял
		c.apply(fields)
		w.Header().Set("X-Login-Reason", "FAILED")
		reply(w, 408, map[string]any{"error": "TIMEOUT"})
		return
	case "redirect":
		http.Redirect(w, r, "/rest/1/elsewhere/crm.deal.update", http.StatusTemporaryRedirect)
		return
	}
	c.apply(fields)
	reply(w, 200, done)
}

// address — где подставная CRM: ключ — в файле.
func (c *crm) address() Address {
	path := filepath.Join(c.t.TempDir(), "crm.webhook")
	if err := os.WriteFile(path, []byte(webhook+"\r\n"), 0o600); err != nil {
		c.t.Fatal(err)
	}
	return Address{BaseURL: c.srv.URL + "/rest/1/{webhook}", Secrets: map[string]string{"webhook": path}}
}

func parse(t *testing.T, file string) *Description {
	t.Helper()
	d, err := Parse([]byte(file))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// quick — короткие сроки: тесты не ждут минут.
func quick(cfg Config) Config {
	cfg.ReplyTimeout, cfg.ActionTimeout, cfg.SettleWait, cfg.SettleEvery = 2*time.Second, time.Second, 700*time.Millisecond, 50*time.Millisecond
	return cfg
}

var limits = mcpcore.Limits{RowLimit: 1, WindowRows: 50, Window: time.Hour, ActionsPerMinute: 100}

func newReceipts(t *testing.T) mcpcore.Receipts {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	return mcpcore.Receipts{Path: path, Head: path + ".head", Key: key, Gateway: "esmcp"}
}

// server — адаптер подставной CRM.
func (c *crm) server(r mcpcore.Receipts, lim mcpcore.Limits, log *slog.Logger) *Server {
	return New(quick(Config{Agent: "sales-bot", Description: parse(c.t, crmFile), Address: c.address(), Limits: lim,
		ReceiptsPath: r.Path, HeadPath: r.Head, Key: r.Key, Gateway: r.Gateway}), log)
}

// callTool — tools/call через ядро, как у клиента: текст ответа и isError.
func callTool(t *testing.T, s *Server, tool, args string) (string, bool) {
	t.Helper()
	out := s.Core().HandleContext(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+tool+`","arguments":`+args+`}}`))
	var m struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal(out, &m); err != nil || len(m.Result.Content) != 1 {
		t.Fatalf("not an answer to tools/call: %v %s", err, out)
	}
	return m.Result.Content[0].Text, m.Result.IsError
}

// kept — квитанция из файла: шаг, тело и одобрение.
type kept struct {
	Receipt
	step string
	raw  gateway.Receipt
}

func readReceipts(t *testing.T, r mcpcore.Receipts) []kept {
	t.Helper()
	data, err := os.ReadFile(r.Path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), webhook) {
		t.Errorf("the key of the system is in the receipts: %s", data)
	}
	var out []kept
	for line := range strings.Lines(string(data)) {
		rc, err := gateway.ParseReceipt([]byte(strings.TrimSpace(line)))
		if err != nil || rc.Verify(r.Key.Public().(ed25519.PublicKey)) != nil {
			t.Fatalf("not a signed receipt: %v %s", err, line)
		}
		k := kept{step: rc.Step, raw: rc}
		dec := json.NewDecoder(strings.NewReader(string(rc.Body)))
		dec.UseNumber()
		if err := dec.Decode(&k.Receipt); err != nil {
			t.Fatal(err)
		}
		out = append(out, k)
	}
	return out
}
