package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/config"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcphttp"
)

// crmDescription — описание подставной CRM, что ниже (newDeals).
const crmDescription = `{"name": "crm", "about": "Deals of the sales department.", "error": "/error",
 "tools": {
  "get_deal": {"kind": "read", "args": {"id": "integer"}, "request": {"method": "GET", "path": "deals/{id}"}, "show": ["id", "stage", "sum"]},
  "update_deal": {"kind": "update", "read": "get_deal", "args": {"id": "integer", "fields": {"stage": "string", "sum": "number"}},
   "request": {"method": "PATCH", "path": "deals/{id}", "body": "{fields}"}, "ok": {"/id": "{id}"}}}}`

const crmKey = "webhook+s3cr3t"

// httpConfig — настройки сервера подставной CRM по адресу base; extra — ещё
// строки настроек. Файлы — в своём каталоге.
func httpConfig(t *testing.T, base, rules, extra string) string {
	t.Helper()
	dir := t.TempDir()
	for _, d := range []string{"key", "receipts"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := gateway.GenerateKey(filepath.Join(dir, "key", "esmcp.key")); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"crm.json": crmDescription, "crm.webhook": crmKey + "\n", "rules.json": rules,
		"mcp.json": `{"system": "http", "agent": "sales-bot", "service": "crm", "policy": "rules.json", "receipts": "receipts/receipts.jsonl", "key": "key/esmcp.key",
 "http": {"description": "crm.json", "base_url": "` + base + `/rest/{webhook}", "secrets": {"webhook": "crm.webhook"}, "reply_timeout": "5s", "action_timeout": "5s", "settle_wait": "1s"}` + extra + `}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, "mcp.json")
}

const writeRule = `{"rules": [{"service": "crm", "who": "*", "access": "write", "row_limit": 1, "window_rows": 50, "window": "1h"}]}`

// Настройки системы с HTTP API: пути — от файла настроек, описание разобрано, а
// чего не хватает и что лишнее — сказано до запуска.
func TestConfigHTTP(t *testing.T) {
	path := httpConfig(t, "https://crm.example.com", writeRule, "")
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(path)
	if h := c.HTTP; h.description == nil || h.description.Name != "crm" || h.Secrets["webhook"] != filepath.Join(dir, "crm.webhook") || h.Description != filepath.Join(dir, "crm.json") ||
		c.PGSource != "" || h.SettleWait.D() != time.Second {
		t.Fatalf("%+v", c.HTTP)
	}
	// Сроки настроек доходят до сервера; не названные остаются обычными.
	h := *c.HTTP
	settle := config.Duration(7 * time.Second)
	h.ActionTimeout, h.SettleWait = nil, &settle
	mc := mcphttp.Config{ActionTimeout: time.Hour}
	if h.timeouts(&mc); mc.ReplyTimeout != 5*time.Second || mc.ActionTimeout != time.Hour || mc.SettleWait != 7*time.Second {
		t.Errorf("the times of the server: %v, %v, %v", mc.ReplyTimeout, mc.ActionTimeout, mc.SettleWait)
	}
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct{ old, new, want string }{
		"no section":                      {`"http": {`, `"x": 1, "http": null, "1c": {`, `unknown field "x"`},
		"the section of another":          {`"system": "http", `, `"dsn": "host=db", `, `http is for "system": "http"`},
		"a section of 1C too":             {`"system": "http", `, `"system": "http", "1c": {}, `, `1c is for "system": "1c"`},
		"a dsn too":                       {`"system": "http", `, `"system": "http", "dsn": "host=db", `, "are for PostgreSQL"},
		"an unknown system":               {`"system": "http"`, `"system": "https"`, `system "https": "postgres", "1c" or "http"`},
		"no description":                  {`"description": "crm.json", `, ``, "http.description: name the file that describes the system"},
		"a description that is not there": {`"crm.json"`, `"none.json"`, "http.description: open"},
		"a description that is broken":    {`"crm.json"`, `"rules.json"`, `rules.json:` + "\n" + `json: unknown field "rules"`},
		"no address":                      {`"base_url": "https://crm.example.com/rest/{webhook}", `, ``, "http: base_url: the address of the system's API"},
		"an open address":                 {`https://`, `http://`, "so it must be https"},
		"a key nobody asked for":          {`"secrets": {`, `"secrets": {"token": "t", `, "secrets.token: neither the description nor base_url uses it"},
		"a key without a file":            {`"crm.webhook"`, `""`, "http.secrets.webhook: name the file with it"},
		"a timeout of nothing":            {`"5s", "settle_wait": "1s"`, `"0s", "settle_wait": "1s"`, "http.action_timeout must be positive"},
		"an unknown word":                 {`"settle_wait"`, `"settle"`, `unknown field "settle"`},
		"notify without targets":          {`"system": "http"`, `"system": "http", "notify": {}`, "notify.to: name at least one target"},
		"notify to an open address":       {`"system": "http"`, `"system": "http", "notify": {"to": [{"type": "json", "url": "http://x.example"}]}`, "url must be https://"},
	} {
		if n := strings.Count(string(good), tc.old); n != 1 {
			t.Errorf("%s: the test finds its place %d times", name, n)
			continue
		}
		p := filepath.Join(dir, "broken.json")
		if err := os.WriteFile(p, []byte(strings.Replace(string(good), tc.old, tc.new, 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadConfig(p); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want %q", name, err, tc.want)
		}
	}
	if _, err := loadConfig(write(t, `{`+common+`, "agent": "a", "notify": {"to": [{"type": "json", "url": "https://x.example"}]}}`)); err == nil || !strings.Contains(err.Error(), "the collector tells people") {
		t.Errorf("notify for PostgreSQL: %v", err)
	}
}

// esmcp -check говорит, что агент сможет в системе, откуда ключ и где правило
// значит не то, чего от него ждут; самого ключа не называет. Файл с ключом,
// который не прочесть, — ошибка.
func TestCheckHTTP(t *testing.T) {
	rules := `{"rules": [{"service": "crm", "who": "*", "access": "write", "row_limit": 10, "approve_over": 5, "window_rows": 50, "window": "1h", "undo": true}]}`
	path := httpConfig(t, "https://crm.example.com", rules, `, "owner": "petrova", "notify": {"to": [{"type": "json", "url": "https://hooks.example/secret-path"}]},
 "approvals": {"receipts": "decisions.jsonl", "gateway_key": "`+strings.Repeat("ab", 32)+`"}`)
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	if code := checkRules(c, "", &out, &errs); code != 0 {
		t.Fatalf("code %d: %s%s", code, out.String(), errs.String())
	}
	for _, want := range []string{
		"system crm, sha256 " + c.HTTP.description.Sum(),
		"update_deal (id integer): changes stage string, sum number with PATCH deals/{id} \"{fields}\"; made when /id is {id}; checked with get_deal",
		"address https://crm.example.com/rest/{webhook}", "webhook is read from " + c.HTTP.Secrets["webhook"],
		"note: rule 1: approve_over 5 asks nobody here: one call changes one record. Set approve_over to 0",
		"note: rule 1: undo does nothing here",
		"alerts: to json, the queue is " + filepath.Join(filepath.Dir(path), "receipts", "receipts.alerts", "alerts.jsonl"),
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String()+errs.String(), crmKey) || strings.Contains(out.String(), "secret-path") {
		t.Errorf("a key is told: %s%s", out.String(), errs.String())
	}
	if strings.Contains(out.String(), "http.base_url has something like a key") {
		t.Errorf("a key in a file is taken for one in the address: %s", out.String())
	}
	// Адрес вебхука, каким его даёт Битрикс24, — с ключом внутри: работает, но
	// закрыт, и сказано, где ключу место.
	raw := *c.HTTP
	raw.BaseURL, raw.Secrets = "https://example.bitrix24.kz/rest/1/k7f0a1b2c3d4e5f6/", nil
	out.Reset()
	if code := checkHTTPSystem(&Config{HTTP: &raw}, &out, &errs); code != 0 || !strings.Contains(out.String(), "address https://example.bitrix24.kz/rest/1/[hidden: the server's key]/\n") ||
		!strings.Contains(out.String(), "note: http.base_url has something like a key written right in it") || strings.Contains(out.String(), "k7f0a1") {
		t.Errorf("a key in the address: %d %s%s", code, out.String(), errs.String())
	}
	if err := os.WriteFile(c.HTTP.Secrets["webhook"], []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := checkRules(c, "", &out, &errs); code != 1 || !strings.Contains(errs.String(), "http.secrets.webhook") {
		t.Errorf("a key that is no key: %d %s", code, errs.String())
	}
}

// deals — подставная CRM: одна сделка. hold — изменение дошло и записано, а
// ответа нет, пока hold открыт.
type deals struct {
	srv *httptest.Server

	mu      sync.Mutex
	stage   string
	sum     json.Number
	updates int
	hold    chan struct{} // не nil — изменение ждёт его закрытия, не ответив
	reached chan struct{} // изменение дошло
	ignore  bool          // изменение не записывается
}

func newDeals(t *testing.T) *deals {
	d := &deals{stage: "NEW", sum: "1000.00", reached: make(chan struct{}, 10)}
	d.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/rest/"+crmKey+"/deals/410" {
			w.WriteHeader(404)
			fmt.Fprint(w, `{"error": "no such deal"}`)
			return
		}
		if r.Method == http.MethodPatch {
			var f struct {
				Stage *string      `json:"stage"`
				Sum   *json.Number `json:"sum"`
			}
			json.NewDecoder(r.Body).Decode(&f)
			d.mu.Lock()
			d.updates++
			if f.Stage != nil && !d.ignore {
				d.stage = *f.Stage
			}
			if f.Sum != nil && !d.ignore {
				d.sum = *f.Sum
			}
			hold := d.hold
			d.mu.Unlock()
			d.reached <- struct{}{}
			if hold != nil {
				<-hold
			}
			fmt.Fprint(w, `{"id": 410}`)
			return
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		fmt.Fprintf(w, `{"id": 410, "stage": %q, "sum": %s}`, d.stage, d.sum)
	}))
	t.Cleanup(d.srv.Close)
	return d
}

// TestHelperRunMain — не тест: в подпроцессе это сам esmcp с аргументами из
// ESMCP_ARGS.
func TestHelperRunMain(t *testing.T) {
	args := os.Getenv("ESMCP_ARGS")
	if args == "" {
		t.Skip("run by the tests of the program")
	}
	os.Args = append([]string{"esmcp"}, strings.Split(args, "\n")...)
	settleRetry = 200 * time.Millisecond
	main()
	os.Exit(0)
}

// process — esmcp по stdio отдельным процессом.
type process struct {
	t    *testing.T
	cmd  *exec.Cmd
	in   io.WriteCloser
	out  *bufio.Reader
	logs *syncBuffer
	id   int
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func program(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run", "^TestHelperRunMain$")
	cmd.Env = append(os.Environ(), "ESMCP_ARGS="+strings.Join(args, "\n"))
	return cmd
}

func start(t *testing.T, config string) *process {
	t.Helper()
	p := &process{t: t, cmd: program(t, "-config", config), logs: &syncBuffer{}}
	p.cmd.Stderr = p.logs
	var err error
	if p.in, err = p.cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	out, err := p.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	p.out = bufio.NewReader(out)
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		p.cmd.Process.Kill()
		p.cmd.Wait()
		if t.Failed() {
			t.Logf("the log of esmcp:\n%s", p.logs)
		}
	})
	p.ask("initialize", `{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}`)
	return p
}

func (p *process) send(method, params string) {
	p.t.Helper()
	p.id++
	if _, err := fmt.Fprintf(p.in, `{"jsonrpc":"2.0","id":%d,"method":%q,"params":%s}`+"\n", p.id, method, params); err != nil {
		p.t.Fatal(err)
	}
}

func (p *process) ask(method, params string) string {
	p.t.Helper()
	p.send(method, params)
	line, err := p.out.ReadString('\n')
	if err != nil {
		p.t.Fatalf("no answer to %s: %v\n%s", method, err, p.logs)
	}
	return line
}

// call — tools/call: текст ответа.
func (p *process) call(tool, args string) string {
	p.t.Helper()
	line := p.ask("tools/call", fmt.Sprintf(`{"name":%q,"arguments":%s}`, tool, args))
	var m struct {
		Result struct{ Content []struct{ Text string } }
	}
	if err := json.Unmarshal([]byte(line), &m); err != nil || len(m.Result.Content) != 1 {
		p.t.Fatalf("%s: %v %s", tool, err, line)
	}
	return m.Result.Content[0].Text
}

// outcomes — исходы действий из файла квитанций настроек config, по порядку.
func outcomes(t *testing.T, config string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(filepath.Dir(config), "receipts", "receipts.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(crmKey)) {
		t.Errorf("the key is in the receipts: %s", data)
	}
	var out []string
	for line := range strings.Lines(string(data)) {
		r, err := gateway.ParseReceipt([]byte(strings.TrimSpace(line)))
		if err != nil {
			t.Fatal(err)
		}
		var b gateway.Action
		if err := json.Unmarshal(r.Body, &b); err != nil {
			t.Fatal(err)
		}
		out = append(out, r.Step+" "+b.Outcome)
	}
	return out
}

// target — получатель тревог: свой адрес, что получил.
type target struct {
	srv *httptest.Server
	mu  sync.Mutex
	got []string
}

func newTarget(t *testing.T) *target {
	x := &target{}
	x.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m struct {
			Text string `json:"text"`
		}
		json.NewDecoder(r.Body).Decode(&m)
		x.mu.Lock()
		x.got = append(x.got, m.Text)
		x.mu.Unlock()
	}))
	t.Cleanup(x.srv.Close)
	return x
}

func (x *target) wait(t *testing.T, n int) []string {
	t.Helper()
	for until := time.Now().Add(15 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		x.mu.Lock()
		got := slices.Clone(x.got)
		x.mu.Unlock()
		if len(got) >= n || time.Now().After(until) {
			return got
		}
	}
}

// ⭐ Весь путь настоящей программой: esmcp по stdio, правила из файла, ключ из
// файла, подставная CRM. Изменение проходит; сервер убит посреди следующего, и
// новый запуск сам выясняет, что оно сделано; о том, чей исход неизвестен,
// человеку уходит тревога.
func TestTheProgramOverHTTP(t *testing.T) {
	crm, people := newDeals(t), newTarget(t)
	config := httpConfig(t, crm.srv.URL, writeRule, `, "notify": {"to": [{"type": "json", "url": "`+people.srv.URL+`"}]}`)
	p := start(t, config)
	if tools := p.ask("tools/list", `{}`); !strings.Contains(tools, `"update_deal"`) || !strings.Contains(tools, "At most 50 records may be changed in 1h0m0s") || strings.Contains(tools, crmKey) {
		t.Fatalf("the tools: %s", tools)
	}
	if text := p.call("get_deal", `{"id":410}`); text != `{"id":410,"stage":"NEW","sum":1000.00}` {
		t.Fatalf("the deal: %s", text)
	}
	if text := p.call("update_deal", `{"id":410,"fields":{"stage":"WON","sum":2500},"reason":"paid"}`); !strings.Contains(text, `"before":{"stage":"NEW","sum":1000.00}`) || !strings.Contains(text, `"outcome":"committed"`) {
		t.Fatalf("the change: %s", text)
	}
	<-crm.reached
	// Сервер убит, пока CRM держит ответ: изменение сделано, исхода нет.
	hold := make(chan struct{})
	crm.mu.Lock()
	crm.hold = hold
	crm.mu.Unlock()
	p.send("tools/call", `{"name":"update_deal","arguments":{"id":410,"fields":{"stage":"LOSE"},"reason":"not paid after all"}}`)
	<-crm.reached
	p.cmd.Process.Kill()
	p.cmd.Wait()
	close(hold)
	if got := outcomes(t, config); strings.Join(got, ", ") != "intent pending, outcome committed, intent pending" {
		t.Fatalf("receipts after the kill: %v", got)
	}
	crm.mu.Lock()
	crm.hold = nil
	crm.mu.Unlock()
	p = start(t, config)
	if text := p.call("actions", `{"limit":1}`); !strings.Contains(text, `"outcome":"committed"`) || !strings.Contains(text, "by reading the record back, after the action ended without its outcome receipt") {
		t.Fatalf("the action after the restart: %s", text)
	}
	// CRM говорит «сделано», а запись прежняя: неизвестно, и человека зовут.
	crm.mu.Lock()
	crm.ignore = true
	crm.mu.Unlock()
	if text := p.call("update_deal", `{"id":410,"fields":{"stage":"PREPARATION"},"reason":"the client is back"}`); !strings.Contains(text, "Do not repeat it: ask a person to check the record") {
		t.Fatalf("a change that is ignored: %s", text)
	}
	got := people.wait(t, 1)
	if len(got) != 1 || !strings.Contains(got[0], "evidencestore, MCP server crm") || !strings.Contains(got[0], "commit-unknown: the outcome of an action is not known (crm, id 410)") ||
		!strings.Contains(got[0], "agent sales-bot") || !strings.Contains(got[0], "the client is back") {
		t.Errorf("the alerts: %q", got)
	}
	if got := outcomes(t, config); strings.Join(got[3:], ", ") != "outcome committed, intent pending, outcome unknown" {
		t.Errorf("receipts: %v", got)
	}
	if crm.updates != 3 {
		t.Errorf("%d changes reached the CRM", crm.updates)
	}
	if strings.Contains(p.logs.String()+strings.Join(got, ""), crmKey) {
		t.Errorf("the key is told: %s", p.logs)
	}
}

// cutOff — изменение, которое CRM не запишет, ушло, и держит его она; отдаёт,
// чем её отпустить.
func (d *deals) cutOff(p *process, stage string) (release func()) {
	hold := make(chan struct{})
	d.mu.Lock()
	d.hold, d.ignore = hold, true
	d.mu.Unlock()
	p.send("tools/call", `{"name":"update_deal","arguments":{"id":410,"fields":{"stage":"`+stage+`"},"reason":"cut off"}}`)
	<-d.reached
	return func() {
		close(hold)
		d.mu.Lock()
		d.hold = nil
		d.mu.Unlock()
	}
}

// ⭐ Система за HTTPS, которая умеет HTTP/2, — любой облачный сервис. Свой
// центр сертификатов — из настроек или из системных.
func TestTheProgramAndHTTP2(t *testing.T) {
	for _, ca := range []string{"http.ca", "SSL_CERT_FILE"} {
		t.Run(ca, func(t *testing.T) {
			if ca == "SSL_CERT_FILE" && runtime.GOOS != "linux" {
				t.Skip("the certificates of the system are not taken from a file here")
			}
			var mu sync.Mutex
			got, stage := map[string]int{}, "NEW"
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				got[r.Method+" "+r.Proto]++
				w.Header().Set("Content-Type", "application/json")
				if r.Method == http.MethodPatch {
					stage = "WON"
				}
				fmt.Fprintf(w, `{"id": 410, "stage": %q, "sum": 1}`, stage)
			}))
			srv.EnableHTTP2 = true
			srv.StartTLS()
			defer srv.Close()
			file := filepath.Join(t.TempDir(), "ca.pem")
			if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
				t.Fatal(err)
			}
			config := httpConfig(t, srv.URL, writeRule, "")
			if ca == "http.ca" {
				text, _ := os.ReadFile(config)
				name, _ := json.Marshal(file)
				os.WriteFile(config, bytes.Replace(text, []byte(`"description": "crm.json"`), []byte(`"description": "crm.json", "ca": `+string(name)), 1), 0o600)
			} else {
				t.Setenv(ca, file)
			}
			p := start(t, config)
			if text := p.call("update_deal", `{"id":410,"fields":{"stage":"WON"},"reason":"paid"}`); !strings.Contains(text, `"outcome":"committed"`) {
				t.Errorf("the change: %s", text)
			}
			mu.Lock()
			defer mu.Unlock()
			if got["PATCH HTTP/1.1"] != 1 || got["GET HTTP/1.1"] != 2 || len(got) != 2 {
				t.Errorf("the requests: %v", got)
			}
		})
	}
}

// ⭐ Сервер убит посреди изменения и поднялся раньше системы (пропадало питание
// или сеть): он спрашивает её снова сам, пока не ответит, и людей зовёт — а не
// ждёт, пока тот же агент придёт с новым вызовом.
func TestTheSystemIsDownAtStart(t *testing.T) {
	crm, people := newDeals(t), newTarget(t)
	var down atomic.Bool
	h := crm.srv.Config.Handler
	crm.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			w.WriteHeader(503)
			return
		}
		h.ServeHTTP(w, r)
	})
	config := httpConfig(t, crm.srv.URL, writeRule, `, "notify": {"to": [{"type": "json", "url": "`+people.srv.URL+`"}]}`)
	p := start(t, config)
	release := crm.cutOff(p, "LOSE")
	p.cmd.Process.Kill()
	p.cmd.Wait()
	release()
	down.Store(true)
	p = start(t, config)
	for until := time.Now().Add(10 * time.Second); !strings.Contains(p.logs.String(), "the server asks again in the background"); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatalf("the log: %s", p.logs)
		}
	}
	if got := outcomes(t, config); strings.Join(got, ", ") != "intent pending" {
		t.Fatalf("receipts while the system is down: %v", got)
	}
	down.Store(false)
	if got := people.wait(t, 1); len(got) != 1 || !strings.Contains(got[0], "commit-unknown") || !strings.Contains(got[0], "cut off in the middle of an action (crm, id 410)") {
		t.Errorf("the alerts: %q", got)
	}
	if n := strings.Count(p.logs.String(), "are not settled at start"); n != 1 {
		t.Errorf("the log says it %d times: %s", n, p.logs)
	}
}

// ⭐ Клиент агента умер посреди изменения, и трубы закрылись: сервер ждёт ответа
// системы, пишет исход и зовёт людей, а не умирает от SIGPIPE на первой же
// строке журнала. Закрытое окно терминала (SIGHUP) — то же самое.
func TestTheClientDies(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("there are no such signals here")
	}
	for _, how := range []string{"the pipes are closed", "the terminal is closed"} {
		t.Run(how, func(t *testing.T) {
			crm, people := newDeals(t), newTarget(t)
			config := httpConfig(t, crm.srv.URL, writeRule, `, "notify": {"to": [{"type": "json", "url": "`+people.srv.URL+`"}]}`)
			cmd := program(t, "-config", config)
			in, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			var ends []*os.File
			for _, to := range []*io.Writer{&cmd.Stdout, &cmd.Stderr} {
				r, w, err := os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				*to = w
				defer w.Close()
				defer r.Close()
				ends = append(ends, r)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer cmd.Process.Kill()
			for _, w := range []io.Writer{cmd.Stdout, cmd.Stderr} {
				w.(*os.File).Close() // теперь пишет в них только сервер
			}
			release := crm.cutOff(&process{t: t, cmd: cmd, in: in}, "LOSE")
			if how == "the terminal is closed" {
				if signal.Ignored(syscall.SIGHUP) {
					release()
					t.Skip("the tests run under nohup, and the server has nothing to be told by SIGHUP")
				}
				if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
					t.Fatal(err)
				}
				time.Sleep(100 * time.Millisecond)
			}
			in.Close()
			for _, r := range ends {
				r.Close()
			}
			release()
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case <-done:
			case <-time.After(20 * time.Second):
				t.Fatal("the server goes on after its client has died")
			}
			if got := outcomes(t, config); strings.Join(got, ", ") != "intent pending, outcome unknown" {
				t.Errorf("receipts: %v", got)
			}
			if got := people.wait(t, 1); len(got) != 1 || !strings.Contains(got[0], "commit-unknown") {
				t.Errorf("the alerts: %q", got)
			}
		})
	}
}

// Файл с описанием, которого нет, и файл квитанций другой системы — отказ при
// запуске со словами, а не на первом действии агента.
func TestTheProgramDoesNotStart(t *testing.T) {
	config := httpConfig(t, "http://127.0.0.1:1", writeRule, "")
	run := func() string {
		cmd := program(t, "-config", config)
		cmd.Stdin = strings.NewReader("")
		out, _ := cmd.CombinedOutput()
		if cmd.ProcessState.ExitCode() != 1 {
			t.Errorf("the code is %d: %s", cmd.ProcessState.ExitCode(), out)
		}
		return string(out)
	}
	key := filepath.Join(filepath.Dir(config), "crm.webhook")
	os.Remove(key)
	if out := run(); !strings.Contains(out, "http.secrets.webhook: open") {
		t.Errorf("without the key: %s", out)
	}
	os.WriteFile(key, []byte(crmKey), 0o600)
	// Состояние цепочки ведёт сервер другой CRM.
	other := strings.Replace(crmDescription, `"name": "crm"`, `"name": "other"`, 1)
	c, err := loadConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	d, err := mcphttp.Parse([]byte(other))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gateway.LoadKey(c.Key)
	if err != nil {
		t.Fatal(err)
	}
	s := mcphttp.New(mcphttp.Config{Agent: "sales-bot", Description: d, Address: c.HTTP.address(), ReceiptsPath: c.Receipts, HeadPath: c.Head, Key: signer, Gateway: c.Gateway}, nil)
	s.Core().HandleContext(t.Context(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"update_deal","arguments":{"id":1,"fields":{"stage":"A"},"reason":"r"}}}`))
	if out := run(); !strings.Contains(out, "is kept by a server of another system (evidencestore-esmcp-http/other), and this one is evidencestore-esmcp-http/crm") {
		t.Errorf("on the receipts of another system: %s", out)
	}
}

// Пример настроек (configs/esmcp-http.example.json) сервер берёт — вместе с
// описанием, которое он называет.
func TestHTTPExample(t *testing.T) {
	c, err := loadConfig("../../configs/esmcp-http.example.json")
	if err != nil {
		t.Fatal(err)
	}
	if c.HTTP.description.Name != "amocrm" || c.Approvals == nil || c.Notify.To[0].Type != "telegram" || c.HTTP.SettleWait.D() != 15*time.Second {
		t.Errorf("%+v", c)
	}
}

// Страница /metrics сервера в сетевом режиме: вызов агента виден в счёте, имени
// агента и токена на ней нет; адрес занят — сервер не запускается и говорит, чем.
func TestTheProgramServesMetrics(t *testing.T) {
	crm := newDeals(t)
	free := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().String()
	}
	listen, page := free(), free()
	config := httpConfig(t, crm.srv.URL, writeRule, "")
	raw, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("t-sales"))
	body := strings.Replace(string(raw), `"agent": "sales-bot"`, `"listen": "`+listen+`", "metrics_listen": "`+page+`", "agents": [{"name": "sales-bot", "token_sha256": "`+hex.EncodeToString(sum[:])+`"}]`, 1)
	if err := os.WriteFile(config, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	p, logs := program(t, "-config", config), &syncBuffer{} // не start: тот говорит с сервером по stdio
	p.Stderr = logs
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { p.Process.Kill(); p.Wait() }()
	client := &http.Client{Timeout: 10 * time.Second}
	call := func() (int, string) {
		req, _ := http.NewRequest("POST", "http://"+listen+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_deal","arguments":{"id":410}}}`))
		req.Header.Set("Authorization", "Bearer t-sales")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		resp, err := client.Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	var code int
	var answer string
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if code, answer = call(); code != 0 {
			break
		}
	}
	if code != http.StatusOK || !strings.Contains(answer, "NEW") {
		t.Fatalf("the call: %d %s\n%s", code, answer, logs)
	}
	resp, err := client.Get("http://" + page + "/metrics")
	if err != nil {
		t.Fatalf("%v\n%s", err, logs)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	for _, line := range []string{`esmcp_up{system="crm"} 1`, `esmcp_calls_total{system="crm",tool="get_deal",result="ok"} 1`, `esmcp_rows_read_total{system="crm",tool="get_deal"} 1`,
		// и того, чего ещё не было, — нулём
		`esmcp_calls_total{system="crm",tool="get_deal",result="failed"} 0`} {
		if !strings.Contains(string(b), line+"\n") {
			t.Errorf("no line %q", line)
		}
	}
	if strings.Contains(string(b), "sales-bot") || strings.Contains(string(b), crmKey) || t.Failed() {
		t.Errorf("the page:\n%s", b)
	}

	// Второй сервер на том же адресе показателей.
	again := program(t, "-config", strings.Replace(config, "mcp.json", "again.json", 1))
	if err := os.WriteFile(filepath.Join(filepath.Dir(config), "again.json"), []byte(strings.Replace(body, listen, free(), 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := again.CombinedOutput(); err == nil || !strings.Contains(string(out), "metrics_listen") {
		t.Errorf("a taken address: %v\n%s", err, out)
	}
}
