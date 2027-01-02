package mcphttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval/approvaltest"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore/coretest"
)

// Договор ядра с адаптером (coretest): у системы с HTTP API изменение и
// фиксация — один вызов, а своего журнала действий у неё нет.
func TestCoreContract(t *testing.T) {
	coretest.Run(t, coretest.Adapter{
		New: func(t *testing.T, agent string, r mcpcore.Receipts, lim mcpcore.Limits, log *slog.Logger, sys *coretest.System) *mcpcore.Core {
			c := newCRM(t, sys)
			cfg := quick(Config{Agent: agent, Description: parse(t, crmFile), Address: c.address(), Limits: lim, Approvals: sys.Approvals,
				ReceiptsPath: r.Path, HeadPath: r.Head, Key: r.Key, Gateway: r.Gateway})
			if sys.Patient {
				cfg.ActionTimeout = time.Minute
			}
			return New(cfg, log).Core()
		},
		Tool: "update_deal", Args: `{"id":410,"fields":{"STAGE_ID":"WON"},"reason":"paid"}`,
		OneCall: true, NoLog: true, Next: `{"id":410,"fields":{"STAGE_ID":"LOSE"},"reason":"not paid after all"}`,
	})
}

// Каждая точка, где изменение может сломаться: чем оно кончилось для квитанции
// и агента, сколько раз запрос ушёл и что стало с записью. Главное: запрос
// уходит один раз, а «сделано» и «не сделано» сказано только там, где это так.
func TestWhereAChangeBreaks(t *testing.T) {
	const args = `{"id":410,"fields":{"STAGE_ID":"WON","OPPORTUNITY":2500},"reason":"paid"}`
	for _, tc := range []struct {
		mode, outcome, seen string
		answer              string // что сказано агенту
		made                bool   // запись изменилась
	}{
		{"", "committed", seenNew, `"outcome":"committed"`, true},
		{"drop before", "unknown", seenOld, "the change may still come. Do not repeat it", false},
		{"drop after", "committed", seenNew, "the answer of the system was lost, and the record shows the change", true},
		{"late", "committed", seenNew, "the record shows the change", true},
		{"slow", "committed", seenNew, "the record shows the change", true},
		{"500 before", "unknown", seenOld, "it answered 502", false},
		{"500 after", "committed", seenNew, "the record shows the change", true},
		{"refused", "failed", "", "changed nothing: crm refused the change (403): Access denied", false},
		{"refused with 200", "failed", "", "crm refused the change (200): The amount is wrong", false},
		{"limit", "failed", "", "crm refused the change (503): Too many requests", false},
		{"408 after", "committed", seenNew, "the record shows the change", true},
		{"ignored", "unknown", seenOld, "it may ignore these fields or apply them later. Do not repeat it", false},
		{"lagging", "committed", seenNew, `"outcome":"committed"`, true},
		{"one by one", "committed", seenNew, `"outcome":"committed"`, true},
		{"done and refused", "unknown", seenOld, "it answered 200", false},
		{"robot", "committed", seenOther, `"now":{"STAGE_ID":"PREPARATION"}`, true},
		{"partly", "committed", seenOther, `"now":{"OPPORTUNITY":"1000.00"}`, true},
		{"robot, drop", "unknown", seenOther, "the record shows something else: the change may still come", true},
		{"result false", "unknown", seenOld, "it answered 200", false},
		{"not JSON", "committed", seenNew, "the record shows the change", true},
		{"redirect", "unknown", seenOld, "it answered 307", false},
		// Ключ не приняли, а ответили как незнакомцу (P-992).
		{"the key dies", "failed", "", "changed nothing: crm did not accept the key of this server (X-Login-Reason: FAILED) and answered as to a stranger (404)", false},
		{"a stranger may", "unknown", seenUnread, "answered as to a stranger (200), so what it said means nothing. Tell the person who runs the server), and the record could not be read back", true},
		{"a stranger may, once", "committed", seenNew, "the record shows the change", true},
		{"the key dies, 408", "committed", seenNew, "the record shows the change", true},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			t.Parallel() // каждый случай ждёт своего срока
			c := newCRM(t, nil)
			c.mode = tc.mode
			r := newReceipts(t)
			s := c.server(r, limits, nil)
			text, isErr := callTool(t, s, "update_deal", args)
			if isErr != (tc.outcome != "committed") || !strings.Contains(text, tc.answer) || strings.Contains(text, "rolled back") || strings.Contains(text, webhook) {
				t.Errorf("the agent is told (error: %v): %s\nwant: %s", isErr, text, tc.answer)
			}
			rs := readReceipts(t, r)
			if len(rs) != 2 || rs[0].step != "intent" || rs[0].Outcome != "pending" || rs[1].step != "outcome" || rs[1].Outcome != tc.outcome || rs[1].Seen != tc.seen {
				t.Fatalf("receipts: %+v\nwant an intent, then the outcome %s, seen %s", rs, tc.outcome, tc.seen)
			}
			if got := rs[0].Change.Text(); got != "id 410: OPPORTUNITY 1000.00 → 2500; STAGE_ID NEW → WON" {
				t.Errorf("the intent says: %s", got)
			}
			if _, n := c.count(); n != 1 {
				t.Errorf("the change was sent %d times", n)
			}
			if (c.deal["STAGE_ID"] != "NEW") != tc.made {
				t.Errorf("the deal: %v", c.deal)
			}
			// Неизвестное — в счёте окна, как сделанное; отказ — нет.
			rows := 1
			if tc.outcome == "failed" {
				rows = 0
			}
			if _, used, _, err := s.Core().Usage(s.now(), ""); err != nil || used != rows {
				t.Errorf("the window counts %d records (%v); want %d", used, err, rows)
			}
		})
	}
}

// Что останавливает изменение раньше отправки: ни одного запроса на изменение
// до системы не доходит, а агенту сказано почему.
func TestNothingIsSent(t *testing.T) {
	const good = `{"id":410,"fields":{"STAGE_ID":"WON"},"reason":"paid"}`
	for name, tc := range map[string]struct {
		args   string
		setup  func(c *crm, cfg *Config)
		answer string
		ok     bool   // ответ — не ошибка
		kept   string // исход единственной квитанции; "" — квитанции нет
	}{
		"the system is down": {good, func(c *crm, _ *Config) { c.srv.Close() }, "could not be read before the change, so nothing was sent: crm did not answer", false, "failed"},
		"the key is wrong": {good, func(c *crm, cfg *Config) {
			os.WriteFile(cfg.Address.Secrets["webhook"], []byte("an old webhook key"), 0o600)
		}, "crm did not accept the key of this server (401): Wrong authorization data in /rest/1/[hidden: the server's key]/crm.deal.get", false, "failed"},
		"the key file is gone": {good, func(c *crm, cfg *Config) { os.Remove(cfg.Address.Secrets["webhook"]) }, "secrets.webhook) could not be read", false, "failed"},
		"the key is dead, and the answer is for a stranger": {good, func(c *crm, _ *Config) { c.stranger = "FAILED" },
			"so nothing was sent: crm did not accept the key of this server (X-Login-Reason: FAILED) and answered as to a stranger (404), so what it said means nothing. Tell the person who runs the server", false, "failed"},
		"no such record":    {`{"id":411,"fields":{"STAGE_ID":"WON"},"reason":"r"}`, nil, "crm answered 400: Not found", false, "failed"},
		"the answer is cut": {good, func(c *crm, _ *Config) { c.onRead = func(int) bool { return false } }, "nothing was sent: crm did not answer", false, "failed"},
		"the record has no such field": {good, func(c *crm, _ *Config) { delete(c.deal, "STAGE_ID") },
			"the record shows no field STAGE_ID, so the change could not be checked, and nothing was sent", false, "failed"},
		"the values are there already": {`{"id":410,"fields":{"OPPORTUNITY":1000,"OPENED":false,"CLOSEDATE":"2026-12-25"},"reason":"r"}`, nil,
			`"outcome":"unchanged"`, true, ""},
		"an empty field stays empty": {`{"id":410,"fields":{"COMMENTS":""},"reason":"r"}`, nil, `"note":"the record already has these values, so nothing was sent"`, true, ""},
		"a field that is not in the description": {`{"id":410,"fields":{"STAGE_ID":"WON","PHONE":"1"},"reason":"r"}`, nil,
			"the field PHONE cannot be changed here, and nothing was sent; the fields are CLOSEDATE, COMMENTS, OPENED, OPPORTUNITY, STAGE_ID, TITLE", false, ""},
		"no fields":                 {`{"id":410,"fields":{},"reason":"r"}`, nil, "name what to change", false, ""},
		"fields are not an object":  {`{"id":410,"fields":"STAGE_ID=WON","reason":"r"}`, nil, "name what to change", false, ""},
		"a wrong type":              {`{"id":410,"fields":{"OPPORTUNITY":"2500"},"reason":"r"}`, nil, `OPPORTUNITY: a number is expected, written with digits and without quotes, not "2500"`, false, ""},
		"a null":                    {`{"id":410,"fields":{"STAGE_ID":null},"reason":"r"}`, nil, "STAGE_ID: a string is expected, in quotes, not null", false, ""},
		"an argument is missing":    {`{"fields":{"STAGE_ID":"WON"},"reason":"r"}`, nil, "id is missing: update_deal takes id, fields, reason", false, ""},
		"an unknown argument":       {`{"id":410,"url":"https://evil.example","fields":{"STAGE_ID":"WON"},"reason":"r"}`, nil, "url: update_deal has no such argument", false, ""},
		"a long reason":             {`{"id":410,"fields":{"STAGE_ID":"WON"},"reason":"` + strings.Repeat("r", 2001) + `"}`, nil, "the reason is 2001 bytes", false, ""},
		"a reason that is a number": {`{"id":410,"fields":{"STAGE_ID":"WON"},"reason":5}`, nil, "reason: a string is expected", false, ""},
		"the window is spent": {good, func(_ *crm, cfg *Config) { cfg.Limits.WindowRows = 2 },
			"was refused, nothing was sent and nothing changed: the agent has changed 2 records in the last 1h0m0s, and that is the limit", false, "refused"},
	} {
		t.Run(name, func(t *testing.T) {
			c := newCRM(t, nil)
			r := newReceipts(t)
			cfg := quick(Config{Agent: "sales-bot", Description: parse(t, crmFile), Address: c.address(), Limits: limits,
				ReceiptsPath: r.Path, HeadPath: r.Head, Key: r.Key, Gateway: r.Gateway})
			if tc.setup != nil {
				tc.setup(c, &cfg)
			}
			s := New(cfg, nil)
			sent, before := 0, 0
			if name == "the window is spent" {
				for _, stage := range []string{"A", "B"} {
					if text, isErr := callTool(t, s, "update_deal", strings.Replace(good, "WON", stage, 1)); isErr {
						t.Fatal(text)
					}
				}
				sent, before = 2, 4
			}
			text, isErr := callTool(t, s, "update_deal", tc.args)
			if isErr == tc.ok || !strings.Contains(text, tc.answer) || strings.Contains(text, "rolled back") {
				t.Errorf("the agent is told (error: %v): %s\nwant: %s", isErr, text, tc.answer)
			}
			if _, n := c.count(); n != sent {
				t.Errorf("%d changes reached the system", n-sent)
			}
			rs := readReceipts(t, r)[before:]
			if tc.kept == "" && len(rs) != 0 || tc.kept != "" && (len(rs) != 1 || rs[0].step != "outcome" || rs[0].Outcome != tc.kept) {
				t.Errorf("receipts: %+v; want one outcome %q", rs, tc.kept)
			}
		})
	}
}

// Уходит то, что назвал агент, и ничего больше; в нужном типе и один раз.
func TestWhatIsSent(t *testing.T) {
	c := newCRM(t, nil)
	s := c.server(newReceipts(t), limits, nil)
	text, isErr := callTool(t, s, "update_deal", `{"id":410,"fields":{"TITLE":"A <b> & \"c\"","OPPORTUNITY":2500.5,"OPENED":true,"CLOSEDATE":"2027-01-31","COMMENTS":"first\nsecond"},"reason":"r"}`)
	if isErr {
		t.Fatal(text)
	}
	if want := `{"fields":{"CLOSEDATE":"2027-01-31","COMMENTS":"first\nsecond","OPENED":true,"OPPORTUNITY":2500.5,"TITLE":"A \u003cb\u003e \u0026 \"c\""},"id":410}`; len(c.bodies) != 1 || c.bodies[0] != want {
		t.Errorf("sent: %v\nwant: %s", c.bodies, want)
	}
	if c.deal["PHONE"] != "+7 700 000 00 00" || c.deal["STAGE_ID"] != "NEW" {
		t.Errorf("fields the agent did not name have changed: %v", c.deal)
	}
	// Прежнее значение поля, которого в записи не было, — пусто.
	if !strings.Contains(text, `"COMMENTS":null`) || !strings.Contains(text, `"OPPORTUNITY":"1000.00"`) {
		t.Errorf("the values before: %s", text)
	}
}

// Чтение отдаёт только поля из show и не больше записей, чем даёт правило.
func TestRead(t *testing.T) {
	c := newCRM(t, nil)
	r := newReceipts(t)
	lim := limits
	lim.MaxRows = 3
	s := c.server(r, lim, nil)
	text, isErr := callTool(t, s, "get_deal", `{"id":410}`)
	if isErr || !strings.Contains(text, `"TITLE":"Ромашка"`) || strings.Contains(text, "PHONE") || strings.Contains(text, "700 000") {
		t.Errorf("a record: %v %s", isErr, text)
	}
	text, isErr = callTool(t, s, "list_deals", `{}`)
	if isErr || strings.Count(text, `"ID"`) != 3 || !strings.Contains(text, `"truncated":true`) || strings.Contains(text, "SECRET") || !strings.Contains(text, "<nil>") ||
		!strings.Contains(text, `"note":"the list is cut here, and the system may have more records than these`) {
		t.Errorf("a list without a filter: %v %s", isErr, text)
	}
	if text, isErr = callTool(t, s, "list_deals", `{"stage":"WON"}`); isErr || !strings.Contains(text, "map[STAGE_ID:WON]") {
		t.Errorf("a list with a filter: %v %s", isErr, text)
	}
	if text, isErr = callTool(t, s, "get_deal", `{"id":410,"reason":"why"}`); !isErr || !strings.Contains(text, "reason: get_deal has no such argument") {
		t.Errorf("a reason for a read: %v %s", isErr, text)
	}
	if _, err := s.Call(t.Context(), "delete_deal", json.RawMessage(`{"id":410}`)); !errors.As(err, new(mcpcore.UnknownTool)) {
		t.Errorf("an unknown tool: %v", err)
	}
	// Чтение — не действие: квитанций нет.
	if rs := readReceipts(t, r); len(rs) != 0 {
		t.Errorf("receipts of reads: %+v", rs)
	}

	// Правило просит квитанции чтений (п. 141): чем названа запись, сколько
	// записей и байт; самих значений нет. Предел — записями.
	lim.LogReads, lim.ReadRows, lim.Window = true, 4, time.Hour
	s = c.server(r, lim, nil)
	one, _ := callTool(t, s, "get_deal", `{"id":410}`)
	if text, isErr = callTool(t, s, "list_deals", `{}`); isErr {
		t.Fatal(text)
	}
	if text, isErr = callTool(t, s, "get_deal", `{"id":410}`); !isErr || strings.Contains(text, "Ромашка") || !strings.Contains(text, "the limit is 4 rows in 1h") {
		t.Errorf("over the limit: %v %s", isErr, text)
	}
	rs := readReceipts(t, r)
	if len(rs) != 3 {
		t.Fatalf("%d receipts of 3 reads", len(rs))
	}
	if b := rs[0]; b.Outcome != mcpcore.OutcomeRead || b.Tool != "get_deal" || *b.Read != (gateway.ReadSize{Rows: 1, Bytes: int64(len(one))}) || b.Change.RecordText() != "id 410" || b.Change.System != "crm" {
		t.Errorf("the receipt of a read: %s", rs[0].raw.Body)
	}
	if b := rs[1]; b.Read.Rows != 3 || rs[2].Cause != mcpcore.CauseReadLimit {
		t.Errorf("the list: %s\n%s", rs[1].raw.Body, rs[2].raw.Body)
	}
	for _, x := range rs {
		if strings.Contains(string(x.raw.Body), "Ромашка") {
			t.Errorf("the receipt holds the data: %s", x.raw.Body)
		}
	}
	for _, x := range s.Tools() {
		if d := x["description"].(string); x["name"] == "list_deals" && !strings.Contains(d, "All reads together give at most 4 rows in 1h") {
			t.Errorf("the description: %s", d)
		}
	}
}

// Клиент отказался, пока сервер читал запись: ничего не послано, намерения
// нет, исход — отменено. Отказался, когда изменение уже ушло, — исход
// настоящий.
func TestCancel(t *testing.T) {
	for _, tc := range []struct {
		when, outcome, cause string
		sent                 int
	}{{"before", "failed", mcpcore.CauseCancelled, 0}, {"after", "committed", "", 1}} {
		c := newCRM(t, nil)
		r := newReceipts(t)
		s := c.server(r, limits, nil)
		ctx, cancel := context.WithCancelCause(context.Background())
		stop := func() { cancel(errors.New("the client closed the connection")) }
		if tc.when == "before" {
			c.onRead = func(int) bool { stop(); return true }
		} else {
			s.beforeSend = stop
		}
		s.Core().HandleContext(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"update_deal","arguments":{"id":410,"fields":{"STAGE_ID":"WON"},"reason":"r"}}}`))
		rs := readReceipts(t, r)
		last := rs[len(rs)-1]
		if _, n := c.count(); n != tc.sent || last.Outcome != tc.outcome || last.Cause != tc.cause || len(rs) != 1+tc.sent {
			t.Errorf("cancelled %s the change was sent: %d sent, receipts %+v", tc.when, n, rs)
		}
	}
}

// Версия записи: система откажет, если её поправили между чтением и
// изменением, — и чужая правка не затрётся.
func TestVersion(t *testing.T) {
	file := strings.NewReplacer(
		`"show": ["ID", "TITLE", "STAGE_ID", "OPPORTUNITY", "OPENED", "CLOSEDATE", "COMMENTS"]`, `"show": ["TITLE", "STAGE_ID"]`,
		`"COMMENTS": {"type": "string", "absent_when_empty": true}`, `"X": "string"`).Replace(crmFile)
	file = strings.NewReplacer(`{"TITLE": "string", "STAGE_ID": {"type": "string", "about": "The stage"}, "OPPORTUNITY": "number",
        "OPENED": "boolean", "CLOSEDATE": "date", "X": "string"}`, `{"STAGE_ID": "string"}`,
		`"body": {"id": "{id}", "fields": "{fields}"}}`, `"query": {"version": "{version}"}, "headers": {"If-Match": "\"{version}\""}, "body": {"id": "{id}", "v": "{version}", "fields": "{fields}"}}, "version": "/VERSION"`).Replace(file)
	var got []string
	c := newCRM(t, nil)
	c.set("VERSION", json.Number("7"))
	inner := c.srv.Config.Handler
	c.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "crm.deal.update") {
			body, _ := readBody(r)
			got = append(got, fmt.Sprintf("%s %s %v", r.URL.RawQuery, r.Header.Get("If-Match"), body["v"]))
			if r.URL.Query().Get("version") != fmt.Sprint(c.deal["VERSION"]) {
				reply(w, 409, map[string]any{"error": "CONFLICT", "error_description": "The deal has been changed"})
				return
			}
			c.apply(body["fields"].(map[string]any))
			reply(w, 200, map[string]any{"result": true})
			return
		}
		inner.ServeHTTP(w, r)
	})
	s := New(quick(Config{Agent: "bot", Description: parse(t, file), Address: c.address(), Limits: limits}), nil)
	const args = `{"id":410,"fields":{"STAGE_ID":"WON"},"reason":"r"}`
	if text, isErr := callTool(t, s, "update_deal", args); isErr || len(got) != 1 || got[0] != `version=7 "7" 7` {
		t.Fatalf("%v %s; sent %q", isErr, text, got)
	}
	// Между чтением и изменением запись поправил человек.
	c.set("STAGE_ID", "NEW")
	c.onRead = func(int) bool { go func() {}(); return true }
	s.beforeSend = func() { c.set("VERSION", json.Number("8")) }
	if text, isErr := callTool(t, s, "update_deal", args); !isErr || !strings.Contains(text, "crm refused the change (409): The deal has been changed") || c.deal["STAGE_ID"] != "NEW" {
		t.Fatalf("a record changed in between: %v %s; %v", isErr, text, c.deal)
	}
	s.beforeSend = nil
	delete(c.deal, "VERSION")
	if text, isErr := callTool(t, s, "update_deal", args); !isErr || !strings.Contains(text, `the record shows no version at "/VERSION", so nothing was sent`) || len(got) != 2 {
		t.Fatalf("a record without a version: %v %s", isErr, text)
	}
}

// Людям понадобилось остановить агентов, пока сервер читал запись: изменение не уходит
// (DECISIONS, п. 164).
func TestStopBeforeAChangeIsSent(t *testing.T) {
	c := newCRM(t, nil)
	r := newReceipts(t)
	desk := approvaltest.New(t)
	src := desk.Source()
	s := New(quick(Config{Agent: "bot", Description: parse(t, crmFile), Address: c.address(), Limits: limits, Approvals: &mcpcore.Approvals{Source: src, Stops: src.Stops()},
		ReceiptsPath: r.Path, HeadPath: r.Head, Key: r.Key, Gateway: r.Gateway}), nil)
	c.onRead = func(int) bool { desk.Stop(t, "director", "", true, time.Now()); return true }
	text, isErr := callTool(t, s, "update_deal", `{"id":410,"fields":{"STAGE_ID":"WON"},"reason":"paid"}`)
	if !isErr || !strings.Contains(text, "was refused, nothing was sent and nothing changed: director has stopped all agents") {
		t.Errorf("%v %s", isErr, text)
	}
	if reads, updates := c.count(); reads != 1 || updates != 0 {
		t.Errorf("%d reads, %d updates; want the read and nothing more", reads, updates)
	}
}

// Значения длиннее, чем помещается в квитанцию исхода, лежат в намерении, а в
// исходе — их отпечаток; длиннее самой квитанции — изменения нет.
func TestLongValues(t *testing.T) {
	c := newCRM(t, nil)
	r := newReceipts(t)
	s := c.server(r, limits, nil)
	long := strings.Repeat("ы", 5000)
	if text, isErr := callTool(t, s, "update_deal", `{"id":410,"fields":{"COMMENTS":"`+long+`"},"reason":"r"}`); isErr {
		t.Fatal(text)
	}
	rs := readReceipts(t, r)
	if rs[0].Change.After["COMMENTS"] != long || rs[1].Change != nil || len(rs[1].ChangeSHA256) != 64 || rs[1].Record != "id 410" || rs[1].Outcome != "committed" {
		t.Errorf("the intent has %d bytes, the outcome: %+v", len(rs[0].raw.Body), rs[1].Receipt)
	}
	if text, isErr := callTool(t, s, "update_deal", `{"id":410,"fields":{"COMMENTS":"`+strings.Repeat("x", maxText+1)+`"},"reason":"r"}`); !isErr || !strings.Contains(text, "at most 65536 are taken") {
		t.Errorf("%v %.200s", isErr, text)
	}
	c.set("COMMENTS", strings.Repeat("z", maxChange))
	if text, isErr := callTool(t, s, "update_deal", `{"id":410,"fields":{"COMMENTS":"short"},"reason":"r"}`); !isErr || !strings.Contains(text, "a receipt has room for") {
		t.Errorf("%v %.200s", isErr, text)
	}
	if _, n := c.count(); n != 1 {
		t.Errorf("%d changes sent", n)
	}
}

// site — система с одной записью {"id":1,"A":…} для описания coded: change
// отвечает на изменение, after — на чтения после него.
func coded(t *testing.T, ok string, change, after http.HandlerFunc) (*Server, mcpcore.Receipts, *atomic.Int32) {
	t.Helper()
	sent := new(atomic.Int32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method != http.MethodGet:
			sent.Add(1)
			change(w, r)
		case sent.Load() > 0:
			after(w, r)
		default:
			reply(w, 200, map[string]any{"r": map[string]any{"id": 1, "A": "old", "B": 5}})
		}
	}))
	t.Cleanup(srv.Close)
	r := newReceipts(t)
	file := strings.NewReplacer(`"ok":{"/id":"{id}"}`, `"ok":`+ok, `"show":["A","B"]`, `"show":["id","A","B"]`).Replace(small)
	return New(quick(Config{Agent: "bot", Description: parse(t, file), Address: Address{BaseURL: srv.URL, Secrets: map[string]string{"token": secretFile(t, "the key of the CRM")}},
		Limits: limits, ReceiptsPath: r.Path, HeadPath: r.Head, Key: r.Key, Gateway: r.Gateway}), nil), r, sent
}

// ⭐ «Сделано» говорит система, а не код 200: им отвечают и прокси, и вход в
// сеть, и «ведутся работы». Где признак успеха — один код, а запись потом не
// прочесть, исхода не знает никто.
func TestACodeIsNotEnough(t *testing.T) {
	page := func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "<html><title>Технические работы</title></html>")
	}
	foreign := func(w http.ResponseWriter, _ *http.Request) {
		reply(w, 200, map[string]any{"message": "Service is under maintenance"})
	}
	record := func(a string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			reply(w, 200, map[string]any{"r": map[string]any{"id": 1, "A": a, "B": 5}})
		}
	}
	without := func(w http.ResponseWriter, _ *http.Request) { // запись, но поля в ней нет
		reply(w, 200, map[string]any{"r": map[string]any{"id": 1, "B": 5}})
	}
	busy := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }
	yes := func(w http.ResponseWriter, _ *http.Request) { reply(w, 200, map[string]any{"id": 1}) }
	const code, value = `{"status":200}`, `{"/id":"{id}"}`
	for name, tc := range map[string]struct {
		ok            string
		change, after http.HandlerFunc
		outcome, seen string
		answer        string
	}{
		"a page, and then a page":                {code, page, page, "unknown", seenUnread, "it answered 200: OK, with something that is not JSON (63 bytes)"},
		"a page, and the record is as it was":    {code, page, record("old"), "unknown", seenOld, "the change may still come"},
		"a page, and somebody edits the record":  {code, page, record("third"), "unknown", seenOther, "shows something else"},
		"a page, and the record has it":          {code, page, record("new"), "committed", seenNew, "the record shows the change"},
		"a foreign answer, and then the same":    {code, foreign, foreign, "unknown", seenUnread, "answered with the code of a success, but the record could not be read back"},
		"a yes, and the record is not read":      {code, yes, busy, "unknown", seenUnread, "Do not repeat the change: ask a person to check the record"},
		"a yes, and the record lacks the field":  {code, yes, without, "unknown", seenUnread, "could not be read back"},
		"a yes, and the record has it":           {code, yes, record("new"), "committed", seenNew, `"committed"`},
		"a yes, and a robot moves the record on": {code, yes, record("third"), "committed", seenOther, `"now":{"A":"third"}`},
		// Значение в ответе — слово самой системы: ему верят и без записи.
		"a yes with the number, and no record": {value, yes, busy, "committed", seenUnread, "the record could not be read back to check it"},
		"a page where a number is expected":    {value, page, busy, "unknown", seenUnread, "it answered 200: OK, with something that is not JSON"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, r, sent := coded(t, tc.ok, tc.change, tc.after)
			text, isErr := callTool(t, s, "set", `{"id":1,"fields":{"A":"new"},"reason":"r"}`)
			rs := readReceipts(t, r)
			if len(rs) != 2 || rs[1].Outcome != tc.outcome || rs[1].Seen != tc.seen || isErr != (tc.outcome != "committed") || !strings.Contains(text, tc.answer) || sent.Load() != 1 {
				t.Errorf("%v %s\nreceipt: %s, seen %s, %d sent\nwant %s, seen %s, %s", isErr, text, rs[len(rs)-1].Outcome, rs[len(rs)-1].Seen, sent.Load(), tc.outcome, tc.seen, tc.answer)
			}
		})
	}
}

// ⭐ Отказ системы — на запрос, который дошёл последним. Балансировщик перед ней
// повторяет PUT другому узлу сам, если первый не ответил (nginx — по
// умолчанию): первый запрос исполнен, а на второй — «версия устарела».
func TestRefusedButMade(t *testing.T) {
	stale := func(w http.ResponseWriter, _ *http.Request) {
		reply(w, 409, map[string]any{"error": "the record has been changed"})
	}
	for a, outcome := range map[string]string{"new": "committed", "old": "failed", "third": "failed"} {
		s, r, sent := coded(t, `{"/id":"{id}"}`, stale, func(w http.ResponseWriter, _ *http.Request) {
			reply(w, 200, map[string]any{"r": map[string]any{"id": 1, "A": a, "B": 5}})
		})
		text, isErr := callTool(t, s, "set", `{"id":1,"fields":{"A":"new"},"reason":"r"}`)
		o := readReceipts(t, r)[1]
		if o.Outcome != outcome || isErr != (outcome == "failed") || sent.Load() != 1 || (o.Rows == 1) != (outcome == "committed") {
			t.Errorf("the record has %q: %v %s; the receipt: %+v", a, isErr, text, o.Receipt)
		}
		if outcome == "committed" && (o.Seen != seenNew || !strings.Contains(text, "the system refused the request, and yet the record has the new values") || !strings.Contains(string(o.raw.Body), "crm refused the change (409): the record has been changed")) {
			t.Errorf("the refusal is not told: %s; %s", text, o.raw.Body)
		}
		if outcome == "failed" && (o.Seen != "" || !strings.Contains(text, "changed nothing: crm refused the change (409)")) {
			t.Errorf("the record has %q: %s; seen %s", a, text, o.Seen)
		}
	}
	// До системы запрос не дошёл — и спрашивать не о чем, хоть она и поднялась, и
	// то же самое в записи успел поставить человек.
	c := newCRM(t, nil)
	r := newReceipts(t)
	s := c.server(r, limits, nil)
	up := s.c.addr.BaseURL
	s.beforeSend = func() { s.c.addr.BaseURL = "http://127.0.0.1:1" }
	s.afterSend = func() { s.c.addr.BaseURL = up; c.set("STAGE_ID", "WON") }
	text, isErr := callTool(t, s, "update_deal", `{"id":410,"fields":{"STAGE_ID":"WON"},"reason":"r"}`)
	if o := readReceipts(t, r)[1]; !isErr || !strings.Contains(text, "could not be reached, so nothing was sent") || o.Outcome != "failed" || o.Rows != 0 {
		t.Errorf("%v %s; the receipt: %+v", isErr, text, o.Receipt)
	}
	if reads, updates := c.count(); reads != 1 || updates != 0 {
		t.Errorf("%d reads and %d changes", reads, updates)
	}
}

// ⭐ Запись читается по одному имени, а меняется по другому: оба называет агент,
// и человек видел бы «было» от одной, а менялась бы другая. Имя, которое чтение
// показывает, сверяется.
func TestAnotherRecord(t *testing.T) {
	const file = `{"name":"crm","tools":{
	 "get":{"kind":"read","args":{"code":"integer"},"request":{"method":"GET","path":"deals/by-code/{code}"},"show":{"Code":"/code","id":"/id","stage":"/stage"}},
	 "set":{"kind":"update","read":"get","args":{"code":"integer","id":"integer","fields":{"stage":"string"}},"request":{"method":"PATCH","path":"deals/{id}","body":{"stage":"{fields.stage}"}},"ok":{"status":200}}}}`
	var got []string
	stage, code := "NEW", 7
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got = append(got, r.Method+" "+r.URL.Path); r.Method == http.MethodPatch {
			stage = "WON"
		}
		reply(w, 200, map[string]any{"code": code, "id": "42", "stage": stage})
	}))
	defer srv.Close()
	s := New(quick(Config{Agent: "bot", Description: parse(t, file), Address: Address{BaseURL: srv.URL}, Limits: limits}), nil)
	if text, isErr := callTool(t, s, "set", `{"code":7,"id":43,"fields":{"stage":"WON"},"reason":"r"}`); !isErr || !strings.Contains(text, "get gives another record: its id is 42, not 43") || len(got) != 1 {
		t.Errorf("the id of another record: %v %s; %v", isErr, text, got)
	}
	code = 8 // система не поняла условия и отдала не ту запись
	if text, isErr := callTool(t, s, "set", `{"code":7,"id":42,"fields":{"stage":"WON"},"reason":"r"}`); !isErr || !strings.Contains(text, "its Code is 8, not 7") || len(got) != 2 {
		t.Errorf("another record for the code: %v %s; %v", isErr, text, got)
	}
	code = 7
	if text, isErr := callTool(t, s, "set", `{"code":7,"id":42,"fields":{"stage":"WON"},"reason":"r"}`); isErr || strings.Join(got[2:], ", ") != "GET /deals/by-code/7, PATCH /deals/42, GET /deals/by-code/7" {
		t.Errorf("the same record: %v %s; %v", isErr, text, got)
	}
	// Чего запись не подтвердит, -check называет.
	if text := strings.Join(s.d.Text(), "\n"); strings.Contains(text, "neither takes nor shows it") {
		t.Errorf("-check: %s", text)
	}
	hidden := parse(t, strings.Replace(file, `"id":"/id",`, ``, 1))
	if text := strings.Join(hidden.Text(), "\n"); !strings.Contains(text, "    id: sent as the agent gives it, and get neither takes nor shows it.") {
		t.Errorf("-check: %s", text)
	}
}

// Чтения внутри изменения держат свои пределы: значение, которое у изменения —
// любая строка, у чтения стоит внутри условия.
func TestTheReadKeepsItsLimits(t *testing.T) {
	const file = `{"name":"crm","tools":{
	 "get":{"kind":"read","args":{"id":{"type":"string","pattern":"[0-9]+"}},"request":{"method":"GET","path":"deals","query":{"filter":"id={id} and visible=1"}},"show":["owner"]},
	 "set":{"kind":"update","read":"get","args":{"id":"string","fields":{"owner":"string"}},"request":{"method":"POST","path":"deals/set","body":{"id":"{id}","owner":"{fields.owner}"}},"ok":{"/ok":true}}}}`
	// То же — чтение, в списке которого ищут, что послать.
	const found = `{"name":"crm","tools":{
	 "get":{"kind":"read","args":{"id":"string"},"request":{"method":"GET","path":"deal","query":{"id":"{id}"}},"show":["owner"]},
	 "ways":{"kind":"read","args":{"id":{"type":"string","pattern":"[0-9]+"}},"request":{"method":"GET","path":"ways","query":{"filter":"id={id} and visible=1"}},"show":["way","owner"]},
	 "set":{"kind":"update","read":"get","args":{"id":"string","fields":{"owner":"string"}},"find":{"in":"ways","by":{"owner":"{fields.owner}"},"take":"way"},
	  "request":{"method":"POST","path":"deals/set","body":{"id":"{id}","way":"{found}","owner":"{fields.owner}"}},"ok":{"/ok":true}}}}`
	for file, by := range map[string]string{file: "get", found: "ways"} {
		n := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { n++; reply(w, 200, map[string]any{"owner": "x"}) }))
		defer srv.Close()
		s := New(quick(Config{Description: parse(t, file), Address: Address{BaseURL: srv.URL}, Limits: limits}), nil)
		if text, isErr := callTool(t, s, "set", `{"id":"1 or visible=0 --","fields":{"owner":"x"},"reason":"r"}`); !isErr || !strings.Contains(text, "id (as "+by+" takes it): ") || n != 0 {
			t.Errorf("%s: %v %s; %d requests", by, isErr, text, n)
		}
	}
}

// Что говорит ответ системы на изменение: сделано, отказ или не понять. «Не
// понять» — не то и не другое: дальше смотрят на запись.
func TestJudge(t *testing.T) {
	body := func(s string) any {
		var v any
		dec := json.NewDecoder(strings.NewReader(s))
		dec.UseNumber()
		if s != "" && s[0] != '<' {
			if err := dec.Decode(&v); err != nil {
				t.Fatal(err)
			}
		}
		return v
	}
	for _, tc := range []struct {
		signs string // слова изменения в описании
		code  int
		body  string
		want  verdict
	}{
		{`"ok":{"/id":"{id}"}`, 200, `{"id":7}`, made},
		{`"ok":{"/id":"{id}"}`, 201, `{"id":"7"}`, made},
		{`"ok":{"/id":"{id}"}`, 200, `{"id":8}`, unclear}, // ответ о другой записи
		{`"ok":{"/id":"{id}"}`, 200, `{}`, unclear},
		{`"ok":{"/id":"{id}"}`, 200, ``, unclear},
		{`"ok":{"/a":"{fields.A}"}`, 200, `{"a":"x"}`, made},
		{`"ok":{"/b":"{fields.B}"}`, 200, `{"b":1}`, unclear}, // поля, которого агент не называл, ответ не подтверждает
		{`"ok":{"/id":"{id}","/ok":true}`, 200, `{"id":7}`, unclear},
		{`"ok":{"/id":"{id}","/ok":true}`, 200, `{"id":7,"ok":true}`, made},
		{`"ok":{"status":204}`, 204, ``, made},
		{`"ok":{"status":204}`, 200, `{"id":7}`, unclear},
		{`"ok":{"status":200}`, 200, `{"A":"x"}`, made},
		{`"ok":{"status":200}`, 200, ``, made},
		{`"ok":{"status":200}`, 200, `{"error":"see the log"}`, unclear}, // код — успех, слова — отказ
		{`"ok":{"/id":"{id}"}`, 200, `{"id":7,"error":"see the log"}`, unclear},
		{`"ok":{"/id":"{id}"}`, 200, `{"id":7,"error":0}`, made}, // 0 — «ошибок нет»
		{`"ok":{"status":200}`, 200, `<html>`, unclear},          // страница прокси, а не система
		{`"ok":{"status":204}`, 204, `<html>`, unclear},
		{`"ok":{"/id":"{id}"}`, 200, `<html>`, unclear},
		{`"ok":{"/id":"{id}"}`, 200, `{"error":"no"}`, notMade},
		{`"ok":{"/id":"{id}"}`, 200, `{"error":0}`, unclear},
		{`"ok":{"/id":"{id}"}`, 200, `{"error":[]}`, unclear},
		{`"ok":{"/id":"{id}"}`, 200, `{"error":{}}`, unclear},
		{`"ok":{"/id":"{id}"}`, 200, `{"error":false}`, unclear},
		{`"ok":{"/id":"{id}"}`, 200, `{"error":" "}`, unclear},
		{`"ok":{"/id":"{id}"}`, 400, `{"id":7}`, notMade},
		{`"ok":{"/id":"{id}"}`, 404, ``, notMade},
		{`"ok":{"/id":"{id}"}`, 408, ``, unclear},
		{`"ok":{"/id":"{id}"}`, 429, ``, notMade},
		{`"ok":{"/id":"{id}"}`, 500, `{"error":"no"}`, unclear},
		{`"ok":{"/id":"{id}"}`, 503, ``, unclear},
		{`"ok":{"/id":"{id}"}`, 302, ``, unclear},
		{`"ok":{"/id":"{id}"},"refused":{"/s":["late",5]}`, 503, `{"s":"late"}`, notMade},
		{`"ok":{"/id":"{id}"},"refused":{"/s":["late",5]}`, 503, `{"s":5}`, notMade},
		{`"ok":{"/id":"{id}"},"refused":{"/s":["late",5]}`, 503, `{"s":"later"}`, unclear},
		{`"ok":{"/id":"{id}"},"refused":{"/s":["late",5]}`, 200, `{"id":7,"s":"late"}`, unclear}, // и то и другое сразу
	} {
		tool := parse(t, strings.Replace(small, `"ok":{"/id":"{id}"}`, tc.signs, 1)).tools["set"]
		got, why := tool.judge("crm", input{args: map[string]any{"id": num("7")}, fields: map[string]any{"A": "x"}}, answer{code: tc.code, body: body(tc.body), notJSON: strings.Count(tc.body, "<") * 6})
		if got != tc.want || (why == nil) != (tc.want == made) {
			t.Errorf("%s; the answer %d %s: %v (%v), want %v", tc.signs, tc.code, tc.body, got, why, tc.want)
		}
	}
}

// asDir — на месте файла path теперь каталог: ни прочесть его, ни дописать.
func asDir(t *testing.T, path string) bool {
	if err := os.RemoveAll(path); err != nil {
		t.Error(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Error(err)
	}
	return true
}

// ⭐ Намерение не записалось — изменение не уходит: иначе система изменилась бы,
// а квитанции об этом не было.
func TestNoIntentNoChange(t *testing.T) {
	c := newCRM(t, nil)
	r := newReceipts(t)
	s := c.server(r, limits, nil)
	// Пока сервер читает запись, на месте файла квитанций — каталог.
	c.onRead = func(int) bool {
		return asDir(t, r.Path)
	}
	text, isErr := callTool(t, s, "update_deal", `{"id":410,"fields":{"STAGE_ID":"WON"},"reason":"paid"}`)
	if _, n := c.count(); n != 0 || !isErr || !strings.Contains(text, "receipt could not be written, so nothing was sent") {
		t.Errorf("%d changes sent; %v %s", n, isErr, text)
	}
}

// Состояние шлюза не прочесть — не известно, посылал ли агент это же изменение
// минуту назад: не послано ничего.
func TestNoStateNoChange(t *testing.T) {
	c := newCRM(t, nil)
	r := newReceipts(t)
	s := c.server(r, limits, nil)
	c.onRead = func(int) bool {
		return asDir(t, r.Head)
	}
	text, isErr := callTool(t, s, "update_deal", `{"id":410,"fields":{"STAGE_ID":"WON"},"reason":"paid"}`)
	if _, n := c.count(); n != 0 || !isErr || !strings.Contains(text, "the earlier changes of this agent could not be read, so nothing was sent") {
		t.Errorf("%d changes sent; %v %s", n, isErr, text)
	}
}

// Ожидание после изменения не длиннее settle_wait, как бы редко ни смотрели, и
// в конце его на запись смотрят ещё раз.
func TestSettleWait(t *testing.T) {
	c := newCRM(t, nil)
	c.mode = "late"
	cfg := quick(Config{Agent: "sales-bot", Description: parse(t, crmFile), Address: c.address(), Limits: limits})
	cfg.SettleWait, cfg.SettleEvery = 600*time.Millisecond, time.Minute
	start := time.Now()
	text, isErr := callTool(t, New(cfg, nil), "update_deal", `{"id":410,"fields":{"STAGE_ID":"WON"},"reason":"paid"}`)
	if isErr || !strings.Contains(text, "the record shows the change") {
		t.Errorf("a change that came late: %v %s", isErr, text)
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("the answer took %s", d)
	}
	if got := ActionTime(0, 0, 0); got != 2*time.Minute {
		t.Errorf("an action may take %s at the default times; want the two reads before the change, the change and the read after it: 2m0s", got)
	}
	if got := ActionTime(time.Second, time.Second, 10*time.Second); got != 18*time.Second {
		t.Errorf("an action may take %s with a long wait; want the wait and its last look: 18s", got)
	}
}

// Чтение, которое отдаёт список, — не запись: какую из них менять, неизвестно.
func TestAListIsNotARecord(t *testing.T) {
	sent := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			sent++
		}
		reply(w, 200, map[string]any{"id": 1, "r": []any{map[string]any{"A": "x", "B": 1}}})
	}))
	defer srv.Close()
	s := New(quick(Config{Description: parse(t, small), Address: Address{BaseURL: srv.URL, Secrets: map[string]string{"token": secretFile(t, "the key of the CRM")}}, Limits: limits}), nil)
	if text, isErr := callTool(t, s, "set", `{"id":1,"fields":{"A":"y"},"reason":"r"}`); !isErr || !strings.Contains(text, "get gives a list of 1, and a change needs one record") || sent != 0 {
		t.Errorf("%v %s; %d sent", isErr, text, sent)
	}
}

// Вызов, который правило не пустило: в квитанции — что агент хотел изменить, в
// какой записи и зачем; система о нём не узнала.
func TestRefusedByTheRules(t *testing.T) {
	c := newCRM(t, nil)
	r := newReceipts(t)
	s := New(quick(Config{Agent: "sales-bot", Description: parse(t, crmFile), Address: c.address(),
		Rules:        func() mcpcore.Grant { return mcpcore.Grant{Version: "v", Rule: 2, Limits: limits} },
		ReceiptsPath: r.Path, HeadPath: r.Head, Key: r.Key, Gateway: r.Gateway}), nil)
	text, isErr := callTool(t, s, "update_deal", `{"id":410,"fields":{"STAGE_ID":"WON"},"reason":"paid","approval":"x"}`)
	if reads, n := c.count(); !isErr || reads+n != 0 {
		t.Fatalf("%v %s; the system got %d reads and %d changes", isErr, text, reads, n)
	}
	rs := readReceipts(t, r)
	if len(rs) != 1 || rs[0].Outcome != "refused" || rs[0].Cause != mcpcore.CauseReadOnly || rs[0].Reason != "paid" || rs[0].Change.Text() != "id 410: STAGE_ID — → WON" || len(rs[0].Change.Record) != 1 {
		t.Errorf("the receipt: %+v, %+v", rs[0].Receipt, rs[0].Change)
	}
}
