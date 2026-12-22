package mcphttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore/coretest"
)

// Договор ядра с адаптером (coretest): у системы с HTTP API изменение и
// фиксация — один вызов, а своего журнала действий у неё нет.
func TestCoreContract(t *testing.T) {
	coretest.Run(t, coretest.Adapter{
		New: func(t *testing.T, agent string, r mcpcore.Receipts, lim mcpcore.Limits, log *slog.Logger, sys *coretest.System) *mcpcore.Core {
			c := newCRM(t, sys)
			return New(quick(Config{Agent: agent, Description: parse(t, crmFile), Address: c.address(), Limits: lim,
				ReceiptsPath: r.Path, HeadPath: r.Head, Key: r.Key, Gateway: r.Gateway}), log).Core()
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
	} {
		t.Run(tc.mode, func(t *testing.T) {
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
		"no such record":       {`{"id":411,"fields":{"STAGE_ID":"WON"},"reason":"r"}`, nil, "crm answered 400: Not found", false, "failed"},
		"the answer is cut":    {good, func(c *crm, _ *Config) { c.onRead = func(int) bool { return false } }, "nothing was sent: crm did not answer", false, "failed"},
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
	if isErr || strings.Count(text, `"ID"`) != 3 || !strings.Contains(text, `"truncated":true`) || strings.Contains(text, "SECRET") || !strings.Contains(text, "<nil>") {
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

// Что говорит ответ системы на изменение: сделано, отказ или не понять. «Не
// понять» — не то и не другое: дальше смотрят на запись.
func TestJudge(t *testing.T) {
	body := func(s string) any {
		var v any
		dec := json.NewDecoder(strings.NewReader(s))
		dec.UseNumber()
		if s != "" {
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
		{`"ok":{"status":200}`, 200, `{"error":"see the log"}`, made}, // признак успеха — весь на месте
		{`"ok":{"/id":"{id}"}`, 200, `{"error":"no"}`, notMade},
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
		got, why := tool.judge("crm", input{args: map[string]any{"id": num("7")}, fields: map[string]any{"A": "x"}}, answer{code: tc.code, body: body(tc.body)})
		if got != tc.want || (why == nil) != (tc.want == made) {
			t.Errorf("%s; the answer %d %s: %v (%v), want %v", tc.signs, tc.code, tc.body, got, why, tc.want)
		}
	}
}

// ⭐ Намерение не записалось — изменение не уходит: иначе система изменилась бы,
// а квитанции об этом не было.
func TestNoIntentNoChange(t *testing.T) {
	c := newCRM(t, nil)
	r := newReceipts(t)
	s := c.server(r, limits, nil)
	// Пока сервер читает запись, голова цепочки квитанций становится каталогом.
	c.onRead = func(int) bool {
		if err := os.Rename(r.Head, r.Head+".kept"); err != nil && !os.IsNotExist(err) {
			t.Error(err)
		}
		os.Mkdir(r.Head, 0o700)
		return true
	}
	text, isErr := callTool(t, s, "update_deal", `{"id":410,"fields":{"STAGE_ID":"WON"},"reason":"paid"}`)
	if _, n := c.count(); n != 0 || !isErr || !strings.Contains(text, "receipt could not be written, so nothing was sent") {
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
	if got := ActionTime(0, 0, 0); got != 140*time.Second {
		t.Errorf("an action may take %s at the default times; want two reads, the change and the wait: 2m20s", got)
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
