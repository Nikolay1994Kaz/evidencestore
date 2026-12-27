package mcphttp

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
)

// Сервер упал между намерением и исходом: что скажет следующий запуск. Запись
// показывает новое — изменение сделано; не показывает — «не выполнено»
// сказать нельзя, исход unknown, и проверяет человек. Система не ответила —
// действие ждёт следующего раза.
func TestSettle(t *testing.T) {
	const args = `{"id":410,"fields":{"STAGE_ID":"WON","OPPORTUNITY":2500},"reason":"paid"}`
	for _, tc := range []struct {
		name           string
		after          func(c *crm) // что стало с записью, пока сервера не было
		file           string       // описание следующего запуска; пусто — то же
		outcome, cause string       // "" — исход не дописан
		why            string
	}{
		{"it is made", func(c *crm) { c.apply(map[string]any{"STAGE_ID": "WON", "OPPORTUNITY": json.Number("2500")}) }, "", "committed", "", ""},
		{"the record is as it was", func(c *crm) {}, "", "unknown", mcpcore.CauseCannotTell, "the record does not show the change, and crm cannot say whether it was made"},
		{"half of it is there", func(c *crm) { c.set("STAGE_ID", "WON") }, "", "unknown", mcpcore.CauseCannotTell, "does not show the change"},
		{"the record is gone", func(c *crm) { c.set("ID", "5") }, "", "unknown", mcpcore.CauseCannotTell, "Not found"},
		{"the description has changed", func(c *crm) { c.apply(map[string]any{"STAGE_ID": "WON", "OPPORTUNITY": json.Number("2500")}) },
			strings.Replace(crmFile, "The stage", "The stage of the deal", 1), "unknown", mcpcore.CauseCannotTell, "the description of the system has changed since"},
		{"no such record", func(c *crm) { c.getCode = 404 }, "", "unknown", mcpcore.CauseCannotTell, "crm has no such record (404): no deal for you"},
		{"the request is wrong", func(c *crm) { c.getCode = 422 }, "", "unknown", mcpcore.CauseCannotTell, "crm answered 422"},
		{"the system does not answer", func(c *crm) { c.srv.Close() }, "", "", "", "did not answer"},
		{"the system is busy", func(c *crm) { c.getCode = 429 }, "", "", "", "crm answered 429"},
		{"the system is broken", func(c *crm) { c.getCode = 502 }, "", "", "", "crm answered 502"},
		{"the key is refused", func(c *crm) { c.getCode = 401 }, "", "", "", "did not accept the key"},
		{"the key has no right", func(c *crm) { c.getCode = 403 }, "", "", "", "crm answered 403"},
		// «Сделки нет» здесь сказано незнакомцу: исхода ждут до нового ключа.
		{"the answer is for a stranger", func(c *crm) { c.turnAway("DENIED") }, "", "", "", "did not accept the key of this server (X-Login-Reason: DENIED) and answered as to a stranger (404)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCRM(t, nil)
			r := newReceipts(t)
			s := c.server(r, limits, nil)
			s.beforeSend = func() { panic("kill -9") }
			s.Core().HandleContext(t.Context(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"update_deal","arguments":`+args+`}}`))
			if rs := readReceipts(t, r); len(rs) != 1 || rs[0].step != "intent" {
				t.Fatalf("receipts of the cut-off change: %+v", rs)
			}
			tc.after(c)
			next := c.server(r, limits, nil)
			if tc.file != "" {
				next.d = parse(t, tc.file)
				next.c.d = next.d
			}
			n, err := next.Settle(t.Context())
			rs := readReceipts(t, r)
			if tc.outcome == "" {
				if n != 0 || err == nil || !strings.Contains(err.Error(), tc.why) || len(rs) != 1 {
					t.Fatalf("settled %d: %v; receipts %+v", n, err, rs)
				}
				return
			}
			if n != 1 || err != nil || len(rs) != 2 {
				t.Fatalf("settled %d: %v; receipts %+v", n, err, rs)
			}
			o := rs[1]
			if o.ActionID != rs[0].ActionID || o.Outcome != tc.outcome || o.Cause != tc.cause || !strings.Contains(o.Error, tc.why) || !strings.Contains(string(o.raw.Body), `"settled"`) ||
				(tc.outcome == "committed") != (o.Rows == 1) || (tc.outcome == "unknown") != o.RowsUnknown || o.Record != "id 410" || o.Change != nil {
				t.Errorf("the outcome: %+v", o.Receipt)
			}
			if tc.outcome == "committed" && !strings.Contains(string(o.raw.Body), `"settled":"by reading the record back, after the action ended without its outcome receipt"`) {
				t.Errorf("the outcome does not say how it was found out: %s", o.raw.Body)
			}
			// Ни одного изменения выяснение не послало.
			if _, sent := c.count(); sent != 0 {
				t.Errorf("%d changes sent while settling", sent)
			}
		})
	}
}

// ⭐ Система ещё работает над запросом, когда сервер уже поднялся (P-1059):
// исхода ждут столько, сколько ждал бы неубитый сервер, — от начала действия, а
// не от запуска, — и ни одного изменения не посылают. Действие старше — одно
// чтение; часы, переведённые назад, ожидания не удлиняют.
func TestSettleWaitsForTheSystem(t *testing.T) {
	const call = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"update_deal","arguments":{"id":410,"fields":{"STAGE_ID":"WON"},"reason":"paid"}}}`
	cutOff := func(t *testing.T) (*crm, mcpcore.Receipts) {
		c, r := newCRM(t, nil), newReceipts(t)
		s := c.server(r, limits, nil)
		s.beforeSend = func() { panic("kill -9") }
		s.Core().HandleContext(t.Context(), []byte(call))
		return c, r
	}
	outcome := func(t *testing.T, r mcpcore.Receipts) string {
		rs := readReceipts(t, r)
		if len(rs) != 2 {
			t.Fatalf("receipts: %+v", rs)
		}
		return rs[1].Outcome
	}
	t.Run("the change comes later", func(t *testing.T) {
		t.Parallel()
		c, r := cutOff(t)
		reads, _ := c.count()
		c.onRead = func(n int) bool { // третье чтение после запуска
			if n == reads+3 {
				c.deal["STAGE_ID"] = "WON"
			}
			return true
		}
		if n, err := c.server(r, limits, nil).Settle(t.Context()); n != 1 || err != nil || outcome(t, r) != "committed" {
			t.Errorf("settled %d, %v: %s", n, err, outcome(t, r))
		}
		if _, sent := c.count(); sent != 0 {
			t.Errorf("%d changes sent while settling", sent)
		}
	})
	t.Run("it never comes", func(t *testing.T) {
		t.Parallel()
		before := time.Now()
		c, r := cutOff(t)
		reads, _ := c.count()
		next, began := c.server(r, limits, nil), time.Now()
		if n, err := next.Settle(t.Context()); n != 1 || err != nil || outcome(t, r) != "unknown" {
			t.Errorf("settled %d, %v: %s", n, err, outcome(t, r))
		}
		// Действие началось между before и began, а ждут — от его начала. На занятой
		// машине между ними бывает и полсекунды (P-1142).
		if most := next.cfg.ActionTimeout + next.cfg.SettleWait; time.Since(before) < most-50*time.Millisecond || time.Since(began) > most+5*time.Second {
			t.Errorf("the outcome was given up %s to %s after the action began, want %s", time.Since(began), time.Since(before), most)
		}
		if now, _ := c.count(); now-reads > 40 { // раз в SettleEvery
			t.Errorf("%d reads of the record in %s", now-reads, next.cfg.ActionTimeout+next.cfg.SettleWait)
		}
	})
	t.Run("the action is old", func(t *testing.T) {
		t.Parallel()
		c, r := cutOff(t)
		reads, _ := c.count()
		next := c.server(r, limits, nil)
		next.now = func() time.Time { return time.Now().Add(next.cfg.ActionTimeout + next.cfg.SettleWait) }
		if n, err := next.Settle(t.Context()); n != 1 || err != nil || outcome(t, r) != "unknown" {
			t.Errorf("settled %d, %v: %s", n, err, outcome(t, r))
		}
		if now, _ := c.count(); now != reads+1 {
			t.Errorf("%d reads of the record of an old action, want 1", now-reads)
		}
	})
	t.Run("clocks", func(t *testing.T) {
		s := newCRM(t, nil).server(newReceipts(t), limits, nil)
		now := time.Now()
		s.now = func() time.Time { return now }
		most := s.cfg.ActionTimeout + s.cfg.SettleWait
		for at, want := range map[string]time.Duration{
			now.Format(time.RFC3339Nano):                      most,
			now.Add(-time.Second).Format(time.RFC3339Nano):    most - time.Second,
			now.Add(-time.Hour).Format(time.RFC3339Nano):      0,
			now.Add(time.Hour).UTC().Format(time.RFC3339Nano): most,
			"yesterday": most,
		} {
			if got := s.awaited(mcpcore.Cut{Time: at}); got != want {
				t.Errorf("an action of %s at %s is waited for %s, want %s", at, now.Format(time.RFC3339Nano), got, want)
			}
		}
	})
}

// ⭐ Адрес в настройках сменили (или два портала пишут в один файл квитанций):
// оборванное изменение первого портала по записи второго не выясняют — сделка
// 410 там чужая.
func TestSettleAtAnotherAddress(t *testing.T) {
	first, second := newCRM(t, nil), newCRM(t, nil)
	second.set("STAGE_ID", "WON")
	r := newReceipts(t)
	s := first.server(r, limits, nil)
	s.beforeSend = func() { panic("kill -9") }
	s.Core().HandleContext(t.Context(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"update_deal","arguments":{"id":410,"fields":{"STAGE_ID":"WON"},"reason":"paid"}}}`))
	if n, err := second.server(r, limits, nil).Settle(t.Context()); n != 1 || err != nil {
		t.Fatalf("settled %d: %v", n, err)
	}
	if o := readReceipts(t, r)[1]; o.Outcome != "unknown" || o.Cause != mcpcore.CauseCannotTell || !strings.Contains(o.Error, "the address of the system in the server's settings has changed since") {
		t.Errorf("the outcome: %+v", o.Receipt)
	}
	if reads, _ := second.count(); reads != 0 {
		t.Errorf("%d reads of a record of another portal", reads)
	}
	// Отпечаток — у адреса и значений, а не у ключа: ключ меняют, а система та
	// же. Самого адреса в состоянии нет.
	a := Address{BaseURL: "https://x.kz/api/", Values: map[string]string{"org": "1"}, Secrets: map[string]string{"token": "a"}}
	same := Address{BaseURL: "https://x.kz/api", Values: map[string]string{"org": "1"}, Secrets: map[string]string{"token": "b"}}
	if a.fingerprint() != same.fingerprint() || len(a.fingerprint()) != 32 {
		t.Errorf("%s and %s", a.fingerprint(), same.fingerprint())
	}
	for _, b := range []Address{{BaseURL: "https://y.kz/api", Values: a.Values}, {BaseURL: a.BaseURL, Values: map[string]string{"org": "2"}}, {BaseURL: a.BaseURL}} {
		if b.fingerprint() == a.fingerprint() {
			t.Errorf("%+v is taken for %+v", b, a)
		}
	}
}

// Два сеанса одного агента на одном файле: один убит посреди изменения, другой
// работает дальше — и следующим же своим изменением выясняет, чем оно
// кончилось, а не ждёт, пока кто-нибудь запустит третий.
func TestAnotherSessionIsCutOff(t *testing.T) {
	c := newCRM(t, nil)
	r := newReceipts(t)
	a, b := c.server(r, limits, nil), c.server(r, limits, nil)
	if text, isErr := callTool(t, b, "update_deal", `{"id":410,"fields":{"TITLE":"first"},"reason":"r"}`); isErr {
		t.Fatal(text)
	}
	a.beforeSend = func() { panic("kill -9") }
	a.Core().HandleContext(t.Context(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"update_deal","arguments":{"id":410,"fields":{"STAGE_ID":"WON"},"reason":"paid"}}}`))
	if text, isErr := callTool(t, b, "update_deal", `{"id":410,"fields":{"TITLE":"second"},"reason":"r"}`); isErr {
		t.Fatal(text)
	}
	rs := readReceipts(t, r)
	cut := rs[2]
	if len(rs) != 6 || cut.step != "intent" || rs[3].ActionID != cut.ActionID || rs[3].step != "outcome" || rs[3].Outcome != "unknown" || rs[4].step != "intent" {
		t.Fatalf("receipts: %+v", rs)
	}
}

// В состоянии шлюза — отпечатки значений, а не они сами; номер записи длиннее
// 2^53 остаётся собой.
func TestSettleKey(t *testing.T) {
	s := New(Config{Description: parse(t, crmFile)}, nil)
	body := `{"tool":"update_deal","change":{"system":"crm","description":"` + s.d.sum + `","record":{"id":9007199254740993},"before":{"TITLE":"old"},"after":{"TITLE":"Иванов И. И.","OPPORTUNITY":1000.00}}}`
	e := mcpcore.Entry{Body: json.RawMessage(body)}
	e.Tool = "update_deal"
	key := string(s.SettleKey(e))
	if strings.Contains(key, "Иванов") || !strings.Contains(key, `"id":9007199254740993`) || !strings.Contains(key, s.d.sum) {
		t.Errorf("the key: %s", key)
	}
	// Значение, записанное иначе, — то же значение.
	f := s.d.tools["update_deal"].fields["OPPORTUNITY"]
	if f.fingerprint(json.Number("1000.00")) != f.fingerprint("1000") || f.fingerprint("1000") == f.fingerprint("1001") {
		t.Error("the fingerprint of a number depends on how it is written")
	}
	for _, bad := range []string{`{}`, `{"change":null}`, `{"change":[]}`, `[]`} {
		e.Body = json.RawMessage(bad)
		if key := s.SettleKey(e); key != nil {
			t.Errorf("%s: a key %s", bad, key)
		}
	}
	// Инструмент чтения и инструмент, которого в описании нет.
	for _, tool := range []string{"get_deal", "drop_deal"} {
		e.Tool, e.Body = tool, json.RawMessage(body)
		if key := s.SettleKey(e); key != nil {
			t.Errorf("%s: a key %s", tool, key)
		}
	}
}

// Номер записи длиннее 2^53 после перезапуска — тот же номер: по округлённому
// выяснили бы чужую запись.
func TestSettleLongNumber(t *testing.T) {
	const id = "9007199254740993"
	c := newCRM(t, nil)
	c.set("ID", id)
	r := newReceipts(t)
	s := c.server(r, limits, nil)
	s.beforeSend = func() { c.set("STAGE_ID", "WON"); panic("kill -9") }
	s.Core().HandleContext(t.Context(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"update_deal","arguments":{"id":`+id+`,"fields":{"STAGE_ID":"WON"},"reason":"r"}}}`))
	if n, err := c.server(r, limits, nil).Settle(t.Context()); n != 1 || err != nil {
		t.Fatalf("settled %d: %v", n, err)
	}
	if rs := readReceipts(t, r); rs[1].Outcome != "committed" || rs[1].Record != "id "+id {
		t.Errorf("the outcome: %+v", rs[1].Receipt)
	}
}
