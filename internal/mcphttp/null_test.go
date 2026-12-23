package mcphttp

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
	"github.com/Nikolay1994Kaz/evidencestore/internal/approval/approvaltest"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
)

// clearable — описание, где дату и стадию можно очистить ("null": true).
var clearable = strings.NewReplacer(`"CLOSEDATE": "date"`, `"CLOSEDATE": {"type": "date", "null": true}`,
	`{"type": "string", "about": "The stage"}`, `{"type": "string", "about": "The stage.", "enum": ["NEW", "WON"], "null": true}`).Replace(crmFile)

// ⭐ Поле очищают словом null: оно уходит в запрос, пустая запись — «сделано», а
// квитанция говорит, что стояло (P-995). Без этого срок, которого раньше не
// было, агент поставил бы, а снять не мог.
func TestNullEmptiesAField(t *testing.T) {
	c := newCRM(t, nil)
	r := newReceipts(t)
	s := c.server(r, limits, nil)
	s.d = parse(t, clearable)
	s.c.d = s.d
	const empty = `{"id":410,"fields":{"CLOSEDATE":null},"reason":"no date"}`
	text, isErr := callTool(t, s, "update_deal", empty)
	if isErr || !strings.Contains(text, `"after":{"CLOSEDATE":null},"before":{"CLOSEDATE":"2026-12-25T03:00:00+05:00"},"outcome":"committed"`) {
		t.Fatalf("%v %s", isErr, text)
	}
	if len(c.bodies) != 1 || c.bodies[0] != `{"fields":{"CLOSEDATE":null},"id":410}` || c.deal["CLOSEDATE"] != nil {
		t.Errorf("sent %v; the deal %v", c.bodies, c.deal)
	}
	rs := readReceipts(t, r)
	if len(rs) != 2 || rs[1].Seen != seenNew {
		t.Fatalf("receipts: %+v", rs)
	}
	for _, x := range rs {
		if after, named := x.Change.After["CLOSEDATE"]; !named || after != nil || x.Change.Text() != "id 410: CLOSEDATE 2026-12-25T03:00:00+05:00 → —" {
			t.Errorf("the %s says: %s", x.step, x.raw.Body)
		}
	}
	// Уже пусто — менять нечего.
	if text, isErr = callTool(t, s, "update_deal", empty); isErr || !strings.Contains(text, `"outcome":"unchanged"`) || len(c.bodies) != 1 {
		t.Errorf("again: %v %s; sent %v", isErr, text, c.bodies)
	}
	// CRM промолчала и поля не очистила — так и сказано.
	c.set("CLOSEDATE", "2027-01-31T03:00:00+05:00")
	c.mode = "ignored"
	if text, isErr = callTool(t, s, "update_deal", empty); !isErr || !strings.Contains(text, "it may ignore these fields or apply them later") {
		t.Errorf("ignored: %v %s", isErr, text)
	}
	// Пустого слова нет: что писать, сказано в отказе.
	if text, isErr = callTool(t, s, "update_deal", `{"id":410,"fields":{"CLOSEDATE":""},"reason":"r"}`); !isErr || !strings.Contains(text, `CLOSEDATE: a date is expected as YYYY-MM-DD, not ""; null empties the field`) {
		t.Errorf("an empty text for a date: %v %s", isErr, text)
	}
	if text, isErr = callTool(t, s, "update_deal", `{"id":410,"fields":{"TITLE":null},"reason":"r"}`); !isErr || !strings.HasSuffix(text, "TITLE: a string is expected, in quotes, not null") {
		t.Errorf("a field that stays: %v %s", isErr, text)
	}
}

// Модели сказано, что поле очищают; перечень значений null тоже держит.
func TestNullInTheTools(t *testing.T) {
	s := New(Config{Description: parse(t, clearable), Limits: limits}, nil)
	got, _ := json.Marshal(s.Tools())
	for _, want := range []string{
		`"CLOSEDATE":{"description":"null empties the field.","format":"date","type":["string","null"]}`,
		`"STAGE_ID":{"description":"The stage. null empties the field.","enum":["NEW","WON",null],"type":["string","null"]}`,
		`"TITLE":{"type":"string"}`,
	} {
		if !strings.Contains(string(got), want) {
			t.Errorf("no %s\nin %s", want, got)
		}
	}
	if q := s.d.tools["update_deal"].fields["STAGE_ID"]; len(q.enum) != 2 {
		t.Errorf("the values of the description have changed: %v", q.enum)
	}
	if text := strings.Join(s.d.Text(), "\n"); !strings.Contains(text, "CLOSEDATE date (null empties it), COMMENTS string, ") {
		t.Errorf("in words:\n%s", text)
	}
}

// Оборванная очистка: запись пуста — сделано; не пуста — неизвестно.
func TestSettleAnEmptiedField(t *testing.T) {
	for want, date := range map[string]any{"committed": nil, "unknown": "2026-12-25T03:00:00+05:00"} {
		c := newCRM(t, nil)
		r := newReceipts(t)
		open := func() *Server {
			s := c.server(r, limits, nil)
			s.d = parse(t, clearable)
			s.c.d = s.d
			return s
		}
		s := open()
		s.beforeSend = func() { panic("kill -9") }
		s.Core().HandleContext(t.Context(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"update_deal","arguments":{"id":410,"fields":{"CLOSEDATE":null},"reason":"r"}}}`))
		c.set("CLOSEDATE", date)
		n, err := open().Settle(t.Context())
		if rs := readReceipts(t, r); n != 1 || err != nil || len(rs) != 2 || rs[1].Outcome != want {
			t.Errorf("want %s: settled %d, %v; %+v", want, n, err, rs)
		}
	}
}

// ⭐ Человек, который разрешает очистку, видит «было» и пустое «станет», и уходит
// null, а не слово.
func TestApprovalOfAnEmptiedField(t *testing.T) {
	desk := approvaltest.New(t)
	lim := limits
	lim.Approve = true
	c := newCRM(t, nil)
	r := newReceipts(t)
	s := New(quick(Config{Agent: "sales-bot", Description: parse(t, clearable), Address: c.address(), Limits: lim, Approvals: &mcpcore.Approvals{Source: desk.Source()},
		ReceiptsPath: r.Path, HeadPath: r.Head, Key: r.Key, Gateway: r.Gateway}), nil)
	text, _ := callTool(t, s, "update_deal", `{"id":410,"fields":{"CLOSEDATE":null},"reason":"r"}`)
	x := regexp.MustCompile(`"approval": "([^"]+)"`).FindStringSubmatch(text)
	rs := readReceipts(t, r)
	if x == nil || len(rs) != 1 || rs[0].Ask == nil {
		t.Fatalf("%s; %+v", text, rs)
	}
	if f := rs[0].Change.Fields(); len(f) != 1 || f[0].After != nil || f[0].Before == nil || *f[0].Before != "2026-12-25T03:00:00+05:00" {
		t.Errorf("the person sees %+v", f)
	}
	desk.Decide(t, x[1], approval.Decision{Server: "esmcp", Agent: "sales-bot", Tool: "update_deal", Sum: rs[0].Ask.Sum, Rows: 1, By: "petrova"}, true, time.Now())
	if text, isErr := callTool(t, s, "update_deal", `{"id":410,"fields":{"CLOSEDATE":null},"approval":"`+x[1]+`"}`); isErr || len(c.bodies) != 1 || c.bodies[0] != `{"fields":{"CLOSEDATE":null},"id":410}` {
		t.Errorf("allowed: %v %s; sent %v", isErr, text, c.bodies)
	}
}
