package mcpserver

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// receiptBeforeAction — Receipt, как он был до общего типа gateway.Action
// (personal-tokens 57e7f0f): копия, чтобы было с чем сравнить.
type receiptBeforeAction struct {
	ActionID   string          `json:"action_id"`
	Time       string          `json:"time"`
	Agent      string          `json:"agent"`
	Tool       string          `json:"tool"`
	SQL        string          `json:"sql"`
	Statements []string        `json:"statements,omitempty"`
	SQLSHA256  string          `json:"sql_sha256,omitempty"`
	Reason     string          `json:"reason,omitempty"`
	XID        string          `json:"xid,omitempty"`
	FullXID    string          `json:"xid8,omitempty"`
	DBStarted  string          `json:"db_started,omitempty"`
	DBTimeline string          `json:"db_timeline,omitempty"`
	Outcome    string          `json:"outcome"`
	Tags       []string        `json:"tags,omitempty"`
	Rows       int             `json:"rows,omitempty"`
	Cause      string          `json:"cause,omitempty"`
	Alerted    bool            `json:"alerted,omitempty"`
	Error      string          `json:"error,omitempty"`
	Undoes     string          `json:"undoes,omitempty"`
	Client     json.RawMessage `json:"client,omitempty"`
	Info       map[string]any  `json:"-"`
}

// bodyBeforeAction — тело квитанции, как его писал bodyOf до общего типа.
func bodyBeforeAction(rc receiptBeforeAction) json.RawMessage {
	data, _ := json.Marshal(rc)
	if len(rc.Info) == 0 {
		return data
	}
	var m map[string]any
	json.Unmarshal(data, &m)
	for k, v := range rc.Info {
		if _, taken := m[k]; !taken {
			m[k] = v
		}
	}
	data, _ = json.Marshal(m)
	return data
}

// Общие поля тела квитанции — один тип на сервер и сборщик (DECISIONS,
// п. 72). Квитанции, записанные до того, лежат в файлах: сервер читает их
// так же, как читал, — свои квитанции, историю действий, счёт пределов; а
// тело, которое он пишет теперь, — тот же объект JSON. Поля и значения — как
// у квитанций из тестов пакета, и одна квитанция со всеми полями.
func TestReceiptsWrittenBeforeTheCommonTypeReadTheSame(t *testing.T) {
	now := time.Now().UTC()
	at := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339Nano) }
	client := json.RawMessage(`{"name":"claude-code","version":"2.1.3"}`)
	old := []struct {
		step string
		rc   receiptBeforeAction
	}{
		{alert.StepOutcome, receiptBeforeAction{ActionID: "a-1", Time: at(-50 * time.Second), Agent: "support-bot", Tool: "execute",
			SQL: "UPDATE accounts SET note = 'b'", XID: "751", Outcome: "committed"}},
		{alert.StepOutcome, receiptBeforeAction{ActionID: "a-x", Time: at(-40 * time.Second), Agent: "support-bot", Tool: "execute",
			SQL: "UPDATE accounts SET note = 'x' WHERE id <= 40", Outcome: "committed", Rows: 40, XID: "900"}},
		{alert.StepOutcome, receiptBeforeAction{ActionID: "a-r", Time: at(-30 * time.Second), Agent: "support-bot", Tool: "execute",
			SQL: "UPDATE accounts SET note = 'r'", Outcome: "refused", Cause: CauseRate, Alerted: true, Client: client,
			Error: "4 actions in the last minute, and the limit is 4", Info: map[string]any{"actions": 4, "limit": 4}}},
		{alert.StepUndo, receiptBeforeAction{ActionID: "u-1", Time: at(-20 * time.Second), Agent: "support-bot", Tool: "undo_apply",
			Reason: "wrong rows", Undoes: "a-1", XID: "760", FullXID: "4294968056", DBStarted: "1763632800123456", DBTimeline: "2",
			Outcome: OutcomePending, Client: client}},
		{alert.StepOutcome, receiptBeforeAction{ActionID: "u-1", Time: at(-20 * time.Second), Agent: "support-bot", Tool: "undo_apply",
			Reason: "wrong rows", Undoes: "a-1", XID: "760", FullXID: "4294968056", DBStarted: "1763632800123456", DBTimeline: "2",
			Outcome: "committed", Rows: 2, Client: client}},
		{alert.StepIntent, receiptBeforeAction{ActionID: "a-3", Time: at(-10 * time.Second), Agent: "support-bot", Tool: "execute",
			SQL: "UPDATE accounts SET note = 'a';\nUPDATE accounts SET note = 'b'", Statements: []string{"UPDATE accounts SET note = 'a'", "UPDATE accounts SET note = 'b'"},
			Reason: "tidy the notes", XID: "752", FullXID: "4294968048", DBStarted: "1763632800123456", DBTimeline: "2", Outcome: OutcomePending, Client: client}},
		{alert.StepOutcome, receiptBeforeAction{ActionID: "a-3", Time: at(-10 * time.Second), Agent: "support-bot", Tool: "execute",
			SQLSHA256: "5f0c1b2a8c1e0a6f4b8a1d3e9c7b5a4f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b", Reason: "tidy the notes",
			XID: "752", FullXID: "4294968048", DBStarted: "1763632800123456", DBTimeline: "2", Outcome: "refused", Tags: []string{"UPDATE 9", "UPDATE 1"},
			Rows: 10, Cause: CauseWindowRows, Error: "with its 10 rows the agent would have changed 13 rows in the last 1h0m0s, and the limit is 12",
			Client: client, Info: map[string]any{"rows": 10, "window_rows": 3, "limit": 12, "window": "1h0m0s"}}},
		{alert.StepOutcome, receiptBeforeAction{ActionID: "q-1", Time: at(-5 * time.Second), Agent: "support-bot", Tool: "query",
			SQL: "SELECT 1", Outcome: "failed", Cause: CauseRole, Alerted: true, Error: "the role of the MCP server is not its own: x", Client: client}},
	}
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	s := serverOn(t, &fakeDB{}, path, func(c *Config) { c.Window = time.Hour })
	for _, o := range old {
		body := bodyBeforeAction(o.rc)
		var refs []gateway.Ref
		if o.step != alert.StepOutcome {
			refs = []gateway.Ref{{Source: "postgres", Subject: o.rc.XID}}
		}
		a, err := gateway.Append(path, testKey, "esmcp", gateway.Draft{Time: now, Action: o.rc.ActionID, Step: o.step, Refs: refs, Body: body})
		if err != nil {
			t.Fatal(err)
		}
		got, step, ok := s.own(a.Line)
		if !ok || step != o.step {
			t.Fatalf("%s: not read as the server's own receipt (%v, %s)", body, ok, step)
		}
		var was receiptBeforeAction
		json.Unmarshal(body, &was)
		w, n := reflect.ValueOf(was), reflect.ValueOf(got)
		for i := range w.NumField() {
			f := w.Type().Field(i)
			if !reflect.DeepEqual(n.FieldByName(f.Name).Interface(), w.Field(i).Interface()) {
				t.Errorf("%s: %s is %#v, and before it was %#v", body, f.Name, n.FieldByName(f.Name).Interface(), w.Field(i).Interface())
			}
		}
		// Тело, записанное теперь, — тот же объект: те же поля и значения.
		got.Info = o.rc.Info
		var before, after map[string]any
		json.Unmarshal(body, &before)
		json.Unmarshal(bodyOf(got), &after)
		if !reflect.DeepEqual(before, after) {
			t.Errorf("the body written now differs:\n%s\nbefore:\n%s", bodyOf(got), body)
		}
	}
	// История и счёт — по тем же квитанциям: действие — по последней квитанции,
	// в счёт — execute и undo_apply, кроме отказов за частоту; строки — у
	// зафиксированных; намерение без исхода (a-3 здесь с исходом) не висит.
	list, err := s.latest(10)
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	for _, rc := range list {
		seen = append(seen, rc.ActionID+" "+rc.Outcome)
	}
	if want := []string{"a-1 committed", "a-x committed", "a-r refused", "u-1 committed", "a-3 refused", "q-1 failed"}; !reflect.DeepEqual(seen, want) {
		t.Fatalf("the history of old receipts is %v, want %v", seen, want)
	}
	actions, rows, alerted, err := s.usage(now, "")
	if err != nil {
		t.Fatal(err)
	}
	if actions != 4 || rows != 42 || alerted[CauseRate].IsZero() || alerted[CauseRole].IsZero() {
		t.Fatalf("counted from old receipts: %d actions, %d rows, alerts %v; want 4, 42 and both alerts", actions, rows, alerted)
	}
}
