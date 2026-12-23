package mcp1c

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
	"github.com/Nikolay1994Kaz/evidencestore/internal/approval/approvaltest"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
)

// ⭐ Одобрение в 1С (п. 127): 1С считает строки сама и на первой лишней
// откатывает всё, поэтому без одобрения ей называют approve_over, а с ним —
// обычный бюджет. Отпечаток — по операциям, как их записала квитанция.
func TestApproval(t *testing.T) {
	desk := approvaltest.New(t)
	lim := mcpcore.Limits{RowLimit: 20, WindowRows: 30, Window: time.Hour, Approve: true, ApproveOver: 2}
	e := newEnv(t, Config{Rules: func() mcpcore.Grant {
		return mcpcore.Grant{Version: "v", Rule: 1, Write: true, Limits: lim, Owner: "ivanov"}
	}, Approvals: &mcpcore.Approvals{Source: desk.Source(), URL: "https://approve.example.com/"}})
	call := func(args string) (string, bool) {
		t.Helper()
		text, isErr, _ := e.call(t, context.Background(), "execute", args)
		return text, isErr
	}
	const set = `[{"op":"update","type":"Справочник.Товары","ref":"59876596-f19d-11f1-877d-fe6b02300d51","fields":{"Цена":60.10,"Имя":"<Хлеб & соль>"}}]`
	budgets := func() (out []float64) {
		for _, a := range e.f.sent() {
			out = append(out, a["budget"].(float64))
		}
		return out
	}

	e.f.rows = 5
	text, isErr := call(`{"ops":` + set + `,"reason":"new price"}`)
	if !isErr || !strings.Contains(text, "nothing changed: it would change at least 5 rows, and a change of more than 2 needs a person's approval") {
		t.Fatalf("%v %s", isErr, text)
	}
	if b := budgets(); b[0] != 2 {
		t.Fatalf("the budget sent to 1C: %v, want approve_over", b)
	}
	x := regexp.MustCompile(`"approval": "([^"]+)"`).FindStringSubmatch(text)[1]
	rs := e.receipts(t)
	in, out := rs[0], rs[1]
	sum, err := approval.Sum(in.Body)
	if err != nil || in.Step != alert.StepIntent || out.body.Ask == nil || out.body.Ask.Sum != sum || !out.body.Ask.More || out.body.Ask.Rows != 5 || out.body.Cause != mcpcore.CauseNeedsApproval {
		t.Fatalf("the request: %+v; the sum of its operations is %s (%v)", out.body.Action, sum, err)
	}
	desk.Decide(t, x, approval.Decision{Server: "esmcp-1c", Agent: "support-bot", Tool: "execute", Sum: sum, Rows: 5, More: true, By: "petrova"}, true, time.Now())

	// Другие операции с этим номером до 1С не доходят; те же, но с пробелами, — те же.
	if text, isErr = call(`{"ops":` + strings.Replace(set, "60.10", "6010", 1) + `,"approval":"` + x + `"}`); !isErr || !strings.Contains(text, "asked for another change") || len(e.f.sent()) != 1 {
		t.Fatalf("%v %s; 1C got %d actions", isErr, text, len(e.f.sent()))
	}
	text, isErr = call(`{"ops":` + strings.ReplaceAll(set, ",", " ,\n ") + `,"reason":"allowed","approval":"` + x + `"}`)
	if isErr || !strings.Contains(text, `"outcome":"committed"`) {
		t.Fatalf("%v %s", isErr, text)
	}
	if b := budgets(); len(b) != 2 || b[1] != 20 {
		t.Fatalf("the budgets sent to 1C: %v, want row_limit for the approved one", b)
	}
	rs = e.receipts(t)
	if in := rs[len(rs)-2]; in.Approval == nil || in.Approval.Format != approval.Format {
		t.Fatalf("the intent: %+v", in.Approval)
	}
	if text, isErr = call(`{"ops":` + set + `,"approval":"` + x + `"}`); !isErr || !strings.Contains(text, "is spent") {
		t.Fatalf("%v %s", isErr, text)
	}

	// Строк больше, чем одному действию можно, — отказ, а не вопрос человеку.
	e.f.rows = 21
	if text, isErr = call(`{"ops":` + set + `}`); !isErr || !strings.Contains(text, "at most 20") || strings.Contains(text, "approval") {
		t.Fatalf("over row_limit: %v %s", isErr, text)
	}
	// Операций больше, чем строк в пределе, — в 1С не идёт вовсе (раньше 1С
	// останавливалась на третьей строке, и человека спрашивали о действии,
	// которое не прошло бы и с его разрешением).
	many := func(n int) string { return `[` + strings.Repeat(set[1:len(set)-1]+`,`, n-1) + set[1:] }
	e.f.rows = 3
	went := len(e.f.sent())
	if text, isErr = call(`{"ops":` + many(21) + `}`); !isErr || !strings.Contains(text, "at most 20") || strings.Contains(text, "approval") || len(e.f.sent()) != went {
		t.Fatalf("21 operations under row_limit 20: %v %s; 1C got %d more", isErr, text, len(e.f.sent())-went)
	}
	if o := lastOutcome(t, e); o.Outcome != "refused" || o.Cause != mcpcore.CauseRowLimit || o.Rows != 21 || o.Ask != nil || len(o.Ops) == 0 {
		t.Fatalf("the receipt of 21 operations: %+v", o)
	}
	// Человеку названо не меньше, чем операций: 1С остановилась на третьей.
	if text, isErr = call(`{"ops":` + many(12) + `}`); !isErr || !strings.Contains(text, "it would change at least 12 rows") {
		t.Fatalf("12 operations: %v %s", isErr, text)
	}
	if o := lastOutcome(t, e); o.Ask == nil || o.Ask.Rows != 12 || !o.Ask.More {
		t.Fatalf("the request of 12 operations: %+v", o.Ask)
	}
	// Маленькое действие идёт само.
	e.f.rows = 2
	if text, isErr = call(`{"ops":` + set + `}`); isErr {
		t.Fatalf("2 rows: %s", text)
	}
	// В окне осталось меньше, чем правило даёт без человека: предел окна, и
	// одобрение его не снимет — человека не спрашивают.
	lim.WindowRows = 8 // 5 + 2 уже изменено
	e.f.rows = 3
	if text, isErr = call(`{"ops":` + set + `}`); !isErr || !strings.Contains(text, "more than 8 rows in the last") || strings.Contains(text, "needs a person's approval") {
		t.Fatalf("over the window: %v %s", isErr, text)
	}
	if b := budgets(); b[len(b)-1] != 1 {
		t.Fatalf("the budget near the end of the window: %v, want 1", b)
	}
}

// В описании execute — слова об одобрении и аргумент, когда правило их требует.
func TestToolsSayAboutApprovals(t *testing.T) {
	for _, on := range []bool{true, false} {
		e := newEnv(t, Config{Rules: func() mcpcore.Grant {
			return mcpcore.Grant{Version: "v", Rule: 1, Write: true, Limits: mcpcore.Limits{RowLimit: 20, Approve: on, ApproveOver: 2}}
		}})
		for _, tool := range e.s.Tools() {
			props := tool["inputSchema"].(map[string]any)["properties"].(map[string]any)
			want := on && tool["name"] == "execute"
			if (props["approval"] != nil) != want || strings.Contains(tool["description"].(string), "A change of more than 2 rows needs a person's approval") != want {
				t.Errorf("approve %v, %s: %v", on, tool["name"], tool)
			}
		}
	}
}
