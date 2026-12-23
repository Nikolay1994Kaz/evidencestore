package mcphttp

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
	"github.com/Nikolay1994Kaz/evidencestore/internal/approval/approvaltest"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
)

// Правило стало требовать одобрений на ходу, а раздела approvals у сервера
// нет: в систему не уходит ничего.
func TestApprovalWithNobodyToAsk(t *testing.T) {
	lim := limits
	lim.Approve = true
	c := newCRM(t, nil)
	r := newReceipts(t)
	s := New(quick(Config{Agent: "sales-bot", Description: parse(t, crmFile), Address: c.address(),
		Rules:        func() mcpcore.Grant { return mcpcore.Grant{Version: "v", Rule: 1, Write: true, Limits: lim} },
		ReceiptsPath: r.Path, HeadPath: r.Head, Key: r.Key, Gateway: r.Gateway}), nil)
	for _, x := range []string{"", `,"approval":"20261222T100000Z-aabbccddeeff"`} {
		text, isErr := callTool(t, s, "update_deal", `{"id":410,"fields":{"STAGE_ID":"WON"}`+x+`}`)
		if _, n := c.count(); !isErr || !strings.Contains(text, "its config has no section approvals") || n != 0 {
			t.Fatalf("%v %s; sent %d", isErr, text, n)
		}
	}
}

// ⭐ Одобрение (п. 127) у системы, где откатить нельзя: действие
// останавливается раньше отправки, человек видит «было → станет», и по его
// решению уходит ровно это — если запись с тех пор не поправили.
func TestApproval(t *testing.T) {
	desk := approvaltest.New(t)
	lim := limits
	lim.Approve = true // approve_over: 0 — каждое изменение
	c := newCRM(t, nil)
	r := newReceipts(t)
	s := New(quick(Config{Agent: "sales-bot", Description: parse(t, crmFile), Address: c.address(),
		Rules: func() mcpcore.Grant {
			return mcpcore.Grant{Version: "v", Rule: 1, Write: true, Limits: lim, Owner: "ivanov"}
		},
		Approvals:    &mcpcore.Approvals{Source: desk.Source(), URL: "https://approve.example.com/"},
		ReceiptsPath: r.Path, HeadPath: r.Head, Key: r.Key, Gateway: r.Gateway}), nil)
	const set = `"id":410,"fields":{"STAGE_ID":"WON"}`
	call := func(args string) (string, bool) { t.Helper(); return callTool(t, s, "update_deal", args) }
	sent := func() int { _, n := c.count(); return n }
	number := regexp.MustCompile(`"approval": "([^"]+)"`)

	text, isErr := call(`{` + set + `,"reason":"paid"}`)
	if !isErr || !strings.Contains(text, "was refused, nothing was sent and nothing changed: it would change 1 row, and every change needs a person's approval") || sent() != 0 {
		t.Fatalf("%v %s; sent %d", isErr, text, sent())
	}
	x := number.FindStringSubmatch(text)[1]
	// Намерения нет: ничего не посылали. Человек решает по квитанции исхода, и
	// в ней — всё изменение с прежними значениями.
	rs := readReceipts(t, r)
	if len(rs) != 1 || rs[0].step != "outcome" || rs[0].Cause != mcpcore.CauseNeedsApproval || rs[0].Ask == nil || rs[0].Ask.Rows != 1 || rs[0].Change.Text() != "id 410: STAGE_ID NEW → WON" {
		t.Fatalf("the request: %+v", rs)
	}
	sum, err := approval.Sum(rs[0].raw.Body)
	if err != nil || sum != rs[0].Ask.Sum {
		t.Fatalf("the sum of what the person sees is %s (%v), and the server asked about %s", sum, err, rs[0].Ask.Sum)
	}
	allow := func(id, sum string) {
		desk.Decide(t, id, approval.Decision{Server: "esmcp", Agent: "sales-bot", Tool: "update_deal", Sum: sum, Rows: 1, By: "petrova"}, true, time.Now())
	}
	// То же самое, пока не решено, — не второй запрос.
	if text, isErr = call(`{` + set + `,"reason":"again"}`); !isErr || !strings.Contains(text, "already waits for a decision") || !strings.Contains(text, x) {
		t.Fatalf("asked twice: %v %s", isErr, text)
	}
	allow(x, sum)
	// Другое изменение с этим номером не идёт.
	if text, isErr = call(`{"id":410,"fields":{"STAGE_ID":"LOSE"},"approval":"` + x + `"}`); !isErr || !strings.Contains(text, "asked for another change") || sent() != 0 {
		t.Fatalf("another change: %v %s", isErr, text)
	}
	// Запись поправили после решения — тоже другое: человек видел иное «было».
	c.set("STAGE_ID", "PREPARATION")
	if text, isErr = call(`{` + set + `,"approval":"` + x + `"}`); !isErr || !strings.Contains(text, "the record has changed since the person saw it") || sent() != 0 {
		t.Fatalf("the record has changed: %v %s", isErr, text)
	}
	c.set("STAGE_ID", "NEW")
	if text, isErr = call(`{` + set + `,"reason":"allowed","approval":"` + x + `"}`); isErr || !strings.Contains(text, `"outcome":"committed"`) || sent() != 1 {
		t.Fatalf("allowed: %v %s; sent %d", isErr, text, sent())
	}
	rs = readReceipts(t, r)
	if in := rs[len(rs)-2]; in.step != "intent" || in.raw.Approval == nil || in.raw.Approval.Format != approval.Format || in.Approved == nil || in.Approved.By != "petrova" {
		t.Fatalf("the intent does not hold the decision: %+v", in)
	}
	// Одно решение — на один раз; запись вернули, а номер потрачен.
	c.set("STAGE_ID", "NEW")
	if text, isErr = call(`{` + set + `,"approval":"` + x + `"}`); !isErr || !strings.Contains(text, "is spent") || sent() != 1 {
		t.Fatalf("spent: %v %s", isErr, text)
	}
	// Запрет — со словами человека, и не послано ничего.
	text, _ = call(`{"id":410,"fields":{"STAGE_ID":"LOSE"},"reason":"r"}`)
	y := number.FindStringSubmatch(text)[1]
	rs = readReceipts(t, r)
	desk.Decide(t, y, approval.Decision{Server: "esmcp", Agent: "sales-bot", Tool: "update_deal", Sum: rs[len(rs)-1].Ask.Sum, Rows: 1, By: "petrova", Comment: "ask the client first"}, false, time.Now())
	if text, isErr = call(`{"id":410,"fields":{"STAGE_ID":"LOSE"},"approval":"` + y + `"}`); !isErr || !strings.Contains(text, "petrova denied action "+y+": ask the client first") || sent() != 1 {
		t.Fatalf("denied: %v %s", isErr, text)
	}
}

// Длинное изменение: человек обязан видеть его целиком — в квитанции запроса
// оно не заменяется отпечатком.
func TestApprovalOfALongChange(t *testing.T) {
	desk := approvaltest.New(t)
	lim := limits
	lim.Approve = true
	c := newCRM(t, nil)
	r := newReceipts(t)
	s := New(quick(Config{Agent: "sales-bot", Description: parse(t, crmFile), Address: c.address(), Limits: lim,
		Approvals:    &mcpcore.Approvals{Source: desk.Source()},
		ReceiptsPath: r.Path, HeadPath: r.Head, Key: r.Key, Gateway: r.Gateway}), nil)
	long := strings.Repeat("ы", 6000)
	callTool(t, s, "update_deal", `{"id":410,"fields":{"COMMENTS":"`+long+`"},"reason":"r"}`)
	rs := readReceipts(t, r)
	if len(rs) != 1 || rs[0].Ask == nil || rs[0].Change == nil || rs[0].Change.After["COMMENTS"] != long {
		t.Fatalf("the request does not hold the whole change: %+v", rs[0].Action)
	}
	if sum, err := approval.Sum(rs[0].raw.Body); err != nil || sum != rs[0].Ask.Sum {
		t.Fatalf("the sum %s (%v), asked about %s", sum, err, rs[0].Ask.Sum)
	}
}

// В описании изменения — слова об одобрении и аргумент, когда правило их
// требует; у чтения — никогда.
func TestToolsSayAboutApprovals(t *testing.T) {
	for _, on := range []bool{true, false} {
		lim := limits
		lim.Approve = on
		for _, tool := range New(Config{Description: parse(t, crmFile), Limits: lim}, nil).Tools() {
			props := tool["inputSchema"].(map[string]any)["properties"].(map[string]any)
			want := on && tool["name"] == "update_deal"
			if (props["approval"] != nil) != want || strings.Contains(tool["description"].(string), "Every change needs a person's approval: it is stopped, nothing changes") != want {
				t.Errorf("approve %v, %s: %v", on, tool["name"], tool)
			}
		}
	}
}
