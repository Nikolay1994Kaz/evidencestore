package mcphttp

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
	"github.com/Nikolay1994Kaz/evidencestore/internal/approval/approvaltest"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
)

// ⭐ Вызов с номером одобрения ждёт решения человека и у системы с HTTP API
// (DECISIONS, п. 128), хотя в отпечатке запроса — прежние значения записи, а в
// вызове их нет. Разрешили — изменение уходит само и один раз; запись поправили,
// пока человек думал, — его решение к ней уже не годится; агент зовёт другое —
// ждать ему нечего.
func TestTheCallWaitsForTheDecision(t *testing.T) {
	desk := approvaltest.New(t)
	lim := limits
	lim.Approve = true
	c := newCRM(t, nil)
	r := newReceipts(t)
	s := New(quick(Config{Agent: "sales-bot", Description: parse(t, crmFile), Address: c.address(), Limits: lim,
		Approvals:    &mcpcore.Approvals{Source: desk.Source(), URL: "https://approve.example/", Wait: time.Minute},
		ReceiptsPath: r.Path, HeadPath: r.Head, Key: r.Key, Gateway: r.Gateway}), nil)
	h := mcpcore.NewHTTP(mcpcore.HTTPConfig{Agents: []mcpcore.HTTPAgent{{Name: "sales-bot", Token: sha256.Sum256([]byte("estk_bot"))}},
		Core: func(string) *mcpcore.Core { return s.Core() }})
	srv := httptest.NewServer(h)
	defer srv.Close()
	defer h.Drain()
	call := func(tool, args string) (text string, isErr bool) {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+mcpcore.MCPPath, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+tool+`","arguments":`+args+`}}`))
		for k, v := range map[string]string{"Content-Type": "application/json", "Accept": "application/json", "Authorization": "Bearer estk_bot", mcpcore.WaitHeader: "60"} {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Error(err)
			return "", true
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		var m struct {
			Result struct {
				Content []struct{ Text string }
				IsError bool
			}
		}
		if json.NewDecoder(bytes.NewReader(raw)).Decode(&m) != nil || len(m.Result.Content) != 1 {
			t.Errorf("not an answer to tools/call: %s", raw)
			return "", true
		}
		return m.Result.Content[0].Text, m.Result.IsError
	}
	// ask просит изменение fields и отдаёт запрос, который ждёт человека.
	ask := func(fields string) kept {
		t.Helper()
		text, isErr := call("update_deal", `{"id":410,"fields":`+fields+`,"reason":"r"}`)
		rs := readReceipts(t, r)
		q := rs[len(rs)-1]
		if !isErr || q.Ask == nil || !strings.Contains(text, "nothing was sent and nothing changed: ") || !strings.Contains(text, "action "+q.ActionID+" waits for a decision at https://approve.example/#"+q.ActionID+" and at once call update_deal again") ||
			!strings.Contains(text, "that call waits for the decision, makes the change as soon as it is allowed and gives its result") {
			t.Fatalf("%v %s; the receipt %+v", isErr, text, q.Receipt)
		}
		return q
	}
	type result struct {
		text  string
		isErr bool
	}
	wait := func(q kept, fields string) chan result {
		out := make(chan result, 1)
		go func() {
			text, isErr := call("update_deal", `{"fields":`+fields+`,"id":410,"approval":"`+q.ActionID+`","reason":"in other words"}`)
			out <- result{text, isErr}
		}()
		return out
	}
	decide := func(q kept) {
		t.Helper()
		desk.Decide(t, q.ActionID, approval.Decision{Server: r.Gateway, Agent: "sales-bot", Tool: "update_deal", Sum: q.Ask.Sum, Rows: 1, By: "petrova"}, true, time.Now())
	}
	soon := func(out chan result) result {
		t.Helper()
		select {
		case x := <-out:
			return x
		case <-time.After(20 * time.Second):
			t.Fatal("the call goes on waiting")
			return result{}
		}
	}

	won := `{"STAGE_ID":"WON","OPPORTUNITY":1500}`
	q := ask(won)
	waiting := wait(q, won)
	select {
	case x := <-waiting:
		t.Fatalf("the call did not wait: %v %s", x.isErr, x.text)
	case <-time.After(300 * time.Millisecond):
	}
	// Прочие вызовы агента тем временем идут.
	if text, isErr := call("get_deal", `{"id":410}`); isErr || !strings.Contains(text, "NEW") {
		t.Errorf("another call: %v %s", isErr, text)
	}
	if _, sent := c.count(); sent != 0 {
		t.Errorf("%d sent before the decision", sent)
	}
	decide(q)
	if x := soon(waiting); x.isErr || !strings.Contains(x.text, `"committed"`) {
		t.Errorf("allowed: %v %s", x.isErr, x.text)
	}
	if _, sent := c.count(); sent != 1 {
		t.Errorf("%d sent", sent)
	}

	// Другое изменение с тем же номером не ждёт: решение не о нём.
	lost := `{"STAGE_ID":"LOSE"}`
	q = ask(lost)
	began := time.Now()
	if x := soon(wait(q, `{"STAGE_ID":"NEW"}`)); !x.isErr || strings.Contains(x.text, "nobody has decided") || time.Since(began) > 5*time.Second {
		t.Errorf("another change: %v %s in %s", x.isErr, x.text, time.Since(began))
	}

	// Запись поправили, пока человек думал.
	waiting = wait(q, lost)
	time.Sleep(200 * time.Millisecond)
	c.set("STAGE_ID", "PREPAYMENT")
	decide(q)
	if x := soon(waiting); !x.isErr || !strings.Contains(x.text, "the record has changed since the person saw it") {
		t.Errorf("the record has changed: %v %s", x.isErr, x.text)
	}
	if _, sent := c.count(); sent != 1 {
		t.Errorf("%d sent", sent)
	}
}
