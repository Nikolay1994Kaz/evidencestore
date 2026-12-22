package mcphttp

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval/approvaltest"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
)

const won = `{"id":410,"fields":{"STAGE_ID":"WON"},"reason":"paid"}`

// ⭐ Клиент MCP перестал ждать, «не повторяй» никто не прочёл, и модель зовёт то
// же самое ещё раз: второй раз в систему оно не уходит, а агенту сказано, чем
// кончилось первое.
func TestTheSameChangeAgain(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode string // где сломалось первое изменение (crm.update)
		gone bool   // клиент ушёл, когда оно уже шло
		kill bool   // сервер убит сразу после отправки
		told string // что сказано на повтор; "" — он посылается
		once bool   // сказано один раз, и следующий такой же вызов — новое изменение
	}{
		{name: "the outcome is unknown", mode: "drop before", told: "nobody knows whether it is made: it may still come. Do not repeat it"},
		{name: "a robot has moved the deal on", mode: "robot", told: "it was made, and then a rule of the system or a person set something else. Do not repeat it"},
		{name: "the client has gone, and then a robot moves the deal on", gone: true, told: "it was made; your client may not have waited for the answer", once: true},
		{name: "the server is killed, and nobody knows", mode: "drop before", kill: true, told: "nobody knows whether it is made"},
		{name: "it was refused", mode: "refused"},
		{name: "it was made, and the agent was told", mode: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCRM(t, nil)
			c.mode = tc.mode
			r := newReceipts(t)
			s := c.server(r, limits, nil)
			ctx, giveUp := context.WithCancelCause(t.Context())
			defer giveUp(nil)
			switch {
			case tc.gone:
				s.afterSend = func() { giveUp(errors.New("the client closed the connection")) }
			case tc.kill:
				s.afterSend = func() { panic("kill -9") }
			}
			s.Core().HandleContext(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"update_deal","arguments":`+won+`}}`))
			first := readReceipts(t, r)[0]
			c.mu.Lock()
			c.mode = ""
			c.mu.Unlock()
			if c.deal["STAGE_ID"] == "WON" {
				c.set("STAGE_ID", "PREPARATION") // робот двинул сделку дальше
			}
			stage := c.deal["STAGE_ID"]
			// Помнит это не сеанс, а состояние шлюза: другой процесс знает то же.
			s = c.server(r, limits, nil)
			text, isErr := callTool(t, s, "update_deal", won)
			_, sent := c.count()
			rs := readReceipts(t, r)
			last := rs[len(rs)-1]
			if tc.told == "" {
				if isErr || sent != 2 || last.Outcome != "committed" {
					t.Fatalf("a new change is not sent: %v %s; %d sent", isErr, text, sent)
				}
				return
			}
			if !isErr || !strings.Contains(text, "was refused, nothing was sent and nothing changed: the same change was sent already, at 20") || !strings.Contains(text, "(action "+first.ActionID+")") ||
				!strings.Contains(text, tc.told) || sent != 1 || c.deal["STAGE_ID"] != stage {
				t.Fatalf("the repeat: %v %s\n%d sent, the deal is at %v", isErr, text, sent, c.deal["STAGE_ID"])
			}
			if last.step != "outcome" || last.Outcome != "refused" || last.Cause != mcpcore.CauseRepeated || last.Repeats != first.ActionID || last.Alerted {
				t.Errorf("the receipt of the repeat: %+v", last.Action)
			}
			// Другое изменение той же записи идёт.
			if text, isErr := callTool(t, s, "update_deal", `{"id":410,"fields":{"TITLE":"x"},"reason":"r"}`); isErr {
				t.Errorf("another change: %s", text)
			}
			text, isErr = callTool(t, s, "update_deal", won)
			if _, sent = c.count(); isErr == tc.once || (sent == 3) != tc.once {
				t.Fatalf("the third call: %v %s; %d sent", isErr, text, sent)
			}
			if tc.once {
				return
			}
			// Человек проверил запись, и время вышло: теперь это новое изменение.
			s.now = func() time.Time { return time.Now().Add(mcpcore.RepeatKeep + time.Second) }
			if text, isErr := callTool(t, s, "update_deal", won); isErr {
				t.Errorf("after %s: %s", mcpcore.RepeatKeep, text)
			}
		})
	}
}

// То же значение, записанное иначе, — то же изменение; другая запись, другое
// поле, другое значение и другая система — нет.
func TestWhatIsTheSameChange(t *testing.T) {
	c := newCRM(t, nil)
	s := c.server(newReceipts(t), limits, nil)
	key := func(s *Server, args string) string {
		tool := s.d.tools["update_deal"]
		var a map[string]any
		dec := json.NewDecoder(strings.NewReader(args))
		dec.UseNumber()
		if err := dec.Decode(&a); err != nil {
			t.Fatal(err)
		}
		in, err := tool.input(a)
		if err != nil {
			t.Fatal(err)
		}
		change := s.newChange()
		change.Record, change.After = in.args, in.fields
		return string(s.key(tool, change))
	}
	same := key(s, `{"id":410,"fields":{"OPPORTUNITY":2500,"STAGE_ID":"WON"}}`)
	if got := key(s, `{"id":410,"fields":{"STAGE_ID":"WON","OPPORTUNITY":2500.00}}`); got != same {
		t.Errorf("the same change written another way has another key:\n%s\n%s", same, got)
	}
	for _, other := range []string{`{"id":411,"fields":{"OPPORTUNITY":2500,"STAGE_ID":"WON"}}`, `{"id":410,"fields":{"OPPORTUNITY":2500}}`, `{"id":410,"fields":{"OPPORTUNITY":2501,"STAGE_ID":"WON"}}`} {
		if key(s, other) == same {
			t.Errorf("%s has the same key", other)
		}
	}
	if key(newCRM(t, nil).server(newReceipts(t), limits, nil), `{"id":410,"fields":{"OPPORTUNITY":2500,"STAGE_ID":"WON"}}`) == same {
		t.Error("the same change of another portal has the same key")
	}
}

// Где каждое изменение разрешает человек, о повторе решает он же: ему и
// вопрос, а не отказ на десять минут.
func TestTheSameChangeWithApprovals(t *testing.T) {
	desk := approvaltest.New(t)
	lim := limits
	c := newCRM(t, nil)
	c.mode = "drop before"
	r := newReceipts(t)
	cfg := quick(Config{Agent: "sales-bot", Description: parse(t, crmFile), Address: c.address(), Limits: lim, Approvals: &mcpcore.Approvals{Source: desk.Source()},
		ReceiptsPath: r.Path, HeadPath: r.Head, Key: r.Key, Gateway: r.Gateway})
	callTool(t, New(cfg, nil), "update_deal", won)
	cfg.Limits.Approve = true
	text, isErr := callTool(t, New(cfg, nil), "update_deal", won)
	if !isErr || !regexp.MustCompile(`"approval": "[^"]+"`).MatchString(text) {
		t.Errorf("%v %s", isErr, text)
	}
	if _, sent := c.count(); sent != 1 {
		t.Errorf("%d sent", sent)
	}
}
