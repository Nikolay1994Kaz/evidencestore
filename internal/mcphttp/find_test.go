package mcphttp

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
	"github.com/Nikolay1994Kaz/evidencestore/internal/approval/approvaltest"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
)

// moving — трекер, где статус меняется переходом, как у Jira.
const moving = `{"name":"jira","error":"/error","tools":{
 "get":{"kind":"read","args":{"key":"string"},"request":{"method":"GET","path":"issue/{key}"},"show":["key","status"]},
 "ways":{"kind":"read","args":{"key":"string"},"request":{"method":"GET","path":"issue/{key}/ways"},"result":"/ways","show":["way","name","status"]},
 "move":{"kind":"update","read":"get","args":{"key":"string","name":{"type":"string","optional":true},"fields":{"status":{"type":"string","expect":true}}},
  "find":{"in":"ways","by":{"status":"{fields.status}","name":"{name}"},"take":"way"},
  "request":{"method":"POST","path":"issue/{key}/ways","body":{"way":"{found}"}},"ok":{"/way":"{found}"}}}}`

// ⭐ Агент называет статус, а переход, который туда ведёт, сервер находит сам:
// человек видит и разрешает «To Do → Done», и уходит именно это, а не переход, о
// котором агент сказал, что он ведёт в Done.
func TestFind(t *testing.T) {
	status, ways, answer := "To Do", any(nil), 0
	var asked, sent []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			body, raw := readBody(r)
			sent = append(sent, raw)
			for _, x := range ways.([]any) {
				if m := x.(map[string]any); m["way"] == body["way"] {
					status = m["status"].(string)
				}
			}
			reply(w, 200, map[string]any{"way": body["way"]})
		case strings.HasSuffix(r.URL.Path, "/ways"):
			asked = append(asked, r.URL.Path)
			if answer != 0 {
				reply(w, answer, map[string]any{"error": "come back later"})
				return
			}
			reply(w, 200, map[string]any{"ways": ways})
		default:
			reply(w, 200, map[string]any{"key": "SUP-15", "status": status})
		}
	}))
	defer srv.Close()
	desk := approvaltest.New(t)
	r := newReceipts(t)
	cfg := quick(Config{Agent: "bot", Description: parse(t, moving), Address: Address{BaseURL: srv.URL}, Limits: limits, Approvals: &mcpcore.Approvals{Source: desk.Source()},
		ReceiptsPath: r.Path, HeadPath: r.Head, Key: r.Key, Gateway: r.Gateway})
	s := New(cfg, nil)
	way := func(id any, name, status string) any {
		return map[string]any{"way": id, "name": name, "status": status}
	}
	some := []any{way("11", "Start", "In Progress"), way("12", "Return", "In Progress"), way("31", "Close", "Done"), way("41", "Reject", "Rejected"), way(nil, "Broken", "Lost"), way([]any{"5"}, "Odd", "Strange")}
	for name, tc := range map[string]struct {
		ways   any
		code   int
		args   string
		answer string
	}{
		"no way there":         {some, 0, `"fields":{"status":"Closed"}`, "ways has nothing with status Closed now; it has: In Progress, Done, Rejected, Lost, Strange, so nothing was sent"},
		"the way leads aside":  {some, 0, `"name":"Reject","fields":{"status":"Done"}`, "ways has nothing with name Reject, status Done now"},
		"two ways":             {some, 0, `"fields":{"status":"In Progress"}`, "ways has 2 of them with status In Progress, and which one to use is not said: look at ways and name it, or ask a person, so nothing was sent"},
		"a way without number": {some, 0, `"fields":{"status":"Lost"}`, "ways has nothing with status Lost now"},
		"a number of no kind":  {some, 0, `"fields":{"status":"Strange"}`, "ways has no usable way there: tell the person who runs the server that its description is wrong"},
		"no ways at all":       {[]any{}, 0, `"fields":{"status":"Done"}`, "ways has nothing with status Done now, so nothing was sent"},
		"the list is not read": {some, 503, `"fields":{"status":"Done"}`, "ways was asked for what to send: jira answered 503: come back later, so nothing was sent"},
	} {
		ways, answer = tc.ways, tc.code
		text, isErr := callTool(t, s, "move", `{"key":"SUP-15",`+tc.args+`,"reason":"r"}`)
		rs := readReceipts(t, r)
		if !isErr || !strings.Contains(text, tc.answer) || len(sent) != 0 || rs[len(rs)-1].step != "outcome" || rs[len(rs)-1].Outcome != "failed" {
			t.Errorf("%s: %v %s; %d sent\nwant %s", name, isErr, text, len(sent), tc.answer)
		}
	}
	ways, answer = some, 0
	// Менять нечего — и искать незачем.
	n := len(asked)
	if text, isErr := callTool(t, s, "move", `{"key":"SUP-15","fields":{"status":"To Do"},"reason":"r"}`); isErr || !strings.Contains(text, "unchanged") || len(asked) != n {
		t.Errorf("nothing to change: %v %s", isErr, text)
	}
	// По имени — тот из двух, который назван; найденное — в квитанции.
	text, isErr := callTool(t, s, "move", `{"key":"SUP-15","name":"Return","fields":{"status":"In Progress"},"reason":"r"}`)
	rs := readReceipts(t, r)
	if isErr || !strings.Contains(text, `"committed"`) || len(sent) != 1 || sent[0] != `{"way":"12"}` || rs[len(rs)-2].step != "intent" || rs[len(rs)-2].Found != "12" {
		t.Errorf("one of two: %v %s; sent %v; the intent %+v", isErr, text, sent, rs[len(rs)-2].Receipt)
	}
	// С одобрением: не ведёт туда ничего — человека не спрашивают; ведёт — он
	// разрешает статус, и к повтору переход ищется снова.
	cfg.Limits.Approve = true
	s = New(cfg, nil)
	if text, _ = callTool(t, s, "move", `{"key":"SUP-15","fields":{"status":"Closed"},"reason":"r"}`); !strings.Contains(text, "has nothing with status Closed") {
		t.Errorf("the person is asked about a status nothing leads to: %s", text)
	}
	text, _ = callTool(t, s, "move", `{"key":"SUP-15","fields":{"status":"Done"},"reason":"r"}`)
	rs = readReceipts(t, r)
	ask := rs[len(rs)-1]
	if ask.Ask == nil || ask.Change.Text() != "key SUP-15: status In Progress → Done" {
		t.Fatalf("%s; %+v", text, ask.Receipt)
	}
	desk.Decide(t, ask.ActionID, approval.Decision{Server: "esmcp", Agent: "bot", Tool: "move", Sum: ask.Ask.Sum, Rows: 1, By: "petrova"}, true, time.Now())
	ways = []any{way("32", "Close", "Done")} // переход тем временем переделали, а статус тот же
	if text, isErr = callTool(t, s, "move", `{"key":"SUP-15","fields":{"status":"Done"},"approval":"`+ask.ActionID+`"}`); isErr || len(sent) != 2 || sent[1] != `{"way":"32"}` || status != "Done" {
		t.Errorf("allowed: %v %s; sent %v", isErr, text, sent)
	}
}

// ⭐ Список, в котором не всё, искать не годится: нужного перехода в нём может не
// быть, а единственный подходящий — быть не единственным.
func TestFindInACutList(t *testing.T) {
	sent := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			sent++
			reply(w, 200, map[string]any{"way": "31"})
		case strings.HasSuffix(r.URL.Path, "/ways"):
			reply(w, 200, map[string]any{"next": "p2", "ways": []any{map[string]any{"way": "31", "name": "Close", "status": "Done"}}})
		default:
			reply(w, 200, map[string]any{"key": "SUP-15", "status": "To Do"})
		}
	}))
	defer srv.Close()
	file := strings.Replace(moving, `"result":"/ways"`, `"result":"/ways","more":"/next"`, 1)
	s := New(quick(Config{Agent: "bot", Description: parse(t, file), Address: Address{BaseURL: srv.URL}, Limits: limits}), nil)
	text, isErr := callTool(t, s, "move", `{"key":"SUP-15","fields":{"status":"Done"},"reason":"r"}`)
	if !isErr || !strings.Contains(text, "ways gave only a part of its list, and which one to send cannot be told by it: tell the person who runs the server, so nothing was sent") || sent != 0 {
		t.Errorf("%v %s; %d sent", isErr, text, sent)
	}
}

// Искать можно и по аргументу, а не по полю: внутренний номер по артикулу. Не
// нашлось — названы артикулы, которые есть.
func TestFindByAnArgument(t *testing.T) {
	file := strings.NewReplacer(`"name":{"type":"string","optional":true},"fields":{"status":{"type":"string","expect":true}}`, `"name":"string","fields":{"status":"string"}`,
		`"by":{"status":"{fields.status}","name":"{name}"}`, `"by":{"name":"{name}"}`, `"body":{"way":"{found}"}`, `"body":{"way":"{found}","status":"{fields.status}"}`).Replace(moving)
	status, sent := "To Do", ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			body, raw := readBody(r)
			sent, status = raw, body["status"].(string)
			reply(w, 200, map[string]any{"way": body["way"]})
		case strings.HasSuffix(r.URL.Path, "/ways"): // не список, а одна запись
			reply(w, 200, map[string]any{"ways": map[string]any{"way": 7, "name": "A-1", "status": "x"}})
		default:
			reply(w, 200, map[string]any{"key": "SUP-15", "status": status})
		}
	}))
	defer srv.Close()
	s := New(quick(Config{Agent: "bot", Description: parse(t, file), Address: Address{BaseURL: srv.URL}, Limits: limits}), nil)
	if text, isErr := callTool(t, s, "move", `{"key":"SUP-15","name":"B-2","fields":{"status":"Done"},"reason":"r"}`); !isErr || !strings.Contains(text, "ways has nothing with name B-2 now; it has: A-1, so nothing was sent") || sent != "" {
		t.Errorf("%v %s; sent %s", isErr, text, sent)
	}
	if text, isErr := callTool(t, s, "move", `{"key":"SUP-15","name":"A-1","fields":{"status":"Done"},"reason":"r"}`); isErr || sent != `{"status":"Done","way":7}` {
		t.Errorf("%v %s; sent %s", isErr, text, sent)
	}
}

// ⭐ Поле, которое запрос меняет и тогда, когда агент о нём молчит, называют
// всегда: с одной заметкой сервер взял бы единственный переход, какой есть, и
// закрыл бы задачу, а человек разрешал бы заметку.
func TestWhatChangesInAnyCase(t *testing.T) {
	note := `"fields":{"note":"string","status":{"type":"string","expect":true}}`
	alone := strings.NewReplacer(`"fields":{"status":{"type":"string","expect":true}}`, note, `"show":["key","status"]`, `"show":["key","status","note"]`,
		`"body":{"way":"{found}"}`, `"body":{"way":"{found}","note":"{fields.note}"}`).Replace(moving)
	for name, file := range map[string]string{
		"what is expected and found": alone,
		"what is sent and found by":  strings.NewReplacer(`"status":{"type":"string","expect":true}`, `"status":"string"`, `"note":"{fields.note}"}`, `"note":"{fields.note}","status":"{fields.status}"}`).Replace(alone),
		"what the request says itself": strings.NewReplacer(`{"type":"string","expect":true}`, `{"type":"string","expect":true,"enum":["Done"]}`, `"name":{"type":"string","optional":true},`, "",
			`"find":{"in":"ways","by":{"status":"{fields.status}","name":"{name}"},"take":"way"},`, "", `{found}`, `31`).Replace(alone),
	} {
		t.Run(name, func(t *testing.T) {
			var asked []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				asked = append(asked, r.Method+" "+r.URL.Path)
				if strings.HasSuffix(r.URL.Path, "/ways") {
					reply(w, 200, map[string]any{"way": "31", "ways": []any{map[string]any{"way": "31", "name": "Close", "status": "Done"}}})
					return
				}
				reply(w, 200, map[string]any{"key": "SUP-15", "status": "To Do", "note": ""})
			}))
			defer srv.Close()
			s := New(quick(Config{Agent: "bot", Description: parse(t, file), Address: Address{BaseURL: srv.URL}, Limits: limits}), nil)
			text, isErr := callTool(t, s, "move", `{"key":"SUP-15","fields":{"note":"look"},"reason":"r"}`)
			if !isErr || !strings.Contains(text, "fields.status is missing: move changes it in any case, so say what it is to become") || len(asked) != 0 {
				t.Errorf("%v %s; asked %v", isErr, text, asked)
			}
			// Модели это сказано и в схеме; поле, которое можно не менять, — нет.
			for _, tool := range s.Tools() {
				if tool["name"] != "move" {
					continue
				}
				fields := tool["inputSchema"].(map[string]any)["properties"].(map[string]any)["fields"].(map[string]any)
				if must, _ := fields["required"].([]string); !slices.Equal(must, []string{"status"}) {
					t.Errorf("the schema requires %v", fields["required"])
				}
			}
		})
	}
}
