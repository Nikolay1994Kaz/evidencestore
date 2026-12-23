package llmgate

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

const (
	actA = "20261222T101530Z-ab12cd34ef56"
	actB = "20261222T101531Z-0123456789ab"
)

// ⭐ Номер действия берётся из ответа сервера на само действие, в каком бы
// виде клиент его ни нёс: строкой, строкой в строке (Codex зовёт серверы из
// своего кода), с отступами. Номера из списка прежних действий, из сверки
// отката и из чужих текстов — не его. Что так выглядят ответы настоящих
// серверов — TestGatewayFindsTheActionNumber в mcpserver, mcp1c и mcphttp.
func TestActionsInAToolResult(t *testing.T) {
	quoted := func(s string) string {
		b, _ := json.Marshal(s)
		return string(b)
	}
	ok := `{"action_id":"` + actA + `","outcome":"committed","statements":["UPDATE 3"],"xid":"751"}`
	for name, c := range map[string]struct {
		text string
		want []string
	}{
		"execute":             {ok, []string{actA}},
		"execute in 1C":       {`{"action_id":"` + actA + `","changes":[{"op":"update"}],"outcome":"committed","rows":1}`, []string{actA}},
		"execute with a note": {`{"action_id":"` + actA + `","note":"the transaction changed 2 rows","outcome":"committed","rows":2}`, []string{actA}},
		"a change in a CRM":   {`{"action_id":"` + actA + `","after":{"STAGE_ID":"WON"},"before":{"STAGE_ID":"NEW"},"outcome":"committed","record":{"id":410}}`, []string{actA}},
		"a CRM refused it":    {"action " + actA + " changed nothing: crm refused the change (403): Access denied", []string{actA}},
		"undo_apply":          {`{"action_id":"` + actA + `","already_as_before":0,"applied":2,"undo_action_id":"` + actB + `","undo_xid":"760"}`, []string{actB}},
		"with spaces":         {"{\n  \"action_id\": \"" + actA + "\",\n  \"outcome\": \"committed\"\n}", []string{actA}},
		"a note, with spaces": {"{\n  \"action_id\": \"" + actA + "\",\n\t\"note\": \"2 rows\",\n  \"outcome\": \"committed\"\n}", []string{actA}},
		"printed by a script": {"{ action_id: '" + actA + "', outcome: 'committed' }", []string{actA}},
		"two calls":           {ok + "\n" + strings.ReplaceAll(ok, actA, actB), []string{actA, actB}},
		"the same twice":      {ok + ok, []string{actA}},
		"refused":             {"action " + actA + " was refused and rolled back, nothing changed: it would change 40 rows", []string{actA}},
		"failed":              {"Error: action " + actA + " failed and was rolled back: syntax error", []string{actA}},
		"on its own line":     {"Output:\naction " + actA + " failed and was rolled back: syntax error", []string{actA}},
		"unknown":             {"action " + actA + ": lost the connection", []string{actA}},
		"escaped":             {"action " + actA + " left the server's transaction: COMMIT in the SQL", []string{actA}},
		"a lost receipt":      {"action " + actA + " is committed, but its receipt could not be written: disk full", []string{actA}},
		"undo refused":        {"undo " + actB + " was refused, nothing changed: it would change 40 rows", []string{actB}},

		"the list of actions":    {`{"actions":[{"action_id":"` + actA + `","agent":"ivanov","outcome":"committed"},{"action_id":"` + actB + `","agent":"ivanov"}]}`, nil},
		"undo_preview":           {`{"action_id":"` + actA + `","already_as_before":0,"conflicts":[]}`, nil},
		"the undone action":      {"the undo of action " + actA + " did not run: the client gave up", nil},
		"a word about an action": {"ask a person to check the action " + actA + " in 1C", nil},
		"a log":                  {"2026-12-22 action=" + actA + " outcome=committed", nil},
		"a key like another":     {`{"action_id":"` + actA + `","afterwards":1,"outcome":"ok"}`, nil},
		"another key":            {`{"request_id":"` + actA + `","outcome":"ok"}`, nil},
		"a cell":                 {`[["` + actA + `","outcome"]]`, nil},
		"not a number":           {`{"action_id":"20261222T101530Z-AB12CD34EF56","outcome":"committed"}`, nil},
		"a short number":         {`{"action_id":"20261222T101530Z-ab12","outcome":"committed"}`, nil},
		"nothing":                {"Z-", nil},
		"empty":                  {"", nil},
	} {
		once := quoted(c.text)
		blocks, _ := json.Marshal([]map[string]string{{"type": "text", "text": c.text}})
		for form, raw := range map[string]string{"a string": once, "blocks": string(blocks), "a string in a string": quoted("Wall time: 0.1 seconds\nOutput:\n" + string(blocks))} {
			if got := ActionsIn([]byte(raw)); !slices.Equal(got, c.want) {
				t.Errorf("%s, %s: %q, want %q\n%s", name, form, got, c.want, raw)
			}
		}
	}
	many := ""
	for i := range maxActions + 5 {
		many += strings.ReplaceAll(ok, actA, fmt.Sprintf("20261222T101530Z-%012x", i))
	}
	if got := ActionsIn([]byte(quoted(many))); len(got) != maxActions || got[0] != "20261222T101530Z-000000000000" {
		t.Errorf("%d numbers from one result, want the first %d", len(got), maxActions)
	}
}

// Номера — в квитанции запроса, который несёт результаты: из всех трёх
// форматов и только из нового, а не из всей истории разговора.
func TestReceiptNamesTheActions(t *testing.T) {
	res := func(id string) string {
		b, _ := json.Marshal(`{"action_id":"` + id + `","outcome":"committed","statements":["UPDATE 3"],"xid":"751"}`)
		return string(b)
	}
	b := newBench(t, answerPlain)
	for _, c := range []struct{ path, body string }{
		{msgPath, `{"messages":[{"role":"user","content":"поправь"},{"role":"assistant","content":[{"type":"tool_use","id":"t0","name":"mcp__pg__execute","input":{}}]},` +
			`{"role":"user","content":[{"type":"tool_result","tool_use_id":"t0","content":` + res(actB) + `}]},{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"mcp__pg__execute","input":{}}]},` +
			`{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":[{"type":"text","text":` + res(actA) + `}]}]}]}`},
		{"/openai/chat/completions", `{"messages":[{"role":"user","content":"поправь"},{"role":"tool","tool_call_id":"t0","content":` + res(actB) + `},{"role":"assistant","content":"ещё"},{"role":"tool","tool_call_id":"t1","content":` + res(actA) + `}]}`},
		{"/openai/responses", `{"input":[{"type":"function_call_output","call_id":"t0","output":` + res(actB) + `},{"type":"function_call","call_id":"t1","name":"execute","arguments":"{}"},{"type":"function_call_output","call_id":"t1","output":` + res(actA) + `}]}`},
	} {
		if resp, raw := b.post(c.path, c.body, askHeaders); resp.StatusCode != 200 {
			t.Fatalf("%s: %d %s", c.path, resp.StatusCode, raw)
		}
	}
	n := 0
	for _, r := range b.chain() {
		if r.Step != StepRequest {
			continue
		}
		n++
		if tr := r.Request.ToolResults; tr == nil || !slices.Equal(tr.Actions, []string{actA}) {
			t.Errorf("%s: tool results %+v, want the action %s alone", r.Request.Path, tr, actA)
		}
	}
	if n != 3 {
		t.Errorf("%d requests", n)
	}
	// Номера не найдено — и слова о нём в квитанции нет.
	b.post(msgPath, askBody, askHeaders)
	recs := b.chain()
	if body := string(recs[len(recs)-2].Body); strings.Contains(body, `"actions"`) {
		t.Errorf("receipt: %s", body)
	}
}
