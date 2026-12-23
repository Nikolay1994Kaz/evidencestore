package mcphttp

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Мёртвый ключ, на который система отвечает не 401, а видом для незнакомца
// (P-992, P-993): так делает Jira Cloud. Пустой список и «такой записи нет» в
// таком ответе ничего не значат. Что бывает с изменением — в таблицах
// TestWhereAChangeBreaks, TestNothingIsSent и TestSettle.

// ⭐ Поиск с мёртвым ключом — отказ, а не «ничего не найдено».
func TestADeadKeyFindsNothing(t *testing.T) {
	c := newCRM(t, nil)
	s := c.server(newReceipts(t), limits, nil)
	c.turnAway("OK")
	if text, isErr := callTool(t, s, "list_deals", `{}`); isErr || strings.Count(text, `"ID"`) != 5 {
		t.Fatalf("the key is accepted: %v %s", isErr, text)
	}
	c.turnAway("DENIED")
	for tool, tc := range map[string]struct{ args, code string }{"list_deals": {`{}`, "200"}, "get_deal": {`{"id":410}`, "404"}} {
		text, isErr := callTool(t, s, tool, tc.args)
		if !isErr || text != "crm did not accept the key of this server (X-Login-Reason: DENIED) and answered as to a stranger ("+tc.code+"), so what it said means nothing. Tell the person who runs the server" {
			t.Errorf("%s: %v %s", tool, isErr, text)
		}
	}
	// Ключ заменили — тот же сервер снова читает.
	c.turnAway("OK")
	if text, isErr := callTool(t, s, "get_deal", `{"id":410}`); isErr || !strings.Contains(text, "Ромашка") {
		t.Errorf("the key is accepted again: %v %s", isErr, text)
	}
	if text := strings.Join(s.d.Text(), "\n"); !strings.Contains(text, "\n  the key is not accepted when the answer has X-Login-Reason: FAILED or DENIED\n") {
		t.Errorf("in words:\n%s", text)
	}
}

// Заголовок читается, как его пишут: в любом регистре, списком и двумя строками.
func TestStranger(t *testing.T) {
	d := parse(t, crmFile)
	for name, tc := range map[string]struct {
		lines []string
		want  string
	}{
		"no such header":         {nil, ""},
		"another value":          {[]string{"OK"}, ""},
		"a longer word":          {[]string{"NOT_FAILED"}, ""},
		"the value":              {[]string{"FAILED"}, "X-Login-Reason: FAILED"},
		"in small letters":       {[]string{"failed"}, "X-Login-Reason: failed"},
		"in a list":              {[]string{"OUT, DENIED"}, "X-Login-Reason: DENIED"},
		"in the second of lines": {[]string{"OUT", " FAILED "}, "X-Login-Reason: FAILED"},
	} {
		if got := d.stranger(http.Header{"X-Login-Reason": tc.lines, "X-Other": {"FAILED"}}); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// ⭐ Оборванное изменение ждёт нового ключа, а не получает unknown навсегда:
// запись его показывает, и с живым ключом сервер это прочтёт.
func TestSettleWaitsForANewKey(t *testing.T) {
	c := newCRM(t, nil)
	r := newReceipts(t)
	s := c.server(r, limits, nil)
	s.beforeSend = func() { panic("kill -9") }
	s.Core().HandleContext(t.Context(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"update_deal","arguments":{"id":410,"fields":{"STAGE_ID":"WON"},"reason":"paid"}}}`))
	c.set("STAGE_ID", "WON")
	c.turnAway("FAILED")
	again := c.server(r, limits, nil)
	if n, err := again.Settle(t.Context()); n != 0 || err == nil || len(readReceipts(t, r)) != 1 {
		t.Fatalf("with a dead key: settled %d, %v", n, err)
	}
	// Ключ заменили в файле — сервер не перезапускали.
	c.turnAway("")
	n, err := again.Settle(t.Context())
	if rs := readReceipts(t, r); n != 1 || err != nil || len(rs) != 2 || rs[1].Outcome != "committed" {
		t.Errorf("with a new key: settled %d, %v; %+v", n, err, rs)
	}
}

// ⭐ Готовое описание Jira: ответы — такие, какие отдаёт на мёртвый токен
// настоящая Jira Cloud (scripts/jira-live-deep.py).
func TestJiraWithADeadToken(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "configs", "systems", "jira.json"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seraph-LoginReason", "AUTHENTICATED_FAILED")
		if r.URL.Path == "/rest/api/3/search/jql" {
			reply(w, 200, map[string]any{"issues": []any{}, "isLast": true})
			return
		}
		reply(w, 404, map[string]any{"errorMessages": []any{"Issue does not exist or you do not have permission to see it."}, "errors": map[string]any{}})
	}))
	defer srv.Close()
	d := parse(t, string(raw))
	s := New(quick(Config{Agent: "bot", Description: d, Address: Address{BaseURL: srv.URL, Secrets: map[string]string{"login": secretFile(t, "b2xkOnRva2Vu")}}, Limits: limits}), nil)
	for tool, args := range map[string]string{
		"find_issues": `{"jql":"duedate < now()"}`, "get_issue": `{"key":"KAN-1"}`, "list_transitions": `{"key":"KAN-1"}`,
		"update_issue": `{"key":"KAN-1","fields":{"summary":"x"},"reason":"r"}`, "move_issue": `{"key":"KAN-1","fields":{"status":"Done"},"reason":"r"}`,
	} {
		text, isErr := callTool(t, s, tool, args)
		if !isErr || !strings.Contains(text, "jira did not accept the key of this server (X-Seraph-LoginReason: AUTHENTICATED_FAILED)") || strings.Contains(text, "does not exist") {
			t.Errorf("%s: %v %s", tool, isErr, text)
		}
	}
}
