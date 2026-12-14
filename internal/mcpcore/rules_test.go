package mcpcore

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// rulesCore — ядро агента dev над подставным адаптером с инструментом отката
// и правилами rules; квитанции — в файл path.
func rulesCore(t *testing.T, path string, rules func() Grant) (*Core, *fakeAdapter) {
	t.Helper()
	a := &fakeAdapter{extra: []string{"undo_apply"}, settings: Settings{Agent: "dev",
		Receipts: Receipts{Path: path, Head: path + ".head", Key: testKey, Gateway: "esmcp"}, Limits: Limits{ActionTime: 7 * time.Second}}}
	return New(Config{Rules: rules}, a), a
}

// rulesRPC — ответ ядра на запрос method с params: result или error.
func rulesRPC(t *testing.T, c *Core, method, params string) map[string]any {
	t.Helper()
	out := c.Handle([]byte(`{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":` + params + `}`))
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatalf("%s: %v", out, err)
	}
	return m
}

// toolNames — имена инструментов из ответа на tools/list.
func toolNames(t *testing.T, m map[string]any) []string {
	t.Helper()
	res, _ := m["result"].(map[string]any)
	list, ok := res["tools"].([]any)
	if !ok {
		t.Fatalf("no tools: %v", m)
	}
	var names []string
	for _, x := range list {
		names = append(names, x.(map[string]any)["name"].(string))
	}
	return names
}

// callText — текст результата tools/call и isError.
func callText(t *testing.T, m map[string]any) (string, bool) {
	t.Helper()
	res, ok := m["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result: %v", m)
	}
	content := res["content"].([]any)
	return content[0].(map[string]any)["text"].(string), res["isError"].(bool)
}

// bodies — тела квитанций файла по порядку.
func bodies(t *testing.T, path string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		r, err := gateway.ParseReceipt(line)
		if err != nil {
			t.Fatal(err)
		}
		var b map[string]any
		json.Unmarshal(r.Body, &b)
		out = append(out, b)
	}
	return out
}

// ⭐ Правило — раз на запрос (п. 118): список инструментов — по правам
// агента; вызов, который правило не даёт, не идёт к системе, а пишется
// квитанцией отказа с причиной, отпечатком файла правил и тем, что агент
// пытался сделать. Правка правил действует со следующего запроса.
func TestRulesGate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	grant := Grant{Version: "v1"}
	asked := 0
	c, a := rulesCore(t, path, func() Grant { asked++; return grant })

	// Ни одно правило не подошло: инструментов нет, вызов — отказ.
	if names := toolNames(t, rulesRPC(t, c, "tools/list", `{}`)); len(names) != 0 {
		t.Fatalf("no rule: tools %v", names)
	}
	text, isErr := callText(t, rulesRPC(t, c, "tools/call", `{"name":"query","arguments":{"sql":"SELECT 1"}}`))
	if !isErr || !strings.Contains(text, "no rule of the rules file lets dev use this server") || !strings.Contains(text, "do not retry") {
		t.Fatalf("no rule: %q", text)
	}
	if len(a.calls) != 0 {
		t.Fatalf("the call went to the system: %v", a.calls)
	}
	b := bodies(t, path)
	if len(b) != 1 || b[0]["outcome"] != "refused" || b[0]["cause"] != CauseNoRule || b[0]["tool"] != "query" || b[0]["agent"] != "dev" ||
		!strings.Contains(b[0]["sql"].(string), "SELECT 1") || !strings.Contains(b[0]["error"].(string), "no rule") {
		t.Fatalf("the receipt of the refusal: %v", b)
	}
	if p := b[0]["policy"].(map[string]any); p["version"] != "v1" || p["rule"] != nil {
		t.Errorf("policy of a refusal without a rule: %v", p)
	}

	// Правило даёт только читать: чтение идёт, запись — отказ read-only.
	grant = Grant{Version: "v2", Rule: 3, Limits: Limits{MaxRows: 50}}
	if names := toolNames(t, rulesRPC(t, c, "tools/list", `{}`)); !slices.Equal(names, []string{"query", "actions"}) {
		t.Fatalf("read: tools %v", names)
	}
	if _, isErr := callText(t, rulesRPC(t, c, "tools/call", `{"name":"query","arguments":{"sql":"SELECT 2"}}`)); isErr || len(a.calls) != 1 {
		t.Fatalf("read: the query did not go: %v", a.calls)
	}
	text, isErr = callText(t, rulesRPC(t, c, "tools/call", `{"name":"execute","arguments":{"sql":"DELETE FROM orders"}}`))
	if !isErr || !strings.Contains(text, "rule 3 lets dev only read here, and execute changes data") || len(a.calls) != 1 {
		t.Fatalf("read-only: %q, calls %v", text, a.calls)
	}
	b = bodies(t, path)
	last := b[len(b)-1]
	if last["cause"] != CauseReadOnly || last["outcome"] != "refused" || !strings.Contains(last["sql"].(string), "DELETE FROM orders") {
		t.Fatalf("the receipt of read-only: %v", last)
	}
	if p := last["policy"].(map[string]any); p["version"] != "v2" || p["rule"] != float64(3) {
		t.Errorf("policy %v", p)
	}

	// Запись без отката: execute идёт, undo_apply — отказ no-undo.
	grant = Grant{Version: "v3", Rule: 4, Write: true}
	if names := toolNames(t, rulesRPC(t, c, "tools/list", `{}`)); !slices.Equal(names, []string{"query", "execute", "actions"}) {
		t.Fatalf("write: tools %v", names)
	}
	if _, isErr := callText(t, rulesRPC(t, c, "tools/call", `{"name":"execute","arguments":{"sql":"UPDATE t SET a = 1"}}`)); isErr || len(a.calls) != 2 {
		t.Fatalf("write: execute did not go: %v", a.calls)
	}
	text, isErr = callText(t, rulesRPC(t, c, "tools/call", `{"name":"undo_apply","arguments":{"action_id":"x"}}`))
	if !isErr || !strings.Contains(text, "rule 4 does not let dev undo actions") {
		t.Fatalf("no-undo: %q", text)
	}
	if b = bodies(t, path); b[len(b)-1]["cause"] != CauseNoUndo {
		t.Fatalf("the receipt of no-undo: %v", b[len(b)-1])
	}
	// С откатом — undo_apply в списке и до адаптера доходит (этот его не знает).
	grant.Undo = true
	if names := toolNames(t, rulesRPC(t, c, "tools/list", `{}`)); !slices.Contains(names, "undo_apply") {
		t.Fatalf("undo: tools %v", names)
	}
	if m := rulesRPC(t, c, "tools/call", `{"name":"undo_apply","arguments":{"action_id":"x"}}`); m["error"] == nil {
		t.Fatalf("undo: %v", m)
	}
	// Инструмента у адаптера нет — ответ адаптера, а не отказ по правилу:
	// квитанции нет.
	grant = Grant{Version: "v4"}
	n := len(bodies(t, path))
	if m := rulesRPC(t, c, "tools/call", `{"name":"drop_everything","arguments":{}}`); m["error"] == nil || len(bodies(t, path)) != n {
		t.Fatalf("an unknown tool: %v", m)
	}
	// Правила спрошены раз на каждый запрос, не чаще.
	if asked != 11 {
		t.Errorf("the rules were asked %d times for 11 requests", asked)
	}
}

// Список инструментов с правилами — свой у каждого агента и меняется с
// правкой правил: клиенту ревизии 2026-07-28 — кэш частный и на минуту, а не
// общий на час.
func TestRulesToolsCache(t *testing.T) {
	list := `{` + meta + `}`
	c, _ := rulesCore(t, filepath.Join(t.TempDir(), "r.jsonl"), func() Grant { return Grant{Version: "v", Rule: 1} })
	res := rulesRPC(t, c, "tools/list", list)["result"].(map[string]any)
	if res["cacheScope"] != "private" || res["ttlMs"] != float64(60_000) {
		t.Errorf("with rules: %v %v", res["cacheScope"], res["ttlMs"])
	}
	plain := New(Config{}, &fakeAdapter{settings: Settings{Agent: "dev"}})
	res = rulesRPC(t, plain, "tools/list", list)["result"].(map[string]any)
	if res["cacheScope"] != "public" || res["ttlMs"] != float64(3_600_000) {
		t.Errorf("without rules: %v %v", res["cacheScope"], res["ttlMs"])
	}
}

// Пределы — по правилу, время действия — адаптера; без правил — адаптера
// целиком. Квитанции чтения и действия несут правило вызова.
func TestRulesLimitsAndStamp(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	c, _ := rulesCore(t, path, func() Grant {
		return Grant{Version: "v9", Rule: 2, Write: true, Limits: Limits{MaxRows: 5, RowLimit: 3, WindowRows: 30, Window: time.Hour, ActionsPerMinute: 2}}
	})
	own := Limits{MaxRows: 200, RowLimit: 1000, ActionTime: 7 * time.Second}
	if got := c.Limits(own); got != (Limits{MaxRows: 5, RowLimit: 3, WindowRows: 30, Window: time.Hour, ActionsPerMinute: 2, ActionTime: 7 * time.Second}) {
		t.Errorf("limits %+v", got)
	}
	if got := New(Config{}, &fakeAdapter{}).Limits(own); got != own {
		t.Errorf("without rules: %+v", got)
	}
	c.Note("query", &sqlBody{SQL: "SELECT 1"}, nil)
	if err := c.Act(context.Background(), "execute", &sqlBody{SQL: "UPDATE t"}, func(st *Step) error {
		if err := st.Intent(); err != nil {
			return err
		}
		st.Changed(1)
		st.Committed()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for i, b := range bodies(t, path) {
		if p, _ := b["policy"].(map[string]any); p["version"] != "v9" || p["rule"] != float64(2) {
			t.Errorf("receipt %d (%v %v): policy %v", i, b["tool"], b["outcome"], b["policy"])
		}
	}
	// Без правил — поля нет.
	plainPath := filepath.Join(t.TempDir(), "plain.jsonl")
	plain := New(Config{}, &fakeAdapter{settings: Settings{Agent: "dev", Receipts: Receipts{Path: plainPath, Head: plainPath + ".head", Key: testKey, Gateway: "esmcp"}}})
	plain.Note("query", &sqlBody{SQL: "SELECT 1"}, nil)
	if b := bodies(t, plainPath); b[0]["policy"] != nil {
		t.Errorf("without rules: %v", b[0]["policy"])
	}
}

// Отказ по правилам — не действие: в счёт частоты и строк окна не идёт, иначе
// агент, которому отказали в откате, упёрся бы и в предел своих действий.
func TestRulesRefusalsAreNotSpent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	c, _ := rulesCore(t, path, func() Grant {
		return Grant{Version: "v", Rule: 1, Write: true, Limits: Limits{RowLimit: 3, WindowRows: 30, Window: time.Hour, ActionsPerMinute: 1}}
	})
	for i := 0; i < 3; i++ {
		rulesRPC(t, c, "tools/call", `{"name":"undo_apply","arguments":{"action_id":"x"}}`)
	}
	actions, rows, _, err := c.Usage(time.Now(), "")
	if err != nil || actions != 0 || rows != 0 {
		t.Fatalf("after 3 refusals: %d actions, %d rows (%v)", actions, rows, err)
	}
	for _, cause := range []string{CauseNoRule, CauseReadOnly, CauseNoUndo} {
		if !ByRules(cause) {
			t.Errorf("%s is not a refusal by the rules", cause)
		}
	}
	if ByRules(CauseRate) || ByRules(CauseRole) || ByRules("") {
		t.Error("ByRules takes other causes")
	}
}

// С правилами окно у каждого агента своё: расход чужого агента, собранный
// из файла этим ядром, помнится самое долгое окно правил, а не окно этого
// агента — иначе забылся бы раньше своего окна.
func TestRulesKeepOfOtherAgents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	c, a := rulesCore(t, path, func() Grant {
		return Grant{Version: "v", Rule: 1, Write: true, Limits: Limits{RowLimit: 3, WindowRows: 30, Window: 10 * time.Minute}}
	})
	a.settings.Limits.Window = 10 * time.Minute // адаптер отдаёт пределы правила (Settings)
	at := time.Now().UTC()
	for _, agent := range []string{"dev", "other"} {
		b := sqlBody{Action: gateway.Action{ActionID: "a-" + agent, Time: at.Format(time.RFC3339Nano), Agent: agent, Tool: "execute", Outcome: "committed", Rows: 1}}
		raw, err := c.fold(nil, gateway.Receipt{Action: b.ActionID, Step: alert.StepOutcome, Body: BodyOf(b, nil), Time: at})
		if err != nil {
			t.Fatal(err)
		}
		var s state
		json.Unmarshal(raw, &s)
		want := (10 * time.Minute).Milliseconds()
		if agent == "other" {
			want = maxKeep.Milliseconds()
		}
		if u := s.Agents[agent]; u == nil || u.Keep != want {
			t.Errorf("%s: keep %+v, want %d", agent, u, want)
		}
	}
}
