package mcp1c

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
)

// Правила в адаптере 1С (DECISIONS, п. 118): инструменты — по правилу агента,
// пределы — правила, а не настроек; отказ по правилу — квитанция с
// операциями и причиной из аргументов, номером правила и отпечатком файла,
// а до 1С вызов не доходит.
func TestRulesInTheAdapter(t *testing.T) {
	g := mcpcore.Grant{Version: strings.Repeat("ab", 32), Rule: 4, Limits: mcpcore.Limits{MaxRows: 2}}
	e := newEnv(t, Config{MaxRows: 1, Rules: func() mcpcore.Grant { return g }})
	names := func() []string {
		out := e.s.Core().Handle([]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`))
		var m struct {
			Result struct {
				Tools []struct {
					Name        string `json:"name"`
					Description string `json:"description"`
				} `json:"tools"`
			} `json:"result"`
		}
		if err := json.Unmarshal(out, &m); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		var got []string
		for _, x := range m.Result.Tools {
			got = append(got, x.Name)
		}
		slices.Sort(got)
		return got
	}
	describe := func(tool string) string {
		for _, x := range e.s.Tools() {
			if x["name"] == tool {
				d, _ := x["description"].(string)
				return d
			}
		}
		return ""
	}

	// Чтение: без execute; строк чтения — по правилу (2), не по настройкам (1).
	if got := names(); slices.Contains(got, "execute") || !slices.Contains(got, "query") {
		t.Fatalf("the tools of a rule to read: %q", got)
	}
	if d := describe("query"); !strings.Contains(d, "At most 2 rows come back from one query") {
		t.Fatalf("the description of query: %q", d)
	}
	text, isErr, _ := e.call(t, context.Background(), "query", `{"text":"ВЫБРАТЬ Наименование ИЗ Справочник.Товары","limit":50}`)
	var res struct{ Rows [][]any }
	if json.Unmarshal([]byte(text), &res); isErr || len(res.Rows) != 2 {
		t.Fatalf("a read under a rule of 2 rows: %v %s", isErr, text)
	}
	text, isErr, _ = e.call(t, context.Background(), "execute", ops)
	if !isErr || !strings.Contains(text, "refused: rule 4 lets support-bot only read here") {
		t.Fatalf("execute under a rule to read: %v %s", isErr, text)
	}
	e.f.mu.Lock()
	sent := len(e.f.actions)
	e.f.mu.Unlock()
	if sent != 0 {
		t.Fatalf("the refused action reached 1C: %d", sent)
	}
	rs := e.receipts(t)
	last := rs[len(rs)-1].body
	if last.Tool != "execute" || last.Outcome != "refused" || last.Cause != mcpcore.CauseReadOnly || last.Reason != "a new product" ||
		!strings.Contains(string(last.Ops), "Хлеб") || last.User != "esmcp" ||
		last.Policy == nil || *last.Policy != (gateway.PolicyRef{Version: g.Version, Rule: 4}) {
		t.Fatalf("the receipt of the refusal: %s", rs[len(rs)-1].Body)
	}

	// Правило поменялось: запись с пределами правила, без перезапуска.
	g = mcpcore.Grant{Version: strings.Repeat("cd", 32), Rule: 2, Write: true, Limits: mcpcore.Limits{
		MaxRows: 3, RowLimit: 5, WindowRows: 20, Window: 30 * time.Minute, ActionsPerMinute: 3}}
	if got := names(); !slices.Contains(got, "execute") {
		t.Fatalf("the tools of a rule to write: %q", got)
	}
	lim := e.s.Settings().Limits
	if lim.MaxRows != 3 || lim.RowLimit != 5 || lim.WindowRows != 20 || lim.Window != 30*time.Minute || lim.ActionsPerMinute != 3 ||
		lim.ActionTime != defaultActionTimeout+2*defaultReplyTimeout {
		t.Fatalf("the limits of the server: %+v", lim)
	}
	if d := describe("execute"); !strings.Contains(d, "One action may change at most 5 rows") {
		t.Fatalf("the description of execute: %q", d)
	}
	if text, isErr, _ := e.call(t, context.Background(), "execute", ops); isErr {
		t.Fatalf("execute under a rule to write: %s", text)
	}
	rs = e.receipts(t)
	if last := rs[len(rs)-1].body; last.Outcome != "committed" || last.Policy == nil || last.Policy.Rule != 2 || last.Policy.Version != g.Version {
		t.Fatalf("the receipt of the action: %s", rs[len(rs)-1].Body)
	}
}
