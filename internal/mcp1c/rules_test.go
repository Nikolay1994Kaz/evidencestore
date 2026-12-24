package mcp1c

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/llmgate"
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

	// Квитанции чтений и их предел (п. 141): текст запроса, строки, байты.
	g.Limits.LogReads, g.Limits.ReadRows, g.Limits.Window = true, 3, time.Hour
	if d := describe("query"); !strings.Contains(d, "All reads together give at most 3 rows in 1h") {
		t.Errorf("the description of query: %q", d)
	}
	const long = `ВЫБРАТЬ Наименование ИЗ Справочник.Товары`
	text, isErr, _ = e.call(t, context.Background(), "query", `{"text":"`+long+strings.Repeat(" ", maxOpsInOutcome)+`","limit":50}`)
	rs = e.receipts(t)
	if b := rs[len(rs)-1].body; isErr || b.Outcome != mcpcore.OutcomeRead || b.Read.Rows != 2 || b.Read.Bytes != int64(len(text)) || !strings.HasPrefix(b.Query, long) || b.User != "esmcp" || strings.Contains(string(rs[len(rs)-1].Body), "Хлеб") {
		t.Fatalf("the receipt of a read: %v %s", isErr, rs[len(rs)-1].Body)
	}
	if text, isErr, _ = e.call(t, context.Background(), "query", `{"text":"`+long+`"}`); !isErr || !strings.Contains(text, "the limit is 3 rows in 1h") {
		t.Fatalf("over the limit: %v %s", isErr, text)
	}
	// Схема — тоже чтение, без строк: предел строк она не тратит, но после него
	// (выбран не весь) идёт.
	if text, isErr, _ = e.call(t, context.Background(), "schema", `{}`); isErr {
		t.Fatalf("schema: %s", text)
	}
	rs = e.receipts(t)
	if b := rs[len(rs)-1].body; b.Tool != "schema" || b.Read == nil || b.Read.Rows != 0 || b.Read.Bytes == 0 {
		t.Fatalf("the receipt of schema: %s", rs[len(rs)-1].Body)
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

// ⭐ Отказ по правилам пишет в квитанцию только то, что инструмент читает
// (P-854): у execute — операции, не поле text; длинный текст запроса у
// отказа в query — его SHA-256. Иначе агент, которому отказано, писал бы
// сколько угодно своего текста в квитанции (отказы по правилам не идут в
// счёт частоты), а страница показывала бы отказ в изменении безобидным
// запросом.
func TestRefusalTakesOnlyWhatTheToolReads(t *testing.T) {
	g := mcpcore.Grant{Version: strings.Repeat("ab", 32), Rule: 4, Limits: mcpcore.Limits{MaxRows: 2}}
	e := newEnv(t, Config{Rules: func() mcpcore.Grant { return g }})
	args := `{"ops":[{"op":"delete","type":"Справочник.Товары","ref":"00000000-0000-0000-0000-000000000001"}],"reason":"cleanup","text":"ВЫБРАТЬ 1 -- just reading"}`
	if text, isErr, _ := e.call(t, context.Background(), "execute", args); !isErr || !strings.Contains(text, "only read here") {
		t.Fatalf("not refused: %s", text)
	}
	rs := e.receipts(t)
	if b := rs[len(rs)-1].body; b.Query != "" || !strings.Contains(string(b.Ops), `"delete"`) || b.Reason != "cleanup" {
		t.Errorf("the refusal of execute: %s", rs[len(rs)-1].Body)
	}
	// Отказ в execute с огромным text — квитанция маленькая.
	big := strings.Repeat("x", 900<<10)
	if _, isErr, _ := e.call(t, context.Background(), "execute", `{"ops":[{"op":"delete","type":"Справочник.Товары","ref":"00000000-0000-0000-0000-000000000002"}],"reason":"r","text":"`+big+`"}`); !isErr {
		t.Fatal("not refused")
	}
	rs = e.receipts(t)
	if n := len(rs[len(rs)-1].Body); n > 8<<10 {
		t.Errorf("a refusal of execute wrote %d bytes of the agent's text", n)
	}
	// Без правила — отказ и в query: длинный текст — его хэш.
	g = mcpcore.Grant{Version: strings.Repeat("ab", 32)}
	long := "ВЫБРАТЬ " + strings.Repeat("Наименование, ", 1000) + "Код ИЗ Справочник.Товары"
	if text, isErr, _ := e.call(t, context.Background(), "query", `{"text":"`+long+`"}`); !isErr || !strings.Contains(text, "no rule") {
		t.Fatalf("query without a rule: %s", text)
	}
	rs = e.receipts(t)
	var b struct {
		Query       string `json:"query"`
		QuerySHA256 string `json:"query_sha256"`
		Cause       string `json:"cause"`
	}
	json.Unmarshal(rs[len(rs)-1].Body, &b)
	sum := sha256.Sum256([]byte(long))
	if b.Query != "" || b.QuerySHA256 != hex.EncodeToString(sum[:]) || b.Cause != mcpcore.CauseNoRule {
		t.Errorf("the refusal of a long query: %+v", b)
	}
	// Короткий запрос — как есть.
	if _, isErr, _ := e.call(t, context.Background(), "query", `{"text":"ВЫБРАТЬ 1"}`); !isErr {
		t.Fatal("not refused")
	}
	rs = e.receipts(t)
	b.Query, b.QuerySHA256 = "", ""
	json.Unmarshal(rs[len(rs)-1].Body, &b)
	if b.Query != "ВЫБРАТЬ 1" || b.QuerySHA256 != "" {
		t.Errorf("the refusal of a short query: %+v", b)
	}
}

// ⭐ П. 126: номер действия из ответа сервера 1С — зафиксированного,
// отказанного, не начавшегося и с неизвестным исходом — находит шлюз перед
// моделью (llmgate.ActionsIn), а номера из списка прежних действий — нет.
func TestGatewayFindsTheActionNumber(t *testing.T) {
	for name, c := range map[string]struct {
		cfg     Config
		spoil   func(e env)
		refused bool
	}{
		"committed": {},
		"refused":   {cfg: Config{RowLimit: 2}, spoil: func(e env) { e.f.rows = 3 }, refused: true},
		"not begun": {spoil: func(e env) { e.f.dropBefore = true }, refused: true},
		"unknown":   {spoil: func(e env) { e.f.loseAnswer = true; e.fenceFails() }, refused: true},
	} {
		e := newEnv(t, c.cfg)
		if c.spoil != nil {
			c.spoil(e)
		}
		text, isErr, _ := e.call(t, context.Background(), "execute", ops)
		id := e.receipts(t)[0].body.ActionID
		raw, _ := json.Marshal(text)
		if got := llmgate.ActionsIn(raw); isErr != c.refused || !slices.Equal(got, []string{id}) {
			t.Errorf("%s: error %v, the gateway finds %q, want %q\n%s", name, isErr, got, id, text)
		}
		list, _, _ := e.call(t, context.Background(), "actions", `{}`)
		raw, _ = json.Marshal(list)
		if got := llmgate.ActionsIn(raw); len(got) != 0 || !strings.Contains(list, id) {
			t.Errorf("%s: the gateway takes %q from the list of actions: %s", name, got, list)
		}
	}
}
