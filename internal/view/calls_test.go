package view

import (
	"fmt"
	"strings"
	"testing"
)

// askWithCalls — запрос и ответ, в котором модель попросила вызвать
// инструменты (квитанция шлюза с 08.12: tool_calls с аргументами).
func (g *gate) askWithCalls(user, text string, calls []map[string]any) string {
	g.t.Helper()
	g.n++
	req := fmt.Sprintf("%scalls%04d", g.prefix, g.n)
	var names []string
	for _, c := range calls {
		names = append(names, c["name"].(string))
	}
	g.write(user, stepRequest, map[string]any{"req": req, "api": "anthropic", "path": "/v1/messages", "model": "claude-test",
		"prompt": text, "messages": 3, "bytes": 100, "sha256": strings.Repeat("0", 64)})
	g.write(user, stepResponse, map[string]any{"req": req, "status": 200, "answer": "Выполняю", "tool_uses": names, "tool_calls": calls,
		"stop": "tool_use", "ms": 120, "complete": true, "bytes": 900})
	return req
}

// longArgs — аргументы вызова длиннее, чем список показывает у строки (шлюз
// их уже обрезал); midArgs — тоже длиннее, но шлюз их не обрезал.
var (
	longArgs = `{"command":"echo ` + strings.Repeat("я", previewLen) + `"}`
	midArgs  = `{"file_path":"a.txt","new_string":"` + strings.Repeat("b", previewLen) + `"}`
)

// testCalls — вызовы ответа в тестах списка.
var testCalls = []map[string]any{
	{"name": "Bash", "args": `{"command":"rm -rf /tmp/x [secret]"}`},
	{"name": "Write", "args": longArgs, "args_cut": true},
	{"name": "TodoRead"},
	{"name": "Edit", "args": midArgs},
}

// TestToolCallsInTheList — шаг 2.1 в списке в памяти: у строки — вызовы
// инструментов с аргументами (в списке — начало, previewLen на все,
// обрезанное помечено), в карточке — как в квитанции.
func TestToolCallsInTheList(t *testing.T) {
	g := newGate(t)
	req := g.askWithCalls("ivanov", "удали временные файлы", testCalls)
	ix := g.index()
	checkCalls(t, ix.ListRequests, ix.Open, req)
}

// checkCalls — список и карточка над любым хранилищем списка.
func checkCalls(t *testing.T, listOf func(Query) ([]Entry, error), open func(string) (Detail, bool, error), req string) {
	t.Helper()
	list, err := listOf(Query{})
	if err != nil {
		t.Fatal(err)
	}
	byReq := map[string]Entry{}
	for _, e := range list {
		byReq[e.Req] = e
	}
	e := byReq[req]
	if len(e.ToolCalls) != 4 || e.ToolCalls[0] != (ToolCall{Name: "Bash", Args: `{"command":"rm -rf /tmp/x [secret]"}`}) ||
		e.ToolCalls[2] != (ToolCall{Name: "TodoRead"}) || !e.Intact {
		t.Fatalf("the list: %+v", e)
	}
	if w := e.ToolCalls[1]; !w.ArgsCut || !strings.HasPrefix(longArgs, w.Args) {
		t.Fatalf("the long call in the list: %d bytes, cut %v", len(w.Args), w.ArgsCut)
	}
	// Список берёт previewLen на все вызовы строки и помечает, что обрезал
	// сам, даже если шлюз аргументы не обрезал.
	total := 0
	for _, c := range e.ToolCalls {
		total += len(c.Args)
	}
	if ed := e.ToolCalls[3]; total > previewLen || !ed.ArgsCut || !strings.HasPrefix(midArgs, ed.Args) {
		t.Fatalf("the list: %d bytes of arguments in all, the edit cut %v", total, ed.ArgsCut)
	}
	d, ok, err := open(req)
	if err != nil || !ok || len(d.ToolCalls) != 4 || d.ToolCalls[1].Args != longArgs || !d.ToolCalls[1].ArgsCut ||
		d.ToolCalls[3].Args != midArgs || d.ToolCalls[3].ArgsCut {
		t.Fatalf("the card: %v %v %+v", ok, err, d.ToolCalls)
	}
}

// TestPGToolCalls — то же над списком в Postgres: столбцов под вызовы нет,
// они — из подписанной квитанции ответа в строке.
func TestPGToolCalls(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	req := g.askWithCalls("ivanov", "удали временные файлы", testCalls)
	p := l.open(g, PGConfig{})
	poll(t, p)
	checkCalls(t, p.ListRequests, p.Open, req)
}
