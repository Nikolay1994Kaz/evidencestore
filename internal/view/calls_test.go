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

// unparsedAnswer — ответ, который шлюз не разобрал (P-439): в квитанции
// только размер и хэш.
func (g *gate) unparsedAnswer(user string) string {
	g.t.Helper()
	g.n++
	req := fmt.Sprintf("%sunparsed%04d", g.prefix, g.n)
	g.write(user, stepRequest, map[string]any{"req": req, "api": "openai", "path": "/responses", "model": "gpt-test",
		"prompt": "почини тест", "messages": 3, "bytes": 100, "sha256": strings.Repeat("0", 64)})
	g.write(user, stepResponse, map[string]any{"req": req, "status": 200, "ms": 80, "complete": true, "unparsed": true,
		"bytes": 4321, "sha256": strings.Repeat("1", 64)})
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

// TestToolCallsAndUnparsedAnswersInTheList — шаг 2.1 и P-439 в списке в
// памяти: у строки — вызовы инструментов с аргументами (в списке — начало,
// previewLen на все, обрезанное помечено), в карточке — как в квитанции;
// ответ, который шлюз не разобрал, помечен и с размером, а не пустой.
func TestToolCallsAndUnparsedAnswersInTheList(t *testing.T) {
	g := newGate(t)
	req := g.askWithCalls("ivanov", "удали временные файлы", testCalls)
	bad := g.unparsedAnswer("petrov")
	ix := g.index()
	checkCalls(t, ix.ListRequests, ix.Open, req, bad)
}

// checkCalls — список и карточка над любым хранилищем списка.
func checkCalls(t *testing.T, listOf func(Query) ([]Entry, error), open func(string) (Detail, bool, error), req, bad string) {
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
	u := byReq[bad]
	if !u.Answered || !u.AnswerUnparsed || u.AnswerBytes != 4321 || u.Answer != "" || !u.Intact {
		t.Fatalf("the unparsed answer in the list: %+v", u)
	}
	if d, ok, err := open(bad); err != nil || !ok || !d.AnswerUnparsed || d.AnswerBytes != 4321 {
		t.Fatalf("the unparsed answer in the card: %v %v %+v", ok, err, d.Entry)
	}
}

// TestPGToolCallsAndUnparsedAnswers — то же над списком в Postgres: столбцов
// под вызовы нет, они — из подписанной квитанции ответа в строке.
func TestPGToolCallsAndUnparsedAnswers(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	req := g.askWithCalls("ivanov", "удали временные файлы", testCalls)
	bad := g.unparsedAnswer("petrov")
	p := l.open(g, PGConfig{})
	poll(t, p)
	checkCalls(t, p.ListRequests, p.Open, req, bad)
}

// P-690: поиск находит запрос по команде, которую модель попросила выполнить,
// по файлу, с которым работал инструмент, и по имени инструмента — не только
// по словам вопроса и ответа.
func TestIndexSearchFindsToolCalls(t *testing.T) {
	g := newGate(t)
	g.ask("ivanov", "как переименовать ветку", "git branch -m новое-имя")
	push := g.askWithCalls("kim", "отправь изменения", []map[string]any{
		{"name": "Bash", "args": `{"command":"git push --force origin main","description":"Отправка"}`},
	})
	read := g.askWithCalls("petrov", "какой там хост", []map[string]any{
		{"name": "Read", "args": `{"file_path":"C:/work/shop/config/database.yml"}`},
	})
	ix := g.index()
	if err := ix.Poll(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		q     string
		first string // самый новый из найденных
		n     int
	}{
		{"git push --force", push, 1},
		{"GIT PUSH", push, 1},
		{"database.yml", read, 1},
		{"bash", push, 1},
		{"git", push, 2}, // и ответ первого запроса
		{"docker", "", 0},
	} {
		got := ix.Requests(Query{Text: c.q})
		if len(got) != c.n || c.n > 0 && got[0].Req != c.first {
			t.Errorf("%q: found %d requests %+v, want %d with %s first", c.q, len(got), got, c.n, c.first)
		}
	}
	// Отбор по сотруднику и поиск по команде — вместе.
	if got := ix.Requests(Query{Text: "git push", User: "ivanov"}); len(got) != 0 {
		t.Errorf("a command of another person is found: %+v", got)
	}
}
