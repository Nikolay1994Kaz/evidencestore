package view

import (
	"strings"
	"testing"
)

// Вопрос, о котором шлюз знает по телеметрии клиента (режим наблюдения,
// п. 119), — строка «Облако» с пометкой клиента: найденное в вопросе — из
// квитанции запроса, во всём вопросе — из квитанции ответа, с числом
// запросов к модели. Обычный запрос через шлюз пометки не получает.
func TestSeenByTelemetry(t *testing.T) {
	g := newGate(t)
	g.ask("ivanov", "обычный вопрос", "ответ")
	g.write("ivanov", stepRequest, map[string]any{"req": "tel1", "route": "/otel", "api": "anthropic", "session": "s1", "prompt_id": "p1",
		"prompt": "клиент с ИИН [iin]", "bytes": 30, "sha256": strings.Repeat("1", 64),
		"seen": map[string]any{"by": "telemetry", "client": "claude-code", "version": "2.1.282", "found": []map[string]any{{"kind": "iin", "n": 1}}}})
	g.write("ivanov", stepResponse, map[string]any{"req": "tel1", "status": 200, "answer": "готово", "tool_uses": []string{"Read"},
		"tool_calls": []map[string]any{{"name": "Read", "args": `{"file_path":"/home/ivanov/clients.csv"}`}}, "usage": map[string]int{"in": 200, "out": 24},
		"ms": 3000, "complete": true, "bytes": 12,
		"seen": map[string]any{"by": "telemetry", "client": "claude-code", "version": "2.1.282", "calls": 2,
			"found": []map[string]any{{"kind": "iin", "n": 3}, {"kind": "phone", "n": 1}}}})
	rows := g.index().Requests(Query{})
	if len(rows) != 2 {
		t.Fatalf("%d rows", len(rows))
	}
	e, plain := rows[0], rows[1]
	if e.Seen != "claude-code 2.1.282" || e.Route != "cloud" || e.Local != "" || e.Upstream != "" || e.Calls != 2 || e.GateRoute != "/otel" {
		t.Fatalf("seen entry: %+v", e)
	}
	if len(e.Found) != 1 || e.Found[0] != (Find{Kind: "iin", N: 1}) || len(e.SeenFound) != 2 || e.SeenFound[1] != (Find{Kind: "phone", N: 1}) {
		t.Fatalf("finds: %+v / %+v", e.Found, e.SeenFound)
	}
	if e.Answer != "готово" || len(e.ToolCalls) != 1 || e.TokensIn != 200 || !e.Intact {
		t.Fatalf("answer: %+v", e)
	}
	if plain.Seen != "" || plain.Calls != 0 || plain.SeenFound != nil {
		t.Fatalf("a request through the gateway is marked as seen: %+v", plain)
	}
}

// Отправленное на сайте ИИ из браузера (п. 123) — строка «Облако» с
// пометкой browser: сайт и версия расширения, приложенные файлы; ответа нет.
func TestSeenByBrowser(t *testing.T) {
	g := newGate(t)
	g.write("ivanov", stepRequest, map[string]any{"req": "br1", "route": "/browser", "api": "", "path": "/c/1",
		"prompt": "договор клиента, ИИН [iin]", "bytes": 40, "sha256": strings.Repeat("2", 64),
		"files": []map[string]any{{"name": "Иванов [iin].pdf", "type": "application/pdf", "size": 48213, "sha256": strings.Repeat("a", 64)}},
		"seen":  map[string]any{"by": "browser", "client": "chatgpt.com", "version": "0.1.0", "found": []map[string]any{{"kind": "iin", "n": 2}}}})
	g.write("ivanov", stepResponse, map[string]any{"req": "br1", "status": 200, "complete": true,
		"seen": map[string]any{"by": "browser", "client": "chatgpt.com", "version": "0.1.0", "found": []map[string]any{{"kind": "iin", "n": 2}}}})
	rows := g.index().Requests(Query{})
	if len(rows) != 1 {
		t.Fatalf("%d rows", len(rows))
	}
	e := rows[0]
	if e.SeenBy != "browser" || e.Seen != "chatgpt.com 0.1.0" || e.Route != "cloud" || e.GateRoute != "/browser" || e.Answer != "" || !e.Answered || !e.Intact {
		t.Fatalf("browser entry: %+v", e)
	}
	if len(e.Files) != 1 || e.Files[0].Name != "Иванов [iin].pdf" || e.Files[0].Size != 48213 {
		t.Fatalf("files: %+v", e.Files)
	}
}

// whoAllowed — вопрос мимо шлюза, у вызовов которого клиент сказал, кто их
// пропустил (п. 131): разрешённый человеком и удавшийся, запрещённый им,
// пропущенный настройками с ошибкой, — и продолжение вопроса своей парой
// квитанций. Возвращает req вопроса и продолжения.
func whoAllowed(g *gate) (asked, more string) {
	g.t.Helper()
	seen := func(kv map[string]any) map[string]any {
		m := map[string]any{"by": "telemetry", "client": "codex", "version": "0.179.0"}
		for k, v := range kv {
			m[k] = v
		}
		return m
	}
	asked, more = g.prefix+"asked", g.prefix+"more"
	g.write("ivanov", stepRequest, map[string]any{"req": asked, "route": "/otel", "api": "openai", "session": "s1", "prompt": "Убери сборку",
		"bytes": 30, "sha256": strings.Repeat("1", 64), "seen": seen(nil)})
	g.write("ivanov", stepResponse, map[string]any{"req": asked, "status": 200, "ms": 3000, "complete": true, "bytes": 0,
		"tool_uses": []string{"exec_command", "exec_command", "exec_command"},
		"tool_calls": []map[string]any{
			{"name": "exec_command", "args": `{"cmd":"make clean"}`, "ok": true,
				"verdict": map[string]any{"decision": "allowed", "by": "person", "keep": "always", "said": "approved_with_amendment User"}},
			{"name": "exec_command", "args": `{"cmd":"rm -rf /"}`,
				"verdict": map[string]any{"decision": "denied", "by": "person", "said": "denied User"}},
			{"name": "exec_command", "args": longArgs, "ok": false, "error": "ShellError",
				"verdict": map[string]any{"decision": "allowed", "by": "settings", "mode": "auto", "said": "approved Config"}},
		},
		"usage": map[string]int{"in": 100, "out": 10, "cost_usd_micros": 1280},
		"seen":  seen(map[string]any{"calls": 2, "model": "gpt-5.6", "approval": "on-request", "sandbox": "workspace-write", "tools_more": 7})})
	g.write("ivanov", stepRequest, map[string]any{"req": more, "route": "/otel", "api": "openai", "session": "s1", "bytes": 0,
		"sha256": strings.Repeat("2", 64), "seen": seen(map[string]any{"continues": asked})})
	g.write("ivanov", stepResponse, map[string]any{"req": more, "status": 200, "answer": "Готово", "ms": 10, "complete": true, "bytes": 12, "seen": seen(nil)})
	return asked, more
}

// checkWhoAllowed — список и карточка над любым хранилищем списка.
func checkWhoAllowed(t *testing.T, listOf func(Query) ([]Entry, error), open func(string) (Detail, bool, error), asked, more string) {
	t.Helper()
	list, err := listOf(Query{})
	if err != nil {
		t.Fatal(err)
	}
	byReq := map[string]Entry{}
	for _, e := range list {
		byReq[e.Req] = e
	}
	e := byReq[asked]
	if !e.Intact || len(e.ToolCalls) != 3 || e.CostMicros != 1280 || e.SeenModel != "gpt-5.6" || e.Model != "" || e.Approval != "on-request" ||
		e.Sandbox != "workspace-write" || e.ToolsMore != 7 || e.Continues != "" {
		t.Fatalf("the question: %+v", e)
	}
	made, refused, failed := e.ToolCalls[0], e.ToolCalls[1], e.ToolCalls[2]
	if made.OK == nil || !*made.OK || made.Verdict == nil || *made.Verdict != (Verdict{Decision: "allowed", By: "person", Keep: "always", Said: "approved_with_amendment User"}) {
		t.Errorf("allowed by the person: %+v %+v", made, made.Verdict)
	}
	if refused.OK != nil || refused.Verdict == nil || *refused.Verdict != (Verdict{Decision: "denied", By: "person", Said: "denied User"}) {
		t.Errorf("denied by the person: %+v %+v", refused, refused.Verdict)
	}
	if failed.OK == nil || *failed.OK || failed.Error != "ShellError" || !failed.ArgsCut || failed.Verdict == nil || failed.Verdict.Mode != "auto" {
		t.Errorf("allowed by the settings, cut for the list: %+v %+v", failed, failed.Verdict)
	}
	if c := byReq[more]; !c.Intact || c.Continues != asked || c.Answer != "Готово" || c.CostMicros != 0 || c.Approval != "" {
		t.Errorf("the continuation: %+v", c)
	}
	if d, ok, err := open(asked); err != nil || !ok || len(d.ToolCalls) != 3 || d.ToolCalls[1].Verdict == nil || d.ToolCalls[1].Verdict.Decision != "denied" || d.ToolCalls[2].Args != longArgs {
		t.Errorf("the card: %v %v %+v", ok, err, d.ToolCalls)
	}
}

func TestSeenWhoAllowed(t *testing.T) {
	g := newGate(t)
	asked, more := whoAllowed(g)
	ix := g.index()
	checkWhoAllowed(t, ix.ListRequests, ix.Open, asked, more)
}

// В Postgres столбцов под это нет: всё — из подписанных квитанций строки.
func TestPGSeenWhoAllowed(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	asked, more := whoAllowed(g)
	p := l.open(g, PGConfig{})
	poll(t, p)
	checkWhoAllowed(t, p.ListRequests, p.Open, asked, more)
}
