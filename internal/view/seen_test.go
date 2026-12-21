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
