package gateway

import (
	"encoding/json"
	"testing"
)

// Общие поля тела квитанции действия: имена и omitempty — те, что были у
// квитанции сервера MCP (DECISIONS, п. 72). Пустое тело несёт только поля без
// omitempty; полное — все тринадцать (rows_unknown — с п. 77).
func TestActionFieldsKeepTheirNames(t *testing.T) {
	empty, _ := json.Marshal(Action{})
	if string(empty) != `{"action_id":"","time":"","agent":"","tool":"","outcome":""}` {
		t.Fatalf("an empty action is %s", empty)
	}
	full, _ := json.Marshal(Action{ActionID: "a-1", Time: "t", Agent: "bot", Tool: "execute", Reason: "r", Outcome: "refused", Rows: 3, RowsUnknown: true,
		Cause: "row-limit", Alerted: true, Error: "e", Undoes: "a-0", Client: json.RawMessage(`{"name":"c"}`)})
	var m map[string]any
	if err := json.Unmarshal(full, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"action_id", "time", "agent", "tool", "reason", "outcome", "rows", "rows_unknown", "cause", "alerted", "error", "undoes", "client"} {
		if _, ok := m[k]; !ok {
			t.Errorf("%s is not in %s", k, full)
		}
	}
	if len(m) != 13 {
		t.Fatalf("%d fields in %s, want 13", len(m), full)
	}
}
