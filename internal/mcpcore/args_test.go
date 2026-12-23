package mcpcore

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// P-909: в отказе названы аргументы, которых инструмент не берёт, и что он
// берёт. approval не лишний и там, где в схеме его нет; имён — не больше пяти,
// и длинное обрезано: их пишет агент.
func TestUnread(t *testing.T) {
	tools := []map[string]any{{"name": "execute", "inputSchema": map[string]any{"properties": map[string]any{"sql": 1, "reason": 1}}}}
	base := errors.New("sql is empty")
	for args, want := range map[string]string{
		`{"query":"UPDATE t","reason":"r"}`:     "sql is empty. The call has \"query\", and `execute` has no such argument: it takes reason, sql",
		`{"reason":"r","approval":"x"}`:         "sql is empty",
		`{}`:                                    "sql is empty",
		`null`:                                  "sql is empty",
		`[1]`:                                   "sql is empty",
		`{"a":1,"b":1,"c":1,"d":1,"e":1,"f":1}`: `The call has "a", "b", "c", "d", "e", …, and`,
		`{"` + strings.Repeat("я", 200) + `":"long"}`: `"` + strings.Repeat("я", 60) + `", and`,
	} {
		got := Unread(base, tools, "execute", json.RawMessage(args))
		if !errors.Is(got, base) || !strings.Contains(got.Error(), want) || want == "sql is empty" && got.Error() != want {
			t.Errorf("%.60s: %v", args, got)
		}
	}
	if err := Unread(nil, tools, "execute", json.RawMessage(`{"query":1}`)); err != nil {
		t.Errorf("a good call: %v", err)
	}
	if err := Unread(base, tools, "other", json.RawMessage(`{"query":1}`)); err.Error() != "sql is empty" {
		t.Errorf("a tool that is not on the list: %v", err)
	}
}
