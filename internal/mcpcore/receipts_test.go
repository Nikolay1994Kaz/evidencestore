package mcpcore

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// Файл квитанций, который не прочитался, — ошибка и списку действий, и
// поиску действия для отката: раньше список молча брался из памяти или
// обрывался, а откат отвечал «такого действия у сервера нет». Здесь —
// чтение, оборванное посреди файла; что видит агент (actions, откат), и
// ссылка на месте файла — в тесте того же имени у internal/mcpserver.
func TestUnreadableReceiptsAreAnErrorNotAnEmptyHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	c := coreOn(t, path, Limits{})
	b := &sqlBody{Action: gateway.Action{ActionID: "a-1", Time: time.Now().UTC().Format(time.RFC3339Nano), Agent: "support-bot", Tool: "execute",
		Outcome: "committed"}, SQL: "UPDATE accounts SET note = 'x' WHERE id = 1"}
	if err := c.Intent(b, alert.StepIntent); err != nil {
		t.Fatal(err)
	}
	if err := c.Keep(b); err != nil {
		t.Fatal(err)
	}
	refused := func(why string) {
		t.Helper()
		if list, err := c.Latest(10); err == nil || !strings.Contains(err.Error(), "the receipts of this server could not be read") || !strings.Contains(err.Error(), why) {
			t.Errorf("the list: %v %v", list, err)
		}
		if e, err := c.ReceiptOf("a-1"); err == nil || e != nil || !strings.Contains(err.Error(), "the receipts of this server could not be read") || !strings.Contains(err.Error(), why) {
			t.Errorf("the receipt of a-1: %v %v", e, err)
		}
	}
	// Чтение оборвалось посреди файла.
	t.Cleanup(func() { readLines = gateway.ReadLines })
	readLines = func(f *os.File, from, size int64, each func([]byte, int64, bool)) (int64, error) {
		done, _ := gateway.ReadLines(f, from, size/2, each)
		return done, errors.New("input/output error")
	}
	refused("input/output error")
	readLines = gateway.ReadLines
	if list, err := c.Latest(10); err != nil || len(list) != 1 || list[0].ActionID+":"+list[0].Outcome != "a-1:committed" {
		t.Fatalf("actions after the read works again: %v %v", list, err)
	}
}

// P-950: подробности отказа ложатся рядом с полями тела, а сами поля остаются
// как были: числа не проходят через float64, порядок ключей внутри — тот же, и
// поле тела подробностью не затирается.
func TestBodyOfKeepsTheFieldsAsTheyAre(t *testing.T) {
	const ops = `[{"op":"update","n":9007199254740993,"price":60.10,"b":1,"a":2}]`
	v := struct {
		Tool string          `json:"tool"`
		Ops  json.RawMessage `json:"ops"`
	}{"execute", json.RawMessage(ops)}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(BodyOf(v, map[string]any{"rows": 5, "tool": "other"}), &got); err != nil {
		t.Fatal(err)
	}
	if string(got["ops"]) != ops || string(got["tool"]) != `"execute"` || string(got["rows"]) != "5" {
		t.Errorf("the body: %s", got)
	}
	if string(BodyOf(v, nil)) != `{"tool":"execute","ops":`+ops+`}` {
		t.Errorf("a body without details: %s", BodyOf(v, nil))
	}
}
