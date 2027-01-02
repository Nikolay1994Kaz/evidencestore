package mcpcore

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"
)

// callOf — ответ ядра c на вызов инструмента tool: текст, ошибка ли это.
func callOf(t *testing.T, c *Core, tool, args string) (string, bool) {
	t.Helper()
	var m struct {
		Result struct {
			Content []struct{ Text string }
			IsError bool
		}
		Error *struct{ Message string }
	}
	out := c.Handle([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + args + `}}`))
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if m.Error != nil {
		return m.Error.Message, true
	}
	return m.Result.Content[0].Text, m.Result.IsError
}

// ⭐ П. 164: агентов остановили — ни чтение, ни изменение до системы не доходит, в ответе — кто
// и почему, в журнале — отказ с причиной stopped, а в счёт пределов он не идёт. Список
// инструментов прежний: агент узнаёт об остановке из ответа, а не по тому, что их не стало.
func TestStoppedAgentsDoNothing(t *testing.T) {
	b := newBench(t)
	b.lim = Limits{ActionsPerMinute: 1, RowLimit: 1000}
	c := b.waiting(0, time.Hour)
	tools := len(c.tools())
	b.desk.Stop(t, "director", "цены уехали", true, b.now)
	for _, x := range [][2]string{{"query", `{"sql":"SELECT 1"}`}, {"execute", `{"sql":"DELETE FROM a","rows":1}`}, {"execute", `{"sql":"DELETE FROM a","rows":1}`}} {
		text, isErr := callOf(t, c, x[0], x[1])
		for _, w := range []string{"action ", " was refused: director has stopped all agents (", " UTC) and wrote: \"цены уехали\". Do not retry and do not look for another way", "Nothing was done"} {
			if !isErr || !strings.Contains(text, w) {
				t.Errorf("%s: no %q in: %s", x[0], w, text)
			}
		}
	}
	if n := b.went(); n != 0 || len(c.tools()) != tools {
		t.Errorf("%d actions reached the system; %d tools, want %d", n, len(c.tools()), tools)
	}
	rs := b.envelopes()
	if len(rs) != 3 {
		t.Fatalf("%d receipts, want one of each call", len(rs))
	}
	for _, r := range rs {
		if !strings.Contains(string(r.Body), `"outcome":"refused"`) || !strings.Contains(string(r.Body), `"cause":"stopped"`) {
			t.Errorf("a receipt: %s", r.Body)
		}
	}
	// Остановка — раньше правил: чего агенту нельзя и без неё, он узнает, когда его пустят.
	b.readOnly = true
	if text, _ := callOf(t, c, "execute", `{"sql":"DELETE FROM a","rows":1}`); !strings.Contains(text, "director has stopped all agents") {
		t.Errorf("a call that the rules refuse too: %s", text)
	}
	b.readOnly = false
	// Инструмента, которого у сервера нет, остановка не касается.
	if text, _ := callOf(t, c, "drop", `{}`); strings.Contains(text, "stopped") {
		t.Errorf("an unknown tool: %s", text)
	}
	b.desk.Stop(t, "director", "", false, b.now)
	if text, isErr := callOf(t, c, "execute", `{"sql":"DELETE FROM a","rows":1}`); isErr || b.went() != 1 {
		t.Errorf("the agents go on: %s", text)
	}
}

// ⭐ Остановка кончает и ожидание решения: вызов, который ждал, отвечает, что агенты
// остановлены, — и разрешение, данное после, его не догонит. Запрос остаётся: пустили снова —
// по нему же и делают.
func TestAwaitEndsWithTheStop(t *testing.T) {
	d := openDoor(t, time.Minute)
	x := d.asks(t, 1, "DELETE FROM a")
	a := d.call(t.Context(), t, 2, with("DELETE FROM a", x), streams, legacyPatient)
	a.next(t) // ждёт
	d.b.desk.Stop(t, "director", "", true, d.b.now)
	if text, _ := a.last(t); !strings.Contains(text, "director has stopped all agents") {
		t.Errorf("the waiting call: %s", text)
	}
	// Вызов, который пришёл уже после, решения не ждёт вовсе.
	if text, _ := d.call(t.Context(), t, 5, with("DELETE FROM a", x), streams, legacyPatient).last(t); !strings.Contains(text, "director has stopped all agents") {
		t.Errorf("a call after the stop: %s", text)
	}
	d.b.decideWaiting(x, "petrova", true, nil)
	again := d.call(t.Context(), t, 3, with("DELETE FROM a", x), streams, legacyPatient)
	if text, _ := again.last(t); !strings.Contains(text, "director has stopped all agents") || again.res.Header.Get("Content-Type") != "application/json" || d.b.went() != 0 {
		t.Errorf("allowed while stopped: %s, %d actions", text, d.b.went())
	}
	d.b.desk.Stop(t, "director", "", false, d.b.now)
	if text, _ := d.call(t.Context(), t, 4, with("DELETE FROM a", x), streams, legacyPatient).last(t); text != "done DELETE FROM a" {
		t.Errorf("the agents go on: %s", text)
	}
}

// Не узнать, остановлены ли агенты, — вызов не идёт, и в журнале сервера — ERROR.
func TestStopThatCannotBeRead(t *testing.T) {
	b := newBench(t)
	var log bytes.Buffer
	c := b.waiting(0, time.Hour)
	c.log = slog.New(slog.NewTextHandler(&log, nil))
	if err := os.Mkdir(b.desk.Path, 0o700); err != nil {
		t.Fatal(err)
	}
	text, isErr := callOf(t, c, "execute", `{"sql":"DELETE FROM a","rows":1}`)
	if !isErr || !strings.Contains(text, "could not read whether people have stopped the agents, so nothing was done") || b.went() != 0 {
		t.Errorf("%v %s, %d actions", isErr, text, b.went())
	}
	if !strings.Contains(log.String(), "level=ERROR") {
		t.Errorf("the log: %s", log.String())
	}
	if rs := b.envelopes(); len(rs) != 1 || !strings.Contains(string(rs[0].Body), `"outcome":"failed"`) {
		t.Errorf("the receipts: %+v", rs)
	}
	// Начатое действие без этого тоже не доводится.
	st := &Step{c: c, b: &sqlBody{}}
	if err := st.Halted(); err == nil || !strings.Contains(err.Error(), "so the action did not go on") {
		t.Errorf("an action that has begun: %v", err)
	}
}
