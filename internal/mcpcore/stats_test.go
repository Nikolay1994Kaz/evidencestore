package mcpcore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/metrics"
)

// statsAdapter — подставная система, чьи инструменты кончаются каждый по-своему.
type statsAdapter struct {
	fakeAdapter
	c *Core
}

func (a *statsAdapter) Call(ctx context.Context, name string, args json.RawMessage) (string, error) {
	act := func(rows int, end func(st *Step) error) (string, error) {
		return "{}", a.c.Act(ctx, name, &sqlBody{SQL: string(args)}, func(st *Step) error {
			if err := st.Intent(gateway.Ref{Source: "postgres", Subject: "1"}); err != nil {
				return err
			}
			st.Changed(rows)
			return end(st)
		})
	}
	switch what := string(args); {
	case name == "query" && strings.Contains(what, "bad"):
		return a.c.Read(ctx, name, &sqlBody{SQL: what}, func() (string, int, error) { return "", 0, errors.New("syntax error") })
	case name == "query":
		return a.c.Read(ctx, name, &sqlBody{SQL: what}, func() (string, int, error) { return "rows", 40, nil })
	case strings.Contains(what, "many"):
		return act(9, func(st *Step) error { return st.Refuse(CauseRowLimit, nil, errors.New("too many rows")) })
	case strings.Contains(what, "gone"):
		return "", ErrCancelled
	case strings.Contains(what, "boom"):
		panic("boom")
	case strings.Contains(what, "commit"):
		return act(2, func(st *Step) error {
			b := st.b.Common()
			b.Outcome, b.Cause = "escaped", "escaped"
			return errors.New("the SQL ended the transaction")
		})
	case name == "execute":
		return act(3, func(st *Step) error { st.Committed(); return nil })
	}
	return "", UnknownTool(name)
}

// statsCore — ядро агента ivanov, чьи вызовы считает stats; квитанции — path.
func statsCore(path string, stats *Stats, lim Limits) (*Core, *statsAdapter) {
	a := &statsAdapter{fakeAdapter: fakeAdapter{settings: Settings{Agent: "ivanov", Limits: lim,
		Receipts: Receipts{Path: path, Head: path + ".head", Key: testKey, Gateway: "esmcp"}}}}
	a.c = New(Config{Stats: stats}, a)
	return a.c, a
}

// Info — и исход, который бывает только у этой системы, и инструмент, который
// готовит изменение, но сам ничего не меняет.
func (a *statsAdapter) Info() Info {
	i := a.fakeAdapter.Info()
	i.WriteTools, i.Ends = append(i.WriteTools, "undo_preview"), [][2]string{{"escaped", "escaped"}}
	return i
}

// callTool — вызов инструмента name с доводом what.
func callTool(c *Core, name, what string) {
	c.Handle([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + name + `","arguments":{"x":"` + what + `"}}}`))
}

func statsPage(t *testing.T, s *Stats, receipts string) string {
	t.Helper()
	var b bytes.Buffer
	if err := metrics.Write(&b, s.Metrics("pg-shop", receipts)); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// Чем кончились вызовы, какие изменения сделаны и отказаны, сколько строк
// изменено и прочитано. Чтения — в вызовах; в действиях — только отказанные, и
// при правиле с квитанциями чтений, и без него. Имени агента на странице нет, а
// выдуманное моделью имя инструмента своего ряда не заводит.
func TestStats(t *testing.T) {
	for _, lim := range []Limits{{}, {LogReads: true}} {
		path := filepath.Join(t.TempDir(), "receipts.jsonl")
		s := NewStats()
		c, _ := statsCore(path, s, lim)
		for _, x := range [][2]string{{"query", "all"}, {"query", "all"}, {"query", "bad"}, {"execute", "one"}, {"execute", "two"}, {"execute", "many"},
			{"execute", "gone"}, {"execute", "boom"}, {"drop_everything_1", ""}, {"drop_everything_2", ""}} {
			callTool(c, x[0], x[1])
		}
		page := statsPage(t, s, path)
		for _, line := range []string{
			`esmcp_up{system="pg-shop"} 1`,
			`esmcp_calls_in_flight{system="pg-shop"} 0`,
			`esmcp_calls_total{system="pg-shop",tool="query",result="ok"} 2`,
			`esmcp_calls_total{system="pg-shop",tool="query",result="error"} 1`,
			`esmcp_calls_total{system="pg-shop",tool="execute",result="ok"} 2`,
			`esmcp_calls_total{system="pg-shop",tool="execute",result="error"} 1`,
			`esmcp_calls_total{system="pg-shop",tool="execute",result="cancelled"} 1`,
			`esmcp_calls_total{system="pg-shop",tool="execute",result="failed"} 1`,
			`esmcp_calls_total{system="pg-shop",tool="unknown",result="error"} 2`,
			`esmcp_call_seconds_count{system="pg-shop",tool="execute"} 5`,
			`esmcp_actions_total{system="pg-shop",tool="execute",outcome="committed",cause=""} 2`,
			`esmcp_actions_total{system="pg-shop",tool="execute",outcome="refused",cause="row-limit"} 1`,
			`esmcp_rows_changed_total{system="pg-shop",tool="execute"} 6`,
			`esmcp_rows_read_total{system="pg-shop",tool="query"} 80`,
			`esmcp_receipts_unwritten_total{system="pg-shop"} 0`,
		} {
			if !strings.Contains(page, line+"\n") {
				t.Errorf("log_reads %v: the page has no line %q", lim.LogReads, line)
			}
		}
		if n := strings.Count(page, "esmcp_actions_total{"); n != 2 {
			t.Errorf("log_reads %v: %d rows of actions, want 2: a read is not an action", lim.LogReads, n)
		}
		for _, no := range []string{"ivanov", "drop_everything"} {
			if strings.Contains(page, no) {
				t.Errorf("the page tells %q", no)
			}
		}
		if !strings.Contains(page, `esmcp_disk_size_bytes{system="pg-shop"} `) {
			t.Error("no size of the disk")
		}
		if t.Failed() {
			t.Fatal(page)
		}
	}
}

// ⭐ Инструменты и то, чем они кончаются, видны нулями до первого вызова: иначе
// после перезапуска сервера база показателей не заметила бы второго такого же
// исхода, а «исход неизвестен» — тревога. Нулём — только то, что бывает: у
// чтения нет «зафиксировано», у инструмента без отката — «отменять нельзя».
func TestStatsStartAtZero(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	s := NewStats()
	c, a := statsCore(path, s, Limits{})
	a.extra = []string{"undo_preview", "undo_apply"}
	s.Expect(c)
	page := statsPage(t, s, path)
	row := func(name, tool, labels string) string {
		return name + `{system="pg-shop",tool="` + tool + `"` + labels + `} `
	}
	end := func(tool, outcome, cause string) string {
		return row("esmcp_actions_total", tool, `,outcome="`+outcome+`",cause="`+cause+`"`)
	}
	for tool, actions := range map[string]int{"execute": 18, "undo_apply": 19, "undo_preview": 5, "query": 4, "actions": 4} {
		for _, r := range []string{"ok", "error", "cancelled", "failed"} {
			if !strings.Contains(page, row("esmcp_calls_total", tool, `,result="`+r+`"`)+"0\n") {
				t.Errorf("no zero of the calls of %s that end as %s", tool, r)
			}
		}
		if n := strings.Count(page, `esmcp_actions_total{system="pg-shop",tool="`+tool+`"`); n != actions {
			t.Errorf("%s: %d rows of actions, want %d", tool, n, actions)
		}
	}
	for _, line := range []string{
		end("execute", "committed", ""), end("execute", "unknown", CauseUnknown), end("execute", "unknown", CauseCannotTell), end("execute", "escaped", "escaped"),
		end("execute", "refused", CauseReadOnly), end("undo_apply", "refused", CauseNoUndo), end("undo_preview", "refused", CauseReadOnly),
		end("query", "refused", CauseReadLimit), end("query", "refused", CauseNoRule), end("query", "failed", CauseRole),
		end("query", "refused", CauseStopped), end("execute", "refused", CauseStopped),
		row("esmcp_rows_changed_total", "execute", ""), row("esmcp_rows_changed_total", "undo_apply", ""),
		row("esmcp_rows_read_total", "query", ""), row("esmcp_rows_read_total", "undo_preview", ""),
	} {
		if !strings.Contains(page, line+"0\n") {
			t.Errorf("no zero %q", line)
		}
	}
	for _, no := range []string{end("query", "committed", ""), end("undo_preview", "committed", ""), end("execute", "refused", CauseNoUndo),
		row("esmcp_rows_changed_total", "query", ""), row("esmcp_rows_read_total", "execute", "")} {
		if strings.Contains(page, no) {
			t.Errorf("a row of what never is: %q", no)
		}
	}
	// Второй раз и посреди работы — ничего не сбрасывает; своих рядов сверх
	// обещанных работа не заводит.
	n := strings.Count(page, "\nesmcp_actions_total{")
	for _, x := range [][2]string{{"execute", "one"}, {"execute", "many"}, {"execute", "commit"}} {
		callTool(c, x[0], x[1])
	}
	s.Expect(c)
	page = statsPage(t, s, path)
	for _, line := range []string{end("execute", "committed", ""), end("execute", "refused", CauseRowLimit), end("execute", "escaped", "escaped")} {
		if !strings.Contains(page, line+"1\n") {
			t.Errorf("no one %q", line)
		}
	}
	if got := strings.Count(page, "\nesmcp_actions_total{"); got != n {
		t.Errorf("%d rows of actions after the work, %d before it", got, n)
	}
	if t.Failed() {
		t.Log(page)
	}
	(*Stats)(nil).Expect(c) // счёта нет — и ладно
}

// Чтение сверх предела — отказ: и среди действий, и без строк в счёте
// прочитанного.
func TestStatsOfARefusedRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	s := NewStats()
	c, _ := statsCore(path, s, Limits{LogReads: true, ReadRows: 50, Window: 3600e9})
	callTool(c, "query", "all")
	callTool(c, "query", "all") // 80 строк при пределе 50
	page := statsPage(t, s, path)
	for _, line := range []string{
		`esmcp_actions_total{system="pg-shop",tool="query",outcome="refused",cause="read-limit"} 1`,
		`esmcp_rows_read_total{system="pg-shop",tool="query"} 40`,
	} {
		if !strings.Contains(page, line+"\n") {
			t.Errorf("no line %q:\n%s", line, page)
		}
	}
}

// Квитанция исхода не легла: действие в счёт не идёт, пока его исход не
// установит следующее, а то, что квитанции нет, — видно. Без счёта ядро
// работает как прежде.
func TestStatsOfAnUnwrittenReceipt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	s := NewStats()
	b := &sqlBody{}
	a := b.Common()
	a.Tool, a.Outcome, a.Rows = "execute", "committed", 3
	s.kept(b, false)
	page := statsPage(t, s, path)
	if !strings.Contains(page, `esmcp_receipts_unwritten_total{system="pg-shop"} 1`+"\n") || strings.Contains(page, "esmcp_actions_total{") || strings.Contains(page, "esmcp_rows_changed_total{") {
		t.Errorf("an outcome without its receipt:\n%s", page)
	}
	c, _ := statsCore(path, nil, Limits{LogReads: true})
	callTool(c, "query", "all")
	callTool(c, "execute", "one")
	if n := len(bodies(t, path)); n != 3 {
		t.Errorf("without the count: %d receipts, want 3", n)
	}
}
