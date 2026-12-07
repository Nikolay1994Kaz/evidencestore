package mcpcore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// outcomes — тела квитанций исхода из файла path по порядку.
func outcomesIn(t *testing.T, path string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		r, err := gateway.ParseReceipt(line)
		if err != nil {
			t.Fatal(err)
		}
		if r.Step != alert.StepOutcome {
			continue
		}
		var m map[string]any
		json.Unmarshal(r.Body, &m)
		out = append(out, m)
	}
	return out
}

// Бюджет строк действия — меньшее из предела одного действия и остатка окна;
// без пределов — -1; квитанций не прочесть — ошибка, а не «без предела».
func TestStepBudget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	write := coreOn(t, path, Limits{})
	for _, rows := range []int{30, 40} {
		b := &sqlBody{}
		if err := write.Act(context.Background(), "execute", b, func(st *Step) error {
			if err := st.Intent(gateway.Ref{Source: "postgres", Subject: "1"}); err != nil {
				return err
			}
			st.Changed(rows)
			st.Committed()
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		lim  Limits
		want int
	}{
		{Limits{}, -1},
		{Limits{RowLimit: 50}, 50},
		{Limits{WindowRows: 100, Window: time.Hour}, 30},
		{Limits{RowLimit: 10, WindowRows: 100, Window: time.Hour}, 10},
		{Limits{RowLimit: 50, WindowRows: 60, Window: time.Hour}, 0},
	} {
		got := -2
		if err := coreOn(t, path, c.lim).Act(context.Background(), "execute", &sqlBody{}, func(st *Step) error {
			n, err := st.Budget()
			got = n
			return st.NotStarted(err)
		}); err != nil {
			t.Fatal(err)
		}
		if got != c.want {
			t.Errorf("%+v: the budget is %d, want %d", c.lim, got, c.want)
		}
	}
	broken := coreOn(t, t.TempDir(), Limits{WindowRows: 100, Window: time.Hour})
	err := broken.Act(context.Background(), "execute", &sqlBody{}, func(st *Step) error {
		_, err := st.Budget()
		return st.NotStarted(err)
	})
	if err == nil || !strings.Contains(err.Error(), "cannot be checked") {
		t.Fatalf("a budget over unreadable receipts: %v", err)
	}
}

// Отказ пределом и обрыв на фиксации — исход, причина и подробности для
// тревоги в квитанции; строки — те, что адаптер сказал.
func TestStepRefuseAndUnknown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	c := coreOn(t, path, Limits{RowLimit: 3})
	err := c.Act(context.Background(), "execute", &sqlBody{}, func(st *Step) error {
		if err := st.Intent(gateway.Ref{Source: "postgres", Subject: "7"}); err != nil {
			return err
		}
		st.Changed(5)
		return st.Refuse(CauseRowLimit, map[string]any{"rows": 5, "limit": 3}, errors.New("it would change 5 rows"))
	})
	var e *Ended
	if !errors.As(err, &e) || e.Outcome != "refused" || e.Cause != CauseRowLimit ||
		err.Error() != "action "+e.ActionID+" was refused and rolled back, nothing changed: it would change 5 rows" {
		t.Fatalf("%v", err)
	}
	err = c.Act(context.Background(), "execute", &sqlBody{}, func(st *Step) error {
		if err := st.Intent(gateway.Ref{Source: "postgres", Subject: "8"}); err != nil {
			return err
		}
		st.Changed(2)
		return st.Unknown(map[string]any{"xid": "8", "rows": 2}, errors.New("lost the connection during the commit"))
	})
	if !errors.As(err, &e) || e.Outcome != "unknown" || err.Error() != "action "+e.ActionID+": lost the connection during the commit" {
		t.Fatalf("%v", err)
	}
	o := outcomesIn(t, path)
	if len(o) != 2 || o[0]["outcome"] != "refused" || o[0]["cause"] != CauseRowLimit || o[0]["rows"] != 5.0 || o[0]["limit"] != 3.0 ||
		o[1]["outcome"] != "unknown" || o[1]["cause"] != CauseUnknown || o[1]["xid"] != "8" || o[1]["rows"] != 2.0 {
		t.Fatalf("outcomes %v", o)
	}
}

// Не началось — квитанции нет, ответ — ошибка адаптера как есть; а после
// намерения действие шло, и исход будет.
func TestStepNotStarted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	c := coreOn(t, path, Limits{})
	why := errors.New("nothing to apply")
	if err := c.Act(context.Background(), "undo_apply", &sqlBody{Action: gateway.Action{Undoes: "a-1"}}, func(st *Step) error {
		return st.NotStarted(why)
	}); err != why {
		t.Fatalf("%v", err)
	}
	if data, _ := os.ReadFile(path); len(data) != 0 {
		t.Fatalf("receipts of an action that did not start: %s", data)
	}
	err := c.Act(context.Background(), "undo_apply", &sqlBody{Action: gateway.Action{Undoes: "a-1"}}, func(st *Step) error {
		if err := st.Intent(gateway.Ref{Source: "postgres", Subject: "9"}); err != nil {
			return err
		}
		return st.NotStarted(why)
	})
	if err == nil {
		t.Fatal("an action that had begun answered as done")
	}
	var steps []string
	data, _ := os.ReadFile(path)
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		r, _ := gateway.ParseReceipt(line)
		steps = append(steps, r.Step)
	}
	if len(steps) != 2 || steps[0] != alert.StepUndo || steps[1] != alert.StepOutcome {
		t.Fatalf("receipts %v; want the undo's intent and its outcome", steps)
	}
}

// Ответ агенту по исходу и причине — формы execute у PostgreSQL, слово в
// слово; отказ клиента внутри, кроме незаписанной квитанции.
func TestEndedWords(t *testing.T) {
	why := errors.New("why")
	lost := errors.New("disk full")
	for _, c := range []struct {
		e    Ended
		want string
	}{
		{Ended{ActionID: "a", Stage: StageLock, Err: why}, "action a did not run: why"},
		{Ended{ActionID: "a", Stage: StageStopped, Err: why}, "action a did not run: why"},
		{Ended{ActionID: "a", Outcome: "failed", Stage: StageRan, Err: why, Lost: lost}, "action a is failed (why), but its receipt could not be written: disk full. Do not repeat it: ask a person to check it"},
		{Ended{ActionID: "a", Outcome: "committed", Stage: StageRan, Lost: lost}, "action a is committed, but its receipt could not be written: disk full. Do not repeat it: ask a person to check it"},
		{Ended{ActionID: "a", Outcome: "refused", Cause: CauseRate, Stage: StageRate, Err: why}, "action a was refused: why"},
		{Ended{ActionID: "a", Outcome: "escaped", Cause: "escaped", Stage: StageRan, Err: why}, "action a why"},
		{Ended{ActionID: "a", Outcome: "unknown", Cause: CauseUnknown, Stage: StageRan, Err: why}, "action a: why"},
		{Ended{ActionID: "a", Outcome: "refused", Cause: CauseRowLimit, Stage: StageRan, Err: why}, "action a was refused and rolled back, nothing changed: why"},
		{Ended{ActionID: "a", Outcome: "failed", Cause: CauseRole, Stage: StageRan, Err: why}, "action a did not run: why"},
		{Ended{ActionID: "a", Outcome: "failed", Cause: CauseTimeout, Stage: StageRan, Err: why}, "action a failed and was rolled back: why"},
	} {
		if got := c.e.Error(); got != c.want {
			t.Errorf("%+v: %q, want %q", c.e, got, c.want)
		}
	}
	cancelled := &Ended{ActionID: "a", Outcome: "failed", Cause: CauseCancelled, Stage: StageRan, Err: ErrCancelled}
	if !errors.Is(cancelled, ErrCancelled) {
		t.Fatal("a cancelled action does not say so")
	}
	if cancelled.Lost = lost; errors.Is(cancelled, ErrCancelled) {
		t.Fatal("a cancelled action whose receipt was lost is not answered")
	}
}

// Квитанция чтения: без замка и частоты; отказ по роли — исход failed,
// тревога людям — на первый отказ и потом не чаще раза в минуту; не
// записалась — ERROR в журнал.
func TestNoteRole(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	var logs bytes.Buffer
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	c := New(Config{Log: slog.New(slog.NewTextHandler(&logs, nil)), Now: func() time.Time { return now }},
		&fakeAdapter{settings: Settings{Agent: "support-bot", Receipts: Receipts{Path: path, Head: path + ".head", Key: testKey, Gateway: "esmcp"},
			Limits: Limits{ActionsPerMinute: 1}}})
	refused := errors.New("the role of the server is not its own")
	for i := 0; i < 3; i++ {
		b := &sqlBody{Action: gateway.Action{Cause: CauseRole}, SQL: "SELECT 1"}
		c.Note("query", b, refused)
		if b.ActionID == "" || b.Agent != "support-bot" || b.Tool != "query" || b.Outcome != "failed" || b.Error != refused.Error() || b.Alerted != (i != 1) {
			t.Fatalf("note %d: %+v", i, b.Action)
		}
		if i == 1 {
			now = now.Add(time.Minute)
		}
	}
	if o := outcomesIn(t, path); len(o) != 3 {
		t.Fatalf("%d notes in the file", len(o))
	}
	c.adapter.(*fakeAdapter).settings.Receipts.Path = t.TempDir() // каталог вместо файла
	c.Note("query", &sqlBody{SQL: "SELECT 1"}, nil)
	if !strings.Contains(logs.String(), "level=ERROR") || !strings.Contains(logs.String(), "receipt not written") {
		t.Fatalf("the server's log: %s", logs.String())
	}
}
