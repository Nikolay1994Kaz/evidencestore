package mcpcore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
)

// repeatAdapter — подставной адаптер, которому повтор опасен (Repeater):
// сомнительны неизвестный исход и тот, которого агент мог не узнать.
type repeatAdapter struct{ fateAdapter }

func (a *repeatAdapter) Doubtful(e Entry) bool { return e.Outcome == "unknown" || e.Unheard }

func repeatCore(t *testing.T, path string) (*repeatAdapter, *Core) {
	t.Helper()
	a := &repeatAdapter{fateAdapter{fakeAdapter: fakeAdapter{settings: Settings{Agent: "support-bot",
		Receipts: Receipts{Path: path, Head: path + ".head", Key: testKey, Gateway: "esmcp"}}}, fates: map[string]string{}}}
	a.core = New(Config{}, a)
	return a, a.core
}

func keyOf(sql string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"sql":%q}`, sql))
}

// act — действие sql: ask — сперва спросить, не повтор ли это (nil — не
// спрашивать), do — чем оно кончается после намерения.
func act(c *Core, ctx context.Context, sql string, do func(*Step) error) (string, error) {
	b := &sqlBody{SQL: sql}
	err := c.Act(ctx, "execute", b, func(st *Step) error {
		d, err := st.Repeated(keyOf(sql))
		if err != nil {
			return err
		}
		if d != nil {
			return st.Repeat(d, fmt.Errorf("the same as %s, %s, unheard %v", d.ActionID, d.Outcome, d.Unheard))
		}
		if err := st.Intent(); err != nil {
			return err
		}
		return do(st)
	})
	return b.ActionID, err
}

func made(st *Step) error { st.Changed(1); st.Committed(); return nil }

func lost(st *Step) error { return st.Unknown(nil, errors.New("the answer was lost")) }

// ⭐ Изменение, чей исход неизвестен, второй раз не идёт десять минут; то, о
// котором агент мог не узнать, — пока ему не сказано. Помнит это состояние
// шлюза, а не сеанс.
func TestRepeated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	_, c := repeatCore(t, path)
	ctx := t.Context()
	gone, cancel := context.WithCancel(ctx)
	unknown, _ := act(c, ctx, "a", lost)
	unheard, _ := act(c, gone, "b", func(st *Step) error { cancel(); return made(st) })
	if _, err := act(c, ctx, "c", made); err != nil {
		t.Fatal(err)
	}
	// Другой сеанс того же агента.
	_, c = repeatCore(t, path)
	for range 2 {
		if _, err := act(c, ctx, "a", made); err == nil || !errors.As(err, new(*Ended)) || err.Error() != "" && !contains(err, "the same as "+unknown+", unknown, unheard false") {
			t.Fatalf("a change with an unknown outcome again: %v", err)
		}
	}
	if _, err := act(c, ctx, "b", made); !contains(err, "the same as "+unheard+", committed, unheard true") {
		t.Fatalf("a change the agent did not hear of: %v", err)
	}
	for _, sql := range []string{"b", "c", "d"} { // сказано; узнал сам; новое
		if _, err := act(c, ctx, sql, made); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	// Отказ — в квитанции, с номером первого; тревоги он не просит.
	var refused []map[string]any
	for _, o := range outcomesIn(t, path) {
		if o["outcome"] == "refused" {
			refused = append(refused, o)
		}
	}
	if len(refused) != 3 || refused[0]["cause"] != CauseRepeated || refused[0]["repeats"] != unknown || refused[2]["repeats"] != unheard || refused[0]["alerted"] != nil {
		t.Errorf("the receipts of the refusals: %v", refused)
	}
	// Тот же ключ у другого инструмента — другое изменение; у другого агента —
	// его собственное.
	other := &sqlBody{SQL: "a"}
	if err := c.Act(ctx, "undo_apply", other, func(st *Step) error {
		if d, err := st.Repeated(keyOf("a")); d != nil || err != nil {
			t.Errorf("another tool: %v %v", d, err)
		}
		return st.NotStarted(nil)
	}); err != nil {
		t.Fatal(err)
	}
	b, bc := repeatCore(t, path)
	b.settings.Agent = "night-report"
	if _, err := act(bc, ctx, "a", made); err != nil {
		t.Errorf("another agent: %v", err)
	}
	// Срок вышел.
	c.cfg.Now = func() time.Time { return time.Now().Add(RepeatKeep + time.Second) }
	if _, err := act(c, ctx, "a", made); err != nil {
		t.Errorf("after %s: %v", RepeatKeep, err)
	}
}

// spacedKey — адаптер, чей ключ выяснения записан не так, как его пишет
// json.Marshal: с пробелами и знаком <, который он прячет.
type spacedKey struct{ repeatAdapter }

func (a *spacedKey) SettleKey(intent Entry) json.RawMessage {
	var b sqlBody
	json.Unmarshal(intent.Body, &b)
	return spaced(b.SQL)
}

func spaced(sql string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf("{ \"sql\" : %q,\n \"n\": [1, 2] }", sql))
}

// Повтор узнаётся, как бы система ни записала свой ключ: и тем же процессом
// (состояние в памяти), и другим (состояние из файла). Прежде сравнивали
// сжатое json.Compact с тем, что записал json.Marshal, — на знаках < > & они
// расходятся.
func TestRepeatedWhateverTheKeyLooksLike(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	open := func() *Core {
		a := &spacedKey{repeatAdapter{fateAdapter{fakeAdapter: fakeAdapter{settings: Settings{Agent: "support-bot",
			Receipts: Receipts{Path: path, Head: path + ".head", Key: testKey, Gateway: "esmcp"}}}, fates: map[string]string{}}}}
		a.core = New(Config{}, a)
		return a.core
	}
	c := open()
	const sql = "UPDATE t SET a = 1 WHERE b < 2 & c"
	repeated := func(c *Core, key json.RawMessage) (d *Doubt) {
		t.Helper()
		c.Act(t.Context(), "execute", &sqlBody{SQL: sql}, func(st *Step) error {
			var err error
			if d, err = st.Repeated(key); err != nil {
				t.Fatal(err)
			}
			return st.NotStarted(errors.New("only asked"))
		})
		return d
	}
	b := &sqlBody{SQL: sql}
	c.Act(t.Context(), "execute", b, func(st *Step) error {
		if err := st.Intent(); err != nil {
			return err
		}
		return lost(st)
	})
	for _, what := range []string{"the same process", "another process"} {
		if what == "another process" {
			c = open()
			c.forget() // память о состоянии — одна на процесс, а не на Core
		}
		if d := repeated(c, spaced(sql)); d == nil || d.ActionID != b.ActionID {
			t.Errorf("%s does not know the change that was just made: %+v", what, d)
		}
		if d := repeated(c, spaced("another")); d != nil {
			t.Errorf("%s takes another change for the same: %+v", what, d)
		}
	}
	c.Act(t.Context(), "execute", b, func(st *Step) error {
		if _, err := st.Repeated(json.RawMessage("{")); err == nil {
			t.Error("a key that is not JSON is taken")
		}
		return st.NotStarted(errors.New("only asked"))
	})
}

func contains(err error, text string) bool {
	var e *Ended
	return errors.As(err, &e) && e.Err != nil && e.Err.Error() == text
}

// Агент мог не узнать исхода: клиент ушёл, ответ шёл дольше, чем ждут клиенты,
// или выяснили уже после остановки. Отказ, который рассказал о первом, тоже
// может не дойти — тогда он скажет снова.
func TestUnheard(t *testing.T) {
	// Долгим ответ делает предел, а не ожидание: на занятой машине и быстрое
	// действие идёт дольше любого малого срока.
	defer func(d time.Duration) { slowAnswer = d }(slowAnswer)
	const quick, slow = time.Hour, 0
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	a, c := repeatCore(t, path)
	for _, tc := range []struct {
		sql   string
		limit time.Duration
		want  bool
	}{{"quick", quick, false}, {"slow", slow, true}} {
		slowAnswer = tc.limit
		act(c, t.Context(), tc.sql, made)
		outs := outcomesIn(t, path)
		if got := outs[len(outs)-1]["unheard"] == true; got != tc.want {
			t.Errorf("%s: unheard %v", tc.sql, got)
		}
	}
	slowAnswer = quick
	// Отказ, которого тоже не дождались.
	gone, cancel := context.WithCancel(t.Context())
	b := &sqlBody{SQL: "slow"}
	c.Act(gone, "execute", b, func(st *Step) error {
		d, _ := st.Repeated(keyOf("slow"))
		cancel()
		return st.Repeat(d, errors.New("the same"))
	})
	for i, want := range []bool{true, false} {
		if _, err := act(c, t.Context(), "slow", made); (err != nil) != want {
			t.Errorf("after a refusal nobody heard, call %d: %v", i+1, err)
		}
	}
	// Оборванное выяснено — агент об этом не знает.
	cutIntent(t, c, "a-1", "execute", alert.StepIntent)
	a.set("a-1", "committed")
	if n, err := c.Settle(t.Context()); n != 1 || err != nil {
		t.Fatalf("settled %d: %v", n, err)
	}
	if _, err := act(c, t.Context(), "UPDATE t", made); !contains(err, "the same as a-1, committed, unheard true") {
		t.Errorf("a change settled after a crash: %v", err)
	}
	// Адаптер, которому повтор не опасен (PostgreSQL, 1С), ничего этого не
	// пишет и не помнит.
	fa, fc, fpath := fateCore(t, nil)
	slowAnswer = slow
	fc.Act(t.Context(), "execute", &sqlBody{SQL: "slow"}, func(st *Step) error {
		if err := st.Intent(); err != nil {
			return err
		}
		return made(st)
	})
	if o := outcomesIn(t, fpath)[0]; o["unheard"] != nil {
		t.Errorf("the receipt of another system: %v", o)
	}
	if s, err := fc.load(); err != nil || s.Agents[fa.settings.Agent] != nil && len(s.Agents[fa.settings.Agent].Doubts) != 0 {
		t.Errorf("the state of another system: %+v %v", s, err)
	}
}

// Помнится у агента не больше maxDoubts изменений — последние, и не дольше
// RepeatKeep: состояние переписывается на каждую квитанцию.
func TestDoubtsAreFew(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	_, c := repeatCore(t, path)
	for i := range maxDoubts + 3 {
		act(c, t.Context(), fmt.Sprint("q", i), lost)
	}
	s, err := c.load()
	if err != nil {
		t.Fatal(err)
	}
	u := s.Agents["support-bot"]
	if len(u.Doubts) != maxDoubts || string(u.Doubts[0].Key) != string(keyOf("q3")) || string(u.Doubts[maxDoubts-1].Key) != string(keyOf(fmt.Sprint("q", maxDoubts+2))) {
		t.Fatalf("%d are kept: %+v", len(u.Doubts), u.Doubts)
	}
	s = s.fork("")
	s.prune(time.Now().Add(RepeatKeep + time.Second))
	if u := s.Agents["support-bot"]; u != nil && len(u.Doubts) != 0 {
		t.Errorf("after %s: %+v", RepeatKeep, u.Doubts)
	}
	// Старых нет и до следующей квитанции: срок сверяется и при вопросе.
	c.cfg.Now = func() time.Time { return time.Now().Add(RepeatKeep + time.Second) }
	if _, err := act(c, t.Context(), "q5", made); err != nil {
		t.Errorf("after %s: %v", RepeatKeep, err)
	}
}

// ⭐ Действие оборвалось у другого сеанса того же агента, а этот работает
// дальше: исход выяснит следующее же его действие, а не следующий запуск.
// Действие, на вопросе о котором адаптер паникует, и чужое — не каждый раз.
func TestAnotherSessionIsSettledByTheNextAction(t *testing.T) {
	a, c, path := fateCore(t, nil)
	call := func() {
		t.Helper()
		if _, err := a.Call(context.Background(), "execute", nil); err != nil {
			t.Fatal(err)
		}
	}
	call()
	other := New(Config{}, &fateAdapter{fakeAdapter: fakeAdapter{settings: a.settings}})
	for id, fate := range map[string]string{"a-1": "committed", "a-2": "panic", "a-3": "other"} {
		a.set(id, fate)
	}
	for _, id := range []string{"a-1", "a-2", "a-3"} {
		cutIntent(t, other, id, "execute", alert.StepIntent)
	}
	call()
	if q := a.questions(); !slices.Equal(q, []string{"a-1", "a-2", "a-3"}) {
		t.Fatalf("the next action asked about %v", q)
	}
	call()
	// Список действий о них тоже больше не спрашивает.
	if _, err := c.LatestSettled(t.Context(), 5); err != nil {
		t.Fatal(err)
	}
	if q := a.questions(); len(q) != 3 {
		t.Errorf("asked again about %v", q[3:])
	}
	cutIntent(t, other, "a-4", "execute", alert.StepIntent)
	a.set("a-4", "failed")
	call()
	if got := steps(t, path); got[len(got)-3] != "outcome a-4 failed" {
		t.Errorf("receipts: %v", got)
	}
}
