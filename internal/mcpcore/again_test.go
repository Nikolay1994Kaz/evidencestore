package mcpcore

// Ответ, который попросили заново (again.go). То же с настоящими адаптерами —
// договор (coretest, askedAgain).

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

func inTalk(session, after, answer string) talk {
	return talk{session: session, turn: &gateway.Turn{After: after, Answer: answer}}
}

// doing — действие в разговоре where, которое кончается end; ran — дошло ли до
// системы.
func doing(c *Core, where talk, undoes string, end func(*Step) error) (id string, ran bool, err error) {
	c.talk = where
	b, tool := &sqlBody{SQL: "UPDATE"}, "execute"
	if undoes != "" {
		b.Undoes, tool = undoes, "undo_apply"
	}
	err = c.Act(context.Background(), tool, b, func(st *Step) error {
		ran = true
		if err := st.Intent(gateway.Ref{Source: "postgres", Subject: "7"}); err != nil {
			return err
		}
		return end(st)
	})
	return b.ActionID, ran, err
}

// colleague — ядро другого человека того же сервера.
func colleague(c *Core) *Core {
	other := &fakeAdapter{settings: c.adapter.Settings()}
	other.settings.Agent = "petrova"
	return New(Config{}, other)
}

// says — в словах агенту есть text.
func says(err error, text string) bool { return err != nil && strings.Contains(err.Error(), text) }

func untouched(st *Step) error { st.Committed(); return nil }

func stopped(st *Step) error { return st.Refuse(CauseRowLimit, nil, errors.New("too many rows")) }

func broken(*Step) error { return errors.New("a syntax error") }

// ⭐ В одном месте разговора данные меняет один ответ: повторённый и ответ на
// исправленный вопрос останавливаются до системы, если прежний что-то изменил.
// Помнит это состояние шлюза: перезапуск и потеря головы памяти не отнимают.
func TestAnAnswerGivenAgainChangesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	open := func() *Core { return coreOn(t, path, Limits{RowLimit: 50}) }
	c := open()
	ids := map[string]string{}
	run := func(name string, where talk, undoes string, end func(*Step) error, by string) {
		t.Helper()
		id, ran, err := doing(c, where, undoes, end)
		ids[name] = id
		if by == "" {
			if !ran {
				t.Fatalf("%s: stopped: %v", name, err)
			}
			return
		}
		o := outcomesIn(t, path)
		last := o[len(o)-1]
		if ran || err == nil || last["outcome"] != "refused" || last["cause"] != CauseAskedAgain || last["repeats"] != ids[by] || !strings.Contains(err.Error(), ids[by]) {
			t.Fatalf("%s: ran %v: %v; the outcome %v; want it stopped because of %s (%s)", name, ran, err, last, by, ids[by])
		}
	}
	run("the first", inTalk("c1", "", "a1"), "", made, "")
	run("the same answer goes on", inTalk("c1", "", "a1"), "", made, "")
	run("the answer again", inTalk("c1", "", "a2"), "", made, "the first")
	if _, _, err := doing(c, inTalk("c1", "", "a3"), "", made); !says(err, " and 1 more") || !says(err, "nothing changed") || !says(err, "a new message") {
		t.Errorf("the words: %v", err)
	}
	run("a stopped one does not take its place", inTalk("c1", "", "a1"), "", made, "")
	run("the next question", inTalk("c1", "a1", "a4"), "", made, "")
	run("the next question again", inTalk("c1", "a1", "a5"), "", made, "the next question")
	run("a copy of the conversation", inTalk("copy", "a1", "a6"), "", made, "the next question")
	run("another conversation", inTalk("c2", "", "b1"), "", made, "")
	run("a chat that does not name the place", talk{session: "c1"}, "", made, "")
	run("not from a chat", talk{}, "", made, "")

	// Прежний ответ ничего не изменил — новому не мешает.
	for i, end := range []func(*Step) error{untouched, stopped, broken} {
		s := fmt.Sprint("n", i)
		run(s, inTalk(s, "", "x"), "", end, "")
		run(s+" again", inTalk(s, "", "y"), "", made, "")
	}
	// Исход неизвестен — могло и измениться.
	run("nobody knows", inTalk("c3", "", "d1"), "", lost, "")
	run("nobody knows, again", inTalk("c3", "", "d2"), "", made, "nobody knows")

	// Откат снимает то, что вернул: данные снова прежние. Одно из двух — нет.
	run("one", inTalk("c4", "", "e1"), "", made, "")
	run("its undo", inTalk("c4", "e1", "e2"), ids["one"], made, "")
	run("one, again", inTalk("c4", "", "e3"), "", made, "")
	run("two", inTalk("c5", "", "f1"), "", made, "")
	run("and more", inTalk("c5", "", "f1"), "", made, "")
	run("the undo of the first", inTalk("c5", "f1", "f2"), ids["two"], made, "")
	run("two, again", inTalk("c5", "", "f3"), "", made, "two")
	run("the undo again", inTalk("c5", "f1", "f4"), ids["and more"], made, "the undo of the first")

	// Разговор открыт коллеге: под чужим ответом та же кнопка, и второй раз данные не
	// меняет никто. Кто был первым, агенту не говорится.
	mine := c
	c = colleague(c)
	run("another person of the conversation", inTalk("c1", "", "a9"), "", made, "the first")
	if _, _, err := doing(c, inTalk("c1", "a1", "a9"), "", made); !says(err, "answered before, to another person of this conversation, and") || says(err, "support-bot") {
		t.Errorf("the words to another person: %v", err)
	}
	run("another person asks the next question", inTalk("c1", "a5", "a11"), "", made, "")
	c = mine
	run("and the first one asks it again", inTalk("c1", "a5", "a12"), "", made, "another person asks the next question")
	if _, _, err := doing(c, inTalk("c1", "a1", "a13"), "", made); says(err, "another person") {
		t.Errorf("the words about one's own answer: %v", err)
	}
	// Копия разговора у другого человека — его разговор: вопрос в ней — его.
	c = colleague(c)
	run("another person's copy of the conversation", inTalk("copy-2", "a1", "a14"), "", made, "")
	run("they come back to the shared one: the last of the two answers is named", inTalk("c1", "a1", "a18"), "", made, "another person's copy of the conversation")
	run("another person's chat that names no conversation", inTalk("", "a7", "a15"), "", made, "")
	c = mine
	run("no conversation is named, the same place", inTalk("", "a7", "a16"), "", made, "")
	run("no conversation is named, the place of another person's one", inTalk("", "a5", "a17"), "", made, "")

	c = open()
	run("after a restart", inTalk("c1", "", "a7"), "", made, "the first")
	if err := os.Remove(path + ".head"); err != nil {
		t.Fatal(err)
	}
	c = open()
	run("without the head of the chain", inTalk("c1", "", "a8"), "", made, "the first")
	c.cfg.Now = func() time.Time { return time.Now().Add(answersKeep + time.Minute) }
	run("a week later", inTalk("c1", "", "a10"), "", made, "")
}

// Сколько строк изменило действие без предела строк, сервер не считает: «0» у него —
// не «ничего».
func TestAnAnswerWithoutLimitsCountsAsAChange(t *testing.T) {
	c := coreOn(t, filepath.Join(t.TempDir(), "receipts.jsonl"), Limits{})
	if _, ran, err := doing(c, inTalk("c1", "", "a1"), "", untouched); !ran {
		t.Fatal(err)
	}
	if _, ran, _ := doing(c, inTalk("c1", "", "a2"), "", made); ran {
		t.Error("the answer given again has changed the data")
	}
}

// Прежний ответ оборвался посреди действия, и чем оно кончилось, система ещё не
// сказала: повторённый ответ ждёт и его. Сказала «не сделано» — уже нет.
func TestAnAnswerCutOffInTheMiddle(t *testing.T) {
	a, c, _ := fateCore(t, nil)
	cut := func(id string, where talk) {
		t.Helper()
		b := &sqlBody{SQL: "cut"}
		b.ActionID, b.Agent, b.Tool, b.Time, b.Outcome = id, "support-bot", "execute", time.Now().UTC().Format(time.RFC3339Nano), OutcomePending
		b.Session, b.Turn = where.session, where.turn
		if err := c.intent(b, "intent", nil, gateway.Ref{Source: "postgres", Subject: "9"}); err != nil {
			t.Fatal(err)
		}
	}
	cut("a-1", inTalk("c1", "", "a1"))
	if _, ran, err := doing(c, inTalk("c1", "", "a2"), "", made); ran || !says(err, "action a-1 (it was cut off in the middle, and its outcome is not known yet)") {
		t.Fatalf("ran %v: %v", ran, err)
	}
	if _, ran, err := doing(c, inTalk("c1", "a1", "a3"), "", made); !ran {
		t.Fatalf("the next question: %v", err)
	}
	// Разговор открыт коллеге: чужое действие могло и сделаться — или ещё идёт.
	if _, ran, err := doing(colleague(c), inTalk("c1", "", "a5"), "", made); ran || !says(err, "action a-1 (it is still running, or it was cut off in the middle: its outcome is not known yet)") {
		t.Fatalf("another person of the conversation: ran %v: %v", ran, err)
	}
	cut("a-0", inTalk("c0", "a1", "a6"))
	if _, ran, err := doing(colleague(c), inTalk("copy", "a1", "a7"), "", made); !ran {
		t.Fatalf("another person's copy of the conversation: %v", err)
	}
	a.set("a-0", "failed")
	a.set("a-1", "failed")
	if _, ran, err := doing(c, inTalk("c1", "", "a4"), "", made); !ran {
		t.Fatalf("the system says that nothing was made: %v", err)
	}
	// Сделано, а сколько строк — система не знает: это не «ничего».
	cut("a-2", inTalk("c2", "", "b1"))
	a.set("a-2", "uncounted")
	if _, ran, err := doing(c, inTalk("c2", "", "b2"), "", made); ran || !says(err, "action a-2 at ") {
		t.Fatalf("the system says that it was made: ran %v: %v", ran, err)
	}
}

// ⭐ Двое нажали «Попробовать снова» разом: обе проверки прошли, пока ни один ничего не
// сделал. Меняет данные тот, чьё намерение записано раньше, а второй останавливается за
// своим намерением, до изменения; что бы ни сказал о намерении адаптер, агенту — слова
// ядра.
func TestTwoPeopleAskAgainAtOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	c := coreOn(t, path, Limits{RowLimit: 50})
	ref := gateway.Ref{Source: "postgres", Subject: "8"}
	// both ведёт действие первого; второй начинает, когда первый проверку уже прошёл.
	both := func(talk string, first func(st *Step, second func(func(*Step) error) error) error) (errs [2]error, ids [2]string) {
		t.Helper()
		other := colleague(c)
		c.talk, other.talk = inTalk(talk, "", "a1"), inTalk(talk, "", "b1")
		a, b := &sqlBody{SQL: "UPDATE"}, &sqlBody{SQL: "UPDATE"}
		errs[0] = c.Act(context.Background(), "execute", a, func(st *Step) error {
			return first(st, func(fn func(*Step) error) error {
				errs[1] = other.Act(context.Background(), "execute", b, fn)
				return errs[1]
			})
		})
		return errs, [2]string{a.ActionID, b.ActionID}
	}
	changed := 0
	change := func(st *Step) error {
		if err := st.Intent(ref); err != nil {
			return fmt.Errorf("the action's receipt could not be written, so the action did not run: %w", err)
		}
		changed++
		return made(st)
	}
	stoppedBy := func(what string, err error, id, words string) {
		t.Helper()
		var last map[string]any
		for _, o := range outcomesIn(t, path) {
			if o["cause"] == CauseAskedAgain {
				last = o
			}
		}
		if !says(err, "refused and rolled back, nothing changed: this question was answered before, to another person of this conversation, and") || !says(err, words) || says(err, "receipt could not be written") ||
			changed != 1 || last["outcome"] != "refused" || last["repeats"] != id {
			t.Fatalf("%s: %d changes, %v; the outcome %v, want it stopped because of %s", what, changed, err, last, id)
		}
		changed = 0
	}

	// Второй обогнал и кончил.
	errs, ids := both("t1", func(st *Step, second func(func(*Step) error) error) error {
		if err := second(change); err != nil {
			t.Fatal(err)
		}
		return change(st)
	})
	stoppedBy("the other one is done", errs[0], ids[1], "action "+ids[1]+" at ")

	// Первый записал намерение раньше: второй уступает, хотя первый ещё не кончил.
	errs, ids = both("t2", func(st *Step, second func(func(*Step) error) error) error {
		err := second(func(b *Step) error {
			if err := st.Intent(ref); err != nil {
				t.Fatal(err)
			}
			return change(b)
		})
		if err == nil {
			t.Fatal("the second one has changed the data")
		}
		changed++
		return made(st)
	})
	if errs[0] != nil {
		t.Fatal(errs[0])
	}
	stoppedBy("the other one is still running", errs[1], ids[0], "action "+ids[0]+" (it is still running")

	// Записаны уже оба намерения, а второй проверки ещё не было ни у одного: уступает
	// только позднее, иначе не изменил бы никто.
	other := colleague(c)
	c.talk, other.talk = inTalk("t3", "", "a1"), inTalk("t3", "", "b1")
	late, early := &sqlBody{SQL: "UPDATE"}, &sqlBody{SQL: "UPDATE"}
	var first, yields error
	err := c.Act(context.Background(), "execute", late, func(st *Step) error {
		other.cfg.Now = func() time.Time {
			if raw, err := os.ReadFile(path); err != nil {
				t.Fatal(err)
			} else if id := early.ActionID; yields == nil && id != "" && strings.Contains(string(raw), id) {
				yields = st.Intent(ref)
			}
			return time.Now()
		}
		first = other.Act(context.Background(), "execute", early, change)
		return yields
	})
	if first != nil || yields == nil {
		t.Fatalf("whose intent is the earlier one goes on: %v; the later one: %v", first, yields)
	}
	stoppedBy("both have begun", err, early.ActionID, "action "+early.ActionID+" (it is still running")
}

// Помнится у человека не больше maxAnswers ответов — последние.
func TestAnswersAreFew(t *testing.T) {
	c := coreOn(t, filepath.Join(t.TempDir(), "receipts.jsonl"), Limits{RowLimit: 5})
	for i := range maxAnswers + 3 {
		if _, ran, err := doing(c, inTalk(fmt.Sprint("c", i), "", "a"), "", made); !ran || err != nil {
			t.Fatal(i, err)
		}
	}
	s, err := c.load()
	if err != nil {
		t.Fatal(err)
	}
	u := s.Agents["support-bot"]
	if len(u.Answers) != maxAnswers || u.Answers[0].Place != mark("chat", "c3") || u.Answers[maxAnswers-1].Place != mark("chat", fmt.Sprint("c", maxAnswers+2)) {
		t.Fatalf("%d are kept: %+v", len(u.Answers), u.Answers)
	}
	s.prune(time.Now().Add(answersKeep + time.Minute))
	if u := s.Agents["support-bot"]; u != nil {
		t.Errorf("after %s: %+v", answersKeep, u)
	}
}

// Не прочесть, что было, — не пускать: второе такое же изменение никто бы не заметил.
func TestAnAnswerAgainOverAnUnreadableState(t *testing.T) {
	c := coreOn(t, t.TempDir(), Limits{})
	if _, ran, err := doing(c, inTalk("c1", "", "a1"), "", made); ran || !says(err, "it cannot be checked whether an earlier answer") {
		t.Fatalf("ran %v: %v", ran, err)
	}
}

// Где вызов в разговоре, говорят три заголовка; без места вопроса или без номера
// ответа хода нет, а номер разговора в квитанцию идёт.
func TestTalkOf(t *testing.T) {
	const parent = "96f0b2a4-0c6e-4a51-9a42-1b1d3c2f7a10"
	long := strings.Repeat("a", maxMessageID+1)
	for name, x := range map[string]struct {
		chat, answer string
		after        []string // nil — заголовка нет
		want         string
	}{
		"the first question":             {"c1", "a1", []string{""}, "c1|→a1"},
		"a later question":               {"c1", "a1", []string{parent}, "c1|" + parent + "→a1"},
		"no place":                       {"c1", "a1", nil, "c1|"},
		"no number of the answer":        {"c1", "", []string{""}, "c1|"},
		"no conversation":                {"", "a1", []string{""}, "|"},
		"no conversation, but a place":   {"", "a1", []string{parent}, "|" + parent + "→a1"},
		"a temporary conversation":       {"temporary:Zk_9-x:" + parent, "a1", []string{""}, "temporary:Zk_9-x:" + parent + "|→a1"},
		"a channel":                      {"channel:" + parent, "a1", []string{""}, "channel:" + parent + "|"},
		"a channel that names a place":   {"channel:" + parent, "a1", []string{parent}, "channel:" + parent + "|"},
		"two places":                     {"c1", "a1", []string{parent, "x"}, "c1|"},
		"a place that is not a number":   {"c1", "a1", []string{"a b"}, "c1|"},
		"a long conversation":            {long, "a1", []string{parent}, "|" + parent + "→a1"},
		"a long place":                   {"c1", "a1", []string{long}, "c1|"},
		"another alphabet":               {"разговор", "a1", []string{parent}, "|" + parent + "→a1"},
		"a template the chat left as is": {"c1", "a1", []string{"{{USER_MESSAGE_PARENT_ID}}"}, "c1|"},
	} {
		h := http.Header{}
		h.Set(headerChat, x.chat)
		h.Set(headerAnswer, x.answer)
		for _, v := range x.after {
			h.Add(headerAfter, v)
		}
		got := talkOf(h)
		s := got.session + "|"
		if got.turn != nil {
			s += got.turn.After + "→" + got.turn.Answer
		}
		if s != x.want {
			t.Errorf("%s: %q, want %q", name, s, x.want)
		}
	}
}
