package mcpcore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
	"github.com/Nikolay1994Kaz/evidencestore/internal/approval/approvaltest"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

const deskURL = "https://approve.example.com/"

// bench — агент dev ivanov'а, которому без человека можно 50 строк, и служба
// одобрений.
type bench struct {
	t     *testing.T
	desk  *approvaltest.Desk
	core  *Core
	path  string
	now   time.Time
	lim   Limits
	owner string
	// lose — фиксация обрывается (исход unknown); fail — система отвергает.
	lose, fail bool
	readOnly   bool                      // правило агента даёт только читать
	mu         sync.Mutex                // ran, whoRan, asked и решения — когда вызовы идут из другого потока (await_test.go)
	ran        int                       // сколько раз действие дошло до системы
	whoRan     map[string]int            // «агент: SQL» → сколько раз (waitAdapter)
	asked      map[string]gateway.Action // остановленные до решения, по номеру
}

func newBench(t *testing.T) *bench {
	t.Helper()
	b := &bench{t: t, desk: approvaltest.New(t), path: filepath.Join(t.TempDir(), "receipts.jsonl"), now: time.Now().UTC().Truncate(time.Millisecond),
		lim: Limits{RowLimit: 1000, WindowRows: 100000, Window: time.Hour, Approve: true, ApproveOver: 50}, owner: "ivanov", asked: map[string]gateway.Action{}}
	b.core = b.session("dev")
	return b
}

// session — ещё одно ядро агента agent над теми же квитанциями.
func (b *bench) session(agent string) *Core {
	a := &benchAdapter{b: b, agent: agent}
	return New(Config{Now: func() time.Time { return b.now }, Rules: func() Grant {
		return Grant{Version: "v1", Rule: 1, Write: true, Undo: true, Limits: b.lim, Owner: b.owner}
	}, Approvals: b.approvals()}, a)
}

// approvals — чьим решениям верит сервер: службе b.desk, и остановке агентов — тоже её.
func (b *bench) approvals() *Approvals {
	src := b.desk.Source()
	return &Approvals{Source: src, Stops: src.Stops(), URL: deskURL}
}

type benchAdapter struct {
	fakeAdapter
	b     *bench
	agent string
}

func (a *benchAdapter) Settings() Settings {
	return Settings{Agent: a.agent, Receipts: Receipts{Path: a.b.path, Head: a.b.path + ".head", Key: testKey, Gateway: "esmcp"}, Limits: a.b.lim}
}

// run — действие: sql меняет rows строк; by — номер одобрения.
func (b *bench) run(sql, by string, rows int) (*sqlBody, error) {
	return b.runOn(b.core, sql, by, rows)
}

func (b *bench) runOn(c *Core, sql, by string, rows int) (*sqlBody, error) {
	body := &sqlBody{SQL: sql}
	defer func() {
		if body.Ask != nil {
			b.asked[body.ActionID] = body.Action
		}
	}()
	err := c.Act(context.Background(), "execute", body, func(st *Step) error {
		if err := st.UseApproval(by); err != nil {
			return err
		}
		b.ran++
		if err := st.Intent(gateway.Ref{Source: "postgres", Subject: "7"}); err != nil {
			return err
		}
		if b.fail {
			return errors.New("ERROR: deadlock detected")
		}
		st.Changed(rows)
		if st.Over(rows) {
			return st.Ask(rows, false)
		}
		if b.lose {
			return st.Unknown(map[string]any{"rows": rows}, errors.New("lost the connection during COMMIT"))
		}
		st.Committed()
		return nil
	})
	return body, err
}

// asks — действие, остановленное до решения человека: его номер.
func (b *bench) asks(sql string, rows int) string {
	b.t.Helper()
	body, err := b.run(sql, "", rows)
	if err == nil || body.Outcome != "refused" || body.Cause != CauseNeedsApproval || body.Ask == nil {
		b.t.Fatalf("%q, %d rows: %+v, %v; want needs-approval", sql, rows, body.Action, err)
	}
	return body.ActionID
}

// decide — решение человека by о действии id: о том, что оно просило, с
// правкой change.
func (b *bench) decide(id, by string, allow bool, change func(*approval.Decision)) {
	b.t.Helper()
	e := b.asked[id]
	if e.Ask == nil {
		b.t.Fatalf("no request %s: %+v", id, e)
	}
	d := approval.Decision{Server: "esmcp", Agent: e.Agent, Owner: e.Owner, Tool: e.Tool, Sum: e.Ask.Sum, Rows: e.Ask.Rows, More: e.Ask.More, By: by}
	if change != nil {
		change(&d)
	}
	b.desk.Decide(b.t, id, d, allow, b.now)
}

// refused — действие не пошло: причина cause, до системы не дошло, в ответе —
// words.
func (b *bench) refused(sql, by string, rows int, cause string, words ...string) *sqlBody {
	b.t.Helper()
	before := b.ran
	body, err := b.run(sql, by, rows)
	if err == nil || body.Outcome != "refused" || body.Cause != cause {
		b.t.Errorf("approval %q: %s %s, %v; want refused, %s", by, body.Outcome, body.Cause, err, cause)
		return body
	}
	if cause != CauseNeedsApproval && b.ran != before {
		b.t.Errorf("approval %q (%s): the action reached the system", by, cause)
	}
	for _, w := range words {
		if !strings.Contains(err.Error(), w) {
			b.t.Errorf("approval %q (%s): no %q in: %v", by, cause, w, err)
		}
	}
	return body
}

// envelopes — квитанции файла по порядку, с конвертом.
func (b *bench) envelopes() []gateway.Receipt {
	b.t.Helper()
	data, err := os.ReadFile(b.path)
	if err != nil {
		b.t.Fatal(err)
	}
	var out []gateway.Receipt
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		r, err := gateway.ParseReceipt(line)
		if err != nil {
			b.t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

// ⭐ Весь путь (п. 127): действие больше предела остановлено и ждёт человека;
// разрешено — повтор с номером идёт, решение человека — в намерении, кто
// разрешил — в квитанции; второй раз то же одобрение не годится.
func TestApproval(t *testing.T) {
	b := newBench(t)
	const sql = "UPDATE orders SET status = 'closed' WHERE created < '2026-01-01'"
	body, err := b.run(sql, "", 120)
	x := body.ActionID
	if err == nil || body.Outcome != "refused" || body.Cause != CauseNeedsApproval {
		t.Fatalf("120 rows: %+v, %v", body.Action, err)
	}
	for _, w := range []string{"action " + x + " was refused and rolled back, nothing changed", "would change 120 rows", "more than 50 needs a person's approval",
		"action " + x + " waits for a decision at " + deskURL + "#" + x + " and stop", `"approval": "` + x + `"`, "exactly the same arguments", "15 minutes", "do not split"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("no %q in the answer: %v", w, err)
		}
	}
	o := outcomesIn(t, b.path)[0]
	ask, _ := o["ask"].(map[string]any)
	sum, _ := approval.Sum(json.RawMessage(`{"tool":"execute","sql":"` + sql + `"}`))
	if ask["sum"] != sum || ask["rows"] != 120.0 || ask["over"] != 50.0 || ask["more"] != nil || ask["same"] != nil ||
		o["rows"] != 120.0 || o["approve_over"] != 50.0 || o["url"] != deskURL+"#"+x || o["approved"] != nil {
		t.Fatalf("the receipt of the request: %v", o)
	}
	b.refused(sql, x, 120, CauseNotApproved, "nobody has decided on action "+x+" yet", "Do not retry it in a loop")

	b.now = b.now.Add(2 * time.Hour)
	b.decide(x, "petrova", true, nil)
	b.now = b.now.Add(14 * time.Minute)
	done, err := b.run(sql, x, 120)
	if err != nil || done.Outcome != "committed" || done.Rows != 120 || done.Approved == nil || *done.Approved != (gateway.Approved{ID: x, By: "petrova"}) {
		t.Fatalf("the approved action: %+v, %v", done.Action, err)
	}
	all := b.envelopes()
	intent, outcome := all[len(all)-2], all[len(all)-1]
	if intent.Step != alert.StepIntent || intent.Approval == nil || intent.Approval.Format != approval.Format || outcome.Approval != nil {
		t.Fatalf("the approval in the envelopes: %+v, %+v", intent.Approval, outcome.Approval)
	}
	// В конверте — решение целиком: его проверит любой с ключом esapprove.
	src := b.desk.Source()
	if d, id, ok := src.Parse([]byte(intent.Approval.Credential)); !ok || id != x || d.By != "petrova" || !d.Allow || d.Sum != sum {
		t.Fatalf("the credential is not the decision: %+v, %s, %v", d, id, ok)
	}
	for _, r := range []gateway.Receipt{intent, outcome} {
		var a gateway.Action
		json.Unmarshal(r.Body, &a)
		if a.Approved == nil || a.Approved.ID != x || a.Approved.By != "petrova" {
			t.Errorf("%s: approved %+v", r.Step, a.Approved)
		}
	}
	b.refused(sql, x, 120, CauseNotApproved, "is spent", "action "+done.ActionID+" ran with it")
	// Маленькое действие человека не ждёт — и намерение его без одобрения.
	if small, err := b.run("UPDATE orders SET note = '' WHERE id = 1", "", 50); err != nil || small.Approved != nil || small.Ask != nil {
		t.Fatalf("50 rows: %+v, %v", small.Action, err)
	}
	if all = b.envelopes(); all[len(all)-2].Approval != nil {
		t.Error("an approval in the intent of an action that went without one")
	}
}

// ⭐ Одобрение, которое сюда не годится: до системы действие не доходит.
func TestApprovalThatDoesNotFit(t *testing.T) {
	const sql, other = "UPDATE orders SET status = 'closed'", "DELETE FROM orders"
	b := newBench(t)
	b.refused(sql, "yes, she said so", 120, CauseNotApproved, "not the number of an action")
	if o := outcomesIn(t, b.path); o[0]["approval"] != nil || strings.Contains(fmt.Sprint(o[0]), "she said so") {
		t.Errorf("the agent's words instead of a number are in the receipt: %v", o[0])
	}
	b.refused(sql, gateway.NewActionID(b.now), 120, CauseNotApproved, "no change of this agent waits for a decision")

	for _, c := range []struct {
		name   string
		by     string
		allow  bool
		change func(*approval.Decision)
		pass   time.Duration
		cause  string
		words  string
	}{
		{"another change under the number", "petrova", true, func(d *approval.Decision) { d.Sum = strings.Repeat("0", 64) }, 0, CauseNotApproved, "nobody has decided"},
		{"another server", "petrova", true, func(d *approval.Decision) { d.Server = "esmcp-crm" }, 0, CauseNotApproved, "nobody has decided"},
		{"another agent", "petrova", true, func(d *approval.Decision) { d.Agent = "nightly" }, 0, CauseNotApproved, "nobody has decided"},
		{"another number of rows", "petrova", true, func(d *approval.Decision) { d.Rows = 1000 }, 0, CauseNotApproved, "nobody has decided"},
		{"no upper number of rows", "petrova", true, func(d *approval.Decision) { d.More = true }, 0, CauseNotApproved, "nobody has decided"},
		{"nobody's", "", true, nil, 0, CauseNotApproved, "nobody has decided"},
		{"16 minutes ago", "petrova", true, nil, 16 * time.Minute, CauseNotApproved, "more than 15 minutes ago"},
		{"from the future", "petrova", true, nil, -2 * time.Minute, CauseNotApproved, "the clocks of the two services differ"},
		{"by the agent itself", "dev", true, nil, 0, CauseNotApproved, "another person must decide"},
		{"by the agent's own person", "ivanov", true, nil, 0, CauseNotApproved, "another person must decide"},
		{"by the agent's own person, typed with a capital", "Ivanov", true, nil, 0, CauseNotApproved, "another person must decide"},
		{"denied", "petrova", false, func(d *approval.Decision) { d.Comment = "сначала сделайте копию." }, 0, CauseDenied, "petrova denied action"},
		{"denied by their own person", "ivanov", false, nil, 0, CauseDenied, "ivanov denied action"},
		{"denied yesterday", "petrova", false, nil, 20 * time.Hour, CauseDenied, "petrova denied action"},
	} {
		b := newBench(t)
		x := b.asks(sql, 120)
		b.decide(x, c.by, c.allow, c.change)
		b.now = b.now.Add(c.pass)
		body := b.refused(sql, x, 120, c.cause, c.words)
		if t.Failed() {
			t.Fatalf("%s", c.name)
		}
		o := outcomesIn(t, b.path)
		if last := o[len(o)-1]; last["approval"] != x || last["approved"] != nil || body.Approved != nil {
			t.Errorf("%s: the receipt %v", c.name, last)
		}
		if who := map[bool]string{true: c.by}[c.cause == CauseDenied]; body.By != who {
			t.Errorf("%s: who it was: %q", c.name, body.By)
		}
		if c.name == "denied" && !strings.Contains(fmt.Sprint(o[len(o)-1]["error"]), ": сначала сделайте копию. Do not try") {
			t.Errorf("the person's words do not reach the agent: %v", o[len(o)-1]["error"])
		}
	}

	// Годное одобрение — только того же действия того же агента.
	x := b.asks(sql, 120)
	b.decide(x, "petrova", true, nil)
	b.refused(other, x, 120, CauseNotApproved, "asked for another change")
	if body, err := b.runOn(b.session("nightly"), sql, x, 120); err == nil || body.Cause != CauseNotApproved || !strings.Contains(err.Error(), "no change of this agent") {
		t.Errorf("another agent with the approval: %+v, %v", body.Action, err)
	}
	if _, err := b.run(sql, x, 120); err != nil {
		t.Errorf("the refusals spent the approval: %v", err)
	}
}

// Отозванное разрешение не годится: решает последнее слово человека.
func TestApprovalWithdrawn(t *testing.T) {
	b := newBench(t)
	x := b.asks("DELETE FROM a", 60)
	b.decide(x, "petrova", true, nil)
	b.decide(x, "sidorova", false, nil)
	b.refused("DELETE FROM a", x, 60, CauseDenied, "sidorova denied")
}

// ⭐ Строк стало больше, чем человек видел, — спросить снова, а прежнее
// одобрение цело: строк снова столько же — действие идёт. Меньше — идёт.
func TestApprovalForMoreRowsThanSeen(t *testing.T) {
	b := newBench(t)
	const sql = "UPDATE orders SET status = 'closed'"
	x := b.asks(sql, 120)
	b.decide(x, "petrova", true, nil)
	body := b.refused(sql, x, 121, CauseNeedsApproval, "it would now change 121 rows, and petrova allowed 120", "action ")
	if body.Ask == nil || body.Ask.Rows != 121 || body.Ask.Same != "" || body.Approved == nil {
		t.Fatalf("the new request: %+v", body.Action)
	}
	if done, err := b.run(sql, x, 110); err != nil || done.Approved == nil {
		t.Fatalf("fewer rows than the person saw: %+v, %v", done.Action, err)
	}
	// Одобрение меньше, чем правило и так даёт, ничего не отнимает.
	b.lim.ApproveOver = 10
	y := b.asks("DELETE FROM b", 11)
	b.decide(y, "petrova", true, nil)
	b.lim.ApproveOver = 50
	if _, err := b.run("DELETE FROM b", y, 40); err != nil {
		t.Errorf("40 rows of the 50 the rule gives without a person: %v", err)
	}
}

// Одобрение тратит действие, которое прошло или могло пройти; откаченное —
// нет: агент повторяет, пока решение годно.
func TestApprovalIsSpentByWhatChanged(t *testing.T) {
	b := newBench(t)
	const sql = "UPDATE orders SET status = 'closed'"
	x := b.asks(sql, 120)
	b.decide(x, "petrova", true, nil)
	b.fail = true
	if body, err := b.run(sql, x, 120); err == nil || body.Outcome != "failed" || body.Approved == nil {
		t.Fatalf("a deadlock: %+v, %v", body.Action, err)
	}
	b.fail, b.lose = false, true
	lost, err := b.run(sql, x, 120)
	if err == nil || lost.Outcome != "unknown" {
		t.Fatalf("a lost commit after a rolled back one: %+v, %v", lost.Action, err)
	}
	b.lose = false
	b.refused(sql, x, 120, CauseNotApproved, "is spent", lost.ActionID)

	// Исход системы, которого ядро не знает (escaped), мог что-то изменить.
	var u usage
	u.Asks = []ask{{ID: "x"}}
	u.asked(gateway.Action{ActionID: "y", Outcome: "escaped", Approved: &gateway.Approved{ID: "x"}}, b.now)
	if u.Asks[0].Used != "y" {
		t.Error("an action that left the server's transaction did not spend its approval")
	}
}

// ⭐ Сервер остановился посреди одобренного действия: исхода нет — то же
// одобрение второму действию не годится; система сказала «зафиксировано» —
// потрачено, «не было» — цело.
func TestApprovalOfACutOffAction(t *testing.T) {
	for _, fate := range []string{"", "committed", "failed"} {
		b := newBench(t)
		const sql = "UPDATE t SET x = 1"
		x := b.asks(sql, 120)
		b.decide(x, "petrova", true, nil)
		// Адаптер, который знает исходы (Settler); запуск — новое ядро над ним.
		f := &fateAdapter{fakeAdapter: fakeAdapter{settings: (&benchAdapter{b: b, agent: "dev"}).Settings()}, fates: map[string]string{}}
		start := func() *Core {
			return New(Config{Now: func() time.Time { return b.now }, Approvals: &Approvals{Source: b.desk.Source()}}, f)
		}
		body := &sqlBody{SQL: sql}
		func() {
			defer func() { recover() }()
			start().Act(context.Background(), "execute", body, func(st *Step) error {
				if err := st.UseApproval(x); err != nil {
					t.Fatal(err)
				}
				if err := st.Intent(); err != nil {
					t.Fatal(err)
				}
				panic("the server stops in the middle of the action")
			})
		}()
		if fate != "" {
			f.fates[body.ActionID] = fate
		}
		f.core = start()
		again, err := b.runOn(f.core, sql, x, 120)
		switch fate {
		case "":
			if err == nil || again.Cause != CauseNotApproved || !strings.Contains(err.Error(), "action "+body.ActionID+" already went with the approval") {
				t.Errorf("the outcome is not known: %+v, %v", again.Action, err)
			}
		case "committed":
			if err == nil || again.Cause != CauseNotApproved || !strings.Contains(err.Error(), "is spent: action "+body.ActionID) {
				t.Errorf("committed: %+v, %v", again.Action, err)
			}
			// Выясненный исход говорит, по чьему одобрению действие шло.
			for _, o := range outcomesIn(t, b.path) {
				if o["action_id"] == body.ActionID && fmt.Sprint(o["approved"]) != fmt.Sprint(map[string]any{"id": x, "by": "petrova"}) {
					t.Errorf("the settled outcome: %v", o)
				}
			}
		case "failed":
			if err != nil {
				t.Errorf("it did not run, and the approval is gone: %v", err)
			}
		}
	}
}

// Одно и то же дважды человека не спрашивают: агент в цикле заводит один
// запрос. Отказано, решение прошло, строк больше — запрос новый; разрешено —
// агенту сказан номер, с которым повторить.
func TestApprovalIsAskedOnce(t *testing.T) {
	b := newBench(t)
	const sql = "UPDATE orders SET status = 'closed'"
	x := b.asks(sql, 120)
	for i := 0; i < 3; i++ {
		body := b.refused(sql, "", 120-i, CauseNeedsApproval, "already waits for a decision at "+deskURL+"#"+x+" as action "+x, `"approval": "`+x+`"`)
		if body.Ask == nil || body.Ask.Same != x {
			t.Fatalf("the repeated request: %+v", body.Ask)
		}
	}
	if body := b.refused("DELETE FROM orders", "", 120, CauseNeedsApproval); body.Ask.Same != "" {
		t.Fatalf("another change goes under the request %s", body.Ask.Same)
	}
	b.decide(x, "petrova", true, nil)
	if body := b.refused(sql, "", 120, CauseNeedsApproval, "petrova has allowed it as action "+x, `"approval": "`+x+`"`); body.Ask.Same != x {
		t.Fatalf("the allowed one: %+v", body.Ask)
	}
	y := b.asks(sql, 121)
	if y == x {
		t.Fatal("more rows, and the request is the same")
	}
	b.decide(y, "petrova", false, nil)
	b.now = b.now.Add(16 * time.Minute) // разрешение x тоже прошло
	z := b.asks(sql, 121)
	if body := b.refused(sql, "", 121, CauseNeedsApproval); body.Ask.Same != z {
		t.Fatalf("after a denial and an old approval: %+v, want the new request %s", body.Ask, z)
	}
	// Потраченное — не ждёт.
	b.decide(z, "petrova", true, nil)
	if _, err := b.run(sql, z, 121); err != nil {
		t.Fatal(err)
	}
	if body := b.refused(sql, "", 121, CauseNeedsApproval); body.Ask.Same != "" {
		t.Fatalf("a spent request counts as waiting: %+v", body.Ask)
	}
}

// Правило без approve_over: одобрений нет, номер не нужен и не сверяется.
// approve_over 0 — человек решает о каждом изменении.
func TestApprovalByTheRule(t *testing.T) {
	b := newBench(t)
	x := b.asks("DELETE FROM a", 60)
	b.lim.Approve = false
	if body, err := b.run("DELETE FROM a", x, 60); err != nil || body.Approved != nil {
		t.Fatalf("the rule no longer asks: %+v, %v", body.Action, err)
	}
	b.lim.Approve, b.lim.ApproveOver = true, 0
	y := b.asks("DELETE FROM b", 1)
	if o := outcomesIn(t, b.path); !strings.Contains(fmt.Sprint(o[len(o)-1]["error"]), "every change needs a person's approval") {
		t.Errorf("approve_over 0: %v", o[len(o)-1]["error"])
	}
	b.decide(y, "petrova", true, nil)
	if _, err := b.run("DELETE FROM b", y, 1); err != nil {
		t.Error(err)
	}
	if body, err := b.run("DELETE FROM c", "", 0); err != nil {
		t.Errorf("a change of no rows: %+v, %v", body.Action, err)
	}
}

// Запрос забывается через сутки и ещё срок решения; у агента их не больше
// maxAsks, считая решённые, — забываются старшие. Одобрение забытого не
// годится.
func TestApprovalRequestsAreForgotten(t *testing.T) {
	b := newBench(t)
	b.lim.ActionsPerMinute = 0
	first := b.asks("DELETE FROM a", 60)
	b.now = b.now.Add(approval.Wait + approval.Valid - time.Minute)
	b.decide(first, "petrova", true, nil)
	second := b.asks("DELETE FROM b", 60)
	b.refused("DELETE FROM b", first, 60, CauseNotApproved, "asked for another change") // ещё помнится
	b.now = b.now.Add(2 * time.Minute)
	if _, err := b.run("UPDATE c SET x = 1", "", 1); err != nil {
		t.Fatal(err)
	}
	b.refused("DELETE FROM a", first, 60, CauseNotApproved, "no change of this agent waits")

	for i := range maxAsks {
		b.decide(b.asks(fmt.Sprintf("DELETE FROM t%d", i), 60), "petrova", false, nil)
	}
	b.decide(second, "petrova", true, nil)
	b.refused("DELETE FROM b", second, 60, CauseNotApproved, "no change of this agent waits")
	s, err := b.core.load()
	if err != nil || len(s.Agents["dev"].Asks) != maxAsks {
		t.Fatalf("%d requests in the state (%v), want %d", len(s.Agents["dev"].Asks), err, maxAsks)
	}
	// Агент, у которого остались только запросы, из состояния не уходит.
	s = s.fork("")
	s.prune(b.now.Add(2 * time.Hour))
	if u := s.Agents["dev"]; u == nil || len(u.Asks) != maxAsks || len(u.Spent) != 0 {
		t.Errorf("two hours later: %+v", u)
	}
	s.prune(b.now.Add(25 * time.Hour))
	if s.Agents["dev"] != nil {
		t.Error("the agent with no fresh requests is still in the state")
	}
}

// ⭐ Людей разом ждут не больше maxWaiting запросов агента: следующий не
// заводится, и звать людей не о чем. Место освобождает решение — любое — и
// сутки без него.
func TestApprovalRequestsWaiting(t *testing.T) {
	b := newBench(t)
	b.lim.ActionsPerMinute = 0
	var ids []string
	for i := range maxWaiting {
		ids = append(ids, b.asks(fmt.Sprintf("DELETE FROM t%d", i), 60))
	}
	full := func(sql string) {
		t.Helper()
		if body := b.refused(sql, "", 60, CauseNeedsApproval, "would change 60 rows", "32 changes of this agent already wait for people's decisions"); body.Ask != nil {
			t.Fatalf("%s is a request over the bound: %+v", sql, body.Ask)
		}
	}
	full("DELETE FROM more")
	if body := b.refused("DELETE FROM t0", "", 60, CauseNeedsApproval, "already waits for a decision"); body.Ask == nil || body.Ask.Same != ids[0] {
		t.Fatalf("what already waits: %+v", body.Ask)
	}
	b.decide(ids[5], "petrova", false, nil)
	b.asks("DELETE FROM more", 60)
	full("DELETE FROM yet_more")
	b.decide(ids[6], "petrova", true, nil)
	full("DELETE FROM yet_more") // разрешённое, но не сделанное, — ещё ждёт
	if _, err := b.run("DELETE FROM t6", ids[6], 60); err != nil {
		t.Fatal(err)
	}
	b.asks("DELETE FROM yet_more", 60)
	full("DELETE FROM the_last")
	b.decide(ids[7], "petrova", true, nil)
	b.now = b.now.Add(approval.Valid + time.Second) // разрешили, агент не вернулся: людям о нём решать нечего
	b.asks("DELETE FROM the_next", 60)
	full("DELETE FROM the_last")
	b.now = b.now.Add(approval.Wait - approval.Valid + time.Minute) // сутки с первых запросов, а в состоянии они ещё есть (askKeep)
	b.asks("DELETE FROM the_last", 60)
}

// Сделанное по одобрениям не вытесняет запрос, который ещё ждёт: агент, у
// которого каждое изменение с одобрением, делает их за день сколько угодно.
func TestApprovalSpentGoesFirst(t *testing.T) {
	b := newBench(t)
	b.lim.ActionsPerMinute = 0
	first := b.asks("DELETE FROM a", 60)
	for i := range maxAsks + 3 {
		sql := fmt.Sprintf("DELETE FROM t%d", i)
		id := b.asks(sql, 60)
		b.decide(id, "petrova", true, nil)
		if _, err := b.run(sql, id, 60); err != nil {
			t.Fatal(err)
		}
	}
	if s, err := b.core.load(); err != nil || len(s.Agents["dev"].Asks) != maxAsks {
		t.Fatalf("%d requests in the state (%v), want %d", len(s.Agents["dev"].Asks), err, maxAsks)
	}
	b.decide(first, "petrova", true, nil)
	if _, err := b.run("DELETE FROM a", first, 60); err != nil {
		t.Fatalf("the request that waited all the while: %v", err)
	}
}

// ⭐ Два сеанса агента с одним одобрением разом: проходит одно действие.
func TestApprovalForOneOfTwoSessions(t *testing.T) {
	b := newBench(t)
	const sql = "UPDATE orders SET status = 'closed'"
	x := b.asks(sql, 120)
	b.decide(x, "petrova", true, nil)
	const n = 8
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := range n {
		c := b.session("dev")
		wg.Add(1)
		go func() {
			defer wg.Done()
			body := &sqlBody{SQL: sql}
			errs[i] = c.Act(context.Background(), "execute", body, func(st *Step) error {
				if err := st.UseApproval(x); err != nil {
					return err
				}
				if err := st.Intent(); err != nil {
					return err
				}
				if st.Over(120) {
					return st.Ask(120, false)
				}
				st.Changed(120)
				st.Committed()
				return nil
			})
		}()
	}
	wg.Wait()
	went := 0
	for _, err := range errs {
		if err == nil {
			went++
		} else if !strings.Contains(err.Error(), "is spent") {
			t.Errorf("%v", err)
		}
	}
	if went != 1 {
		t.Fatalf("%d actions went by one approval", went)
	}
}

// Состояние шлюза пропало и собрано заново по файлу квитанций: потраченное
// одобрение потрачено, ждущее — ждёт.
func TestApprovalAfterTheStateIsLost(t *testing.T) {
	b := newBench(t)
	x, y := b.asks("DELETE FROM a", 60), b.asks("DELETE FROM b", 60)
	b.decide(x, "petrova", true, nil)
	b.decide(y, "petrova", true, nil)
	if _, err := b.run("DELETE FROM a", x, 60); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(b.path + ".head"); err != nil {
		t.Fatal(err)
	}
	b.core = b.session("dev")
	b.refused("DELETE FROM a", x, 60, CauseNotApproved, "is spent")
	if _, err := b.run("DELETE FROM b", y, 60); err != nil {
		t.Error(err)
	}
}

// ⭐ Сервер поднят из копии (п. 149): одобрение, по которому прежний сервер мог
// выполнить действие уже после неё, второй раз не годится — ни выданное раньше,
// ни выданное на новом сервере о прежнем запросе. Агент просит заново, и новое
// годно. Расход окна, действие без исхода и чужие записи — на месте.
func TestApprovalAfterARestore(t *testing.T) {
	b := newBench(t)
	x, y := b.asks("DELETE FROM a", 60), b.asks("DELETE FROM b", 60)
	b.decide(x, "petrova", true, nil)
	if _, err := b.run("UPDATE c SET d = 1", "", 7); err != nil {
		t.Fatal(err)
	}
	if _, err := b.runOn(b.session("kim"), "UPDATE c SET d = 2", "", 9); err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() { recover() }()
		b.core.Act(context.Background(), "execute", &sqlBody{SQL: "UPDATE e SET f = 1"}, func(st *Step) error {
			if err := st.Intent(); err != nil {
				t.Fatal(err)
			}
			panic("the server stops in the middle of the action")
		})
	}()
	before, err := b.core.load()
	if err != nil || len(before.Open) != 1 || len(before.Agents["dev"].Asks) != 2 {
		t.Fatalf("before the copy: %+v, %v", before, err)
	}

	own := b.core.chain()
	if _, done, err := (&gateway.Chain{Path: own.Path, Head: own.Head, Key: own.Key, Name: own.Name}).Restart(b.now); err != nil || done {
		t.Fatalf("restart: %v, %v", done, err)
	}
	b.core = b.session("dev")
	after, err := b.core.load()
	if err != nil {
		t.Fatal(err)
	}
	if n := len(after.Agents["dev"].Asks); n != 0 {
		t.Errorf("%d requests are still open to a decision", n)
	}
	for name := range before.Agents {
		was, now := before.Agents[name].fork(), after.Agents[name].fork()
		was.Asks, now.Asks = nil, nil
		was.Keep = now.Keep // окно агента знает тот, кто пишет его квитанцию
		if !reflect.DeepEqual(was, now) {
			t.Errorf("%s: the spending was %+v and is %+v", name, was, now)
		}
	}
	if !reflect.DeepEqual(before.Open, after.Open) || before.System != after.System {
		t.Errorf("open actions: %+v (%s), want %+v (%s)", after.Open, after.System, before.Open, before.System)
	}

	b.decide(y, "petrova", true, nil)
	for sql, id := range map[string]string{"DELETE FROM a": x, "DELETE FROM b": y} {
		b.refused(sql, id, 60, CauseNotApproved, "no change of this agent waits for a decision as action "+id, "Call without `approval` to ask again")
	}
	z := b.asks("DELETE FROM a", 60)
	b.refused("DELETE FROM a", z, 60, CauseNotApproved, "nobody has decided on action "+z)
	b.decide(z, "petrova", true, nil)
	if done, err := b.run("DELETE FROM a", z, 60); err != nil || done.Approved == nil || done.Approved.ID != z {
		t.Errorf("a new approval after the restore: %+v, %v", done.Action, err)
	}
}

// Решений не прочесть — действие не идёт, и отказ не похож на «ещё не решено».
// Спросить человека агент всё равно может.
func TestApprovalWithoutTheDecisions(t *testing.T) {
	b := newBench(t)
	x := b.asks("DELETE FROM a", 60)
	b.desk.Path = t.TempDir() // каталог вместо файла
	b.core = b.session("dev")
	before := b.ran
	if body, err := b.run("DELETE FROM a", x, 60); err == nil || body.Outcome != "failed" || b.ran != before || !strings.Contains(err.Error(), "could not be checked, so the action did not run") {
		t.Errorf("unreadable: %+v, %v", body.Action, err)
	}
	if y := b.asks("DELETE FROM b", 60); y == "" {
		t.Error("unreadable: no request")
	}
	// Раздела approvals нет, а правило уже требует одобрений (его взяли на
	// ходу): решать негде. Действие не идёт ни с номером, ни без него, запроса
	// нет, и агента не посылают ждать решения; меньше порога — идёт.
	b.core.cfg.Approvals = nil
	for _, id := range []string{x, ""} {
		body, err := b.run("DELETE FROM a", id, 60)
		if err == nil || body.Outcome != "refused" || body.Cause != CauseNeedsApproval || body.Ask != nil {
			t.Fatalf("nobody to ask, %q: %+v, %v", id, body.Action, err)
		}
		if !strings.Contains(err.Error(), "has no section approvals") || strings.Contains(err.Error(), "waits for a decision") {
			t.Errorf("nobody to ask, %q: %v", id, err)
		}
	}
	if _, err := b.run("DELETE FROM c", "", 1); err != nil {
		t.Errorf("a change within approve_over: %v", err)
	}
}

// Отказы одобрения идут в счёт частоты: агент, который ждёт решения в цикле,
// упирается в предел действий.
func TestApprovalRetriesAreCounted(t *testing.T) {
	b := newBench(t)
	b.lim.ActionsPerMinute = 3
	x := b.asks("DELETE FROM a", 60)
	b.refused("DELETE FROM a", x, 60, CauseNotApproved)
	b.refused("DELETE FROM a", x, 60, CauseNotApproved)
	b.refused("DELETE FROM a", x, 60, CauseRate)
}

// Агент узнаёт об одобрении из описания инструмента; правило его не требует —
// описание и аргументы прежние.
func TestApprovable(t *testing.T) {
	tool := map[string]any{"name": "execute", "description": "Changes rows.",
		"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"sql": map[string]any{"type": "string"}}}}
	was := fmt.Sprint(tool)
	b := newBench(t)
	approvable := func(lim Limits, wait time.Duration) map[string]any {
		b.lim, b.core.cfg.Approvals.Wait = lim, wait
		return b.core.Approvable(tool)
	}
	if got := approvable(Limits{RowLimit: 10}, time.Hour); fmt.Sprint(got) != was {
		t.Errorf("without approvals: %v", got)
	}
	got := approvable(Limits{Approve: true, ApproveOver: 50}, 0)
	d := got["description"].(string)
	props := got["inputSchema"].(map[string]any)["properties"].(map[string]any)
	if !strings.HasPrefix(d, "Changes rows. A change of more than 50 rows needs a person's approval") || !strings.Contains(d, "call `execute` again") ||
		!strings.Contains(d, "good for 15 minutes and for one run") || props["approval"] == nil || props["sql"] == nil {
		t.Errorf("with approvals: %v", got)
	}
	if strings.Contains(d, "waits for the decision") || !strings.Contains(d, "that number and stop") {
		t.Errorf("a call that does not wait: %s", d)
	}
	d = approvable(Limits{Approve: true}, time.Hour)["description"].(string)
	if !strings.Contains(d, "Every change needs a person's approval") || !strings.Contains(d, "again at once") || !strings.Contains(d, "the call waits for the decision") || strings.Contains(d, "and stop") {
		t.Errorf("approve_over 0, and a call waits: %s", d)
	}
	if fmt.Sprint(tool) != was {
		t.Errorf("the tool of the other agents changed: %v", tool)
	}
}
