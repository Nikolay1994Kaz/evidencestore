package mcpcore

// ОДОБРЕНИЕ ЧЕЛОВЕКОМ (DECISIONS, п. 127). Правило даёт агенту менять без
// человека ApproveOver строк. Действие больше откатывается, и агент получает
// номер, с которым его можно повторить, когда человек разрешит (Step.Ask).
// Человек решает на странице esapprove; решение — квитанция её цепочки. Агент
// повторяет вызов с номером (не решено — вызов ждёт, await.go), и ядро сверяет
// решение до первого обращения к системе (Step.UseApproval): подпись
// esapprove, что решено именно это и этому агенту, что решил не он сам, что
// прошло не больше approval.Valid и что решение не потрачено.
//
// О каких номерах идёт речь, говорит состояние шлюза (state.go), а не файл
// квитанций: запрос попадает в него в миг записи своей квитанции, трата — в
// миг записи исхода действия, которое по одобрению прошло. Всё — под замком
// действий агента: двум сеансам одно одобрение не достанется.

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// Approvals — где ядро берёт решения людей и куда зовёт человека.
type Approvals struct {
	Source approval.Source
	// URL — страница esapprove, без «#»: с номером действия после него она — в
	// ответе агенту и в тревоге людям; пусто — без адреса.
	URL string
	// Wait — сколько самое большее вызов с номером одобрения ждёт решения,
	// пока его нет (await.go, п. 128); 0 — не ждёт: ответ сразу.
	Wait time.Duration

	poll, beat time.Duration // тестам: вместо waitPoll и waitBeat
}

// page — где решать о действии id: адрес страницы с его номером, по нему она
// открывает сразу этот запрос; "" — адреса нет.
func (p *Approvals) page(id string) string {
	if p == nil || p.URL == "" {
		return ""
	}
	return p.URL + "#" + id
}

// at — « at <адрес>» для ответа агенту. После адреса — ни точки, ни запятой:
// агент и человек копируют его вместе с ними.
func (p *Approvals) at(id string) string {
	if where := p.page(id); where != "" {
		return " at " + where
	}
	return ""
}

// ask — запрос на одобрение в состоянии шлюза: действие ID остановлено, что
// оно делает — Sum, строк — Rows (More — не меньше). Used — действие, которое
// по этому одобрению прошло.
type ask struct {
	ID   string `json:"id"`
	At   int64  `json:"t"`
	Sum  string `json:"sum"`
	Rows int    `json:"r"`
	More bool   `json:"more,omitempty"`
	Used string `json:"used,omitempty"`
	// Call — отпечаток вызова (gateway.Ask.Call); пусто — Sum.
	Call string `json:"call,omitempty"`
}

// AsCalled — тело действия, в отпечаток которого входит и прочитанное у системы:
// AsCalled — оно же, каким его назвал агент (то же, что даёт Adapter.Refusal).
type AsCalled interface {
	AsCalled() json.RawMessage
}

const (
	// askKeep — сколько помнить запрос: пока человек может решить и ещё
	// сколько решение годно.
	askKeep = approval.Wait + approval.Valid
	// maxWaiting — сколько запросов одного агента ждут людей разом: сверх них
	// новый не заводится, иначе агент в цикле завалил бы страницу.
	maxWaiting = 32
	// maxAsks — запросов одного агента в состоянии, считая решённые: сверх них
	// забываются потраченные, потом старшие, и одобрение забытого не годится.
	maxAsks = 2 * maxWaiting
)

// asked — что исход a действия меняет в запросах агента: новый запрос или
// трата одобрения. Не потрачено оно, только если точно ничего не изменилось
// (failed, refused): агент может повторить, пока решение годно.
func (u *usage) asked(a gateway.Action, at time.Time) {
	if a.Approved != nil && a.Outcome != "failed" && a.Outcome != "refused" {
		if i := slices.IndexFunc(u.Asks, func(q ask) bool { return q.ID == a.Approved.ID }); i >= 0 {
			u.Asks[i].Used = a.ActionID
		}
	}
	if q := a.Ask; q != nil && q.Same == "" && a.Cause == CauseNeedsApproval {
		u.Asks = append(u.Asks, ask{ID: a.ActionID, At: at.UnixMilli(), Sum: q.Sum, Rows: q.Rows, More: q.More, Call: q.Call})
		for len(u.Asks) > maxAsks {
			i := max(0, slices.IndexFunc(u.Asks, func(q ask) bool { return q.Used != "" }))
			u.Asks = slices.Delete(u.Asks, i, i+1)
		}
	}
}

// Approvable — описание инструмента-действия t (tools/list) со словами об
// одобрении и аргументом approval, когда пределы агента его требуют; иначе —
// t: агент узнаёт об одобрении заранее, а не из отказа. Зовёт адаптер.
func (c *Core) Approvable(t map[string]any) map[string]any {
	lim := c.adapter.Settings().Limits
	if !lim.Approve {
		return t
	}
	over := "Every change needs"
	if lim.ApproveOver > 0 {
		over = fmt.Sprintf("A change of more than %d rows needs", lim.ApproveOver)
	}
	t, schema := maps.Clone(t), maps.Clone(t["inputSchema"].(map[string]any))
	next := fmt.Sprintf("Tell the person that number and stop; when they say that it is allowed, call `%s` again with exactly the same arguments and `approval` set to that number.", t["name"])
	if c.waits() {
		next = fmt.Sprintf("Tell the person that number and where to decide, then call `%s` again at once with exactly the same arguments and `approval` set to that number: "+
			"the call waits for the decision, makes the change as soon as it is allowed and gives its result.", t["name"])
	}
	t["description"] = fmt.Sprintf("%s %s a person's approval: it is stopped, nothing changes, and the answer has the number of the action that waits. %s "+
		"An approval is good for %s and for one run.", t["description"], over, next, minutes(approval.Valid))
	props := maps.Clone(schema["properties"].(map[string]any))
	props["approval"] = map[string]any{"type": "string",
		"description": "The number of the action that waits for a person or was allowed by one, from the answer that asked for an approval. Leave it out otherwise."}
	schema["properties"], t["inputSchema"] = props, schema
	return t
}

// Unasked — сколько строк действие может изменить без нового вопроса
// человеку: ApproveOver, а по одобрению — сколько человек видел; -1 — правило
// (или одобрение, в котором числа не было, — More) не ограничивает. Пределы
// row_limit и окна — сверх этого.
func (st *Step) Unasked() int {
	lim := st.c.adapter.Settings().Limits
	switch d := st.decision; {
	case !lim.Approve || d != nil && d.More:
		return -1
	case d != nil:
		return max(d.Rows, lim.ApproveOver)
	}
	return lim.ApproveOver
}

// Over — на rows строк нужно спросить человека (Ask).
func (st *Step) Over(rows int) bool {
	n := st.Unasked()
	return n >= 0 && rows > n
}

// Ask — действие остановлено: строк rows (more — не меньше) больше, чем можно
// без человека. Звать, когда в системе уже всё откачено: пока человек думает,
// ничего не заблокировано. Исход refused с причиной needs-approval; в нём —
// что одобрять (Action.Ask), и сборщик зовёт людей. То же самое уже ждёт или
// уже разрешено — новый запрос не заводится: агенту назван прежний номер.
// Отдаёт ответ агенту.
func (st *Step) Ask(rows int, more bool) error {
	c, a := st.c, st.b.Common()
	lim := c.adapter.Settings().Limits
	sum, err := approval.Sum(st.b.JSON(false))
	if err != nil {
		return err
	}
	st.Changed(rows)
	over := "every change needs"
	if lim.ApproveOver > 0 {
		over = fmt.Sprintf("a change of more than %d needs", lim.ApproveOver)
	}
	n := fmt.Sprintf("%d rows", rows)
	if rows == 1 {
		n = "1 row"
	}
	what := fmt.Sprintf("it would change %s, and %s a person's approval", n, over)
	if more {
		what = fmt.Sprintf("it would change at least %s, and %s a person's approval", n, over)
	}
	if d := st.decision; d != nil {
		what = fmt.Sprintf("it would now change %s, and %s allowed %d", n, d.By, d.Rows)
	}
	if c.cfg.Approvals == nil {
		// Правило с approve_over взято на ходу, а раздела approvals у сервера
		// нет (cmd/esmcp, rulesCheck): решать некому, и запрос не заводится.
		return st.Refuse(CauseNeedsApproval, map[string]any{"rows": rows, "approve_over": lim.ApproveOver, "nobody": true}, fmt.Errorf(
			"%s, and this server has nowhere to ask for one: its config has no section approvals. Do not split the change into smaller ones and do not retry it: tell the administrator", what))
	}
	a.Ask = &gateway.Ask{Sum: sum, Rows: rows, More: more, Over: lim.ApproveOver}
	if b, ok := st.b.(AsCalled); ok {
		if a.Ask.Call, err = approval.Sum(b.AsCalled()); err != nil {
			return err
		}
	}
	info := map[string]any{"rows": rows, "approve_over": lim.ApproveOver}
	at := func(id string) string {
		if where := c.cfg.Approvals.page(id); where != "" {
			info["url"] = where
		}
		return c.cfg.Approvals.at(id)
	}
	again := func(id string) string {
		return fmt.Sprintf("call %s again with exactly the same arguments and \"approval\": %q", a.Tool, id)
	}
	waits := c.waits()
	q, d := c.sameAsk(*a.Ask)
	switch {
	case q == nil && c.crowded():
		a.Ask = nil // запроса нет: ни в состоянии, ни на странице, ни в тревоге
		return st.Refuse(CauseNeedsApproval, info, fmt.Errorf(
			"%s. %d changes of this agent already wait for people's decisions, and no more are put to them: stop, and tell the person to decide on those first", what, maxWaiting))
	case q == nil && waits:
		return st.Refuse(CauseNeedsApproval, info, fmt.Errorf(
			"%s. Tell the person that action %s waits for a decision%s and at once %s: that call waits for the decision, makes the change as soon as it is allowed and gives its result. "+
				"Do not split the change into smaller ones", what, a.ActionID, at(a.ActionID), again(a.ActionID)))
	case q == nil:
		return st.Refuse(CauseNeedsApproval, info, fmt.Errorf(
			"%s. Tell the person that action %s waits for a decision%s and stop: do not split the change into smaller ones and do not retry it in a loop. "+
				"When they say that it is allowed, %s; the approval is good for %s and for one run", what, a.ActionID, at(a.ActionID), again(a.ActionID), minutes(approval.Valid)))
	case d == nil && waits:
		a.Ask.Same = q.ID
		return st.Refuse(CauseNeedsApproval, info, fmt.Errorf(
			"%s. The same change already waits for a decision%s as action %s: do not ask again. To wait for that decision, %s", what, at(q.ID), q.ID, again(q.ID)))
	case d == nil:
		a.Ask.Same = q.ID
		return st.Refuse(CauseNeedsApproval, info, fmt.Errorf(
			"%s. The same change already waits for a decision%s as action %s: do not ask again. When the person says that it is allowed, %s", what, at(q.ID), q.ID, again(q.ID)))
	}
	a.Ask.Same = q.ID
	return st.Refuse(CauseNeedsApproval, info, fmt.Errorf("%s. %s has allowed it as action %s: %s", what, d.By, q.ID, again(q.ID)))
}

// ErrOtherChange — в ошибке UseApproval: человек решал о другом изменении. У
// системы, где в изменение входят прежние значения (internal/mcphttp), так
// бывает и без вины агента: запись с тех пор поправили.
var ErrOtherChange = errors.New("another change")

// UseApproval — агент приложил к вызову одобрение id (пусто — не приложил):
// сверить его до первого обращения к системе. Годится — действие идёт по нему
// (Action.Approved, решение — в намерении); нет — исход refused с причиной
// not-approved или denied, и действия нет. Правило одобрений не требует — id
// не нужен и не сверяется.
func (st *Step) UseApproval(id string) error {
	c, a := st.c, st.b.Common()
	if id == "" || !c.adapter.Settings().Limits.Approve || c.cfg.Approvals == nil { // решений взять негде: остановит Ask
		return nil
	}
	if !gateway.IsActionID(id) {
		return st.Refuse(CauseNotApproved, nil, errors.New("`approval` is not the number of an action: give the number from the answer that asked for the approval"))
	}
	no := func(cause, format string, args ...any) error {
		return st.Refuse(cause, map[string]any{"approval": id}, fmt.Errorf(format, args...))
	}
	now := c.now()
	s, err := c.current(now)
	if err != nil {
		return fmt.Errorf("the approval of action %s could not be checked, so the action did not run: %w", id, err)
	}
	agent := c.adapter.Settings().Agent
	q := s.asked(agent, id)
	const askAgain = "Call without `approval` to ask again"
	if q == nil {
		return no(CauseNotApproved, "no change of this agent waits for a decision as action %s: only its own requests count, and one is kept for %s. %s", id, hours(approval.Wait), askAgain)
	}
	if q.Used != "" {
		return no(CauseNotApproved, "the approval of action %s is spent: action %s ran with it, and one approval is for one run. %s", id, q.Used, askAgain)
	}
	if o := s.runs(agent, id); o != nil {
		return no(CauseNotApproved, "action %s already went with the approval of action %s, and its outcome is not known. Do not repeat it: ask a person to check it", o.ActionID, id)
	}
	sum, err := approval.Sum(st.b.JSON(false))
	if err != nil {
		return err
	}
	if sum != q.Sum {
		return no(CauseNotApproved, "action %s asked for %w, and the approval is only for exactly what the person was shown. Repeat that call as it was, or call without `approval` to ask about this one", id, ErrOtherChange)
	}
	d, err := c.decision(*q)
	switch {
	case errors.Is(err, errAhead):
		return no(CauseNotApproved, "the approval of action %s is dated %s, later than now by this server's clock: the clocks of the two services differ. Tell the person to set them", id, d.Time.UTC().Format(time.RFC3339))
	case errors.Is(err, errExpired):
		return no(CauseNotApproved, "%s allowed action %s more than %s ago, and an approval is not good for longer. %s", d.By, id, minutes(approval.Valid), askAgain)
	case errors.Is(err, errOwn):
		return no(CauseNotApproved, "%s allowed action %s, and it is their own agent's: another person must decide", d.By, id)
	case err != nil:
		return fmt.Errorf("the decision on action %s could not be checked, so the action did not run: %w", id, err)
	case d == nil && c.waits():
		// Вызов уже ждал, сколько мог (await.go), или ждать не стал.
		return no(CauseNotApproved, "nobody has decided on action %s%s yet. Tell the person that it goes on waiting for a decision%s and stop. When they say that it is allowed, or ask you to wait on, "+
			"call %s again in the same way", id, waitedFor(st.ctx), c.cfg.Approvals.at(id), a.Tool)
	case d == nil:
		return no(CauseNotApproved, "nobody has decided on action %s yet. Do not retry it in a loop: wait until the person says that it is allowed", id)
	case !d.Allow:
		why := ""
		if d.Comment != "" {
			why = ": " + d.Comment
		}
		return no(CauseDenied, "%s denied action %s%s. Do not try to make the change in another way: ask them what to do", d.By, id, strings.TrimRight(why, ". "))
	}
	st.decision, a.Approved = d, &gateway.Approved{ID: id, By: d.By}
	return nil
}

var (
	errExpired = errors.New("the approval is over")
	errAhead   = errors.New("the approval is from the future")
	errOwn     = errors.New("the approval is by the agent's own person")
)

// decision — что человек решил о запросе q: nil без ошибки — ещё ничего (или
// решено не о нём). Разрешение, которое не годится, — с ошибкой errOwn,
// errExpired или errAhead (часы служб разошлись). Запрет годится всегда: и
// поздний, и от самого человека. Свой ли — без учёта регистра: имя в owner
// пишут руками, и «Petrova» не должна стать другим человеком.
func (c *Core) decision(q ask) (*approval.Decision, error) {
	p := c.cfg.Approvals
	if p == nil {
		return nil, errors.New("this server does not know where the decisions are (approvals)")
	}
	d, err := p.Source.Find(q.ID)
	if err != nil {
		return nil, fmt.Errorf("the decisions could not be read: %w", err)
	}
	st := c.adapter.Settings()
	if d == nil || !q.decidedBy(d, st) {
		return nil, nil
	}
	if !d.Allow {
		return d, nil
	}
	if strings.EqualFold(d.By, st.Agent) || strings.EqualFold(d.By, c.owner()) {
		return d, errOwn
	}
	switch age := c.now().Sub(d.Time); {
	case age > approval.Valid:
		return d, errExpired
	case age < -approval.Skew:
		return d, errAhead
	}
	return d, nil
}

// decidedBy — решение d — именно об этом запросе агента st.Agent: тот же
// сервер, то же самое изменение, то же число строк, и решил кто-то.
func (q ask) decidedBy(d *approval.Decision, st Settings) bool {
	return d.Server == st.Receipts.Gateway && d.Agent == st.Agent && d.Sum == q.Sum && d.Rows == q.Rows && d.More == q.More && d.By != ""
}

// asked — запрос id агента agent в состоянии; nil — нет такого.
func (s *state) asked(agent, id string) *ask {
	if u := s.Agents[agent]; u != nil {
		if i := slices.IndexFunc(u.Asks, func(q ask) bool { return q.ID == id }); i >= 0 {
			return &u.Asks[i]
		}
	}
	return nil
}

// runs — действие агента agent, которое пошло по одобрению id и исхода ещё не
// имеет; nil — нет такого.
func (s *state) runs(agent, id string) *Cut {
	if i := slices.IndexFunc(s.Open, func(o Cut) bool { return o.Agent == agent && o.Approved != nil && o.Approved.ID == id }); i >= 0 {
		return &s.Open[i]
	}
	return nil
}

// sameAsk — запрос агента о том же (w), который ещё ждёт решения (d — nil) или
// разрешён и годен; nil — нет такого. Строк в нём не меньше: иначе человек
// решал бы о меньшем.
func (c *Core) sameAsk(w gateway.Ask) (*ask, *approval.Decision) {
	now := c.now()
	s, err := c.current(now)
	if err != nil {
		return nil, nil
	}
	u := s.Agents[c.adapter.Settings().Agent]
	if u == nil {
		return nil, nil
	}
	for _, q := range slices.Backward(u.Asks) {
		if q.Sum != w.Sum || q.Used != "" || !q.More && (w.More || w.Rows > q.Rows) || now.Sub(time.UnixMilli(q.At)) > approval.Wait {
			continue
		}
		if d, err := c.decision(q); err == nil && (d == nil || d.Allow) {
			return &q, d
		}
	}
	return nil, nil
}

// crowded — людей уже ждут maxWaiting запросов агента. Потраченные,
// запрещённые и те, что не дождались за сутки, — не в счёт; разрешённый — пока
// разрешение годно: дальше людям решать по нему нечего, пока агент не спросит
// заново (P-1044).
func (c *Core) crowded() bool {
	now := c.now()
	s, err := c.current(now)
	if err != nil {
		return false
	}
	u := s.Agents[c.adapter.Settings().Agent]
	if u == nil {
		return false
	}
	waits := slices.DeleteFunc(slices.Clone(u.Asks), func(q ask) bool {
		return q.Used != "" || now.Sub(time.UnixMilli(q.At)) > approval.Wait
	})
	if len(waits) >= maxWaiting { // решения читаются, только когда это что-то меняет
		waits = slices.DeleteFunc(waits, func(q ask) bool {
			d, err := c.decision(q)
			return errors.Is(err, errExpired) || err == nil && d != nil && !d.Allow
		})
	}
	return len(waits) >= maxWaiting
}

func minutes(d time.Duration) string { return fmt.Sprintf("%d minutes", d/time.Minute) }

func hours(d time.Duration) string { return fmt.Sprintf("%d hours", d/time.Hour) }
