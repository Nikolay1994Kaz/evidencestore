package mcphttp

// ИЗМЕНЕНИЕ ОДНОЙ ЗАПИСИ (DECISIONS, п. 130): шаги — в описании пакета.
//
// Чем оно кончилось, решает ответ системы, а запись, прочтённая после, — только
// когда ответа нет или по нему не понять:
//
//	ответ                          запись после        исход
//	не соединиться                 —                   failed: ничего не послано
//	отказ (4xx, признак отказа)    любое, кроме нового failed: словами системы
//	отказ                          новое               committed, выяснено по записи (settled)
//	сделано                        новое               committed
//	сделано                        третье или часть    committed, и что там сейчас (now)
//	сделано, значением в ответе    не прочесть         committed, не сверено
//	сделано, одним кодом ответа    не прочесть         unknown: код 200 бывает и у страницы прокси
//	сделано                        прежнее             unknown: могла молча пропустить поле
//	нет или непонятен              новое               committed, выяснено по записи (settled)
//	нет или непонятен              всё прочее          unknown: запрос мог задержаться
//
// Ключ не принят (key_refused) — отказ, если код ответа 4xx. С иным кодом ответ
// непонятен: незнакомцу система могла и позволить.
//
// Непонятен и ответ 200 не с JSON, и ответ, где признак успеха стоит рядом со
// словами отказа. Перед тем как сказать «неизвестно», сервер ждёт SettleWait и
// смотрит ещё. А отказ — ответ на запрос, который дошёл последним: PUT, на
// который узел не ответил, балансировщик перед системой повторяет другому сам
// (nginx — по умолчанию), и «версия устарела» говорит о повторе, хотя первый
// исполнен. Поэтому и после отказа запись читается ещё раз.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
)

// errSame — менять нечего: в записи уже стоят эти значения.
var errSame = errors.New("the record already has these values, so nothing was sent")

// update — изменение агента: действие ядра (mcpcore.Act) и ответ о нём.
func (s *Server) update(t *tool, in input, reason, approval string) (string, error) {
	rc := &Receipt{Action: gateway.Action{Reason: reason}, Change: s.newChange()}
	rc.Change.Record, rc.Change.After = in.args, in.fields
	err := s.core.Act(s.ctx, t.name, rc, func(st *mcpcore.Step) error { return s.change(st, rc, t, in, approval) })
	res := map[string]any{"outcome": rc.Outcome, "record": rc.Change.Record, "before": rc.Change.Before, "after": rc.Change.After}
	switch {
	case errors.Is(err, errSame):
		res["outcome"], res["note"] = "unchanged", errSame.Error()
		return jsonText(res), nil
	case err != nil:
		return "", say(err)
	}
	res["action_id"] = rc.ActionID
	switch {
	case rc.Seen == seenOther:
		res["now"] = rc.Now
		res["note"] = "the system says that the change is made, and the record shows something else in these fields now: a rule of the system or a person changed them, or the system does not let this server set them. Do not repeat the change: tell the person what is there"
	case rc.Seen == seenUnread:
		res["note"] = "the system says that the change is made; the record could not be read back to check it"
	case rc.Info["refused"] != nil:
		res["note"] = "the system refused the request, and yet the record has the new values: it is made, by this request or by somebody else at the same time"
	case rc.Info["settled"] != nil:
		res["note"] = "the answer of the system was lost, and the record shows the change: it is made"
	}
	return jsonText(res), nil
}

// say — слова об исходе: у системы с HTTP API ничего не откатывается, и
// «rolled back» ядра (mcpcore.Ended) сюда не годится. Остальное ядро говорит
// верно.
func say(err error) error {
	var e *mcpcore.Ended
	if !errors.As(err, &e) || e.Lost != nil || e.Stage != mcpcore.StageRan || errors.Is(err, mcpcore.ErrCancelled) {
		return err
	}
	switch e.Outcome {
	case "refused":
		return fmt.Errorf("action %s was refused, nothing was sent and nothing changed: %w", e.ActionID, e.Err)
	case "failed":
		return fmt.Errorf("action %s changed nothing: %w", e.ActionID, e.Err)
	}
	return err
}

// change — функция адаптера в mcpcore.Act: шаги изменения.
func (s *Server) change(st *mcpcore.Step, rc *Receipt, t *tool, in input, approval string) error {
	left, err := st.Budget()
	if err != nil {
		return err
	}
	if left == 0 {
		lim := s.lim()
		return st.Refuse(mcpcore.CauseWindowRows, map[string]any{"limit": lim.WindowRows, "window": lim.Window.String()},
			fmt.Errorf("the agent has changed %d records in the last %s, and that is the limit. Do not go on: ask a person to do it or to raise the limit", lim.WindowRows, lim.Window))
	}
	ctx := s.held()
	rec, err := s.record(ctx, t.read, in)
	if err != nil {
		return fmt.Errorf("the record could not be read before the change, so nothing was sent: %w", err)
	}
	rc.Change.Before = map[string]any{}
	for name := range in.fields {
		v, ok := at(rec, t.read.show[name])
		if !ok && !t.fields[name].absent {
			return fmt.Errorf("the record shows no field %s, so the change could not be checked, and nothing was sent. Tell the person who runs the server: its description of %s is wrong or lacks absent_when_empty", name, s.d.Name)
		}
		rc.Change.Before[name] = v
	}
	if t.hasVersion {
		v, ok := at(rec, t.version)
		if _, isScalar := text(v); !ok || v == nil || !isScalar {
			return fmt.Errorf("the record shows no version at %q, so nothing was sent. Tell the person who runs the server: its description of %s is wrong", t.version, s.d.Name)
		}
		in.version = v
	}
	if seen, _ := t.compare(rec, rc.Change); seen == seenNew {
		return st.NotStarted(errSame)
	}
	if text, _ := json.Marshal(rc.Change); len(text) > maxChange {
		return fmt.Errorf("the values before and after take %d bytes, and a receipt has room for %d, so nothing was sent: ask a person to make this change", len(text), maxChange)
	}
	if approval == "" && !st.Over(1) { // где решает человек, о повторе решает он же
		d, err := st.Repeated(s.key(t, rc.Change))
		if err != nil {
			return fmt.Errorf("the earlier changes of this agent could not be read, so nothing was sent: %w", err)
		}
		if d != nil {
			return st.Repeat(d, repeated(d))
		}
	}
	if t.find != nil {
		if in.found, err = s.find(ctx, t, in); err != nil {
			return fmt.Errorf("%w, so nothing was sent", err)
		}
		rc.Found = in.found
	}
	if err := st.UseApproval(approval); err != nil {
		if errors.Is(err, mcpcore.ErrOtherChange) {
			return fmt.Errorf("%w. If you repeated the call as it was, the record has changed since the person saw it", err)
		}
		return err
	}
	if st.Over(1) {
		return st.Ask(1, false)
	}
	// Последнее место, где отказ клиента что-то меняет: посланное не вернуть,
	// и ответа ждём до конца — иначе исход в квитанции был бы догадкой.
	if err := st.Stopped(); err != nil {
		rc.Cause = mcpcore.CauseCancelled
		return err
	}
	if err := st.Halted(); err != nil { // агентов остановили
		return err
	}
	// Намерение — раньше, чем изменение уйдёт. Ссылаться ему не на что: своего
	// журнала действий, который лёг бы в хранилище рядом, у системы нет.
	if err := st.Intent(); err != nil {
		return fmt.Errorf("the action's receipt could not be written, so nothing was sent: %w", err)
	}
	if s.beforeSend != nil {
		s.beforeSend()
	}
	v, why := s.send(ctx, t, in)
	if s.afterSend != nil {
		s.afterSend()
	}
	if v == notMade {
		if notSent(why) {
			return why
		}
		if seen, _ := s.look(ctx, t, in, rc.Change, s.cfg.ReplyTimeout); seen != seenNew {
			return why
		}
		rc.Seen = seenNew
		rc.Info = map[string]any{"settled": "by reading the record back: the system refused the request, and the record shows the change", "refused": why.Error()}
		s.log.Warn("the system refused a change, and the record shows that it is made", "action", rc.ActionID, "why", why)
		st.Changed(1)
		st.Committed()
		return nil
	}
	rc.Seen, rc.Now = s.settle(ctx, t, in, rc.Change, v)
	st.Changed(1)
	switch {
	case v == made && rc.Seen != seenOld && (rc.Seen != seenUnread || t.confirms()):
		st.Committed()
		return nil
	case rc.Seen == seenNew:
		rc.Info = map[string]any{"settled": "by reading the record back: the answer of the system was lost or not clear"}
		s.log.Warn("the answer to a change was lost, and the record shows that it is made", "action", rc.ActionID, "why", why)
		st.Committed()
		return nil
	}
	info := map[string]any{"answered": v == made}
	if why != nil {
		info["answer"] = why.Error()
	}
	s.log.Error("the outcome of a change is unknown: a person is to check the record", "action", rc.ActionID, "system", s.d.Name, "record", rc.Change.RecordText(), "seen", rc.Seen, "answer", why)
	switch {
	case v == made && rc.Seen == seenUnread:
		return st.Unknown(info, fmt.Errorf("%s answered with the code of a success, but the record could not be read back to check it. Do not repeat the change: ask a person to check the record", s.d.Name))
	case v == made:
		return st.Unknown(info, fmt.Errorf("%s answered that the change is made, but the record still has the previous values after %s: it may ignore these fields or apply them later. Do not repeat it: ask a person to check the record", s.d.Name, s.cfg.SettleWait))
	}
	return st.Unknown(info, fmt.Errorf("the answer of %s was lost or not clear (%v), and the record %s: the change may still come. Do not repeat it: ask a person to check the record", s.d.Name, why, map[string]string{
		seenOld: "does not show the change", seenOther: "shows something else", seenUnread: "could not be read back"}[rc.Seen]))
}

// repeated — слова агенту: то же изменение уже послано действием d.
func repeated(d *mcpcore.Doubt) error {
	head := fmt.Sprintf("the same change was sent already, at %s UTC (action %s), and ", d.Time().Format(time.DateTime), d.ActionID)
	again := fmt.Sprintf("If a person has looked at the record and wants this change again, the server takes it %d minutes after the first one", int(mcpcore.RepeatKeep/time.Minute))
	switch {
	case d.Outcome == "unknown":
		return errors.New(head + "nobody knows whether it is made: it may still come. Do not repeat it: ask a person to check the record. " + again)
	case d.Unheard:
		return errors.New(head + "it was made; your client may not have waited for the answer. Read the record. If it needs this change once more, call again")
	}
	return errors.New(head + "it was made, and then a rule of the system or a person set something else. Do not repeat it: read the record and tell the person what is there. " + again)
}

// find ищет {found} (finder): по списку, который система отдаёт сейчас.
func (s *Server) find(ctx context.Context, t *tool, in input) (any, error) {
	f := t.find
	v, cut, err := s.fetch(ctx, f.in, in)
	if err != nil {
		return nil, fmt.Errorf("%s was asked for what to send: %w", f.in.name, err)
	}
	if cut {
		return nil, fmt.Errorf("%s gave only a part of its list, and which one to send cannot be told by it: tell the person who runs the server", f.in.name)
	}
	list, isList := v.([]any)
	if !isList {
		list = []any{v}
	}
	// Что назвать, когда не нашлось: значения поля, по которому искали; а если
	// искали только по аргументам — их.
	byField := slices.ContainsFunc(sortedKeys(f.by), func(name string) bool { return strings.HasPrefix(f.by[name], argFields+".") })
	var found []any
	var others []string
	for _, x := range list {
		fits := true
		for _, name := range sortedKeys(f.by) {
			want, given := t.raw(in, f.by[name])
			got, _ := at(x, f.in.show[name])
			if given && !t.param(f.by[name]).same(want, got) {
				fits = false
			}
			if s, isScalar := text(got); isScalar && strings.HasPrefix(f.by[name], argFields+".") == byField && !slices.Contains(others, s) {
				others = append(others, s)
			}
		}
		if !fits {
			continue
		}
		if v, ok := at(x, f.in.show[f.take]); ok && v != nil {
			found = append(found, v)
		}
	}
	var asked []string
	for _, name := range sortedKeys(f.by) {
		if v, given := t.raw(in, f.by[name]); given {
			said, _ := text(v)
			asked = append(asked, name+" "+short(said, 60))
		}
	}
	switch what := strings.Join(asked, ", "); {
	case len(found) == 0 && len(others) == 0:
		return nil, fmt.Errorf("%s has nothing with %s now", f.in.name, what)
	case len(found) == 0:
		return nil, fmt.Errorf("%s has nothing with %s now; it has: %s", f.in.name, what, short(strings.Join(others, ", "), maxErrorText))
	case len(found) > 1:
		return nil, fmt.Errorf("%s has %d of them with %s, and which one to use is not said: look at %s and name it, or ask a person", f.in.name, len(found), what, f.in.name)
	}
	if _, isScalar := text(found[0]); !isScalar {
		return nil, fmt.Errorf("%s has no usable %s there: tell the person who runs the server that its description is wrong", f.in.name, f.take)
	}
	return found[0], nil
}

// verdict — что говорит ответ системы на изменение.
type verdict int

const (
	unclear verdict = iota // ответа нет, или по нему не понять: могла и сделать
	made                   // признак успеха на месте
	notMade                // система отказала, или запрос не ушёл: изменения нет
)

// send посылает изменение — один раз — и судит об ответе.
func (s *Server) send(ctx context.Context, t *tool, in input) (verdict, error) {
	a, err := s.c.do(ctx, s.cfg.ActionTimeout, t, in)
	switch {
	case notSent(err):
		return notMade, fmt.Errorf("%s could not be reached, so nothing was sent: %w", s.d.Name, err)
	case err != nil:
		return unclear, err
	}
	return t.judge(s.d.Name, in, a)
}

// confirms — признак успеха — значение в ответе, а не один код: такого ответа
// чужая страница не даст.
func (t *tool) confirms() bool {
	return slices.ContainsFunc(t.ok, func(k sign) bool { return k.status == 0 })
}

// judge — ответ a на изменение in: сделано, отказ или не понять.
func (t *tool) judge(system string, in input, a answer) (verdict, error) {
	if a.stranger != "" {
		if a.code/100 == 4 && a.code != http.StatusRequestTimeout {
			return notMade, a.notAccepted(system)
		}
		return unclear, a.notAccepted(system)
	}
	// Не JSON — отвечала не система: прокси, вход в сеть, «ведутся работы».
	done := a.code/100 == 2 && a.notJSON == 0
	for _, k := range t.ok {
		done = done && k.shows(t, in, a)
	}
	refused := false
	for _, k := range t.refused {
		refused = refused || k.shows(t, in, a)
	}
	said, words := t.said(a)
	switch {
	case done && !refused && !words:
		return made, nil
	case done: // и успех, и отказ сразу: что из них правда, скажет запись
		return unclear, fmt.Errorf("it answered %d with the sign of a success and with a refusal at once: %s", a.code, said)
	case refused,
		// Отказ самой системы. 408 — нет: так отвечают, не дождавшись, а
		// запрос могла и принять.
		a.code/100 == 4 && a.code != http.StatusRequestTimeout,
		// Ошибка с кодом 200.
		a.code/100 == 2 && words:
		return notMade, fmt.Errorf("%s refused the change (%d): %s", system, a.code, t.why(a))
	case a.code/100 == 2 && a.notJSON == 0:
		return unclear, fmt.Errorf("it answered %d without the sign of a success that its description names", a.code)
	}
	return unclear, fmt.Errorf("it answered %d: %s", a.code, t.why(a))
}

// shows — признак k есть в ответе a на запрос со значениями in.
func (k sign) shows(t *tool, in input, a answer) bool {
	if k.status != 0 {
		return a.code == k.status
	}
	got, ok := at(a.body, k.ptr)
	if !ok || got == nil {
		return false
	}
	if k.ref != "" {
		// Аргумент или поле, которого агент не называл, — не признак.
		want, given := t.raw(in, k.ref)
		q := t.param(k.ref)
		if q == nil { // {version}, {found}: значение самой системы
			q = &param{kind: typeString}
		}
		return given && q.same(want, got)
	}
	a1, ok1 := text(k.want)
	b1, ok2 := text(got)
	return ok1 && ok2 && a1 == b1
}

// raw — значение подстановки, каким его дал агент или нашёл сервер.
func (t *tool) raw(in input, name string) (any, bool) {
	switch name {
	case argVersion:
		return in.version, in.version != nil
	case argFound:
		return in.found, in.found != nil
	}
	if f, ok := strings.CutPrefix(name, argFields+"."); ok {
		v, ok := in.fields[f]
		return v, ok
	}
	v, ok := in.args[name]
	return v, ok
}

// look — что в записи после изменения; ждёт ответа не дольше wait.
func (s *Server) look(ctx context.Context, t *tool, in input, c *gateway.Change, wait time.Duration) (string, map[string]any) {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	rec, err := s.record(ctx, t.read, in)
	if err != nil {
		s.log.Warn("the record could not be read back after a change", "system", s.d.Name, "record", c.RecordText(), "err", err)
		return seenUnread, nil
	}
	return t.compare(rec, c)
}

// settle читает запись после изменения и говорит, что в ней (Seen, Now): пока
// нового нет, смотрит снова каждые SettleEvery, последний раз — когда выйдет
// SettleWait, и ждёт этого чтения не дольше lastLook: клиент MCP ждёт ответа и
// сам, и у многих его терпение — минута. said — что ответила система: о
// сделанном иное значение — уже ответ, но один раз посмотреть ещё стоит, чтение
// могло отстать от записи.
func (s *Server) settle(ctx context.Context, t *tool, in input, c *gateway.Change, said verdict) (seen string, now map[string]any) {
	until := time.Now().Add(s.cfg.SettleWait)
	for look := 1; ; look++ {
		seen, now = s.look(ctx, t, in, c, max(time.Until(until), 0)+lastLook)
		left := time.Until(until)
		if seen == seenNew || seen == seenOther && said == made && look > 1 || left <= 0 {
			return seen, now
		}
		time.Sleep(min(s.cfg.SettleEvery, left))
	}
}

// compare — что в записи rec против изменения c: seenNew — всё, что просил
// агент; seenOld — всё прежнее; seenOther — иное, и что стоит в тех полях, где
// не то, что просили; seenUnread — это не запись: поля в ней нет вовсе.
func (t *tool) compare(rec map[string]any, c *gateway.Change) (string, map[string]any) {
	isNew, isOld, now := true, true, map[string]any{}
	for name, want := range c.After {
		f := t.fields[name]
		got, ok := at(rec, t.read.show[name])
		if !ok && !f.absent {
			return seenUnread, nil
		}
		if !f.same(want, got) {
			isNew = false
			now[name] = got
		}
		if !f.same(c.Before[name], got) {
			isOld = false
		}
	}
	switch {
	case isNew:
		return seenNew, nil
	case isOld:
		return seenOld, nil
	}
	return seenOther, now
}
