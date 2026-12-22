package mcphttp

// ИЗМЕНЕНИЕ ОДНОЙ ЗАПИСИ (DECISIONS, п. 130): шаги — в описании пакета.
//
// Чем оно кончилось, решает ответ системы, а запись, прочтённая после, — только
// когда ответа нет или по нему не понять:
//
//	ответ                          запись после        исход
//	не соединиться                 —                   failed: ничего не послано
//	отказ (4xx, признак отказа)    —                   failed: словами системы
//	сделано                        новое               committed
//	сделано                        третье или часть    committed, и что там сейчас (now)
//	сделано                        не прочесть         committed, не сверено
//	сделано                        прежнее             unknown: могла молча пропустить поле
//	нет или непонятен              новое               committed, выяснено по записи (settled)
//	нет или непонятен              всё прочее          unknown: запрос мог задержаться
//
// Перед тем как сказать «неизвестно», сервер ждёт SettleWait и смотрит ещё.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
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
		return fmt.Errorf("action %s did not run, nothing changed: %w", e.ActionID, e.Err)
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
	switch v {
	case notMade:
		return why
	case made, unclear:
	}
	rc.Seen, rc.Now = s.settle(ctx, t, in, rc.Change, v)
	st.Changed(1)
	switch {
	case v == made && rc.Seen != seenOld:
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
	if v == made {
		return st.Unknown(info, fmt.Errorf("%s answered that the change is made, but the record still has the previous values after %s: it may ignore these fields or apply them later. Do not repeat it: ask a person to check the record", s.d.Name, s.cfg.SettleWait))
	}
	return st.Unknown(info, fmt.Errorf("the answer of %s was lost or not clear (%v), and the record %s: the change may still come. Do not repeat it: ask a person to check the record", s.d.Name, why, map[string]string{
		seenOld: "does not show the change", seenOther: "shows something else", seenUnread: "could not be read back"}[rc.Seen]))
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

// judge — ответ a на изменение in: сделано, отказ или не понять.
func (t *tool) judge(system string, in input, a answer) (verdict, error) {
	done := a.code/100 == 2
	for _, k := range t.ok {
		done = done && k.shows(t, in, a)
	}
	refused := false
	for _, k := range t.refused {
		refused = refused || k.shows(t, in, a)
	}
	_, words := t.said(a)
	switch {
	case done && !refused:
		return made, nil
	case done: // и успех, и отказ сразу
	case refused,
		// Отказ самой системы. 408 — нет: так отвечают, не дождавшись, а
		// запрос могла и принять.
		a.code/100 == 4 && a.code != http.StatusRequestTimeout,
		// Ошибка с кодом 200.
		a.code/100 == 2 && words:
		return notMade, fmt.Errorf("%s refused the change (%d): %s", system, a.code, t.why(a))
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
		return given && t.param(k.ref).same(want, got)
	}
	a1, ok1 := text(k.want)
	b1, ok2 := text(got)
	return ok1 && ok2 && a1 == b1
}

// raw — значение подстановки, каким его дал агент.
func (t *tool) raw(in input, name string) (any, bool) {
	if f, ok := strings.CutPrefix(name, argFields+"."); ok {
		v, ok := in.fields[f]
		return v, ok
	}
	v, ok := in.args[name]
	return v, ok
}

// settle читает запись после изменения и говорит, что в ней (Seen, Now): пока
// нового нет, смотрит снова каждые SettleEvery, последний раз — когда выйдет
// SettleWait. said — что ответила система: о сделанном иное значение — уже
// ответ, но один раз посмотреть ещё стоит, чтение могло отстать от записи.
func (s *Server) settle(ctx context.Context, t *tool, in input, c *gateway.Change, said verdict) (seen string, now map[string]any) {
	until := time.Now().Add(s.cfg.SettleWait)
	for look := 1; ; look++ {
		rec, err := s.record(ctx, t.read, in)
		if err != nil {
			seen, now = seenUnread, nil
			s.log.Warn("the record could not be read back after a change", "system", s.d.Name, "record", c.RecordText(), "err", err)
		} else {
			seen, now = t.compare(rec, c)
		}
		left := time.Until(until)
		if seen == seenNew || seen == seenOther && said == made && look > 1 || left <= 0 {
			return seen, now
		}
		time.Sleep(min(s.cfg.SettleEvery, left))
	}
}

// compare — что в записи rec против изменения c: seenNew — всё, что просил
// агент; seenOld — всё прежнее; seenOther — иное, и что стоит в тех полях, где
// не то, что просили.
func (t *tool) compare(rec map[string]any, c *gateway.Change) (string, map[string]any) {
	isNew, isOld, now := true, true, map[string]any{}
	for name, want := range c.After {
		f := t.fields[name]
		got, _ := at(rec, t.read.show[name])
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
