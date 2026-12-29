package mcpcore

// ЧТЕНИЯ: КВИТАНЦИЯ И ПРЕДЕЛ ЗА ОКНО (DECISIONS, п. 141).
//
// Предел одного чтения (Limits.MaxRows) не мешает вычитать таблицу по частям:
// 500 чтений по 200 строк — это 100 000 клиентов. Поэтому правило может дать
// предел всех чтений агента за окно — строками и байтами: тысяча телефонов,
// склеенная запросом в одну строку, по строкам — одна, а по байтам — тысяча
// телефонов. Правило может и только считать (LogReads без предела): сколько
// агенту нужно обычно, видно по квитанциям, и предел ставят по ним.
//
// ПОЧЕМУ ОТВЕТ ОТДАЁТСЯ ПОСЛЕ КВИТАНЦИИ. Счёт идёт в состоянии шлюза, как у
// действий (state.go), и меняет его квитанция. Проверка остатка и запись — под
// замком счёта чтений агента, а ответ уходит после них: сеансы, читающие
// разом, не проходят проверку все по одному остатку, и того, что ушло агенту
// без счёта, не бывает. Сам запрос к системе идёт без замка: долгое чтение
// другим не мешает.
//
// Данных в квитанции нет: только кто, когда, каким запросом и сколько. Ошибка
// системы может их пересказать («invalid input syntax for type integer:
// "+7701…"»), поэтому её текста в квитанции чтения тоже нет, а её байты — в
// счёте.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// OutcomeRead — исход чтения, чей ответ ушёл агенту.
const OutcomeRead = "read"

// given — отданное чтениями: когда (последнее чтение корзины, мс), сколько
// строк и байт.
type given struct {
	At    int64 `json:"t"`
	Rows  int   `json:"r,omitempty"`
	Bytes int64 `json:"b,omitempty"`
}

// readBuckets — на сколько отрезков делится окно у чтений. Чтений бывает много
// больше, чем действий, и все они — корзинами: состояние с их числом не растёт.
// Корзина помнится по последнему чтению в ней — дольше окна не больше чем на
// отрезок.
const readBuckets = 32

// readWidth — отрезок корзины чтений при окне keep, мс.
func readWidth(keep int64) int64 { return max(1000, keep/readBuckets) }

// pruneReads забывает чтения старше keep (мс) на миг ms и собирает остальные в
// корзины.
func pruneReads(list []given, ms, keep int64) []given {
	width := readWidth(keep)
	var out []given
	for _, it := range list {
		if ms-it.At > keep {
			continue
		}
		if n := len(out); n > 0 && out[n-1].At/width == it.At/width {
			last := &out[n-1]
			last.Rows, last.Bytes, last.At = last.Rows+it.Rows, last.Bytes+it.Bytes, max(last.At, it.At)
			continue
		}
		out = append(out, it)
	}
	return out
}

// noted — ошибка чтения, о котором адаптер уже записал квитанцию сам.
type noted struct{ error }

func (n noted) Unwrap() error { return n.error }

// Noted — ошибка err чтения, о котором адаптер записал квитанцию сам (Note):
// отказ по роли, чтение, вышедшее из своей транзакции. Read второй не пишет.
func Noted(err error) error { return noted{err} }

// Read — чтение агента инструментом tool: fn спрашивает систему и отдаёт
// готовый ответ и сколько в нём строк. b — тело квитанции: в нём запрос. Правило
// без квитанций чтений (Limits.LogReads) — только fn. С ними ответ уходит
// агенту, когда квитанция записана и чтение вошло в счёт; не записалась — не
// уходит. Чтение за пределом — отказ, ответа агент не видит, а людям — тревога,
// первая и потом не чаще раза за окно.
func (c *Core) Read(ctx context.Context, tool string, b Body, fn func() (text string, rows int, err error)) (string, error) {
	lim := c.adapter.Settings().Limits
	if !lim.LogReads {
		text, rows, err := fn()
		if err == nil {
			c.cfg.Stats.gave(tool, rows)
		}
		return text, bare(err)
	}
	a := b.Common()
	limited := lim.ReadRows > 0 || lim.ReadBytes > 0
	if limited {
		// Предел уже выбран — система чтения не увидит.
		rows, size, alerted, err := c.reads(lim)
		if err != nil {
			return "", err
		}
		if lim.ReadRows > 0 && rows >= lim.ReadRows || lim.ReadBytes > 0 && size >= lim.ReadBytes {
			a.Read = &gateway.ReadSize{}
			return "", c.readRefused(tool, b, lim, rows, size, alerted)
		}
	}
	text, rows, err := fn()
	var done noted
	if errors.As(err, &done) {
		return "", bare(err)
	}
	a.Read = &gateway.ReadSize{Rows: rows, Bytes: int64(len(text))}
	a.Outcome = OutcomeRead
	if err != nil {
		a.Read = &gateway.ReadSize{Bytes: int64(len(err.Error()))}
		a.Outcome = "failed"
		if errors.Is(err, ErrCancelled) {
			a.Read, a.Cause = &gateway.ReadSize{}, CauseCancelled
		}
	}
	unlock, lerr := c.lockFor(context.WithoutCancel(ctx), ".reads", lockWait)
	if lerr != nil {
		return "", fmt.Errorf("the read could not be counted, so its answer is not given: %w", lerr)
	}
	defer unlock()
	if limited {
		before, size, alerted, uerr := c.reads(lim)
		if uerr != nil {
			return "", uerr
		}
		if lim.ReadRows > 0 && before+a.Read.Rows > lim.ReadRows || lim.ReadBytes > 0 && size+a.Read.Bytes > lim.ReadBytes {
			return "", c.readRefused(tool, b, lim, before, size, alerted)
		}
	}
	var kept error
	if err != nil {
		kept = errReadFailed
	}
	if werr := c.note(tool, b, kept); werr != nil {
		return "", fmt.Errorf("the receipt of the read could not be written, so its answer is not given: %w", werr)
	}
	if err == nil {
		c.cfg.Stats.gave(tool, rows)
	}
	return text, err
}

// errReadFailed — ошибка в квитанции чтения вместо текста системы.
var errReadFailed = errors.New("the read did not go through; the text of the error went to the agent only, because it can repeat the data")

// bare — ошибка без пометки Noted.
func bare(err error) error {
	if n, ok := err.(noted); ok {
		return n.error
	}
	return err
}

// reads — сколько строк и байт чтения этого агента отдали за окно и когда
// последний раз ушла тревога (по причине).
func (c *Core) reads(lim Limits) (rows int, size int64, alerted time.Time, err error) {
	now := c.now()
	s, err := c.current(now)
	if err != nil {
		return 0, 0, time.Time{}, fmt.Errorf("the receipts journal could not be read, so the limit of reads cannot be checked: %w", err)
	}
	u := s.Agents[c.adapter.Settings().Agent]
	if u == nil {
		return 0, 0, time.Time{}, nil
	}
	for _, it := range u.Reads {
		if now.Sub(time.UnixMilli(it.At)) <= lim.Window {
			rows, size = rows+it.Rows, size+it.Bytes
		}
	}
	if at, ok := u.Alerted[CauseReadLimit]; ok {
		alerted = time.UnixMilli(at)
	}
	return rows, size, alerted, nil
}

// readRefused — чтение за пределом: квитанция отказа и ответ агенту, с её номером
// (Note). rows, size — отдано до него.
func (c *Core) readRefused(tool string, b Body, lim Limits, rows int, size int64, alerted time.Time) error {
	a := b.Common()
	a.Outcome, a.Cause = "refused", CauseReadLimit
	if c.now().Sub(alerted) >= lim.Window {
		a.Alerted = c.MarkRefused(b, nil)
	}
	this := ""
	if a.Read.Bytes > 0 {
		this = fmt.Sprintf(", and this one has %d rows and %d KB more", a.Read.Rows, kb(a.Read.Bytes))
	}
	why := fmt.Errorf("the reads of this agent gave %d rows and %d KB in the last %s%s; the limit is %s. Nothing of this read is given", rows, kb(size), span(lim.Window), this, lim.readLimit())
	c.note(tool, b, why)
	return fmt.Errorf("action %s was refused: %w. Do not split it into smaller reads and do not retry in a loop: ask for a total instead of the rows, or ask a person", a.ActionID, why)
}

// readLimit — предел чтений словами: «2000 rows and 500 KB in 1h».
func (l Limits) readLimit() string {
	var up []string
	if l.ReadRows > 0 {
		up = append(up, fmt.Sprintf("%d rows", l.ReadRows))
	}
	if l.ReadBytes > 0 {
		up = append(up, fmt.Sprintf("%d KB", kb(l.ReadBytes)))
	}
	return strings.Join(up, " and ") + " in " + span(l.Window)
}

// ReadText — предел всех чтений для описания инструмента: агент должен знать о
// нём заранее, а не из отказа. "" — предела нет.
func (l Limits) ReadText() string {
	if l.ReadRows <= 0 && l.ReadBytes <= 0 {
		return ""
	}
	return fmt.Sprintf(" All reads together give at most %s; past that they are refused, and people are told. Read only what the task needs.", l.readLimit())
}

// kb — байты в КБ, вверх: ноль — только у пустого.
func kb(n int64) int64 { return (n + 1023) >> 10 }

// span — окно, как его пишут в правилах: 1h, 30m, 1h30m.
func span(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = s[:len(s)-2]
	}
	if strings.HasSuffix(s, "h0m") {
		s = s[:len(s)-2]
	}
	return s
}
