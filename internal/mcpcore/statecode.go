package mcpcore

// СОСТОЯНИЕ ИЗ БАЙТОВ И ОБРАТНО (DECISIONS, п. 142; P-1018). Квитанция меняет
// расход одного агента, а в состоянии он у всех, и чем дольше работает шлюз, тем
// дольше его разбирать и собирать. Поэтому процесс помнит разбор последних
// байтов (stateOf; версий несколько — lastseen), запись каждого агента — готовой
// (usage.enc) и миг, раньше которого ей нечего забывать (usage.due): кого
// квитанция не коснулась, тот ложится в новое состояние, как был. Байты состояния
// от этого не меняются — это по-прежнему json.Marshal(state).
//
// ПРАВДА — В БАЙТАХ. Память сверяется с ними целиком: голову мог
// записать другой процесс той же цепочки. А в памяти лежит ровно то, что из этих
// байтов прочёл бы он (keyBytes, TestStateBytes).
//
// НА ДИСКЕ БОЛЬШОЕ СОСТОЯНИЕ — ИЗ ДВУХ КУСКОВ (gateway, states.go): основа и часть
// поверх неё (cut). Часть — такое же состояние: открытые действия — все, агенты —
// только те, чьи записи сменились после основы, null — агента больше нет.
//
// ЧТО В ПАМЯТИ, НЕ МЕНЯЕТСЯ. Одно разобранное состояние читают все сеансы
// процесса разом, без замка: fold меняет свою копию (fork) и заводит новую
// запись агента вместо прежней.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"slices"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/lastseen"
)

// seenStates — последние состояния процесса, по голове цепочки; seenParts — чьи
// записи лежат в последних частях (cut).
var (
	seenStates lastseen.Cache[state]
	seenParts  lastseen.Cache[[]string]
)

// parsed — для тестов: зовётся, когда состояние разбирается из байтов.
var parsed func()

// stateOf — состояние из его байтов raw. Его читают и другие сеансы: менять —
// только копию (fork).
func (c *Core) stateOf(raw json.RawMessage) (state, error) {
	if len(raw) == 0 {
		return state{}, nil
	}
	path := c.adapter.Settings().Receipts.head()
	if s, ok := seenStates.Find(path, raw); ok {
		return s, nil
	}
	if parsed != nil {
		parsed()
	}
	s, err := parse(raw)
	if err != nil {
		return state{}, err
	}
	maps.DeleteFunc(s.Agents, func(_ string, u *usage) bool { return u == nil })
	seenStates.Add(path, raw, s)
	return s, nil
}

// parse разбирает состояние или его часть: в ней nil — агента больше нет.
func parse(raw json.RawMessage) (state, error) {
	var x struct {
		System string                     `json:"system"`
		Open   []Cut                      `json:"open"`
		Agents map[string]json.RawMessage `json:"agents"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &x); err != nil {
			return state{}, fmt.Errorf("the state of the gateway: %w", err)
		}
	}
	s := state{System: x.System, Open: x.Open, Agents: make(map[string]*usage, len(x.Agents))}
	for name, enc := range x.Agents {
		var u *usage
		if err := json.Unmarshal(enc, &u); err != nil {
			return state{}, fmt.Errorf("the state of the gateway: %w", err)
		}
		if u != nil {
			u.enc, u.due = enc, u.next()
		}
		s.Agents[name] = u
	}
	return s, nil
}

// cut — часть, с которой из той же основы получается состояние now: до этой
// квитанции было was и часть part (gateway.Chain.Cut).
func (c *Core) cut(part, was, now json.RawMessage) (json.RawMessage, error) {
	old, err := c.stateOf(was)
	if err != nil {
		return nil, err
	}
	s, err := c.stateOf(now)
	if err != nil {
		return nil, err
	}
	path := c.adapter.Settings().Receipts.head()
	p := state{System: s.System, Open: s.Open, Agents: map[string]*usage{}}
	if len(part) > 0 {
		names, ok := seenParts.Find(path, part)
		if !ok {
			before, err := parse(part)
			if err != nil {
				return nil, err
			}
			names = slices.Collect(maps.Keys(before.Agents))
		}
		for _, name := range names {
			p.Agents[name] = s.Agents[name] // нет такого — nil: он забыт
		}
	}
	for name, u := range s.Agents {
		if v := old.Agents[name]; v == nil || !bytes.Equal(v.enc, u.enc) {
			p.Agents[name] = u
		}
	}
	for name := range old.Agents {
		if s.Agents[name] == nil {
			p.Agents[name] = nil
		}
	}
	out, err := p.encode()
	if err != nil {
		return nil, err
	}
	seenParts.Add(path, out, slices.Collect(maps.Keys(p.Agents)))
	return out, nil
}

// join — состояние из основы и части поверх неё (gateway.Chain.Join).
func (c *Core) join(base, part json.RawMessage) (json.RawMessage, error) {
	s, err := parse(base)
	if err != nil {
		return nil, err
	}
	p, err := parse(part)
	if err != nil {
		return nil, err
	}
	s.System, s.Open = p.System, p.Open
	maps.Copy(s.Agents, p.Agents)
	maps.DeleteFunc(s.Agents, func(_ string, u *usage) bool { return u == nil })
	out, err := s.encode()
	if err != nil {
		return nil, err
	}
	seenStates.Add(c.adapter.Settings().Receipts.head(), out, s)
	return out, nil
}

// fork — состояние, которое можно менять: открытые действия и запись агента —
// свои, записи остальных — прежние, их prune заменяет, а не правит.
func (s state) fork(agent string) state {
	s.Open = slices.Clone(s.Open)
	s.Agents = maps.Clone(s.Agents)
	if u := s.Agents[agent]; u != nil {
		s.Agents[agent] = u.fork()
	}
	return s
}

func (u *usage) fork() *usage {
	v := *u
	v.Spent, v.Reads, v.Asks, v.Doubts, v.Answers = slices.Clone(u.Spent), slices.Clone(u.Reads), slices.Clone(u.Asks), slices.Clone(u.Doubts), slices.Clone(u.Answers)
	v.Alerted = maps.Clone(u.Alerted)
	v.enc, v.due = nil, 0
	return &v
}

// keyBytes — ключ выяснения key, каким его прочтут из состояния: json.Marshal
// убирает в нём пробелы и пишет < как \u003c, а повтор ищут по его байтам
// (Step.Repeated).
func keyBytes(key json.RawMessage) json.RawMessage {
	if len(key) == 0 {
		return nil
	}
	if out, err := json.Marshal(key); err == nil {
		return out
	}
	return key // не JSON: отказ даст encode
}

// encode — json.Marshal(s), но записи агентов, которые не менялись, — готовыми
// байтами. Запись, которая менялась, с этого мига общая. nil — null (часть
// состояния, cut).
func (s *state) encode() (json.RawMessage, error) {
	out, err := json.Marshal(state{System: s.System, Open: s.Open})
	if err != nil || len(s.Agents) == 0 {
		return out, err
	}
	names := slices.Sorted(maps.Keys(s.Agents))
	size := len(out) + 16
	for _, name := range names {
		u := s.Agents[name]
		if u == nil {
			size += len(name) + 16
			continue
		}
		if u.enc == nil {
			if u.enc, err = json.Marshal(u); err != nil {
				return nil, err
			}
			u.due = u.next()
		}
		size += len(name) + len(u.enc) + 8
	}
	out = append(make(json.RawMessage, 0, size), out[:len(out)-1]...)
	if len(out) > 1 {
		out = append(out, ',')
	}
	out = append(out, `"agents":{`...)
	for i, name := range names {
		if i > 0 {
			out = append(out, ',')
		}
		key, err := json.Marshal(name)
		if err != nil {
			return nil, err
		}
		out = append(append(out, key...), ':')
		if u := s.Agents[name]; u == nil {
			out = append(out, "null"...)
		} else {
			out = append(out, u.enc...)
		}
	}
	return append(out, '}', '}'), nil
}

// next — миг (мс), раньше которого prune в записи ничего не изменит: не забудет
// самое старое и не сложит в корзину действие, которому исполнилась минута. 0 —
// менять есть что уже сейчас.
func (u *usage) next() int64 {
	const minute = int64(time.Minute / time.Millisecond)
	keep := max(u.Keep, minute)
	due := int64(math.MaxInt64)
	until := func(ms int64) { due = min(due, ms+1) }
	width := max(minute, keep/bucketsPerKeep)
	for i, it := range u.Spent {
		until(it.At + keep)
		if i == 0 {
			continue
		}
		if u.Spent[i-1].At > it.At {
			return 0
		}
		if u.Spent[i-1].At/width == it.At/width {
			until(it.At + minute)
		}
	}
	width = readWidth(keep)
	for i, it := range u.Reads {
		until(it.At + keep)
		if i > 0 && u.Reads[i-1].At/width == it.At/width {
			return 0
		}
	}
	for _, at := range u.Alerted {
		until(at + keep)
	}
	for _, q := range u.Asks {
		until(q.At + askKeep.Milliseconds())
	}
	for _, d := range u.Doubts {
		until(d.At + RepeatKeep.Milliseconds())
	}
	for _, x := range u.Answers {
		until(x.At + answersKeep.Milliseconds())
	}
	if due == math.MaxInt64 {
		return 0 // помнить нечего: prune запись уберёт
	}
	return due
}
