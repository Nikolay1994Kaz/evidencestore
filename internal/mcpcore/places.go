package mcpcore

// СКОЛЬКО СОЕДИНЕНИЙ С СИСТЕМОЙ У АГЕНТОВ РАЗОМ (DECISIONS, п. 172).
//
// У каждого агента своё соединение, и держится оно между вызовами: следующий не ждёт
// входа. Пока агентов было несколько, это ничего не стоило. В чате агент — каждый
// сотрудник: шестьдесят человек спросили о базе разом, и сервер занял все сто соединений,
// какие PostgreSQL даёт по умолчанию. Отказ получили не только они, а всякая программа
// компании, которой эта база нужна.
//
// С HTTPConfig.MaxOpen соединение открыто не больше чем у стольких агентов. Место держит
// тот, у кого оно открыто, и между вызовами тоже. Понадобилось другому — закрывается то,
// что простояло без вызовов дольше всех (evict): агент этого не заметит, следующий его
// вызов откроет новое. Простаивающих нет — вызов ждёт, пока кончится чужой (enter), но не
// дольше placeWait.

import (
	"context"
	"errors"
	"time"
)

// placeWait — сколько вызов ждёт соединения. Переменная — для тестов.
var placeWait = time.Minute

// errCrowd — соединения не освободилось за placeWait: вызов не начался.
var errCrowd = errors.New("other agents have held all the connections of this server to the system for a minute: nothing was done; try again later")

// enter — место для соединения агента s. Зовётся в его очередь (take), перед самим
// вызовом. Ошибка — места нет, и очередь по-прежнему за вызовом.
func (h *HTTP) enter(ctx context.Context, s *agentSession) error {
	if h.places == nil || s.open {
		return nil
	}
	// Сначала назваться ждущим, потом искать простаивающих: вызов, который кончится
	// между этими двумя делами, увидит ждущего сам (leave).
	h.crowd.Add(1)
	defer h.crowd.Add(-1)
	for h.evict() {
		select {
		case h.places <- struct{}{}:
			s.open = true
			return nil
		default: // успел другой
		}
	}
	late := time.NewTimer(placeWait)
	defer late.Stop()
	select {
	case h.places <- struct{}{}:
		s.open = true
		return nil
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-h.drain:
		return errStopping
	case <-late.C:
		return errCrowd
	}
}

// evict — чтобы место было: нет свободного — закрывается соединение, которое простояло без
// вызовов дольше всех. false — все заняты вызовами.
func (h *HTTP) evict() bool {
	if len(h.places) < cap(h.places) {
		return true
	}
	var old *agentSession
	for _, s := range h.list() {
		select {
		case s.turn <- struct{}{}:
		default:
			continue // вызов идёт
		}
		if !s.open || old != nil && !s.used.Before(old.used) {
			<-s.turn
			continue
		}
		if old != nil {
			<-old.turn
		}
		old = s
	}
	if old == nil {
		return false
	}
	h.shut(old)
	<-old.turn
	return true
}

// shut закрывает соединение агента s и отдаёт его место. В его очередь.
func (h *HTTP) shut(s *agentSession) {
	s.core.Close()
	if s.open {
		s.open = false
		<-h.places
	}
}

// leave — вызов агента s кончился: очередь его свободна. Соединение остаётся у агента,
// если оно открыто и никому другому не нужно.
func (h *HTTP) leave(s *agentSession) {
	if s.open && (s.core.Idle() || h.crowd.Load() > 0) {
		h.shut(s)
	}
	<-s.turn
	if h.places != nil && h.crowd.Load() > 0 {
		h.evict() // пришёл, пока место отдавалось, и застал этого агента ещё за вызовом
	}
}

// list — агенты, у которых здесь были вызовы.
func (h *HTTP) list() []*agentSession {
	h.mu.Lock()
	defer h.mu.Unlock()
	list := make([]*agentSession, 0, len(h.sessions))
	for _, s := range h.sessions {
		list = append(list, s)
	}
	return list
}
