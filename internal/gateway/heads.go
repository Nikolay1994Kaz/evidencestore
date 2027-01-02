//go:build unix || windows || js

package gateway

// ПАМЯТЬ О ГОЛОВЕ (DECISIONS, п. 142; P-1018). С головой у шлюза лежит и его
// состояние (states.go), а в нём — расход каждого агента за его окно. Квитанция
// читает голову один раз и пишет дважды, вызов агента — две-три квитанции, и
// шлюз разбирал и собирал всё состояние заново каждый раз: за ночь ответ агенту
// стал дольше на четверть.
//
// Поэтому процесс помнит последние головы, какие прочёл или записал: байты и
// разбор (lastseen). Файл читается, как и раньше, всегда — правда в нём, а не в
// памяти: голову мог сменить другой процесс той же цепочки, человек из копии,
// сам шлюз, вернувший прежнюю. Совпали байты — совпал и разбор.

import (
	"encoding/json"

	"github.com/Nikolay1994Kaz/evidencestore/internal/lastseen"
)

// smallHead — голову короче разбирать дешевле, чем помнить: у шлюза без
// состояния она такая всегда.
const smallHead = 2 << 10

// seenHeads — последние головы процесса: ни State, ни Next в них не правят, их
// только заменяют целиком.
var seenHeads lastseen.Cache[Head]

// parsedHead — для тестов: зовётся, когда голова разбирается из байтов.
var parsedHead func()

// noteHead — голова path теперь такая. data звавший больше не меняет.
func noteHead(path string, data []byte, h Head) {
	if len(data) < smallHead && h.StateBase == "" {
		seenHeads.Forget(path)
		return
	}
	seenHeads.Add(path, data, h)
}

// bytes — json.Marshal(h), но состояние и его часть ложатся, как есть:
// json.Marshal проверял бы и переписывал их при каждой записи. Чужими они не
// бывают: это либо то, что дали Fold и Cut, либо разобранная голова.
func (h Head) bytes() ([]byte, error) {
	part, state, of := h.StatePart, h.State, h.StateOf
	h.StatePart, h.State, h.StateOf = nil, nil, ""
	head, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(head)+len(part)+len(state)+len(of)+48)
	out = append(out, head[:len(head)-1]...)
	if len(part) > 0 {
		out = append(append(out, `,"state_part":`...), part...)
	}
	if len(state) > 0 {
		out = append(append(out, `,"state":`...), state...)
	}
	if of != "" {
		q, err := json.Marshal(of)
		if err != nil {
			return nil, err
		}
		out = append(append(out, `,"state_of":`...), q...)
	}
	return append(out, '}'), nil
}
