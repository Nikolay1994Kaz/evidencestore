package llmgate

// Действие в базе — рядом с запросом (DECISIONS, п. 126). Сервер esmcp на
// каждое изменение (execute, undo_apply) отвечает агенту номером действия —
// тем же, что в его собственных квитанциях. Клиент несёт этот ответ модели
// следующим запросом, результатом инструмента, и он проходит через шлюз.
// Содержимого результатов квитанция не держит — только размер, но номер
// действия шлюз в ней записывает (tool_results.actions): по нему страница
// руководителя связывает вопрос человека с тем, что изменилось в базе, без
// догадок по времени.
//
// Берётся номер действия, которое этот вызов сделал (или пробовал: отказ и
// ошибка — тоже ответ с номером), а не любой номер в тексте: в списке прежних
// действий (actions) и в сверке отката (undo_preview) — чужие этому запросу.
// Как бы номер ни попал в квитанцию — в файле, который агент прочёл, в ответе
// другого сервера, — страница ищет его среди квитанций самого esmcp: действия,
// которого там нет, она не покажет.

import (
	"bytes"
	"slices"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// maxActions — номеров действий на квитанцию: клиент шлёт результаты
// нескольких вызовов разом, но не десятков.
const maxActions = 20

// addActions добавляет к ids номера действий esmcp из результата инструмента
// raw — JSON, как он пришёл: ответ сервера лежит в нём строкой, а у клиента,
// который зовёт серверы из своего кода (Codex, exec), — строкой в строке, и
// сколько перед кавычкой обратных черт, заранее не знать.
func addActions(ids []string, raw []byte) []string {
	for off := 0; len(ids) < maxActions; {
		i := bytes.Index(raw[off:], []byte("Z-"))
		if i < 0 {
			break
		}
		from := off + i - gateway.ActionIDZ
		off += i + 2
		if from < 0 || from+gateway.ActionIDLen > len(raw) {
			continue
		}
		id := string(raw[from : from+gateway.ActionIDLen])
		if gateway.IsActionID(id) && ownAction(raw[:from], raw[from+gateway.ActionIDLen:]) && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids
}

// jsonQuotes — чем окружено значение в JSON (и в печати объекта у клиента):
// кавычка, при строке в строке — с обратными чертами.
const jsonQuotes = "\\\"'"

// ownKeys — какой ключ стоит за action_id в ответах серверов на само действие
// (ключи JSON у них по алфавиту).
var ownKeys = []string{"after", "changes", "note", "outcome"}

// ownAction — номер, вокруг которого стоят before и after, — ответ на само
// действие:
//
//   - {"action_id":"…","outcome":… — execute PostgreSQL; у 1С следом changes,
//     у систем с HTTP API — after, а где есть что пояснить — note (ownKeys);
//   - "undo_action_id":"…" — undo_apply;
//   - «action … was refused», «undo … was refused» и прочие слова отказа.
//
// {"action_id":"…","agent":… — это список прежних действий, а
// "already_as_before" следом — сверка отката: номер там не этого вызова.
func ownAction(before, after []byte) bool {
	const space = " \t\r\n"
	if key := bytes.TrimRight(before, jsonQuotes); len(key) < len(before) {
		key = bytes.TrimRight(key, space)
		if !bytes.HasSuffix(key, []byte(":")) {
			return false
		}
		key = bytes.TrimRight(bytes.TrimRight(key[:len(key)-1], space), jsonQuotes)
		switch {
		case bytes.HasSuffix(key, []byte("undo_action_id")):
			return true
		case bytes.HasSuffix(key, []byte("action_id")):
			next := nextKey(after)
			return slices.ContainsFunc(ownKeys, func(k string) bool {
				rest, ok := bytes.CutPrefix(next, []byte(k))
				return ok && len(rest) > 0 && bytes.IndexByte([]byte(jsonQuotes+":"), rest[0]) >= 0
			})
		}
		return false
	}
	word := []byte("action ")
	if bytes.HasSuffix(before, []byte("undo ")) {
		word = []byte("undo ")
	}
	lead, ok := bytes.CutSuffix(before, word)
	// «the undo of action … did not run» — о действии, которое откатывали.
	if !ok || bytes.HasSuffix(lead, []byte(" of ")) || bytes.HasSuffix(lead, []byte(" the ")) {
		return false
	}
	for _, s := range []string{" was refused", " failed", " did not run", " changed nothing", " is ", " left the ", ":"} {
		if bytes.HasPrefix(after, []byte(s)) {
			return true
		}
	}
	return false
}

// nextKey — b со следующего ключа объекта: без кавычек, запятой, пробелов и
// перевода строки печати с отступами — и самого, и записанного как «\n».
func nextKey(b []byte) []byte {
	escaped := false
	for ; len(b) > 0; b = b[1:] {
		switch c := b[0]; {
		case c == '\\':
			escaped = true
		case escaped && (c == 'n' || c == 'r' || c == 't'), bytes.IndexByte([]byte("\"', \t\r\n"), c) >= 0:
			escaped = false
		default:
			return b
		}
	}
	return b
}

// ActionsIn — номера действий esmcp, которые шлюз возьмёт из результата
// инструмента raw (JSON, как он пришёл от клиента).
func ActionsIn(raw []byte) []string { return addActions(nil, raw) }
