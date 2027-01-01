package llmgate

// Правка строк внутри JSON без пересборки: меняются только названные строки, все
// остальные байты — пробелы, порядок ключей, числа — остаются, как пришли. Так шлюз
// ставит метки в запрос (labels.go) и значения в ответ (labels_answer.go).

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
)

// Виды jsonToken.
const (
	tokString = 's' // строка-значение
	tokKey    = 'k' // ключ объекта
	tokNumber = 'n' // число; true, false и null обходу не нужны
	tokOpen   = '[' // начало объекта или массива
	tokClose  = ']' // его конец
)

// jsonToken — кусок JSON-тела и его место.
type jsonToken struct {
	kind byte
	// path — ключи и номера от корня до этого значения; у ключа — он сам последним.
	// Живёт, пока идёт вызов.
	path []string
	// start, end — байты записи в теле: у строки — с кавычками.
	start, end int
	text       string // раскрытая строка или число
	array      bool   // у tokOpen и tokClose: массив, а не объект
}

// at — путь куска — ровно want; «*» — любой ключ или номер.
func (t *jsonToken) at(want ...string) bool {
	if len(t.path) != len(want) {
		return false
	}
	for i, w := range want {
		if w != "*" && t.path[i] != w {
			return false
		}
	}
	return true
}

// eachJSON отдаёт f куски тела raw по порядку. ok false — raw не JSON или вложено
// глубже maxNesting: f мог успеть увидеть начало.
func eachJSON(raw []byte, f func(t *jsonToken)) (ok bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	type frame struct {
		array, wantKey bool
		n              int // сколько элементов массива уже началось
	}
	var stack []frame
	var path []string // место каждой открытой скобки: её нынешний ключ или номер
	prev, tokens := 0, 0
	var t jsonToken
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return tokens > 0 && len(stack) == 0
		}
		if err != nil {
			return false
		}
		tokens++
		t = jsonToken{start: prev, end: int(dec.InputOffset())}
		for t.start < t.end && bytes.IndexByte([]byte(" \t\r\n,:"), raw[t.start]) >= 0 {
			t.start++
		}
		prev = t.end
		d, isDelim := tok.(json.Delim)
		closes := isDelim && (d == '}' || d == ']')
		if closes {
			if len(stack) == 0 {
				return false
			}
			t.kind, t.array, t.path = tokClose, stack[len(stack)-1].array, path[:len(path)-1]
			stack, path = stack[:len(stack)-1], path[:len(path)-1]
			f(&t)
		} else {
			if n := len(stack); n > 0 {
				switch top := &stack[n-1]; {
				case top.array:
					path[n-1] = strconv.Itoa(top.n)
					top.n++
				case top.wantKey:
					top.wantKey = false
					path[n-1] = tok.(string)
					t.kind, t.text, t.path = tokKey, path[n-1], path
					f(&t)
					continue
				}
			}
			t.path = path
			switch v := tok.(type) {
			case json.Delim:
				if len(stack) >= maxNesting {
					return false
				}
				t.kind, t.array = tokOpen, v == '['
				f(&t)
				stack = append(stack, frame{array: t.array, wantKey: !t.array})
				path = append(path, "")
				continue
			case string:
				t.kind, t.text = tokString, v
				f(&t)
			case json.Number:
				t.kind, t.text = tokNumber, v.String()
				f(&t)
			}
		}
		// Значение кончилось: объект, в котором оно стоит, ждёт следующий ключ.
		if n := len(stack); n > 0 && !stack[n-1].array {
			stack[n-1].wantKey = true
		}
	}
}

// jsonEdit — место тела и что встаёт вместо него.
type jsonEdit struct {
	start, end int
	with       []byte
}

// editJSON — raw с правками по порядку мест.
func editJSON(raw []byte, edits []jsonEdit) []byte {
	n := len(raw)
	for _, e := range edits {
		n += len(e.with) - (e.end - e.start)
	}
	out := make([]byte, 0, max(n, 0))
	at := 0
	for _, e := range edits {
		out = append(append(out, raw[at:e.start]...), e.with...)
		at = e.end
	}
	return append(out, raw[at:]...)
}

// rewriteJSON меняет строки и ключи raw: f отдаёт новый текст куска и менять ли его.
// ok false — raw не JSON.
func rewriteJSON(raw []byte, f func(t *jsonToken) (string, bool)) (out []byte, ok bool) {
	var edits []jsonEdit
	ok = eachJSON(raw, func(t *jsonToken) {
		if t.kind != tokString && t.kind != tokKey {
			return
		}
		if s, changed := f(t); changed {
			edits = append(edits, jsonEdit{t.start, t.end, jsonText(s)})
		}
	})
	if !ok || len(edits) == 0 {
		return raw, ok
	}
	return editJSON(raw, edits), true
}

// jsonText — строка s записью JSON, с кавычками; <, > и & остаются собой.
func jsonText(s string) []byte {
	b, _ := marshalText(s) // строка кодируется всегда
	return b
}
