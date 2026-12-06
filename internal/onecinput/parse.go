package onecinput

// Разбор текстового формата журнала регистрации 1С «1CV8LOG(ver 2.0)».
//
// Файл — заголовок (BOM, строка «1CV8LOG(ver 2.0)», номер журнала — UUID,
// пустая строка) и значения через «,\r\n». Значение — список {…},
// строка в кавычках (кавычка внутри удвоена) или голый токен (число, буква,
// «53:hex»). Запись дописывается кусками, поэтому значение, которое
// кончается раньше своей закрывающей скобки, — не ошибка, а «ждать ещё».

import (
	"bytes"
	"errors"
	"fmt"
)

// header — первая строка файлов журнала (после BOM).
const header = "1CV8LOG(ver 2.0)"

// maxDepth — глубже значения в журнале не бывают: глубже — не журнал, и
// разбор не уходит в рекурсию без дна.
const maxDepth = 256

// errFormat — байты не в формате журнала.
var errFormat = errors.New("not the 1C event log format")

// value — значение журнала: строка (в кавычках или голый токен) или список.
type value struct {
	s      string
	list   []value
	isList bool
}

// str — строка значения; у списка — пусто.
func (v value) str() string {
	if v.isList {
		return ""
	}
	return v.s
}

// field — i-й элемент списка; нет такого — пустое значение.
func (v value) field(i int) value {
	if !v.isList || i >= len(v.list) {
		return value{}
	}
	return v.list[i]
}

// parseHeader разбирает заголовок файла журнала: номер журнала и где
// начинаются значения. ok == false — заголовок ещё не дописан.
func parseHeader(b []byte) (log string, start int, ok bool, err error) {
	b0 := b
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	skip := len(b0) - len(b)
	line, rest, found := bytes.Cut(b, []byte("\n"))
	if !found {
		if len(b) > len(header)+2 && !bytes.HasPrefix(b, []byte(header)) {
			return "", 0, false, fmt.Errorf("%w: the file does not begin with %q", errFormat, header)
		}
		return "", 0, false, nil
	}
	if string(bytes.TrimRight(line, "\r")) != header {
		return "", 0, false, fmt.Errorf("%w: the file begins with %q, not %q", errFormat, bytes.TrimRight(line, "\r"), header)
	}
	id, _, found := bytes.Cut(rest, []byte("\n"))
	if !found {
		return "", 0, false, nil
	}
	return string(bytes.TrimSpace(id)), skip + len(line) + 1 + len(id) + 1, true, nil
}

// nextValue ищет начало следующего значения верхнего уровня с позиции i:
// пропускает пробелы, переводы строк и запятую между значениями. Отдаёт
// позицию «{» или len(b), если до конца буфера значения нет.
func nextValue(b []byte, i int) (int, error) {
	comma := false
	for ; i < len(b); i++ {
		switch b[i] {
		case ' ', '\t', '\r', '\n':
		case ',':
			if comma {
				return i, fmt.Errorf("%w: two commas between values", errFormat)
			}
			comma = true
		case '{':
			return i, nil
		default:
			return i, fmt.Errorf("%w: %q where a value should begin", errFormat, b[i])
		}
	}
	return len(b), nil
}

// parseValue разбирает значение с позиции i. ok == false — буфер кончился
// раньше значения: запись ещё пишется.
func parseValue(b []byte, i int) (v value, next int, ok bool, err error) {
	return parse(b, i, 0)
}

func parse(b []byte, i, depth int) (value, int, bool, error) {
	if depth > maxDepth {
		return value{}, i, false, fmt.Errorf("%w: values nested deeper than %d", errFormat, maxDepth)
	}
	if i >= len(b) {
		return value{}, i, false, nil
	}
	switch b[i] {
	case '{':
		// Запись верхнего уровня — около двадцати полей, вложенные — по
		// нескольку: место сразу, без перекладывания при росте.
		v := value{isList: true, list: make([]value, 0, listCap(depth))}
		i++
		for {
			i = skipSpace(b, i)
			if i >= len(b) {
				return value{}, i, false, nil
			}
			if b[i] == '}' {
				return v, i + 1, true, nil
			}
			if len(v.list) > 0 {
				if b[i] != ',' {
					return value{}, i, false, fmt.Errorf("%w: %q between the values of a list", errFormat, b[i])
				}
				i = skipSpace(b, i+1)
				if i >= len(b) {
					return value{}, i, false, nil
				}
			}
			e, next, ok, err := parse(b, i, depth+1)
			if err != nil || !ok {
				return value{}, next, ok, err
			}
			v.list = append(v.list, e)
			i = next
		}
	case '"':
		var s []byte
		j := i + 1
		if k := bytes.IndexByte(b[j:], '"'); k >= 0 && j+k+1 < len(b) && b[j+k+1] != '"' {
			return value{s: string(b[j : j+k])}, j + k + 1, true, nil
		}
		for {
			k := bytes.IndexByte(b[j:], '"')
			if k < 0 {
				return value{}, len(b), false, nil
			}
			k += j
			if k+1 >= len(b) {
				// Кавычка последняя в буфере: удвоенная она или закрывающая —
				// скажет следующий байт.
				return value{}, len(b), false, nil
			}
			s = append(s, b[j:k]...)
			if b[k+1] == '"' {
				s = append(s, '"')
				j = k + 2
				continue
			}
			return value{s: string(s)}, k + 1, true, nil
		}
	case '}', ',':
		return value{}, i, false, fmt.Errorf("%w: %q where a value should be", errFormat, b[i])
	default:
		j := i
		for j < len(b) && b[j] != ',' && b[j] != '}' && b[j] != '\r' && b[j] != '\n' {
			j++
		}
		if j >= len(b) {
			return value{}, j, false, nil
		}
		return value{s: string(bytes.TrimSpace(b[i:j]))}, j, true, nil
	}
}

func listCap(depth int) int {
	if depth == 0 {
		return 20
	}
	return 4
}

func skipSpace(b []byte, i int) int {
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\r' || b[i] == '\n') {
		i++
	}
	return i
}

// recordStart — с этого начинается запись файла .lgp: «{» и 14 цифр времени.
func recordStart(b []byte, i int) bool {
	if i+16 > len(b) || b[i] != '{' || b[i+15] != ',' {
		return false
	}
	for _, c := range b[i+1 : i+15] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// resync ищет после испорченного места начало следующей записи: перевод
// строки, «{» и 14 цифр времени. -1 — в буфере его нет.
func resync(b []byte, i int) int {
	for {
		k := bytes.Index(b[i:], []byte("\n{"))
		if k < 0 {
			return -1
		}
		i += k + 1
		if i+16 > len(b) {
			return -1
		}
		if recordStart(b, i) {
			return i
		}
	}
}

// quoted — место k внутри строки в кавычках, если читать значение с j. В
// формате журнала кавычка бывает только в строке — открывает её, закрывает
// или удвоена внутри, — так что внутри строки место, до которого кавычек
// нечётное число.
func quoted(b []byte, j, k int) bool {
	return bytes.Count(b[j:k], []byte{'"'})%2 == 1
}

// statusAt — где в записи буква статуса транзакции; -1 — её нет.
func statusAt(raw []byte) int {
	if k := bytes.IndexByte(raw, ','); k >= 0 && k+1 < len(raw) {
		switch raw[k+1] {
		case 'N', 'U', 'C', 'R':
			return k + 1
		}
	}
	return -1
}

// normalize — запись без буквы статуса транзакции: 1С правит её на месте,
// когда транзакция кончается (U → C или R), и отпечаток прочитанного от этой
// правки не меняется. Буква — сразу за первой запятой.
func normalize(raw []byte) []byte {
	out := bytes.Clone(raw)
	if k := statusAt(out); k >= 0 {
		out[k] = '?'
	}
	return out
}
