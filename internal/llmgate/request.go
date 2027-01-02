package llmgate

// Разбор тела запроса — только ради квитанции: какая модель, сколько
// сообщений и что нового сказал отправитель. Дальше идут те же байты, что
// пришли: разбор ничего не меняет, а тело, которое не разобралось, уходит как
// есть (в квитанции — unparsed, размер и хэш). Одно исключение — имя модели у
// запроса, который уходит к локальной модели маршрута под её именем
// (withModel, в квитанции — model_sent). Здесь — формат Anthropic Messages и
// общее; форматы OpenAI — в openai.go.

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/Nikolay1994Kaz/evidencestore/internal/prompttext"
)

// parsedRequest — что шлюз понял из тела запроса.
type parsedRequest struct {
	OK       bool
	Model    string
	Stream   bool
	Messages int
	// Text — новый текст отправителя (role "user"), не длиннее maxText;
	// TextCut — текст обрезан.
	Text    string
	TextCut bool
	// Said — он же для поиска номера задачи (tickets.find): куски — сообщения
	// и блоки — через saidBreak, без пересказа прежнего разговора. В квитанцию
	// не идёт.
	Said string
	// ToolResults — результаты инструментов среди нового: число и размер их
	// содержимого в теле. Само содержимое в квитанцию не идёт.
	ToolResults     int
	ToolResultBytes int64
	// Actions — номера действий esmcp в этих результатах (actionids.go).
	Actions []string
}

// parseRequest разбирает тело запроса вида k.
func parseRequest(k kind, body []byte, maxText int) parsedRequest {
	switch k {
	case kindChat:
		return parseChat(body, maxText)
	case kindResponses:
		return parseResponses(body, maxText)
	}
	return parseMessages(body, maxText)
}

// maxItems — больше элементов во всех массивах одного тела (сообщения,
// элементы разговора, куски содержимого) шлюз не разбирает: столько не
// бывает и в самом долгом сеансе. Массив разбирается по одному элементу и
// в память целиком не разворачивается: тело из миллионов пустых {}
// раздувало память шлюза в сотни раз против тела — до гигабайт на один
// запрос (проверка ветки, 30.11).
const maxItems = 100_000

var (
	errTooMany  = errors.New("llmgate: too many items to read")
	errNotArray = errors.New("llmgate: not an array")
	errBadJSON  = errors.New("llmgate: broken JSON")
)

// walker — разбор одного тела: общий счёт элементов всех его массивов.
type walker struct{ seen int }

// items отдаёт each элементы массива JSON raw — куски самого raw, без копий:
// ни массива кусков, ни буфера под элемент. json.Decoder так не может: он
// копирует элемент в свой буфер и ещё раз в RawMessage, и одно большое
// сообщение на пробе раздувалось в 11 раз против тела. raw — проверенный
// JSON: его вырезал json.Unmarshal, а тот сначала проверяет всё тело; на
// испорченном items не падает, а отвечает errBadJSON. n — сколько элементов
// отдано; null или пусто — ни одного. err — errTooMany (элементов тела
// больше maxItems), errNotArray или errBadJSON.
func (wk *walker) items(raw json.RawMessage, each func(el json.RawMessage)) (n int, err error) {
	i := skipSpace(raw, 0)
	switch {
	case i == len(raw):
		return 0, nil
	case raw[i] != '[':
		if string(bytes.TrimSpace(raw)) == "null" {
			return 0, nil
		}
		return 0, errNotArray
	}
	if i = skipSpace(raw, i+1); i < len(raw) && raw[i] == ']' {
		return 0, nil
	}
	for {
		end, ok := valueEnd(raw, i)
		if !ok {
			return n, errBadJSON
		}
		if wk.seen >= maxItems {
			return n, errTooMany
		}
		wk.seen++
		n++
		each(raw[i:end])
		if i = skipSpace(raw, end); i == len(raw) {
			return n, errBadJSON
		}
		switch raw[i] {
		case ',':
			i = skipSpace(raw, i+1)
		case ']':
			return n, nil
		default:
			return n, errBadJSON
		}
	}
}

func skipSpace(b []byte, i int) int {
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\n' || b[i] == '\r') {
		i++
	}
	return i
}

// valueEnd — где кончается значение JSON, начатое в b[i]: строка, объект или
// массив (вложенные и строки в них учтены) или число, true, false, null.
// ok == false — в b значение не кончается.
func valueEnd(b []byte, i int) (end int, ok bool) {
	if i >= len(b) {
		return 0, false
	}
	switch b[i] {
	case '"':
		return stringEnd(b, i)
	case '{', '[':
		depth := 0
		for i < len(b) {
			switch b[i] {
			case '"':
				if i, ok = stringEnd(b, i); !ok {
					return 0, false
				}
				continue
			case '{', '[':
				depth++
			case '}', ']':
				if depth--; depth == 0 {
					return i + 1, true
				}
			}
			i++
		}
		return 0, false
	}
	start := i
	for ; i < len(b); i++ {
		switch b[i] {
		case ',', ']', '}', ' ', '\t', '\n', '\r':
			return i, i > start
		}
	}
	return i, i > start
}

// stringEnd — где кончается строка JSON, начатая кавычкой в b[i].
func stringEnd(b []byte, i int) (end int, ok bool) {
	for i++; i < len(b); i++ {
		switch b[i] {
		case '\\':
			i++ // экранированный знак — любой, и кавычка
		case '"':
			return i + 1, true
		}
	}
	return 0, false
}

// Строки тела раскодируются только настолько, насколько они идут в
// квитанцию. encoding/json раскодирует строку целиком, и испорченный байт
// становится тремя (U+FFFD), а буфер растёт удвоением: текст в 40 МиБ из
// таких байтов раздувал разбор до 11 тел сверх тела, а модель в 20 МиБ
// держала 60 МиБ до конца ответа (проверка ветки, второй заход 30.11).
// Поэтому текст и модель — rawText (строка как есть) и textOf (раскодировано
// начало), роли и виды кусков — word (короткая строка).

var errNotString = errors.New("llmgate: not a string")

// rawText — строка JSON как есть, без раскодирования; не строка и не null —
// ошибка, как у поля string.
type rawText []byte

func (t *rawText) UnmarshalJSON(b []byte) error {
	switch {
	case string(b) == "null":
		*t = nil
	case len(b) == 0 || b[0] != '"':
		return errNotString
	default:
		*t = append((*t)[:0], b...)
	}
	return nil
}

// word — короткая строка JSON: роль, вид куска или элемента. Длиннее maxWord
// байт — longWord, не равный ни одному слову API; не строка и не null —
// ошибка, как у поля string.
type word string

const (
	maxWord  = 64
	longWord = word("\x00long")
)

func (w *word) UnmarshalJSON(b []byte) error {
	switch {
	case string(b) == "null":
		*w = ""
	case len(b) == 0 || b[0] != '"':
		return errNotString
	case len(b) > maxWord:
		*w = longWord
	default:
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*w = word(s)
	}
	return nil
}

// textOf — строка JSON raw как текст: раскодировано только начало, которого
// хватит на max байт текста и на признак обрезки (дальше лишнее отрежет
// limited или clipUTF8). null — пустой текст; ok == false — raw не строка и
// не null. raw — проверенный JSON (его вырезал json.Unmarshal из тела, а тот
// сначала проверяет всё тело); на испорченном textOf не падает.
func textOf(raw []byte, max int) (s string, ok bool) {
	raw = bytes.TrimSpace(raw)
	if string(raw) == "null" {
		return "", true
	}
	if len(raw) < 2 || raw[0] != '"' {
		return "", false
	}
	// Байт текста стоит не больше шести байтов JSON (\u0041), а срез портит
	// лишь последний знак (суррогатная пара, разрезанная пополам): начала в
	// 6·max+64 байта хватает на max байт текста с запасом.
	if limit := 6*max + 64; len(raw) > limit {
		i := 1
		for i < limit && i < len(raw)-1 {
			switch {
			case raw[i] != '\\':
				i++
			case i+1 < len(raw) && raw[i+1] == 'u':
				i += 6
			default:
				i += 2
			}
		}
		// Посреди знака UTF-8 не резать: знак — не длиннее четырёх байт, и
		// шагов вперёд не больше трёх. Без предела строка из одних байтов
		// продолжения (0x80–0xBF) уводила срез к концу, и строка
		// раскодировалась целиком (проверка ветки, третий заход 30.11).
		for k := 0; k < 3 && i < len(raw)-1 && raw[i]&0xC0 == 0x80; k++ {
			i++
		}
		if i < len(raw)-1 {
			raw = append(raw[:i:i], '"')
		}
	}
	if json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

// modelOf — имя модели для квитанции: не длиннее 256 байт.
func modelOf(raw rawText) string {
	s, _ := textOf(raw, 256)
	return clipUTF8(s, 256)
}

// lookBack — в скольких последних сообщениях искать сообщение отправителя:
// за ним могут стоять служебные (role "system" посреди разговора).
const lookBack = 8

// parseMessages — запрос Anthropic Messages: новое от отправителя — его
// последнее сообщение (текстовые блоки и результаты инструментов в нём).
func parseMessages(body []byte, maxText int) parsedRequest {
	var top struct {
		Model    rawText         `json:"model"`
		Stream   bool            `json:"stream"`
		Messages json.RawMessage `json:"messages"`
	}
	if err := json.Unmarshal(body, &top); err != nil {
		return parsedRequest{}
	}
	// Последние lookBack сообщений — по кругу: весь разговор в память не
	// разворачивается.
	var wk walker
	var last [lookBack]json.RawMessage
	k := 0
	n, err := wk.items(top.Messages, func(el json.RawMessage) { last[k%lookBack] = el; k++ })
	if err != nil {
		return parsedRequest{}
	}
	p := parsedRequest{OK: true, Model: modelOf(top.Model), Stream: top.Stream, Messages: n}
	for i := n - 1; i >= 0 && i >= n-lookBack; i-- {
		var m struct {
			Role    word            `json:"role"`
			Content json.RawMessage `json:"content"`
		}
		if json.Unmarshal(last[i%lookBack], &m) != nil || m.Role != "user" {
			continue
		}
		text, said := limited{max: maxText}, saidText{max: maxText}
		if s, ok := textOf(m.Content, maxText); ok {
			text.add(s)
			said.add(s)
		} else {
			_, err := wk.items(m.Content, func(el json.RawMessage) {
				var b struct {
					Type    word            `json:"type"`
					Text    rawText         `json:"text"`
					Content json.RawMessage `json:"content"`
				}
				if json.Unmarshal(el, &b) != nil {
					return
				}
				switch b.Type {
				case "text":
					if len(text.b) > 0 {
						text.add("\n")
					}
					s, _ := textOf(b.Text, maxText)
					text.add(s)
					said.add(s)
				case "tool_result":
					p.ToolResults++
					p.ToolResultBytes += int64(len(b.Content))
					p.Actions = addActions(p.Actions, b.Content)
				}
			})
			if errors.Is(err, errTooMany) {
				return parsedRequest{}
			}
			// Содержимое другого вида — не текст.
		}
		p.Text, p.TextCut, p.Said = text.String(), text.cut, said.String()
		break
	}
	return p
}

// limited — текст не длиннее max байт; лишнее отбрасывается, cut это помнит, all — сколько
// байт пришло всего.
type limited struct {
	b   []byte
	max int
	cut bool
	all int64
}

func (l *limited) add(s string) {
	l.all += int64(len(s))
	room := l.max - len(l.b)
	if len(s) > room {
		l.cut = true
		s = clipUTF8(s, max(room, 0))
	}
	l.b = append(l.b, s...)
}

// saidText — слова отправителя, кусок за куском (parsedRequest.Said). Кусков
// несколько у вопроса, посланного вслед прерванному, и у Codex после сжатия
// разговора: прежние вопросы лежат перед новым. Нужнее последние: сверх max
// байт уходят первые.
type saidText struct {
	parts  []string
	n, max int
}

// saidBreak разделяет куски. Он — пробельный знак для prompttext.Person:
// предупреждение о команде, которую Claude Code выполнил сам, и сама команда
// лежат в соседних блоках.
const saidBreak = "\f"

// add добавляет кусок, если он — не пересказ прежнего разговора: его после
// сжатия истории клиент кладёт сообщением человека, а писала модель.
func (t *saidText) add(s string) {
	if s == "" || prompttext.Retold(s) {
		return
	}
	s = clip(s, t.max)
	t.parts = append(t.parts, s)
	for t.n += len(s); t.n > t.max; t.parts = t.parts[1:] {
		t.n -= len(t.parts[0])
	}
}

func (t *saidText) String() string { return strings.Join(t.parts, saidBreak) }

func (l *limited) String() string { return string(l.b) }

// clipUTF8 — начало строки не длиннее n байт, без половины знака на конце.
func clipUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// withModel — тело запроса с другим именем модели: меняется значение ключа
// "model" верхнего объекта (каждого, если ключ назван не раз), остальное —
// байт в байт. ok нет — тело не объект JSON или ключа в нём нет: оно уходит
// как есть. Так запрос уходит к локальной модели маршрута под её именем
// (Route.PrivateModel).
func withModel(body []byte, model string) (out []byte, ok bool) {
	name, err := json.Marshal(model)
	if err != nil {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, false
	}
	last := 0
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return nil, false
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, false
		}
		// Значение кончается там, где остановился разбор; его начало — на
		// длину значения раньше (пробелы и двоеточие перед ним в v не входят).
		end := int(dec.InputOffset())
		start := end - len(v)
		if key, _ := k.(string); key != "model" {
			continue
		}
		if start < last || end > len(body) || !bytes.Equal(body[start:end], v) {
			return nil, false
		}
		out = append(append(out, body[last:start]...), name...)
		last, ok = end, true
	}
	// Скобка объекта — и после неё ничего, кроме пробелов.
	if _, err := dec.Token(); err != nil || !ok {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return append(out, body[last:]...), true
}
