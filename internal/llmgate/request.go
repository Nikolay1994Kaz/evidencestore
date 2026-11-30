package llmgate

// Разбор тела запроса — только ради квитанции: какая модель, сколько
// сообщений и что нового сказал отправитель. Дальше идут те же байты, что
// пришли: разбор ничего не меняет, а тело, которое не разобралось, уходит как
// есть (в квитанции — unparsed, размер и хэш). Здесь — формат Anthropic
// Messages и общее; форматы OpenAI — в openai.go.

import (
	"bytes"
	"encoding/json"
	"errors"
	"unicode/utf8"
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
	// ToolResults — результаты инструментов среди нового: число и размер их
	// содержимого в теле. Само содержимое в квитанцию не идёт.
	ToolResults     int
	ToolResultBytes int64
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

// lookBack — в скольких последних сообщениях искать сообщение отправителя:
// за ним могут стоять служебные (role "system" посреди разговора).
const lookBack = 8

// parseMessages — запрос Anthropic Messages: новое от отправителя — его
// последнее сообщение (текстовые блоки и результаты инструментов в нём).
func parseMessages(body []byte, maxText int) parsedRequest {
	var top struct {
		Model    string          `json:"model"`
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
	p := parsedRequest{OK: true, Model: clipUTF8(top.Model, 256), Stream: top.Stream, Messages: n}
	for i := n - 1; i >= 0 && i >= n-lookBack; i-- {
		var m struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		}
		if json.Unmarshal(last[i%lookBack], &m) != nil || m.Role != "user" {
			continue
		}
		text := limited{max: maxText}
		var s string
		if json.Unmarshal(m.Content, &s) == nil {
			text.add(s)
		} else {
			_, err := wk.items(m.Content, func(el json.RawMessage) {
				var b struct {
					Type    string          `json:"type"`
					Text    string          `json:"text"`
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
					text.add(b.Text)
				case "tool_result":
					p.ToolResults++
					p.ToolResultBytes += int64(len(b.Content))
				}
			})
			if errors.Is(err, errTooMany) {
				return parsedRequest{}
			}
			// Содержимое другого вида — не текст.
		}
		p.Text, p.TextCut = text.String(), text.cut
		break
	}
	return p
}

// limited — текст не длиннее max байт; лишнее отбрасывается, cut это помнит.
type limited struct {
	b   []byte
	max int
	cut bool
}

func (l *limited) add(s string) {
	room := l.max - len(l.b)
	if len(s) > room {
		l.cut = true
		s = clipUTF8(s, max(room, 0))
	}
	l.b = append(l.b, s...)
}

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
