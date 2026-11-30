package llmgate

// Разбор тела запроса — только ради квитанции: какая модель, сколько
// сообщений и что нового сказал отправитель. Дальше идут те же байты, что
// пришли: разбор ничего не меняет, а тело, которое не разобралось, уходит как
// есть (в квитанции — unparsed, размер и хэш). Здесь — формат Anthropic
// Messages и общее; форматы OpenAI — в openai.go.

import (
	"encoding/json"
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

// lookBack — в скольких последних сообщениях искать сообщение отправителя:
// за ним могут стоять служебные (role "system" посреди разговора).
const lookBack = 8

// parseMessages — запрос Anthropic Messages: новое от отправителя — его
// последнее сообщение (текстовые блоки и результаты инструментов в нём).
func parseMessages(body []byte, maxText int) parsedRequest {
	var top struct {
		Model    string            `json:"model"`
		Stream   bool              `json:"stream"`
		Messages []json.RawMessage `json:"messages"`
	}
	if err := json.Unmarshal(body, &top); err != nil {
		return parsedRequest{}
	}
	p := parsedRequest{OK: true, Model: clipUTF8(top.Model, 256), Stream: top.Stream, Messages: len(top.Messages)}
	for i := len(top.Messages) - 1; i >= 0 && i >= len(top.Messages)-lookBack; i-- {
		var m struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		}
		if json.Unmarshal(top.Messages[i], &m) != nil || m.Role != "user" {
			continue
		}
		text := limited{max: maxText}
		var s string
		if json.Unmarshal(m.Content, &s) == nil {
			text.add(s)
		} else {
			var blocks []struct {
				Type    string          `json:"type"`
				Text    string          `json:"text"`
				Content json.RawMessage `json:"content"`
			}
			if json.Unmarshal(m.Content, &blocks) != nil {
				break
			}
			for _, b := range blocks {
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
			}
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
