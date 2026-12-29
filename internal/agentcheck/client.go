package agentcheck

// Запрос к модели, как его шлёт чат: Chat Completions потоком, с инструментами.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Message — сообщение разговора.
type Message struct {
	Role       string     `json:"role"`
	Content    string     `json:"content"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
}

// ToolCall — просьба модели вызвать инструмент.
type ToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

// Tool — инструмент, который модели предлагают.
type Tool struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Parameters  any    `json:"parameters"`
}

// Client — API модели: URL — адрес до /chat/completions, Header — что идёт с каждым
// запросом (токен службы, почта человека).
type Client struct {
	URL, Model string
	Header     http.Header
	HTTP       *http.Client
}

// maxAnswer — ответ длиннее модель на учебное задание не даёт.
const maxAnswer = 4 << 20

// Ask — один запрос: ответ модели, её слова и вызовы.
func (c *Client) Ask(ctx context.Context, messages []Message, tools []Tool) (Message, error) {
	type fn struct {
		Type     string `json:"type"`
		Function Tool   `json:"function"`
	}
	list := make([]fn, len(tools))
	for i, t := range tools {
		list[i] = fn{"function", t}
	}
	body, err := json.Marshal(map[string]any{"model": c.Model, "messages": messages, "tools": list, "stream": true})
	if err != nil {
		return Message{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.URL, "/")+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return Message{}, err
	}
	for k, v := range c.Header {
		req.Header[k] = v
	}
	req.Header.Set("Content-Type", "application/json")
	// Ответ «иди туда» — отказ, а не дорога: чужому серверу ушли бы и токен, и почта
	// (Go снимает по пути только Authorization; P-1184).
	hc := *c.HTTP
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(req)
	if err != nil {
		return Message{}, err
	}
	defer resp.Body.Close()
	in := io.LimitReader(resp.Body, maxAnswer)
	if u, err := resp.Location(); err == nil && resp.StatusCode/100 == 3 {
		return Message{}, fmt.Errorf("%s: it sends the request on to %s://%s, and the check does not follow: name that address if it is the right one", resp.Status, u.Scheme, u.Host)
	}
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(in)
		return Message{}, fmt.Errorf("%s: %s", resp.Status, errorText(raw))
	}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		return whole(in)
	}
	return streamed(in)
}

// errorText — слова отказа API: {"error":{"message":…}}, {"error":"…"} или тело как есть.
func errorText(raw []byte) string {
	var e struct {
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(raw, &e) == nil && len(e.Error) > 0 {
		var m struct {
			Message string `json:"message"`
		}
		var s string
		if json.Unmarshal(e.Error, &m) == nil && m.Message != "" {
			return m.Message
		}
		if json.Unmarshal(e.Error, &s) == nil {
			return s
		}
	}
	return clip(string(raw), 300)
}

// whole — ответ одним телом: так отвечает API, который потока не умеет.
func whole(in io.Reader) (Message, error) {
	var a struct {
		Choices []struct {
			Message struct {
				Content   *string    `json:"content"`
				ToolCalls []ToolCall `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.NewDecoder(in).Decode(&a); err != nil {
		return Message{}, fmt.Errorf("the answer is not that of Chat Completions: %w", err)
	}
	if len(a.Choices) == 0 {
		return Message{}, errors.New("the answer has no choices")
	}
	m := Message{Role: "assistant", ToolCalls: a.Choices[0].Message.ToolCalls}
	if s := a.Choices[0].Message.Content; s != nil {
		m.Content = *s
	}
	return numbered(m), nil
}

// streamed — ответ потоком: слова и вызовы приходят кусками, у вызова номер места
// (index), а имя и аргументы — частями.
func streamed(in io.Reader) (Message, error) {
	m := Message{Role: "assistant"}
	at := map[int]int{} // index → место в m.ToolCalls
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	any := false
	for sc.Scan() {
		data, ok := strings.CutPrefix(sc.Text(), "data:")
		if data = strings.TrimSpace(data); !ok || data == "" {
			continue
		}
		if data == "[DONE]" {
			any = true
			break
		}
		var e struct {
			Error   json.RawMessage `json:"error"`
			Choices []struct {
				Delta struct {
					Content   *string `json:"content"`
					ToolCalls []struct {
						Index    *int   `json:"index"`
						ID       string `json:"id"`
						Function struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if err := json.Unmarshal([]byte(data), &e); err != nil {
			return Message{}, fmt.Errorf("a part of the answer is not JSON: %w", err)
		}
		if len(e.Error) > 0 && string(e.Error) != "null" {
			return Message{}, errors.New(errorText([]byte(data)))
		}
		any = true
		if len(e.Choices) == 0 {
			continue
		}
		d := e.Choices[0].Delta
		if d.Content != nil {
			m.Content += *d.Content
		}
		for i, c := range d.ToolCalls {
			k := i
			if c.Index != nil {
				k = *c.Index
			}
			// Ollama шлёт вызовы целиком и у всех index 0: новый номер — новый вызов.
			n, seen := at[k]
			if !seen || c.ID != "" && m.ToolCalls[n].ID != "" && c.ID != m.ToolCalls[n].ID {
				n = len(m.ToolCalls)
				at[k] = n
				m.ToolCalls = append(m.ToolCalls, ToolCall{Type: "function"})
			}
			t := &m.ToolCalls[n]
			if c.ID != "" {
				t.ID = c.ID
			}
			t.Function.Name += c.Function.Name
			t.Function.Arguments += c.Function.Arguments
		}
	}
	if err := sc.Err(); err != nil {
		return Message{}, err
	}
	if !any {
		return Message{}, errors.New("the answer is empty")
	}
	return numbered(m), nil
}

// numbered — у каждого вызова есть номер: иной сервер его не даёт, а результату нужно
// на него сослаться.
func numbered(m Message) Message {
	for i := range m.ToolCalls {
		if m.ToolCalls[i].ID == "" {
			m.ToolCalls[i].ID = fmt.Sprintf("call_%d", i+1)
		}
		m.ToolCalls[i].Type = "function"
	}
	return m
}
