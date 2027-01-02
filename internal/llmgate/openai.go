package llmgate

// Форматы OpenAI — разбор запроса и ответа только ради квитанции, как у
// Anthropic (request.go, stream.go):
//
//   - Chat Completions (/chat/completions): разговор — messages; ответ —
//     choices, в потоке — куски delta и в конце строка "[DONE]";
//   - Responses (/responses и /responses/compact; на нём Codex — и с ключом
//     API, и по подписке ChatGPT): разговор — input, элементы разных видов;
//     ответ — output, в потоке — события response.*.
//
// Новое от отправителя — то, что лежит в разговоре после последнего, что
// написала модель: текст сообщений role "user" и результаты инструментов.
// Сообщения role "system" и "developer" — указания клиента, не отправителя.
// Размышления модели и аргументы вызовов в квитанцию не идут, как и у
// Anthropic.
//
// Расход токенов кладётся, как его считает API: у OpenAI кэшированные входные
// токены (cache_read) входят в in, у Anthropic — нет.

import (
	"encoding/json"
	"errors"
	"strings"
)

// news — новое от отправителя: текст и результаты инструментов после
// последнего, что написала модель. Разговор читается по порядку, и каждое
// сообщение модели начинает новое заново: в памяти — только оно.
type news struct {
	text  limited
	said  saidText // parsedRequest.Said
	tools int
	bytes int64
	acts  []string // parsedRequest.Actions
}

func freshNews(maxText int) news {
	return news{text: limited{max: maxText}, said: saidText{max: maxText}}
}

func (nw *news) to(p *parsedRequest) {
	p.Text, p.TextCut, p.Said = nw.text.String(), nw.text.cut, nw.said.String()
	p.ToolResults, p.ToolResultBytes, p.Actions = nw.tools, nw.bytes, nw.acts
}

// tool — результат инструмента raw.
func (nw *news) tool(raw json.RawMessage) {
	nw.tools++
	nw.bytes += int64(len(raw))
	nw.acts = addActions(nw.acts, raw)
}

// user — сообщение отправителя с содержимым raw: его текст (куски видов
// types).
func (nw *news) user(wk *walker, raw json.RawMessage, types ...string) error {
	one := limited{max: nw.text.max}
	err := addText(wk, &one, raw, types...)
	if s := one.String(); s != "" {
		if len(nw.text.b) > 0 {
			nw.text.add("\n")
		}
		nw.text.add(s)
		nw.said.add(s)
	}
	nw.text.cut = nw.text.cut || one.cut
	return err
}

// parseChat — запрос Chat Completions.
func parseChat(body []byte, maxText int) parsedRequest {
	var top struct {
		Model    rawText         `json:"model"`
		Stream   bool            `json:"stream"`
		Messages json.RawMessage `json:"messages"`
	}
	if json.Unmarshal(body, &top) != nil {
		return parsedRequest{}
	}
	var wk walker
	nw := freshNews(maxText)
	var bad error
	n, err := wk.items(top.Messages, func(el json.RawMessage) {
		var m struct {
			Role    word            `json:"role"`
			Content json.RawMessage `json:"content"`
		}
		if bad != nil || json.Unmarshal(el, &m) != nil {
			return
		}
		switch m.Role {
		case "assistant":
			nw = freshNews(maxText)
		case "user":
			bad = nw.user(&wk, m.Content, "text")
		case "tool", "function":
			nw.tool(m.Content)
		}
	})
	if err != nil || bad != nil {
		return parsedRequest{}
	}
	p := parsedRequest{OK: true, Model: modelOf(top.Model), Stream: top.Stream, Messages: n}
	nw.to(&p)
	return p
}

// parseResponses — запрос Responses: input — строка или список элементов.
func parseResponses(body []byte, maxText int) parsedRequest {
	var top struct {
		Model  rawText         `json:"model"`
		Stream bool            `json:"stream"`
		Input  json.RawMessage `json:"input"`
	}
	if json.Unmarshal(body, &top) != nil {
		return parsedRequest{}
	}
	p := parsedRequest{OK: true, Model: modelOf(top.Model), Stream: top.Stream}
	if s, ok := textOf(top.Input, maxText); ok {
		text := limited{max: maxText}
		if s != "" {
			p.Messages = 1
		}
		text.add(s)
		p.Text, p.TextCut, p.Said = text.String(), text.cut, text.String()
		return p
	}
	var wk walker
	nw := freshNews(maxText)
	var bad error
	n, err := wk.items(top.Input, func(el json.RawMessage) {
		var it struct {
			Type    word            `json:"type"`
			Role    word            `json:"role"`
			Content json.RawMessage `json:"content"`
			Output  json.RawMessage `json:"output"`
		}
		if bad != nil || json.Unmarshal(el, &it) != nil {
			return
		}
		switch {
		case fromModel(string(it.Type), string(it.Role)):
			nw = freshNews(maxText)
		case strings.HasSuffix(string(it.Type), "_output"): // function_call_output, custom_tool_call_output…
			nw.tool(it.Output)
		case (it.Type == "" || it.Type == "message") && it.Role == "user":
			bad = nw.user(&wk, it.Content, "input_text", "text")
		}
	})
	if err != nil || bad != nil {
		return parsedRequest{}
	}
	p.Messages = n
	nw.to(&p)
	return p
}

// fromModel — элемент разговора Responses, который написала модель: её
// сообщение, размышления, вызов инструмента (*_call) или сжатая история.
func fromModel(typ, role string) bool {
	switch {
	case (typ == "" || typ == "message") && role == "assistant":
		return true
	case typ == "reasoning", strings.HasSuffix(typ, "_call"), strings.HasPrefix(typ, "compaction"):
		return true
	}
	return false
}

// addText — текст содержимого сообщения OpenAI: строка или куски, из которых
// текст — куски видов types; прочие (картинки, файлы, звук) — не текст.
// Сообщения и куски разделяются переводом строки. Ошибка — только
// errTooMany: в теле больше элементов, чем шлюз разбирает.
func addText(wk *walker, l *limited, raw json.RawMessage, types ...string) error {
	add := func(s string) {
		if s == "" {
			return
		}
		if len(l.b) > 0 {
			l.add("\n")
		}
		l.add(s)
	}
	if s, ok := textOf(raw, l.max); ok {
		add(s)
		return nil
	}
	_, err := wk.items(raw, func(el json.RawMessage) {
		var pt struct {
			Type word    `json:"type"`
			Text rawText `json:"text"`
		}
		if json.Unmarshal(el, &pt) != nil {
			return
		}
		for _, t := range types {
			if string(pt.Type) == t {
				s, _ := textOf(pt.Text, l.max)
				add(s)
				break
			}
		}
	})
	if errors.Is(err, errTooMany) {
		return err
	}
	return nil // не строка и не массив — не текст
}

// openaiUsage — расход токенов OpenAI: у Chat Completions поля prompt_ и
// completion_, у Responses — input_ и output_.
type openaiUsage struct {
	Prompt        *int64        `json:"prompt_tokens"`
	Completion    *int64        `json:"completion_tokens"`
	PromptDetails *cachedTokens `json:"prompt_tokens_details"`
	Input         *int64        `json:"input_tokens"`
	Output        *int64        `json:"output_tokens"`
	InputDetails  *cachedTokens `json:"input_tokens_details"`
}

type cachedTokens struct {
	Cached *int64 `json:"cached_tokens"`
}

// wire — тот же расход в полях Anthropic (usageWire).
func (u *openaiUsage) wire() *usageWire {
	if u == nil {
		return nil
	}
	w := &usageWire{Input: u.Prompt, Output: u.Completion}
	if u.Input != nil {
		w.Input = u.Input
	}
	if u.Output != nil {
		w.Output = u.Output
	}
	for _, d := range []*cachedTokens{u.PromptDetails, u.InputDetails} {
		if d != nil && d.Cached != nil {
			w.CacheRead = d.Cached
		}
	}
	return w
}

// apiError — ошибка у OpenAI: {"type": …, "code": …}; любое из полей бывает
// null, code — и числом.
type apiError struct {
	Type json.RawMessage `json:"type"`
	Code json.RawMessage `json:"code"`
}

// name — тип ошибки для квитанции: type, иначе code, иначе "error".
func (e *apiError) name() string {
	for _, raw := range []json.RawMessage{e.Type, e.Code} {
		var s string
		if json.Unmarshal(raw, &s) == nil && s != "" {
			return clipUTF8(s, 64)
		}
	}
	return "error"
}

// chatEvent — событие потока Chat Completions: кусок ответа или "[DONE]".
// Ответ — первый вариант (index 0): несколько вариантов клиенты не просят.
func (w *watcher) chatEvent(data []byte) {
	if string(data) == "[DONE]" {
		w.complete = true
		w.began = w.began || w.errType == "" // пустой ответ — тоже ответ
		return
	}
	var ev struct {
		Choices []struct {
			Index int `json:"index"`
			Delta *struct {
				Content   *string    `json:"content"`
				Refusal   *string    `json:"refusal"`
				ToolCalls []chatCall `json:"tool_calls"`
				// Размышление модели: так его зовут vLLM, DeepSeek и LiteLLM, а так —
				// Ollama. В квитанцию оно не идёт, но ответ уже начался (spoke).
				Thinking  json.RawMessage `json:"reasoning_content"`
				Reasoning json.RawMessage `json:"reasoning"`
			} `json:"delta"`
			FinishReason *string `json:"finish_reason"`
		} `json:"choices"`
		Usage *openaiUsage `json:"usage"`
		Error *apiError    `json:"error"`
	}
	if json.Unmarshal(data, &ev) != nil {
		w.unparsed = true
		return
	}
	for _, c := range ev.Choices {
		if c.Index != 0 {
			continue
		}
		if d := c.Delta; d != nil {
			if d.Content != nil {
				w.text.add(*d.Content)
			}
			if d.Refusal != nil {
				w.text.add(*d.Refusal)
			}
			thought := len(argText(d.Thinking)) + len(argText(d.Reasoning))
			w.thought += int64(thought)
			w.spoke = w.spoke || d.Content != nil && *d.Content != "" || d.Refusal != nil && *d.Refusal != "" ||
				len(d.ToolCalls) > 0 || thought > 0
			for _, tc := range d.ToolCalls {
				// Имя — в первом куске вызова, аргументы — кусками по номеру
				// вызова (index).
				key := "c" + string(tc.Index)
				if name := tc.name(); name != "" {
					w.open[key] = w.tool(name)
				}
				if call := w.open[key]; call != nil {
					call.args.add(tc.args())
				}
			}
		}
		if c.FinishReason != nil && *c.FinishReason != "" {
			w.stop = clipUTF8(*c.FinishReason, 64)
		}
	}
	w.usage.merge(ev.Usage.wire())
	if ev.Error != nil {
		w.errType = ev.Error.name()
	} else {
		w.began = true
	}
}

// chatCall — вызов инструмента у Chat Completions; имя — в первом куске
// вызова, в остальных только аргументы (строкой JSON, кусками).
type chatCall struct {
	Index    json.RawMessage `json:"index"`
	Function *struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	} `json:"function"`
}

func (c chatCall) name() string {
	if c.Function == nil {
		return ""
	}
	return c.Function.Name
}

func (c chatCall) args() string {
	if c.Function == nil {
		return ""
	}
	return argText(c.Function.Arguments)
}

// chatJSON — ответ Chat Completions одним JSON.
func (w *watcher) chatJSON(body []byte) bool {
	var m struct {
		Choices []struct {
			Index   int `json:"index"`
			Message *struct {
				Content   json.RawMessage `json:"content"`
				Refusal   *string         `json:"refusal"`
				ToolCalls []chatCall      `json:"tool_calls"`
			} `json:"message"`
			FinishReason *string `json:"finish_reason"`
		} `json:"choices"`
		Usage *openaiUsage `json:"usage"`
		Error *apiError    `json:"error"`
	}
	if json.Unmarshal(body, &m) != nil {
		w.unparsed = true
		return true // тело дошло целиком, хоть и не разобрано
	}
	for _, c := range m.Choices {
		if c.Index != 0 {
			continue
		}
		if msg := c.Message; msg != nil {
			addText(&walker{}, &w.text, msg.Content, "text")
			if msg.Refusal != nil && *msg.Refusal != "" {
				w.textBreak()
				w.text.add(*msg.Refusal)
			}
			for _, tc := range msg.ToolCalls {
				if call := w.tool(tc.name()); call != nil {
					call.set(tc.args())
				}
			}
		}
		if c.FinishReason != nil {
			w.stop = clipUTF8(*c.FinishReason, 64)
		}
	}
	w.usage.merge(m.Usage.wire())
	if m.Error != nil {
		w.errType = m.Error.name()
	}
	return true
}

// responseObject — ответ Responses: целиком в JSON или в событиях
// response.completed, response.incomplete, response.failed.
type responseObject struct {
	Status string `json:"status"`
	Output []struct {
		responseCall
		Role    string `json:"role"`
		Content []struct {
			Type    string `json:"type"`
			Text    string `json:"text"`
			Refusal string `json:"refusal"`
		} `json:"content"`
	} `json:"output"`
	Usage             *openaiUsage `json:"usage"`
	Error             *apiError    `json:"error"`
	IncompleteDetails *struct {
		Reason string `json:"reason"`
	} `json:"incomplete_details"`
}

// responseCall — элемент ответа Responses, каким его видит квитанция:
// вид, имя и аргументы вызова. Аргументы у разных видов в разных полях:
// arguments (function_call, mcp_call — строка JSON), input (custom_tool_call —
// текст, например заплатка apply_patch), action (local_shell_call — команда
// списком, web_search_call — запрос), code (code_interpreter_call).
type responseCall struct {
	Type      string          `json:"type"`
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
	Input     json.RawMessage `json:"input"`
	Action    json.RawMessage `json:"action"`
	Code      json.RawMessage `json:"code"`
}

// args — аргументы вызова, какое бы поле их ни несло.
func (c *responseCall) args() string {
	for _, raw := range []json.RawMessage{c.Arguments, c.Input, c.Action, c.Code} {
		if a := argText(raw); a != "" {
			return a
		}
	}
	return ""
}

// stop — чем ответ кончился: completed, failed или причина incomplete
// (max_output_tokens…).
func (r *responseObject) stop() string {
	if r.Status == "incomplete" && r.IncompleteDetails != nil && r.IncompleteDetails.Reason != "" {
		return clipUTF8(r.IncompleteDetails.Reason, 64)
	}
	return clipUTF8(r.Status, 64)
}

// responsesEvent — событие потока Responses.
func (w *watcher) responsesEvent(data []byte) {
	var ev struct {
		Type        string          `json:"type"`
		OutputIndex json.RawMessage `json:"output_index"`
		Delta       json.RawMessage `json:"delta"`
		// Аргументы целиком — в событиях …arguments.done и …input.done.
		Arguments json.RawMessage `json:"arguments"`
		Input     json.RawMessage `json:"input"`
		Item      *responseCall   `json:"item"`
		Part      *struct {
			Type string `json:"type"`
		} `json:"part"`
		Response *responseObject `json:"response"`
		// У события error — code (у API OpenAI) или error, как в ответе
		// с ошибкой.
		Code  json.RawMessage `json:"code"`
		Error *apiError       `json:"error"`
	}
	if json.Unmarshal(data, &ev) != nil {
		w.unparsed = true
		return
	}
	w.begins(ev.Type)
	switch ev.Type {
	case "response.content_part.added":
		if ev.Part != nil && (ev.Part.Type == "output_text" || ev.Part.Type == "refusal") {
			w.textBreak()
		}
	case "response.output_text.delta", "response.refusal.delta":
		var s string
		if json.Unmarshal(ev.Delta, &s) == nil {
			w.text.add(s)
		}
	case "response.output_item.added":
		if it := ev.Item; it != nil {
			if c := w.call(it.Type, it.Name); c != nil {
				c.args.add(it.args())
				w.open["r"+string(ev.OutputIndex)] = c
			}
		}
	case "response.function_call_arguments.delta", "response.custom_tool_call_input.delta":
		if c := w.open["r"+string(ev.OutputIndex)]; c != nil {
			c.args.add(argText(ev.Delta))
		}
	case "response.function_call_arguments.done", "response.custom_tool_call_input.done":
		if c := w.open["r"+string(ev.OutputIndex)]; c != nil {
			if a := argText(ev.Arguments) + argText(ev.Input); a != "" {
				c.set(a)
			}
		}
	case "response.output_item.done":
		// Элемент целиком: его аргументы — окончательные. Без события added
		// (поток, где его не было) вызов заводится здесь.
		if it := ev.Item; it != nil {
			key := "r" + string(ev.OutputIndex)
			c := w.open[key]
			if c == nil {
				c = w.call(it.Type, it.Name)
				w.open[key] = c
			}
			if a := it.args(); c != nil && a != "" {
				c.set(a)
			}
		}
	case "response.completed", "response.incomplete", "response.failed":
		if r := ev.Response; r != nil {
			w.usage.merge(r.Usage.wire())
			w.stop = r.stop()
			if r.Error != nil {
				w.errType = r.Error.name()
			}
		}
		if ev.Type == "response.failed" {
			if w.errType == "" {
				w.errType = "failed"
			}
		} else {
			// Ответ дошёл до конца: incomplete — тоже конец, обрезанный
			// пределом (как max_tokens у Anthropic).
			w.complete = true
		}
	case "error":
		if ev.Error != nil {
			w.errType = ev.Error.name()
		} else {
			w.errType = (&apiError{Code: ev.Code}).name()
		}
	}
}

// call — элемент ответа Responses: вызов инструмента — вид *_call; у
// function_call и custom_tool_call он с именем, у встроенных — по виду
// (web_search_call → web_search). nil — элемент не вызов или вызовов уже
// maxTools.
func (w *watcher) call(typ, name string) *toolCall {
	if !strings.HasSuffix(typ, "_call") {
		return nil
	}
	if name == "" {
		name = strings.TrimSuffix(typ, "_call")
	}
	return w.tool(name)
}

// responsesJSON — ответ Responses одним JSON (без stream, сжатие разговора,
// ошибка).
func (w *watcher) responsesJSON(body []byte) bool {
	var m responseObject
	if json.Unmarshal(body, &m) != nil {
		w.unparsed = true
		return true // тело дошло целиком, хоть и не разобрано
	}
	for _, it := range m.Output {
		if it.Type != "message" {
			if c := w.call(it.Type, it.Name); c != nil {
				c.set(it.args())
			}
			continue
		}
		// Сжатие разговора (compact) возвращает и сообщения отправителя:
		// ответ модели — только её сообщения.
		if it.Role != "" && it.Role != "assistant" {
			continue
		}
		for _, c := range it.Content {
			switch c.Type {
			case "output_text":
				w.textBreak()
				w.text.add(c.Text)
			case "refusal":
				w.textBreak()
				w.text.add(c.Refusal)
			}
		}
	}
	w.usage.merge(m.Usage.wire())
	if m.Status != "" {
		w.stop = m.stop()
	}
	if m.Error != nil {
		w.errType = m.Error.name()
	}
	return true
}
