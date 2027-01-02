package llmgate

// Чтение ответа модели на лету. Клиент получает каждый кусок сразу и без
// изменений (watched в llmgate.go), а watcher из тех же кусков собирает для
// квитанции ответа: SHA-256 и размер всего тела, текст ответа, какие
// инструменты модель попросила вызвать и с какими аргументами, расход
// токенов, чем ответ кончился.
//
// Ответ бывает потоком событий (text/event-stream, обычный случай) или одним
// JSON (запрос без stream, подсчёт токенов, ошибка). Другое тело — только
// размер и хэш. Что бы ни пришло, разбор передаче не мешает: слишком длинная
// строка или негодный JSON — пометка unparsed в квитанции, не ошибка.
//
// Поток событий режется на события одинаково у всех API; что значит
// событие, читает разбор формата: здесь — Anthropic Messages, форматы
// OpenAI — в openai.go.

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"hash"
	"mime"
	"strings"
	"time"
)

const (
	modeNone = iota
	modeSSE
	modeJSON
)

const (
	maxSSELine  = 4 << 20 // строка потока длиннее — событие не разбирается
	maxJSONBody = 8 << 20 // ответ одним JSON длиннее — только размер и хэш
	maxTools    = 64
	// maxToolArgs — сколько байт аргументов одного вызова инструмента идёт в
	// квитанцию, maxToolArgsTotal — всех вызовов ответа вместе: команда
	// оболочки целиком, от правки файла — начало. Собирается с запасом
	// redactMargin: личное заменяется видом раньше обрезки (Gateway.toolCalls).
	maxToolArgs      = 2 << 10
	maxToolArgsTotal = 16 << 10
)

// toolCall — вызов инструмента, который модель попросила: имя и аргументы,
// как она их прислала (JSON у функций, текст у custom_tool_call), не длиннее
// maxToolArgs+redactMargin.
type toolCall struct {
	name string
	args limited
}

// set — аргументы пришли целиком (событие done, ответ одним JSON): они
// заменяют собранное по кускам.
func (c *toolCall) set(args string) {
	c.args = limited{max: c.args.max}
	c.args.add(args)
}

// argText — аргументы вызова из значения JSON: строка — её текст, объект или
// массив — он сам, без пробелов. Чужой вид поля не ломает разбор события:
// поле читается как есть, а не строкой.
func argText(raw json.RawMessage) string {
	raw = bytes.TrimSpace(raw)
	switch {
	case len(raw) == 0 || string(raw) == "null":
		return ""
	case raw[0] == '"':
		var s string
		if json.Unmarshal(raw, &s) == nil {
			return s
		}
		return ""
	}
	var b bytes.Buffer
	if json.Compact(&b, raw) != nil {
		return ""
	}
	return b.String()
}

type watcher struct {
	kind kind // формат ответа: как читать событие и JSON
	mode int
	sum  hash.Hash
	n    int64
	eof  bool // тело прочитано до конца

	// began — в потоке событий начался сам ответ: пришло событие, которое не о
	// том, что запрос принят (begins). Дальше него отказ своей моделью не
	// заменить (down.go).
	began    bool
	complete bool // ответ дошёл до конца: поток — до message_stop, JSON — целиком
	unparsed bool
	// spoke — в потоке пришёл первый кусок самого ответа: слова, размышление или вызов
	// инструмента; first — когда (watched.Read). began для этого рано: Chat Completions
	// начинает с куска, в котором одна роль, и чужой сервер вправе послать его раньше,
	// чем модель взялась за вопрос.
	spoke bool
	first time.Time

	// Поток событий: строка, которая ещё не кончилась, и данные события.
	line      []byte
	data      []byte
	skipLine  bool
	dropEvent bool
	// Ответ одним JSON.
	buf []byte

	text    limited
	tools   []string
	stop    string
	errType string
	usage   usage
	// thought — сколько байт размышлений пришло: в квитанцию они не идут, а токенов стоят
	// (tokens.go).
	thought int64
	// calls — вызовы инструментов (те же, что tools, по порядку) с
	// аргументами; open — вызовы, чьи аргументы ещё идут кусками, по месту в
	// ответе (номер блока, вызова или элемента).
	calls []*toolCall
	open  map[string]*toolCall
}

// newWatcher — как читать ответ, решают его заголовки. stream — запрос просил
// поток ("stream": true): так читается ответ без Content-Type. API Codex по
// подписке ChatGPT отдаёт поток событий без Content-Type вовсе (P-438), а
// клиент его читает, не глядя на заголовок.
func newWatcher(k kind, contentType, contentEncoding string, stream bool, maxText int) *watcher {
	w := &watcher{kind: k, sum: sha256.New(), text: limited{max: maxText}, open: map[string]*toolCall{}}
	// Шлюз просит ответ несжатым; сжатый всё же — читать его на лету нечем.
	if e := strings.ToLower(strings.TrimSpace(contentEncoding)); e != "" && e != "identity" {
		return w
	}
	if strings.TrimSpace(contentType) == "" {
		if stream {
			w.mode = modeSSE
		}
		return w
	}
	switch mt, _, _ := mime.ParseMediaType(contentType); mt {
	case "text/event-stream":
		w.mode = modeSSE
	case "application/json":
		w.mode = modeJSON
	}
	return w
}

func (w *watcher) write(p []byte) {
	w.sum.Write(p)
	w.n += int64(len(p))
	switch w.mode {
	case modeSSE:
		w.sse(p)
	case modeJSON:
		if len(w.buf)+len(p) > maxJSONBody {
			w.buf, w.mode, w.unparsed = nil, modeNone, true
			return
		}
		w.buf = append(w.buf, p...)
	}
}

// close — тело кончилось или оборвалось: подвести итог.
func (w *watcher) close() {
	switch w.mode {
	case modeJSON:
		if w.eof {
			w.complete = w.json(w.buf)
		}
		w.buf = nil
	case modeNone:
		w.complete = w.eof
		if w.n > 0 {
			w.unparsed = true
		}
	}
}

// sse режет поток на строки: событие — строки до пустой, данные — в строках
// "data:". Остальные поля (event, id, комментарии-пинги) шлюзу не нужны: тип
// события повторён в самих данных.
func (w *watcher) sse(p []byte) {
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			w.addLine(p)
			return
		}
		w.addLine(p[:i])
		w.endLine()
		p = p[i+1:]
	}
}

func (w *watcher) addLine(p []byte) {
	if w.skipLine {
		return
	}
	if len(w.line)+len(p) > maxSSELine {
		w.line, w.skipLine, w.unparsed = w.line[:0], true, true
		return
	}
	w.line = append(w.line, p...)
}

func (w *watcher) endLine() {
	line, skipped := bytes.TrimSuffix(w.line, []byte("\r")), w.skipLine
	w.line, w.skipLine = w.line[:0], false
	switch {
	case skipped:
		w.dropEvent = true
	case len(line) == 0: // конец события
		if len(w.data) > 0 && !w.dropEvent {
			w.event(w.data)
		}
		w.data, w.dropEvent = w.data[:0], false
	default:
		v, ok := bytes.CutPrefix(line, []byte("data:"))
		if !ok || w.dropEvent {
			return
		}
		v = bytes.TrimPrefix(v, []byte(" "))
		if len(w.data)+len(v)+1 > maxSSELine {
			w.data, w.dropEvent, w.unparsed = w.data[:0], true, true
			return
		}
		if len(w.data) > 0 {
			w.data = append(w.data, '\n')
		}
		w.data = append(w.data, v...)
	}
}

// usageWire — расход токенов, как его пишет API: каждое поле может прийти в
// начале ответа и уточниться в конце.
type usageWire struct {
	Input      *int64 `json:"input_tokens"`
	Output     *int64 `json:"output_tokens"`
	CacheWrite *int64 `json:"cache_creation_input_tokens"`
	CacheRead  *int64 `json:"cache_read_input_tokens"`
}

type usage struct {
	input, output, cacheWrite, cacheRead int64
	seen                                 bool
}

func (u *usage) merge(w *usageWire) {
	if w == nil {
		return
	}
	for _, f := range []struct {
		from *int64
		to   *int64
	}{{w.Input, &u.input}, {w.Output, &u.output}, {w.CacheWrite, &u.cacheWrite}, {w.CacheRead, &u.cacheRead}} {
		if f.from != nil {
			*f.to, u.seen = *f.from, true
		}
	}
}

// usageOut — расход токенов в квитанции.
type usageOut struct {
	In         int64 `json:"in"`
	Out        int64 `json:"out"`
	CacheRead  int64 `json:"cache_read,omitempty"`
	CacheWrite int64 `json:"cache_write,omitempty"`
	// Estimated — модель расхода не назвала: это прикидка шлюза по длине текста (tokens.go).
	Estimated bool `json:"estimated,omitempty"`
	// CostMicros — во что вопрос обошёлся, в миллионных доллара США, по
	// подсчёту клиента (telemetry.go): при подписке — цена того же через API.
	CostMicros int64 `json:"cost_usd_micros,omitempty"`
}

func (u *usage) report() *usageOut {
	if !u.seen {
		return nil
	}
	return &usageOut{In: u.input, Out: u.output, CacheRead: u.cacheRead, CacheWrite: u.cacheWrite}
}

// event — одно событие потока, по формату ответа.
func (w *watcher) event(data []byte) {
	switch w.kind {
	case kindChat:
		w.chatEvent(data)
	case kindResponses:
		w.responsesEvent(data)
	default:
		w.messagesEvent(data)
	}
}

// json — ответ одним JSON, по формату ответа. true — тело дошло целиком.
func (w *watcher) json(body []byte) bool {
	switch w.kind {
	case kindChat:
		return w.chatJSON(body)
	case kindResponses:
		return w.responsesJSON(body)
	}
	return w.messagesJSON(body)
}

// messagesEvent — событие потока Anthropic Messages.
func (w *watcher) messagesEvent(data []byte) {
	var ev struct {
		Type    string          `json:"type"`
		Index   json.RawMessage `json:"index"`
		Message *struct {
			Usage *usageWire `json:"usage"`
		} `json:"message"`
		ContentBlock *struct {
			Type  string          `json:"type"`
			Name  string          `json:"name"`
			Input json.RawMessage `json:"input"`
		} `json:"content_block"`
		Delta *struct {
			Type        string `json:"type"`
			Text        string `json:"text"`
			Thinking    string `json:"thinking"`
			PartialJSON string `json:"partial_json"`
			StopReason  string `json:"stop_reason"`
		} `json:"delta"`
		Usage *usageWire `json:"usage"`
		Error *struct {
			Type string `json:"type"`
		} `json:"error"`
	}
	if json.Unmarshal(data, &ev) != nil {
		w.unparsed = true
		return
	}
	w.begins(ev.Type)
	switch ev.Type {
	case "message_start":
		if ev.Message != nil {
			w.usage.merge(ev.Message.Usage)
		}
	case "content_block_start":
		if cb := ev.ContentBlock; cb != nil {
			if c := w.block(cb.Type, cb.Name); c != nil {
				// Аргументы идут следом кусками (input_json_delta); в начале
				// блока — пустой объект.
				if in := argText(cb.Input); in != "{}" {
					c.args.add(in)
				}
				w.open["a"+string(ev.Index)] = c
			}
		}
	case "content_block_delta":
		// Размышления модели (thinking_delta) в квитанцию не идут: текст
		// ответа и аргументы инструментов (input_json_delta).
		if d := ev.Delta; d != nil {
			switch d.Type {
			case "text_delta":
				w.text.add(d.Text)
			case "thinking_delta":
				w.thought += int64(len(d.Thinking))
			case "input_json_delta":
				if c := w.open["a"+string(ev.Index)]; c != nil {
					c.args.add(d.PartialJSON)
				}
			}
		}
	case "message_delta":
		if d := ev.Delta; d != nil && d.StopReason != "" {
			w.stop = clipUTF8(d.StopReason, 64)
		}
		w.usage.merge(ev.Usage)
	case "message_stop":
		w.complete = true
	case "error":
		if ev.Error != nil {
			w.errType = clipUTF8(ev.Error.Type, 64)
		}
	}
}

// begins — событие вида typ: начался ли им ответ (began) и пришёл ли его первый кусок
// (spoke). Первые события потока у Anthropic и OpenAI говорят только, что запрос
// принят; за ними ещё может прийти ошибка.
func (w *watcher) begins(typ string) {
	switch typ {
	case "message_start", "ping", "error",
		"response.created", "response.queued", "response.in_progress", "response.failed":
	default:
		w.began = true
	}
	// Событий, которых шлюз не знает, у чужих серверов хватает, поэтому ответ узнаётся по
	// тому, что он есть: блок Anthropic, элемент Responses или кусок любого из них.
	w.spoke = w.spoke || strings.HasPrefix(typ, "content_block_") || strings.HasPrefix(typ, "response.output_") || strings.HasSuffix(typ, ".delta")
}

// block — начался блок ответа Anthropic: текстовые блоки разделяются
// переводом строки, вызов инструмента называется по имени. Вызов — в
// ответе: куда класть его аргументы; nil — блок не вызов или вызовов уже
// maxTools.
func (w *watcher) block(typ, name string) *toolCall {
	switch {
	case typ == "text":
		w.textBreak()
	case strings.HasSuffix(typ, "tool_use"):
		return w.tool(name)
	}
	return nil
}

// textBreak — начался новый кусок текста ответа: куски разделяются переводом
// строки.
func (w *watcher) textBreak() {
	if len(w.text.b) > 0 {
		w.text.add("\n")
	}
}

// tool — модель попросила вызвать инструмент name: вызов, куда класть его
// аргументы; nil — имени нет или вызовов уже maxTools.
func (w *watcher) tool(name string) *toolCall {
	if name == "" || len(w.tools) >= maxTools {
		return nil
	}
	name = clipUTF8(name, 128)
	w.tools = append(w.tools, name)
	c := &toolCall{name: name, args: limited{max: maxToolArgs + redactMargin}}
	w.calls = append(w.calls, c)
	return c
}

// messagesJSON — ответ Anthropic одним JSON: сообщение, ошибка или подсчёт
// токенов (число его — не расход: usage в tokens.go). true — тело дошло целиком.
func (w *watcher) messagesJSON(body []byte) bool {
	var m struct {
		Content []struct {
			Type  string          `json:"type"`
			Text  string          `json:"text"`
			Name  string          `json:"name"`
			Input json.RawMessage `json:"input"`
		} `json:"content"`
		StopReason string     `json:"stop_reason"`
		Usage      *usageWire `json:"usage"`
		Error      *struct {
			Type string `json:"type"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &m) != nil {
		w.unparsed = true
		return true // тело дошло целиком, хоть и не разобрано
	}
	for _, b := range m.Content {
		if b.Type == "text" {
			w.block("text", "")
			w.text.add(b.Text)
		} else if c := w.block(b.Type, b.Name); c != nil {
			if in := argText(b.Input); in != "{}" {
				c.set(in)
			}
		}
	}
	w.stop = clipUTF8(m.StopReason, 64)
	w.usage.merge(m.Usage)
	if m.Error != nil {
		w.errType = clipUTF8(m.Error.Type, 64)
	}
	return true
}
