package llmgate

// Чтение ответа модели на лету. Клиент получает каждый кусок сразу и без
// изменений (watched в llmgate.go), а watcher из тех же кусков собирает для
// квитанции ответа: SHA-256 и размер всего тела, текст ответа, какие
// инструменты модель попросила вызвать, расход токенов, чем ответ кончился.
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
)

type watcher struct {
	kind kind // формат ответа: как читать событие и JSON
	mode int
	sum  hash.Hash
	n    int64
	eof  bool // тело прочитано до конца

	complete bool // ответ дошёл до конца: поток — до message_stop, JSON — целиком
	unparsed bool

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
}

// newWatcher — как читать ответ, решают его заголовки. stream — запрос просил
// поток ("stream": true): так читается ответ без Content-Type. API Codex по
// подписке ChatGPT отдаёт поток событий без Content-Type вовсе (P-429), а
// клиент его читает, не глядя на заголовок.
func newWatcher(k kind, contentType, contentEncoding string, stream bool, maxText int) *watcher {
	w := &watcher{kind: k, sum: sha256.New(), text: limited{max: maxText}}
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
		Type    string `json:"type"`
		Message *struct {
			Usage *usageWire `json:"usage"`
		} `json:"message"`
		ContentBlock *struct {
			Type string `json:"type"`
			Name string `json:"name"`
		} `json:"content_block"`
		Delta *struct {
			Type       string `json:"type"`
			Text       string `json:"text"`
			StopReason string `json:"stop_reason"`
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
	switch ev.Type {
	case "message_start":
		if ev.Message != nil {
			w.usage.merge(ev.Message.Usage)
		}
	case "content_block_start":
		if cb := ev.ContentBlock; cb != nil {
			w.block(cb.Type, cb.Name)
		}
	case "content_block_delta":
		// Размышления модели (thinking_delta) и аргументы инструментов
		// (input_json_delta) в квитанцию не идут: только текст ответа.
		if d := ev.Delta; d != nil && d.Type == "text_delta" {
			w.text.add(d.Text)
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

// block — начался блок ответа Anthropic: текстовые блоки разделяются
// переводом строки, вызов инструмента называется по имени.
func (w *watcher) block(typ, name string) {
	switch {
	case typ == "text":
		w.textBreak()
	case strings.HasSuffix(typ, "tool_use"):
		w.tool(name)
	}
}

// textBreak — начался новый кусок текста ответа: куски разделяются переводом
// строки.
func (w *watcher) textBreak() {
	if len(w.text.b) > 0 {
		w.text.add("\n")
	}
}

// tool — модель попросила вызвать инструмент name.
func (w *watcher) tool(name string) {
	if name != "" && len(w.tools) < maxTools {
		w.tools = append(w.tools, clipUTF8(name, 128))
	}
}

// messagesJSON — ответ Anthropic одним JSON: сообщение, ошибка или подсчёт
// токенов. true — тело дошло целиком.
func (w *watcher) messagesJSON(body []byte) bool {
	var m struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
			Name string `json:"name"`
		} `json:"content"`
		StopReason  string     `json:"stop_reason"`
		Usage       *usageWire `json:"usage"`
		InputTokens *int64     `json:"input_tokens"` // ответ подсчёта токенов
		Error       *struct {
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
		} else {
			w.block(b.Type, b.Name)
		}
	}
	w.stop = clipUTF8(m.StopReason, 64)
	w.usage.merge(m.Usage)
	if m.InputTokens != nil {
		w.usage.merge(&usageWire{Input: m.InputTokens})
	}
	if m.Error != nil {
		w.errType = clipUTF8(m.Error.Type, 64)
	}
	return true
}
