package llmgate

// ПОМЕТКА «ОТВЕТИЛА НАША МОДЕЛЬ» (DECISIONS п. 109, P-795). Сотрудник выбрал
// в чате облачную модель, а на вопрос с личным (или в разговоре, который уже
// ушёл к своей модели) ответила локальная: в окне чата — имя облачной. Шлюз
// дописывает в конец ответа строку, кто ответил и почему (Gateway.noteOf).
//
// Только ответ Chat Completions с кодом 200 и без сжатия: целиком (JSON) —
// к content каждого выбора, потоком (SSE) — отдельным куском перед
// «data: [DONE]». Где модель просит инструмент (finish_reason tool_calls),
// пометки нет: ответ на этом не кончился. Не дошёл до конца поток, тело
// не разобралось или длиннее maxNoteJSON — тело уходит как есть, без
// пометки. Квитанция ответа — по телу модели (watched читает его раньше),
// с note, если пометка ушла.

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"net/http"
)

// maxNoteJSON — ответ целиком длиннее этого пометку не получает: его
// пришлось бы держать в памяти до конца.
const maxNoteJSON = 4 << 20

// maxNoteLine — строка потока (с \n) длиннее этого идёт клиенту как есть, а
// пометки в этом ответе уже не будет: строку пришлось бы держать целиком.
const maxNoteLine = 1 << 20

// noted — тело ответа клиенту с пометкой ex.note; nil — пометки нет (её
// не просили, ответ не 200, сжат или не того вида).
func noted(resp *http.Response, ex *exchange) io.ReadCloser {
	if ex.note == "" || resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Encoding") != "" {
		return nil
	}
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	switch {
	case ex.stream && ct == "text/event-stream":
		return &noteStream{rc: resp.Body, ex: ex}
	case !ex.stream && ct == "application/json":
		return &noteJSON{rc: resp.Body, ex: ex}
	}
	return nil
}

// noteJSON — ответ целиком: читается до конца (не длиннее maxNoteJSON),
// пометка встаёт в content (addNoteJSON), клиенту — новое тело.
type noteJSON struct {
	rc  io.ReadCloser
	ex  *exchange
	out io.Reader
}

func (b *noteJSON) Read(p []byte) (int, error) {
	if b.out == nil {
		b.prepare()
	}
	return b.out.Read(p)
}

func (b *noteJSON) prepare() {
	raw, err := io.ReadAll(io.LimitReader(b.rc, maxNoteJSON+1))
	switch {
	case err != nil: // оборвалось: что пришло — клиенту, и та же ошибка
		b.out = io.MultiReader(bytes.NewReader(raw), errReader{err})
	case len(raw) > maxNoteJSON: // длинное: как есть, остаток — следом
		b.out = io.MultiReader(bytes.NewReader(raw), b.rc)
	default:
		if out, ok := addNoteJSON(raw, b.ex.note); ok {
			raw = out
			b.ex.noted.Store(true)
		}
		b.out = bytes.NewReader(raw)
	}
}

func (b *noteJSON) Close() error { return b.rc.Close() }

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

// addNoteJSON — note в конец content каждого выбора ответа Chat Completions,
// где content — строка и модель не просит инструмент. Остальное тело —
// как было (числа — как есть: json.RawMessage); порядок ключей — по алфавиту.
// ok == false — пометку поставить некуда: тело не то.
func addNoteJSON(raw []byte, note string) ([]byte, bool) {
	var top map[string]json.RawMessage
	if json.Unmarshal(raw, &top) != nil {
		return nil, false
	}
	var choices []map[string]json.RawMessage
	if json.Unmarshal(top["choices"], &choices) != nil {
		return nil, false
	}
	added := false
	for _, c := range choices {
		var finish *string
		if json.Unmarshal(c["finish_reason"], &finish) != nil || finish == nil || toolFinish(*finish) {
			continue
		}
		var msg map[string]json.RawMessage
		if json.Unmarshal(c["message"], &msg) != nil {
			continue
		}
		var content *string
		if json.Unmarshal(msg["content"], &content) != nil || content == nil {
			continue
		}
		text, err := marshalText(*content + note)
		if err != nil {
			continue
		}
		msg["content"] = text
		if c["message"], err = marshalText(msg); err != nil {
			return nil, false
		}
		added = true
	}
	if !added {
		return nil, false
	}
	ch, err := marshalText(choices)
	if err != nil {
		return nil, false
	}
	top["choices"] = ch
	out, err := marshalText(top)
	return out, err == nil
}

// toolFinish — модель остановилась, чтобы вызвать инструмент: ответ дальше
// придёт следующим запросом, и пометка ему не место.
func toolFinish(reason string) bool { return reason == "tool_calls" || reason == "function_call" }

// marshalText — JSON без замены <, >, & на \u: и в пометке, и в тексте
// модели, который идёт обратно (json.RawMessage), они остаются, как были.
func marshalText(v any) (json.RawMessage, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// noteStream — ответ потоком (SSE): строки идут клиенту, как пришли, по
// мере прихода; перед «data: [DONE]» — кусок с пометкой, если поток кончился
// причиной остановки и это не вызов инструмента. id, model и created куска —
// как у кусков модели.
type noteStream struct {
	rc   io.ReadCloser
	ex   *exchange
	line []byte // начатая строка: ещё без \n
	out  []byte // готовое клиенту
	err  error  // ошибка чтения: отдаётся, когда out кончился
	buf  [32 << 10]byte

	finish        string // последняя причина остановки в потоке
	id, model     string
	created       json.RawMessage
	gaveUp, ended bool // строка длиннее maxNoteLine; [DONE] прошёл
}

func (b *noteStream) Read(p []byte) (int, error) {
	for len(b.out) == 0 && b.err == nil {
		n, err := b.rc.Read(b.buf[:])
		b.feed(b.buf[:n])
		if err != nil {
			b.out = append(b.out, b.line...) // хвост без \n — как есть
			b.line = nil
			b.err = err
		}
	}
	n := copy(p, b.out)
	b.out = b.out[n:]
	if len(b.out) == 0 && b.err != nil {
		return n, b.err
	}
	return n, nil
}

func (b *noteStream) Close() error { return b.rc.Close() }

// feed — кусок тела: целые строки — клиенту (с пометкой перед [DONE]),
// начатая — ждёт \n.
func (b *noteStream) feed(chunk []byte) {
	for len(chunk) > 0 {
		i := bytes.IndexByte(chunk, '\n')
		if i < 0 {
			b.line = append(b.line, chunk...)
			if len(b.line) > maxNoteLine { // строку не держим: как есть
				b.gaveUp = true
				b.out = append(b.out, b.line...)
				b.line = b.line[:0]
			}
			return
		}
		b.line = append(b.line, chunk[:i+1]...)
		chunk = chunk[i+1:]
		if len(b.line) > maxNoteLine { // пришла целиком, но длиннее: так же
			b.gaveUp = true
		}
		b.lineDone(b.line)
		b.line = b.line[:0]
	}
}

// lineDone — целая строка потока (с \n).
func (b *noteStream) lineDone(line []byte) {
	data, isData := bytes.CutPrefix(line, []byte("data:"))
	data = bytes.TrimSpace(data) // и \r\n в конце
	switch {
	case !isData || b.gaveUp:
	case string(data) == "[DONE]":
		if !b.ended && b.finish != "" && !toolFinish(b.finish) {
			b.out = append(b.out, b.noteEvent()...)
			b.ex.noted.Store(true)
		}
		b.ended = true
	default:
		b.look(data)
	}
	b.out = append(b.out, line...)
}

// look — что из куска нужно пометке: id, model, created и причина остановки.
func (b *noteStream) look(data []byte) {
	var c struct {
		ID      string          `json:"id"`
		Model   string          `json:"model"`
		Created json.RawMessage `json:"created"`
		Choices []struct {
			FinishReason *string `json:"finish_reason"`
		} `json:"choices"`
	}
	if json.Unmarshal(data, &c) != nil {
		return
	}
	if c.ID != "" {
		b.id = c.ID
	}
	if c.Model != "" {
		b.model = c.Model
	}
	if len(c.Created) > 0 && string(c.Created) != "null" {
		b.created = c.Created
	}
	for _, ch := range c.Choices {
		if ch.FinishReason != nil && *ch.FinishReason != "" {
			b.finish = *ch.FinishReason
		}
	}
}

// noteEvent — кусок потока с пометкой: событие SSE, как у модели.
func (b *noteStream) noteEvent() []byte {
	chunk := map[string]any{
		"object":  "chat.completion.chunk",
		"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"content": b.ex.note}, "finish_reason": nil}},
	}
	if b.id != "" {
		chunk["id"] = b.id
	}
	if b.model != "" {
		chunk["model"] = b.model
	}
	if len(b.created) > 0 {
		chunk["created"] = b.created
	}
	data, _ := marshalText(chunk) // строки и json.RawMessage из разобранного куска кодируются всегда
	return []byte("data: " + string(data) + "\n\n")
}
