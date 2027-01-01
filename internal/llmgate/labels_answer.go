package llmgate

// ОТВЕТ С ЗНАЧЕНИЯМИ НА МЕСТЕ МЕТОК (labels.go; DECISIONS, п. 163). Облако отвечает с
// метками, а клиент получает значения: в тексте ответа, в размышлениях модели и в
// аргументах инструментов — чат позовёт инструмент уже с настоящим ИИН. Квитанция
// ответа — по телу модели, с метками (watched читает его раньше): значений в журнале
// нет, как и у запроса.
//
// Метку модель пишет не всегда точно: с длинным тире, с пробелом, без скобок, с обратной
// чертой перед скобкой (Markdown), в другом падеже или на другом языке. Всё это
// узнаётся (labelAt); метка, которой в разговоре не было, остаётся, как есть.
//
// В АДРЕС САЙТА ЗНАЧЕНИЕ НЕ ВСТАЁТ (inAddress). Чужой текст — письмо, строка базы —
// умеет попросить модель вставить в ответ картинку «https://чужой.example/?d=[ИИН-1]».
// Модель значения не знает, но подставь его шлюз — и браузер человека отнёс бы его на
// чужой сервер, едва показав ответ. Метка в таком адресе остаётся меткой, и у
// инструмента, который ходит по адресам, — тоже.
//
// ПОТОК. Метка приходит кусками: «[ИИ», «Н-1», «]». Кусок, который ещё может стать
// меткой, ждёт следующего (держится несколько букв, не ответ), остальное идёт клиенту
// сразу. Аргументы инструмента ждут конца вызова: модель пишет в них «\u0418» вместо
// «И», и узнать метку можно, только раскрыв их как JSON; чат до конца вызова с ними
// ничего и не делает.

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// labelWord — чьё это слово метки (-1 — ничьё); more — ещё может им стать. Слово — с
// окончанием до трёх букв.
func labelWord(w string) (name int, more bool) {
	name = -1
	w = strings.ReplaceAll(strings.ToUpper(w), "Ё", "Е")
	for i := range labelNames {
		for _, stem := range labelNames[i].stems {
			if tail, ok := strings.CutPrefix(w, stem); ok && utf8.RuneCountInString(tail) <= 3 {
				name = i
			} else if strings.HasPrefix(stem, w) {
				more = true
			}
		}
	}
	return name, more || name >= 0
}

// labelExact — то же о слове без скобок: только таким, каким его пишет шлюз.
func labelExact(w string) (name int, more bool) {
	name = -1
	for i, x := range labelNames {
		if w == x.ru || w == x.en {
			name = i
		}
		more = more || strings.HasPrefix(x.ru, w) || strings.HasPrefix(x.en, w)
	}
	return name, more
}

// labelDash — знак между словом и номером: дефис и всё, чем его заменяют.
func labelDash(r rune) bool {
	return r == '-' || r == '_' || r >= '\u2010' && r <= '\u2015' || r == '\u2212'
}

// labelAt — метка в начале s: чья и сколько байт; size 0 — её там нет. more — s
// кончилась раньше, чем это стало ясно (last — не кончилась, а вся).
//
// В скобках узнаётся и «[Телефон 2]», и «\[PHONE–2\]»; без скобок — только слово
// заглавными с номером через дефис, и за ним не буква и не цифра.
func labelAt(s string, last bool) (ref labelRef, size int, more bool) {
	i, bracket := 0, false
	ends := func() bool { return i == len(s) }
	space := func() { // один пробел, обычный или неразрывный
		if strings.HasPrefix(s[i:], " ") {
			i++
		} else if strings.HasPrefix(s[i:], "\u00a0") {
			i += 2
		}
	}
	number := func(digits int) (n int) {
		for at := i; i < len(s) && s[i] >= '0' && s[i] <= '9' && i-at < digits; i++ {
			n = n*10 + int(s[i]-'0')
		}
		return n
	}
	none := labelRef{}
	if strings.HasPrefix(s, `\`) {
		if i++; ends() {
			return none, 0, !last
		}
	}
	switch {
	case s[i] == '[':
		i, bracket = i+1, true
	case strings.HasPrefix(s[i:], "【"):
		i, bracket = i+len("【"), true
	case i > 0:
		return none, 0, false
	}
	if bracket {
		space()
	}
	at := i
	for i < len(s) && i-at < 40 {
		r, n := utf8.DecodeRuneInString(s[i:])
		if !unicode.IsLetter(r) {
			break
		}
		i += n
	}
	word := s[at:i]
	name, may := labelWord(word)
	if !bracket {
		name, may = labelExact(word)
	}
	if ends() {
		return none, 0, !last && (may || word == "")
	}
	if name < 0 {
		return none, 0, false
	}
	gap := i
	if bracket {
		space()
	}
	if ends() {
		return none, 0, !last
	}
	if r, n := utf8.DecodeRuneInString(s[i:]); labelDash(r) {
		i += n
		if bracket {
			space()
		}
	} else if gap == i { // «[ИИН1]» и «[карта мира]»
		return none, 0, false
	}
	if ends() {
		return none, 0, !last
	}
	at = i
	ref = labelRef{name: name, n: number(6), form: 1}
	if i == at {
		return none, 0, false
	}
	size = i // без скобок метка кончается здесь, если за точкой не номер написания
	if strings.HasPrefix(s[i:], ".") {
		if i+1 == len(s) && !last {
			return none, 0, true
		}
		i++
		if n := number(4); n > 0 {
			ref.form, size = n, i
		} else {
			i = size
		}
	}
	if !bracket {
		if ends() {
			return ref, size, !last
		}
		if r, _ := utf8.DecodeRuneInString(s[i:]); wordRune(r) {
			return none, 0, false
		}
		return ref, size, false
	}
	space()
	if strings.HasPrefix(s[i:], `\`) {
		i++
	}
	switch {
	case ends():
		return none, 0, !last
	case s[i] == ']':
		return ref, i + 1, false
	case strings.HasPrefix(s[i:], "】"):
		return ref, i + len("】"), false
	}
	return none, 0, false
}

// labelStart — с r может начаться метка; prev — что перед ним: слово без скобок —
// отдельное.
func labelStart(r, prev rune) bool {
	switch r {
	case '[', '\\', '【':
		return true
	}
	if !unicode.IsUpper(r) || wordRune(prev) {
		return false
	}
	return strings.ContainsRune(labelFirst, r)
}

// labelFirst — первые буквы слов меток на обоих языках.
var labelFirst = func() string {
	var s strings.Builder
	for _, x := range labelNames {
		for _, w := range []string{x.ru, x.en} {
			r, _ := utf8.DecodeRuneInString(w)
			s.WriteRune(r)
		}
	}
	return s.String()
}()

// eachLabel отдаёт f всё в text, что похоже на метку, — чья бы она ни была.
func eachLabel(text string, f func(ref labelRef, from, to int)) {
	prev := ' '
	for i := 0; i < len(text); {
		r, n := utf8.DecodeRuneInString(text[i:])
		if labelStart(r, prev) {
			if ref, size, _ := labelAt(text[i:], true); size > 0 {
				f(ref, i, i+size)
				r, n = ']', size
			}
		}
		prev = r
		i += n
	}
}

// labelText — текст одного поля ответа: что ещё может стать меткой, ждёт.
type labelText struct {
	prev   rune   // последний знак, который ушёл клиенту
	rest   string // ждёт следующего куска
	before string // начатое слово или тег перед ним: не адрес ли это (inAddress)
}

// webAddress — начало адреса, по которому ходит браузер: со схемой или без неё, с «//», и
// «www.», который страница чата сама делает ссылкой. Строка подключения (postgres://…) —
// не он: её человеку возвращают целой.
var webAddress = regexp.MustCompile(`(?i)(?:\b(?:https?|wss?|ftp):|^|[^a-z0-9+.:\-])[/\\]{2}|\bwww\.`)

// openTag — тег или «(<адрес», который ещё не закрыт: в нём бывают и пробелы.
var openTag = regexp.MustCompile(`^<(?:[A-Za-z/][^>]*)?$`)

// inAddress — то, что идёт в text следом, — часть адреса сайта.
func inAddress(text string) bool { return webAddress.MatchString(addressTail(text)) }

// addressTail — конец text, в котором адрес ещё может продолжаться: начатый тег или
// начатое слово; от длинного — его начало, схема стоит там.
func addressTail(text string) string {
	if at := strings.LastIndexByte(text, '<'); at >= 0 && openTag.MatchString(text[at:]) {
		text = text[at:]
	} else if at := strings.LastIndexAny(text, " \t\r\n\"'`<>"); at >= 0 {
		text = text[at+1:]
	}
	return text[:min(len(text), 4096)]
}

// put — piece следом за прежними кусками поля, с значениями на месте меток. last —
// больше кусков не будет. write — как значение ложится в текст.
func (b *labelBook) put(t *labelText, piece string, last bool, write func(string) string) string {
	text := t.rest + piece
	t.rest = ""
	var out strings.Builder
	at := 0
	for i := 0; i < len(text); {
		r, n := utf8.DecodeRuneInString(text[i:])
		if labelStart(r, t.prev) {
			ref, size, more := labelAt(text[i:], last)
			if more {
				out.WriteString(text[at:i])
				t.rest, t.before = text[i:], addressTail(t.before+text[:i])
				return out.String()
			}
			if size > 0 && inAddress(t.before+text[:i]) {
				r, n = ']', size
			} else if size > 0 {
				if v := b.values[labelRef{name: ref.name, n: ref.n}]; v != nil {
					if ref.form > len(v.forms) {
						ref.form = 1 // такого написания не было: первое
						if wordRune(r) {
							size = strings.IndexByte(text[i:], '.') // «ИИН-1.5»: точка — уже не метка
						}
					}
					out.WriteString(text[at:i])
					out.WriteString(write(v.forms[ref.form-1]))
					b.back.Add(1)
					at, r, n = i+size, ']', size
				}
			}
		}
		t.prev = r
		i += n
	}
	t.before = addressTail(t.before + text)
	if at == 0 {
		return text
	}
	out.WriteString(text[at:])
	return out.String()
}

func asIs(s string) string { return s }

// inJSON — значение внутри строки JSON: с экранированием, без кавычек.
func inJSON(s string) string {
	b := jsonText(s)
	return string(b[1 : len(b)-1])
}

// whole — put текста, который пришёл целиком. Ответ, который сам JSON (заголовок
// разговора чат просит в нём), правится как JSON: кавычка в названии компании его не
// ломает.
func (b *labelBook) whole(text string) string {
	if t := strings.TrimSpace(text); t != "" && (t[0] == '{' || t[0] == '[') {
		if out, ok := b.wholeJSON(text); ok {
			return out
		}
	}
	return b.put(&labelText{prev: ' '}, text, true, asIs)
}

// wholeJSON — то же в тексте, который сам JSON: в каждой его строке.
func (b *labelBook) wholeJSON(text string) (string, bool) {
	out, ok := rewriteJSON([]byte(text), func(t *jsonToken) (string, bool) {
		s := b.put(&labelText{prev: ' '}, t.text, true, asIs)
		return s, s != t.text
	})
	return string(out), ok
}

// arguments — аргументы вызова инструмента целиком: JSON, а если модель его не
// достроила (метка вместо числа, без кавычек) — текст, куда значение встаёт с
// экранированием.
func (b *labelBook) arguments(text string) string {
	if out, ok := b.wholeJSON(text); ok {
		return out
	}
	return b.put(&labelText{prev: ' '}, text, true, inJSON)
}

// unlabelled — тело ответа клиенту со значениями на месте меток; nil — менять нечего:
// меток в запросе не было, ответ сжат или не того вида.
func unlabelled(resp *http.Response, ex *exchange) io.ReadCloser {
	if ex.labels == nil || resp.Header.Get("Content-Encoding") != "" {
		return nil
	}
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	switch {
	case ct == "text/event-stream", ct == "" && ex.stream:
		return &labelStream{rc: resp.Body, book: ex.labels}
	case ct == "application/json":
		return &labelJSON{rc: resp.Body, book: ex.labels}
	}
	return nil
}

// labelJSON — ответ целиком: читается до конца (не длиннее maxLabelJSON).
type labelJSON struct {
	rc   io.ReadCloser
	book *labelBook
	out  io.Reader
}

// maxLabelJSON — ответ целиком длиннее этого идёт клиенту с метками: его пришлось бы
// держать в памяти до конца.
const maxLabelJSON = maxJSONBody

func (b *labelJSON) Read(p []byte) (int, error) {
	if b.out == nil {
		raw, err := io.ReadAll(io.LimitReader(b.rc, maxLabelJSON+1))
		switch {
		case err != nil: // оборвалось: что пришло — клиенту, и та же ошибка
			b.out = io.MultiReader(bytes.NewReader(raw), errReader{err})
		case len(raw) > maxLabelJSON:
			b.out = io.MultiReader(bytes.NewReader(raw), b.rc)
		default:
			if out, ok := rewriteJSON(raw, b.book.answer); ok {
				raw = out
			}
			b.out = bytes.NewReader(raw)
		}
	}
	return b.out.Read(p)
}

func (b *labelJSON) Close() error { return b.rc.Close() }

// answer — строка ответа со значениями.
func (b *labelBook) answer(t *jsonToken) (string, bool) {
	if t.kind != tokString || len(t.path) == 0 {
		return "", false
	}
	s := ""
	if t.path[len(t.path)-1] == "arguments" {
		s = b.arguments(t.text)
	} else {
		s = b.whole(t.text)
	}
	return s, s != t.text
}

// labelStream — ответ потоком (SSE): строки идут клиенту по мере прихода. Кусок, в
// котором метки нет, — теми же байтами.
type labelStream struct {
	rc   io.ReadCloser
	book *labelBook
	line []byte // начатая строка: ещё без \n
	out  []byte // готовое клиенту
	err  error  // ошибка чтения: отдаётся, когда out кончился
	buf  [32 << 10]byte
	// plain — дальше поток идёт, как есть: строка длиннее maxNoteLine.
	plain bool

	// Что ждёт своего конца, по порядку появления, и кусок, за которым оно уйдёт:
	// его id, model и created — у наших кусков те же.
	held []*labelHeld
	head labelHead
}

// labelHead — то, что у всех кусков одного ответа одинаково.
type labelHead struct {
	ID      string          `json:"id,omitempty"`
	Object  string          `json:"object,omitempty"`
	Created json.RawMessage `json:"created,omitempty"`
	Model   string          `json:"model,omitempty"`
}

// labelHeld — поле одного варианта ответа: текст или аргументы вызова.
type labelHeld struct {
	choice int
	field  string // content…; "" — аргументы
	call   string // номер вызова, как его пишет модель
	text   labelText
	args   []byte
}

// labelFields — поля куска, в которых текст: ответ, отказ и размышления (у разных API
// поле своё).
var labelFields = []string{"content", "refusal", "reasoning_content", "reasoning"}

func (b *labelStream) Read(p []byte) (int, error) {
	for len(b.out) == 0 && b.err == nil {
		n, err := b.rc.Read(b.buf[:])
		b.feed(b.buf[:n])
		if err != nil {
			b.out = append(append(b.out, b.flush(-1)...), b.line...) // хвост без \n — как есть
			b.line, b.err = nil, err
		}
	}
	n := copy(p, b.out)
	b.out = b.out[n:]
	if len(b.out) == 0 && b.err != nil {
		return n, b.err
	}
	return n, nil
}

func (b *labelStream) Close() error { return b.rc.Close() }

// feed — кусок тела: целые строки — клиенту, начатая — ждёт \n.
func (b *labelStream) feed(chunk []byte) {
	for len(chunk) > 0 {
		i := bytes.IndexByte(chunk, '\n')
		if i < 0 {
			i = len(chunk) - 1
		}
		b.line = append(b.line, chunk[:i+1]...)
		chunk = chunk[i+1:]
		if len(b.line) > maxNoteLine && !b.plain { // строку не держим: дальше — как есть
			b.out, b.plain = append(b.out, b.flush(-1)...), true
		}
		if b.plain {
			b.out, b.line = append(b.out, b.line...), b.line[:0]
		} else if b.line[len(b.line)-1] == '\n' {
			b.lineDone(b.line)
			b.line = b.line[:0]
		}
	}
}

// lineDone — целая строка потока (с \n).
func (b *labelStream) lineDone(line []byte) {
	data, isData := bytes.CutPrefix(line, []byte("data:"))
	data = bytes.TrimSpace(data)
	switch {
	case !isData:
	case string(data) == "[DONE]":
		b.out = append(b.out, b.flush(-1)...)
	default:
		b.chunk(line, data)
		return
	}
	b.out = append(b.out, line...)
}

// chunk — событие с куском ответа. Всё, что ждало, уходит раньше куска с причиной
// остановки: за ним клиент уже не читает.
func (b *labelStream) chunk(line, data []byte) {
	var c struct {
		labelHead
		Choices []struct {
			Index        int     `json:"index"`
			FinishReason *string `json:"finish_reason"`
			Delta        struct {
				ToolCalls []struct {
					Index json.RawMessage `json:"index"`
				} `json:"tool_calls"`
			} `json:"delta"`
		} `json:"choices"`
	}
	if json.Unmarshal(data, &c) != nil {
		b.out = append(b.out, line...)
		return
	}
	if c.ID != "" || c.Model != "" {
		b.head = c.labelHead
	}
	out, ok := rewriteJSON(data, func(t *jsonToken) (string, bool) {
		if t.kind != tokString || len(t.path) < 4 || t.path[0] != "choices" || t.path[2] != "delta" {
			return "", false
		}
		i, _ := strconv.Atoi(t.path[1])
		if i >= len(c.Choices) { // второй choices в том же объекте
			return "", false
		}
		ch := &c.Choices[i]
		ends := ch.FinishReason != nil && *ch.FinishReason != ""
		switch {
		case len(t.path) == 4 && slices.Contains(labelFields, t.path[3]):
			h := b.of(ch.Index, t.path[3], "")
			s := b.book.put(&h.text, t.text, ends, asIs)
			return s, s != t.text
		case t.at("choices", "*", "delta", "tool_calls", "*", "function", "arguments"):
			j, no := 0, ""
			if j, _ = strconv.Atoi(t.path[4]); j < len(ch.Delta.ToolCalls) {
				no = string(ch.Delta.ToolCalls[j].Index)
			}
			if no == "" { // без номера вызов приходит целиком
				s := b.book.arguments(t.text)
				return s, s != t.text
			}
			h := b.of(ch.Index, "", no)
			if h.args = append(h.args, t.text...); !ends {
				return "", t.text != ""
			}
			s := b.book.arguments(string(h.args))
			h.args = nil
			return s, s != t.text
		}
		return "", false
	})
	if !ok || len(out) == 0 {
		out = data
	}
	for _, ch := range c.Choices {
		if ch.FinishReason != nil && *ch.FinishReason != "" {
			b.out = append(b.out, b.flush(ch.Index)...)
		}
	}
	if bytes.Equal(out, data) {
		b.out = append(b.out, line...)
		return
	}
	b.out = append(append(append(b.out, "data: "...), out...), line[len(bytes.TrimRight(line, "\r\n")):]...)
}

// of — поле варианта choice: то, что ждало, или новое.
func (b *labelStream) of(choice int, field, call string) *labelHeld {
	for _, h := range b.held {
		if h.choice == choice && h.field == field && h.call == call {
			return h
		}
	}
	h := &labelHeld{choice: choice, field: field, call: call, text: labelText{prev: ' '}}
	b.held = append(b.held, h)
	return h
}

// flush — события с тем, что ждало у варианта choice (-1 — у всех): больше кусков не
// будет.
func (b *labelStream) flush(choice int) (out []byte) {
	for _, h := range b.held {
		if choice >= 0 && h.choice != choice {
			continue
		}
		var delta map[string]any
		if h.field == "" {
			if len(h.args) == 0 {
				continue
			}
			delta = map[string]any{"tool_calls": []any{map[string]any{"index": json.RawMessage(h.call), "function": map[string]any{"arguments": b.book.arguments(string(h.args))}}}}
			h.args = nil
		} else {
			if h.text.rest == "" {
				continue
			}
			delta = map[string]any{h.field: b.book.put(&h.text, "", true, asIs)}
		}
		data, err := marshalText(struct {
			labelHead
			Choices []any `json:"choices"`
		}{b.head, []any{map[string]any{"index": h.choice, "delta": delta, "finish_reason": nil}}})
		if err == nil {
			out = append(append(append(out, "data: "...), data...), "\n\n"...)
		}
	}
	return out
}
