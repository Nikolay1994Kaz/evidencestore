package llmgate

// МЕТКИ ВМЕСТО ЛИЧНОГО (DECISIONS, п. 163).
//
// У офиса без видеокарты своей модели нет, и увести личное некуда. Маршрут с
// "labels": true отдаёт облаку не само значение, а метку — «[ИИН-1]», «[ТЕЛЕФОН-2]», —
// и в ответ ставит значение обратно (labels_answer.go): человек и его инструменты
// видят настоящее, облако — никогда. То же — со строками базы, которые прочитал
// помощник чата: для шлюза это такой же текст разговора.
//
// Только Chat Completions: так говорит чат. Агенту, который пишет код, метки ломают
// код (п. 60), и маршрут Anthropic их не берёт.
//
// КАКАЯ МЕТКА. Слово — по виду находки и языку чата, номер — по порядку в разговоре.
// Одно значение — один номер, как бы его ни написали: «8 701 123 45 67» и
// «+77011234567» — [ТЕЛЕФОН-1] и [ТЕЛЕФОН-1.2], «Ромашка» и «Ромашкой» — [ИМЯ-1] и
// [ИМЯ-1.2]. Без общего номера модель сочла бы их разными («телефон в базе другой»), а
// без «.2» обратно встала бы не та запись, и запрос к базе ничего бы не нашёл.
// Разговор клиент шлёт целиком каждый раз, и номера считаются заново: между запросами
// шлюз ничего не помнит.
//
// ЧТО УХОДИТ. Меняются только строки, где нашлось личное, остальные байты тела — как
// пришли. Значение, найденное правилом в одном месте, заменяется и там, где правило
// его не узнаёт (пароль из строки «пароль: …», повторённый в ответе модели). К
// указаниям модели дописывается строка, что это за метки.
//
// Тело с метками проверяется теми же правилами заново, пока не останется ничего.
// Замена открывает то, чего правило раньше не видело: в «Иванов900101300017» имя —
// не слово, пока рядом не метка. Не кончается — запрос не уходит.
//
// ЧЕГО МЕТКОЙ НЕ ЗАКРЫТЬ. Гриф и текст шаблона — это весь документ, а не слово в нём; что
// в картинке, в звуке и в файле, шлюз не прочтёт (снимок удостоверения — тоже картинка),
// а текст в base64 не поправит; сжатое тело и тело, которое не разобрать, не прочесть;
// имя инструмента меткой не бывает. Такой запрос идёт к своей модели маршрута, если она
// есть, а нет её — никуда: отказ говорит, что мешает (refuseWithheld).

import (
	"cmp"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode"
	"unicode/utf8"

	"github.com/Nikolay1994Kaz/evidencestore/internal/fingerprint"
)

// Слова меток: номера в labelNames.
const (
	labelIIN = iota
	labelCard
	labelAccount
	labelPhone
	labelPassport
	labelEmail
	labelSecret
	labelTerm
	labelListed
	labelNumber
)

// labelName — слово метки: как шлюз его пишет и с какого начала узнаёт в ответе.
// Модель переводит метку вместе с текстом и склоняет её: «[PHONE-1]», «[КАРТЫ-1]».
type labelName struct {
	ru, en string
	stems  []string // заглавными, без ё
}

var labelNames = [...]labelName{
	labelIIN:      {"ИИН", "IIN", []string{"ИИН", "IIN"}},
	labelCard:     {"КАРТА", "CARD", []string{"КАРТ", "CARD"}},
	labelAccount:  {"СЧЁТ", "ACCOUNT", []string{"СЧЕТ", "ACCOUNT"}},
	labelPhone:    {"ТЕЛЕФОН", "PHONE", []string{"ТЕЛЕФОН", "PHONE"}},
	labelPassport: {"ПАСПОРТ", "PASSPORT", []string{"ПАСПОРТ", "PASSPORT"}},
	labelEmail:    {"ПОЧТА", "EMAIL", []string{"ПОЧТ", "EMAIL"}},
	labelSecret:   {"СЕКРЕТ", "SECRET", []string{"СЕКРЕТ", "SECRET"}},
	labelTerm:     {"СЛОВО", "WORD", []string{"СЛОВ", "WORD"}},
	labelListed:   {"ИМЯ", "NAME", []string{"ИМЯ", "ИМЕН", "NAME"}},
	labelNumber:   {"НОМЕР", "NUMBER", []string{"НОМЕР", "NUMBER"}},
}

// labelOf — слово метки для находок вида; прочие виды меткой не закрыть. Имя из
// списка компании, в котором больше цифр, чем букв, — номер (labelWordOf).
var labelOf = map[string]int{
	FindSecret: labelSecret, FindIIN: labelIIN, FindCard: labelCard, FindIBAN: labelAccount, FindPhone: labelPhone,
	FindDoc: labelPassport, FindEmail: labelEmail, FindTerm: labelTerm, FindListed: labelListed,
}

const (
	// maxLabels — столько разных значений одного запроса получают метки. Больше
	// бывает у выгрузки базы, а держать их приходится до конца ответа: такой запрос —
	// как тот, который меткой не закрыть.
	maxLabels = 10_000
	// labelAway — на столько номер метки дальше похожих слов самого текста: в нём уже
	// есть «КАРТА-1», и модель могла бы продолжить ряд, дописав «КАРТА-2».
	labelAway = 100
	// repeatMin — значение короче правилом не найденное не ищется: четыре знака пароля
	// нашлись бы в любом слове (как echoWhole).
	repeatMin = echoWhole
)

// labelRounds — сколько раз тело получает метки: каждая проверка готового может найти ещё
// (write). Настоящему тексту хватает двух; тесты уменьшают.
var labelRounds = 4

// labelRef — метка в тексте: слово, номер и какое написание значения (с 1).
type labelRef struct{ name, n, form int }

// labelValue — одно значение разговора.
type labelValue struct {
	name, n int
	kind    string
	forms   []string // написания по порядку, раскрытые
}

type labelID struct {
	name int
	norm string // значение без оформления (labelNorm)
}

// labelBook — метки одного запроса: он живёт, пока идёт ответ, и больше значений шлюз
// нигде не держит.
type labelBook struct {
	russian bool
	order   []*labelValue            // по порядку номеров
	values  map[labelRef]*labelValue // по слову и номеру (form — 0)
	byKey   map[labelID]*labelValue
	byText  map[string]*labelValue // написание → чьё оно
	last    [len(labelNames)]int   // последний занятый номер слова
	// repeat — какой длины бывают значения, повтор которых ищется и без правила: по
	// первым repeatMin байтам, длинные первыми. first — первые байты этих значений.
	repeat map[string][]int
	first  [256]bool
	// back — сколько меток ответа уступили место значениям.
	back atomic.Int64
}

func newLabelBook(russian bool) *labelBook {
	return &labelBook{russian: russian, values: map[labelRef]*labelValue{}, byKey: map[labelID]*labelValue{}, byText: map[string]*labelValue{}, repeat: map[string][]int{}}
}

// word — слово метки на языке чата.
func (b *labelBook) word(name int) string {
	if b.russian {
		return labelNames[name].ru
	}
	return labelNames[name].en
}

// label — метка написания form значения v.
func (b *labelBook) label(v *labelValue, form int) string {
	s := "[" + b.word(v.name) + "-" + strconv.Itoa(v.n)
	if form > 1 {
		s += "." + strconv.Itoa(form)
	}
	return s + "]"
}

// labelWordOf — слово метки находки: имя из списка компании, где цифр не меньше, чем
// букв, — номер договора, а не имя.
func labelWordOf(kind, norm string) int {
	name := labelOf[kind]
	if kind != FindListed {
		return name
	}
	digits, letters := 0, 0
	for _, r := range norm {
		switch {
		case unicode.IsDigit(r):
			digits++
		case unicode.IsLetter(r):
			letters++
		}
	}
	if digits >= letters {
		return labelNumber
	}
	return name
}

// labelNorm — значение без оформления: у номера карты и телефона — цифры (восьмёрка в
// начале — то же, что +7), у имени из списка — слова без окончаний и формы
// собственности, у слова компании — слово из настроек.
func labelNorm(p labelPlace) string {
	switch p.kind {
	case FindTerm:
		return p.term
	case FindListed:
		return fingerprint.Key(p.text)
	case FindEmail:
		return strings.ToLower(p.text)
	case FindCard, FindPhone:
		d := strings.Map(func(r rune) rune {
			if r >= '0' && r <= '9' {
				return r
			}
			return -1
		}, p.text)
		if p.kind == FindPhone && strings.HasPrefix(d, "8") {
			d = "7" + d[1:]
		}
		return d
	}
	return p.text
}

// labelPlace — место строки, которое закроет метка.
type labelPlace struct {
	from, to   int
	kind       string
	text, term string // значение и слово компании, по которому оно нашлось
}

// take — метка значения, стоящего на месте p; новому даёт номер. "" — значений уже
// maxLabels.
func (b *labelBook) take(p labelPlace) string {
	v := b.byText[p.text]
	if v == nil {
		norm := labelNorm(p)
		key := labelID{labelWordOf(p.kind, norm), norm}
		if v = b.byKey[key]; v == nil {
			b.last[key.name]++
			v = &labelValue{name: key.name, n: b.last[key.name], kind: p.kind}
			b.order, b.byKey[key], b.values[labelRef{name: v.name, n: v.n}] = append(b.order, v), v, v
		}
	}
	i := slices.Index(v.forms, p.text)
	if i < 0 {
		if len(b.byText) >= maxLabels {
			return ""
		}
		text := strings.Clone(p.text) // кусок строки тела: её целиком не держать
		i, v.forms, b.byText[text] = len(v.forms), append(v.forms, text), v
		b.remember(v.kind, text)
	}
	return b.label(v, i+1)
}

// remember — повтор text искать и там, где правило его не узнаёт. Имена и слова
// компании правило находит везде.
func (b *labelBook) remember(kind, text string) {
	if kind == FindTerm || kind == FindListed || utf8.RuneCountInString(text) < repeatMin {
		return
	}
	k := text[:repeatMin]
	b.first[k[0]] = true
	// Длинные первыми: токен, а не его начало, найденное отдельно.
	if i, found := slices.BinarySearchFunc(b.repeat[k], len(text), func(have, want int) int { return cmp.Compare(want, have) }); !found {
		b.repeat[k] = slices.Insert(b.repeat[k], i, len(text))
	}
}

// repeats — где в строке стоят значения, уже найденные в разговоре; текст в тексте — в
// раскрытом виде (private_unescape.go).
func (b *labelBook) repeats(str string, depth int) []labelPlace {
	if len(b.repeat) == 0 {
		return nil
	}
	var out []labelPlace
next:
	for i := 0; i+repeatMin <= len(str); {
		if b.first[str[i]] {
			for _, n := range b.repeat[str[i:i+repeatMin]] {
				if i+n > len(str) {
					continue
				}
				if v := b.byText[str[i:i+n]]; v != nil {
					out = append(out, labelPlace{from: i, to: i + n, kind: v.kind, text: str[i : i+n]})
					i += n
					continue next
				}
			}
		}
		i++
	}
	if depth < maxUnescape {
		if un, sh, ok := unescaped(str); ok {
			for _, p := range b.repeats(un, depth+1) {
				p.from, p.to = origStart(sh, p.from), origEnd(sh, p.to)
				out = append(out, p)
			}
		}
	}
	return out
}

// over — что в куске text[from:to] от меток этой книги: own — они, их части и знаки, ни
// буквы своей, ни цифры; part — есть и они, и ещё что-то.
func (b *labelBook) over(text string, from, to int) (own, part bool) {
	if len(b.order) == 0 || from >= to {
		return false, false
	}
	rest, at := "", from
	eachLabel(text, func(ref labelRef, x, y int) {
		if b.values[labelRef{name: ref.name, n: ref.n}] != nil && x < to && y > from {
			rest, at, own = rest+text[at:max(at, x)], min(y, to), true
		}
	})
	if own && strings.ContainsFunc(rest+text[at:to], func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }) {
		own, part = false, true
	}
	return own, part
}

// joined — места по порядку; перекрытые — одно, от начала первого до конца последнего.
func joined(str string, all []labelPlace) []labelPlace {
	slices.SortStableFunc(all, func(x, y labelPlace) int {
		return cmp.Or(cmp.Compare(x.from, y.from), cmp.Compare(y.to, x.to))
	})
	out := all[:0]
	for _, p := range all {
		if n := len(out); n > 0 && p.from < out[n-1].to {
			if last := &out[n-1]; p.to > last.to {
				text := str[last.from:p.to]
				*last = labelPlace{last.from, p.to, last.kind, text, text}
			}
			continue
		}
		out = append(out, p)
	}
	return out
}

// labelled — что вышло с телом запроса.
type labelled struct {
	book *labelBook
	body []byte // каким оно уходит; nil — облаку его отдать нельзя
	// kinds — что закрыто: вид и сколько мест; fresh — виды среди нового, после
	// последнего ответа модели.
	kinds []FindCount
	fresh []string
	// blocked — чего меткой не закрыть: виды по алфавиту.
	blocked []string
}

// labelRun — один проход по телу.
type labelRun struct {
	sc      *scanner
	book    *labelBook
	places  map[int][]labelPlace // где строка начинается в теле → места в ней
	blocked map[string]bool
	counts  map[string]int
	// Что нужно для строки модели: роль первого сообщения и чем в нём текст, есть ли
	// инструменты; у нового — номер последнего сообщения модели.
	role     string
	content  byte
	messages bool
	tools    bool
	answered int
	where    map[string]int // вид → последнее сообщение, где он стоит (с 1); вне сообщений — 0
}

// label закрывает личное тела body метками. nil — личного в нём нет. Тело — запрос
// Chat Completions, не сжатый.
func (s *scanner) label(body []byte, russian bool) *labelled {
	r := &labelRun{sc: s, book: newLabelBook(russian), places: map[int][]labelPlace{}, blocked: map[string]bool{}, counts: map[string]int{}, answered: -1, where: map[string]int{}}
	if !eachJSON(body, r.find) {
		r.blocked[reasonUnreadable] = true
	}
	if len(r.blocked) == 0 && len(r.places) == 0 {
		return nil
	}
	l := &labelled{book: r.book}
	if len(r.blocked) == 0 {
		l.body = r.write(body)
	}
	if len(r.blocked) > 0 {
		l.blocked = slices.Sorted(maps.Keys(r.blocked))
		return l
	}
	l.kinds = findCounts(r.counts)
	for _, f := range l.kinds {
		if r.where[f.Kind] > r.answered+1 {
			l.fresh = append(l.fresh, f.Kind)
		}
	}
	return l
}

// named — строка, которой метка не годится: имена инструментов и номера вызовов — часть
// протокола, и API их проверяет.
func (t *jsonToken) named() bool {
	switch t.path[len(t.path)-1] {
	case "name", "id", "tool_call_id", "role", "type":
		return true
	}
	return false
}

// find — первый проход: что где нашлось. Имя модели задал администратор, личного в нём
// нет.
func (r *labelRun) find(t *jsonToken) {
	if len(t.path) > 0 && t.path[0] == "messages" {
		r.look(t)
	}
	if t.at("tools") && t.kind == tokOpen {
		r.tools = true
	}
	if t.at("model") {
		return
	}
	switch t.kind {
	case tokKey, tokNumber:
		r.block(r.sc.spans(t.text))
	case tokString:
		if len(t.path) > 0 && t.named() {
			r.block(r.sc.spans(t.text))
			return
		}
		if n := len(t.path); n > 1 && t.path[n-2] == "input_audio" && t.path[n-1] == "data" && r.sc.on[FindAttachment] {
			r.blocked[FindAttachment] = true // звук: он и не data:, и не текст
		}
		if places := r.read(t.text); len(places) > 0 {
			r.places[t.start] = places
			n := 0
			if len(t.path) > 1 && t.path[0] == "messages" {
				i, _ := strconv.Atoi(t.path[1])
				n = i + 1
			}
			for _, p := range places {
				r.where[p.kind] = max(r.where[p.kind], n)
			}
		}
	}
}

// look — что из сообщений нужно строке модели (line).
func (r *labelRun) look(t *jsonToken) {
	switch {
	case t.at("messages") && t.kind == tokOpen && t.array:
		r.messages = true
	case t.at("messages", "0", "role") && t.kind == tokString:
		r.role = t.text
	case t.at("messages", "0", "content") && (t.kind == tokString || t.kind == tokOpen && t.array):
		r.content = t.kind
	}
	if t.at("messages", "*", "role") && t.kind == tokString && t.text == "assistant" {
		r.answered, _ = strconv.Atoi(t.path[1])
	}
}

func (r *labelRun) block(found []span) {
	for _, x := range found {
		r.blocked[x.kind] = true
	}
}

// read — места строки v, которые закроет метка; чего она не закроет — в blocked. Что и
// как читается, — как в scanner.text. Метки, которые уже стоят, — не личное: слово метки
// бывает и словом компании («карта», «счёт»). Находка, которая захватила часть метки, —
// не закрыть: значение с меткой внутри обратно не встало бы.
func (r *labelRun) read(v string) []labelPlace {
	if head, payload, ok := dataURL(v); ok {
		if r.sc.on[FindAttachment] {
			r.blocked[FindAttachment] = true
		}
		r.block(r.sc.spans(head))
		if t, ok := textIn(payload); ok {
			r.block(r.sc.spans(t))
		}
		return nil
	}
	if len(v) >= b64Min && isBase64(v) {
		if t, ok := textIn(v); ok {
			r.block(r.sc.spans(t))
		}
		if len(v) >= blobMin {
			return nil
		}
	}
	var all []labelPlace
	for _, x := range r.sc.rawSpans(v) {
		own, part := r.book.over(v, x.from, x.to)
		if own {
			continue
		}
		if _, ok := labelOf[x.kind]; !ok || x.from >= x.to || part {
			r.blocked[x.kind] = true
			continue
		}
		all = append(all, labelPlace{from: x.from, to: x.to, kind: x.kind, text: x.text, term: x.term})
	}
	return joined(v, all)
}

// write — тело с метками, в котором правила больше ничего не находят, и строкой модели о
// них. Не вышло — причина в blocked.
func (r *labelRun) write(body []byte) []byte {
	// Номера — мимо похожих слов, которые в разговоре уже есть.
	top := [len(labelNames)]int{}
	eachJSON(body, func(t *jsonToken) {
		if t.kind == tokString {
			eachLabel(t.text, func(ref labelRef, _, _ int) { top[ref.name] = max(top[ref.name], ref.n) })
		}
	})
	for i, n := range top {
		if n > 0 {
			r.book.last[i] = n + labelAway
		}
	}
	for round := 1; len(r.places) > 0; round++ {
		// Значения — по порядку разговора: строка модели называет первые, а повтор ищется и
		// раньше того места, где правило значение узнало.
		for _, at := range slices.Sorted(maps.Keys(r.places)) {
			for _, p := range r.places[at] {
				if round > labelRounds || r.book.take(p) == "" {
					r.blocked[p.kind] = true
					return nil
				}
			}
		}
		body, _ = rewriteJSON(body, func(t *jsonToken) (string, bool) {
			if t.kind != tokString || t.at("model") || len(t.path) > 0 && t.named() {
				return "", false
			}
			s := r.replace(t)
			return s, s != t.text
		})
		r.places = map[int][]labelPlace{}
		if !eachJSON(body, r.find) {
			r.blocked[reasonUnreadable] = true
		}
		if len(r.blocked) > 0 {
			return nil
		}
	}
	if !r.messages { // строке модели некуда встать: это не запрос Chat Completions
		r.blocked[reasonUnreadable] = true
		return nil
	}
	return r.instruct(body)
}

// instruct — тело со строкой о метках в указаниях модели.
func (r *labelRun) instruct(body []byte) []byte {
	line := r.line()
	var edits []jsonEdit
	eachJSON(body, func(t *jsonToken) {
		switch first := t.at("messages", "0", "content"); {
		case first && t.kind == tokString && r.instructed():
			s := t.text
			if s != "" {
				s += "\n\n"
			}
			edits = append(edits, jsonEdit{t.start, t.end, jsonText(s + line)})
		case first && t.kind == tokClose && t.array && r.instructed():
			part := append([]byte(`{"type":"text","text":`), jsonText(line)...)
			part = append(part, '}')
			if !emptyBefore(body, t.start) {
				part = append([]byte{','}, part...)
			}
			edits = append(edits, jsonEdit{t.start, t.start, part})
		case t.at("messages") && t.kind == tokOpen && t.array && !r.instructed():
			msg := append([]byte(`{"role":"system","content":`), jsonText(line)...)
			msg = append(msg, '}')
			if !emptyAfter(body, t.end) {
				msg = append(msg, ',')
			}
			edits = append(edits, jsonEdit{t.end, t.end, msg})
		}
	})
	return editJSON(body, edits)
}

// instructed — первое сообщение — указания модели с текстом: строка о метках встаёт в
// их конец. Двух сообщений с указаниями подряд иные модели не берут.
func (r *labelRun) instructed() bool {
	return (r.role == "system" || r.role == "developer") && r.content != 0
}

// emptyBefore, emptyAfter — массив, чья скобка стоит у байта at, пуст с этой стороны.
func emptyBefore(body []byte, at int) bool {
	for at--; at >= 0 && skipSpace(body[at:at+1], 0) == 1; at-- {
	}
	return at >= 0 && body[at] == '['
}

func emptyAfter(body []byte, at int) bool {
	at = skipSpace(body, at)
	return at < len(body) && body[at] == ']'
}

// replace — строка куска t с метками вместо найденного и его повторов.
func (r *labelRun) replace(t *jsonToken) string {
	v := t.text
	if len(v) >= blobMin && isBase64(v) { // вложение: его не трогают (read)
		return v
	}
	if _, _, ok := dataURL(v); ok {
		return v
	}
	all := slices.Concat(r.places[t.start], r.book.repeats(v, 0))
	if len(all) == 0 {
		return v
	}
	var b strings.Builder
	at := 0
	for _, p := range joined(v, all) {
		label := r.book.take(p)
		if label == "" {
			r.blocked[p.kind] = true
			return v
		}
		b.WriteString(v[at:p.from])
		b.WriteString(label)
		at = p.to
		r.counts[p.kind]++
	}
	return b.String() + v[at:]
}

// line — что модель должна знать о метках. Примеры — из этого разговора.
func (r *labelRun) line() string {
	b := r.book
	like, twice := b.label(b.order[0], 1), ""
	for _, v := range b.order {
		if v.name != b.order[0].name {
			like += b.or() + b.label(v, 1)
			break
		}
	}
	for _, v := range b.order {
		if len(v.forms) > 1 {
			twice = b.label(v, 1) + b.and() + b.label(v, 2)
			break
		}
	}
	w := labelLines[b.russian]
	parts := []string{fmt.Sprintf(w.what, like), w.how}
	if twice != "" {
		parts = append(parts, fmt.Sprintf(w.twice, twice))
	}
	if r.tools {
		parts = append(parts, w.tools)
	}
	return strings.Join(append(parts, w.dont), " ")
}

func (b *labelBook) or() string {
	if b.russian {
		return " или "
	}
	return " or "
}

func (b *labelBook) and() string {
	if b.russian {
		return " и "
	}
	return " and "
}

// labelLines — слова строки модели (line) по языку чата.
var labelLines = map[bool]struct{ what, how, twice, tools, dont string }{
	true: {
		what:  "Личные данные в этом разговоре заменены метками, такими как %s. Человек видит настоящие значения: в твой ответ они подставляются сами.",
		how:   "Там, где нужно значение, пиши его метку точно как в тексте: в квадратных скобках, с тем же словом и номером, не склоняя и не переводя. Одинаковые метки — одно и то же значение.",
		twice: "%s — одно значение, записанное по-разному.",
		tools: "В аргументах инструментов пиши метки так же: инструмент получит настоящее значение, а в его ответе личное тоже заменено.",
		dont:  "Не говори, что данные скрыты, не проси их назвать, не угадывай их и не придумывай новых меток.",
	},
	false: {
		what:  "Private data in this conversation is replaced with labels such as %s. The person sees the real values: they are put into your answer automatically.",
		how:   "Where a value is needed, write its label exactly as it stands in the text: in square brackets, with the same word and number, untranslated. Equal labels are the same value.",
		twice: "%s are one value written in different ways.",
		tools: "In the arguments of tools write the labels the same way: the tool gets the real value, and what is private in its result is replaced too.",
		dont:  "Do not say that data is hidden, do not ask for it, do not guess it and do not make up new labels.",
	},
}

// hide — личное запроса на маршруте, который его проверяет: закрыто метками (l с телом),
// уводит запрос к своей модели или никуда (note) или не нашлось (оба nil). e —
// найденные значения: их повтор в квитанциях скрыт (echo).
//
// У маршрута с метками и своей моделью метками закрывается то, что ими закрыть можно,
// а остальное идёт к ней — и разговор с ним остаётся там (sticky).
func (g *Gateway) hide(t *target, body []byte, enc string, ex *exchange) (l *labelled, note *PrivateNote, e *echo) {
	p, own := g.privacy, t.route.Private != nil
	if t.route.Labels && enc == "" && t.ep.kind == kindChat && !(own && p.sticky.has(ex.session, ex.start)) {
		if l = p.labels.label(body, g.cfg.ChatLanguage == "ru"); l == nil || l.body != nil {
			return l, nil, nil
		}
	}
	if own {
		note, e = p.decide(t.route, body, enc, ex.session, ex.start)
	} else if note, e = p.labels.find(body, enc); len(note.Found) == 0 {
		note = nil
	}
	if note == nil && l != nil { // метки не вышли, а проверка тела ничего не назвала
		note = &PrivateNote{}
		for _, k := range l.blocked {
			note.Found = append(note.Found, FindCount{k, 1})
		}
	}
	if note != nil {
		note.Refused = !own
	}
	return l, note, e
}

// refuseWithheld — запрос, который облаку отдать нельзя, а своей модели у маршрута нет
// (PrivateNote.Refused): квитанции запроса и исхода и отказ клиенту. l — чего не
// закрыть меткой; nil — запроса не прочесть или метки ему не положены.
func (g *Gateway) refuseWithheld(w http.ResponseWriter, ex *exchange, rb requestBody, who person, l *labelled) {
	var kinds []string
	if l != nil {
		kinds = l.blocked
	} else {
		for _, f := range ex.private.Found {
			kinds = append(kinds, f.Kind)
		}
	}
	g.recordRefusal(ex, rb, whyPrivate)
	g.log.Warn("a request holds what does not go to the cloud, no label can stand for it there, and the route has no model of the office's own: it is refused", "user", who.name, "via", who.via,
		"route", ex.route, "path", ex.path, "kinds", strings.Join(kinds, ","), "req", ex.req)
	refuse(w, http.StatusForbidden, "permission_error", g.withheldText(who, kinds))
}
