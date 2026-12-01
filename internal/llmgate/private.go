package llmgate

// Личное — к локальной модели (DECISIONS, п. 60).
//
// Маршрут с адресом локальной модели (Route.Private) проверяет каждый запрос
// до квитанции запроса: нашлось в теле личное — ключи и секреты, ИИН, номер
// карты, IBAN, телефон, номер паспорта, пометки документа («конфиденциально»),
// слова компании из настроек, — запрос уходит не в облако, а к локальной
// модели (LiteLLM перед Ollama), без учётных данных клиента: вместо них ключ
// локальной модели. Квитанция запроса называет, что нашлось (вид и число), а
// не само значение; найденное в тексте вопроса и ответа в квитанции заменено
// видом в скобках.
//
// Проверяется всё тело, а не только новый текст: клиент шлёт весь разговор
// каждый раз, и личное из прошлого хода едет в каждом следующем. Сверх того
// разговор, однажды ушедший к локальной модели, туда и ходит (по сеансу
// клиента): ответ локальной модели мог пересказать личное своими словами.
//
// Сомнение — к локальной модели: тело сжато (не прочесть) или не JSON.
// Ошибка в эту сторону стоит времени, в обратную — утечки.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Виды находок.
const (
	FindSecret = "secret" // ключи API, закрытые ключи, токены, пароли в строках подключения
	FindIIN    = "iin"    // ИИН/БИН Казахстана (12 цифр, дата и контрольный разряд)
	FindCard   = "card"   // номер платёжной карты (алгоритм Луна)
	FindIBAN   = "iban"   // IBAN Казахстана (KZ, mod 97)
	FindPhone  = "phone"  // мобильный +7 (Казахстан, Россия)
	FindDoc    = "doc"    // номер паспорта РК (N и 8 цифр)
	FindEmail  = "email"  // адрес почты; по умолчанию выключен: он в каждом системном промпте
	FindMarker = "marker" // пометки документа: «конфиденциально», «коммерческая тайна»…
	FindTerm   = "term"   // слова компании из настроек

	// Не находки, а причины без проверки содержимого.
	reasonCompressed = "compressed" // тело сжато: прочесть нечем
	reasonUnreadable = "unreadable" // тело не JSON
)

// DefaultFinds — что ищется, когда настройки не называют.
var DefaultFinds = []string{FindSecret, FindIIN, FindCard, FindIBAN, FindPhone, FindDoc, FindMarker, FindTerm}

// DefaultMarkers — пометки документа, которые ищутся всегда, когда включён
// FindMarker (без учёта регистра).
var DefaultMarkers = []string{
	"конфиденциально", "коммерческая тайна", "для служебного пользования",
	"строго секретно", "confidential",
}

// Private — настройки проверки личного.
type Private struct {
	// Finds — виды находок; пусто — DefaultFinds.
	Finds []string
	// Terms — слова компании (имена клиентов, кодовые названия): без учёта
	// регистра, от 3 знаков.
	Terms []string
	// Markers — пометки документа сверх DefaultMarkers.
	Markers []string
	// Key — ключ локальной модели: уходит ей в Authorization вместо учётных
	// данных клиента. Пусто — без Authorization.
	Key string
	// Sticky — сколько помнить сеанс, ушедший к локальной модели; 0 — сутки.
	Sticky time.Duration
}

// PrivateNote — что квитанция запроса говорит о личном.
type PrivateNote struct {
	// Found — что нашлось: вид и сколько раз; причины без проверки
	// содержимого (compressed, unreadable) — тоже здесь, с числом 1.
	Found []FindCount `json:"found,omitempty"`
	// Sticky — в этом запросе не нашлось, но его сеанс уже уходил к
	// локальной модели.
	Sticky bool `json:"sticky,omitempty"`
}

// FindCount — вид находки и сколько раз.
type FindCount struct {
	Kind string `json:"kind"`
	N    int    `json:"n"`
}

// Reasons — виды через запятую: для журнала.
func (n *PrivateNote) Reasons() string {
	if n == nil {
		return ""
	}
	var s []string
	for _, f := range n.Found {
		s = append(s, f.Kind)
	}
	if n.Sticky {
		s = append(s, "sticky")
	}
	return strings.Join(s, ",")
}

// scanner — проверка личного: регулярные выражения и проверки их находок.
type scanner struct {
	on    map[string]bool
	words []watchWord // пометки и слова компании, в нижнем регистре
}

type watchWord struct {
	kind, lower string
}

// detector — регулярное выражение вида и проверка найденного (nil — любое).
type detector struct {
	kind  string
	re    *regexp.Regexp
	valid func(string) bool
}

var detectors = []detector{
	{FindSecret, regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----`), nil},
	{FindSecret, regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), nil},
	{FindSecret, regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b`), nil},
	{FindSecret, regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{50,}`), nil},
	{FindSecret, regexp.MustCompile(`\bglpat-[A-Za-z0-9_\-]{20,}`), nil},
	{FindSecret, regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`), nil},
	{FindSecret, regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_\-]{20,}`), nil},
	{FindSecret, regexp.MustCompile(`\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,}`), hasDigitAndLetter},
	{FindSecret, regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9\-]{10,}`), nil},
	{FindSecret, regexp.MustCompile(`\b[rs]k_live_[A-Za-z0-9]{20,}`), nil},
	{FindSecret, regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}`), nil},
	// Пароль в строке подключения: схема://пользователь:пароль@хост.
	{FindSecret, regexp.MustCompile(`\b[a-z][a-z0-9+.\-]{1,20}://[^\s:/@"'<>]{1,64}:([^\s/@"'<>]{4,128})@[A-Za-z0-9.\-\[]`), notPlaceholder},
	// Пароль или ключ строкой в кавычках: password = "…" (значение с буквами и цифрами).
	{FindSecret, regexp.MustCompile(`(?i)\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)["']?\s*[:=]\s*["']([A-Za-z0-9_\-+/=.!@#$%^&*]{12,128})["']`), quotedSecret},
	{FindIIN, regexp.MustCompile(`\b\d{12}\b`), validIIN},
	{FindCard, regexp.MustCompile(`\b\d(?:[ \-]?\d){12,18}\b`), validCard},
	{FindIBAN, regexp.MustCompile(`\bKZ\d{2}[0-9A-Z]{16}\b`), validIBAN},
	{FindPhone, regexp.MustCompile(`(?:\+7|\b8)[ \-]?\(?[79]\d{2}\)?[ \-]?\d{3}[ \-]?\d{2}[ \-]?\d{2}\b`), nil},
	{FindDoc, regexp.MustCompile(`\bN\d{8}\b`), nil},
	{FindEmail, regexp.MustCompile(`\b[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,253}\.[A-Za-z]{2,24}\b`), nil},
}

func newScanner(p Private) (*scanner, error) {
	finds := p.Finds
	if len(finds) == 0 {
		finds = DefaultFinds
	}
	s := &scanner{on: map[string]bool{}}
	known := map[string]bool{FindSecret: true, FindIIN: true, FindCard: true, FindIBAN: true, FindPhone: true,
		FindDoc: true, FindEmail: true, FindMarker: true, FindTerm: true}
	for _, f := range finds {
		if !known[f] {
			return nil, fmt.Errorf("llmgate: private: unknown find %q; known: %s", f, strings.Join(sortedKeys(known), ", "))
		}
		s.on[f] = true
	}
	add := func(kind string, list []string) error {
		for _, w := range list {
			l := strings.ToLower(strings.TrimSpace(w))
			if utf8.RuneCountInString(l) < 3 {
				return fmt.Errorf("llmgate: private: %s %q: at least 3 letters", kind, w)
			}
			s.words = append(s.words, watchWord{kind, l})
		}
		return nil
	}
	if s.on[FindMarker] {
		if err := add(FindMarker, append(append([]string(nil), DefaultMarkers...), p.Markers...)); err != nil {
			return nil, err
		}
	}
	if s.on[FindTerm] {
		if err := add(FindTerm, p.Terms); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func sortedKeys(m map[string]bool) []string {
	var k []string
	for s := range m {
		k = append(k, s)
	}
	sort.Strings(k)
	return k
}

// span — найденное в строке: вид и границы (байты).
type span struct {
	kind       string
	start, end int
}

// spans — всё личное в строке.
func (s *scanner) spans(str string) []span {
	var out []span
	for _, d := range detectors {
		if !s.on[d.kind] {
			continue
		}
		for _, m := range d.re.FindAllStringSubmatchIndex(str, -1) {
			whole := str[m[0]:m[1]]
			check := whole
			if len(m) >= 4 && m[2] >= 0 {
				check = str[m[2]:m[3]] // значение — в группе
			}
			if d.valid != nil && !d.valid(check) {
				continue
			}
			out = append(out, span{d.kind, m[0], m[1]})
		}
	}
	if len(s.words) > 0 {
		lower := strings.ToLower(str)
		sameLen := len(lower) == len(str)
		for _, w := range s.words {
			for i := 0; ; {
				j := strings.Index(lower[i:], w.lower)
				if j < 0 {
					break
				}
				a, b := i+j, i+j+len(w.lower)
				if !sameLen { // нижний регистр сдвинул байты: заменяется вся строка
					a, b = 0, len(str)
				}
				out = append(out, span{w.kind, a, b})
				i = i + j + len(w.lower)
				if !sameLen {
					break
				}
			}
		}
	}
	// Одно место, найденное двумя правилами (sk-ant-… подходит и под sk-…),
	// — одна находка: остаётся первое по началу.
	sort.SliceStable(out, func(i, j int) bool { return out[i].start < out[j].start })
	kept := out[:0]
	end := -1
	for _, x := range out {
		if x.start < end {
			if x.end > end {
				end = x.end
			}
			continue
		}
		kept = append(kept, x)
		end = x.end
	}
	return kept
}

// redact — строка, где найденное заменено видом в скобках: «[iin]».
func (s *scanner) redact(str string) string {
	sp := s.spans(str)
	if len(sp) == 0 {
		return str
	}
	sort.Slice(sp, func(i, j int) bool { return sp[i].start < sp[j].start })
	var b strings.Builder
	at := 0
	for _, x := range sp {
		if x.start < at { // перекрывает прошлое — уже заменено
			if x.end > at {
				at = x.end
			}
			continue
		}
		b.WriteString(str[at:x.start])
		b.WriteString("[" + x.kind + "]")
		at = x.end
	}
	b.WriteString(str[at:])
	return b.String()
}

// scanBody — личное во всех строках JSON-тела (ключи объектов тоже).
// ok false — тело не JSON.
func (s *scanner) scanBody(body []byte) (counts map[string]int, ok bool) {
	counts = map[string]int{}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	depth, tokens := 0, 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			// Token отдаёт EOF и посреди тела, на границе токена: тело,
			// оборванное внутри объекта, — не JSON.
			return counts, tokens > 0 && depth == 0
		}
		if err != nil {
			return counts, false
		}
		tokens++
		switch tok {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		str, isStr := tok.(string)
		if !isStr || strings.HasPrefix(str, "data:") { // картинки и файлы base64
			continue
		}
		for _, x := range s.spans(str) {
			counts[x.kind]++
		}
	}
}

// Проверки найденного.

func hasDigitAndLetter(v string) bool {
	var d, l bool
	for _, c := range v {
		switch {
		case c >= '0' && c <= '9':
			d = true
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			l = true
		}
	}
	return d && l
}

// notPlaceholder — пароль в строке подключения, а не заглушка из документации.
func notPlaceholder(v string) bool {
	switch strings.ToLower(v) {
	case "password", "pass", "passwd", "pwd", "secret", "xxxx", "xxxxx", "xxxxxx", "****", "changeme", "example":
		return false
	}
	return !strings.HasPrefix(v, "$") && !strings.HasPrefix(v, "{") && !strings.HasPrefix(v, "<") && !strings.HasPrefix(v, "%")
}

// quotedSecret — значение в кавычках похоже на секрет: буквы и цифры, не заглушка.
func quotedSecret(v string) bool {
	return hasDigitAndLetter(v) && notPlaceholder(v) && !strings.Contains(strings.ToLower(v), "your")
}

// validIIN — ИИН/БИН: дата рождения (у ИИН) или регистрации (у БИН) и
// контрольный разряд (веса 1…11, при остатке 10 — 3…11,1,2).
func validIIN(v string) bool {
	if len(v) != 12 {
		return false
	}
	d := make([]int, 12)
	for i := range v {
		d[i] = int(v[i] - '0')
	}
	month := d[2]*10 + d[3]
	if month < 1 || month > 12 {
		return false
	}
	if d[4] <= 3 { // ИИН: день и век/пол
		day := d[4]*10 + d[5]
		if day < 1 || day > 31 || d[6] < 1 || d[6] > 6 {
			return false
		}
	} else if d[4] > 6 { // БИН: тип юрлица 4…6
		return false
	}
	sum := 0
	for i := 0; i < 11; i++ {
		sum += d[i] * (i + 1)
	}
	c := sum % 11
	if c == 10 {
		sum = 0
		for i := 0; i < 11; i++ {
			sum += d[i] * ((i+2)%11 + 1)
		}
		c = sum % 11
		if c == 10 {
			return false
		}
	}
	return c == d[11]
}

// validCard — номер карты: 13–19 цифр, первая 2–6, не одна цифра подряд,
// алгоритм Луна.
func validCard(v string) bool {
	var ds []int
	for _, c := range v {
		if c >= '0' && c <= '9' {
			ds = append(ds, int(c-'0'))
		}
	}
	if len(ds) < 13 || len(ds) > 19 || ds[0] < 2 || ds[0] > 6 {
		return false
	}
	same := true
	for _, x := range ds {
		same = same && x == ds[0]
	}
	if same {
		return false
	}
	sum := 0
	for i := range ds {
		x := ds[len(ds)-1-i]
		if i%2 == 1 {
			x *= 2
			if x > 9 {
				x -= 9
			}
		}
		sum += x
	}
	return sum%10 == 0
}

// validIBAN — IBAN: перестановка и mod 97 = 1.
func validIBAN(v string) bool {
	r := v[4:] + v[:4]
	m := 0
	for _, c := range r {
		var x int
		switch {
		case c >= '0' && c <= '9':
			x = int(c - '0')
			m = (m*10 + x) % 97
		case c >= 'A' && c <= 'Z':
			x = int(c-'A') + 10
			m = (m*100 + x) % 97
		default:
			return false
		}
	}
	return m == 1
}

// sticky — сеансы, ушедшие к локальной модели.
type sticky struct {
	mu   sync.Mutex
	ttl  time.Duration
	seen map[string]time.Time
}

const maxSticky = 100_000

func (s *sticky) has(session string, now time.Time) bool {
	if session == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.seen[session]
	return ok && now.Sub(t) < s.ttl
}

func (s *sticky) mark(session string, now time.Time) {
	if session == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.seen) >= maxSticky {
		for k, t := range s.seen {
			if now.Sub(t) >= s.ttl {
				delete(s.seen, k)
			}
		}
		if len(s.seen) >= maxSticky { // все свежие: самый старый уходит
			var old string
			var at time.Time
			for k, t := range s.seen {
				if old == "" || t.Before(at) {
					old, at = k, t
				}
			}
			delete(s.seen, old)
		}
	}
	s.seen[session] = now
}

// privacy — проверка личного шлюза.
type privacy struct {
	sc     *scanner
	key    string
	sticky *sticky
}

func newPrivacy(p Private) (*privacy, error) {
	sc, err := newScanner(p)
	if err != nil {
		return nil, err
	}
	ttl := p.Sticky
	if ttl == 0 {
		ttl = 24 * time.Hour
	}
	return &privacy{sc: sc, key: p.Key, sticky: &sticky{ttl: ttl, seen: map[string]time.Time{}}}, nil
}

// decide — уходит ли запрос к локальной модели; nil — нет.
func (p *privacy) decide(body []byte, encoding, session string, now time.Time) *PrivateNote {
	var note PrivateNote
	switch {
	case encoding != "":
		note.Found = []FindCount{{reasonCompressed, 1}}
	default:
		counts, ok := p.sc.scanBody(body)
		if !ok {
			note.Found = []FindCount{{reasonUnreadable, 1}}
		}
		for _, k := range sortedCounts(counts) {
			note.Found = append(note.Found, FindCount{k, counts[k]})
		}
	}
	if len(note.Found) == 0 {
		if !p.sticky.has(session, now) {
			return nil
		}
		note.Sticky = true
	}
	p.sticky.mark(session, now)
	return &note
}

func sortedCounts(m map[string]int) []string {
	var k []string
	for s := range m {
		k = append(k, s)
	}
	sort.Strings(k)
	return k
}

// ScanFindings — что нашлось бы в теле запроса при настройках p: для
// проверки настроек на настоящих запросах (esgate -scan).
func ScanFindings(p Private, body []byte) (found []FindCount, ok bool, err error) {
	sc, err := newScanner(p)
	if err != nil {
		return nil, false, err
	}
	counts, ok := sc.scanBody(body)
	for _, k := range sortedCounts(counts) {
		found = append(found, FindCount{k, counts[k]})
	}
	return found, ok, nil
}
