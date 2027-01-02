// Package fingerprint — отпечатки значений и документов компании (exact data
// match): списки клиентов и договоров, шаблоны ТКП и прайсов. Проверка личного
// шлюза (internal/llmgate) узнаёт их в запросе, а в файле отпечатков — только
// хэши: сами списки шлюз не хранит (DECISIONS, п. 122).
//
// Значение — одно-двенадцать слов («ТОО «Ромашка»», «№ 45/2024-К»); слово —
// буквы и цифры подряд, в нижнем регистре, ё как е, у русских слов от пяти
// букв — без окончания («Ромашкой» и «Ромашки» — как «Ромашка»). Значение с
// формой собственности (ТОО, ООО, ИП, LLP…) первым или последним словом
// узнаётся и без неё. Значение из одного слова с буквами — имя: оно узнаётся,
// только когда написано с заглавной («Ромашке», но не «о ромашках в поле»).
// Документ — отрезки по восемь слов подряд: запрос совпадает с ним, если в
// нём есть достаточно разных его отрезков (NeedOf).
package fingerprint

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"os"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Format — первая строка файла отпечатков.
const Format = "evidencestore-fingerprints/1"

const (
	// MaxWords — слов в значении не больше.
	MaxWords = 12
	// Shingle — слов в отрезке документа.
	Shingle = 8
	// MinRunes — букв и цифр в значении не меньше; число — не меньше
	// MinDigits цифр.
	MinRunes  = 4
	MinDigits = 6
	hashLen   = 12
)

// Виды находок — те же имена, что у проверки личного.
const (
	KindListed   = "listed"
	KindTemplate = "template"
)

// Word — слово текста: нормализованный вид и место (байты исходной строки).
type Word struct {
	Text       string
	Start, End int
}

// Words — слова текста s. Знак над буквой, разложенный отдельно (й и ё из
// имён файлов и PDF с macOS), мягкий перенос и знаки нулевой ширины внутри
// слова слова не режут: «Серге\u0438\u0306», «Сер\u00adгей» — одно слово.
func Words(s string) []Word {
	var out []Word
	start := -1
	for i, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || start >= 0 && (unicode.Is(unicode.Mn, r) || invisible(r)) {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			out = append(out, Word{norm(s[start:i]), start, i})
			start = -1
		}
	}
	if start >= 0 {
		out = append(out, Word{norm(s[start:]), start, len(s)})
	}
	return out
}

// endings — окончания русских слов, длинные первыми. «ым» и «ых» — у
// фамилий на -ов, -ин и прилагательных («Ивановым», «Северным»); «им» и
// «их» — только после к, х, н, ж, ш, щ, ч («Карагандинским»), иначе
// «Максим» и «Ибрагим» теряли бы конец, а «Максима» — нет.
var endings = []string{"ами", "ями", "ого", "его", "ому", "ему", "ыми", "ими", "ой", "ей", "ою", "ею", "ом", "ем", "ам", "ям", "ах", "ях", "ые", "ие", "ый", "ий", "ая", "яя", "ую", "юю", "ым", "ых", "им", "их", "ы", "и", "а", "я", "у", "ю", "е", "о"}

// softBefore — буквы, после которых «им» и «их» — окончание.
const softBefore = "кхнжшщч"

// invisible — знак, которого в слове не видно: мягкий перенос, знаки
// нулевой ширины, BOM.
func invisible(r rune) bool {
	return r == '\u00ad' || r >= '\u200b' && r <= '\u200d' || r == '\u2060' || r == '\ufeff'
}

// unfold — слово без невидимых знаков, с й и ё из разложенных, с латиницей и
// цифрами обычной ширины вместо полноширинных («Ｒｏｍａｓｈｋａ»).
func unfold(w string) string {
	plain := true
	for _, r := range w {
		if r > 0x7f && (invisible(r) || unicode.Is(unicode.Mn, r) || r >= 0xff01 && r <= 0xff5e) {
			plain = false
			break
		}
	}
	if plain {
		return w
	}
	var b strings.Builder
	for _, r := range w {
		switch {
		case invisible(r):
		case r == '\u0306' || r == '\u0308':
			// и + бреве — й, е + диерезис — ё; иначе знак остаётся
			s := b.String()
			last, size := utf8.DecodeLastRuneInString(s)
			var c rune
			switch {
			case r == '\u0306' && last == 'и':
				c = 'й'
			case r == '\u0306' && last == 'И':
				c = 'Й'
			case r == '\u0308' && last == 'е':
				c = 'ё'
			case r == '\u0308' && last == 'Е':
				c = 'Ё'
			}
			if c == 0 {
				b.WriteRune(r)
				continue
			}
			b.Reset()
			b.WriteString(s[:len(s)-size])
			b.WriteRune(c)
		case r >= 0xff01 && r <= 0xff5e:
			b.WriteRune(r - 0xfee0)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// norm — слово в нижнем регистре, ё как е; русское слово от пяти букв — без
// окончания, если от него остаётся не меньше четырёх.
func norm(w string) string {
	w = strings.ReplaceAll(strings.ToLower(unfold(w)), "ё", "е")
	n := utf8.RuneCountInString(w)
	if n < 5 {
		return w
	}
	for _, r := range w {
		if r < 'а' || r > 'я' {
			return w
		}
	}
	for _, e := range endings {
		if !strings.HasSuffix(w, e) || n-utf8.RuneCountInString(e) < 4 {
			continue
		}
		stem := strings.TrimSuffix(w, e)
		if e == "им" || e == "их" {
			if r, _ := utf8.DecodeLastRuneInString(stem); !strings.ContainsRune(softBefore, r) {
				continue
			}
		}
		return stem
	}
	return w
}

// legalForms — формы собственности: значение узнаётся и без них. ЖШС, АҚ и
// ЖК — ТОО, АО и ИП по-казахски.
var legalForms = map[string]bool{
	"тоо": true, "ооо": true, "оао": true, "зао": true, "пао": true, "ао": true, "нао": true, "ип": true,
	"чп": true, "кх": true, "пк": true, "гкп": true, "ргп": true, "тдо": true, "уо": true, "оф": true, "фонд": true,
	"жшс": true, "ақ": true, "жк": true, "кгп": true, "гккп": true, "ргкп": true, "оюл": true, "чу": true,
	"llp": true, "llc": true, "ltd": true, "inc": true, "jsc": true, "gmbh": true, "plc": true, "corp": true, "co": true,
}

type key [hashLen]byte

// hasher — хэш слов с солью файла; один на проход по тексту.
type hasher struct {
	salt []byte
	h    hash.Hash
	buf  []byte
}

func newHasher(salt []byte) *hasher { return &hasher{salt: salt, h: sha256.New()} }

// sum — хэш слов ws.
func (x *hasher) sum(ws []Word) key {
	x.buf = append(x.buf[:0], x.salt...)
	for i, w := range ws {
		if i > 0 {
			x.buf = append(x.buf, ' ')
		}
		x.buf = append(x.buf, w.Text...)
	}
	x.h.Reset()
	x.h.Write(x.buf)
	var full [sha256.Size]byte
	var k key
	copy(k[:], x.h.Sum(full[:0]))
	return k
}

// Set — отпечатки, прочитанные из файла.
type Set struct {
	salt   []byte
	values map[key]struct{}
	names  map[key]struct{} // одно слово с буквами: только с заглавной
	lens   []int
	docs   []doc
}

type doc struct {
	name     string
	need     int
	shingles map[key]struct{}
}

// Match — находка: вид и место в тексте.
type Match struct {
	Kind       string
	Start, End int
}

// Counts — сколько значений и документов в наборе.
func (s *Set) Counts() (values, documents int) { return len(s.values) + len(s.names), len(s.docs) }

// capital — слово текста написано с заглавной.
func capital(text string, w Word) bool {
	r, _ := utf8.DecodeRuneInString(text[w.Start:w.End])
	return unicode.IsUpper(r)
}

// hasLetter — в слове есть буква.
func hasLetter(w Word) bool { return strings.IndexFunc(w.Text, unicode.IsLetter) >= 0 }

// Find — значения списков (listed) и отрезки документов (template) в тексте.
func (s *Set) Find(text string, listed, template bool) []Match {
	if s == nil || (!listed || len(s.values)+len(s.names) == 0) && (!template || len(s.docs) == 0) {
		return nil
	}
	ws := Words(text)
	x := newHasher(s.salt)
	var out []Match
	if listed && len(s.values)+len(s.names) > 0 {
		end := -1 // конец последней находки: значение внутри неё — та же находка
		for i := range ws {
			// Длинные первыми: «ТОО Ромашка», а не «Ромашка» внутри него.
			for j := len(s.lens) - 1; j >= 0; j-- {
				n := s.lens[j]
				if i+n > len(ws) {
					continue
				}
				k := x.sum(ws[i : i+n])
				_, ok := s.values[k]
				if !ok && n == 1 {
					_, ok = s.names[k]
					ok = ok && capital(text, ws[i])
				}
				if !ok {
					continue
				}
				if ws[i+n-1].End > end {
					out = append(out, Match{KindListed, ws[i].Start, ws[i+n-1].End})
					end = ws[i+n-1].End
				}
				break
			}
		}
	}
	if template && len(s.docs) > 0 && len(ws) >= Shingle {
		keys := make([]key, len(ws)-Shingle+1)
		for i := range keys {
			keys[i] = x.sum(ws[i : i+Shingle])
		}
		for _, d := range s.docs {
			// Считаются разные отрезки: одна фраза шаблона, повторённая в
			// запросе, — одна, а не столько, сколько раз её вставили.
			var hits []int
			distinct := map[key]struct{}{}
			for i, k := range keys {
				if _, ok := d.shingles[k]; ok {
					hits = append(hits, i)
					distinct[k] = struct{}{}
				}
			}
			if len(distinct) < d.need {
				continue
			}
			for _, i := range hits {
				m := Match{KindTemplate, ws[i].Start, ws[i+Shingle-1].End}
				if l := len(out); l > 0 && out[l-1].Kind == KindTemplate && out[l-1].End >= m.Start {
					out[l-1].End = max(out[l-1].End, m.End)
					continue
				}
				out = append(out, m)
			}
		}
	}
	return out
}

// Key — значение text без оформления: его слова, как их сличает Find, и без формы
// собственности с края. «ТОО «Ромашка»» и «Ромашкой» — одно.
func Key(text string) string {
	ws := Words(text)
	if len(ws) > 1 && legalForms[ws[0].Text] {
		ws = ws[1:]
	}
	if len(ws) > 1 && legalForms[ws[len(ws)-1].Text] {
		ws = ws[:len(ws)-1]
	}
	out := make([]string, len(ws))
	for i, w := range ws {
		out[i] = w.Text
	}
	return strings.Join(out, " ")
}

// Builder собирает файл отпечатков.
type Builder struct {
	salt   []byte
	values map[key]struct{}
	names  map[key]struct{}
	lens   map[int]bool
	docs   []doc
}

// NewBuilder — сборка с новой солью.
func NewBuilder() (*Builder, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return &Builder{salt: salt, values: map[key]struct{}{}, names: map[key]struct{}{}, lens: map[int]bool{}}, nil
}

// acceptable — "" или почему слова ws не годятся в значение.
func acceptable(ws []Word) string {
	if len(ws) == 0 {
		return "no letters or digits"
	}
	if len(ws) > MaxWords {
		return fmt.Sprintf("more than %d words", MaxWords)
	}
	runes, letters := 0, false
	for _, w := range ws {
		for _, r := range w.Text {
			runes++
			letters = letters || unicode.IsLetter(r)
		}
	}
	switch {
	case !letters && runes < MinDigits:
		return fmt.Sprintf("a number shorter than %d digits", MinDigits)
	case runes < MinRunes:
		return fmt.Sprintf("shorter than %d letters and digits", MinRunes)
	}
	return ""
}

// AddValue добавляет значение; why — почему не добавлено ("" — добавлено).
func (b *Builder) AddValue(v string) (why string) {
	ws := Words(v)
	if why = acceptable(ws); why != "" {
		return why
	}
	b.add(ws)
	if len(ws) > 1 && legalForms[ws[0].Text] && acceptable(ws[1:]) == "" {
		b.add(ws[1:])
	}
	if len(ws) > 1 && legalForms[ws[len(ws)-1].Text] && acceptable(ws[:len(ws)-1]) == "" {
		b.add(ws[:len(ws)-1])
	}
	return ""
}

func (b *Builder) add(ws []Word) {
	b.lens[len(ws)] = true
	k := newHasher(b.salt).sum(ws)
	if len(ws) == 1 && hasLetter(ws[0]) {
		b.names[k] = struct{}{}
		return
	}
	b.values[k] = struct{}{}
}

// AddDocument добавляет документ: shingles — сколько в нём отрезков, need —
// сколько их должно быть в запросе.
func (b *Builder) AddDocument(name, text string) (shingles, need int, err error) {
	ws := Words(text)
	if len(ws) < Shingle {
		return 0, 0, fmt.Errorf("%s: %d words, a document needs at least %d", name, len(ws), Shingle)
	}
	d := doc{name: name, shingles: map[key]struct{}{}}
	x := newHasher(b.salt)
	for i := 0; i+Shingle <= len(ws); i++ {
		d.shingles[x.sum(ws[i:i+Shingle])] = struct{}{}
	}
	d.need = NeedOf(len(d.shingles))
	b.docs = append(b.docs, d)
	return len(d.shingles), d.need, nil
}

// Сколько разных отрезков документа должно быть в запросе: десятая часть,
// но не меньше MinNeed — около трёх предложений подряд: фраза или две из
// шаблона в обычном письме не находка, — и не больше MaxNeed — абзац большого
// документа уже находка. Документ короче MinNeed отрезков узнаётся только
// целым и без правок.
const (
	MinNeed = 30
	MaxNeed = 60
)

// NeedOf — сколько отрезков из n должно быть в запросе.
func NeedOf(n int) int { return min(max(n/10, MinNeed), MaxNeed, n) }

// Values — сколько хэшей значений (с вариантами без формы собственности).
func (b *Builder) Values() int { return len(b.values) + len(b.names) }

type fileJSON struct {
	Format    string      `json:"format"`
	Salt      string      `json:"salt"`
	Values    *valuesJSON `json:"values,omitempty"`
	Documents []docJSON   `json:"documents,omitempty"`
}

type valuesJSON struct {
	Lens   []int  `json:"lens"`
	Hashes string `json:"hashes"`
	// Names — значения из одного слова с буквами: узнаются с заглавной.
	Names string `json:"names,omitempty"`
}

type docJSON struct {
	Name     string `json:"name"`
	Need     int    `json:"need"`
	Shingles string `json:"shingles"`
}

func pack(m map[key]struct{}) string {
	keys := make([]key, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b key) int { return strings.Compare(string(a[:]), string(b[:])) })
	raw := make([]byte, 0, len(keys)*hashLen)
	for _, k := range keys {
		raw = append(raw, k[:]...)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func unpack(s string) (map[key]struct{}, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw)%hashLen != 0 {
		return nil, errors.New("hashes are not base64 of 12-byte hashes")
	}
	m := make(map[key]struct{}, len(raw)/hashLen)
	for i := 0; i < len(raw); i += hashLen {
		var k key
		copy(k[:], raw[i:])
		m[k] = struct{}{}
	}
	return m, nil
}

// Marshal — файл отпечатков.
func (b *Builder) Marshal() ([]byte, error) {
	if b.Values() == 0 && len(b.docs) == 0 {
		return nil, errors.New("no values and no documents")
	}
	f := fileJSON{Format: Format, Salt: hex.EncodeToString(b.salt)}
	if b.Values() > 0 {
		f.Values = &valuesJSON{Hashes: pack(b.values)}
		if len(b.names) > 0 {
			f.Values.Names = pack(b.names)
		}
		for n := range b.lens {
			f.Values.Lens = append(f.Values.Lens, n)
		}
		slices.Sort(f.Values.Lens)
	}
	for _, d := range b.docs {
		f.Documents = append(f.Documents, docJSON{Name: d.name, Need: d.need, Shingles: pack(d.shingles)})
	}
	out, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// Read — отпечатки из текста файла.
func Read(raw []byte) (*Set, error) {
	var f fileJSON
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("not a file of fingerprints: %w", err)
	}
	if f.Format != Format {
		return nil, fmt.Errorf("format %q, not %q: make the file with esgate fingerprint", f.Format, Format)
	}
	salt, err := hex.DecodeString(f.Salt)
	if err != nil || len(salt) < 16 {
		return nil, errors.New("salt: 16 bytes or more in hex")
	}
	s := &Set{salt: salt}
	if f.Values != nil {
		if s.values, err = unpack(f.Values.Hashes); err != nil {
			return nil, fmt.Errorf("values: %w", err)
		}
		if s.names, err = unpack(f.Values.Names); err != nil {
			return nil, fmt.Errorf("values: names: %w", err)
		}
		for _, n := range f.Values.Lens {
			if n < 1 || n > MaxWords {
				return nil, fmt.Errorf("values: a length of %d words", n)
			}
		}
		s.lens = slices.Clone(f.Values.Lens)
		slices.Sort(s.lens)
		s.lens = slices.Compact(s.lens)
	}
	for i, d := range f.Documents {
		m, err := unpack(d.Shingles)
		if err != nil {
			return nil, fmt.Errorf("documents[%d] %s: %w", i, d.Name, err)
		}
		if d.Need < 1 || d.Need > len(m) {
			return nil, fmt.Errorf("documents[%d] %s: need %d of %d pieces", i, d.Name, d.Need, len(m))
		}
		// Файл прежней версии держит прежний порог — от 3 отрезков, фразу
		// шаблона: берётся не меньше нынешнего.
		s.docs = append(s.docs, doc{name: d.Name, need: max(d.Need, NeedOf(len(m))), shingles: m})
	}
	if len(s.values)+len(s.names) == 0 && len(s.docs) == 0 {
		return nil, errors.New("no values and no documents")
	}
	return s, nil
}

// Load — отпечатки из файла path.
func Load(path string) (*Set, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s, err := Read(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}
