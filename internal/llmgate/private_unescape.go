package llmgate

import (
	"math"
	"sort"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Текст в тексте. Строку запроса шлюз читает так, как её раскрыл разбор JSON
// тела, — один раз. Но текст в ней бывает записан сам: вывод инструмента —
// JSON строкой ({"output": "Иванов\n900101300017"}), аргументы вызова — всегда
// JSON строкой, строка таблицы — repr Питона, дамп MySQL, строковый литерал.
// В таком тексте перевод строки — две буквы, «\» и «n», и число за ним
// склеено с буквой: ни одно правило его не находит, потому что каждое ждёт
// границу слова или начало строки. Русское слово, записанное как ТО
// (так пишут json.dumps и json_encode по умолчанию), не находит ничто.
// Раскраска терминала (jq -C, grep --color) кончается буквой «m» вплотную к
// числу. Так запрос с ИИН, картой и паролем уходил в облако из места, про
// которое справка говорит «проверяется каждая строка» (P-731).
//
// Поэтому у строки, где такие записи есть, проверяется и второй вид —
// раскрытый: записи с обратной чертой заменены тем, что они значат, раскраска
// убрана. Находки второго вида переносятся на места первого (shift), и в
// квитанции заменяется то же место, что найдено. Вид раскрывается до
// maxUnescape раз: JSON в JSON в JSON.

// maxUnescape — сколько раз подряд раскрывается текст одной строки.
const maxUnescape = 3

// shift — одна раскрытая запись: в раскрытом тексте она с байта u длиной
// ulen (0 — убрана), в исходном — с байта o длиной olen. Поля — по размеру:
// записей в тексте бывает по одной на два байта, а тело запроса — до 40 МиБ.
type shift struct {
	u, o       int32
	ulen, olen uint8
}

// unescaped — раскрытый вид s и его записи по порядку. ok false — раскрывать
// нечего, вид совпал бы с s.
func unescaped(s string) (string, []shift, bool) {
	i := strings.IndexAny(s, "\\\x1b")
	if i < 0 || len(s) > math.MaxInt32 { // места в shift — int32; тела такой длины шлюз не берёт
		return "", nil, false
	}
	var b strings.Builder
	var sh []shift
	last := 0
	for i < len(s) {
		out, n := escapeAt(s[i:])
		if n == 0 {
			i++
		} else {
			if sh == nil {
				b.Grow(len(s))
			}
			b.WriteString(s[last:i])
			sh = append(sh, shift{u: int32(b.Len()), o: int32(i), ulen: uint8(len(out)), olen: uint8(n)})
			b.WriteString(out)
			i += n
			last = i
		}
		j := strings.IndexAny(s[i:], "\\\x1b")
		if j < 0 {
			break
		}
		i += j
	}
	if sh == nil {
		return "", nil, false
	}
	b.WriteString(s[last:])
	return b.String(), sh, true
}

// escapeAt — что значит запись в начале t (t начинается с «\» или с байта
// ESC) и сколько байт t она занимает. n 0 — это не запись: байт остаётся.
//
// Записи — те, что общие у JSON, Питона, Go, C и оболочки: \n \r \t \f \v \b,
// \" \' \\ \/, \uXXXX (с парой для знаков за пределами первых 65536), \xHH.
// ESC в любой записи (байт, \u001b, \x1b, \e, \033) вместе с командой
// раскраски за ним («[0;32m») убирается целиком.
func escapeAt(t string) (out string, n int) {
	if t[0] == 0x1b {
		if c := csiLen(t[1:]); c > 0 {
			return "", 1 + c
		}
		return "", 0
	}
	if len(t) < 2 {
		return "", 0
	}
	esc := func(n int) (string, int) { // запись ESC длиной n
		if c := csiLen(t[n:]); c > 0 {
			return "", n + c
		}
		return "\x1b", n
	}
	switch t[1] {
	case 'n':
		return "\n", 2
	case 'r':
		return "\r", 2
	case 't':
		return "\t", 2
	case 'f':
		return "\f", 2
	case 'v':
		return "\v", 2
	case 'b':
		return "\b", 2
	case '"', '\'', '\\', '/':
		return t[1:2], 2
	case 'e':
		return esc(2)
	case '0':
		if strings.HasPrefix(t, `\033`) {
			return esc(4)
		}
	case 'x':
		if v, ok := hexAt(t, 2, 2); ok {
			if v == 0x1b {
				return esc(4)
			}
			return string([]byte{byte(v)}), 4
		}
	case 'u':
		v, ok := hexAt(t, 2, 4)
		if !ok {
			return "", 0
		}
		if v == 0x1b {
			return esc(6)
		}
		r, n := rune(v), 6 // одинокая половина пары строкой становится знаком замены
		if utf16.IsSurrogate(r) {
			if len(t) >= 12 && t[6] == '\\' && t[7] == 'u' {
				if lo, ok := hexAt(t, 8, 4); ok {
					if pair := utf16.DecodeRune(rune(v), rune(lo)); pair != utf8.RuneError {
						r, n = pair, 12
					}
				}
			}
		}
		return string(r), n
	}
	return "", 0
}

// hexAt — число из n шестнадцатеричных цифр t с байта at.
func hexAt(t string, at, n int) (v int, ok bool) {
	if len(t) < at+n {
		return 0, false
	}
	for _, c := range []byte(t[at : at+n]) {
		switch {
		case c >= '0' && c <= '9':
			v = v<<4 | int(c-'0')
		case c >= 'a' && c <= 'f':
			v = v<<4 | int(c-'a'+10)
		case c >= 'A' && c <= 'F':
			v = v<<4 | int(c-'A'+10)
		default:
			return 0, false
		}
	}
	return v, true
}

// csiLen — длина команды терминала в начале t (то, что идёт за ESC): «[»,
// параметры, конечный байт. 0 — там не команда. Параметров больше, чем
// бывает у раскраски, команда не несёт: дальше это уже текст.
func csiLen(t string) int {
	const maxParams = 32
	if len(t) < 2 || t[0] != '[' {
		return 0
	}
	i := 1
	for i < len(t) && i <= maxParams && t[i] >= 0x20 && t[i] <= 0x3f {
		i++
	}
	if i < len(t) && t[i] >= 0x40 && t[i] <= 0x7e {
		return i + 1
	}
	return 0
}

// origStart — где в исходной строке начинается то, что в раскрытой стоит с
// байта u. Байт внутри раскрытой записи — начало этой записи.
func origStart(sh []shift, u int) int {
	i := sort.Search(len(sh), func(i int) bool { return int(sh[i].u) > u }) - 1
	if i < 0 {
		return u
	}
	xu, xo, ulen, olen := int(sh[i].u), int(sh[i].o), int(sh[i].ulen), int(sh[i].olen)
	if u < xu+ulen {
		return xo
	}
	return xo + olen + (u - xu - ulen)
}

// origEnd — где в исходной строке кончается то, что в раскрытой кончается
// перед байтом u. Конец внутри раскрытой записи — конец этой записи; запись,
// которая с u только начинается (и убранная тоже), в находку не входит.
func origEnd(sh []shift, u int) int {
	i := sort.Search(len(sh), func(i int) bool { return int(sh[i].u) >= u }) - 1
	if i < 0 {
		return u
	}
	xu, xo, ulen, olen := int(sh[i].u), int(sh[i].o), int(sh[i].ulen), int(sh[i].olen)
	if u < xu+ulen {
		return xo + olen
	}
	return xo + olen + (u - xu - ulen)
}
