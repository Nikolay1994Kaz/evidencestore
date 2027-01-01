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
// видом в скобках — и повтор значения, найденного где угодно в запросе, там,
// где правило само его не узнаёт (echo, P-704).
//
// Проверяется всё тело, а не только новый текст: клиент шлёт весь разговор
// каждый раз, и личное из прошлого хода едет в каждом следующем. Сверх того
// разговор, однажды ушедший к локальной модели, туда и ходит (по сеансу
// клиента): ответ локальной модели мог пересказать личное своими словами.
//
// Проверяются все строки тела (и ключи объектов) и все числа: ИИН или номер
// карты числом в аргументах инструмента — тот же ИИН. Текст, вложенный в
// запрос в base64 (документ text/plain, файл в data:…;base64,…),
// раскодируется и проверяется как текст — в UTF-8, UTF-16 и Windows-1251
// (textCode). Не читается то, что не текст: картинки, PDF, архивы. Кому мало —
// вид находки attachment (по умолчанию выключен): запрос с любым вложением
// base64 идёт к локальной модели.
//
// Сомнение — к локальной модели: тело сжато (не прочесть), не JSON или
// вложено глубже 10 000 уровней. Ошибка в эту сторону стоит времени, в обратную —
// утечки.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/Nikolay1994Kaz/evidencestore/internal/fingerprint"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// Виды находок.
const (
	FindSecret = "secret" // ключи API, закрытые ключи, токены, пароли в строках подключения
	FindIIN    = "iin"    // ИИН/БИН Казахстана (12 цифр, дата и контрольный разряд)
	FindCard   = "card"   // номер платёжной карты (алгоритм Луна)
	FindIBAN   = "iban"   // IBAN Казахстана (KZ, mod 97)
	FindPhone  = "phone"  // мобильный Казахстана и России, с +7 или с 8
	FindDoc    = "doc"    // номер паспорта РК (N и 8 цифр)
	FindEmail  = "email"  // адрес почты; по умолчанию выключен: он в каждом системном промпте
	FindMarker = "marker" // пометки документа: «конфиденциально», «коммерческая тайна»…
	FindTerm   = "term"   // слова компании из настроек
	// FindListed и FindTemplate — отпечатки компании (fingerprint): значение
	// её списков (клиент, договор) и отрезки её шаблонов (ТКП, прайс).
	FindListed   = fingerprint.KindListed
	FindTemplate = fingerprint.KindTemplate
	// FindAttachment — вложение base64 (картинка, PDF, файл): что в нём,
	// шлюзу не прочесть. По умолчанию выключен: с ним к локальной модели идёт
	// каждый запрос с картинкой, а она картинок может и не понимать.
	FindAttachment = "attachment"

	// Не находки, а причины без проверки содержимого.
	reasonCompressed = "compressed" // тело сжато: прочесть нечем
	reasonUnreadable = "unreadable" // тело не JSON
)

// DefaultFinds — что ищется, когда настройки не называют.
var DefaultFinds = []string{FindSecret, FindIIN, FindCard, FindIBAN, FindPhone, FindDoc, FindMarker, FindTerm, FindListed, FindTemplate}

// allFinds — все виды находок, по алфавиту.
var allFinds = []string{FindAttachment, FindCard, FindDoc, FindEmail, FindIBAN, FindIIN, FindListed, FindMarker, FindPhone, FindSecret, FindTemplate, FindTerm}

func validFind(kind string) bool { return slices.Contains(allFinds, kind) }

// DefaultMarkers — пометки документа, которые ищутся всегда, когда включён
// FindMarker (без учёта регистра).
var DefaultMarkers = []string{
	"конфиденциально", "коммерческая тайна", "для служебного пользования",
	"строго секретно", "confidential",
}

// capsMarker — встроенная пометка, которая считается только заглавными
// (watchWord.caps). Та же пометка, названная в настройках (markers), ищется
// без учёта регистра, как все пометки оттуда.
const capsMarker = "confidential"

// Private — настройки проверки личного.
type Private struct {
	// Finds — виды находок; пусто — DefaultFinds. Названные заменяют их, а не
	// добавляются к ним.
	// Маршрут с метками (Route.Labels) без названных видов ищет ещё и
	// FindAttachment.
	Finds []string
	// Terms — слова компании (имена клиентов, кодовые названия): без учёта
	// регистра, от 3 знаков.
	Terms []string
	// Markers — пометки документа сверх DefaultMarkers.
	Markers []string
	// Prints — отпечатки списков и шаблонов компании; nil — нет.
	Prints *fingerprint.Set
	// Key — ключ локальной модели: уходит ей в Authorization вместо учётных
	// данных клиента. Пусто — без Authorization.
	Key string
	// Sticky — сколько помнить сеанс, ушедший к локальной модели; 0 — сутки.
	Sticky time.Duration
	// NoMark — запросы маршрутов без локальной модели не проверяются
	// (exposed.go): личное в них уходит в облако незамеченным и ложится в
	// квитанции как есть.
	NoMark bool
}

// PrivateNote — что квитанция запроса говорит о личном.
type PrivateNote struct {
	// Found — что нашлось: вид и сколько раз; причины без проверки
	// содержимого (compressed, unreadable) — тоже здесь, с числом 1.
	Found []FindCount `json:"found,omitempty"`
	// Sticky — в этом запросе не нашлось, но его сеанс уже уходил к
	// локальной модели.
	Sticky bool `json:"sticky,omitempty"`
	// Refused — найденного меткой не закрыть, а своей модели у маршрута нет: запрос
	// никуда не ушёл (labels.go).
	Refused bool `json:"refused,omitempty"`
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
	on     map[string]bool
	words  []watchWord // пометки и слова компании, в нижнем регистре
	prints *fingerprint.Set
}

type watchWord struct {
	kind, lower string
	// caps — слово считается, только когда написано заглавными: встроенная
	// пометка CONFIDENTIAL. Строчными confidential — обычное слово английского
	// текста («must be kept confidential» в описании любого ключа), а гриф на
	// документе ставят заглавными.
	caps bool
}

// stands — слово найдено в lower[a:b] так, как его ищут. Пометка документа —
// гриф, он стоит отдельным словом: «конфиденциально» внутри
// «конфиденциальности» и confidential внутри confidentiality — не гриф, а
// «Политика конфиденциальности» есть на каждом сайте и в половине системных
// промптов, и сеанс после неё сутки шёл к локальной модели. Слово компании
// ищется как раньше, подстрокой: его пишет администратор и основу слова
// («ромашк» — «Ромашке», «Ромашкой») выбирает сам.
//
// orig — тот же текст до перевода в нижний регистр, если байты в нём стоят на
// тех же местах (иначе пусто): по нему сверяются заглавные (caps).
func (w watchWord) stands(lower, orig string, a, b int) bool {
	if w.kind != FindMarker {
		return true
	}
	if r, _ := utf8.DecodeLastRuneInString(lower[:a]); a > 0 && wordRune(r) {
		return false
	}
	if r, _ := utf8.DecodeRuneInString(lower[b:]); b < len(lower) && wordRune(r) {
		return false
	}
	return !w.caps || orig == "" || orig[a:b] == strings.ToUpper(w.lower)
}

// in — слово есть в text (stands).
func (w watchWord) in(text string) bool {
	lower := strings.ToLower(text)
	orig := text
	if len(lower) != len(text) {
		orig = ""
	}
	for i := 0; ; {
		j := strings.Index(lower[i:], w.lower)
		if j < 0 {
			return false
		}
		if w.stands(lower, orig, i+j, i+j+len(w.lower)) {
			return true
		}
		i += j + len(w.lower)
	}
}

// wordRune — знак слова: буква любого алфавита, цифра или «_».
func wordRune(r rune) bool { return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) }

// detector — регулярное выражение вида, проверка найденного (valid, nil —
// любое) и отсев (pre, nil — без него): чего в строке не может не быть, если
// выражение в ней сходится. Выражение с \b в начале идёт по строке знак за
// знаком — 18 мс на мегабайт, а правил два десятка, и запрос в мегабайт
// стоил полсекунды до передачи. Отсев — поиск подстроки или один проход по
// цифрам — в десятки раз дешевле: выражение не запускается там, где ему
// заведомо нечего найти. Отсев обязан быть необходимым условием выражения:
// его сверяет с выражениями TestPrivatePrefiltersLoseNothing.
type detector struct {
	kind  string
	re    *regexp.Regexp
	valid func(string) bool
	pre   func(*hints) bool
}

// matches — находки правила в str: границы и группы, как у
// FindAllStringSubmatchIndex. Закрытый ключ ищет keySpans (P-481), значение
// ИМЯ=значение продлевает wholeValue.
func (d detector) matches(str string) [][]int {
	switch d.re {
	case keyBegin:
		return keySpans(str)
	case envSecret:
		return wholeValue(str, d.re.FindAllStringSubmatchIndex(str, -1))
	case connSecret, yamlSecret:
		return valueOnly(d.re.FindAllStringSubmatchIndex(str, -1))
	case cardRule:
		return cardSpans(str)
	}
	return d.re.FindAllStringSubmatchIndex(str, -1)
}

// valueOnly сужает находку до значения (группы выражения): в квитанции
// остаётся, чей это пароль, — «postgres://app:[secret]@db.local:5432/shop»,
// «password: [secret]». Раньше строка подключения заменялась вся, вместе с
// первым знаком хоста, которым кончается выражение: «[secret]b.local:5432»
// (P-494).
func valueOnly(ms [][]int) [][]int {
	for _, m := range ms {
		m[0], m[1] = m[2], m[3]
	}
	return ms
}

// connSecret — пароль в строке подключения: схема://пользователь:пароль@хост.
var connSecret = regexp.MustCompile(`\b[a-z][a-z0-9+.\-]{1,20}://[^\s:/@"'<>]{1,64}:([^\s/@"'<>]{4,128})@[A-Za-z0-9.\-\[]`)

// yamlSecret — пароль, токен или ключ строкой YAML без кавычек (P-542): так
// он лежит в compose (POSTGRES_PASSWORD: …), application.yml, values.yaml и в
// письме «Пароль: …». Строка целиком — «ключ: значение» (перед ключом —
// отступ и «- », после значения — конец строки или комментарий): так пишут
// настройки, а код — `password: str = Field(…)`, `token: cfg.Token,` — либо
// продолжает строку, либо кончает значение знаком кода (yamlValue). Ключ
// кончается словом пароля; значение — как у ИМЯ=значение: с буквами и
// цифрами, не заглушка.
var yamlSecret = regexp.MustCompile(`(?im)^[ \t]*(?:-[ \t]+)?["']?[A-Za-z0-9_.\-]{0,64}(?:password|passwd|pwd|secret|token|api[_-]?key|пароль)["']?[ \t]*:[ \t]+([^\s"'<>` + "`" + `]{8,128})[ \t]*(?:\r?$|#)`)

// yamlValue — значение строки YAML похоже на секрет, а не на код, путь или
// адрес: `token: cfg.Token2,`, `secret: /run/secrets/db_password1`,
// `token: https://sso.example.kz/v2/token`.
func yamlValue(v string) bool {
	if !quotedSecret(v) || strings.ContainsAny(v, "(){}[]") || strings.Contains(v, "://") {
		return false
	}
	switch v[len(v)-1] {
	case ',', ';', ':':
		return false
	}
	for _, p := range [...]string{"/", "./", "../", "~/", "~\\", ".\\"} {
		if strings.HasPrefix(v, p) {
			return false
		}
	}
	return !(len(v) > 2 && v[1] == ':' && (v[2] == '\\' || v[2] == '/')) // C:\secrets\db.txt
}

// envSecret — секрет присваиванием без кавычек, ИМЯ=значение (P-477).
// Выражение берёт до 128 знаков значения: повтор «почти любого знака» без
// предела запрещён (TestPrivateRulesRepeatNoAnyChar, P-490).
var envSecret = regexp.MustCompile(`\b[A-Z0-9_]{0,64}(?:PASSWORD|PASSWD|[_-]PWD|SECRET|SECRET_KEY|SECRET_ACCESS_KEY|PRIVATE_KEY|TOKEN|API_?KEY)=([^` + valueStop + `]{8,128})`)

// valueStop — чем кончается значение envSecret: пробелы (\s выражения),
// кавычки, угловые скобки.
const valueStop = "\t\n\f\r \"'<>`"

// wholeValue продлевает находки envSecret до конца значения: AWS_SESSION_TOKEN
// и ключ в base64 — сотни и тысячи знаков, и с пределом выражения хвост
// остался бы в квитанции открытым. Находка, что начинается внутри продлённого
// значения, — его часть.
func wholeValue(str string, ms [][]int) [][]int {
	out := ms[:0]
	covered := 0
	for _, m := range ms {
		if m[0] < covered {
			continue
		}
		for m[1] < len(str) && !strings.ContainsRune(valueStop, rune(str[m[1]])) {
			m[1]++
		}
		m[3], covered = m[1], m[1]
		out = append(out, m)
	}
	return out
}

// hints — признаки строки для отсева; считаются по надобности, раз на строку.
type hints struct {
	s       string
	lower   string // strings.ToLower(s)
	lowered bool
	// Самые длинные цепочки цифр строки: подряд (run); через один пробел или
	// дефис, как в номере карты (spaced); через один-два знака из « -()»,
	// как в номере телефона (dialed).
	run, spaced, dialed int
	counted             bool
}

func (h *hints) low() string {
	if !h.lowered {
		h.lower, h.lowered = strings.ToLower(h.s), true
	}
	return h.lower
}

func (h *hints) digits() {
	if h.counted {
		return
	}
	h.counted = true
	var run, spaced, dialed int // цифр в цепочке, которая идёт сейчас
	var gapS, gapD int          // разделителей после её последней цифры
	for i := 0; i < len(h.s); i++ {
		switch c := h.s[i]; {
		case c >= '0' && c <= '9':
			run, spaced, dialed = run+1, spaced+1, dialed+1
			gapS, gapD = 0, 0
			h.run, h.spaced, h.dialed = max(h.run, run), max(h.spaced, spaced), max(h.dialed, dialed)
		case c == ' ' || c == '-':
			run = 0
			if gapS++; gapS > 1 {
				spaced = 0
			}
			if gapD++; gapD > 2 {
				dialed = 0
			}
		case c == '(' || c == ')':
			run, spaced = 0, 0
			if gapD++; gapD > 2 {
				dialed = 0
			}
		default:
			run, spaced, dialed = 0, 0, 0
		}
	}
}

// has — отсев: в строке есть хоть одна из подстрок.
func has(subs ...string) func(*hints) bool {
	return func(h *hints) bool {
		for _, sub := range subs {
			if strings.Contains(h.s, sub) {
				return true
			}
		}
		return false
	}
}

// Закрытый ключ — находка целиком: от строки BEGIN до ближайшей строки END за
// ней, а если её нет (текст обрезан) — пока идут знаки base64, пробелы и
// переводы строк (и записанные как \n — ключ внутри JSON или кода, keyRun).
// Ключи PEM и OpenSSH кончаются «PRIVATE KEY-----», выгрузка ключа GPG —
// «PRIVATE KEY BLOCK-----» (P-493): её правило раньше не находило вовсе.
// Без тела находкой была одна строка BEGIN, и в квитанции вместо неё стояло
// [secret], а сам ключ оставался (P-458).
//
// Тело ищет код (keySpans), а выражение — только строки BEGIN и END. Тело в
// самом выражении было ленивым (?s:.*?) до END: на каждой строке BEGIN без END
// движок досматривал текст до конца, и время росло с квадратом длины — 256 КиБ
// таких строк проверялись 38 с, мегабайт — 11 минут, до передачи запроса и без
// срока (P-481).
var (
	keyBegin = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----`)
	keyEnd   = regexp.MustCompile(`-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----`)
	// findKeyBegin, findKeyEnd — первая строка BEGIN и END в тексте; тест
	// считает, сколько текста они просмотрели (TestPrivateKeySpansAreLinear).
	findKeyBegin = keyBegin.FindStringIndex
	findKeyEnd   = keyEnd.FindStringIndex
)

// keySpans — закрытые ключи в str, границы как у FindAllStringIndex. Находки
// те же, что у выражения BEGIN(?:(?s:.*?)END|тело) до P-481 (сверяет
// TestPrivateKeySpansMatchTheExpression), но каждый байт просматривается не
// больше двух раз: строки BEGIN ищутся подряд, а найденная END запоминается и
// ищется заново, только когда очередной ключ начался за ней. Строки END дальше
// нет — её не ищут больше вовсе.
func keySpans(str string) [][]int {
	var out [][]int
	endFrom := -1 // откуда искали END последний раз; -1 — не искали
	var end []int // первая END не раньше endFrom; nil — дальше endFrom их нет
	for at := 0; at < len(str); {
		b := findKeyBegin(str[at:])
		if b == nil {
			break
		}
		start, body := at+b[0], at+b[1]
		// Ключ, начавшийся за прежней END, ищет свою. «Дальше нет» верно и для
		// него: тело каждого следующего ключа дальше, чем у прежнего.
		if endFrom < 0 || end != nil && end[0] < body {
			endFrom, end = body, nil
			if e := findKeyEnd(str[body:]); e != nil {
				end = []int{body + e[0], body + e[1]}
			}
		}
		stop := body + keyRun(str[body:])
		if end != nil {
			stop = end[1]
		}
		out = append(out, []int{start, stop})
		at = stop
	}
	return out
}

// keyRun — сколько байт с начала s занимает тело ключа без строки END: знаки
// base64, пробелы и переводы строк (\s выражений: \t \n \f \r и пробел) и
// записанные как \n, \r, \t.
func keyRun(s string) int {
	i := 0
	for i < len(s) {
		switch c := s[i]; {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '+', c == '/', c == '=',
			c == ' ', c == '\t', c == '\n', c == '\f', c == '\r':
			i++
		case c == '\\' && i+1 < len(s) && (s[i+1] == 'n' || s[i+1] == 'r' || s[i+1] == 't'):
			i += 2
		default:
			return i
		}
	}
	return i
}

var detectors = []detector{
	// Выражение — только строка BEGIN: по нему сверяется отсев; находку,
	// ключ с телом, даёт keySpans (matches).
	{FindSecret, keyBegin, nil, has("PRIVATE KEY")},
	{FindSecret, regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), nil, has("AKIA", "ASIA")},
	{FindSecret, regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b`), nil, has("ghp_", "gho_", "ghu_", "ghs_", "ghr_")},
	{FindSecret, regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{50,}`), nil, has("github_pat_")},
	{FindSecret, regexp.MustCompile(`\bglpat-[A-Za-z0-9_\-]{20,}`), nil, has("glpat-")},
	{FindSecret, regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`), nil, has("AIza")},
	{FindSecret, regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_\-]{20,}`), nil, has("sk-ant-")},
	{FindSecret, regexp.MustCompile(`\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,}`), hasDigitAndLetter, has("sk-")},
	{FindSecret, regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9\-]{10,}`), nil, has("xox")},
	{FindSecret, regexp.MustCompile(`\b[rs]k_live_[A-Za-z0-9]{20,}`), nil, has("k_live_")},
	{FindSecret, regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}`), nil, has("eyJ")},
	// Пароль в строке подключения; находка — сам пароль (valueOnly).
	{FindSecret, connSecret, notPlaceholder,
		func(h *hints) bool { return strings.Contains(h.s, "://") && strings.IndexByte(h.s, '@') >= 0 }},
	// Пароль или ключ строкой в кавычках: password = "…" (значение с буквами и цифрами).
	// Отсев — по кускам слов без букв s и k: выражение не различает регистр, а
	// у этих двух в Юникоде есть пары вне латиницы (ſ, K), которых ToLower в
	// латинские не переводит.
	{FindSecret, regexp.MustCompile(`(?i)\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)["']?\s*[:=]\s*["']([A-Za-z0-9_\-+/=.!@#$%^&*]{12,128})["']`), quotedSecret,
		func(h *hints) bool {
			low := h.low()
			for _, sub := range [...]string{"word", "wd", "ecret", "api", "acce", "auth"} {
				if strings.Contains(low, sub) {
					return true
				}
			}
			return false
		}},
	// Токен evidencestore (users.TokenPrefix): личный токен сотрудника, токен
	// агента esmcp, токен страницы руководителя. Он лежит в окружении агента и
	// в его настройках, и агент может прочесть их вслух (п. 71).
	{FindSecret, regexp.MustCompile(`\b` + users.TokenPrefix + `[A-Za-z0-9_\-]{43}`), nil, has(users.TokenPrefix)},
	// Пароль, токен или ключ присваиванием без кавычек — как в .env и в
	// выводе env: DB_PASSWORD=…, PGPASSWORD=…, GITHUB_TOKEN=… (P-477). Имя —
	// заглавными и без пробелов вокруг «=»: так пишут окружение, а код —
	// `api_key = os.environ[…]`, и его не трогать. PWD — только с разделителем
	// перед ним: PWD и OLDPWD — каталоги оболочки. Значение — с буквами и
	// цифрами и не заглушка, как в кавычках; находка — до его конца
	// (wholeValue).
	{FindSecret, envSecret, quotedSecret,
		has("PASSWORD", "PASSWD", "PWD", "SECRET", "_KEY", "TOKEN", "APIKEY")},
	// Пароль строкой YAML без кавычек (P-542); находка — значение. Отсев — по
	// кускам слов без буквы s, как у правила с кавычками: у неё в Юникоде есть
	// пара вне латиницы (ſ), которую ToLower в латинскую не переводит.
	{FindSecret, yamlSecret, yamlValue,
		func(h *hints) bool {
			if strings.IndexByte(h.s, ':') < 0 {
				return false
			}
			low := h.low()
			for _, sub := range [...]string{"word", "wd", "ecret", "oken", "api", "парол"} {
				if strings.Contains(low, sub) {
					return true
				}
			}
			return false
		}},
	{FindIIN, regexp.MustCompile(`\b\d{12}\b`), validIIN, func(h *hints) bool { h.digits(); return h.run >= 12 }},
	// Выражение — для отсева; номера ищет cardSpans (matches), он же их проверяет.
	{FindCard, cardRule, nil, func(h *hints) bool { h.digits(); return h.spaced >= 13 }},
	{FindIBAN, regexp.MustCompile(`\bKZ\d{2}[0-9A-Z]{16}\b`), validIBAN, has("KZ")},
	{FindPhone, regexp.MustCompile(`(?:\+7|\b8)[ \-]?\(?[79]\d{2}\)?[ \-]?\d{3}[ \-]?\d{2}[ \-]?\d{2}\b`), nil, func(h *hints) bool { h.digits(); return h.dialed >= 11 }},
	{FindDoc, regexp.MustCompile(`\bN\d{8}\b`), nil, func(h *hints) bool { h.digits(); return h.run >= 8 && strings.IndexByte(h.s, 'N') >= 0 }},
	{FindEmail, regexp.MustCompile(`\b[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,253}\.[A-Za-z]{2,24}\b`), nil, has("@")},
}

func newScanner(p Private) (*scanner, error) {
	finds := p.Finds
	if len(finds) == 0 {
		finds = DefaultFinds
	}
	s := &scanner{on: map[string]bool{}}
	for _, f := range finds {
		if !validFind(f) {
			return nil, fmt.Errorf("llmgate: private: unknown find %q; known: %s", f, strings.Join(allFinds, ", "))
		}
		s.on[f] = true
	}
	add := func(kind string, list []string, caps bool) error {
		for _, w := range list {
			l := strings.ToLower(strings.TrimSpace(w))
			if utf8.RuneCountInString(l) < 3 {
				return fmt.Errorf("llmgate: private: %s %q: at least 3 letters", kind, w)
			}
			s.words = append(s.words, watchWord{kind: kind, lower: l, caps: caps && l == capsMarker})
		}
		return nil
	}
	if s.on[FindMarker] {
		if err := add(FindMarker, DefaultMarkers, true); err != nil {
			return nil, err
		}
		if err := add(FindMarker, p.Markers, false); err != nil {
			return nil, err
		}
	}
	if s.on[FindTerm] {
		if err := add(FindTerm, p.Terms, false); err != nil {
			return nil, err
		}
	}
	if s.on[FindListed] || s.on[FindTemplate] {
		s.prints = p.Prints
	}
	return s, nil
}

// span — найденное в строке: вид и границы (байты).
type span struct {
	kind       string
	start, end int
	// val — найденное значение (у строки подключения и YAML — сам пароль);
	// пусто у слов компании и пометок: их правило находит в любом тексте, и
	// повтор их не ищется (echo).
	val string
	// Для метки на месте значения (labels.go): from и to — границы самого
	// значения (у ИМЯ=значение — без имени, у слова компании — слово целиком),
	// text — оно же, каким его читает человек, term — слово компании, по которому
	// оно нашлось. from == to — места нет: слово видно только в тексте,
	// восстановленном из чужой кодировки.
	from, to   int
	text, term string
}

// spans — всё личное в строке; находки, что перекрываются, — одна.
func (s *scanner) spans(str string) []span { return mergeSpans(s.rawSpans(str)) }

// rawSpans — находки строки каждого правила, как они есть: перекрытые не
// слиты.
func (s *scanner) rawSpans(str string) []span { return s.rawSpansAt(str, 0) }

// rawSpansAt — rawSpans строки, которая сама получена раскрытием depth раз
// (private_unescape.go).
func (s *scanner) rawSpansAt(str string, depth int) []span {
	var out []span
	h := hints{s: str}
	for _, d := range detectors {
		if !s.on[d.kind] || d.pre != nil && !d.pre(&h) {
			continue
		}
		for _, m := range d.matches(str) {
			from, to := m[0], m[1]
			if len(m) >= 4 && m[2] >= 0 {
				from, to = m[2], m[3] // значение — в группе
			}
			check := str[from:to]
			if d.valid != nil && !d.valid(check) {
				continue
			}
			out = append(out, span{kind: d.kind, start: m[0], end: m[1], val: check, from: from, to: to, text: check})
		}
	}
	if len(s.words) > 0 {
		lower := h.low()
		sameLen := len(lower) == len(str)
		orig := str
		if !sameLen {
			orig = ""
		}
		var back []int32 // места нижнего регистра в str, когда он сдвинул байты
		for _, w := range s.words {
			for i := 0; ; {
				j := strings.Index(lower[i:], w.lower)
				if j < 0 {
					break
				}
				a, b := i+j, i+j+len(w.lower)
				i = b
				if !w.stands(lower, orig, a, b) {
					continue
				}
				if !sameLen {
					if back == nil {
						back = lowerBack(str, len(lower))
					}
					a, b = int(back[a]), int(back[b])
				}
				from, to := wordAround(str, a, b)
				out = append(out, span{kind: w.kind, start: a, end: b, from: from, to: to, text: str[from:to], term: w.lower})
			}
		}
		// Текст UTF-8, прочитанный как Windows-1251 («РўРћРћ» вместо «ТОО»):
		// так его отдают программы Windows, и из него он восстанавливается.
		// Слово, найденное в восстановленном, закрывает всю строку.
		if fixed, ok := unMojibake(str); ok {
			for _, w := range s.words {
				if w.in(fixed) {
					out = append(out, span{kind: w.kind, start: 0, end: len(str)})
				}
			}
		}
	}
	for _, m := range s.prints.Find(str, s.on[FindListed], s.on[FindTemplate]) {
		out = append(out, span{kind: m.Kind, start: m.Start, end: m.End, from: m.Start, to: m.End, text: str[m.Start:m.End]})
	}
	// Текст в тексте: то же — в раскрытом виде строки, находки — на местах
	// исходной (P-731).
	if depth < maxUnescape {
		if un, sh, ok := unescaped(str); ok {
			for _, x := range s.rawSpansAt(un, depth+1) {
				x.start, x.end = origStart(sh, x.start), origEnd(sh, x.end)
				if x.from < x.to {
					x.from, x.to = origStart(sh, x.from), origEnd(sh, x.to)
				}
				out = append(out, x)
			}
		}
	}
	return out
}

// lowerBack — откуда в str взялся каждый байт её нижнего регистра длиной n: у
// «İ» и знака кельвина строчная короче заглавной, и место слова в нижнем
// регистре — уже не его место в строке. Последним — конец строки.
func lowerBack(str string, n int) []int32 {
	back := make([]int32, 0, n+1)
	for i, r := range str {
		for range utf8.RuneLen(unicode.ToLower(r)) {
			back = append(back, int32(i))
		}
	}
	return append(back, int32(len(str)))
}

// wordAround — слово str, внутри которого стоит str[a:b]: основу слова («ромашк»)
// выбирает администратор, а в тексте она с окончанием.
func wordAround(str string, a, b int) (from, to int) {
	for a > 0 {
		r, n := utf8.DecodeLastRuneInString(str[:a])
		if !wordRune(r) {
			break
		}
		a -= n
	}
	for b < len(str) {
		r, n := utf8.DecodeRuneInString(str[b:])
		if !wordRune(r) {
			break
		}
		b += n
	}
	return a, b
}

// mergeSpans — находки по началу; одно место, найденное двумя правилами, —
// одна находка.
func mergeSpans(out []span) []span {
	// Одно место, найденное двумя правилами (sk-ant-… подходит и под sk-…),
	// — одна находка: остаётся первое по началу, а кончается она там, где
	// кончается последняя из перекрытых. Раньше она кончалась своим концом, и
	// хвост более длинной находки оставался в тексте квитанции: тело ключа
	// за токеном без разделителя, цифры карты за телом ключа (P-492).
	sort.SliceStable(out, func(i, j int) bool { return out[i].start < out[j].start })
	kept := out[:0]
	for _, x := range out {
		if n := len(kept); n > 0 && x.start < kept[n-1].end {
			kept[n-1].end = max(kept[n-1].end, x.end)
			continue
		}
		kept = append(kept, x)
	}
	return kept
}

// redact — строка, где найденное заменено видом в скобках: «[iin]».
func (s *scanner) redact(str string) string { return s.redactEcho(str, nil) }

// redactEcho — как redact, и ещё заменены повторы значений e (nil — их нет).
func (s *scanner) redactEcho(str string, e *echo) string {
	sp := append(s.spans(str), e.spans(str)...)
	if len(sp) == 0 {
		return str
	}
	sort.SliceStable(sp, func(i, j int) bool { return sp[i].start < sp[j].start })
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

// redactMargin — на столько текст для квитанции берётся длиннее предела,
// когда запрос идёт к локальной модели: найденное заменяется видом раньше,
// чем текст обрезается. Иначе значение, которое обрезка разрезала пополам,
// выражению уже не находка, и в квитанции оставалось его начало — первые
// цифры ИИН, начало ключа. Запас длиннее любого ключа из правил; значение
// длиннее запаса (ключ в PEM) закрывается до конца взятого текста.
const redactMargin = 4096

// redactClip — текст квитанции: найденное заменено видом, и только потом
// текст обрезан до max байт. cut — текст и до того был не весь. e —
// значения, найденные во всём запросе, который ушёл к локальной модели (nil —
// не к ней): их повтор заменяется и там, где правило само его не узнаёт.
func (s *scanner) redactClip(text string, cut bool, max int, e *echo) (string, bool) {
	text = s.redactEcho(text, e)
	if len(text) > max {
		// Замена бывает и длиннее найденного («[term]» вместо слова в три
		// буквы): текст квитанции всё равно не длиннее предела.
		return clipUTF8(text, max), true
	}
	return text, cut
}

// redactSum — redactClip и SHA-256 текста (hex). Хэш — только когда в тексте
// ничего не скрыто: квитанция телеметрии и расширения браузера держит весь
// текст, кроме найденного, и хэш подлинника рядом с ним позволяет подобрать
// скрытое перебором — у ИИН и телефона миллионы вариантов, это минуты
// (P-972). Через шлюз хэш — всего тела запроса, а не текста квитанции.
func (s *scanner) redactSum(text string, max int) (kept string, cut bool, sum string) {
	red := s.redactEcho(text, nil)
	if red == text {
		h := sha256.Sum256([]byte(text))
		sum = hex.EncodeToString(h[:])
	}
	if len(red) > max {
		return clipUTF8(red, max), true, sum
	}
	return red, false, sum
}

// echo — значения, найденные в запросе, который ушёл к локальной модели
// (P-704). Её ответ может повторить значение без того, по чему правило его
// узнаёт: пароль из строки подключения — без самой строки, значение строки
// YAML — без «password:». В квитанции такой повтор заменяется видом, как
// находка: целое значение от echoWhole знаков и любой его кусок от echoPiece
// знаков — ответ обрывается посреди значения, модель берёт его часть. Так же —
// в тексте вопроса (значение из прошлого хода разговора или из результата
// инструмента) и в аргументах вызовов, которые просит локальная модель.
// Слова компании и пометки сюда не идут: их правило находит в любом тексте.
type echo struct {
	whole  []span            // значения в echoWhole…echoPiece-1 знаков (kind и val)
	pieces map[string]string // куски в echoPiece знаков → вид находки
	seen   map[string]bool   // значения, уже взятые
}

const (
	// echoWhole — значение короче не ищется: четыре знака пароля из строки
	// подключения нашлись бы в любом номере и любом слове ответа.
	echoWhole = 6
	// echoPiece — кусок значения от стольких знаков — тоже повтор.
	echoPiece = 8
	// maxEcho, maxEchoPieces — больше значений одного запроса и кусков всех
	// их не запоминается: их держит память, пока идёт ответ. Сверх них
	// повтор ловят только правила.
	maxEcho       = 1024
	maxEchoPieces = 1 << 15
)

// add — значение v вида kind; короткое и уже взятое — мимо.
func (e *echo) add(kind, v string) {
	if e.seen[v] || len(e.seen) >= maxEcho {
		return
	}
	n := utf8.RuneCountInString(v)
	if n < echoWhole {
		return
	}
	v = strings.Clone(v) // значение — кусок строки тела: её целиком не держать
	if e.seen == nil {
		e.seen = map[string]bool{}
	}
	e.seen[v] = true
	if n < echoPiece {
		e.whole = append(e.whole, span{kind: kind, val: v})
		return
	}
	if e.pieces == nil {
		e.pieces = map[string]string{}
	}
	at := runeStarts(v)
	for k := 0; k+echoPiece < len(at) && len(e.pieces) < maxEchoPieces; k++ {
		if w := v[at[k]:at[k+echoPiece]]; e.pieces[w] == "" {
			e.pieces[w] = kind
		}
	}
}

// empty — значений нет: запрос ушёл к локальной модели по сеансу, сжатым или
// без находок с ценностью.
func (e *echo) empty() bool { return len(e.whole) == 0 && len(e.pieces) == 0 }

// spans — повторы значений в str: целые значения и куски, каждый кусок
// отдельно (перекрытые сливает замена).
func (e *echo) spans(str string) []span {
	if e == nil {
		return nil
	}
	var out []span
	for _, v := range e.whole {
		for i := 0; ; {
			j := strings.Index(str[i:], v.val)
			if j < 0 {
				break
			}
			i += j
			out = append(out, span{kind: v.kind, start: i, end: i + len(v.val)})
			i += len(v.val)
		}
	}
	if len(e.pieces) > 0 {
		at := runeStarts(str)
		for k := 0; k+echoPiece < len(at); k++ {
			if kind := e.pieces[str[at[k]:at[k+echoPiece]]]; kind != "" {
				out = append(out, span{kind: kind, start: at[k], end: at[k+echoPiece]})
			}
		}
	}
	return out
}

// runeStarts — где в s начинается каждый знак, и последним len(s).
func runeStarts(s string) []int {
	at := make([]int, 0, len(s)+1)
	for i := range s {
		at = append(at, i)
	}
	return append(at, len(s))
}

// maxNesting — глубже тело не разбирается: стек открытых объектов растёт с
// глубиной, и тело из одних скобок заняло бы память. Предел свой, а не
// библиотеки: у Token в encoding/json он есть с Go 1.27 (те же 10 000), а в
// Go 1.26, которым собирается выпуск, его нет — полный прогон на 1.26.11 это
// показал, когда свой предел был убран как лишний.
const maxNesting = 10000

// scanBody — личное во всех строках и числах JSON-тела (ключи объектов тоже).
// ok false — тело не JSON или вложено глубже maxNesting.
func (s *scanner) scanBody(body []byte) (counts map[string]int, ok bool) {
	return s.walk(body, nil)
}

// walk — scanBody, и найденные значения — в e (nil — не нужны).
func (s *scanner) walk(body []byte, e *echo) (counts map[string]int, ok bool) {
	counts = map[string]int{}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	// frame — открытый объект или массив. У объекта — чей ключ идёт сейчас и
	// не вложение ли он в виде Anthropic: {"type": "base64", "data": "…"}.
	type frame struct {
		object  bool
		wantKey bool   // объект ждёт ключ, а не значение
		key     string // ключ, чьё значение идёт
		typed   bool   // "type": "base64"
		data    bool   // "data": строка base64
	}
	var stack []frame
	tokens := 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			// Token отдаёт EOF и посреди тела, на границе токена: тело,
			// оборванное внутри объекта, — не JSON.
			return counts, tokens > 0 && len(stack) == 0
		}
		if err != nil {
			return counts, false
		}
		tokens++
		var top *frame
		if n := len(stack); n > 0 {
			top = &stack[n-1]
		}
		switch v := tok.(type) {
		case json.Delim:
			if v == '{' || v == '[' {
				if len(stack) >= maxNesting {
					return counts, false
				}
				stack = append(stack, frame{object: v == '{', wantKey: v == '{'})
				continue
			}
			if top == nil {
				return counts, false
			}
			if top.object && top.typed && top.data {
				s.note(counts, FindAttachment)
			}
			stack, top = stack[:len(stack)-1], nil
			if n := len(stack); n > 0 {
				top = &stack[n-1]
			}
		case string:
			if top != nil && top.object && top.wantKey {
				top.key, top.wantKey = v, false
				s.count(counts, v, e)
				continue
			}
			b64 := s.text(counts, v, e)
			if top != nil && top.object {
				switch top.key {
				case "type":
					top.typed = top.typed || v == "base64"
				case "data":
					top.data = top.data || b64
				}
			}
		case json.Number:
			// ИИН или номер карты числом — в аргументах инструмента.
			s.count(counts, v.String(), e)
		}
		// Значение кончилось: объект ждёт следующий ключ.
		if top != nil && top.object {
			top.wantKey = true
		}
	}
}

func (s *scanner) note(counts map[string]int, kind string) {
	if s.on[kind] {
		counts[kind]++
	}
}

// count — находки строки в счёт, их значения — в e (nil — не нужны). Значения
// берутся у каждого правила, до слияния: у слитой находки осталось бы одно.
func (s *scanner) count(counts map[string]int, str string, e *echo) {
	all := s.rawSpans(str)
	if e != nil {
		for _, x := range all {
			if x.val != "" {
				e.add(x.kind, x.val)
			}
		}
	}
	for _, x := range mergeSpans(all) {
		counts[x.kind]++
	}
}

const (
	// b64Min — короче строка за base64 не считается: так выглядит и любое
	// слово из латиницы и цифр.
	b64Min = 16
	// blobMin — от этой длины строка из одних знаков base64 — вложение или
	// зашифрованное поле (подпись размышлений модели, encrypted_content), а не
	// текст: сама она по правилам не проверяется. В мегабайтах base64 правила
	// находили бы только случайные совпадения (слово компании в три латинские
	// буквы — в каждой картинке), а стоили бы секунды.
	blobMin = 4096
)

// text считает личное в строке-значении. b64 — строка целиком base64, не
// короче b64Min.
//
// Строка data:<тип>;base64,<base64> — картинка или файл в запросе OpenAI:
// проверяется, что до запятой, и текст, если base64 кодирует текст. Строка,
// которая только начинается с «data:», — обычный текст (вывод команды, YAML
// с ключом data) и проверяется как текст: раньше не проверялась никакая.
// Найденные значения — в e (nil — не нужны).
func (s *scanner) text(counts map[string]int, v string, e *echo) (b64 bool) {
	if head, payload, ok := dataURL(v); ok {
		s.note(counts, FindAttachment)
		s.count(counts, head, e)
		if t, ok := textIn(payload); ok {
			s.count(counts, t, e)
		}
		return false // вложение уже в счёте
	}
	if len(v) < b64Min || !isBase64(v) {
		s.count(counts, v, e)
		return false
	}
	if t, ok := textIn(v); ok {
		s.count(counts, t, e)
	}
	if len(v) < blobMin {
		s.count(counts, v, e)
	}
	return true
}

// dataURL разбирает data:<тип>;base64,<base64> (RFC 2397): head — что между
// «data:» и запятой, payload — base64. ok false — строка не такая.
func dataURL(v string) (head, payload string, ok bool) {
	rest, found := strings.CutPrefix(v, "data:")
	if !found {
		return "", "", false
	}
	const mark = ";base64"
	i := strings.IndexByte(rest, ',')
	if i < len(mark) || i > 256 || !strings.EqualFold(rest[i-len(mark):i], mark) {
		return "", "", false
	}
	if head, payload = rest[:i], rest[i+1:]; !isBase64(payload) {
		return "", "", false
	}
	return head, payload, true
}

// isBase64 — строка целиком из знаков стандартного base64, с «=» только в
// конце и длиной, какая у base64 бывает. Пробелов и переводов строк в ней
// нет: столбец чисел по одному в строке — тоже «одни знаки base64».
func isBase64(v string) bool {
	n := len(v)
	pad := 0
	for pad < 2 && n > 0 && v[n-1] == '=' {
		n, pad = n-1, pad+1
	}
	if n == 0 || n%4 == 1 || pad > 0 && (n+pad)%4 != 0 {
		return false
	}
	for i := 0; i < n; i++ {
		c := v[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/') {
			return false
		}
	}
	return true
}

// textIn — текст, который кодирует base64 v (v прошла isBase64): документ,
// вложенный в запрос, в UTF-8, UTF-16 или Windows-1251 (textCode). ok false —
// там не текст (картинка, PDF, архив, шифр): прочесть его нечем.
func textIn(v string) (string, bool) {
	v = strings.TrimRight(v, "=")
	// Сначала начало: у картинки и PDF не-текст в первых же байтах, и
	// вложение в мегабайты раскодировать целиком незачем.
	const sniff = 4096 // кратно четырём: начало раскодируется само по себе
	head := v[:min(len(v), sniff)]
	b, err := base64.RawStdEncoding.DecodeString(head)
	if err != nil {
		return "", false
	}
	code := textCode(b, len(head) < len(v))
	if code == codeNone {
		return "", false
	}
	if len(head) < len(v) {
		if b, err = base64.RawStdEncoding.DecodeString(v); err != nil {
			return "", false
		}
		// Однобайтовый текст сверяется и целиком: PDF начинается текстом, а
		// дальше в нём сжатые потоки. Начало в UTF-16 говорит за весь файл.
		if code == code8 && textCode(b, false) != code8 {
			return "", false
		}
	}
	return decodeText(b, code), true
}

// Кодировки текста во вложении (textCode).
const (
	codeNone = iota // не текст
	code8           // UTF-8; байт, который в UTF-8 не складывается, — знак Windows-1251
	code16LE        // UTF-16, младший байт первым: «Юникод» Блокнота, Out-File PowerShell 5.1
	code16BE        // UTF-16, старший байт первым
)

// textCode — в какой кодировке байты b читаются как текст; codeNone — не
// текст. cut — b только начало: последний знак может быть разрезан.
//
// Раньше текстом был только UTF-8 без нулевых байтов, а остальное не читалось
// вовсе: CSV в Windows-1251 (так их сохраняют Excel и 1С на русской Windows),
// файл в UTF-16 и журнал в UTF-8 с одним битым байтом уходили в облако с ИИН и
// картой — их цифры одни и те же во всех трёх (P-482). Теперь UTF-16
// узнаётся по метке порядка байтов или по знакам (utf16Like). Иначе нулевой
// байт — не текст (картинка, архив, звук). PDF — не текст и без нулей. Без
// нулей текст — UTF-8, как раньше, или байты почти без управляющих знаков: так
// выглядят Windows-1251 и UTF-8 с битым байтом, а у сжатых и зашифрованных
// данных управляющий — каждый десятый байт.
func textCode(b []byte, cut bool) int {
	switch {
	case len(b) == 0:
		return codeNone
	case len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE:
		return code16LE
	case len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF:
		return code16BE
	case bytes.HasPrefix(b, []byte("%PDF-")):
		// PDF бывает и без нулевых байтов (ReportLab со стандартными
		// шрифтами, несжатые потоки), а дата в нём — /CreationDate
		// (D:20261205000007…) — 14 цифр, которые проверка карты берёт каждый
		// десятый раз: обычный запрос с PDF уходил к локальной модели, и сеанс
		// оставался там на сутки. PDF шлюз не читает (docs/llm-gateway.md).
		return codeNone
	case utf16Like(b, false):
		return code16LE
	case utf16Like(b, true):
		return code16BE
	}
	zeros, controls := 0, 0
	for _, c := range b {
		switch {
		case c == 0:
			zeros++
		case c < 0x20 && c != '\t' && c != '\n' && c != '\v' && c != '\f' && c != '\r' && c != 0x1b, c == 0x7f:
			controls++
		}
	}
	if zeros > 0 { // картинка, архив, звук, шрифт
		return codeNone
	}
	if cut { // последний знак начала мог быть разрезан
		for i := len(b) - 1; i >= 0 && i >= len(b)-utf8.UTFMax; i-- {
			if utf8.RuneStart(b[i]) {
				if !utf8.FullRune(b[i:]) {
					b = b[:i]
				}
				break
			}
		}
	}
	if utf8.Valid(b) || controls*50 <= len(b) {
		return code8
	}
	return codeNone
}

// utf16Like — b похоже на текст UTF-16 (be — старший байт первым) на русском,
// казахском или английском: почти у каждого знака старший байт — плоскость,
// которой эти языки пишут: латиница (0x00, и знак тогда не управляющий; 0x01 —
// Ş, Ğ, Ū, Ī казахской латиницы), кириллица (0x04), тире, кавычки и «…»
// (0x20), «№» (0x21), знаки (0x22), рамки псевдографики (0x25). Текст в UTF-8
// и в Windows-1251 так не выглядит: у него на месте старшего байта буквы.
//
// Нули через байт, по которым UTF-16 узнавался прежде, не годятся ни в одну
// сторону: в сплошном русском тексте пробелов и цифр бывает меньше восьмой
// части знаков, у рамки «─» нулевой младший байт, и нули встают на обе
// чётности, — а 16-битный звук и шрифты по нулям сходили за UTF-16 и читались
// целиком. Текст других письменностей без метки не узнаётся.
func utf16Like(b []byte, be bool) bool {
	n := len(b) / 2
	if n < 4 {
		return false
	}
	good := 0
	for i := 0; i+1 < len(b); i += 2 {
		lo, hi := b[i], b[i+1]
		if be {
			lo, hi = hi, lo
		}
		switch hi {
		case 0x00:
			if lo >= 0x20 && lo != 0x7f && (lo < 0x80 || lo >= 0xa0) || lo == '\t' || lo == '\n' || lo == '\r' {
				good++
			}
		case 0x01, 0x04, 0x20, 0x21, 0x22, 0x25:
			good++
		}
	}
	return good*20 >= n*19
}

// decodeText — байты b как текст в кодировке code (textCode). Однобайтовый
// текст читается по строкам (decodeLine): в одном файле бывают строки и в
// UTF-8, и в Windows-1251.
func decodeText(b []byte, code int) string {
	if code == code16LE || code == code16BE {
		return fromUTF16(b, code == code16BE)
	}
	if utf8.Valid(b) {
		return string(b)
	}
	var sb strings.Builder
	sb.Grow(len(b) + len(b)/2)
	for len(b) > 0 {
		line := b
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			line = b[:i+1]
		}
		b = b[len(line):]
		decodeLine(&sb, line)
	}
	return sb.String()
}

// decodeLine — строка байтов как текст. Строка, где байтов не из UTF-8 больше,
// чем знаков UTF-8 из нескольких байтов, — Windows-1251 целиком: в ней
// заглавная буква и байт 0x80–0xBF за ней («»», «№», «ё», неразрывный пробел)
// складываются в чужой знак UTF-8, и «КОНФИДЕНЦИАЛЬНО» в кавычках пропадало.
// Иначе строка — UTF-8, а битый байт в ней — буква Windows-1251.
func decodeLine(sb *strings.Builder, line []byte) {
	if utf8.Valid(line) {
		sb.Write(line)
		return
	}
	multi, bad := 0, 0
	for i := 0; i < len(line); {
		r, n := utf8.DecodeRune(line[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			bad++
		case n > 1:
			multi++
		}
		i += n
	}
	if bad > multi {
		for _, c := range line {
			if c < 0x80 {
				sb.WriteByte(c)
			} else {
				sb.WriteRune(cp1251[c-0x80])
			}
		}
		return
	}
	for len(line) > 0 {
		r, n := utf8.DecodeRune(line)
		if r == utf8.RuneError && n == 1 { // не UTF-8: байт Windows-1251
			r = cp1251[line[0]-0x80]
		}
		sb.WriteRune(r)
		line = line[n:]
	}
}

// fromUTF16 — текст UTF-16; метка порядка байтов, если есть, отбрасывается,
// половина суррогатной пары без пары — знак замены.
func fromUTF16(b []byte, be bool) string {
	unit := func(i int) rune {
		if be {
			return rune(b[i])<<8 | rune(b[i+1])
		}
		return rune(b[i+1])<<8 | rune(b[i])
	}
	var sb strings.Builder
	sb.Grow(len(b))
	i := 0
	if len(b) >= 2 && unit(0) == 0xFEFF {
		i = 2
	}
	for ; i+1 < len(b); i += 2 {
		r := unit(i)
		if utf16.IsSurrogate(r) {
			if i+3 < len(b) {
				if d := utf16.DecodeRune(r, unit(i+2)); d != utf8.RuneError {
					sb.WriteRune(d)
					i += 2
					continue
				}
			}
			r = utf8.RuneError
		}
		sb.WriteRune(r)
	}
	return sb.String()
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
	return !strings.HasPrefix(v, "$") && !strings.HasPrefix(v, "{") && !strings.HasPrefix(v, "<") && !strings.HasPrefix(v, "%") &&
		!strings.HasPrefix(v, "[") // export QUILL_SIGN_PASSWORD=[p12-password] из README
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

// cardRule — номер карты, как его видит отсев: 13–19 цифр, между цифрами не
// больше одного пробела или дефиса. Сами номера ищет cardSpans.
var cardRule = regexp.MustCompile(`\b\d(?:[ \-]?\d){12,18}\b`)

// cardSpans — номера карт в str, границы как у FindAllStringIndex.
//
// Цифры идут группами через один пробел или дефис; номер — группы подряд, в
// которых 13–19 цифр, записанные как номер карты (cardShape) и прошедшие
// validCard. Из групп, начатых в одном месте, берётся самый длинный номер;
// не нашёлся — поиск идёт со следующей группы. Выражение cardRule брало 19
// цифр с первой группы и дальше не смотрело: номер сразу за другими цифрами —
// «заказ 12345 4111 1111 1111 1111», ИИН и карта через пробел — не находился
// (P-646), а столбец чисел через пробел («200 404 500 301 …») проверялся как
// один номер и в каждом десятом случае сходился по Луну.
func cardSpans(str string) [][]int {
	var out [][]int
	var gs [][2]int // группы цифр одной цепочки
	for i := 0; i < len(str); {
		if c := str[i]; c < '0' || c > '9' {
			i++
			continue
		}
		gs = gs[:0]
		for {
			j := i
			for j < len(str) && str[j] >= '0' && str[j] <= '9' {
				j++
			}
			gs = append(gs, [2]int{i, j})
			i = j
			if j+1 < len(str) && (str[j] == ' ' || str[j] == '-') && str[j+1] >= '0' && str[j+1] <= '9' {
				i = j + 1
				continue
			}
			break
		}
		// Границы слова, как \b выражения: цепочка, к которой вплотную стоят
		// латинская буква или «_», с этого края номером не считается.
		first, last := 0, len(gs)
		if a := gs[0][0]; a > 0 && wordByte(str[a-1]) {
			first = 1
		}
		if b := gs[len(gs)-1][1]; b < len(str) && wordByte(str[b]) {
			last--
		}
		for a := first; a < last; {
			n, best := 0, -1
			for b := a; b < last; b++ {
				if n += gs[b][1] - gs[b][0]; n > 19 {
					break
				}
				if n >= 13 && cardShape(gs[a:b+1]) && validCard(str[gs[a][0]:gs[b][1]]) {
					best = b
				}
			}
			if best < 0 {
				a++
				continue
			}
			out = append(out, []int{gs[a][0], gs[best][1]})
			a = best + 1
		}
	}
	return out
}

// wordByte — знак слова у \b выражений: латинская буква, цифра или «_».
func wordByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
}

// cardShape — группы записаны как номер карты: одна группа (номер слитно)
// или первая и средние не короче четырёх цифр — 4-4-4-4, 4-6-5 (American
// Express), 6-13 (UnionPay), 4-4-4-4-3. Дата со временем («2026-12-01
// 2026-12-08»), телефон и числа через пробел идут группами короче.
func cardShape(gs [][2]int) bool {
	for _, g := range gs[:len(gs)-1] {
		if g[1]-g[0] < 4 {
			return false
		}
	}
	return true
}

// cardScheme — у платёжной системы с таким началом есть номера такой длины
// (ISO/IEC 7812 и таблицы систем): Visa — 4, 13, 16 или 19 цифр; Mastercard —
// 51–55 и 2221–2720, 16; «Мир» — 2200–2204, 16–19; American Express — 34 и 37,
// 15; JCB — 35, 16–19; Diners Club — 30, 36, 38, 39, 14–19; UnionPay — 62,
// 16–19; Maestro, Discover и прочие на 50 и 56–69 — любой длины. Начал
// 20–21, 205–219, 28–29 и 31–33 нет ни у кого.
func cardScheme(ds []int) bool {
	n := len(ds)
	p2 := ds[0]*10 + ds[1]
	p4 := p2*100 + ds[2]*10 + ds[3]
	switch {
	case ds[0] == 4:
		return n == 13 || n == 16 || n == 19
	case p2 >= 51 && p2 <= 55, p4 >= 2221 && p4 <= 2720:
		return n == 16
	case p4 >= 2200 && p4 <= 2204, p2 == 35, p2 == 62:
		return n >= 16
	case p2 == 34, p2 == 37:
		return n == 15
	case p2 == 30, p2 == 36, p2 == 38, p2 == 39:
		return n >= 14
	case p2 == 50, p2 >= 56 && p2 <= 69:
		return true
	}
	return false
}

// validCard — номер карты: 13–19 цифр, первая 2–6, не одна цифра подряд,
// длина и начало — как у платёжной системы (cardScheme), алгоритм Луна.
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
	// Номеров такой длины с таким началом платёжные системы не выдают — это
	// число, а не карта. Так уходит и метка времени: 20261206174701 (журнал
	// регистрации 1С, версии модулей Go, имена миграций и файлов журналов), с
	// миллисекундами, две даты подряд. По Луну сходится каждая десятая, а
	// сеанс после неё сутки шёл к локальной модели.
	if !cardScheme(ds) {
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

// defaultSticky — сколько помнить сеанс, когда настройки не говорят
// (Private.Sticky).
const defaultSticky = 24 * time.Hour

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

// privacy — проверка личного шлюза. labels — она же у маршрутов с метками: что в картинке
// или файле, шлюзу не прочесть, и без слова администратора (Private.Finds) облаку они там
// не уходят (labels.go).
type privacy struct {
	sc, labels *scanner
	key        string
	sticky     *sticky
}

func newPrivacy(p Private) (*privacy, error) {
	sc, err := newScanner(p)
	if err != nil {
		return nil, err
	}
	if len(p.Finds) == 0 {
		p.Finds = append(slices.Clone(DefaultFinds), FindAttachment)
	}
	labels, err := newScanner(p)
	if err != nil {
		return nil, err
	}
	ttl := p.Sticky
	if ttl == 0 {
		ttl = defaultSticky
	}
	return &privacy{sc: sc, labels: labels, key: p.Key, sticky: &sticky{ttl: ttl, seen: map[string]time.Time{}}}, nil
}

// of — проверка маршрута r.
func (p *privacy) of(r *Route) *scanner {
	if r.Labels {
		return p.labels
	}
	return p.sc
}

// find — что личного в теле запроса и какие значения (echo; nil — их нет). Тело,
// которое не прочесть, — находка.
func (s *scanner) find(body []byte, encoding string) (note *PrivateNote, e *echo) {
	note, e = &PrivateNote{}, &echo{}
	switch {
	case encoding != "":
		note.Found = []FindCount{{reasonCompressed, 1}}
	default:
		counts, ok := s.walk(body, e)
		if !ok {
			note.Found = []FindCount{{reasonUnreadable, 1}}
		}
		for _, k := range sortedCounts(counts) {
			note.Found = append(note.Found, FindCount{k, counts[k]})
		}
	}
	if e.empty() {
		e = nil
	}
	return note, e
}

// decide — уходит ли запрос маршрута r к локальной модели; nil — нет. e — значения,
// найденные в теле (echo), nil — их нет.
func (p *privacy) decide(r *Route, body []byte, encoding, session string, now time.Time) (note *PrivateNote, e *echo) {
	note, e = p.of(r).find(body, encoding)
	if len(note.Found) == 0 {
		if !p.sticky.has(session, now) {
			return nil, nil
		}
		note.Sticky = true
	}
	p.sticky.mark(session, now)
	return note, e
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

// cp1251 — знаки Windows-1251 для байтов 0x80–0xFF. Байт 0x98 в ней не
// занят: Windows отдаёт за него U+0098 (а в UTF-8 он — второй байт «И»).
var cp1251 = [128]rune{
	0x0402, 0x0403, 0x201A, 0x0453, 0x201E, 0x2026, 0x2020, 0x2021,
	0x20AC, 0x2030, 0x0409, 0x2039, 0x040A, 0x040C, 0x040B, 0x040F,
	0x0452, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
	0x0098, 0x2122, 0x0459, 0x203A, 0x045A, 0x045C, 0x045B, 0x045F,
	0x00A0, 0x040E, 0x045E, 0x0408, 0x00A4, 0x0490, 0x00A6, 0x00A7,
	0x0401, 0x00A9, 0x0404, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x0407,
	0x00B0, 0x00B1, 0x0406, 0x0456, 0x0491, 0x00B5, 0x00B6, 0x00B7,
	0x0451, 0x2116, 0x0454, 0x00BB, 0x0458, 0x0405, 0x0455, 0x0457,
	0x0410, 0x0411, 0x0412, 0x0413, 0x0414, 0x0415, 0x0416, 0x0417,
	0x0418, 0x0419, 0x041A, 0x041B, 0x041C, 0x041D, 0x041E, 0x041F,
	0x0420, 0x0421, 0x0422, 0x0423, 0x0424, 0x0425, 0x0426, 0x0427,
	0x0428, 0x0429, 0x042A, 0x042B, 0x042C, 0x042D, 0x042E, 0x042F,
	0x0430, 0x0431, 0x0432, 0x0433, 0x0434, 0x0435, 0x0436, 0x0437,
	0x0438, 0x0439, 0x043A, 0x043B, 0x043C, 0x043D, 0x043E, 0x043F,
	0x0440, 0x0441, 0x0442, 0x0443, 0x0444, 0x0445, 0x0446, 0x0447,
	0x0448, 0x0449, 0x044A, 0x044B, 0x044C, 0x044D, 0x044E, 0x044F,
}

// fromCP1251 — байт Windows-1251 по знаку (кроме ASCII).
var fromCP1251 = func() map[rune]byte {
	m := make(map[rune]byte, len(cp1251))
	for i, r := range cp1251 {
		m[r] = byte(0x80 + i)
	}
	return m
}()

// unMojibake — текст UTF-8, который прочитали как Windows-1251, обратно:
// каждый знак — назад в свой байт, и байты читаются как UTF-8. Знаки вне
// Windows-1251 остаются как есть, а байты, не сложившиеся в UTF-8 (так
// выходит и настоящая кириллица), отбрасываются. ok false — восстановить
// нечего: ни одной кириллической буквы не сложилось.
func unMojibake(s string) (string, bool) {
	var b []byte
	changed := false
	for _, r := range s {
		if r < 0x80 {
			b = append(b, byte(r))
		} else if c, ok := fromCP1251[r]; ok {
			b = append(b, c)
			changed = true
		} else {
			b = utf8.AppendRune(b, r)
		}
	}
	if !changed {
		return "", false
	}
	fixed := strings.ToValidUTF8(string(b), "")
	for _, r := range fixed {
		if r >= 0x400 && r <= 0x4FF {
			return fixed, true
		}
	}
	return "", false
}
