package llmgate

// ТОКЕНЫ ЗА СУТКИ (DECISIONS, п. 173; P-836): сколько модель прочла и написала для человека по
// маршруту, и предел на это — слово tokens в правиле ("tokens": "200000/day").
//
// Сколько стоил ответ, говорит сама модель: в его конце. Считается всё, что она прочла, вместе
// с взятым из её кэша, и всё, что написала, — то же число, что на странице руководителя. Ответ,
// который модель не сосчитала (клиент об этом не просил, человек остановил его, связь
// оборвалась), шлюз прикидывает по длине текста (estimate), и квитанция ответа говорит, что это
// прикидка (usage.estimated).
//
// Предел смотрится, пока запрос не ушёл: потрачено меньше — он идёт и договаривает до конца,
// сколько бы ни вышло. Последний ответ суток поэтому может предел и перейти: сколько он займёт,
// заранее не знает никто. Чтобы его не перешли разом тридцать запросов, посланных вместе, под
// каждый, пока ответа нет, занято столько, на сколько тянет он сам (dayCounts.hold).
//
// В счёт идёт всё, что ушло к модели маршрута: и шаги заданий помощника, которые в счёт запросов
// не идут (chatagent.go), — токены они тратят настоящие. Уведённое к своей модели в счёт
// облака не идёт. Считается и без предела: правило с ним может появиться среди дня, и счёт тогда
// — с полуночи. При запуске он берётся из квитанций ответов: в каждой — сколько у этого человека
// вышло за сутки вместе с ней (spent).

import (
	"bytes"
	"net/http"

	"github.com/Nikolay1994Kaz/evidencestore/internal/policy"
)

const (
	// textPerToken — сколько байт текста приходится на токен, когда модель их не сосчитала. У
	// английского и у кода — от трёх до пяти, у русского в UTF-8 — от четырёх до восьми.
	textPerToken = 4
	// fileTokens — столько же за вложение, в котором текста не видно: картинку, PDF. Короче
	// blobMin оно и по размеру выходит не дороже.
	fileTokens = 1000
)

// SpentNote — сколько токенов вышло у человека за сутки по маршруту вместе с этим ответом: в
// квитанции ответа.
type SpentNote struct {
	Route  string `json:"route"`
	Tokens int64  `json:"tokens"`
}

// total — все токены расхода u. У Anthropic (api) взятое из кэша в In не входит, у OpenAI — уже
// там.
func (u *usageOut) total(api API) int64 {
	if u == nil {
		return 0
	}
	n := u.In + u.Out
	if api == APIAnthropic {
		n += u.CacheRead + u.CacheWrite
	}
	return n
}

// spending — место запроса в счёте токенов, пока нет ответа. nil — запрос не в счёте.
type spending struct {
	c     *dayCounts
	day   string
	key   countKey
	ahead int64 // сколько занято под него
	over  bool
}

// hold ставит запрос в счёт токенов суток day: ahead — на сколько он тянет сам, most — предел (0 —
// его нет). used — сколько потрачено до него. nil — предел исчерпан, счёт не тронут.
func (c *dayCounts) hold(day, user, route string, ahead, most int64) (s *spending, used int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.roll(day)
	k := countKey{user, route}
	used = c.used[k]
	if most > 0 && used+c.held[k] >= most {
		return nil, used
	}
	c.held[k] += ahead
	return &spending{c: c, day: day, key: k, ahead: ahead}, used
}

// spentAll — предел токенов most исчерпан: следующий запрос hold не пустит.
func (c *dayCounts) spentAll(day, user, route string, most int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.roll(day)
	k := countKey{user, route}
	return most > 0 && c.used[k]+c.held[k] >= most
}

// settle — запрос кончился и стоил n токенов: место под него свободно. total — сколько теперь
// вышло за сутки; 0 — сутки today уже другие, и ответ остался в прежних. Второй раз не считает.
func (s *spending) settle(today string, n int64) (total int64) {
	if s == nil {
		return 0
	}
	c := s.c
	c.mu.Lock()
	defer c.mu.Unlock()
	if s.over || c.day != s.day {
		return 0
	}
	s.over = true
	c.held[s.key] -= s.ahead
	c.used[s.key] += n
	if today != s.day {
		return 0
	}
	return c.used[s.key]
}

// hold — место запроса ex с телом body в счёте токенов; что решил предел, говорит pol. false —
// он исчерпан.
func (g *Gateway) hold(ex *exchange, d policy.Decision, pol *PolicyNote, body []byte, packed bool) bool {
	ahead := int64(0)
	if d.TokensPerDay > 0 && ex.path != countTokens {
		ahead = textTokens(body, packed)
	}
	used := int64(0)
	ex.spends, used = g.counts.hold(g.dayOf(g.cfg.Now()), ex.user, ex.route, ahead, d.TokensPerDay)
	if d.TokensPerDay > 0 {
		pol.Tokens, pol.TokensLimit = used, d.TokensPerDay
	}
	return ex.spends != nil
}

// giveBack — запрос никуда не ушёл: всё, что он занял в счёте суток, свободно.
func (g *Gateway) giveBack(ex *exchange, took taken) {
	g.counts.undo(took, ex.user, ex.route)
	ex.spends.settle(ex.spends.dayOf(), 0)
}

func (s *spending) dayOf() string {
	if s == nil {
		return ""
	}
	return s.day
}

// usage — сколько стоил ответ: как его сосчитала модель, а чего она не сосчитала — прикидка.
// nil — модель не отвечала. Ответ на вопрос, сколько в тексте токенов, — число, но не расход:
// считает она даром.
func (ex *exchange) usage() *usageOut {
	if ex.path == countTokens {
		if ex.status == http.StatusOK {
			return &usageOut{}
		}
		return nil
	}
	var u *usageOut
	said, whole := int64(0), false
	if w := ex.watch; w != nil {
		u, said, whole = w.usage.report(), (w.said()+textPerToken-1)/textPerToken, w.complete
	}
	switch {
	case u != nil && (whole || u.Out >= said):
		return u
	case u != nil: // поток оборвался раньше итога: вход Anthropic называет в начале, выход — в конце
		u.Out, u.Estimated = said, true
		return u
	case ex.status == 0:
		// Человек ушёл, не дождавшись: запрос модель уже читала.
		if !ex.left || ex.failure != outcomeClientGone {
			return nil
		}
	case ex.status >= http.StatusMultipleChoices, said == 0 && ex.watch != nil && ex.watch.errType != "":
		return nil // отказ модели не стоит ничего
	}
	return &usageOut{In: textTokens(ex.sentBody, ex.packed), Out: said, Estimated: true}
}

// said — сколько байт текста пришло в ответе: слова, размышления, аргументы инструментов.
func (w *watcher) said() int64 {
	n := w.text.all + w.thought
	for _, c := range w.calls {
		n += c.args.all
	}
	return n
}

// textTokens — на сколько токенов тянет тело запроса body: текст его строк вместе с именами
// полей — в описаниях инструментов модель читает и их. Сжатое (packed) — по размеру: что в нём, не
// видно.
func textTokens(body []byte, packed bool) int64 {
	if packed {
		return int64(len(body)) / textPerToken
	}
	text, files := 0, 0
	for i := 0; i < len(body); {
		if body[i] != '"' {
			i++
			continue
		}
		end, ok := stringEnd(body, i)
		if !ok {
			break
		}
		if s := body[i+1 : end-1]; len(s) >= blobMin && fileLike(s) {
			files++
		} else {
			text += textSize(s)
		}
		i = end
	}
	return int64(text/textPerToken) + int64(files)*fileTokens
}

// fileLike — строка JSON s (без кавычек) — вложение в base64, само или в data:.
func fileLike(s []byte) bool {
	if rest, ok := bytes.CutPrefix(s, []byte("data:")); ok {
		if i := bytes.IndexByte(rest[:min(len(rest), 256)], ','); i >= 0 {
			s = rest[i+1:]
		}
	}
	return isBase64(s)
}

// textSize — сколько байт в UTF-8 займёт строка JSON s, когда её раскроют: \u0434 — это две.
func textSize(s []byte) int {
	n := 0
	for {
		i := bytes.IndexByte(s, '\\')
		if i < 0 || i+1 >= len(s) {
			return n + len(s)
		}
		n += i
		if s[i+1] != 'u' || i+6 > len(s) {
			n, s = n+1, s[i+2:]
			continue
		}
		switch h := s[i+2 : i+6]; {
		case h[0] == '0' && h[1] == '0' && h[2] < '8':
			n++
		case h[0] == '0' && h[1] < '8', h[0]|0x20 == 'd' && h[1] >= '8': // вторые — половинки знака из четырёх байт
			n += 2
		default:
			n += 3
		}
		s = s[i+6:]
	}
}
