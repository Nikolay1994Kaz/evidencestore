package alert

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"
)

// Тревоги шлюза перед моделями (esgate, DECISIONS, п. 132): личное ушло в
// облако. Событие — о запросе сотрудника, а не о транзакции, и читает его
// руководитель, поэтому слова — на языке из настроек (TextOptions.Language).

// KindPrivateToCloud — в запросе к модели в облаке нашлось личное: увести его
// было некуда.
const KindPrivateToCloud = "private-to-cloud"

// KindTest — проверка настроек: сообщение послал человек (esgate -notify-test).
const KindTest = "test"

// Request — запрос сотрудника к модели, о котором тревога.
type Request struct {
	ID         string `json:"id"` // req в квитанциях шлюза
	User       string `json:"user"`
	Department string `json:"department,omitempty"`
	// Owner — User — агент без человека (ночной скрипт), и это тот, кто за него
	// отвечает: по одному имени скрипта получателю не к кому идти.
	Owner string `json:"owner,omitempty"`
	// Client — чем он пользовался: «claude-code 2.1.354», «chatgpt.com», у
	// запроса через шлюз — маршрут.
	Client string `json:"client,omitempty"`
	// Found — виды личного и сколько раз; самих значений в тревоге нет.
	Found []Found `json:"found"`
	// More — разговоров этого человека с личным, о которых с прошлой тревоги
	// не сказано.
	More int `json:"more,omitempty"`
	// BrokeOff — запрос начали отправлять, и связь оборвалась до ответа: личное
	// могло уйти, а могло и нет.
	BrokeOff bool `json:"broke_off,omitempty"`
}

// Found — вид личного и сколько раз он нашёлся.
type Found struct {
	Kind string `json:"kind"`
	N    int    `json:"n"`
}

// requestWords — слова тревоги о запросе. maybe и unknown — вместо title и stop,
// когда запрос мог уйти, а мог и нет; doubt — сколько таких в сводке.
type requestWords struct {
	title, agent, found, more, stop, digest, mixed, each, test string
	maybe, unknown, doubt                                      string
	kinds                                                      map[string]string
	conversations                                              func(n int) string
	times                                                      func(n int) string
}

// Languages — языки тревог о запросах; "" — английский.
var Languages = []string{"en", "ru"}

var requestLanguages = map[string]requestWords{
	"en": {
		title:   "private data went to the cloud",
		agent:   "an agent, %s answers for it",
		found:   "found: ",
		more:    "since the last alert about this person, not named here: ",
		stop:    "The request has left already: the gateway only records it.",
		maybe:   "private data may have gone to the cloud: the connection broke off before an answer",
		unknown: "The gateway had begun to send the request, and it cannot know whether it got there.",
		doubt:   ", may have gone: %d",
		digest:  "%d alerts about private data in the cloud were waiting for this channel, from %s to %s",
		mixed:   "%d alerts were waiting for this channel, from %s to %s",
		each:    "each of them is in the alerts file of the gateway; the latest ones follow",
		test:    "this is a test of the alerts: they reach this channel",
		kinds: map[string]string{
			"secret": "a key or a password", "iin": "IIN", "card": "a card number", "iban": "IBAN", "phone": "a phone number", "doc": "a passport number",
			"email": "an email address", "marker": "a confidentiality marking", "term": "a word of the company", "listed": "a name or a number of the company's lists",
			"template": "a template of the company", "attachment": "an attachment",
		},
		conversations: func(n int) string {
			if n == 1 {
				return "1 more conversation"
			}
			return fmt.Sprintf("%d more conversations", n)
		},
		times: func(n int) string {
			if n == 1 {
				return "1 alert"
			}
			return fmt.Sprintf("%d alerts", n)
		},
	},
	"ru": {
		title:   "личное ушло в облако",
		agent:   "агент, отвечает %s",
		found:   "нашлось: ",
		more:    "с прошлой тревоги об этом сотруднике ещё: ",
		stop:    "Запрос уже ушёл: шлюз его только записал.",
		maybe:   "личное могло уйти в облако: связь оборвалась до ответа",
		unknown: "Шлюз начал отправлять запрос, а дошёл ли он, узнать не может.",
		doubt:   ", «могло уйти»: %d",
		digest:  "этот канал ждали тревоги о личном, ушедшем в облако: %d, с %s по %s",
		mixed:   "этот канал ждали тревоги: %d, с %s по %s",
		each:    "каждая — в файле тревог шлюза; последние — следом",
		test:    "это проверка тревог: до этого канала они доходят",
		kinds: map[string]string{
			"secret": "ключ или пароль", "iin": "ИИН", "card": "номер карты", "iban": "IBAN", "phone": "номер телефона", "doc": "номер паспорта",
			"email": "адрес почты", "marker": "гриф документа", "term": "слово из списка компании", "listed": "имя или номер из списков компании",
			"template": "шаблон компании", "attachment": "вложение",
		},
		conversations: func(n int) string {
			switch {
			case n%10 == 1 && n%100 != 11:
				return fmt.Sprintf("%d разговор", n)
			case n%10 >= 2 && n%10 <= 4 && (n%100 < 12 || n%100 > 14):
				return fmt.Sprintf("%d разговора", n)
			}
			return fmt.Sprintf("%d разговоров", n)
		},
		times: func(n int) string { return fmt.Sprintf("тревог: %d", n) },
	},
}

// wordsOf — слова на языке lang; незнакомый — английский (настройки проверяют
// язык раньше).
func wordsOf(lang string) requestWords {
	if w, ok := requestLanguages[lang]; ok {
		return w
	}
	return requestLanguages["en"]
}

// head — первая строка: «evidencestore, esgate: личное ушло в облако».
func (w requestWords) head(o TextOptions, what string) string {
	title := o.Title
	if title == "" {
		title = "gateway"
	}
	return "evidencestore, " + title + ": " + what
}

func (w requestWords) kind(k string) string {
	if s, ok := w.kinds[k]; ok {
		return s
	}
	return field(k)
}

// person — «ivanov (Продажи)», «nightly (агент, отвечает ivanov)».
func (w requestWords) person(r *Request) string {
	var of []string
	if r.Department != "" {
		of = append(of, field(r.Department))
	}
	if r.Owner != "" {
		of = append(of, fmt.Sprintf(w.agent, field(r.Owner)))
	}
	if len(of) == 0 {
		return field(r.User)
	}
	return field(r.User) + " (" + strings.Join(of, "; ") + ")"
}

// requestText — тревога о запросе: кто, чем пользовался, что нашлось и где
// открыть. Самих значений и текста вопроса в ней нет: она идёт через чужой
// мессенджер.
func requestText(e Event, o TextOptions) string {
	w, r := wordsOf(o.Language), e.Request
	title, stop := w.title, w.stop
	if r.BrokeOff {
		title, stop = w.maybe, w.unknown
	}
	var b strings.Builder
	b.WriteString(w.head(o, title))
	b.WriteString("\n" + w.person(r))
	if r.Client != "" {
		b.WriteString(", " + field(r.Client))
	}
	var found []string
	for _, f := range r.Found {
		s := w.kind(f.Kind)
		if f.N > 1 {
			s += fmt.Sprintf(" ×%d", f.N)
		}
		found = append(found, s)
	}
	b.WriteString("\n" + w.found + strings.Join(found, ", "))
	if r.More > 0 {
		b.WriteString("\n" + w.more + w.conversations(r.More))
	}
	b.WriteString("\n" + stop)
	return b.String() + pageLink(o, r.ID)
}

// pageLink — ссылка на карточку запроса на странице руководителя; "" — адрес
// страницы не назван.
func pageLink(o TextOptions, id string) string {
	if o.Page == "" {
		return ""
	}
	link := "\n" + strings.TrimRight(o.Page, "/") + "/"
	if id != "" {
		link += "#req=" + field(id)
	}
	return link
}

// ofGate — все тревоги — шлюза: о личном, ушедшем в облако, и об облаке,
// которое не отвечает.
func ofGate(events []Event) bool {
	cloud := func(s Signal) bool { return s.Kind == KindCloudDown || s.Kind == KindCloudUp }
	return !slices.ContainsFunc(events, func(e Event) bool {
		return e.Request == nil && !slices.ContainsFunc(e.Signals, cloud)
	})
}

// maxClouds — тревог об облаке в сводке: последние, остальные — в файле.
const maxClouds = 4

// requestDigest — одно сообщение вместо многих: кто и с чем, чаще первыми. Об
// облаке — после людей, своими словами: они уже на языке получателя (P-1101).
func requestDigest(events []Event, o TextOptions) string {
	w := wordsOf(o.Language)
	type who struct {
		name  string
		n     int
		doubt int // тревог «могло уйти»
		kinds map[string]bool
	}
	people := map[string]*who{}
	var list []*who
	var clouds []string
	for _, e := range events {
		if e.Request == nil {
			for _, s := range e.Signals {
				clouds = append(clouds, "\n• "+s.Kind+": "+short(s.Detail))
			}
			continue
		}
		p := people[e.Request.User]
		if p == nil {
			p = &who{name: w.person(e.Request), kinds: map[string]bool{}}
			people[e.Request.User] = p
			list = append(list, p)
		}
		p.n++
		if e.Request.BrokeOff {
			p.doubt++
		}
		for _, f := range e.Request.Found {
			p.kinds[w.kind(f.Kind)] = true
		}
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].n > list[j].n })
	var b strings.Builder
	what, tail := w.digest, "\n"+w.each+pageLink(o, "")
	if len(clouds) > 0 {
		what = w.mixed
		if left := len(clouds) - maxClouds; left > 0 {
			clouds = append([]string{fmt.Sprintf("\n… +%d", left)}, clouds[left:]...)
		}
		tail = strings.Join(clouds, "") + tail
	}
	b.WriteString(w.head(o, fmt.Sprintf(what, len(events), events[0].Time, events[len(events)-1].Time)))
	room := maxText - utf8.RuneCountInString(tail)
	for i, p := range list {
		var kinds []string
		for k := range p.kinds {
			kinds = append(kinds, k)
		}
		sort.Strings(kinds)
		times := w.times(p.n)
		if p.doubt > 0 {
			times += fmt.Sprintf(w.doubt, p.doubt)
		}
		line := "\n" + p.name + " — " + strings.Join(kinds, ", ") + " (" + times + ")"
		if utf8.RuneCountInString(b.String())+utf8.RuneCountInString(line) > room-8 {
			fmt.Fprintf(&b, "\n… +%d", len(list)-i)
			break
		}
		b.WriteString(line)
	}
	return b.String() + tail
}

// TestText — сообщение проверки настроек (KindTest).
func TestText(o TextOptions) string {
	w := wordsOf(o.Language)
	return w.head(o, w.test) + pageLink(o, "")
}
