package alert

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

func asked(id, user, dept, client string, more int, found ...Found) Event {
	e := Event{Time: "2026-12-22T09:00:00Z", Request: &Request{ID: id, User: user, Department: dept, Client: client, Found: found, More: more}}
	e.Add(KindPrivateToCloud, "iin ×1")
	return e
}

// Тревога о личном в облаке: кто, чем пользовался, что нашлось — на языке
// настроек; ссылка ведёт на карточку запроса. Самих значений нет: их нет и в
// событии.
func TestRequestText(t *testing.T) {
	e := asked("c64b5432cafbd705", "ivanov", "Продажи", "claude-code 2.1.354", 2, Found{"iin", 1}, Found{"phone", 3}, Found{"новый", 1})
	ru := Text(e, TextOptions{Title: "esgate", Language: "ru", Page: "https://view.office.example:8096"})
	want := "evidencestore, esgate: личное ушло в облако\nivanov (Продажи), claude-code 2.1.354\nнашлось: ИИН, номер телефона ×3, новый\n" +
		"с прошлой тревоги об этом сотруднике ещё: 2 разговора\nЗапрос уже ушёл: шлюз его только записал.\nhttps://view.office.example:8096/#req=c64b5432cafbd705"
	if ru != want {
		t.Errorf("ru:\n%s\nwant:\n%s", ru, want)
	}
	en := Text(asked("r1", "ivanov", "", "", 0, Found{"card", 1}), TextOptions{})
	if want := "evidencestore, gateway: private data went to the cloud\nivanov\nfound: a card number\nThe request has left already: the gateway only records it."; en != want {
		t.Errorf("en:\n%s\nwant:\n%s", en, want)
	}
	// Связь оборвалась до ответа: «ушло» было бы неправдой (P-1068).
	for lang, want := range map[string]string{
		"ru": "evidencestore, esgate: личное могло уйти в облако: связь оборвалась до ответа\nivanov (Продажи), /anthropic\nнашлось: ИИН\nШлюз начал отправлять запрос, а дошёл ли он, узнать не может.",
		"en": "evidencestore, esgate: private data may have gone to the cloud: the connection broke off before an answer\nivanov (Продажи), /anthropic\nfound: IIN\nThe gateway had begun to send the request, and it cannot know whether it got there.",
	} {
		e := asked("r1", "ivanov", "Продажи", "/anthropic", 0, Found{"iin", 1})
		e.Request.BrokeOff = true
		if s := Text(e, TextOptions{Title: "esgate", Language: lang}); s != want {
			t.Errorf("a connection that broke off, %s:\n%s\nwant:\n%s", lang, s, want)
		}
	}
	// Агент без человека: к кому идти, говорит ответственный.
	for lang, want := range map[string]string{"ru": "\nnightly (агент, отвечает ivanov)\n", "en": "\nnightly (Продажи; an agent, ivanov answers for it)\n"} {
		e := asked("r1", "nightly", map[string]string{"en": "Продажи"}[lang], "", 0, Found{"card", 1})
		e.Request.Owner = "ivanov"
		if s := Text(e, TextOptions{Language: lang}); !strings.Contains(s, want) {
			t.Errorf("an agent nobody sits behind, %s:\n%s", lang, s)
		}
	}
	// Имена приходят от клиента: своих строк в тревогу они не добавят.
	if s := Text(asked("r1", "ivanov\napproved", "Продажи\napproved", "claude\napproved", 0, Found{"card", 1}), TextOptions{}); strings.Contains(s, "\napproved") {
		t.Errorf("a line of the sender's own: %q", s)
	}
}

// Виды находок и слова есть на каждом языке, и склонение русских — верное.
func TestRequestWords(t *testing.T) {
	for _, lang := range Languages {
		w := requestLanguages[lang]
		if len(w.kinds) != len(requestLanguages["en"].kinds) || w.title == "" || strings.Count(w.agent, "%s") != 1 || w.found == "" || w.more == "" || w.stop == "" || w.maybe == "" || w.unknown == "" || strings.Count(w.doubt, "%") != 1 || w.each == "" || w.test == "" || strings.Count(w.digest, "%") != 3 {
			t.Errorf("%s: words are missing: %+v", lang, w)
		}
		for k := range requestLanguages["en"].kinds {
			if w.kinds[k] == "" {
				t.Errorf("%s: no word for %s", lang, k)
			}
		}
	}
	for n, want := range map[int]string{1: "1 разговор", 2: "2 разговора", 5: "5 разговоров", 11: "11 разговоров", 12: "12 разговоров", 21: "21 разговор", 104: "104 разговора"} {
		if got := requestLanguages["ru"].conversations(n); got != want {
			t.Errorf("%d: %q, want %q", n, got, want)
		}
	}
	if s := TestText(TextOptions{Title: "esgate", Language: "ru", Page: "https://v.example"}); !strings.Contains(s, "это проверка тревог") || !strings.HasSuffix(s, "\nhttps://v.example/") {
		t.Errorf("the test message: %q", s)
	}
}

// Сводка вместо многих тревог: люди и виды, чаще — первыми; не длиннее
// сообщения, и конец — где искать каждую — на месте.
func TestRequestDigest(t *testing.T) {
	var events []Event
	for i := range 5 {
		events = append(events, asked(fmt.Sprint("a", i), "petrova", "", "", 0, Found{"card", 1}))
	}
	events = append(events, asked("b", "ivanov", "Продажи", "", 0, Found{"iin", 1}, Found{"phone", 1}))
	s := Digest(events, TextOptions{Title: "esgate", Language: "ru", Page: "https://v.example/"})
	want := "evidencestore, esgate: этот канал ждали тревоги о личном, ушедшем в облако: 6, с 2026-12-22T09:00:00Z по 2026-12-22T09:00:00Z\n" +
		"petrova — номер карты (тревог: 5)\nivanov (Продажи) — ИИН, номер телефона (тревог: 1)\nкаждая — в файле тревог шлюза; последние — следом\nhttps://v.example/"
	if s != want {
		t.Errorf("the digest:\n%s\nwant:\n%s", s, want)
	}
	// Пропала сеть: и получатель ждал, и запросы обрывались. «Могло уйти» сводка от
	// «ушло» отличает (P-1068).
	broke := asked("a9", "petrova", "", "", 0, Found{"card", 1})
	broke.Request.BrokeOff = true
	for lang, want := range map[string]string{"ru": "\npetrova — номер карты (тревог: 7, «могло уйти»: 2)\nivanov (Продажи) — ИИН, номер телефона (тревог: 1)\n",
		"en": "\npetrova — a card number (7 alerts, may have gone: 2)\nivanov (Продажи) — IIN, a phone number (1 alert)\n"} {
		if s := Digest(append(events[:len(events):len(events)], broke, broke), TextOptions{Language: lang}); !strings.Contains(s, want) {
			t.Errorf("a digest with broken connections, %s:\n%s", lang, s)
		}
	}
	for i := range 400 {
		events = append(events, asked(fmt.Sprint("c", i), fmt.Sprintf("person-with-a-long-name-%03d", i), "Отдел продаж", "", 0, Found{"iin", 1}))
	}
	s = Digest(events, TextOptions{Language: "en"})
	if n := utf8.RuneCountInString(s); n > maxText || !strings.HasSuffix(s, "the latest ones follow") || !strings.Contains(s, "\n… +") {
		t.Errorf("a long digest: %d characters, ends with %q", n, s[len(s)-80:])
	}
	// Среди тревог о людях — облако, которое не отвечало (P-1101): люди и виды
	// остаются, язык — получателя, об облаке — последние тревоги, их словами.
	cloud := func(i int) Event {
		return Event{Time: "t", Signals: []Signal{{KindCloudDown, fmt.Sprintf("облако маршрута /cloud не отвечает, раз %d", i)}}}
	}
	s = Digest([]Event{events[0], cloud(1), events[5], {Time: "2026-12-22T09:00:07Z", Signals: []Signal{{KindCloudUp, "облако маршрута /cloud снова отвечает"}}}}, TextOptions{Title: "esgate", Language: "ru"})
	want = "evidencestore, esgate: этот канал ждали тревоги: 4, с 2026-12-22T09:00:00Z по 2026-12-22T09:00:07Z\n" +
		"petrova — номер карты (тревог: 1)\nivanov (Продажи) — ИИН, номер телефона (тревог: 1)\n" +
		"• cloud-down: облако маршрута /cloud не отвечает, раз 1\n• cloud-up: облако маршрута /cloud снова отвечает\nкаждая — в файле тревог шлюза; последние — следом"
	if s != want {
		t.Errorf("a digest with the cloud:\n%s\nwant:\n%s", s, want)
	}
	var clouds []Event
	for i := range 30 {
		clouds = append(clouds, cloud(i))
	}
	s = Digest(clouds, TextOptions{Title: "esgate", Language: "ru"})
	want = "evidencestore, esgate: этот канал ждали тревоги: 30, с t по t\n… +26\n• cloud-down: облако маршрута /cloud не отвечает, раз 26\n• cloud-down: облако маршрута /cloud не отвечает, раз 27\n" +
		"• cloud-down: облако маршрута /cloud не отвечает, раз 28\n• cloud-down: облако маршрута /cloud не отвечает, раз 29\nкаждая — в файле тревог шлюза; последние — следом"
	if s != want {
		t.Errorf("a digest of the cloud alone:\n%s\nwant:\n%s", s, want)
	}
	for i := range clouds {
		clouds[i].Signals[0].Detail = strings.Repeat("ж", 2*maxLine)
	}
	if s := Digest(append(events[:len(events):len(events)], clouds...), TextOptions{Language: "ru"}); utf8.RuneCountInString(s) > maxText || !strings.HasSuffix(s, "последние — следом") || !strings.Contains(s, "\npetrova — номер карты (тревог: 5)") || !strings.Contains(s, "\n… +") {
		t.Errorf("a long digest with the cloud: %d characters:\n%s", utf8.RuneCountInString(s), s)
	}
	// Тревоги сборщика в той же очереди — прежняя сводка.
	if s := Digest([]Event{events[0], {Time: "t", Signals: []Signal{{KindDBDown, "x"}}}}, TextOptions{}); !strings.Contains(s, "alerts.jsonl on the collector host") {
		t.Errorf("a mixed digest: %q", s)
	}
}

// Тревога о запросе проходит файл-очередь и обратно без потерь.
func TestRequestEventInTheFile(t *testing.T) {
	raw, err := json.Marshal(asked("r1", "ivanov", "Продажи", "chatgpt.com", 1, Found{"iin", 2}))
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"time":"2026-12-22T09:00:00Z","signals":[{"kind":"private-to-cloud","detail":"iin ×1"}],"request":{"id":"r1","user":"ivanov","department":"Продажи","client":"chatgpt.com","found":[{"kind":"iin","n":2}],"more":1}}`; string(raw) != want {
		t.Errorf("the line: %s", raw)
	}
	var e Event
	if err := json.Unmarshal([]byte(strings.Replace(string(raw), `"more":1`, `"broke_off":true`, 1)), &e); err != nil || !e.Request.BrokeOff || e.Request.More != 0 {
		t.Errorf("a broken connection from the file: %+v, %v", e.Request, err)
	}
}
