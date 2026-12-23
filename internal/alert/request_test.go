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
		if len(w.kinds) != len(requestLanguages["en"].kinds) || w.title == "" || strings.Count(w.agent, "%s") != 1 || w.found == "" || w.more == "" || w.stop == "" || w.each == "" || w.test == "" || strings.Count(w.digest, "%") != 3 {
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
	for i := range 400 {
		events = append(events, asked(fmt.Sprint("c", i), fmt.Sprintf("person-with-a-long-name-%03d", i), "Отдел продаж", "", 0, Found{"iin", 1}))
	}
	s = Digest(events, TextOptions{Language: "en"})
	if n := utf8.RuneCountInString(s); n > maxText || !strings.HasSuffix(s, "the latest ones follow") || !strings.Contains(s, "\n… +") {
		t.Errorf("a long digest: %d characters, ends with %q", n, s[len(s)-80:])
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
}
