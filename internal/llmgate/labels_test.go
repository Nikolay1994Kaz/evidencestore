package llmgate

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/fingerprint"
)

// testIBAN — счёт, верный по mod 97.
const testIBAN = "KZ86125KZT5004100100"

// labelScanner — проверка личного с настройками p; prints — значения списков
// компании.
func labelScanner(t testing.TB, p Private, prints ...string) *scanner {
	t.Helper()
	if len(prints) > 0 {
		b, err := fingerprint.NewBuilder()
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range prints {
			if why := b.AddValue(v); why != "" {
				t.Fatalf("%s: %s", v, why)
			}
		}
		raw, err := b.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if p.Prints, err = fingerprint.Read(raw); err != nil {
			t.Fatal(err)
		}
	}
	sc, err := newScanner(p)
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

// talk — тело запроса чата с сообщениями: роль и текст по очереди.
func talk(roleText ...string) []byte {
	type msg struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	var ms []msg
	for i := 0; i+1 < len(roleText); i += 2 {
		ms = append(ms, msg{roleText[i], roleText[i+1]})
	}
	b, err := json.Marshal(map[string]any{"model": "gpt-cloud", "messages": ms})
	if err != nil {
		panic(err)
	}
	return b
}

// told — тексты сообщений тела; строка модели о метках — отдельно.
func told(t testing.TB, body []byte) (texts []string, line string) {
	t.Helper()
	var b struct {
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(body, &b); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	for _, m := range b.Messages {
		text := m.Content
		for _, w := range labelLines {
			if i := strings.Index(text, strings.SplitN(w.what, "%", 2)[0]); i >= 0 {
				text, line = strings.TrimSuffix(text[:i], "\n\n"), text[i:]
				if m.Role != "system" && m.Role != "developer" {
					t.Errorf("the line about labels is in a message of %s", m.Role)
				}
			}
		}
		if text != "" || line == "" {
			texts = append(texts, text)
		}
	}
	return texts, line
}

// mustLabel — тело с метками; отказ — провал теста.
func mustLabel(t testing.TB, sc *scanner, body []byte, russian bool) *labelled {
	t.Helper()
	l := sc.label(body, russian)
	if l == nil || l.body == nil {
		t.Fatalf("not labelled: %+v: %s", l, body)
	}
	if !json.Valid(l.body) {
		t.Fatalf("not JSON: %s", l.body)
	}
	return l
}

// ⭐ Вместо каждого вида личного — своя метка, остальной текст цел, а метка в ответе
// возвращает ровно то, что написал человек.
func TestLabelsStandForEveryKind(t *testing.T) {
	sc := labelScanner(t, Private{Terms: []string{"ромашк", "Проект Алтын"}}, "ТОО «Заря Востока»", "Иванов Пётр", "№ 45/2024-К")
	mail := labelScanner(t, Private{Finds: []string{FindEmail}})
	for _, c := range []struct{ kind, value, text, ru, en string }{
		{FindIIN, testIIN, "ИИН %s клиента", "[ИИН-1]", "[IIN-1]"},
		{FindCard, "4111 1111 1111 1111", "карта %s, срок 05/28", "[КАРТА-1]", "[CARD-1]"},
		{FindIBAN, testIBAN, "счёт %s.", "[СЧЁТ-1]", "[ACCOUNT-1]"},
		{FindPhone, "8 (701) 123-45-67", "звоните %s!", "[ТЕЛЕФОН-1]", "[PHONE-1]"},
		{FindDoc, "N12345678", "паспорт %s", "[ПАСПОРТ-1]", "[PASSPORT-1]"},
		{FindEmail, "client@mail.example", "пишите на %s, ждём", "[ПОЧТА-1]", "[EMAIL-1]"},
		{FindSecret, "Qwerty12345!", "логин app\npassword: %s\nхост db", "[СЕКРЕТ-1]", "[SECRET-1]"},
		{FindSecret, "Str0ngPa55word", "DB_PASSWORD=%s и всё", "[СЕКРЕТ-1]", "[SECRET-1]"},
		{FindSecret, "s3cr3tword", "postgres://app:%s@db.local:5432/shop", "[СЕКРЕТ-1]", "[SECRET-1]"},
		{FindTerm, "Ромашкой", "договор с %s подписан", "[СЛОВО-1]", "[WORD-1]"},
		{FindTerm, "проект алтын", "что такое %s?", "[СЛОВО-1]", "[WORD-1]"},
		{FindListed, "ТОО «Заря Востока", "долг %s» за март", "[ИМЯ-1]", "[NAME-1]"},
		{FindListed, "Иванову Петру", "письмо %s от банка", "[ИМЯ-1]", "[NAME-1]"},
		{FindListed, "45/2024-К", "договор № %s", "[НОМЕР-1]", "[NUMBER-1]"},
	} {
		for _, russian := range []bool{true, false} {
			sc := sc
			if c.kind == FindEmail {
				sc = mail
			}
			said, want := fmt.Sprintf(c.text, c.value), c.en
			if russian {
				want = c.ru
			}
			l := mustLabel(t, sc, talk("user", said), russian)
			texts, line := told(t, l.body)
			if got := fmt.Sprintf(c.text, want); len(texts) != 1 || texts[0] != got {
				t.Errorf("%s: %q, want %q", c.kind, texts, got)
			}
			if !strings.Contains(line, want) {
				t.Errorf("%s: the line for the model does not show %s: %s", c.kind, want, line)
			}
			if got := l.book.whole("Ответ: " + want + "."); got != "Ответ: "+c.value+"." {
				t.Errorf("%s: the answer is %q", c.kind, got)
			}
			if got := (&PrivateNote{Found: l.kinds}).Reasons(); got != c.kind || l.kinds[0].N != 1 || !slices.Equal(l.fresh, []string{c.kind}) {
				t.Errorf("%s: kinds %v, new %v", c.kind, l.kinds, l.fresh)
			}
		}
	}
}

// Одно значение — один номер, как бы его ни написали; обратно встаёт то написание,
// которое модель назвала.
func TestLabelsOfOneValueWrittenDifferently(t *testing.T) {
	sc := labelScanner(t, Private{Terms: []string{"ромашк"}}, "ТОО «Рассвет»")
	l := mustLabel(t, sc, talk(
		"user", "Тел. 8 701 123 45 67, карта 4111 1111 1111 1111. Ромашка должна ТОО «Рассвет».",
		"tool", `{"phone":"+77011234567","card":"4111111111111111","other":"+77019999999","name":"Рассвету"}`,
		"user", "Напиши Ромашке и снова 8 701 123 45 67"), true)
	texts, line := told(t, l.body)
	want := []string{
		"Тел. [ТЕЛЕФОН-1], карта [КАРТА-1]. [СЛОВО-1] должна [ИМЯ-1]».",
		`{"phone":"[ТЕЛЕФОН-1.2]","card":"[КАРТА-1.2]","other":"[ТЕЛЕФОН-2]","name":"[ИМЯ-1.2]"}`,
		"Напиши [СЛОВО-1.2] и снова [ТЕЛЕФОН-1]",
	}
	if !slices.Equal(texts, want) {
		t.Errorf("the texts:\n%s\nwant:\n%s", strings.Join(texts, "\n"), strings.Join(want, "\n"))
	}
	if !strings.Contains(line, "[ТЕЛЕФОН-1] и [ТЕЛЕФОН-1.2] — одно значение") {
		t.Errorf("the line: %s", line)
	}
	if got := l.book.whole("[ТЕЛЕФОН-1.2], [ТЕЛЕФОН-1], [ТЕЛЕФОН-2], [СЛОВО-1.2], [ТЕЛЕФОН-1.9]"); got != "+77011234567, 8 701 123 45 67, +77019999999, Ромашке, 8 701 123 45 67" {
		t.Errorf("the answer: %q", got)
	}
}

// Значение, которое правило узнало в одном месте, закрыто и там, где правило его не
// узнаёт, — и раньше, и позже, и внутри JSON, вложенного в строку.
func TestLabelsCloseARepeatTheRuleDoesNotKnow(t *testing.T) {
	sc := labelScanner(t, Private{})
	inner, _ := json.Marshal(map[string]string{"note": `пароль "Qwerty\12345!"`})
	l := mustLabel(t, sc, talk(
		"user", `Почему не подходит Qwerty\12345!?`,
		"assistant", string(inner),
		"user", "вот строка:\nпароль: Qwerty\\12345!\n"), true)
	texts, _ := told(t, l.body)
	want := []string{"Почему не подходит [СЕКРЕТ-1]?", `{"note":"пароль \"[СЕКРЕТ-1]\""}`, "вот строка:\nпароль: [СЕКРЕТ-1]\n"}
	if !slices.Equal(texts, want) {
		t.Errorf("the texts: %q\nwant: %q", texts, want)
	}
	if l.kinds[0].N != 3 {
		t.Errorf("%d places are counted, want 3", l.kinds[0].N)
	}
}

// Одно значение — начало другого: длинное закрыто целиком, а не меткой короткого с
// хвостом, который и есть остаток пароля.
func TestLabelsCloseTheLongerRepeat(t *testing.T) {
	sc := labelScanner(t, Private{})
	l := mustLabel(t, sc, talk(
		"user", "пароль: Zx81qwer\nпароль: Zx81qwer-Omsk77\n",
		"assistant", "Проверьте Zx81qwer-Omsk77 и Zx81qwer."), true)
	texts, _ := told(t, l.body)
	if want := "Проверьте [СЕКРЕТ-2] и [СЕКРЕТ-1]."; len(texts) != 2 || texts[1] != want {
		t.Errorf("the texts: %q, want %q", texts, want)
	}
}

// Находки, которые перекрываются, — одно место от начала первой до конца последней:
// ни хвоста второй, ни двух меток.
func TestLabelsOfPlacesThatOverlap(t *testing.T) {
	const str = "Ромашка Строй Сервис и прочие"
	at := func(part, kind string) labelPlace {
		i := strings.Index(str, part)
		return labelPlace{from: i, to: i + len(part), kind: kind, text: part}
	}
	got := joined(str, []labelPlace{at("Строй Сервис", FindListed), at("Ромашка Строй", FindTerm), at("Ромашка", FindListed)})
	if len(got) != 1 || got[0].from != 0 || str[:got[0].to] != "Ромашка Строй Сервис" || got[0].text != "Ромашка Строй Сервис" || got[0].kind != FindTerm {
		t.Errorf("the places: %+v", got)
	}
	// Внутри другой — ничего не меняет.
	if got = joined(str, []labelPlace{at("Строй", FindListed), at("Ромашка Строй", FindTerm)}); len(got) != 1 || got[0].text != "Ромашка Строй" {
		t.Errorf("the places: %+v", got)
	}
}

// Новое — то, что после последнего ответа модели: о нём и говорит пометка. Личное
// прошлых ходов закрыто так же, но человеку о нём уже сказано.
func TestLabelsKnowWhatIsNew(t *testing.T) {
	sc := labelScanner(t, Private{})
	for _, c := range []struct {
		body []byte
		want string
	}{
		{talk("system", "ты помощник", "user", "ИИН "+testIIN), "iin"},
		{talk("user", "ИИН "+testIIN, "assistant", "проверил", "user", "а карта 4111 1111 1111 1111?"), "card"},
		{talk("user", "ИИН "+testIIN, "assistant", "проверил "+testIIN, "user", "спасибо"), ""},
		{talk("user", "найди", "assistant", "", "tool", `{"iin":"`+testIIN+`"}`), "iin"},
		{[]byte(`{"tools":[{"type":"function","function":{"name":"q","description":"пример: ` + testIIN + `"}}],"messages":[{"role":"user","content":"привет"}]}`), ""},
	} {
		if l := mustLabel(t, sc, c.body, true); strings.Join(l.fresh, ",") != c.want {
			t.Errorf("%s: new %v, want %q", c.body, l.fresh, c.want)
		}
	}
}

// Строка модели встаёт в конец указаний, какими бы они ни были, а без них — своим
// сообщением; остальные байты тела — как пришли.
func TestLabelsLineGoesToTheInstructions(t *testing.T) {
	sc := labelScanner(t, Private{})
	const user = `{"role": "user",  "content":"ИИН 900101300017"}`
	line := strings.Join([]string{fmt.Sprintf(labelLines[false].what, "[IIN-1]"), labelLines[false].how, labelLines[false].dont}, " ")
	labelledUser := strings.Replace(user, "900101300017", "[IIN-1]", 1)
	for _, c := range []struct{ name, body, want string }{
		{"no instructions", `{ "model" : "m", "messages" : [` + user + `], "seed": 1.50 }`,
			`{ "model" : "m", "messages" : [{"role":"system","content":"LINE"},` + labelledUser + `], "seed": 1.50 }`},
		{"a string", `{"messages":[{"content":"Be <brief> & kind","role":"system"},` + user + `]}`,
			`{"messages":[{"content":"Be <brief> & kind\n\nLINE","role":"system"},` + labelledUser + `]}`},
		{"an empty string", `{"messages":[{"role":"developer","content":""},` + user + `]}`,
			`{"messages":[{"role":"developer","content":"LINE"},` + labelledUser + `]}`},
		{"parts", `{"messages":[{"role":"system","content":[{"type":"text","text":"A"}]},` + user + `]}`,
			`{"messages":[{"role":"system","content":[{"type":"text","text":"A"},{"type":"text","text":"LINE"}]},` + labelledUser + `]}`},
		{"no parts", `{"messages":[{"role":"system","content":[ ]},` + user + `]}`,
			`{"messages":[{"role":"system","content":[ {"type":"text","text":"LINE"}]},` + labelledUser + `]}`},
		{"no text", `{"messages":[{"role":"system","content":null},` + user + `]}`,
			`{"messages":[{"role":"system","content":"LINE"},{"role":"system","content":null},` + labelledUser + `]}`},
		{"no messages at all", `{"messages":[],"user":"900101300017"}`, `{"messages":[{"role":"system","content":"LINE"}],"user":"[IIN-1]"}`},
	} {
		l := mustLabel(t, sc, []byte(c.body), false)
		if want := strings.Replace(c.want, "LINE", string(bytes.Trim(jsonText(line), `"`)), 1); string(l.body) != want {
			t.Errorf("%s:\n%s\nwant:\n%s", c.name, l.body, want)
		}
	}
	// Об инструментах — только тому, кому их дали.
	l := mustLabel(t, sc, []byte(`{"tools":[],"messages":[`+user+`]}`), false)
	if _, got := told(t, l.body); !strings.Contains(got, labelLines[false].tools) {
		t.Errorf("nothing about tools: %s", got)
	}
}

// Чего меткой не закрыть, в облако не уходит: причина — вид находки.
func TestLabelsCannotStandForEverything(t *testing.T) {
	words := strings.Fields("один два три четыре пять шесть семь восемь девять десять одиннадцать двенадцать тринадцать четырнадцать пятнадцать шестнадцать семнадцать восемнадцать девятнадцать двадцать сорок сто")
	b, err := fingerprint.NewBuilder()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.AddDocument("ТКП", strings.Join(words, " ")); err != nil {
		t.Fatal(err)
	}
	raw, _ := b.Marshal()
	prints, err := fingerprint.Read(raw)
	if err != nil {
		t.Fatal(err)
	}
	sc := labelScanner(t, Private{Finds: allFinds, Terms: []string{"алтын"}, Prints: prints})
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	for _, c := range []struct{ name, body, want string }{
		{"a marker", string(talk("user", "КОНФИДЕНЦИАЛЬНО. ИИН "+testIIN)), FindMarker},
		{"a template", string(talk("user", "Пришли: "+strings.Join(words, " "))), FindTemplate},
		{"a file", string(talk("user", "data:text/plain;base64,"+b64("привет"))), FindAttachment},
		{"text in base64", string(talk("user", b64("ИИН клиента "+testIIN))), FindIIN},
		{"a key of an object", `{"messages":[],"metadata":{"` + testIIN + `":1}}`, FindIIN},
		{"a number", `{"messages":[],"metadata":{"iin":` + testIIN + `}}`, FindIIN},
		{"the name of a tool", `{"messages":[],"tools":[{"type":"function","function":{"name":"алтын_query"}}]}`, FindTerm},
		{"the number of a call", `{"messages":[{"role":"tool","tool_call_id":"` + testIIN + `","content":"1"}]}`, FindIIN},
		{"no messages", `{"input":"` + testIIN + `"}`, reasonUnreadable},
		{"a broken body", `{"messages":[{"role":"user","content":"` + testIIN + `"}`, reasonUnreadable},
		{"text in the wrong code page", string(talk("user", "РїСЂРѕРµРєС‚ Р°Р»С‚С‹РЅ")), FindTerm},
	} {
		l := sc.label([]byte(c.body), true)
		if l == nil || l.body != nil || strings.Join(l.blocked, ",") != c.want {
			t.Errorf("%s: %+v, want %s in the way", c.name, l, c.want)
		}
	}
}

// Вложения искать не велено (--cloud-pictures), а текст в них прочесть можно: личное в
// документе data: в облако не уходит, картинка — уходит.
func TestLabelsReadTextInsideAnAttachment(t *testing.T) {
	sc := labelScanner(t, Private{})
	url := func(kind, s string) string {
		return "data:" + kind + ";base64," + base64.StdEncoding.EncodeToString([]byte(s))
	}
	if l := sc.label(talk("user", url("text/plain", "ИИН клиента "+testIIN)), true); l == nil || l.body != nil || !slices.Equal(l.blocked, []string{FindIIN}) {
		t.Errorf("a document with an IIN: %+v", l)
	}
	if l := sc.label(talk("user", url("image/png", "\x89PNG\r\n\x1a\n\x00\x01")), true); l != nil {
		t.Errorf("a picture: %+v", l)
	}
}

// ⭐ Метка открывает то, чего правило не видело: вплотную к цифрам имя — не слово, а гриф —
// не гриф. Тело проверяется заново, пока правила находят хоть что-то, и новое закрыто
// тоже; чего меткой не закрыть, не уходит.
func TestLabelsLookAgain(t *testing.T) {
	sc := labelScanner(t, Private{}, "Иванов")
	l := mustLabel(t, sc, talk("user", "Иванов"+testIIN+", перезвонить"), true)
	texts, _ := told(t, l.body)
	if texts[0] != "[ИМЯ-1][ИИН-1], перезвонить" || l.book.whole("[ИМЯ-1], [ИИН-1]") != "Иванов, "+testIIN {
		t.Errorf("the cloud gets %q", texts[0])
	}
	if reasons(l.kinds) != FindIIN+","+FindListed || len(l.fresh) != 2 {
		t.Errorf("what is hidden: %v, new: %v", l.kinds, l.fresh)
	}
	if l := sc.label(talk("user", "КОНФИДЕНЦИАЛЬНО"+testIIN), true); l == nil || l.body != nil || !slices.Equal(l.blocked, []string{FindMarker}) {
		t.Errorf("a marker next to a number: %+v", l)
	}
	// Слово компании, которого без метки в тексте не было, захватило её край.
	sc = labelScanner(t, Private{Terms: []string{"]+77"}}, "Иванов")
	if l := sc.label(talk("user", "ИИН "+testIIN+"+77"), true); l == nil || l.body != nil || !slices.Equal(l.blocked, []string{FindTerm}) {
		t.Errorf("a find over the edge of a label: %+v", l)
	}
	// Конца не видно — запрос не уходит.
	defer func(n int) { labelRounds = n }(labelRounds)
	labelRounds = 1
	if l := sc.label(talk("user", "Иванов"+testIIN), true); l == nil || l.body != nil || !slices.Equal(l.blocked, []string{FindListed}) {
		t.Errorf("without a second round: %+v", l)
	}
}

// Личного нет — и запроса шлюз не трогает. Имя модели личным не бывает.
func TestLabelsLeaveACleanRequestAlone(t *testing.T) {
	sc := labelScanner(t, Private{Terms: []string{"алтын"}})
	for _, body := range []string{string(talk("user", "привет")), chatBody, `{"model":"алтын-7b","messages":[]}`} {
		if l := sc.label([]byte(body), true); l != nil {
			t.Errorf("%s: %+v", body, l)
		}
	}
}

// В тексте уже есть похожие слова с номерами — свои метки идут далеко за ними, и
// чужие в ответе остаются собой.
func TestLabelsStayClearOfWordsInTheText(t *testing.T) {
	sc := labelScanner(t, Private{})
	l := mustLabel(t, sc, talk("user", "Колонки: КАРТА-1, [КАРТА-7], ИИН. Карта 4111 1111 1111 1111, ИИН "+testIIN), true)
	texts, _ := told(t, l.body)
	if want := "Колонки: КАРТА-1, [КАРТА-7], ИИН. Карта [КАРТА-108], ИИН [ИИН-1]"; texts[0] != want {
		t.Errorf("%q, want %q", texts[0], want)
	}
	if got := l.book.whole("КАРТА-1, [КАРТА-7], КАРТА-8, КАРТА-108"); got != "КАРТА-1, [КАРТА-7], КАРТА-8, 4111 1111 1111 1111" {
		t.Errorf("the answer: %q", got)
	}
}

// Слово компании бывает и словом метки: метка сама себя не выдаёт за личное.
func TestLabelsWordIsAWordOfTheCompany(t *testing.T) {
	sc := labelScanner(t, Private{Terms: []string{"карта", "слово"}})
	l := mustLabel(t, sc, talk("user", "Слово в слово: карта 4111 1111 1111 1111"), true)
	texts, _ := told(t, l.body)
	if want := "[СЛОВО-1] в [СЛОВО-1.2]: [СЛОВО-2] [КАРТА-1]"; texts[0] != want {
		t.Errorf("%q, want %q", texts[0], want)
	}
}

// Значений больше maxLabels — как чего меткой не закрыть.
func TestLabelsAreNotWithoutEnd(t *testing.T) {
	sc := labelScanner(t, Private{})
	var b strings.Builder
	for i := range maxLabels + 1 {
		fmt.Fprintf(&b, "+7701%07d\n", i)
	}
	if l := sc.label(talk("user", b.String()), true); l == nil || l.body != nil || l.blocked[0] != FindPhone {
		t.Fatalf("%d values: %v", maxLabels+1, l.blocked)
	}
	text := b.String()
	l := mustLabel(t, sc, talk("user", text[strings.IndexByte(text, '\n')+1:]), true)
	if l.kinds[0].N != maxLabels {
		t.Errorf("%d places, want %d", l.kinds[0].N, maxLabels)
	}
}

// ⭐ Туда и обратно: из кусков, где личное стоит рядом, внутри JSON, с экранированием и
// без, — облаку не уходит ни одного значения, а из меток собирается прежний текст.
func TestLabelsThereAndBack(t *testing.T) {
	sc := labelScanner(t, Private{Finds: append(slices.Clone(DefaultFinds), FindEmail), Terms: []string{"ромашк", "карта", "алтын"}}, "ТОО «Заря Востока»", "Иванов Пётр")
	values := []string{testIIN, "4111 1111 1111 1111", "4111111111111111", testIBAN, "8 701 123 45 67", "+77011234567", "N12345678", "client@mail.example",
		"Иванову Петру", "ТОО Заря Востока", "Ромашкой", "алтын", "AKIAIOSFODNN7EXAMPLE", "ghp_0123456789abcdefghijABCDEFGHIJ012345"}
	secrets := []string{"password: Qw\\ert\"y12345", "DB_PASSWORD=Qwerty12345", "postgres://app:Qwerty12345@db:5432/x"}
	plain := []string{"[", "]", "\\", "-", "1", "КАРТА", "карта", "ИИН-", "[ИИН", ".", "клиент", "x", "{}", "é", "İ", "ű", "\\n"}
	apart := []string{" ", ", ", "\n", ": ", "(", ")", "\"", "«", "»", "\t"} // правила ищут отдельное слово и число
	r := rand.New(rand.NewPCG(1, 2))
	pick := func(s []string) string { return s[r.IntN(len(s))] }
	hidden, changed := slices.Concat(values, []string{"Qwerty12345"}), 0
	for range 4000 {
		var text string
		for range 1 + r.IntN(12) {
			switch n := r.IntN(10); {
			case n < 4:
				text += pick(apart) + pick(values) + pick(apart)
			case n == 4:
				text += "\n" + pick(secrets) + "\n"
			default:
				text += pick(plain)
			}
		}
		if r.IntN(3) == 0 {
			j, _ := json.Marshal(map[string]string{"v": text})
			text = string(j)
		}
		l := sc.label(talk("user", text, "assistant", pick(values), "user", "и "+text), r.IntN(2) == 0)
		if l == nil {
			continue
		}
		if l.body == nil {
			t.Fatalf("%q: %v is in the way", text, l.blocked)
		}
		changed++
		texts, _ := told(t, l.body)
		for _, x := range texts {
			if sp := sc.spans(x); len(sp) > 0 {
				ok := true
				for _, s := range sp { // слово метки — слово компании
					ok = ok && s.kind == FindTerm
				}
				if !ok {
					t.Fatalf("%q -> %q: %v is found in what goes out", text, x, sp)
				}
			}
			for _, v := range hidden {
				if len(v) > 12 && strings.Contains(x, v) {
					t.Fatalf("%q -> %q: %q went out", text, x, v)
				}
			}
		}
		if len(texts) != 3 {
			t.Fatalf("%d texts", len(texts))
		}
		if got := l.book.put(&labelText{prev: ' '}, texts[2], true, asIs); got != "и "+text && !strings.Contains(text, `\`) {
			t.Fatalf("%q -> %q -> %q", "и "+text, texts[2], got)
		}
	}
	if changed < 3000 {
		t.Errorf("only %d texts had something to hide", changed)
	}
}
