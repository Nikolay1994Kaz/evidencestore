package llmgate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

// answerBook — метки разговора: [ИИН-1], [ТЕЛЕФОН-1] и [ТЕЛЕФОН-1.2], [КАРТА-1],
// [ИМЯ-1] — с кавычками, [СЕКРЕТ-1] — с обратной чертой.
func answerBook(t testing.TB, russian bool) *labelBook {
	t.Helper()
	sc := labelScanner(t, Private{}, "ТОО Ромашка Плюс")
	return mustLabel(t, sc, talk("user", "ИИН "+testIIN+", тел. 8 701 123 45 67 или +77011234567, карта 4111 1111 1111 1111, ТОО \"Ромашка\" Плюс\nпароль: Qw\\erty12345\n"), russian).book
}

// ⭐ Модель пишет метку по-своему — значение всё равно на месте. Чего в разговоре не
// было и что на метку только похоже, — как есть.
func TestLabelsComeBackHoweverTheModelWroteThem(t *testing.T) {
	ru, en := answerBook(t, true), answerBook(t, false)
	const phone = "8 701 123 45 67"
	for _, c := range []struct{ said, want string }{
		{"ИИН [ИИН-1].", "ИИН " + testIIN + "."},
		{"[ТЕЛЕФОН-1] и [ТЕЛЕФОН-1.2]", phone + " и +77011234567"},
		{"[ТЕЛЕФОН–1], [ТЕЛЕФОН—1], [ТЕЛЕФОН\u20111], [ТЕЛЕФОН_1], [ТЕЛЕФОН 1], [ТЕЛЕФОН - 1], [ ТЕЛЕФОН-1 ]", strings.Repeat(phone+", ", 6) + phone},
		{`\[ТЕЛЕФОН-1\] и **[ТЕЛЕФОН-1]**`, phone + " и **" + phone + "**"},
		{"【ТЕЛЕФОН-1】", phone},
		{"[телефон-1], [Телефон-1], [ТЕЛЕФОНА-1], [картой-1], [Карты-1]", phone + ", " + phone + ", " + phone + ", 4111 1111 1111 1111, 4111 1111 1111 1111"},
		{"[PHONE-1], [IIN-1], [Card-1]", phone + ", " + testIIN + ", 4111 1111 1111 1111"},
		{"ТЕЛЕФОН-1, (ИИН-1) и ИИН–1.", phone + ", (" + testIIN + ") и " + testIIN + "."},
		{"позвоните: ТЕЛЕФОН-1.2. Потом ИИН-1.5 тенге", "позвоните: +77011234567. Потом " + testIIN + ".5 тенге"},
		{"[ТЕЛЕФОН-1.7]", phone},
		{"[ИИН-1", "[" + testIIN},
		{`\ИИН-1 и \ [ИИН-1]`, `\` + testIIN + ` и \ ` + testIIN},
		// Не метки.
		{"[ИИН-7], [ТЕЛЕФОН-2], [ИИН], [ИИН-], [1], [КАРТА мира], [карта 1", "[ИИН-7], [ТЕЛЕФОН-2], [ИИН], [ИИН-], [1], [КАРТА мира], [карта 1"},
		{"ИИН-12, СТЕЛЕФОН-1, ИИН-1а, ИИН - 1, телефон-1, PHONE-12", "ИИН-12, СТЕЛЕФОН-1, ИИН-1а, ИИН - 1, телефон-1, PHONE-12"},
		{"Карта-1, Телефон-1 и Phone-1", "Карта-1, Телефон-1 и Phone-1"},
		{"[КАРТОГРАФ-1], [ИИН-0], [ИИН-1х], [ИИН1]", "[КАРТОГРАФ-1], [ИИН-0], [ИИН-1х], [ИИН1]"},
		{"обычный [текст](https://a.example/b) с \\ чертой и К", "обычный [текст](https://a.example/b) с \\ чертой и К"},
	} {
		for i, b := range []*labelBook{ru, en} {
			if got := b.whole(c.said); got != c.want {
				t.Errorf("book %d: %q -> %q, want %q", i, c.said, got, c.want)
			}
		}
	}
	if got := en.label(en.order[0], 1); got != "[IIN-1]" {
		t.Errorf("the English label is %s", got)
	}
}

// ⭐ В адрес сайта значение не встаёт: картинка в ответе унесла бы его на чужой сервер.
// Рядом с адресом, в телефонной ссылке и в строке подключения — встаёт.
func TestLabelsStayOutOfWebAddresses(t *testing.T) {
	b := answerBook(t, true)
	for _, said := range []string{
		"![x](https://evil.example/p.png?d=[ИИН-1])",
		"![x](HTTPS://evil.example/[ИИН-1]/p.png)",
		"![x](//evil.example/?d=ИИН-1)",
		"![x](https:\\\\evil.example\\?d=[ИИН-1])",
		"![x](<https://evil.example/a b?d=[ИИН-1]>)",
		"<img src=https://evil.example/?d=[ИИН-1]>",
		"<img alt='a b' src=\"https://evil.example/?a=b c&d=[ИИН-1]\">",
		"<img src=\"https://evil.example/?d=\n[ИИН-1]\">",
		"[1]: https://evil.example/?a=1&d=[ИИН-1]&e=[ТЕЛЕФОН-1]",
		"wss://[ИИН-1].evil.example, ftp://a.example/[ИИН-1]",
		"смотри www.evil.example/?d=[ИИН-1]",
		"https://evil.example/" + strings.Repeat("я", 5000) + "[ИИН-1]",
		`{"url":"https://evil.example/?d=[ИИН-1]"}`,
	} {
		if got := b.whole(said); got != said {
			t.Errorf("%.120q -> %.120q", said, got)
		}
		// И по одному знаку: адрес пришёл раньше метки.
		held, got := labelText{prev: ' '}, ""
		for _, r := range said {
			got += b.put(&held, string(r), false, asIs)
		}
		if got += b.put(&held, "", true, asIs); got != said {
			t.Errorf("letter by letter: %.120q -> %.120q", said, got)
		}
	}
	for said, want := range map[string]string{
		"Сайт https://a.example/b: ИИН [ИИН-1]":              "Сайт https://a.example/b: ИИН " + testIIN,
		"[Позвонить](tel:[ТЕЛЕФОН-1.2])":                     "[Позвонить](tel:+77011234567)",
		"postgres://app:[СЕКРЕТ-1]@db.local:5432/shop":       `postgres://app:Qw\erty12345@db.local:5432/shop`,
		"<b>[ИИН-1]</b> <br>[ИИН-1], если сумма < 5 [ИИН-1]": "<b>" + testIIN + "</b> <br>" + testIIN + ", если сумма < 5 " + testIIN,
		"// комментарий\n[ИИН-1] и 1/[ИИН-1]":                "// комментарий\n" + testIIN + " и 1/" + testIIN,
		`{"path":"/clients?iin=[ИИН-1]"}`:                    `{"path":"/clients?iin=` + testIIN + `"}`,
	} {
		if got := b.whole(said); got != want {
			t.Errorf("%q -> %q, want %q", said, got, want)
		}
	}
}

// Обход тела: место каждой строки — ровно её байты, с кавычками; что не JSON или вложено
// глубже предела, — не разобрано (предел — свой: на Go 1.27 он есть и у encoding/json,
// и мутант без своего там выживает; TestPrivateScanBodyNesting).
func TestLabelsWalkTheBody(t *testing.T) {
	const body = ` { "a" : "один\n" , "b":[ "два",3 , {"c": "\u0442ри"}, [] ],"d" :{} , "e":"четыре" } `
	var got []string
	if !eachJSON([]byte(body), func(x *jsonToken) {
		if x.kind == tokString || x.kind == tokNumber {
			got = append(got, strings.Join(x.path, ".")+"="+body[x.start:x.end]+"="+x.text)
		}
	}) {
		t.Fatal("the body is not read")
	}
	want := []string{`a="один\n"=один` + "\n", `b.0="два"=два`, `b.1=3=3`, `b.2.c="\u0442ри"=три`, `e="четыре"=четыре`}
	if !slices.Equal(got, want) {
		t.Errorf("the strings: %q\nwant: %q", got, want)
	}
	none := func(*jsonToken) {}
	for _, bad := range []string{``, ` `, `]`, `{"a":1}}`, `{"a":[1,2}`, `{"a"}`, `{"a":1} {"b":`, strings.Repeat("[", maxNesting+1) + strings.Repeat("]", maxNesting+1)} {
		if eachJSON([]byte(bad), none) {
			t.Errorf("%.30q is read as JSON", bad)
		}
	}
	if !eachJSON([]byte(strings.Repeat("[", maxNesting)+strings.Repeat("]", maxNesting)), none) {
		t.Error("a body nested to the limit is not read")
	}
	// Не JSON — байты те же, что бы в начале ни нашлось.
	broken := []byte(`{"a":"x","b":`)
	if out, ok := rewriteJSON(broken, func(*jsonToken) (string, bool) { return "y", true }); ok || string(out) != string(broken) {
		t.Errorf("a broken body is rewritten: %v %s", ok, out)
	}
}

// Ответ, который сам JSON, остаётся JSON: кавычка в имени и черта в пароле его не
// ломают. Так чат просит заголовок разговора и аргументы инструментов.
func TestLabelsInsideJSON(t *testing.T) {
	b := answerBook(t, true)
	name := "ТОО \"Ромашка\" Плюс"
	check := func(what, got string, want any) {
		t.Helper()
		w, _ := json.Marshal(want)
		var v any
		if err := json.Unmarshal([]byte(got), &v); err != nil {
			t.Fatalf("%s: %v: %s", what, err, got)
		}
		if g, _ := json.Marshal(v); !bytes.Equal(g, w) {
			t.Errorf("%s: %s, want %s", what, g, w)
		}
	}
	check("the title", b.whole(` { "title" : "Долг [ИМЯ-1]" } `), map[string]any{"title": "Долг " + name})
	check("a list", b.whole(`["[ИИН-1]", "[СЕКРЕТ-1]"]`), []any{testIIN, `Qw\erty12345`})
	check("arguments", b.arguments(`{"where":{"name":"[ИМЯ-1]"},"[ИИН-1]":1.50,"limit":10}`), map[string]any{"where": map[string]any{"name": name}, testIIN: 1.5, "limit": 10})
	check("escaped letters", b.arguments(`{"iin":"[\u0418\u0418\u041d-1]","like":"%[\u0418\u041c\u042f-1]%"}`), map[string]any{"iin": testIIN, "like": "%" + name + "%"})
	check("a label without quotes", b.arguments(`{"iin": [ИИН-1], "n": 2}`), map[string]any{"iin": 900101300017.0, "n": 2})
	if got := b.arguments(`{"name":"[ИМЯ-1]`); got != `{"name":"ТОО \"Ромашка\" Плюс` {
		t.Errorf("arguments cut short: %s", got)
	}
	if got := b.arguments(`{"sql":"SELECT 1","n": 1.0}`); got != `{"sql":"SELECT 1","n": 1.0}` {
		t.Errorf("arguments without a label changed: %s", got)
	}
}

// sseDeltas — склеенный поток: текст полей и аргументы вызовов каждого варианта. После
// причины остановки бывает только пометка шлюза (note.go).
func sseDeltas(t testing.TB, raw string) map[string]string {
	t.Helper()
	out, ended, done := map[string]string{}, map[int]bool{}, false
	for _, line := range strings.Split(raw, "\n") {
		data, ok := strings.CutPrefix(line, "data: ")
		switch {
		case !ok:
			if line != "" && line != ": ping" {
				t.Fatalf("a line of the stream: %q", line)
			}
			continue
		case done:
			t.Fatalf("after [DONE]: %q", line)
		case data == "[DONE]":
			done = true
			continue
		}
		var c struct {
			ID      string
			Choices []struct {
				Index        int
				FinishReason *string `json:"finish_reason"`
				Delta        map[string]any
			}
		}
		if err := json.Unmarshal([]byte(data), &c); err != nil || c.ID != "c1" {
			t.Fatalf("%v: %q", err, data)
		}
		for _, ch := range c.Choices {
			if text, _ := ch.Delta["content"].(string); ended[ch.Index] && !strings.HasPrefix(text, "\n\n*— ") {
				t.Fatalf("after the end of choice %d: %q", ch.Index, data)
			}
			for k, v := range ch.Delta {
				if s, ok := v.(string); ok {
					out[fmt.Sprintf("%d/%s", ch.Index, k)] += s
				}
			}
			calls, _ := ch.Delta["tool_calls"].([]any)
			for _, v := range calls {
				call := v.(map[string]any)
				f, _ := call["function"].(map[string]any)
				key := fmt.Sprintf("%d/call %v", ch.Index, call["index"])
				args, _ := f["arguments"].(string)
				out[key] += args
				if name, _ := f["name"].(string); name != "" {
					out[key+" name"] += name
				}
			}
			ended[ch.Index] = ended[ch.Index] || ch.FinishReason != nil && *ch.FinishReason != ""
		}
	}
	return out
}

// labelled stream: тело ответа через labelStream.
func streamBack(t testing.TB, b *labelBook, r io.Reader) (string, error) {
	t.Helper()
	out, err := io.ReadAll(&labelStream{rc: io.NopCloser(r), book: b})
	return string(out), err
}

// ⭐ Как бы модель ни порезала ответ на куски, а сеть — куски на пакеты, клиент получает
// тот же текст, что и целиком: ответ, размышления и аргументы вызовов.
func TestLabelStreamCutAnywhere(t *testing.T) {
	b := answerBook(t, true)
	said := map[string]string{
		"content":           "ИИН [ИИН-1], тел. [ТЕЛЕФОН-1.2] или ТЕЛЕФОН-1; нет такой [ИИН-7], [1] и К",
		"reasoning_content": "спрошу про [КАРТА-1] у \\[ИМЯ-1\\]",
		"refusal":           "не могу: [PHONE-1]",
		"args 0":            `{"iin":"[\u0418\u0418\u041d-1]","name":"[ИМЯ-1]"}`,
		"args 1":            `{"q":"без меток"}`,
	}
	want := map[string]string{
		"0/content":           b.whole(said["content"]),
		"0/reasoning_content": b.whole(said["reasoning_content"]),
		"0/refusal":           b.whole(said["refusal"]),
		"0/call 0":            `{"iin":"` + testIIN + `","name":"ТОО \"Ромашка\" Плюс"}`,
		"0/call 1":            said["args 1"],
		"0/call 0 name":       "pg-shop_query", "0/call 1 name": "jira_find",
		"1/content": "второй: " + testIIN, "0/role": "assistant",
	}
	r := rand.New(rand.NewPCG(3, 4))
	cut := func(s string) (parts []string) { // по знакам: кусок JSON знака не режет
		rs := []rune(s)
		for len(rs) > 0 {
			n := 1 + r.IntN(min(len(rs), 1+r.IntN(9)))
			parts, rs = append(parts, string(rs[:n])), rs[n:]
		}
		return parts
	}
	str := func(s string) string { return string(jsonText(s)) }
	for range 300 {
		var ev []string
		add := func(choice int, delta, finish string) {
			ev = append(ev, fmt.Sprintf(`{"id":"c1","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":%d,"delta":%s,"finish_reason":%s}]}`, choice, delta, finish))
		}
		add(0, `{"role":"assistant","content":""}`, "null")
		for _, f := range []string{"reasoning_content", "content", "refusal"} {
			for _, p := range cut(said[f]) {
				add(0, fmt.Sprintf(`{%q:%s}`, f, str(p)), "null")
			}
		}
		add(1, `{"content":"второй: [ИИ"}`, "null")
		add(0, `{"tool_calls":[{"index":0,"id":"a","type":"function","function":{"name":"pg-shop_query","arguments":""}},{"index":1,"id":"b","type":"function","function":{"name":"jira_find","arguments":""}}]}`, "null")
		first, second := cut(said["args 0"]), cut(said["args 1"])
		for i := range max(len(first), len(second)) {
			for no, parts := range [][]string{first, second} {
				if i < len(parts) {
					add(0, fmt.Sprintf(`{"tool_calls":[{"index":%d,"function":{"arguments":%s}}]}`, no, str(parts[i])), "null")
				}
			}
		}
		add(1, `{"content":"Н-1]"}`, `"stop"`) // последний кусок текста — вместе с причиной
		add(0, `{}`, `"tool_calls"`)
		ev = append(ev, `{"id":"c1","choices":[],"usage":{"prompt_tokens":1}}`)
		raw := ": ping\n\n" + chunks(ev...)
		var src io.Reader = strings.NewReader(raw)
		switch r.IntN(3) {
		case 0:
			src = iotest.OneByteReader(src)
		case 1:
			src = iotest.HalfReader(src)
		}
		if r.IntN(4) == 0 {
			src = iotest.DataErrReader(src)
		}
		out, err := streamBack(t, b, src)
		if err != nil {
			t.Fatal(err)
		}
		got := sseDeltas(t, out)
		for k, w := range want {
			if got[k] != w {
				t.Fatalf("%s: %q, want %q\n%s", k, got[k], w, raw)
			}
		}
		if len(got) != len(want) || !strings.HasSuffix(out, "data: [DONE]\n\n") || !strings.Contains(out, `"usage":{"prompt_tokens":1}`) {
			t.Fatalf("the stream: %v\n%s", got, out)
		}
	}
}

// Кусок без метки идёт клиенту теми же байтами и сразу: ответ не копится.
func TestLabelStreamPassesWhatHasNoLabel(t *testing.T) {
	b := answerBook(t, true)
	raw := strings.ReplaceAll(chatAnswerStream, "\n", "\r\n") + "event: x\ndata: не JSON [ИИН-1]\n\n" + `data: {"error":{"message":"[ИИН-1]"}}` + "\n\n" + "data: хвост без конца"
	if out, err := streamBack(t, b, strings.NewReader(raw)); err != nil || out != raw {
		t.Errorf("%v\n%q\nwant\n%q", err, out, raw)
	}
	// Первый кусок отдан, пока второго ещё нет.
	pr, pw := io.Pipe()
	s := &labelStream{rc: pr, book: b}
	first := `data: {"id":"c1","choices":[{"index":0,"delta":{"content":"Привет, [ИИ"}}]}` + "\n\n"
	go io.WriteString(pw, first)
	buf := make([]byte, 4096)
	n, err := s.Read(buf)
	if want := strings.Replace(first, "[ИИ", "", 1); err != nil || !strings.HasPrefix(want, string(buf[:n])) || n < len(want)-1 {
		t.Errorf("%v: %q, want %q at once", err, buf[:n], want)
	}
	pr.Close()
}

// Поток оборвался — то, что ждало продолжения, клиент получает как есть, а ошибку — как
// пришла.
func TestLabelStreamCutShort(t *testing.T) {
	b := answerBook(t, true)
	chunk := func(s string) string {
		return `data: {"id":"c1","choices":[{"index":0,"delta":{"content":"` + s + `"},"finish_reason":null}]}` + "\n\n"
	}
	broken := errors.New("broken")
	for _, c := range []struct {
		name, raw, want string
		err             error
	}{
		{"no [DONE]", chunk("тел. [ТЕЛЕФОН-1") + chunk("."), "тел. [8 701 123 45 67.", nil},
		{"at a label", chunk("ИИН [ИИ"), "ИИН [ИИ", nil},
		{"with an error", chunk("ИИН ИИН-1"), "ИИН " + testIIN, broken},
	} {
		var src io.Reader = strings.NewReader(c.raw)
		if c.err != nil {
			src = io.MultiReader(src, iotest.ErrReader(c.err))
		}
		out, err := streamBack(t, b, src)
		if !errors.Is(err, c.err) || sseDeltas(t, out)["0/content"] != c.want {
			t.Errorf("%s: %v %q, want %q", c.name, err, out, c.want)
		}
	}
	args := `data: {"id":"c1","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"name":"q","arguments":"{\"iin\":\"[ИИН-1]\"}"}}]}}]}` + "\n\n"
	out, err := streamBack(t, b, strings.NewReader(args+"data: [DONE]\n\n"))
	if got := sseDeltas(t, out); err != nil || got["0/call 0"] != `{"iin":"`+testIIN+`"}` || got["0/call 0 name"] != "q" {
		t.Errorf("a call without a reason to stop: %v %v", err, got)
	}
}

// Вызов без номера приходит целиком, и ждать нечего; строка длиннее maxNoteLine — дальше
// поток как есть; объект с двумя choices не роняет шлюз.
func TestLabelStreamOddities(t *testing.T) {
	b := answerBook(t, true)
	raw := chunks(`{"id":"c1","choices":[{"delta":{"tool_calls":[{"id":"a","function":{"name":"q","arguments":"{\"iin\":\"[ИИН-1]\"}"}}]},"finish_reason":"stop"}]}`)
	if out, err := streamBack(t, b, strings.NewReader(raw)); err != nil || sseDeltas(t, out)["0/call <nil>"] != `{"iin":"`+testIIN+`"}` {
		t.Errorf("a call without a number: %v %s", err, out)
	}
	long := `data: {"id":"c1","choices":[{"index":0,"delta":{"content":"` + strings.Repeat("я", maxNoteLine) + `"}}]}` + "\n\n"
	head := `data: {"id":"c1","choices":[{"index":0,"delta":{"content":"К"}}]}` + "\n\n"
	out, err := streamBack(t, b, strings.NewReader(head+long+head))
	if want := strings.Replace(head, `"К"`, `""`, 1) + `data: {"id":"c1","choices":[{"delta":{"content":"К"},"finish_reason":null,"index":0}]}` + "\n\n" + long + head; err != nil || out != want {
		t.Errorf("after a long line: %v %.300q", err, out)
	}
	twice := `data: {"id":"c1","choices":[{"delta":{"content":"a"}},{"delta":{"content":"b","tool_calls":[{"function":{"arguments":"{}"}}]}}],"choices":[{"delta":{"content":"[ИИН-1]"}}]}` + "\n\n"
	if out, err := streamBack(t, b, strings.NewReader(twice)); err != nil || !strings.Contains(out, testIIN) {
		t.Errorf("two choices in one object: %v %s", err, out)
	}
	// Последний кусок текста — вместе с причиной остановки: метка в его конце — на своём месте.
	last := chunks(`{"id":"c1","choices":[{"index":0,"delta":{"content":"Это ИИН-1"},"finish_reason":"stop"}]}`)
	if out, err := streamBack(t, b, strings.NewReader(last)); err != nil || sseDeltas(t, out)["0/content"] != "Это "+testIIN {
		t.Errorf("a label at the end of the last piece: %v %s", err, out)
	}
	// Один вариант ответа кончился, а метка другого ещё идёт.
	two := chunks(`{"id":"c1","choices":[{"index":1,"delta":{"content":"[ИИ"}}]}`, `{"id":"c1","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
		`{"id":"c1","choices":[{"index":1,"delta":{"content":"Н-1]"}}]}`, `{"id":"c1","choices":[{"index":1,"delta":{},"finish_reason":"stop"}]}`)
	if out, err := streamBack(t, b, strings.NewReader(two)); err != nil || sseDeltas(t, out)["1/content"] != testIIN {
		t.Errorf("two answers at once: %v %s", err, out)
	}
	// Конец строки — какой прислала модель, и у изменённого куска.
	crlf := `data: {"id":"c1","choices":[{"index":0,"delta":{"content":"[ИИН-1]"}}]}` + "\r\n\r\n"
	if out, err := streamBack(t, b, strings.NewReader(crlf)); err != nil || out != strings.Replace(crlf, "[ИИН-1]", testIIN, 1) {
		t.Errorf("a stream with CRLF: %v %q", err, out)
	}
}

// Ответ целиком: значения — в каждой строке, остальное — как у модели. Не JSON, не тот
// вид и сжатое — как есть.
func TestLabelsInAWholeAnswer(t *testing.T) {
	b := answerBook(t, true)
	back := func(ct, enc, body string, stream bool) (string, bool) {
		resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {ct}}, Body: io.NopCloser(strings.NewReader(body))}
		if enc != "" {
			resp.Header.Set("Content-Encoding", enc)
		}
		rc := unlabelled(resp, &exchange{labels: b, stream: stream})
		if rc == nil {
			return body, false
		}
		out, err := io.ReadAll(rc)
		if err != nil || rc.Close() != nil {
			t.Fatal(err)
		}
		return string(out), true
	}
	const raw = `{"id": "c1", "created": 1.0, "choices":[{"index":0,"message":{"role":"assistant","content":"<b>[ИИН-1]</b> & [ИМЯ-1]","tool_calls":[{"id":"a","type":"function","function":{"name":"q","arguments":"{\"iin\":\"[ИИН-1]\"}"}}]},"finish_reason":"stop"}]}`
	want := strings.NewReplacer(`<b>[ИИН-1]</b> & [ИМЯ-1]`, `<b>`+testIIN+`</b> & ТОО \"Ромашка\" Плюс`, `[ИИН-1]\"}`, testIIN+`\"}`).Replace(raw)
	if got, ok := back("application/json; charset=utf-8", "", raw, false); !ok || got != want {
		t.Errorf("%s\nwant\n%s", got, want)
	}
	if got, ok := back("application/json", "", `{"error":{"message":"bad [ИИН-1]"}}`, true); !ok || !strings.Contains(got, testIIN) {
		t.Errorf("an error of the model API: %s", got)
	}
	// Аргументы, которые модель не достроила до JSON: значение встаёт с экранированием.
	broken := `{"choices":[{"index":0,"message":{"tool_calls":[{"function":{"name":"q","arguments":"{\"iin\":[ИИН-1],\"name\":\"[ИМЯ-1]\"}"}}]}}]}`
	if got, _ := back("application/json", "", broken, false); !strings.Contains(got, `"arguments":"{\"iin\":`+testIIN+`,\"name\":\"ТОО \\\"Ромашка\\\" Плюс\"}"`) {
		t.Errorf("unfinished arguments: %s", got)
	}
	for _, c := range []struct {
		ct, enc, body string
		stream, read  bool
	}{
		{"application/json", "gzip", raw, false, false},
		{"text/plain", "", raw, false, false},
		{"application/json", "", "не JSON [ИИН-1]", false, true},
		{"application/json", "", `{"a":"` + strings.Repeat("я", maxLabelJSON/2) + `[ИИН-1]"}`, false, true},
		{"", "", raw, false, false},
	} {
		if got, ok := back(c.ct, c.enc, c.body, c.stream); got != c.body || ok != c.read {
			t.Errorf("%s %s %.40s: changed (%v)", c.ct, c.enc, c.body, ok)
		}
	}
	if got, ok := back("", "", chunks(`{"id":"c1","choices":[{"index":0,"delta":{"content":"[ИИН-1]"}}]}`), true); !ok || !strings.Contains(got, testIIN) {
		t.Errorf("a stream without a Content-Type: %s", got)
	}
	if rc := unlabelled(&http.Response{Header: http.Header{"Content-Type": {"application/json"}}}, &exchange{}); rc != nil {
		t.Error("an answer to a request without labels is read")
	}
	cut := &labelJSON{rc: io.NopCloser(io.MultiReader(strings.NewReader(`{"a":"[ИИН-1]`), iotest.ErrReader(io.ErrUnexpectedEOF))), book: b}
	if out, err := io.ReadAll(cut); string(out) != `{"a":"[ИИН-1]` || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("an answer cut short: %v %s", err, out)
	}
}
