package llmgate

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"
)

// Раскрытый вид строки: что значит каждая запись и сколько она занимает.
func TestUnescaped(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`a\nb`, "a\nb"},
		{`\t\r\f\v\b`, "\t\r\f\v\b"},
		{`say \"hi\" it\'s a\/b c\\d`, `say "hi" it's a/b c\d`},
		{`\u0422\u041e\u041e`, "ТОО"},
		{`\uD83D\uDE00!`, "😀!"},
		{`\ud83d alone`, "\uFFFD alone"},
		{`\xd0\xa2`, "Т"},
		{`\x41\X41`, `A\X41`},
		{"\x1b[0;32m900101300017\x1b[0m", "900101300017"},
		{`\u001b[1;31mERR\u001b[m \x1b[32mok\e[0m \033[4mu\033[0m`, "ERR ok u"},
		{"\x1b[K\x1b[2J<", "<"},
		{`\e alone, \033 alone`, "\x1b alone, \x1b alone"},
		{`\\n is a backslash and n`, `\n is a backslash and n`},
	} {
		got, sh, ok := unescaped(c.in)
		if !ok || got != c.want {
			t.Errorf("%q: %q %v, want %q", c.in, got, ok, c.want)
		}
		if origStart(sh, 0) > origEnd(sh, len(got)) || origEnd(sh, len(got)) > len(c.in) {
			t.Errorf("%q: the whole of it maps to %d:%d", c.in, origStart(sh, 0), origEnd(sh, len(got)))
		}
	}
	// Не запись — остаётся как есть, и вида нет.
	for _, in := range []string{"plain text", `C:\Users\ivanov`, `\d{12}\s+\w`, `\u12`, `\uZZZZ`, `\x4`, `\xZZ`, `\0`, `\03`, "\\", "tail\\", "\x1b", "\x1b[", "\x1b[12", "\x1bO",
		"\x1b[" + strings.Repeat("1;", 20) + "m"} {
		if got, _, ok := unescaped(in); ok {
			t.Errorf("%q: unescaped to %q", in, got)
		}
	}
}

// Места раскрытого вида переносятся на места исходной строки: у случайной
// строки из кусков — у каждой пары границ кусков.
func TestUnescapedPlaces(t *testing.T) {
	pieces := []struct{ in, out string }{
		{"a", "a"}, {"Жы", "Жы"}, {" ", " "}, {"7", "7"}, {`\n`, "\n"}, {`\t`, "\t"}, {`\"`, `"`}, {`\\`, `\`}, {`\u0416`, "Ж"}, {`\uD83D\uDE00`, "😀"},
		{`\x41`, "A"}, {"\x1b[0m", ""}, {`\u001b[1;32m`, ""}, {`\e[K`, ""}, {`\q`, `\q`}, {`\`, `\`},
	}
	rnd := rand.New(rand.NewSource(7))
	for round := 0; round < 3000; round++ {
		var in, out strings.Builder
		type edge struct{ o, u int }
		var starts, ends []edge // где кусок с непустым видом начинается и кончается
		n := 1 + rnd.Intn(12)
		for i := 0; i < n; i++ {
			p := pieces[rnd.Intn(len(pieces))]
			if p.in == `\` && i != n-1 {
				p = pieces[0] // одинокая черта — только в конце: иначе она склеится со следующим куском
			}
			if p.out != "" {
				starts = append(starts, edge{in.Len(), out.Len()})
			}
			in.WriteString(p.in)
			out.WriteString(p.out)
			if p.out != "" {
				ends = append(ends, edge{in.Len(), out.Len()})
			}
		}
		got, sh, ok := unescaped(in.String())
		if !ok {
			if in.String() != out.String() {
				t.Fatalf("%q: no view, want %q", in.String(), out.String())
			}
			continue
		}
		if got != out.String() {
			t.Fatalf("%q: %q, want %q", in.String(), got, out.String())
		}
		for _, e := range starts {
			if o := origStart(sh, e.u); o != e.o {
				t.Fatalf("%q: what starts at %d of the view starts at %d, want %d", in.String(), e.u, o, e.o)
			}
		}
		for _, e := range ends {
			if o := origEnd(sh, e.u); o != e.o {
				t.Fatalf("%q: what ends at %d of the view ends at %d, want %d", in.String(), e.u, o, e.o)
			}
		}
	}
	// Место внутри раскрытой записи (байт посреди буквы) — вся запись.
	_, sh, _ := unescaped(`a\u0416b`)
	if s, e := origStart(sh, 2), origEnd(sh, 2); s != 1 || e != 7 {
		t.Errorf("the middle of a letter: %d and %d, want 1 and 7", s, e)
	}
}

// ⭐ P-731: текст в тексте. Вывод инструмента, записанный JSON строкой,
// аргументы вызова, repr, дамп, раскраска терминала: значение стоит за
// записью перевода строки или табуляции, склеено с её буквой, и правила его
// не находили — запрос уходил в облако. Русское слово, записанное \uXXXX, не
// находило ничто.
func TestPrivateTextInText(t *testing.T) {
	p := Private{Terms: []string{"Ромашка"}}
	key := "ghp_" + strings.Repeat("Ab3d", 9)
	py := func(s string) string { // как json.dumps по умолчанию
		var b strings.Builder
		for _, r := range s {
			if r < 0x80 {
				b.WriteRune(r)
			} else {
				fmt.Fprintf(&b, `\u%04x`, r)
			}
		}
		return b.String()
	}
	for _, c := range []struct{ name, text, want string }{
		{"IIN after \\n", `{"output":"Иванов\n900101300017"}`, FindIIN},
		{"IIN after \\t", `{"row":"1\t900101300017\tok"}`, FindIIN},
		{"card after \\n", `{"output":"карта:\n4111 1111 1111 1111\n"}`, FindCard},
		{"IBAN after \\r\\n", `{"output":"счёт\r\nKZ86125KZT5004100100\r\n"}`, FindIBAN},
		{"phone after \\n", `{"output":"тел\n87011234567"}`, FindPhone},
		{"env line", `{"content":"A=1\nDB_PASSWORD=Sup3rS3cret99x\n"}`, FindSecret},
		{"yaml line", `{"content":"db:\n  password: Sup3rS3cret99x\n"}`, FindSecret},
		{"token after \\n", `{"output":"token\n` + key + `"}`, FindSecret},
		{"a password in JSON in JSON", `{"output":"{\n  \"password\": \"Sup3rS3cret99x\"\n}"}`, FindSecret},
		{"marker on its own line", `{"text":"Отчёт\nКонфиденциально\nдалее"}`, FindMarker},
		{"marker as \\uXXXX", `{"text": "` + py("Отчёт. Коммерческая тайна.") + `"}`, FindMarker},
		{"term as \\uXXXX", `{"client": "` + py("ТОО Ромашка") + `"}`, FindTerm},
		{"term as \\xHH bytes", `b'\xd0\xa2\xd0\x9e\xd0\x9e \xd0\xa0\xd0\xbe\xd0\xbc\xd0\xb0\xd1\x88\xd0\xba\xd0\xb0'`, FindTerm},
		{"Python repr", `('Иванов', 'адрес\n900101300017')`, FindIIN},
		{"MySQL dump", `INSERT INTO c VALUES (1,'Иванов\n900101300017','x');`, FindIIN},
		{"Go literal", `row := "client\t900101300017\t4111111111111111"`, FindIIN + "," + FindCard},
		{"jq -C", "\x1b[0;32m900101300017\x1b[0m", FindIIN},
		{"grep --color", "iin:\x1b[01;31m\x1b[K900101300017\x1b[m\x1b[K;", FindIIN},
		{"colour written as text", `\u001b[32m900101300017\u001b[0m and \x1b[1m4111111111111111\x1b[0m`, FindIIN + "," + FindCard},
		// То же, записанное дважды и трижды: JSON в JSON в JSON.
		{"twice", `{"a":"{\"output\":\"Иванов\\n900101300017\"}"}`, FindIIN},
		{"three times", `{"a":"{\"b\":\"{\\\"output\\\":\\\"Иванов\\\\n900101300017\\\"}\"}"}`, FindIIN},
		// Найденное и так — одна находка, не две.
		{"found in both views", `{"output":"ИИН 900101300017\nок"}`, FindIIN},
		{"plain and nested", `900101300017 {"o":"x\n4111111111111111"}`, FindIIN + "," + FindCard},
		// Не запись и не число: вида нет или в нём ничего.
		{"a Windows path", `C:\new\table\900101300017x`, ""},
		{"a regular expression", `\b\d{12}\b and \n\t`, ""},
	} {
		if got := findKinds(t, p, c.text); got != c.want {
			t.Errorf("%s: found %q, want %q", c.name, got, c.want)
		}
	}
	// Записанное четыре раза — за пределом (maxUnescape).
	deep := `Иванов\\\\\\\\n900101300017`
	if got := findKinds(t, p, deep); got != "" {
		t.Errorf("written four times: found %q; maxUnescape is %d", got, maxUnescape)
	}
	if got := findKinds(t, p, `Иванов\\\\n900101300017`); got != FindIIN {
		t.Errorf("written three times: found %q", got)
	}

	// В квитанции заменено то же место, что найдено; записи вокруг — как были.
	sc, err := newScanner(p)
	if err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{
		`{"output":"Иванов\n900101300017\nок"}`:                           `{"output":"Иванов\n[iin]\nок"}`,
		`{"c":"a\n4111 1111 1111 1111\tb\nDB_PASSWORD=Sup3rS3cret99x\n"}`: `{"c":"a\n[card]\tb\n[secret]\n"}`,
		`{"client": "` + py("ТОО Ромашка, договор") + `"}`:                `{"client": "` + py("ТОО ") + `[term]` + py(", договор") + `"}`,
		"a \x1b[32m900101300017\x1b[0m b":                                 "a \x1b[32m[iin]\x1b[0m b",
		`{"a":"{\"output\":\"x\\n900101300017\\ny\"}"}`:                   `{"a":"{\"output\":\"x\\n[iin]\\ny\"}"}`,
		`ИИН 900101300017\nок`:                                            `ИИН [iin]\nок`,
	} {
		if got := sc.redact(in); got != want {
			t.Errorf("redact %q:\n got %q\nwant %q", in, got, want)
		}
	}
	// Тело запроса: вывод инструмента — JSON строкой, как его отдаёт сервер MCP.
	rows, _ := json.Marshal(map[string]any{"columns": []string{"note"}, "rows": [][]string{{"Реквизиты клиента:\n900101300017\nKZ86125KZT5004100100\nКонфиденциально"}}})
	body, _ := json.Marshal(map[string]any{"messages": []any{map[string]any{"role": "user", "content": []any{map[string]any{"type": "tool_result", "tool_use_id": "t1", "content": string(rows)}}}}})
	if counts, ok := sc.scanBody(body); !ok || counts[FindIIN] != 1 || counts[FindIBAN] != 1 || counts[FindMarker] != 1 {
		t.Errorf("a tool result that is JSON text: %v %v", counts, ok)
	}
}

// P-732: аргументы вызова инструмента — всегда JSON строкой. Файл, который
// модель просит записать, в них одной строкой с «\n»: ИИН, карта и пароль в
// начале его строк оставались в квитанции как есть — на любом маршруте.
func TestToolArgsWithAFileInTheReceipt(t *testing.T) {
	args := `{"file_path":"clients.txt","content":"Иванов\n900101300017\n4111 1111 1111 1111\nKZ86125KZT5004100100\nDB_PASSWORD=Sup3rS3cret99x\n"}`
	in, _ := json.Marshal(args)
	stream := events(
		`{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"t0","name":"Write","input":{}}}`,
		fmt.Sprintf(`{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":%s}}`, in),
		`{"type":"message_stop"}`)
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Write([]byte(stream))
	})
	b.post(msgPath, `{"model":"claude-test","stream":true,"messages":[{"role":"user","content":"запиши файл"}]}`, map[string]string{"x-es-user": "ivanov"})
	recs := b.chain()
	if len(recs) != 2 || len(recs[1].Response.ToolCalls) != 1 {
		t.Fatalf("%d receipts: %+v", len(recs), recs)
	}
	want := `{"file_path":"clients.txt","content":"Иванов\n[iin]\n[card]\n[iban]\n[secret]\n"}`
	if got := recs[1].Response.ToolCalls[0].Args; got != want {
		t.Errorf("the arguments in the receipt:\n got %s\nwant %s", got, want)
	}
}

// Случайные строки из того, на чём раскрытие и перенос мест могут споткнуться:
// находки — в пределах строки и по границам символов, замена не падает и не
// портит текст, а число, которое стоит отдельно, найдено в любом окружении.
func TestPrivateTextInTextRandom(t *testing.T) {
	sc, err := newScanner(Private{Terms: []string{"Ромашка"}})
	if err != nil {
		t.Fatal(err)
	}
	parts := []string{"900101300017", "4111 1111 1111 1111", "KZ86125KZT5004100100", "Ромашка", "DB_PASSWORD=Sup3rS3cret99x", `\n`, `\t`, `\"`, `\\`, `\`, `Р`, `\uD83D`, `\uDE00`, `\x1b[0m`,
		"\x1b[31m", "\x1b", "[", "m", "\n", " ", "a", "Ж", `"`, "7", "{", ":", `\u00`, `\x`, `\e[`, `\033[1;`}
	rnd := rand.New(rand.NewSource(11))
	for round := 0; round < 20000; round++ {
		var b strings.Builder
		for i, n := 0, 1+rnd.Intn(14); i < n; i++ {
			b.WriteString(parts[rnd.Intn(len(parts))])
		}
		str := b.String()
		at := 0
		for _, x := range sc.spans(str) {
			if x.start < at || x.end <= x.start || x.end > len(str) || !utf8.RuneStart(str[x.start]) || x.end < len(str) && !utf8.RuneStart(str[x.end]) {
				t.Fatalf("%q: a find at %d:%d after %d", str, x.start, x.end, at)
			}
			at = x.end
		}
		if got := sc.redact(str); !utf8.ValidString(got) {
			t.Fatalf("%q: redacted to %q", str, got)
		}
	}
	// ИИН между двумя любыми записями: найден и заменён. Вокруг — пробелы:
	// раскраска убирается без следа, и буква за ней встала бы к числу
	// вплотную, как и видит её читающий.
	around := []string{`\n`, `\t`, `\r\n`, `\"`, "\x1b[0m", `\u001b[32m`, `\x1b[1m`, " ", "\n", `"`, ` `, `\\n`, `\\\\n`}
	for _, l := range around {
		for _, r := range around {
			str := "x " + l + "900101300017" + r + " y"
			if got := sc.redact(str); got != "x "+l+"[iin]"+r+" y" {
				t.Errorf("%q: redacted to %q", str, got)
			}
		}
	}
}
