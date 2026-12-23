package mcphttp

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func num(s string) json.Number { return json.Number(s) }

// Одно ли это значение — по типу поля: CRM хранит и отдаёт его по-своему, и
// сверка по буквам назвала бы удавшееся изменение неудачным, а неудавшееся —
// удачным.
func TestSame(t *testing.T) {
	for _, tc := range []struct {
		kind string
		a, b any
		same bool
	}{
		{typeNumber, num("1000000"), "1000000.00", true},
		{typeNumber, num("1000000"), num("1.0E6"), true},
		{typeNumber, num("0.1"), " 0.10 ", true},
		{typeNumber, num("0"), "0.00", true},
		{typeNumber, num("-0"), num("0"), true},
		{typeNumber, num("9007199254740993"), num("9007199254740992"), false},
		{typeNumber, num("1"), "1e999999999", false},
		{typeNumber, num("1"), "1/1", false},
		{typeNumber, num("1"), "0x1", false},
		{typeNumber, num("0"), nil, false},
		{typeNumber, num("0"), "", false},
		{typeNumber, num("1"), true, false},
		{typeInteger, num("142"), num("142.0"), true},
		{typeInteger, num("142"), "142", true},
		{typeInteger, num("142"), "143", false},
		{typeBoolean, true, "Y", true},
		{typeBoolean, true, num("1"), true},
		{typeBoolean, false, "N", true},
		{typeBoolean, false, "false", true},
		{typeBoolean, true, "N", false},
		{typeBoolean, false, nil, false},
		{typeDate, "2026-12-25", "2026-12-25T03:00:00+05:00", true},
		{typeDate, "2026-12-25", "2026-12-25 00:00:00.000", true},
		{typeDate, "2026-12-25", "2026-12-26", false},
		{typeDate, "2026-12-25", "25.12.2026", false},
		{typeDate, "2026-12-25", nil, false},
		{typeString, "WON", "WON", true},
		{typeString, "WON", "won", false},
		{typeString, "WON", "WON ", false},
		{typeString, "", nil, true},
		{typeString, "5", num("5"), true},
		{typeString, "null", nil, false},
		{typeString, "a", []any{"a"}, false},
		{typeString, `["a"]`, []any{"a"}, false},
	} {
		q := &param{kind: tc.kind}
		if q.same(tc.a, tc.b) != tc.same || q.same(tc.b, tc.a) != tc.same {
			t.Errorf("%s: %#v and %#v are the same: %v", tc.kind, tc.a, tc.b, !tc.same)
		}
	}
}

// Что сервер берёт у агента: нужный тип, обычная запись, названные значения.
func TestCheck(t *testing.T) {
	for _, tc := range []struct {
		q    string // параметр, как в файле
		v    any
		want string // "" — годится
	}{
		{`"string"`, "Ромашка\n№ 5", ""},
		{`"string"`, "a\x00b", "control characters"},
		{`"string"`, "a\x1b[31m", "control characters"},
		{`"string"`, num("5"), "a string is expected, in quotes, not 5"},
		{`"string"`, strings.Repeat("x", maxText+1), "at most 65536 are taken"},
		{`"integer"`, num("410"), ""},
		{`"integer"`, num("-5"), ""},
		{`"integer"`, num("4.0"), "an integer is expected"},
		{`"integer"`, num("1e3"), "an integer is expected"},
		{`"integer"`, num(strings.Repeat("9", 40)), "an integer is expected"},
		{`"integer"`, "410", `not "410"`},
		{`"number"`, num("0.10"), ""},
		{`"number"`, num("1E400"), "a number is expected"},
		{`"number"`, true, "a number is expected"},
		{`"boolean"`, false, ""},
		{`"boolean"`, "Y", `true or false is expected, not "Y"`},
		{`"date"`, "2026-02-28", ""},
		{`"date"`, "2026-02-30", "a date is expected as YYYY-MM-DD"},
		{`"date"`, "28.02.2026", "a date is expected as YYYY-MM-DD"},
		{`"date"`, nil, "a date is expected, in quotes, not null"},
		{`{"type":"date","null":true}`, nil, ""},
		{`{"type":"date","null":true}`, "", `a date is expected as YYYY-MM-DD, not ""`},
		{`{"type":"string","null":true,"pattern":"SUP-[0-9]+","enum":["SUP-1"]}`, nil, ""},
		{`{"type":"number","null":true}`, nil, ""},
		{`{"type":"string","enum":["NEW","WON"]}`, "WON", ""},
		{`{"type":"string","enum":["NEW","WON"]}`, "LOSE", `"LOSE" is not one of ["NEW","WON"]`},
		{`{"type":"integer","enum":[142,143]}`, num("143"), ""},
		{`{"type":"integer","enum":[142,143]}`, num("144"), "144 is not one of [142,143]"},
		{`{"type":"string","pattern":"SUP-[0-9]+"}`, "SUP-15", ""},
		{`{"type":"string","pattern":"SUP-[0-9]+"}`, "HR-15", "does not have the form this server takes"},
		{`{"type":"string","pattern":"SUP-[0-9]+|A"}`, "xSUP-15", "does not have the form"},
		{`{"type":"string","pattern":"SUP-[0-9]+"}`, "SUP-15\nHR-1", "does not have the form"},
	} {
		var errs []error
		q := newParam(problems{errs: &errs}, json.RawMessage(tc.q), true)
		if len(errs) > 0 {
			t.Fatalf("%s: %v", tc.q, errs)
		}
		err := q.check(tc.v)
		if (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s takes %.80v: %v; want %q", tc.q, tc.v, err, tc.want)
		}
	}
}

// Значение агента в адресе — одна его часть: ни другая запись, ни другое
// действие над ней, ни путь наверх из неё не выходят.
func TestFillPath(t *testing.T) {
	d := parse(t, `{"name":"x","tools":{"get":{"kind":"read","args":{"a":"string","b":"string"},"request":{"method":"GET","path":"v1/{a}{b}/items"},"show":["x"]}}}`)
	tool := d.tools["get"]
	for a, want := range map[string]string{
		"SUP-15": "v1/SUP-15/items", "Заказ": "v1/%D0%97%D0%B0%D0%BA%D0%B0%D0%B7/items", "a@b.kz": "v1/a@b.kz/items", "...": "v1/.../items",
		"": "", ".": "", "..": "", "a/b": "", "a%2Fb": "", "a?x=1": "", "a#x": "", "1,2,3": "", "1;admin=1": "", "7:delete": "", `a\b`: "", "a b": "", "a\nb": "", strings.Repeat("x", 201): "",
	} {
		// Две части рядом: точка с точкой дали бы «..».
		for _, in := range []input{{args: map[string]any{"a": a, "b": "x"}}, {args: map[string]any{"a": "x", "b": a}}} {
			got, err := tool.fillPath(in)
			if ok := want != "" || a == "." || a == ".."; (err == nil) != ok {
				t.Errorf("%q: %q, %v", a, got, err)
			}
		}
	}
	if got, err := tool.fillPath(input{args: map[string]any{"a": ".", "b": "."}}); err == nil {
		t.Errorf("two dots from two values: %q", got)
	}
}

// Тело по образцу: значения — со своим типом, непосланное — не посылается, а
// образец остаётся образцом для следующего вызова.
func TestFill(t *testing.T) {
	d := parse(t, `{"name":"x","tools":{
	 "get":{"kind":"read","args":{"id":"integer"},"request":{"method":"GET","path":"v1/{id}"},"show":["price","name","state","tags","due"]},
	 "set":{"kind":"update","read":"get","ok":{"status":204},"args":{"id":"integer","note":{"type":"string","optional":true},"why":{"type":"string","optional":"part"},"fields":{"price":{"type":"number","as":"string"},"name":"string","state":{"type":"string","expect":true,"enum":["Done"]},"due":"date"}},
	  "request":{"method":"POST","path":"v1/set","query":{"n":"{note}","about":"item {id}"},
	   "body":{"n":12345678901234567890,"kind":"order","deep":{"meta":{"name":"{fields.name}"}},"list":[{"id":"{id}","price":"{fields.price}"},{"due":"{fields.due}"}],"all":"{fields}","text":"order {id} of {fields.due}",
	    "options":{"notify_client":false,"comment":"{note}"},"journal":{"by":"agent","comment":"{why}"},"tags":["{note}"],"empty":{}}}}}}`)
	tool := d.tools["set"]
	body := func(in input) string {
		return jsonText(tool.fill(tool.request.body, in))
	}
	full := input{args: map[string]any{"id": num("7"), "note": "спасибо", "why": "просьба"}, fields: map[string]any{"price": num("1300.50"), "name": "А & Б", "state": "Done", "due": "2026-12-25"}}
	if got, want := body(full), `{"all":{"due":"2026-12-25","name":"А & Б","price":"1300.50"},"deep":{"meta":{"name":"А & Б"}},"empty":{},"journal":{"by":"agent","comment":"просьба"},"kind":"order","list":[{"id":7,"price":"1300.50"},{"due":"2026-12-25"}],"n":12345678901234567890,"options":{"comment":"спасибо","notify_client":false},"tags":["спасибо"],"text":"order 7 of 2026-12-25"}`; got != want {
		t.Errorf("the whole body\n%s\nwant\n%s", got, want)
	}
	only := input{args: map[string]any{"id": num("7")}, fields: map[string]any{"price": num("5")}}
	// Необязательный аргумент не дан: постоянное рядом с ним остаётся, а с
	// "optional": "part" уходит весь объект.
	want := `{"all":{"price":"5"},"empty":{},"kind":"order","list":[{"id":7,"price":"5"}],"n":12345678901234567890,"options":{"notify_client":false}}`
	for range 2 {
		if got := body(only); got != want {
			t.Errorf("the body with one field\n%s\nwant\n%s", got, want)
		}
	}
	if got := body(full); !strings.Contains(got, "А & Б") {
		t.Errorf("the pattern of the body is spoilt by the calls before: %s", got)
	}
	for text, want := range map[string]string{"{note}": "", "about {note} of {id}": "", "item {id}": "item 7", "no holes": "no holes"} {
		if got, ok := tool.fillText(text, only); ok != (want != "") || ok && got != want {
			t.Errorf("%s: %s; want %s", text, got, want)
		}
	}
}

// Место в ответе (RFC 6901): пустое по пути — пусто, а не «нет такого места».
func TestAt(t *testing.T) {
	var v any
	dec := json.NewDecoder(strings.NewReader(`{"a":{"b":[{"c":1},null]},"x/y":{"m~n":2},"who":null,"s":"text","":3}`))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	for ptr, want := range map[string]string{
		"/a/b/0/c": "1 true", "/x~1y/m~0n": "2 true", "/who": "<nil> true", "/who/id": "<nil> true", "/a/b/1/c": "<nil> true", "/": "3 true", "/s": "text true",
		"/a/b/2": "<nil> false", "/a/b/-1": "<nil> false", "/a/b/00": "<nil> false", "/a/b/x": "<nil> false", "/z": "<nil> false", "/s/x": "<nil> false", "/a/c": "<nil> false",
	} {
		got, ok := at(v, ptr)
		if fmt.Sprint(got, " ", ok) != want {
			t.Errorf("%s: %v %v; want %s", ptr, got, ok, want)
		}
	}
	if got, ok := at(v, ""); !ok || got == nil {
		t.Error("the whole answer is not found")
	}
}
