package strictjson

import (
	"encoding/json"
	"strings"
	"testing"
)

// Файл читается целиком или не читается: повтор ключа, лишнее слово и хвост —
// ошибки со словами, а большое число остаётся как записано.
func TestDecode(t *testing.T) {
	type inner struct {
		Value any `json:"value"`
	}
	type file struct {
		Name string           `json:"name"`
		In   map[string]inner `json:"in"`
	}
	var f file
	if err := Decode([]byte(" {\"name\": \"a\", \"in\": {\"x\": {\"value\": 12345678901234567890.10}}}\n"), &f); err != nil {
		t.Fatal(err)
	}
	if n, ok := f.In["x"].Value.(json.Number); !ok || n.String() != "12345678901234567890.10" {
		t.Errorf("the number is %v; want it as written", f.In["x"].Value)
	}
	for text, want := range map[string]string{
		``:                                    "the file is empty",
		`{"name": "a", "name": "b"}`:          `the key "name" is repeated in one object`,
		`{"in": {"x": {}, "x": {}}}`:          `the key "x" is repeated in one object`,
		`{"in": {"x": {}, "X": {}}}`:          "differ only in case",
		`{"in": {"x": [{"a": 1, "a": 2}]}}`:   `the key "a" is repeated`,
		`{"nam": "a"}`:                        `unknown field "nam"`,
		`{"in": {"x": {"valeu": 1}}}`:         `unknown field "valeu"`,
		`{"name": "a"}}`:                      "text after the end",
		`{"name": "a"} {"name": "b"}`:         "text after the end",
		`{"name": "a"`:                        "cut short",
		`{"name":`:                            "cut short",
		`{"name": "a`:                         "cut short",
		`{"in": {"x": {}}`:                    "cut short",
		`{"in": [1, 2`:                        "cut short",
		" \n":                                 "the file is empty",
		"{\"name\": \"a\"} // a comment here": "text after the end",
	} {
		var f file
		if err := Decode([]byte(text), &f); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v; want %q", text, err, want)
		}
	}
	// Один ключ в двух объектах — не повтор.
	if err := Decode([]byte(`{"in": {"x": {"value": 1}, "y": {"value": 1}}}`), &f); err != nil {
		t.Error(err)
	}
}

// Ключи, которые разнятся только регистром, — тот же повтор (P-858):
// encoding/json берёт их за одно поле, последнее значение побеждает.
func TestFoldKey(t *testing.T) {
	for _, c := range [][2]string{{"who", "WHO"}, {"service", "ſervice"}, {"kelvin", "\u212aelvin"}, {"Ab", "aB"}} {
		if foldKey(c[0]) != foldKey(c[1]) {
			t.Errorf("foldKey(%q) != foldKey(%q)", c[0], c[1])
		}
	}
	if foldKey("who") == foldKey("whom") || foldKey("а") == foldKey("a") {
		t.Error("foldKey takes different keys for one")
	}
}
