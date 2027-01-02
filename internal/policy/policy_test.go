package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// example — пример из описания пакета, с правилом другой службы между
// правилами шлюза.
const example = `{
  "groups": [
    {"name": "pilots", "people": ["nikolay", "petrova"]},
    {"name": "sales", "departments": ["Продажи"]}
  ],
  "rules": [
    {"service": "llm", "who": "pilots", "route": "/cloud", "limit": "50/day", "private": "local"},
    {"service": "pg-shop", "who": "sales", "tables": ["orders"], "mode": "read"},
    {"service": "llm", "who": "sales", "route": "/cloud", "limit": "10/day", "private": "local"},
    {"service": "llm", "who": "*", "route": "/local"}
  ]
}`

// ⭐ Решает первое подошедшее правило своей службы; номер правила — место в
// файле среди правил всех служб; не подошло ни одно — нельзя. Группа по
// отделу не берёт человека без отдела.
func TestDecide(t *testing.T) {
	r, err := Parse([]byte(example), "llm", LLM)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, dept, route string
		want              Decision
	}{
		{"nikolay", "Разработка", "/cloud", Decision{Rule: 1, PerDay: 50, Private: true}},
		{"petrova", "Продажи", "/cloud", Decision{Rule: 1, PerDay: 50, Private: true}}, // первое подошедшее
		{"tkp", "Продажи", "/cloud", Decision{Rule: 3, PerDay: 10, Private: true}},
		{"tkp", "Продажи", "/local", Decision{Rule: 4}},
		{"ivanov", "", "/cloud", Decision{}},
		{"ivanov", "", "/local", Decision{Rule: 4}},
		{"ivanov", "", "/anthropic", Decision{}},
		{"Nikolay", "", "/cloud", Decision{}}, // имя — как в списке, с регистром
	} {
		if got := r.Decide(Person{Name: c.name, Department: c.dept}, c.route); got != c.want {
			t.Errorf("%s (%q) %s: %+v; want %+v", c.name, c.dept, c.route, got, c.want)
		}
	}
	if r.Others() != 1 || len(r.Own()) != 3 || r.Own()[2].N != 4 || r.Service() != "llm" {
		t.Errorf("others %d, own %+v", r.Others(), r.Own())
	}
	sum := sha256.Sum256([]byte(example))
	if r.Version() != hex.EncodeToString(sum[:]) || r.Short() != r.Version()[:12] {
		t.Errorf("version %s", r.Version())
	}
	// Правило «*» на любом маршруте.
	every, err := Parse([]byte(`{"rules": [{"service": "llm", "who": "*", "route": "*", "limit": "3/day"}]}`), "llm", LLM)
	if err != nil {
		t.Fatal(err)
	}
	if got := every.Decide(Person{Name: "x"}, "/whatever"); got != (Decision{Rule: 1, PerDay: 3}) {
		t.Errorf("*: %+v", got)
	}
	// Предел токенов (п. 173) — рядом с пределом запросов или без него, от тысячи.
	for limits, want := range map[string]Decision{
		`"limit": "50/day", "tokens": "300000/day"`: {Rule: 1, PerDay: 50, TokensPerDay: 300000},
		`"tokens": "1000/day"`:                      {Rule: 1, TokensPerDay: 1000},
		`"tokens": "10000000000/day"`:               {Rule: 1, TokensPerDay: 10_000_000_000},
	} {
		r, err := Parse([]byte(`{"rules": [{"service": "llm", "who": "*", "route": "*", `+limits+`}]}`), "llm", LLM)
		if err != nil {
			t.Errorf("%s: %v", limits, err)
		} else if got := r.Decide(Person{Name: "x"}, "/whatever"); got != want {
			t.Errorf("%s: %+v; want %+v", limits, got, want)
		}
	}
}

// ⭐ Группы доверенной службы (п. 107): человек в группе правил, если служба
// назвала его хоть одной из её service_groups; название — целиком и с
// регистром; без групп — только «*». Отдел и имя по-прежнему работают рядом.
func TestDecideByServiceGroups(t *testing.T) {
	r, err := Parse([]byte(`{
	  "groups": [
	    {"name": "staff", "service_groups": ["Сотрудники", "Склад"]},
	    {"name": "sales", "departments": ["Продажи"], "service_groups": ["Продажи опт"]}
	  ],
	  "rules": [
	    {"service": "llm", "who": "staff", "route": "/cloud", "limit": "50/day", "private": "local"},
	    {"service": "llm", "who": "sales", "route": "/cloud", "limit": "10/day"},
	    {"service": "llm", "who": "*", "route": "/local"}
	  ]}`), "llm", LLM)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		p     Person
		route string
		want  Decision
	}{
		{Person{Name: "friend", Groups: []string{"Склад"}}, "/cloud", Decision{Rule: 1, PerDay: 50, Private: true}},
		{Person{Name: "friend", Groups: []string{"Кухня", "Сотрудники"}}, "/cloud", Decision{Rule: 1, PerDay: 50, Private: true}}, // любая из групп
		{Person{Name: "opt", Groups: []string{"Продажи опт"}}, "/cloud", Decision{Rule: 2, PerDay: 10}},
		{Person{Name: "tkp", Department: "Продажи"}, "/cloud", Decision{Rule: 2, PerDay: 10}}, // отдел — как раньше
		{Person{Name: "tkp", Department: "Продажи", Groups: []string{"Склад"}}, "/cloud", Decision{Rule: 1, PerDay: 50, Private: true}},
		{Person{Name: "guest"}, "/cloud", Decision{}}, // безгруппный — только «*»
		{Person{Name: "guest"}, "/local", Decision{Rule: 3}},
		{Person{Name: "guest", Groups: []string{"сотрудники"}}, "/cloud", Decision{}},  // регистр — часть названия
		{Person{Name: "guest", Groups: []string{"Сотрудники "}}, "/cloud", Decision{}}, // и пробел
		{Person{Name: "guest", Groups: []string{"Продажи"}}, "/cloud", Decision{}},     // группа службы — не отдел
		{Person{Name: "guest", Department: "Склад"}, "/cloud", Decision{}},             // и отдел — не группа службы
	} {
		if got := r.Decide(c.p, c.route); got != c.want {
			t.Errorf("%+v %s: %+v; want %+v", c.p, c.route, got, c.want)
		}
	}
	if !r.In("staff", Person{Groups: []string{"Склад"}}) || r.In("staff", Person{Name: "Склад"}) || !r.In(All, Person{}) {
		t.Error("In")
	}
	if g := r.Groups(); len(g) != 2 || len(g[0].ServiceGroups) != 2 || g[1].ServiceGroups[0] != "Продажи опт" {
		t.Errorf("groups %+v", g)
	}
}

// Ошибки файла: что не так и где. Лишнее слово, повтор ключа, правило без
// службы или с чужой группой — файл не принимается целиком.
func TestParseErrors(t *testing.T) {
	rule := func(s string) string { return `{"rules": [` + s + `]}` }
	for _, c := range []struct{ file, err string }{
		{``, "the file is empty"},
		{`   `, "the file is empty"},
		{`{}`, `no "rules" list`},
		{`{"rules": []}`, "no rules for the service llm"},
		{`{"rules": [], "rule": []}`, `unknown field "rule"`},
		{`{"rules": []} {}`, "text after the rules"},
		{`{"rules": [{"service": "llm", "who": "*", "route": "/local"}]}}`, "text after the rules"},
		{`{"rules": [{"service": "llm", "who": "*", "route": "/local"}]}]` + "\n", "text after the rules"},
		{`[]`, "cannot unmarshal array"},
		{`{"rules": [{"service": "llm", "who": "*", "route": "/a", "who": "x"}]}`, `the key "who" is repeated in one object`},
		{`{"groups": [{"name": "a", "people": ["x"], "people": ["y"]}], "rules": []}`, `the key "people" is repeated`},
		{rule(`{"who": "*", "route": "/a"}`), `rule 1: no "service"`},
		{rule(`{"service": "", "who": "*", "route": "/a"}`), `rule 1: service ""`},
		{rule(`{"service": "llm", "route": "/a"}`), `rule 1: no "who"`},
		{rule(`{"service": "llm", "who": "pilots", "route": "/a"}`), `rule 1: who "pilots": no such group`},
		{rule(`{"service": "pg-shop", "who": "pilots"}`), `who "pilots": no such group`}, // и у чужого правила
		{rule(`{"service": "llm", "who": "*", "route": "/a", "mode": "read"}`), `unknown field "mode"`},
		{rule(`{"service": "llm", "who": "*"}`), `route ""`},
		{rule(`{"service": "llm", "who": "*", "route": "cloud"}`), `route "cloud"`},
		{rule(`{"service": "llm", "who": "*", "route": "/Cloud"}`), `route "/Cloud"`},
		{rule(`{"service": "llm", "who": "*", "route": "/a/b"}`), `route "/a/b"`},
		{rule(`{"service": "llm", "who": "*", "route": "/."}`), `route "/."`},
		{rule(`{"service": "llm", "who": "*", "route": "/.."}`), `route "/.."`},
		{rule(`{"service": "llm", "who": "*", "route": "/` + strings.Repeat("a", 65) + `"}`), `route "/aaa`},
		{rule(`{"service": "llm", "who": "*", "route": "/a", "limit": "50"}`), `limit "50"`},
		{rule(`{"service": "llm", "who": "*", "route": "/a", "limit": "0/day"}`), `limit "0/day"`},
		{rule(`{"service": "llm", "who": "*", "route": "/a", "limit": "-1/day"}`), `limit "-1/day"`},
		{rule(`{"service": "llm", "who": "*", "route": "/a", "limit": "+5/day"}`), `limit "+5/day"`},
		{rule(`{"service": "llm", "who": "*", "route": "/a", "limit": "050/day"}`), `limit "050/day"`},
		{rule(`{"service": "llm", "who": "*", "route": "/a", "limit": "50/week"}`), `limit "50/week"`},
		{rule(`{"service": "llm", "who": "*", "route": "/a", "limit": "1000001/day"}`), `limit "1000001/day"`},
		{rule(`{"service": "llm", "who": "*", "route": "/a", "tokens": "999/day"}`), `rule 1: tokens "999/day": tokens a day, from 1000 to 10000000000: "200000/day"`},
		{rule(`{"service": "llm", "who": "*", "route": "/a", "tokens": "10000000001/day"}`), `tokens "10000000001/day"`},
		{rule(`{"service": "llm", "who": "*", "route": "/a", "tokens": "300000"}`), `tokens "300000"`},
		{rule(`{"service": "llm", "who": "*", "route": "/a", "tokens": "300 000/day"}`), `tokens "300 000/day"`},
		{rule(`{"service": "llm", "who": "*", "route": "/a", "private": "refuse"}`), `private "refuse": "local" (what is found goes to the local model) or "labels"`},
		{rule(`{"service": "llm", "who": "*", "route": "/a", "limit": 50}`), "cannot unmarshal number"},
		{`{"groups": [{"name": "*", "people": ["x"]}], "rules": []}`, `groups[0]: name "*"`},
		{`{"groups": [{"name": "a b", "people": ["x"]}], "rules": []}`, `groups[0]: name "a b"`},
		{`{"groups": [{"name": "a"}], "rules": []}`, "the group a has nobody"},
		{`{"groups": [{"name": "a", "people": ["x"]}, {"name": "a", "people": ["y"]}], "rules": []}`, "groups[1]: the group a is named twice"},
		{`{"groups": [{"name": "a", "people": ["x", "x"]}], "rules": []}`, "group a: x is named twice"},
		{`{"groups": [{"name": "a", "people": ["x y"]}], "rules": []}`, `group a: person "x y"`},
		{`{"groups": [{"name": "a", "departments": [""]}], "rules": []}`, `group a: department ""`},
		{`{"groups": [{"name": "a", "departments": ["Продажи", "Продажи"]}], "rules": []}`, "the department Продажи is named twice"},
		{`{"groups": [{"name": "a", "people": ["x"], "email": "x@y"}], "rules": []}`, `unknown field "email"`},
		{`{"groups": [{"name": "a", "service_groups": ["Продажи, опт"]}], "rules": []}`, `group a: group of the service "Продажи, опт"`},
		{`{"groups": [{"name": "a", "service_groups": ["R%26D"]}], "rules": []}`, `group of the service "R%26D"`},
		{`{"groups": [{"name": "a", "service_groups": [" Склад"]}], "rules": []}`, `group of the service " Склад"`},
		{`{"groups": [{"name": "a", "service_groups": [""]}], "rules": []}`, `group of the service ""`},
		{`{"groups": [{"name": "a", "service_groups": ["a\tb"]}], "rules": []}`, `group of the service "a\tb"`},
		{`{"groups": [{"name": "a", "service_groups": ["` + strings.Repeat("я", 129) + `"]}], "rules": []}`, `group of the service "яя`},
		{`{"groups": [{"name": "a", "service_groups": ["Склад", "Склад"]}], "rules": []}`, "group a: the group of the service Склад is named twice"},
		{`{"groups": [{"name": "a", "service_groups": []}], "rules": []}`, "the group a has nobody: name people, departments or groups of the service"},
		{"{\"rules\": [{\"service\": \"llm\", \"who\": \"*\", \"route\": \"/a\xff\"}]}", "UTF-8"},
	} {
		_, err := Parse([]byte(c.file), "llm", LLM)
		if err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s\n  err %v\n  want %q", c.file, err, c.err)
		}
	}
	if _, err := Parse([]byte(`{"rules": []}`), "bad name", LLM); err == nil {
		t.Error("a bad service name is taken")
	}
	big := `{"rules": [{"service": "llm", "who": "*", "route": "/a"}], "groups": [` + strings.Repeat(`{"name": "g", "people": ["x"]},`, MaxFile/30) + `]}`
	if _, err := Parse([]byte(big), "llm", LLM); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("a file over MaxFile: %v", err)
	}
}

// Ошибок в файле несколько — названы все, а не первая: правка за один
// заход.
func TestParseNamesEveryError(t *testing.T) {
	_, err := Parse([]byte(`{"groups": [{"name": "a"}], "rules": [
	  {"service": "llm", "who": "*", "route": "cloud"},
	  {"service": "llm", "who": "*", "route": "/a", "limit": "5"}]}`), "llm", LLM)
	if err == nil {
		t.Fatal("no error")
	}
	for _, want := range []string{"groups[0]: the group a has nobody", `rule 1: route "cloud"`, `rule 2: limit "5"`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%v\n  no %q", err, want)
		}
	}
}

// Правила другой службы шлюз не читает: их слова — её дело (в файле может
// быть правило для базы со своими словами), но имя службы и группа
// проверяются. Файл без правил своей службы — ошибка: службой не смог бы
// пользоваться никто.
func TestOtherServices(t *testing.T) {
	file := `{"groups": [{"name": "sales", "departments": ["Продажи"]}], "rules": [
	  {"service": "pg-shop", "who": "sales", "tables": ["orders"], "mode": "read", "anything": {"deep": [1, 2]}},
	  {"service": "view", "who": "*", "sees": "own-department"}]}`
	if _, err := Parse([]byte(file), "llm", LLM); err == nil || !strings.Contains(err.Error(), "no rules for the service llm") {
		t.Fatalf("no own rules: %v", err)
	}
	withOwn := strings.Replace(file, `"rules": [`, `"rules": [{"service": "llm", "who": "sales", "route": "/cloud"},`, 1)
	r, err := Parse([]byte(withOwn), "llm", LLM)
	if err != nil {
		t.Fatal(err)
	}
	if r.Others() != 2 || len(r.Own()) != 1 || r.Own()[0].N != 1 {
		t.Errorf("others %d, own %+v", r.Others(), r.Own())
	}
}

// BOM в начале (Блокнот Windows) не мешает; отпечаток — по байтам файла как
// есть: по нему файл той версии узнаётся sha256sum.
func TestBOM(t *testing.T) {
	raw := "\ufeff" + `{"rules": [{"service": "llm", "who": "*", "route": "/local"}]}`
	r, err := Parse([]byte(raw), "llm", LLM)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(raw))
	if r.Version() != hex.EncodeToString(sum[:]) {
		t.Errorf("version %s", r.Version())
	}
}

// Файл без правил службы, которая его читает, а в остальном годный
// (P-841): ошибка — NoRulesError с другими службами файла и его версией,
// и через Load тоже; с другой ошибкой в файле — не она.
func TestNoRulesErrorNamesOtherServices(t *testing.T) {
	file := `{"rules": [{"service": "pg-shop", "who": "*", "access": "read"}, {"service": "1c-buh", "who": "*", "access": "read"}, {"service": "pg-shop", "who": "*", "access": "read"}]}`
	_, err := Parse([]byte(file), "llm", LLM)
	var none *NoRulesError
	sum := sha256.Sum256([]byte(file))
	if !errors.As(err, &none) || none.Service != "llm" || none.Version != hex.EncodeToString(sum[:]) || strings.Join(none.Others, ",") != "pg-shop,1c-buh" {
		t.Fatalf("%v: %+v", err, none)
	}
	if err.Error() != "no rules for the service llm: nobody could use it (to close it, take llm out of access on the users list)" {
		t.Errorf("the words changed: %v", err)
	}
	path := filepath.Join(t.TempDir(), "rules.json")
	if err := os.WriteFile(path, []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, Options{Service: "llm"}); !errors.As(err, &none) || !strings.HasPrefix(err.Error(), path+": no rules for the service llm") {
		t.Errorf("Load: %v", err)
	}
	withError := strings.Replace(file, `"who": "*", "access": "read"}, {"service": "1c-buh"`, `"who": "nobody", "access": "read"}, {"service": "1c-buh"`, 1)
	if _, err := Parse([]byte(withError), "llm", LLM); err == nil || errors.As(err, &none) {
		t.Errorf("a file with an error is not just a file without rules: %v", err)
	}
	if _, err := Parse([]byte(`{"rules": [{"service": "llm", "who": "*", "route": "*"}]}`), "llm", LLM); errors.As(err, &none) {
		t.Errorf("a file with the rules: %v", err)
	}
}

// Ключи, которые разнятся только регистром, — тот же повтор (P-858):
// encoding/json берёт их за одно поле, последнее значение побеждает, и
// правило «читать для auditors» стало бы «писать всем».
func TestCaseVariantKeysAreRepeated(t *testing.T) {
	for name, file := range map[string]string{
		"who and Who":          `{"groups": [{"name": "auditors", "people": ["kim"]}], "rules": [{"service": "pg-shop", "who": "auditors", "access": "read", "Who": "*"}]}`,
		"access and ACCESS":    `{"rules": [{"service": "pg-shop", "who": "*", "access": "read", "ACCESS": "write", "row_limit": 1, "window_rows": 1, "window": "1h", "actions_per_minute": 1}]}`,
		"rules and Rules":      `{"rules": [{"service": "pg-shop", "who": "*", "access": "read"}], "Rules": [{"service": "pg-shop", "who": "*", "access": "read"}]}`,
		"service and ſervice":  `{"rules": [{"service": "llm", "who": "*", "route": "/local", "ſervice": "pg-shop"}]}`,
		"the same key, folded": `{"rules": [{"service": "pg-shop", "who": "*", "access": "read", "acceſs": "read"}]}`,
	} {
		for _, kind := range []Kind{DB, LLM} {
			service := "pg-shop"
			if kind == LLM {
				service = "llm"
			}
			if _, err := Parse([]byte(file), service, kind); err == nil || !strings.Contains(err.Error(), "differ only in case") {
				t.Errorf("%s (%s): %v", name, kind, err)
			}
		}
	}
	if _, err := Parse([]byte(`{"rules": [{"service": "pg-shop", "who": "*", "access": "read"}, {"service": "pg-shop", "who": "*", "access": "read"}]}`), "pg-shop", DB); err != nil {
		t.Errorf("the same keys in two objects are no repeat: %v", err)
	}
}
