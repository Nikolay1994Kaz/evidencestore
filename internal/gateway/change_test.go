package gateway

import (
	"encoding/json"
	"testing"
)

// Изменение читается из квитанции без потерь: большие и дробные числа — как
// записаны, пустое — пустым, порядок полей — один и тот же.
func TestChange(t *testing.T) {
	c, err := ParseChange(json.RawMessage(`{"system": "crm", "description": "ab", "record": {"id": 9007199254740993, "board": "a\u003cb"},
		"before": {"SUM": "1000.00", "WHO": null, "OPEN": false}, "after": {"SUM": 12345678901234567.10, "WHO": "Иванов", "OPEN": true}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := c.Text(), "board a<b, id 9007199254740993: OPEN false → true; SUM 1000.00 → 12345678901234567.10; WHO — → Иванов"; got != want {
		t.Errorf("the text\n  %s\nwant\n  %s", got, want)
	}
	fields := c.Fields()
	if len(fields) != 3 || fields[2].Name != "WHO" || fields[2].Before != nil || *fields[2].After != "Иванов" || *fields[1].After != "12345678901234567.10" {
		t.Errorf("the fields: %+v", fields)
	}
	// Отказ по правилам: прежнего нет — система не спрошена; у чтения нет и
	// нового.
	for raw, want := range map[string]string{
		`{"system": "crm", "record": {"id": 5}, "after": {"SUM": 7}}`: "id 5: SUM — → 7",
		`{"system": "crm", "record": {"id": 5}}`:                      "id 5",
		`{"system": "crm", "after": {"TAGS": ["a", "<b>"]}}`:          `TAGS — → ["a","<b>"]`,
		`{"system": "crm"}`: "",
		// Очищенное поле видно как пустое, а поле, у которого записано только
		// прежнее значение, не пропадает.
		`{"system": "crm", "record": {"id": 5}, "before": {"A": "x", "B": 1}, "after": {"A": ""}}`: "id 5: A x → —; B 1 → —",
		// Свободный текст рядом с номером — в кавычках: другого номера из него
		// не прочесть.
		`{"system": "crm", "record": {"id": 5, "note": "спасибо, id 501", "way": "https://x/a:b"}}`: `id 5, note "спасибо, id 501", way https://x/a:b`,
		`{"system": "crm", "record": {"a": "x\"y", "b": "x\u200by", "c": "two words", "d": null}}`:  `a "x\"y", b "x\u200by", c "two words", d —`,
	} {
		c, err := ParseChange(json.RawMessage(raw))
		if err != nil || c.Text() != want {
			t.Errorf("%s: %q, %v; want %q", raw, c.Text(), err, want)
		}
	}
	for _, raw := range []string{`null`, `[]`, `"x"`, `{`} {
		if _, err := ParseChange(json.RawMessage(raw)); err == nil {
			t.Errorf("%s is taken for a change", raw)
		}
	}
}
