package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// Change — что меняет действие агента в системе с HTTP API (internal/mcphttp,
// DECISIONS, п. 130): одна запись, прежние и новые значения её полей. Поле
// change тела квитанции: пишет его сервер MCP, читают служба одобрений
// (человек решает по «было → станет») и страница руководителя.
type Change struct {
	// System — имя системы из файла описания; Description — SHA-256 этого
	// файла: какой запрос стоял за инструментом, говорит он.
	System      string `json:"system"`
	Description string `json:"description,omitempty"`
	// Record — чем названа запись: аргументы вызова, кроме новых значений.
	Record map[string]any `json:"record,omitempty"`
	// Before — что система показала перед изменением; After — что просил
	// агент. Ключи — имена полей из файла описания.
	Before map[string]any `json:"before,omitempty"`
	After  map[string]any `json:"after,omitempty"`
}

// ParseChange — изменение из тела квитанции; числа — как записаны.
func ParseChange(raw json.RawMessage) (*Change, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var c *Change
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("the change of the action: %w", err)
	}
	if c == nil {
		return nil, errors.New("the change of the action is empty")
	}
	return c, nil
}

// ChangedField — одно поле изменения: значения текстом, как записаны; nil —
// пусто (null).
type ChangedField struct {
	Name   string  `json:"name"`
	Before *string `json:"before"`
	After  *string `json:"after"`
}

// Fields — поля изменения по именам.
func (c *Change) Fields() []ChangedField {
	names := slices.Sorted(maps.Keys(c.After))
	for n := range c.Before {
		if _, ok := c.After[n]; !ok {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	out := make([]ChangedField, 0, len(names))
	for _, n := range names {
		out = append(out, ChangedField{Name: n, Before: valueText(c.Before[n]), After: valueText(c.After[n])})
	}
	return out
}

// RecordText — чем названа запись, одной строкой: «id 410». Значение, в котором
// есть пробел или запятая, — в кавычках: словами «спасибо, id 501» агент иначе
// назвал бы человеку другую запись.
func (c *Change) RecordText() string {
	var parts []string
	for _, n := range slices.Sorted(maps.Keys(c.Record)) {
		s := shown(valueText(c.Record[n]))
		if strings.ContainsFunc(s, func(r rune) bool { return r == ',' || r == '"' || unicode.IsSpace(r) || !unicode.IsPrint(r) }) {
			s = strconv.Quote(s)
		}
		parts = append(parts, n+" "+s)
	}
	return strings.Join(parts, ", ")
}

// Text — изменение одной строкой: «id 410: OPPORTUNITY 1000.00 → 2500;
// STAGE_ID NEW → WON».
func (c *Change) Text() string {
	var parts []string
	for _, f := range c.Fields() {
		parts = append(parts, f.Name+" "+shown(f.Before)+" → "+shown(f.After))
	}
	rec, what := c.RecordText(), strings.Join(parts, "; ")
	switch {
	case what == "":
		return rec
	case rec == "":
		return what
	}
	return rec + ": " + what
}

func shown(s *string) string {
	if s == nil || *s == "" {
		return "—"
	}
	return *s
}

// valueText — значение текстом: строка — сама, число — как записано, прочее
// — JSON; nil — пусто.
func valueText(v any) *string {
	var s string
	switch x := v.(type) {
	case nil:
		return nil
	case string:
		s = x
	case json.Number:
		s = x.String()
	default:
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(x) // значения — из JSON: ошибки не бывает
		s = strings.TrimSuffix(b.String(), "\n")
	}
	return &s
}
