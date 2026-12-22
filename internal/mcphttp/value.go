package mcphttp

// ЗНАЧЕНИЯ: что агент может прислать (param), как это уходит в запрос (fill,
// fillPath, fillText) и как сравнивается с тем, что показала запись (canon).
// Сравнение — по типу поля, а не по записи: Битрикс24 отдаёт 1000000 строкой
// "1000000.00", и сверка по буквам назвала бы удавшееся изменение неудачным.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/strictjson"
)

// Типы аргументов и полей.
const (
	typeString  = "string"
	typeInteger = "integer"
	typeNumber  = "number"
	typeBoolean = "boolean"
	typeDate    = "date" // ГГГГ-ММ-ДД; у системы с временем сравнивается день
)

var types = []string{typeString, typeInteger, typeNumber, typeBoolean, typeDate}

// maxText — байт в одном значении агента: значения «до» и «после» идут в
// квитанцию целиком, а она — одна запись хранилища (1 МиБ).
const maxText = 64 << 10

// param — аргумент инструмента или поле записи, которое можно менять.
type param struct {
	kind    string
	about   string
	enum    []any          // только эти значения
	pattern *regexp.Regexp // строка целиком такого вида
	// optional — аргумента может не быть: тогда не уходит и то, что его ждёт.
	optional bool
	// text — число уходит строкой ("as": "string"): Ozon так берёт цены.
	text bool
	// expect — поле не посылается: таким его должна показать запись после
	// изменения. Так описан переход Jira: уходит номер перехода, а меняется
	// статус.
	expect bool
	// absent — пустое поле система в записи не показывает вовсе. Без этого
	// слова поле, которого в записи нет, — ошибка описания: сверить изменение
	// было бы не с чем.
	absent bool
}

// newParam — параметр по файлу: тип словом или {"type": …}. field — поле, а не
// аргумент.
func newParam(p problems, raw json.RawMessage, field bool) *param {
	var f fileParam
	if json.Unmarshal(raw, &f.Type) != nil {
		if err := strictjson.Decode(raw, &f); err != nil {
			p.add(`a type (%s) or an object with it, such as {"type": "string", "enum": ["NEW", "WON"]}: %v`, strings.Join(types, ", "), err)
			return &param{kind: typeString}
		}
	}
	q := &param{kind: f.Type, about: f.About, optional: f.Optional, text: f.As != "", expect: f.Expect, absent: f.Absent}
	if !slices.Contains(types, f.Type) {
		p.add("the type %q is not one of %s", f.Type, strings.Join(types, ", "))
		q.kind = typeString
	}
	checkAbout(p, f.About)
	if f.As != "" && (f.As != typeString || f.Type != typeInteger && f.Type != typeNumber) {
		p.add(`as: only "string", and only for a number: the system takes the number as text`)
	}
	if field && f.Optional {
		p.add("optional: every field is; the model names those it changes")
	}
	if !field && (f.Expect || f.Absent) {
		p.add("expect and absent_when_empty are for fields, not for arguments")
	}
	if f.Pattern != "" {
		re, err := regexp.Compile("^(?:" + f.Pattern + ")$")
		switch {
		case err != nil:
			p.add("pattern: %v", err)
		case f.Type != typeString:
			p.add("pattern: only for a string")
		default:
			q.pattern = re
		}
	}
	for _, v := range f.Enum {
		if err := q.check(v); err != nil {
			p.add("enum: %v", err)
		}
	}
	if f.Enum != nil && len(f.Enum) == 0 {
		p.add("enum: name the values")
	}
	q.enum = f.Enum
	return q
}

// plain — значение не может изменить смысла текста вокруг себя: число, дата,
// да/нет или строка, которую ограничил тот, кто писал описание.
func (q *param) plain() bool {
	return q.kind != typeString || q.pattern != nil || len(q.enum) > 0
}

// numberRE — число, как его берёт сервер: без порядка (1e9), не длиннее, чем
// бывает у денег и номеров.
var numberRE = regexp.MustCompile(`^-?(0|[1-9][0-9]{0,29})(\.[0-9]{1,20})?$`)

// shownNumberRE — число, как его показывает система; порядок и длина — с
// пределом: по "1e999999" посчитать дробь — мегабайты цифр.
var shownNumberRE = regexp.MustCompile(`^[+-]?[0-9]{1,60}(\.[0-9]{0,60})?([eE][+-]?[0-9]{1,3})?$`)

// check — годится ли значение агента: тип, вид, перечень. Ошибка — слова
// модели.
func (q *param) check(v any) error {
	switch q.kind {
	case typeString, typeDate:
		s, ok := v.(string)
		switch {
		case !ok:
			return fmt.Errorf("a %s is expected, in quotes, not %s", q.kind, short(jsonText(v), 60))
		case len(s) > maxText:
			return fmt.Errorf("%d bytes, and at most %d are taken", len(s), maxText)
		case strings.ContainsFunc(s, func(c rune) bool { return c < ' ' && c != '\n' && c != '\r' && c != '\t' || c == 0x7f }):
			return errors.New("there are control characters in it")
		}
		if q.kind == typeDate {
			if _, err := time.Parse(time.DateOnly, s); err != nil {
				return fmt.Errorf("a date is expected as YYYY-MM-DD, not %q", short(s, 60))
			}
		}
	case typeBoolean:
		if _, ok := v.(bool); !ok {
			return fmt.Errorf("true or false is expected, not %s", short(jsonText(v), 60))
		}
	default:
		n, ok := v.(json.Number)
		if !ok || !numberRE.MatchString(n.String()) || q.kind == typeInteger && strings.Contains(n.String(), ".") {
			return fmt.Errorf("%s is expected, written with digits and without quotes, not %s", map[string]string{typeInteger: "an integer", typeNumber: "a number"}[q.kind], short(jsonText(v), 60))
		}
	}
	if q.pattern != nil && !q.pattern.MatchString(v.(string)) {
		return fmt.Errorf("%q does not have the form this server takes (%s)", short(v.(string), 60), q.pattern)
	}
	if len(q.enum) > 0 && !slices.ContainsFunc(q.enum, func(e any) bool { return q.same(e, v) }) {
		return fmt.Errorf("%s is not one of %s", short(jsonText(v), 60), jsonText(q.enum))
	}
	return nil
}

// canon — значение в одном виде: одинаковое у значений, которые для этого типа
// одно и то же. Число — по величине, да/нет — и Y/N, и 1/0, дата — по дню;
// пустая строка и null — одно.
func (q *param) canon(v any) string {
	if v == nil {
		if q.kind == typeString || q.kind == typeDate {
			return "s:"
		}
		return "null"
	}
	s, isScalar := text(v)
	if !isScalar {
		return "j:" + s
	}
	switch q.kind {
	case typeInteger, typeNumber:
		// С порядком — тоже: Java пишет 10000000.0 как 1.0E7.
		if n := strings.TrimSpace(s); shownNumberRE.MatchString(n) {
			if r, ok := new(big.Rat).SetString(n); ok {
				return "n:" + r.RatString()
			}
		}
	case typeBoolean:
		switch strings.ToLower(s) {
		case "true", "y", "1":
			return "b:true"
		case "false", "n", "0":
			return "b:false"
		}
	case typeDate:
		if len(s) >= len(time.DateOnly) {
			if _, err := time.Parse(time.DateOnly, s[:len(time.DateOnly)]); err == nil {
				return "s:" + s[:len(time.DateOnly)]
			}
		}
	}
	return "s:" + s
}

// same — одно ли это значение для этого типа.
func (q *param) same(a, b any) bool { return q.canon(a) == q.canon(b) }

// send — значение, как оно уходит в тело запроса.
func (q *param) send(v any) any {
	if n, ok := v.(json.Number); ok && q.text {
		return n.String()
	}
	return v
}

// text — скалярное значение текстом; у прочего — JSON и false.
func text(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case json.Number:
		return x.String(), true
	case bool:
		return strconv.FormatBool(x), true
	}
	return jsonText(v), false
}

func jsonText(v any) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return strings.TrimSuffix(b.String(), "\n")
}

// short — начало строки не длиннее n знаков.
func short(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// input — что прислал агент, проверенное по описанию (tool.input), и версия
// записи, которую сервер прочёл сам.
type input struct {
	args, fields map[string]any
	version      any // nil — у записи её нет или она не нужна
}

// input проверяет аргументы вызова: только названные в описании, нужного типа.
func (t *tool) input(a map[string]any) (input, error) {
	in := input{args: map[string]any{}}
	for _, name := range sortedKeys(a) {
		if name == argFields && t.kind == kindUpdate {
			continue
		}
		q := t.args[name]
		if q == nil {
			return in, fmt.Errorf("%s: %s has no such argument; it takes %s", short(name, 60), t.name, strings.Join(t.takes(), ", "))
		}
		if err := q.check(a[name]); err != nil {
			return in, fmt.Errorf("%s: %w", name, err)
		}
		in.args[name] = a[name]
	}
	for _, name := range sortedKeys(t.args) {
		if _, ok := in.args[name]; !ok && !t.args[name].optional {
			return in, fmt.Errorf("%s is missing: %s takes %s", name, t.name, strings.Join(t.takes(), ", "))
		}
	}
	if t.kind != kindUpdate {
		return in, nil
	}
	fields, _ := a[argFields].(map[string]any)
	if len(fields) == 0 {
		return in, fmt.Errorf(`fields: name what to change and the new values, such as {"%s": …}`, sortedKeys(t.fields)[0])
	}
	in.fields = map[string]any{}
	for _, name := range sortedKeys(fields) {
		q := t.fields[name]
		if q == nil {
			return in, fmt.Errorf("the field %s cannot be changed here, and nothing was sent; the fields are %s", short(name, 60), strings.Join(sortedKeys(t.fields), ", "))
		}
		if err := q.check(fields[name]); err != nil {
			return in, fmt.Errorf("%s: %w", name, err)
		}
		in.fields[name] = fields[name]
	}
	return in, nil
}

// takes — имена аргументов инструмента: слова модели.
func (t *tool) takes() []string {
	out := sortedKeys(t.args)
	if t.kind == kindUpdate {
		out = append(out, argFields, argReason)
	}
	if len(out) == 0 {
		return []string{"no arguments"}
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// value — значение подстановки name, как оно уходит в запрос; false — агент
// его не давал.
func (t *tool) value(in input, name string) (any, bool) {
	switch {
	case name == argVersion:
		return in.version, in.version != nil
	case name == argFields:
		out := map[string]any{}
		for f, v := range in.fields {
			if !t.fields[f].expect {
				out[f] = t.fields[f].send(v)
			}
		}
		return out, len(out) > 0
	}
	from := in.args
	if f, ok := strings.CutPrefix(name, argFields+"."); ok {
		from, name = in.fields, f
		if v, ok := from[name]; ok {
			return t.fields[name].send(v), true
		}
		return nil, false
	}
	if v, ok := from[name]; ok {
		return t.args[name].send(v), true
	}
	return nil, false
}

// fill — тело запроса по образцу v. Образец не меняется. Ключ или элемент, под
// которым не нашлось ни одного значения, не посылается: иначе поле, которого
// агент не называл, ушло бы пустым и стёрло прежнее. Отдаёт ещё, сколько в
// части подстановок и сколько из них нашлось.
func (t *tool) fill(v any, in input) (out any, all, found int) {
	switch x := v.(type) {
	case string:
		name, whole := wholeHole(x)
		if !whole {
			s, n, ok := t.fillText(x, in)
			if n > 0 && !ok {
				return nil, n, 0
			}
			return s, n, n
		}
		if val, ok := t.value(in, name); ok {
			return val, 1, 1
		}
		return nil, 1, 0
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, part := range x {
			val, n, f := t.fill(part, in)
			all, found = all+n, found+f
			if n == 0 || f > 0 {
				m[k] = val
			}
		}
		return m, all, found
	case []any:
		list := make([]any, 0, len(x))
		for _, part := range x {
			val, n, f := t.fill(part, in)
			all, found = all+n, found+f
			if n == 0 || f > 0 {
				list = append(list, val)
			}
		}
		return list, all, found
	}
	return v, 0, 0
}

// fillText — строка с подстановками: сколько их и все ли нашлись.
func (t *tool) fillText(s string, in input) (out string, n int, ok bool) {
	ok = true
	out = hole.ReplaceAllStringFunc(s, func(h string) string {
		n++
		v, found := t.value(in, h[1:len(h)-1])
		if !found {
			ok = false
			return ""
		}
		val, _ := text(v)
		return val
	})
	return out, n, ok
}

// pathValueRE — значение в пути: одна часть пути и ничего, что система могла
// бы прочесть как продолжение адреса (/ ? # %), параметр (;), список записей
// (,) или другое действие над записью (:).
var pathValueRE = regexp.MustCompile(`^[\p{L}\p{N}_.~@+=-]{1,200}$`)

// fillPath — путь запроса: значение агента — внутри одной его части.
func (t *tool) fillPath(in input) (string, error) {
	var bad error
	raw := hole.ReplaceAllStringFunc(t.request.path, func(h string) string {
		name := h[1 : len(h)-1]
		v, _ := t.value(in, name)
		s, _ := text(v)
		if !pathValueRE.MatchString(s) {
			bad = fmt.Errorf("%s: %q cannot be a part of the address: letters, digits and _ . ~ @ + = - only, 200 at most", name, short(s, 60))
		}
		return url.PathEscape(s)
	})
	if bad != nil {
		return "", bad
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == "." || seg == ".." {
			return "", errors.New("the values make . or .. a part of the address, and it would lead elsewhere")
		}
	}
	return raw, nil
}

// at — значение по месту ptr (JSON Pointer, RFC 6901); false — такого места
// нет. null по пути — пусто: у задачи без исполнителя "assignee": null, и
// /assignee/id — тоже пусто, а не ошибка.
func at(v any, ptr string) (any, bool) {
	if ptr == "" {
		return v, true
	}
	for _, k := range strings.Split(ptr[1:], "/") {
		k = strings.ReplaceAll(strings.ReplaceAll(k, "~1", "/"), "~0", "~")
		switch x := v.(type) {
		case nil:
			return nil, true
		case map[string]any:
			var ok bool
			if v, ok = x[k]; !ok {
				return nil, false
			}
		case []any:
			i, err := strconv.Atoi(k)
			if err != nil || i < 0 || i >= len(x) || strconv.Itoa(i) != k {
				return nil, false
			}
			v = x[i]
		default:
			return nil, false
		}
	}
	return v, true
}
