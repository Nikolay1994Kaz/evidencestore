package mcphttp

// Инструменты агента по файлу описания (tools/list) и само описание словами
// для того, кто его ставит (esmcp -check).

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
)

// Tools — инструменты агента; пределы и одобрение — в описании изменений.
func (s *Server) Tools() []map[string]any {
	lim := s.lim()
	out := make([]map[string]any, 0, len(s.d.names)+1)
	for _, name := range s.d.names {
		t := s.d.tools[name]
		m := map[string]any{"name": name, "description": t.words(lim), "inputSchema": t.schema()}
		if t.kind == kindUpdate {
			m = s.core.Approvable(m)
		}
		out = append(out, m)
	}
	return append(out, map[string]any{
		"name":  "actions",
		"title": "Recent changes",
		"description": "The latest changes of this agent with their receipts: action id, outcome, the values before and after. " +
			"A change cut off by a stop of the server is looked up in the record first; `pending` means that it is still running or that the system did not answer.",
		"inputSchema": map[string]any{"type": "object", "additionalProperties": false,
			"properties": map[string]any{"limit": map[string]any{"type": "integer", "description": "How many, 1 to 50; 10 by default."}}},
	})
}

// words — описание инструмента для модели.
func (t *tool) words(lim mcpcore.Limits) string {
	about := strings.TrimSpace(t.about)
	if about != "" && !strings.HasSuffix(about, ".") {
		about += "."
	}
	if t.kind == kindRead {
		if about == "" {
			about = "Read a record of the system."
		}
		return fmt.Sprintf("%s Changes nothing. The answer has these fields: %s; of a list, at most %d records, and `truncated` when there may be more.", about, strings.Join(sortedKeys(t.show), ", "), lim.MaxRows) + lim.ReadText()
	}
	if about == "" {
		about = "Change a record of the system."
	}
	text := fmt.Sprintf("%s Changes one record: the server reads it with `%s`, sends the change once and reads it again. "+
		"Put into `fields` only what must change; when the record already has these values, nothing is sent. "+
		"There is no way back: the answer has the values before.", about, t.read.name)
	if lim.WindowRows > 0 {
		text += fmt.Sprintf(" At most %d records may be changed in %s.", lim.WindowRows, lim.Window)
	}
	if lim.ActionsPerMinute > 0 {
		text += fmt.Sprintf(" At most %d changes a minute: do not retry a refused one in a loop.", lim.ActionsPerMinute)
	}
	return text
}

// schema — JSON Schema аргументов инструмента.
func (t *tool) schema() map[string]any {
	props, required := map[string]any{}, []string{}
	for _, name := range sortedKeys(t.args) {
		props[name] = t.args[name].schema()
		if !t.args[name].optional {
			required = append(required, name)
		}
	}
	if t.kind == kindUpdate {
		fields := map[string]any{}
		for name, f := range t.fields {
			fields[name] = f.schema()
		}
		of := map[string]any{"type": "object", "properties": fields, "additionalProperties": false, "minProperties": 1,
			"description": "The new values, by the names of the fields: only those that must change."}
		if must := t.musts(); len(must) > 0 {
			of["required"] = must
		}
		props[argFields] = of
		props[argReason] = map[string]any{"type": "string", "description": "Why the change is made, in a sentence. Kept with the action."}
		required = append(required, argFields, argReason)
	}
	out := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		out["required"] = required
	}
	return out
}

func (q *param) schema() map[string]any {
	out := map[string]any{"type": q.kind}
	if q.kind == typeDate {
		out["type"], out["format"] = typeString, "date"
	}
	if q.about != "" {
		out["description"] = q.about
	}
	if len(q.enum) > 0 {
		out["enum"] = q.enum
	}
	if q.pattern != nil {
		out["pattern"] = q.pattern.String()
	}
	if q.null {
		out["type"] = []any{out["type"], "null"}
		out["description"] = strings.TrimSpace(q.about + " null empties the field.")
		if len(q.enum) > 0 {
			out["enum"] = append(slices.Clone(q.enum), nil)
		}
	}
	return out
}

// Text — описание словами: что агент сможет прочесть и изменить и какие
// запросы за этим стоят. Адреса и ключей в нём нет.
func (d *Description) Text() []string {
	out := []string{fmt.Sprintf("system %s, sha256 %s", d.Name, d.sum)}
	for _, name := range sortedKeys(d.keyRefused) {
		out = append(out, fmt.Sprintf("  the key is not accepted when the answer has %s: %s", name, strings.Join(d.keyRefused[name], " or ")))
	}
	for _, name := range d.names {
		t := d.tools[name]
		if t.kind == kindRead {
			line := fmt.Sprintf("  %s (%s): reads %s, and the agent sees %s", name, list(kinds(t.args)), t.request.text(), list(t.seen()))
			switch {
			case t.more != "":
				line += fmt.Sprintf("; there are more records when %s has something", t.more)
			case t.page > 0:
				line += fmt.Sprintf("; there may be more records when it gives %d", t.page)
			}
			out = append(out, line)
			continue
		}
		var signs []string
		for _, k := range t.ok {
			switch {
			case k.status != 0:
				signs = append(signs, fmt.Sprintf("the code is %d", k.status))
			case k.ref != "":
				signs = append(signs, fmt.Sprintf("%s is {%s}", k.ptr, k.ref))
			default:
				signs = append(signs, fmt.Sprintf("%s is %s", k.ptr, jsonText(k.want)))
			}
		}
		slices.Sort(signs)
		line := fmt.Sprintf("  %s (%s): changes %s with %s; made when %s; checked with %s", name, list(kinds(t.args)), list(kinds(t.fields)),
			t.request.text(), strings.Join(signs, " and "), t.read.name)
		if f := t.find; f != nil {
			line += fmt.Sprintf("; {found} is %s of %s, where %s", f.take, f.in.name, strings.Join(f.where(), " and "))
		}
		out = append(out, line)
		if own := t.unchecked(); len(own) > 0 {
			out = append(out, fmt.Sprintf("    %s: sent as the agent gives it, and %s neither takes nor shows it. If it names the record, the agent could read one record and change another: add it to the show of %s",
				strings.Join(own, ", "), t.read.name, t.read.name))
		}
	}
	return out
}

// text — запрос, каким его задаёт описание: метод, путь, параметры, тело.
func (r request) text() string {
	out := r.method + " " + r.path
	var query []string
	for _, k := range sortedKeys(r.query) {
		query = append(query, k+"="+r.query[k])
	}
	if len(query) > 0 {
		out += "?" + strings.Join(query, "&")
	}
	if r.body != nil {
		out += " " + short(jsonText(r.body), maxErrorText)
	}
	return out
}

// seen — что агент видит в ответе: имена полей и места тех, чьё место — не то
// же имя.
func (t *tool) seen() []string {
	out := sortedKeys(t.show)
	for i, name := range out {
		switch place := t.show[name]; {
		case place == "":
			out[i] += " (the whole record)"
		case place != "/"+name:
			out[i] += " (" + place + ")"
		}
	}
	return out
}

// where — чему равны поля списка у того, что ищет сервер.
func (f *finder) where() []string {
	out := sortedKeys(f.by)
	for i, name := range out {
		out[i] = name + " is {" + f.by[name] + "}"
	}
	return out
}

// unchecked — аргументы изменения, которых запись не подтвердит: чтение их не
// берёт и не показывает, и перечня у них нет.
func (t *tool) unchecked() []string {
	return slices.DeleteFunc(sortedKeys(t.args), func(name string) bool {
		_, takes := t.read.args[name]
		_, shows := t.read.shows(name)
		return takes || shows || len(t.args[name].enum) > 0 || !t.used[name]
	})
}

func list(names []string) string {
	if len(names) == 0 {
		return "no arguments"
	}
	return strings.Join(names, ", ")
}

// kinds — «имя тип» каждого параметра.
func kinds(m map[string]*param) []string {
	out := sortedKeys(m)
	for i, name := range out {
		out[i] += " " + m[name].kind
		if m[name].expect {
			out[i] += " (expected, not sent)"
		}
		if m[name].optional {
			out[i] += " (may be left out)"
		}
		if m[name].null {
			out[i] += " (null empties it)"
		}
	}
	return out
}
