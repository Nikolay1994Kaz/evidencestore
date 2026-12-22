package mcphttp

// ФАЙЛ ОПИСАНИЯ СИСТЕМЫ (DECISIONS, п. 130): какие инструменты есть у агента,
// какой запрос за каждым, какие поля он видит и какие может менять. Это права
// агента в системе: чего в описании нет, того он не сделает и не увидит.
// Адреса и ключей в файле нет — они в настройках сервера (client.go), и одно
// описание годится любому офису: готовые лежат в configs/systems.
//
//	{
//	  "name": "crm",
//	  "headers": {"Authorization": "Bearer {token}"},
//	  "error": "/error_description",
//	  "tools": {
//	    "get_deal": {
//	      "kind": "read", "args": {"id": "integer"},
//	      "request": {"method": "POST", "path": "crm.deal.get", "body": {"id": "{id}"}},
//	      "result": "/result", "show": ["ID", "TITLE", "STAGE_ID", "OPPORTUNITY"]
//	    },
//	    "update_deal": {
//	      "kind": "update", "read": "get_deal",
//	      "args": {"id": "integer", "fields": {"STAGE_ID": "string", "OPPORTUNITY": "number"}},
//	      "request": {"method": "POST", "path": "crm.deal.update", "body": {"id": "{id}", "fields": "{fields}"}},
//	      "ok": {"/result": true}
//	    }
//	  }
//	}
//
// Формат проверяется целиком и строго (Parse): повтор ключа, лишнее слово,
// поле, которое не читается обратно или никуда не уходит, — ошибка с местом, а
// не сюрприз на первом изменении.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/Nikolay1994Kaz/evidencestore/internal/strictjson"
	"github.com/Nikolay1994Kaz/evidencestore/internal/utf8file"
)

const (
	// MaxFile — предел файла описания.
	MaxFile = 1 << 20

	kindRead   = "read"
	kindUpdate = "update"

	// Пределы описания: больше — опечатка или не то, что агенту стоит
	// показывать одним списком.
	maxTools = 64
	maxNames = 200
	maxAbout = 4000
)

// Имена аргументов, которые держит сервер: причину и одобрение он берёт себе,
// {version} — версия записи, fields — новые значения.
const (
	argReason   = "reason"
	argApproval = "approval"
	argFields   = "fields"
	argVersion  = "version"
)

// ownTools — инструменты ядра и других адаптеров: описание их не занимает.
var ownTools = []string{"actions", "undo_preview", "undo_apply"}

var (
	nameRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	toolRE   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	argRE    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	fieldRE  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	secretRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	headerRE = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	// hole — подстановка: {id}, {fields}, {fields.STAGE_ID}, {version}, {token}.
	hole = regexp.MustCompile(`\{([A-Za-z0-9_.-]{1,80})\}`)
)

// fileDesc, fileTool, fileParam — файл, как он записан.
type fileDesc struct {
	Name    string              `json:"name"`
	About   string              `json:"about"`
	Headers map[string]string   `json:"headers"`
	Error   string              `json:"error"`
	Refused map[string][]any    `json:"refused"`
	Tools   map[string]fileTool `json:"tools"`
}

type fileTool struct {
	Kind    string                     `json:"kind"`
	About   string                     `json:"about"`
	Args    map[string]json.RawMessage `json:"args"`
	Request struct {
		Method  string            `json:"method"`
		Path    string            `json:"path"`
		Query   map[string]string `json:"query"`
		Headers map[string]string `json:"headers"`
		Body    any               `json:"body"`
	} `json:"request"`
	Result  *string          `json:"result"`
	Show    json.RawMessage  `json:"show"`
	Read    string           `json:"read"`
	Version *string          `json:"version"`
	OK      map[string]any   `json:"ok"`
	Error   *string          `json:"error"`
	Refused map[string][]any `json:"refused"`
}

type fileParam struct {
	Type     string `json:"type"`
	About    string `json:"about"`
	Enum     []any  `json:"enum"`
	Pattern  string `json:"pattern"`
	Optional bool   `json:"optional"`
	As       string `json:"as"`
	Expect   bool   `json:"expect"`
	Absent   bool   `json:"absent_when_empty"`
}

// Description — система по её файлу описания, разобранному и проверенному
// (Parse). После Parse не меняется: им пользуются все агенты сервера разом.
type Description struct {
	Name  string
	About string

	sum     string            // SHA-256 файла, hex: в квитанциях
	headers map[string]string // у каждого запроса; {token} — из настроек сервера
	tools   map[string]*tool
	names   []string // инструменты по порядку имён
	needs   []string // имена, которые описание ждёт от настроек сервера
}

// tool — инструмент агента: чтение (kindRead) или изменение одной записи
// (kindUpdate).
type tool struct {
	name, kind, about string
	args              map[string]*param // аргументы, кроме fields
	fields            map[string]*param // изменение: что можно менять
	request           request
	// result — где в ответе запись (или список записей); show — что из неё
	// видит агент: имя → место в записи.
	result string
	show   map[string]string
	// read — чтение, которым запись читается до и после изменения; version —
	// где в записи значение, которое система ждёт назад вместе с изменением
	// ("" и hasVersion — нет): версия, по которой она откажет в правке
	// устаревшего, или валюта цены (Ozon).
	read       *tool
	version    string
	hasVersion bool
	// ok — признак успеха: все сразу; refused — признак отказа при любом коде
	// ответа: любой; errorAt — где в ответе слова об отказе (hasError).
	ok       []sign
	refused  []sign
	errorAt  string
	hasError bool
	// used — подстановки, которые есть в запросе (link).
	used map[string]bool
}

type request struct {
	method, path   string
	query, headers map[string]string
	body           any // образец тела; nil — без тела
}

// sign — признак в ответе системы: код ответа (status) или значение по месту
// ptr — постоянное (want) или то, что послал агент (ref: имя подстановки).
type sign struct {
	status int
	ptr    string
	want   any
	ref    string
}

// Sum — SHA-256 файла описания, hex.
func (d *Description) Sum() string { return d.sum }

// Needs — имена значений, которые описание ждёт от настроек сервера: ключ и
// прочее, что подставляется в заголовки ({token}).
func (d *Description) Needs() []string { return slices.Clone(d.needs) }

// problems — ошибки файла с местом.
type problems struct {
	at   string
	errs *[]error
}

func (p problems) in(place string) problems { return problems{p.at + place, p.errs} }

func (p problems) add(format string, a ...any) {
	*p.errs = append(*p.errs, fmt.Errorf("%s: %s", strings.TrimPrefix(p.at, "."), fmt.Sprintf(format, a...)))
}

// Parse разбирает и проверяет файл описания; ошибки — все сразу, с местом.
func Parse(raw []byte) (*Description, error) {
	if len(raw) > MaxFile {
		return nil, fmt.Errorf("larger than %d bytes", MaxFile)
	}
	sum := sha256.Sum256(raw)
	text, err := utf8file.Text(raw)
	if err != nil {
		return nil, err
	}
	var f fileDesc
	if err := strictjson.Decode(text, &f); err != nil {
		return nil, err
	}
	var errs []error
	p := problems{errs: &errs}
	d := &Description{Name: f.Name, About: f.About, sum: hex.EncodeToString(sum[:]), headers: f.Headers, tools: map[string]*tool{}}
	if !nameRE.MatchString(f.Name) {
		p.in("name").add("%q: a short name of the system, small letters, digits and . _ -, such as amocrm", f.Name)
	}
	checkAbout(p, f.About)
	needs := map[string]bool{}
	checkHeaders(p.in("headers"), f.Headers, false, needs)
	checkPointer(p.in("error"), f.Error)
	common := refusedSigns(p.in("refused"), f.Refused)
	if len(f.Tools) == 0 {
		p.in("tools").add("describe at least one tool to read with")
	}
	if len(f.Tools) > maxTools {
		p.in("tools").add("%d tools, and at most %d are taken", len(f.Tools), maxTools)
	}
	d.names = slices.Sorted(maps.Keys(f.Tools))
	for _, name := range d.names {
		d.tools[name] = newTool(p.in("tools."+name), name, f.Tools[name], f.Error, common, needs)
	}
	for _, name := range d.names {
		if t := d.tools[name]; t.kind == kindUpdate {
			t.link(p.in("tools."+name), f.Tools[name], d.tools)
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	d.needs = slices.Sorted(maps.Keys(needs))
	return d, nil
}

func checkAbout(p problems, s string) {
	if len(s) > maxAbout {
		p.in(".about").add("%d bytes, and at most %d are taken", len(s), maxAbout)
	}
}

// newTool — инструмент name по файлу f, кроме связи изменения с его чтением
// (link: она — когда разобраны все). errorAt и refused — общие для файла.
func newTool(p problems, name string, f fileTool, errorAt string, refused []sign, needs map[string]bool) *tool {
	t := &tool{name: name, kind: f.Kind, about: f.About, args: map[string]*param{}, fields: map[string]*param{},
		request: request{method: f.Request.Method, path: f.Request.Path, query: f.Request.Query, headers: f.Request.Headers, body: f.Request.Body},
		errorAt: errorAt, hasError: errorAt != "", refused: refused}
	if !toolRE.MatchString(name) || slices.Contains(ownTools, name) {
		p.add("the name of a tool is small letters, digits and _, and not one of %s", strings.Join(ownTools, ", "))
	}
	checkAbout(p, f.About)
	if f.Error != nil {
		checkPointer(p.in(".error"), *f.Error)
		t.errorAt, t.hasError = *f.Error, *f.Error != ""
	}
	t.params(p, f.Args)
	switch f.Kind {
	case kindRead:
		t.reads(p, f)
	case kindUpdate:
		t.changes(p, f)
	case "create", "delete":
		p.in(".kind").add("%q: this version reads records (read) and changes them (update); it does not %s them", f.Kind, f.Kind)
		return t
	default:
		p.in(".kind").add("%q: read or update", f.Kind)
		return t
	}
	t.checkRequest(p.in(".request"), needs)
	return t
}

// params — аргументы и поля инструмента: тип словом или описанием целиком.
func (t *tool) params(p problems, args map[string]json.RawMessage) {
	if len(args) > maxNames {
		p.in(".args").add("%d arguments, and at most %d are taken", len(args), maxNames)
	}
	for _, name := range slices.Sorted(maps.Keys(args)) {
		at := p.in(".args." + name)
		if name == argFields {
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(args[name], &fields); err != nil || fields == nil {
				at.add(`the fields that may be changed, such as {"STAGE_ID": "string", "OPPORTUNITY": "number"}`)
				continue
			}
			if len(fields) > maxNames {
				at.add("%d fields, and at most %d are taken", len(fields), maxNames)
			}
			for _, f := range slices.Sorted(maps.Keys(fields)) {
				if !fieldRE.MatchString(f) {
					at.in("." + f).add("a name of a field the model gives is 1 to 64 Latin letters, digits and _ . -: name it so, and say where it goes in the body and in show")
				}
				t.fields[f] = newParam(at.in("."+f), fields[f], true)
			}
			continue
		}
		switch {
		case name == argReason || name == argApproval || name == argVersion:
			at.add("the name is the server's own: give the argument another one")
		case !argRE.MatchString(name):
			at.add("a name of an argument is 1 to 64 Latin letters, digits and _ -")
		}
		t.args[name] = newParam(at, args[name], false)
	}
}

// reads — слова чтения: где запись и что из неё видно.
func (t *tool) reads(p problems, f fileTool) {
	if f.Read != "" || f.Version != nil || len(f.OK) > 0 || len(f.Refused) > 0 {
		p.add("read, version, ok and refused are for a tool that changes a record (update)")
	}
	if len(t.fields) > 0 || f.Args[argFields] != nil {
		p.in(".args.fields").add("a tool that reads changes no fields")
	}
	if f.Result != nil {
		checkPointer(p.in(".result"), *f.Result)
		t.result = *f.Result
	}
	t.show = map[string]string{}
	at := p.in(".show")
	var names []string
	if json.Unmarshal(f.Show, &names) == nil {
		for _, n := range names {
			if _, ok := t.show[n]; ok {
				at.add("%s is named twice", n)
			}
			t.show[n] = "/" + strings.NewReplacer("~", "~0", "/", "~1").Replace(n)
		}
	} else if err := json.Unmarshal(f.Show, &t.show); err != nil {
		at.add(`the fields the model sees: their names, such as ["ID", "TITLE"], or names with their places in the record, such as {"status": "/status/name"}`)
		return
	}
	if len(t.show) == 0 {
		at.add("name the fields the model may see: everything else in the answer is left out")
	}
	if len(t.show) > maxNames {
		at.add("%d fields, and at most %d are taken", len(t.show), maxNames)
	}
	for _, n := range slices.Sorted(maps.Keys(t.show)) {
		if n == "" || len(n) > 100 || strings.ContainsFunc(n, unicode.IsControl) {
			at.add("%q is not a name of a field", n)
		}
		checkPointer(at.in("."+n), t.show[n])
	}
}

// changes — слова изменения: признаки успеха и отказа, версия записи.
func (t *tool) changes(p problems, f fileTool) {
	if f.Result != nil || f.Show != nil {
		p.add("result and show are for a tool that reads; what the change leaves in the record is seen with the tool named in read")
	}
	if len(t.fields) == 0 {
		p.in(".args.fields").add("name the fields that may be changed and their types")
	}
	if f.Version != nil {
		checkPointer(p.in(".version"), *f.Version)
		t.version, t.hasVersion = *f.Version, true
	}
	if f.Refused != nil {
		t.refused = refusedSigns(p.in(".refused"), f.Refused)
	}
	at := p.in(".ok")
	if len(f.OK) == 0 {
		at.add(`how the system says that the change is made, such as {"/result": true} for a value in its answer, or {"status": 204} for the code of an answer without a body`)
	}
	for _, k := range slices.Sorted(maps.Keys(f.OK)) {
		want := f.OK[k]
		if k == "status" {
			code, err := strconv.Atoi(fmt.Sprint(want))
			if _, isNumber := want.(json.Number); !isNumber || err != nil || code < 200 || code > 299 {
				at.in(".status").add("%v: a code from 200 to 299 (any other is not a success)", want)
			}
			t.ok = append(t.ok, sign{status: code})
			continue
		}
		s := sign{ptr: k, want: want}
		checkPointer(at.in("."+k), k)
		if text, ok := want.(string); ok {
			if name, whole := wholeHole(text); whole {
				if q := t.param(name); q == nil || name == argFields {
					at.in("."+k).add("{%s} is neither an argument nor a field of the tool", name)
				}
				s.ref, s.want = name, nil
			}
		}
		if !scalar(want) {
			at.in("." + k).add("a string, a number, true or false")
		}
		t.ok = append(t.ok, s)
	}
}

// refusedSigns — признаки отказа: место в ответе → значения, при которых
// изменения точно нет.
func refusedSigns(p problems, f map[string][]any) []sign {
	var out []sign
	for _, ptr := range slices.Sorted(maps.Keys(f)) {
		checkPointer(p.in("."+ptr), ptr)
		if len(f[ptr]) == 0 {
			p.in("." + ptr).add(`the values that mean "not done", such as ["QUERY_LIMIT_EXCEEDED"]`)
		}
		for _, v := range f[ptr] {
			if !scalar(v) || v == nil {
				p.in("."+ptr).add("%v: a string, a number, true or false", v)
			}
			out = append(out, sign{ptr: ptr, want: v})
		}
	}
	return out
}

func scalar(v any) bool {
	switch v.(type) {
	case string, json.Number, bool:
		return true
	}
	return false
}

// param — аргумент или поле по имени подстановки: id, fields.STAGE_ID.
func (t *tool) param(name string) *param {
	if f, ok := strings.CutPrefix(name, argFields+"."); ok {
		return t.fields[f]
	}
	return t.args[name]
}

// checkRequest — запрос: метод, путь под адресом сервера, подстановки только
// из аргументов, и такие, что значение агента не меняет смысла того, что
// вокруг.
func (t *tool) checkRequest(p problems, needs map[string]bool) {
	r := &t.request
	methods := []string{http.MethodGet, http.MethodPost}
	if t.kind == kindUpdate {
		// GET и запрос с Idempotency-Key net/http на переиспользованном
		// соединении повторяет сам, а изменение посылается один раз.
		methods = []string{http.MethodPost, http.MethodPut, http.MethodPatch}
	}
	if !slices.Contains(methods, r.method) {
		p.in(".method").add("%q: a tool of the kind %s takes %s", r.method, t.kind, strings.Join(methods, ", "))
	}
	used := map[string]bool{}
	t.checkPath(p.in(".path"), used)
	for _, k := range slices.Sorted(maps.Keys(r.query)) {
		if hole.MatchString(k) {
			p.in(".query." + k).add("a value goes into the value of a parameter, not into its name")
		}
		t.checkText(p.in(".query."+k), r.query[k], used)
	}
	checkHeaders(p.in(".headers"), r.headers, t.hasVersion, needs)
	for _, v := range r.headers {
		used[argVersion] = used[argVersion] || strings.Contains(v, "{"+argVersion+"}")
	}
	if r.body != nil && r.method == http.MethodGet {
		p.in(".body").add("a GET request has no body")
	}
	t.checkBody(p.in(".body"), r.body, used)
	for _, name := range slices.Sorted(maps.Keys(t.args)) {
		if !used[name] && t.kind == kindRead {
			p.add("the argument %s goes nowhere: use {%s} in path, query or body, or take it out of args", name, name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(t.fields)) {
		f := t.fields[name]
		switch sent := used[argFields] || used[argFields+"."+name]; {
		case f.expect && used[argFields+"."+name]:
			p.add("the field %s is only expected (expect), so {fields.%s} is not sent: put what the system needs into an argument", name, name)
		case !f.expect && !sent:
			p.add(`the field %s goes nowhere: use {fields.%s} or {fields} in the body, or say "expect": true if the request changes it without naming it`, name, name)
		}
	}
	if t.hasVersion && !used[argVersion] {
		p.add("version is read, and {version} is not sent: put it where the system takes the version of the record")
	}
	t.used = used
}

func (t *tool) checkPath(p problems, used map[string]bool) {
	path := t.request.path
	bare := hole.ReplaceAllString(path, "x")
	switch {
	case path == "":
		p.add("the path of the request under the address of the system (base_url of the server), such as api/v4/leads/{id}")
		return
	case strings.HasPrefix(path, "/") || strings.Contains(path, "://"):
		p.add("%q: a path under the address of the system (base_url of the server), without a slash or an address at the start", path)
		return
	case strings.ContainsAny(bare, "?#\\%{}") || strings.ContainsFunc(bare, func(c rune) bool { return unicode.IsControl(c) || unicode.IsSpace(c) }):
		p.add("%q: spaces and ? # %% \\ { } have no place in it; parameters go into query", path)
		return
	}
	for _, seg := range strings.Split(bare, "/") {
		if seg == "" || seg == "." || seg == ".." {
			p.add("%q: an empty part, . or .. in the path", path)
			return
		}
	}
	for _, name := range holes(path) {
		q := t.args[name]
		switch {
		case q == nil:
			p.add("{%s} is not an argument of the tool", name)
		case q.optional:
			p.add("{%s} is in the path, so the argument cannot be optional", name)
		}
		used[name] = true
	}
}

// checkText — значение параметра запроса: подстановка целиком — любая;
// внутри текста — только та, чьё значение не может изменить смысла соседнего:
// иначе агент дописал бы к условию «name={name}» своё.
func (t *tool) checkText(p problems, s string, used map[string]bool) {
	_, whole := wholeHole(s)
	for _, name := range holes(s) {
		used[name] = true
		q := t.param(name)
		switch {
		case name == argVersion && t.hasVersion:
		case name == argVersion:
			p.add("{version} is sent, and version does not say where the record has it")
		case name == argFields:
			p.add("{fields} is a set of values: it goes into the body")
		case q == nil:
			p.add("{%s} is neither an argument nor a field of the tool", name)
		case !whole && !q.plain():
			p.add("{%s} is free text of the model inside other text, and it could change the meaning of the rest: give it a value of its own, or limit it with enum or pattern", name)
		}
	}
}

// checkBody — образец тела: подстановка — вместо целого значения, и JSON от
// неё не ломается; внутри строки — как в checkText.
func (t *tool) checkBody(p problems, v any, used map[string]bool) {
	switch x := v.(type) {
	case string:
		if name, whole := wholeHole(x); whole && name == argFields && t.kind == kindUpdate {
			used[argFields] = true
			return
		}
		t.checkText(p, x, used)
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(x)) {
			if hole.MatchString(k) {
				p.in("." + k).add("a value goes into the value of a key, not into its name")
			}
			t.checkBody(p.in("."+k), x[k], used)
		}
	case []any:
		for i := range x {
			t.checkBody(p.in(fmt.Sprintf("[%d]", i)), x[i], used)
		}
	}
}

// link связывает изменение с чтением, которым запись читается до и после:
// чтению хватает аргументов изменения, и каждое поле оно показывает.
func (t *tool) link(p problems, f fileTool, tools map[string]*tool) {
	r := tools[f.Read]
	if r == nil || r.kind != kindRead {
		p.in(".read").add("%q: name the tool of the kind read that reads the record before and after the change", f.Read)
		return
	}
	t.read = r
	for _, name := range slices.Sorted(maps.Keys(r.args)) {
		mine := t.args[name]
		switch {
		case mine == nil && !r.args[name].optional:
			p.in(".args").add("%s needs the argument %s to read the record: the change must take it too", r.name, name)
		case mine != nil && mine.kind != r.args[name].kind:
			p.in(".args."+name).add("the type is %s here and %s in %s", mine.kind, r.args[name].kind, r.name)
		case mine != nil && mine.optional && !r.args[name].optional:
			p.in(".args."+name).add("%s needs it to read the record, so it cannot be optional here", r.name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(t.args)) {
		if _, read := r.args[name]; t.used != nil && !t.used[name] && !read {
			p.add("the argument %s goes nowhere: use {%s} in path, query or body, or take it out of args", name, name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(t.fields)) {
		if _, ok := r.show[name]; !ok && len(r.show) > 0 {
			p.in(".args.fields."+name).add("%s does not show it, so the change could not be checked: add %s to its show", r.name, name)
		}
	}
}

// forbidden — заголовки, которых описание не ставит: их ведёт net/http, а
// Idempotency-Key разрешил бы ему повторять изменение самому.
var forbidden = []string{"Host", "Content-Length", "Transfer-Encoding", "Connection", "Upgrade", "Te", "Trailer",
	"Accept-Encoding", "Content-Encoding", "Expect", "Idempotency-Key", "X-Idempotency-Key"}

// checkHeaders — заголовки: имена и подстановки из настроек сервера ({token})
// и, где у записи есть версия, {version}. Значений агента в заголовках нет.
func checkHeaders(p problems, headers map[string]string, version bool, needs map[string]bool) {
	for _, k := range slices.Sorted(maps.Keys(headers)) {
		at := p.in("." + k)
		if !headerRE.MatchString(k) {
			at.add("not a name of a header")
		}
		if slices.Contains(forbidden, http.CanonicalHeaderKey(k)) {
			at.add("this header is not set by a description")
		}
		if strings.ContainsFunc(headers[k], func(c rune) bool { return c < ' ' || c > '~' }) {
			at.add("the value of a header is printable ASCII")
		}
		for _, name := range holes(headers[k]) {
			switch {
			case name == argVersion && version:
			case name == argVersion || !secretRE.MatchString(name):
				at.add("{%s}: a header takes the names of secrets and values of the server's config: small letters, digits and _", name)
			default:
				needs[name] = true
			}
		}
	}
}

func checkPointer(p problems, ptr string) {
	if ptr == "" {
		return
	}
	if ptr[0] != '/' {
		p.add("%q: a place in the answer starts with a slash, such as /result/id", ptr)
		return
	}
	for i := 0; i < len(ptr); i++ {
		if ptr[i] == '~' && (i+1 == len(ptr) || ptr[i+1] != '0' && ptr[i+1] != '1') {
			p.add("%q: in a place, ~ is written ~0 and a slash inside a name ~1", ptr)
			return
		}
	}
}

// holes — имена подстановок строки по порядку.
func holes(s string) []string {
	var out []string
	for _, m := range hole.FindAllStringSubmatch(s, -1) {
		out = append(out, m[1])
	}
	return out
}

// wholeHole — строка целиком — одна подстановка.
func wholeHole(s string) (string, bool) {
	m := hole.FindStringSubmatch(s)
	if m == nil || m[0] != s {
		return "", false
	}
	return m[1], true
}
