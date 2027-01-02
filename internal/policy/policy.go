// Package policy — файл правил (DECISIONS, пп. 106, 118): кто и как может
// пользоваться службами сверх списка сотрудников.
//
// Список сотрудников (internal/users) называет людей и даёт им службы
// (access). Правила только сужают: какие маршруты шлюза человеку можно,
// сколько запросов в сутки, что делать с личным; в какой базе ему можно
// только читать, а в какой и менять — и с какими пределами. Без файла правил
// шлюз работает, как раньше: кому список дал службу, тому можно всё. Сервер
// MCP (esmcp) без файла правил не работает (п. 118).
//
// Файл общий для служб: у каждого правила своя служба (service). Слова
// правила — по виду службы (Kind): у шлюза к моделям (LLM) — route, limit,
// private; у сервера MCP к базе или 1С (DB) — access, max_rows, row_limit,
// approve_over, window_rows, window, actions_per_minute, undo, log_reads,
// window_read_rows, window_read_kb. Служба читает свои правила
// целиком, а у правил других служб проверяет только имя службы и группу: их
// слова — дело той службы. Формат — JSON, слова фиксированы, лишнее слово и
// повтор ключа — ошибка:
//
//	{
//	  "groups": [
//	    {"name": "pilots", "people": ["nikolay", "petrova"]},
//	    {"name": "sales", "departments": ["Продажи"]},
//	    {"name": "staff", "service_groups": ["Сотрудники"]}
//	  ],
//	  "rules": [
//	    {"service": "llm", "who": "pilots", "route": "/cloud", "limit": "50/day", "private": "local"},
//	    {"service": "llm", "who": "staff", "route": "/cloud", "limit": "50/day", "private": "local"},
//	    {"service": "llm", "who": "*", "route": "/local"},
//	    {"service": "pg-shop", "who": "pilots", "access": "write", "row_limit": 100, "window_rows": 1000, "window": "1h"},
//	    {"service": "pg-shop", "who": "*", "access": "read"}
//	  ]
//	}
//
// Человек в группе — по имени (people), по отделу из списка (departments)
// или по группе, которой его назвала доверенная служба (service_groups:
// группы Open WebUI, DECISIONS п. 107; users.NamedGroups).
//
// Решает первое подошедшее правило своей службы: человек — в группе who
// («*» — каждый, кого список пускает в службу), у шлюза ещё и маршрут —
// route («*» — любой). Не подошло ни одно — нельзя. Номер правила — его
// место в файле, с 1, среди правил всех служб: он и отпечаток файла
// (Version) идут в квитанцию.
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/strictjson"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
	"github.com/Nikolay1994Kaz/evidencestore/internal/utf8file"
)

// All — «каждый»: в who — все, кого список пускает в службу; в route —
// любой маршрут.
const All = "*"

// Kind — вид службы: какие слова у её правил.
type Kind string

const (
	// LLM — шлюз к моделям (esgate): route, limit, private.
	LLM Kind = "llm"
	// DB — сервер MCP к базе или 1С (esmcp): access, max_rows, row_limit,
	// approve_over, window_rows, window, actions_per_minute, undo, log_reads,
	// window_read_rows, window_read_kb.
	DB Kind = "db"
)

// Значения private: что станет с найденным личным. Правило только требует этого от
// маршрута, делает — он.
const (
	PrivateLocal  = "local"  // идёт к локальной модели (п. 60)
	PrivateLabels = "labels" // уходит в облако метками (п. 163)
)

// Значения access у правила базы.
const (
	AccessRead  = "read"  // только читать: query (и что ничего не меняет)
	AccessWrite = "write" // и менять: execute, предпросмотр отката
)

// MaxFile — предел файла правил: он читается целиком при каждой замене.
const MaxFile = 1 << 20

// MaxPerDay — предел limit: больше — опечатка, а не предел.
const MaxPerDay = 1000000

// MinTokensPerDay, MaxTokensPerDay — пределы tokens. Меньше — число запросов, написанное не
// туда: тысяча токенов кончается на первом же вопросе.
const (
	MinTokensPerDay = 1000
	MaxTokensPerDay = 10_000_000_000
)

// Пределы правила базы: по умолчанию и наибольшие — больше — опечатка, а не
// предел.
const (
	DefaultMaxRows          = 200 // строк одного чтения, когда max_rows не задан
	DefaultActionsPerMinute = 10  // действий в минуту у записи, когда не задано
	MaxMaxRows              = 100000
	MaxRowLimit             = 1000000
	MaxWindowRows           = 100000000
	MaxWindowReadKB         = 100000000 // около 95 ГБ
	MaxActionsPerMinute     = 1000
	MinWindow               = time.Minute
	MaxWindow               = 24 * time.Hour
)

// Group — группа людей: по имени из списка сотрудников, по отделу и по
// группе доверенной службы.
type Group struct {
	Name          string   `json:"name"`
	People        []string `json:"people,omitempty"`
	Departments   []string `json:"departments,omitempty"`
	ServiceGroups []string `json:"service_groups,omitempty"`
}

// Rule — правило, как в файле: общие слова и слова вида своей службы.
type Rule struct {
	Service string `json:"service"`
	Who     string `json:"who"`
	// Слова шлюза (LLM). Route — маршрут шлюза или «*».
	Route string `json:"route,omitempty"`
	// Limit — сколько запросов в сутки этот человек может отправить по
	// маршруту: "50/day". Пусто — без предела.
	Limit string `json:"limit,omitempty"`
	// Tokens — сколько токенов в сутки модель может прочитать и написать для этого
	// человека по маршруту: "200000/day" (DECISIONS, п. 173). Пусто — без предела.
	Tokens string `json:"tokens,omitempty"`
	// Private — "local": маршрут обязан проверять личное и уводить
	// найденное к локальной модели. Пусто — как решает маршрут.
	Private string `json:"private,omitempty"`
	// Слова базы (DB). Access — read или write.
	Access string `json:"access,omitempty"`
	// MaxRows — строк одного чтения; 0 (не задано) — DefaultMaxRows.
	MaxRows int `json:"max_rows,omitempty"`
	// RowLimit — строк одного действия; WindowRows — строк всех действий за
	// Window ("1h"); ActionsPerMinute — действий в минуту (0 —
	// DefaultActionsPerMinute). Только у write, там RowLimit, WindowRows и
	// Window обязательны.
	RowLimit int `json:"row_limit,omitempty"`
	// ApproveOver — сколько строк действие может изменить без человека:
	// больше (но не больше RowLimit) — только с его одобрением (п. 127); 0 —
	// каждое изменение с одобрением. nil — одобрений нет. Только у write.
	ApproveOver      *int   `json:"approve_over,omitempty"`
	WindowRows       int    `json:"window_rows,omitempty"`
	Window           string `json:"window,omitempty"`
	ActionsPerMinute int    `json:"actions_per_minute,omitempty"`
	// Undo — можно откатывать свои действия (undo_apply). Только у write.
	Undo bool `json:"undo,omitempty"`
	// LogReads — квитанция о каждом чтении: кто, когда, какой запрос, сколько
	// строк и байт ушло агенту, без самих данных (п. 141). WindowReadRows и
	// WindowReadKB — сколько строк и килобайт (1024 байта) все чтения вместе
	// отдают за Window; с любым из них квитанции чтений пишутся и без LogReads.
	LogReads       bool `json:"log_reads,omitempty"`
	WindowReadRows int  `json:"window_read_rows,omitempty"`
	WindowReadKB   int  `json:"window_read_kb,omitempty"`
}

// Numbered — правило своей службы и его номер в файле.
type Numbered struct {
	N int
	Rule
	PerDay int // у шлюза: Limit числом; 0 — без предела
	// TokensPerDay — у шлюза: Tokens числом; 0 — без предела.
	TokensPerDay int64
	Grant        Grant // у базы: правило числами, с пределами по умолчанию
}

// Rules — проверенная версия файла правил одной службы.
type Rules struct {
	service string
	kind    Kind
	sum     [sha256.Size]byte
	groups  []Group
	members map[string]group
	own     []Numbered
	others  int      // правил других служб
	names   []string // другие службы файла по порядку первого правила
}

type group struct {
	people map[string]bool
	depts  map[string]bool
	named  map[string]bool // группы службы
}

// Person — о ком спрашивают: имя и отдел из списка сотрудников (у человека
// без записи отдела нет) и группы, которыми его назвала доверенная служба
// (nil — не назвала).
type Person struct {
	Name, Department string
	Groups           []string
}

// Decision — что правила решили о запросе к шлюзу (LLM).
type Decision struct {
	// Rule — номер решившего правила; 0 — ни одно не подошло: нельзя.
	Rule int
	// PerDay — предел в сутки этого правила; 0 — без предела.
	PerDay int
	// TokensPerDay — предел токенов в сутки; 0 — без предела.
	TokensPerDay int64
	// Private — правило требует проверки личного.
	Private bool
}

// Grant — что правило базы (DB) даёт человеку: права и пределы числами.
type Grant struct {
	// Rule — номер решившего правила; 0 — ни одно не подошло: нельзя ничего.
	Rule int
	// Write — можно менять (access write); иначе — только читать.
	Write bool
	// Undo — можно откатывать свои действия (undo_apply).
	Undo bool
	// MaxRows — строк одного чтения.
	MaxRows int
	// RowLimit — строк одного действия; WindowRows — строк всех действий за
	// Window; ActionsPerMinute — действий в минуту. У чтения — нули: менять
	// нечего.
	RowLimit, WindowRows, ActionsPerMinute int
	Window                                 time.Duration
	// Approve — действие больше ApproveOver строк идёт только с одобрением
	// человека; иначе ApproveOver ничего не значит.
	Approve     bool
	ApproveOver int
	// LogReads — квитанция о каждом чтении; у правила с пределом чтения —
	// всегда. ReadRows, ReadKB — сколько строк и килобайт все чтения отдают за
	// Window; 0 — без предела.
	LogReads         bool
	ReadRows, ReadKB int
}

// Version — отпечаток файла: SHA-256 его байтов, hex. Он идёт в квитанцию:
// по нему файл той версии узнаётся (sha256sum).
func (r *Rules) Version() string { return hex.EncodeToString(r.sum[:]) }

// Short — начало отпечатка: для журнала и команд.
func (r *Rules) Short() string { return r.Version()[:12] }

// Service — чьи правила.
func (r *Rules) Service() string { return r.service }

// Kind — вид службы: какие слова у её правил.
func (r *Rules) Kind() Kind { return r.kind }

// OtherServices — другие службы файла, по порядку их первого правила: их
// правила здесь проверены только именем службы и группой (Parse каждой —
// целиком).
func (r *Rules) OtherServices() []string { return append([]string(nil), r.names...) }

// Own — правила своей службы по порядку, с номерами.
func (r *Rules) Own() []Numbered { return append([]Numbered(nil), r.own...) }

// Groups — группы файла.
func (r *Rules) Groups() []Group { return append([]Group(nil), r.groups...) }

// Others — сколько в файле правил других служб.
func (r *Rules) Others() int { return r.others }

// Decide — что можно человеку p на маршруте route шлюза (LLM): первое
// подошедшее правило своей службы. Отдела нет — группы по отделам его не
// включают; групп службы нет — группы по ним.
func (r *Rules) Decide(p Person, route string) Decision {
	if r.kind != LLM {
		return Decision{}
	}
	for _, x := range r.own {
		if r.in(x.Who, p) && (x.Route == All || x.Route == route) {
			return Decision{Rule: x.N, PerDay: x.PerDay, TokensPerDay: x.TokensPerDay, Private: x.Private == PrivateLocal}
		}
	}
	return Decision{}
}

// Grant — что можно человеку p в базе (DB): первое подошедшее правило своей
// службы. Не подошло ни одно — Grant{}: нельзя ничего.
func (r *Rules) Grant(p Person) Grant {
	if r.kind != DB {
		return Grant{}
	}
	for _, x := range r.own {
		if r.in(x.Who, p) {
			return x.Grant
		}
	}
	return Grant{}
}

// In — входит ли человек в группу who («*» — входит каждый).
func (r *Rules) In(who string, p Person) bool { return r.in(who, p) }

func (r *Rules) in(who string, p Person) bool {
	if who == All {
		return true
	}
	// Отдела "" в группе не бывает (Parse его не пускает): человек без
	// отдела в группу по отделу не входит.
	g, ok := r.members[who]
	if !ok {
		return false
	}
	if g.people[p.Name] || g.depts[p.Department] {
		return true
	}
	for _, n := range p.Groups {
		if g.named[n] {
			return true
		}
	}
	return false
}

// NoRulesError — в файле нет правил шлюза (вид LLM), который его читает, а
// других ошибок нет (P-841): шлюз с ним не запустится, а правила других
// служб в нём годны — их называет Others, по порядку первого правила;
// Version — SHA-256 файла. Так выглядит файл правил баз, пока установщик
// чата не дописал в него правила шлюза: esgate policy показывает их по
// Others. У сервера базы (DB) такой ошибки нет: файл без его правил годен,
// и сервер отказывает на каждый вызов (P-852).
type NoRulesError struct {
	Service string
	Version string
	Others  []string
}

func (e *NoRulesError) Error() string {
	return fmt.Sprintf("no rules for the service %s: nobody could use it (to close it, take %s out of access on the users list)", e.Service, e.Service)
}

// Parse разбирает и проверяет файл правил службы service вида kind.
func Parse(raw []byte, service string, kind Kind) (*Rules, error) {
	if !users.ValidService(service) {
		return nil, fmt.Errorf("service name %q: 1 to 64 letters, digits and . _ -", service)
	}
	if kind != LLM && kind != DB {
		return nil, fmt.Errorf("kind of the service %q: %q or %q", kind, LLM, DB)
	}
	if len(raw) > MaxFile {
		return nil, fmt.Errorf("larger than %d bytes", MaxFile)
	}
	sum := sha256.Sum256(raw)
	text, err := utf8file.Text(raw)
	if err != nil {
		return nil, err
	}
	if err := strictjson.NoRepeatedKeys(text); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(text))
	dec.DisallowUnknownFields()
	var f struct {
		Groups []Group           `json:"groups"`
		Rules  []json.RawMessage `json:"rules"`
	}
	if err := dec.Decode(&f); err != nil {
		return nil, err
	}
	// Не dec.More(): лишние «}» или «]» после правил он не видит.
	if rest := bytes.Trim(text[dec.InputOffset():], " \t\r\n"); len(rest) > 0 {
		return nil, errors.New("text after the rules")
	}
	if f.Rules == nil {
		return nil, errors.New(`no "rules" list`)
	}
	r := &Rules{service: service, kind: kind, sum: sum, groups: f.Groups, members: map[string]group{}}
	var errs []error
	for i, g := range f.Groups {
		if err := r.addGroup(g); err != nil {
			errs = append(errs, fmt.Errorf("groups[%d]: %w", i, err))
		}
	}
	for i, raw := range f.Rules {
		if err := r.addRule(i+1, raw); err != nil {
			errs = append(errs, fmt.Errorf("rule %d: %w", i+1, err))
		}
	}
	// Без правил своей службы шлюз — ошибка (пускать некого, закрывают его
	// в access списка), а сервер базы — годный файл: отказ на каждый вызов
	// (п. 118, P-852). Так администратор и закрывает базу, убрав её правила:
	// версия без них действует, а не остаётся прежняя с записью.
	if len(errs) == 0 && len(r.own) == 0 && kind == LLM {
		errs = append(errs, &NoRulesError{Service: service, Version: r.Version(), Others: r.names})
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *Rules) addGroup(g Group) error {
	if !validGroup(g.Name) {
		return fmt.Errorf("name %q: 1 to 64 letters, digits and . _ - (and not %q)", g.Name, All)
	}
	if _, dup := r.members[g.Name]; dup {
		return fmt.Errorf("the group %s is named twice", g.Name)
	}
	if len(g.People) == 0 && len(g.Departments) == 0 && len(g.ServiceGroups) == 0 {
		return fmt.Errorf("the group %s has nobody: name people, departments or groups of the service", g.Name)
	}
	m := group{people: map[string]bool{}, depts: map[string]bool{}, named: map[string]bool{}}
	for _, p := range g.People {
		if !users.ValidName(p) {
			return fmt.Errorf("group %s: person %q: a name as on the users list (1 to 128 letters, digits and . _ @ -)", g.Name, p)
		}
		if m.people[p] {
			return fmt.Errorf("group %s: %s is named twice", g.Name, p)
		}
		m.people[p] = true
	}
	for _, d := range g.Departments {
		if !users.ValidDepartment(d) {
			return fmt.Errorf("group %s: department %q: a department as on the users list", g.Name, d)
		}
		if m.depts[d] {
			return fmt.Errorf("group %s: the department %s is named twice", g.Name, d)
		}
		m.depts[d] = true
	}
	for _, n := range g.ServiceGroups {
		if !users.ValidGroupName(n) {
			return fmt.Errorf("group %s: group of the service %q: 1 to 128 characters, without control characters, spaces at the ends, a comma or %% (a comma cannot be told from two groups, %% from the encoding)", g.Name, n)
		}
		if m.named[n] {
			return fmt.Errorf("group %s: the group of the service %s is named twice", g.Name, n)
		}
		m.named[n] = true
	}
	r.members[g.Name] = m
	return nil
}

// addRule проверяет правило номер n. Чужое (другой службы) — только имя
// службы и группа: его слова знает своя служба.
func (r *Rules) addRule(n int, raw json.RawMessage) error {
	var head struct {
		Service *string `json:"service"`
		Who     *string `json:"who"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return err
	}
	switch {
	case head.Service == nil:
		return errors.New(`no "service": whose rule it is (the gateway's is "llm", an MCP server's is its name, such as "pg-shop")`)
	case !users.ValidService(*head.Service):
		return fmt.Errorf("service %q: 1 to 64 letters, digits and . _ -", *head.Service)
	case head.Who == nil:
		return errors.New(`no "who": a group or "*"`)
	case *head.Who != All && !r.known(*head.Who):
		return fmt.Errorf("who %q: no such group", *head.Who)
	}
	if *head.Service != r.service {
		r.others++
		if !slices.Contains(r.names, *head.Service) {
			r.names = append(r.names, *head.Service)
		}
		return nil
	}
	if r.kind == DB {
		return r.addDB(n, raw)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var x struct {
		Service string `json:"service"`
		Who     string `json:"who"`
		Route   string `json:"route"`
		Limit   string `json:"limit"`
		Tokens  string `json:"tokens"`
		Private string `json:"private"`
	}
	if err := dec.Decode(&x); err != nil {
		return err
	}
	if x.Route != All && !validRoute(x.Route) {
		return fmt.Errorf("route %q: a route of the gateway (/local: a slash and 1 to 64 lowercase letters, digits and . _ -) or %q", x.Route, All)
	}
	perDay, err := aDay(x.Limit, 1, MaxPerDay)
	if err != nil {
		return fmt.Errorf("limit %q: requests a day, from 1 to %d: \"50/day\"", x.Limit, MaxPerDay)
	}
	tokens, err := aDay(x.Tokens, MinTokensPerDay, MaxTokensPerDay)
	if err != nil {
		return fmt.Errorf("tokens %q: tokens a day, from %d to %d: \"200000/day\"", x.Tokens, MinTokensPerDay, int64(MaxTokensPerDay))
	}
	if x.Private != "" && x.Private != PrivateLocal && x.Private != PrivateLabels {
		return fmt.Errorf("private %q: %q (what is found goes to the local model) or %q (labels stand for it in the cloud)", x.Private, PrivateLocal, PrivateLabels)
	}
	r.own = append(r.own, Numbered{N: n, Rule: Rule{Service: x.Service, Who: x.Who, Route: x.Route, Limit: x.Limit, Tokens: x.Tokens, Private: x.Private}, PerDay: int(perDay), TokensPerDay: tokens})
	return nil
}

// addDB проверяет правило базы номер n: права и пределы. Чтение — без
// пределов изменений; запись — только с пределом одного действия и окна:
// запись без них — ошибка файла (п. 118).
func (r *Rules) addDB(n int, raw json.RawMessage) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var x struct {
		Service          string  `json:"service"`
		Who              string  `json:"who"`
		Access           *string `json:"access"`
		MaxRows          *int    `json:"max_rows"`
		RowLimit         *int    `json:"row_limit"`
		ApproveOver      *int    `json:"approve_over"`
		WindowRows       *int    `json:"window_rows"`
		Window           *string `json:"window"`
		ActionsPerMinute *int    `json:"actions_per_minute"`
		Undo             *bool   `json:"undo"`
		LogReads         *bool   `json:"log_reads"`
		WindowReadRows   *int    `json:"window_read_rows"`
		WindowReadKB     *int    `json:"window_read_kb"`
	}
	if err := dec.Decode(&x); err != nil {
		return err
	}
	rule := Rule{Service: x.Service, Who: x.Who}
	g := Grant{Rule: n, MaxRows: DefaultMaxRows}
	var errs []string
	switch {
	case x.Access == nil:
		return fmt.Errorf(`no "access": %q (to read only) or %q (to read and change)`, AccessRead, AccessWrite)
	case *x.Access == AccessWrite:
		g.Write = true
	case *x.Access != AccessRead:
		return fmt.Errorf(`access %q: %q (to read only) or %q (to read and change)`, *x.Access, AccessRead, AccessWrite)
	}
	rule.Access = *x.Access
	if x.MaxRows != nil {
		if *x.MaxRows < 1 || *x.MaxRows > MaxMaxRows {
			errs = append(errs, fmt.Sprintf("max_rows %d: the rows one read gives, from 1 to %d", *x.MaxRows, MaxMaxRows))
		}
		rule.MaxRows, g.MaxRows = *x.MaxRows, *x.MaxRows
	}
	if x.LogReads != nil {
		rule.LogReads, g.LogReads = *x.LogReads, *x.LogReads
	}
	limited := x.WindowReadRows != nil || x.WindowReadKB != nil
	if limited {
		// Предел считается по квитанциям чтений: без них его нет.
		if x.LogReads != nil && !*x.LogReads {
			errs = append(errs, "log_reads: false with a limit of reads: the limit is counted by the receipts of the reads; leave log_reads out")
		}
		g.LogReads = true
	}
	if n := x.WindowReadRows; n != nil {
		switch {
		case *n < 1 || *n > MaxWindowRows:
			errs = append(errs, fmt.Sprintf("window_read_rows %d: the rows all reads may give in the window, from 1 to %d", *n, MaxWindowRows))
		case *n < g.MaxRows:
			errs = append(errs, fmt.Sprintf("window_read_rows %d is less than max_rows %d: one read could never give as many rows as max_rows lets it", *n, g.MaxRows))
		default:
			rule.WindowReadRows, g.ReadRows = *n, *n
		}
	}
	if n := x.WindowReadKB; n != nil {
		if *n < 1 || *n > MaxWindowReadKB {
			errs = append(errs, fmt.Sprintf("window_read_kb %d: the kilobytes all reads may give in the window, from 1 to %d", *n, MaxWindowReadKB))
		} else {
			rule.WindowReadKB, g.ReadKB = *n, *n
		}
	}
	if x.Window != nil {
		d, err := time.ParseDuration(*x.Window)
		if err != nil || d < MinWindow || d > MaxWindow {
			errs = append(errs, fmt.Sprintf("window %q: from 1m to 24h, such as \"1h\" or \"30m\"", *x.Window))
		} else {
			rule.Window, g.Window = *x.Window, d
		}
	}
	if !g.Write {
		switch {
		case limited && x.Window == nil:
			errs = append(errs, `window_read_rows and window_read_kb need window: in how long the reads are counted, such as "window": "1h"`)
		case !limited && x.Window != nil:
			errs = append(errs, fmt.Sprintf(`window: for "access": %q, or with window_read_rows or window_read_kb: a rule to read changes nothing`, AccessWrite))
		}
		var extra []string
		for _, w := range []struct {
			name string
			set  bool
		}{{"row_limit", x.RowLimit != nil}, {"approve_over", x.ApproveOver != nil}, {"window_rows", x.WindowRows != nil},
			{"actions_per_minute", x.ActionsPerMinute != nil}, {"undo", x.Undo != nil}} {
			if w.set {
				extra = append(extra, w.name)
			}
		}
		if len(extra) > 0 {
			errs = append(errs, fmt.Sprintf(`%s: for "access": %q only: a rule to read changes nothing`, strings.Join(extra, ", "), AccessWrite))
		}
		if len(errs) > 0 {
			return errors.New(strings.Join(errs, "; "))
		}
		r.own = append(r.own, Numbered{N: n, Rule: rule, Grant: g})
		return nil
	}
	if x.RowLimit == nil {
		errs = append(errs, fmt.Sprintf(`"access": %q needs row_limit: how many rows one action may change`, AccessWrite))
	} else if *x.RowLimit < 1 || *x.RowLimit > MaxRowLimit {
		errs = append(errs, fmt.Sprintf("row_limit %d: the rows one action may change, from 1 to %d", *x.RowLimit, MaxRowLimit))
	} else {
		rule.RowLimit, g.RowLimit = *x.RowLimit, *x.RowLimit
	}
	if n := x.ApproveOver; n != nil {
		switch {
		case *n < 0:
			errs = append(errs, fmt.Sprintf("approve_over %d: how many rows an action may change without a person's approval, 0 for none", *n))
		case x.RowLimit != nil && *n >= *x.RowLimit:
			errs = append(errs, fmt.Sprintf("approve_over %d is not less than row_limit %d: an action over row_limit is refused whatever a person says, so nothing would ever be put for approval", *n, *x.RowLimit))
		default:
			rule.ApproveOver, g.Approve, g.ApproveOver = n, true, *n
		}
	}
	if x.WindowRows == nil || x.Window == nil {
		errs = append(errs, fmt.Sprintf(`"access": %q needs window_rows and window: how many rows all actions may change in how long, such as "window_rows": 1000, "window": "1h"`, AccessWrite))
	}
	if x.WindowRows != nil {
		switch {
		case *x.WindowRows < 1 || *x.WindowRows > MaxWindowRows:
			errs = append(errs, fmt.Sprintf("window_rows %d: the rows all actions may change in the window, from 1 to %d", *x.WindowRows, MaxWindowRows))
		case x.RowLimit != nil && *x.WindowRows < *x.RowLimit:
			errs = append(errs, fmt.Sprintf("window_rows %d is less than row_limit %d: one action could never change as many rows as row_limit lets it", *x.WindowRows, *x.RowLimit))
		default:
			rule.WindowRows, g.WindowRows = *x.WindowRows, *x.WindowRows
		}
	}
	g.ActionsPerMinute = DefaultActionsPerMinute
	if x.ActionsPerMinute != nil {
		if *x.ActionsPerMinute < 1 || *x.ActionsPerMinute > MaxActionsPerMinute {
			errs = append(errs, fmt.Sprintf("actions_per_minute %d: from 1 to %d", *x.ActionsPerMinute, MaxActionsPerMinute))
		}
		rule.ActionsPerMinute, g.ActionsPerMinute = *x.ActionsPerMinute, *x.ActionsPerMinute
	}
	if x.Undo != nil {
		rule.Undo, g.Undo = *x.Undo, *x.Undo
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	r.own = append(r.own, Numbered{N: n, Rule: rule, Grant: g})
	return nil
}

func (r *Rules) known(name string) bool {
	_, ok := r.members[name]
	return ok
}

// aDay — предел в сутки числом: "50/day" → 50; "" → 0. Не от min до max или написано иначе —
// ошибка.
func aDay(s string, min, max int64) (int64, error) {
	if s == "" {
		return 0, nil
	}
	n, ok := strings.CutSuffix(s, "/day")
	v, err := strconv.ParseInt(n, 10, 64)
	if !ok || err != nil || v < min || v > max || n != strconv.FormatInt(v, 10) {
		return 0, errADay
	}
	return v, nil
}

var errADay = errors.New("not a number a day")

// validGroup — имя группы: 1–64 знака из латиницы, цифр и . _ -.
func validGroup(s string) bool { return s != All && users.ValidService(s) }

// validRoute — маршрут шлюза: «/» и 1–64 знака из строчной латиницы, цифр и
// . _ - (как llmgate.validRoutePath).
func validRoute(s string) bool {
	if len(s) < 2 || len(s) > 65 || s[0] != '/' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return s != "/." && s != "/.."
}
