// Package users — список сотрудников, общий для служб (DECISIONS п. 71):
// имя, SHA-256 личного токена и службы, куда человеку можно.
//
//	{"users": [
//	  {"name": "aigerim", "token_sha256": "d34b…", "access": ["llm", "pg-shop"]},
//	  {"name": "kim", "token_sha256": "7a1c…", "access": ["llm"]}
//	]}
//
// Каждая служба знает своё имя и пускает только тех, у кого оно есть в
// access: шлюз к моделям — "llm", esmcp — имя из своих настроек. Токен у
// сотрудника один на все службы, и имя в квитанциях всех служб одно: по нему
// запрос к модели сводится с действием его агента в базе. Новая служба —
// новое имя в access, а не новое поле.
//
// В файле — только кто может войти. Что человеку можно внутри службы (роль
// базы, таблицы, пределы), решают её настройки: человеку с другими правами —
// другая служба со своим именем. Исключение — страница руководителя
// (esview, шаг 2.3): department — отдел человека, sees — чьи отделы он видит
// на странице («*» — все); остальные службы их не читают.
//
//	{"name": "petrova", "token_sha256": "…", "access": ["view"], "department": "Продажи", "sees": ["Продажи"]}
//
// Доверенная служба (подключение Open WebUI, DECISIONS п. 104): запись с
// vouches — не человек, а программа, которая сама входит людей и в своём
// заголовке называет того, за кого шлёт запрос:
//
//	{"name": "webui", "token_sha256": "…", "access": ["llm", "pg-shop"], "vouches": "X-OpenWebUI-User-Email", "from": ["10.0.0.5"]}
//	{"name": "petrova", "token_sha256": "…", "access": ["llm"], "email": "petrova@office.kz"}
//
// Служба называет человека по email (Vouched), а не по имени: имя в
// квитанциях всех служб остаётся его логином, тем же, что у его личного
// токена, — запросы из чата сводятся с запросами из Claude Code. Email —
// согласие: без него служба человека не назовёт. Пускают двое: у службы и у
// человека эта служба в access, и срок не вышел ни у неё, ни у него. У службы
// нет отдела, sees и email: отделы — у людей, а служба не назовёт другую
// службу. from — адреса сервера службы, и он обязателен: её токен с другой
// машины — отказ. Токен службы лежит в её настройках, которые видит любой её
// администратор, а копия токена без привязки говорила бы за любого из любого
// места (DECISIONS п. 105).
//
// domain у службы (DECISIONS п. 107) — она называет и людей, которых в
// списке нет, с почтой этого домена: имя такого человека — почта до @
// строчными, без отдела, пускает его служба (её access и срок). Запись с тем
// же именем (человек с другой почтой, без почты, служба) — отказ, а не тихое
// совпадение. Без domain — только люди из списка, как раньше. groups и
// group_ids — заголовки, в которых служба называет группы человека и их
// номера (Open WebUI: {{USER_GROUPS}} и {{USER_GROUP_IDS}}; NamedGroups):
//
//	{"name": "webui", "token_sha256": "…", "access": ["llm"], "vouches": "X-OpenWebUI-User-Email", "from": ["10.0.0.5"],
//	 "domain": "office.kz", "groups": "X-OpenWebUI-User-Groups", "group_ids": "X-OpenWebUI-User-Group-Ids"}
//
// Агент без человека (DECISIONS п. 124) — запись с owner: программа с токеном,
// за которой никто не сидит (ночной скрипт, проверка по расписанию), и
// человек из этого же списка, который за неё отвечает:
//
//	{"name": "nightly-report", "token_sha256": "…", "access": ["llm", "pg-shop"], "owner": "ivanov"}
//
// Имя в квитанциях — её, а не человека: ночной скрипт с токеном Иванова писал
// бы его действия под Ивановым, которого за машиной не было. Ответственного в
// списке нет (его убрали) — агента не пускает ни одна служба, пока не назван
// другой: Entry.Orphan. Отдела у агента может не быть: правилам он тогда без
// отдела, а странице руководителя — из отдела ответственного (Departments).
//
// expires — срок токена (шаг 3.4): дата «2027-06-30» — токен подходит до
// конца этого дня по часам машины службы, время RFC 3339 — до этого мига.
// Срок вышел — токен не подходит ни в одной службе, человек остаётся в
// списке, пока его не уберут. Править файл — командами esgate users
// (edit.go): добавить, выпустить новый токен, убрать, выпустить списком.
//
// Файл перечитывается без перезапуска, как сертификат TLS (internal/tlsreload):
// не чаще раза в Every, при проверке токена. Строку убрали — токен перестаёт
// подходить во всех службах, что читают файл, с ближайшей проверки после
// Every.
package users

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Nikolay1994Kaz/evidencestore/internal/utf8file"
)

// Every — как часто файл сверяется со списком в работе: при проверке токена,
// если с прошлой сверки прошло не меньше.
const Every = 10 * time.Second

// TokenPrefix — начало каждого токена evidencestore: по нему фильтр шлюза
// узнаёт токен в тексте запроса (llmgate, FindSecret) и не пускает его в
// облако, а в квитанции заменяет. Токен лежит в окружении агента и в его
// настройках, и агент может прочесть их вслух: `env`, файл настроек.
const TokenPrefix = "estk_"

// maxFile — предел файла: сотни людей — десятки КиБ.
const maxFile = 4 << 20

// Entry — человек из списка, как его видит служба.
type Entry struct {
	Name    string
	Token   [sha256.Size]byte // SHA-256 токена
	Allowed bool              // в access есть эта служба
	// Access — все службы, куда человеку можно: странице руководителя по ним
	// видно, от кого шлюзу ждать запросов (п. 133).
	Access []string
	// Department — отдел человека; "" — без отдела. Sees — чьи отделы он
	// видит на странице руководителя (AllDepartments — все).
	Department string
	Sees       []string
	// Expires — до какого мига токен подходит; нулевое — без срока.
	// Expired — срок вышел к мигу проверки (Who, Person): тогда и Allowed
	// — false.
	Expires time.Time
	Expired bool
	// Vouches — у доверенной службы: заголовок, в котором она называет
	// человека (Vouched); "" — запись человека. Email — по нему доверенная
	// служба называет человека; "" — его не назовёт ни одна.
	Vouches string
	Email   string
	// From — у доверенной службы: с каких адресов её токен называет людей.
	From []netip.Prefix
	// Domain — у доверенной службы: почту какого домена она может назвать и
	// без записи в списке; "" — только людей из списка. Groups и GroupIDs —
	// её заголовки с группами человека и их номерами (NamedGroups); "" —
	// групп она не называет.
	Domain, Groups, GroupIDs string
	// Unlisted — человек, которого назвала служба, не из списка: у него
	// только имя (почта до @) и Email, пускает его служба (Vouched).
	Unlisted bool
	// Owner — у агента без человека (owner): кто за него отвечает, имя
	// человека из списка; "" — запись человека или доверенной службы. Orphan —
	// такого человека в списке нет: агента не пускает ни одна служба, и
	// Allowed — false.
	Owner  string
	Orphan bool
}

// AllDepartments — в sees: все отделы и люди без отдела.
const AllDepartments = "*"

// Имена страниц для людей в access: страница руководителя (esview) и страница
// одобрений (esapprove). Так их зовут, пока в настройках самой службы (service)
// не сказано иначе; установщики других имён не дают.
const (
	View    = "view"
	Approve = "approve"
)

// Pages делит access на страницы для людей, которые человек открывает в
// браузере, и остальное — шлюз и серверы MCP, куда с токеном ходят программы
// (DECISIONS, п. 146). Токен записи, у которой есть первые, в настройки программ
// не кладут: агент прочтёт его там и войдёт на страницу вместо человека.
func Pages(access []string) (pages, programs []string) {
	for _, a := range access {
		if a == View || a == Approve {
			pages = append(pages, a)
		} else {
			programs = append(programs, a)
		}
	}
	return pages, programs
}

// Options — что List делает, кроме чтения файла.
type Options struct {
	// Service — имя этой службы в access.
	Service string
	// Check — проверка нового списка сверх общей, при загрузке и при каждой
	// замене: у esmcp — имена и токены не те же, что у агентов из его
	// настроек; права на файл под Windows (winacl). Список, её не прошедший,
	// в работу не идёт. nil — без неё.
	Check func(people []Entry) error
	// Log — куда писать о замене и о том, почему она не принята; nil — никуда.
	Log *slog.Logger
	// Now — часы; nil — time.Now.
	Now func() time.Time
}

// List — список из файла. Токен сверяется со списком, прочитанным последним
// удачно. Не чаще раза в Every файл читается снова; изменился — новый список
// проверяется, как при загрузке, и идёт в работу. Файл не прочитался или
// список с ошибкой — в работе остаётся прежний; список не прошёл проверки
// службы (Options.Check) — в работе прежний без тех, чьи строки новый убрал
// или поменял (narrow, P-659). Причина — в журнал (строка на каждую новую),
// попытка — при следующей сверке.
type List struct {
	path string
	opts Options

	cur  atomic.Pointer[snapshot] // список в работе
	good *snapshot                // последний, прошедший проверку (под mu)

	mu      sync.Mutex // сверка: её ведёт одна проверка токена
	next    time.Time  // следующая сверка — не раньше
	lastErr string     // причина последнего отказа, уже записанная; "" — отказа нет
}

// snapshot — список, разобранный и проверенный.
type snapshot struct {
	sum    [sha256.Size]byte // хэш файла
	people []Entry
	// narrowed — не файл, а последний проверенный список без того, что новый,
	// не прошедший проверки, убрал или поменял: любой список, который
	// проверку пройдёт, заменяет его, даже тот же, что был до правки.
	narrowed bool
}

// checkError — новый список разобран, но проверки службы (Options.Check) не
// прошёл; people — каким он был.
type checkError struct {
	err    error
	people []Entry
}

func (e *checkError) Error() string { return e.err.Error() }
func (e *checkError) Unwrap() error { return e.err }

// Load читает и проверяет список; ошибка — служба не запускается.
func Load(path string, opts Options) (*List, error) {
	if !ValidService(opts.Service) {
		return nil, fmt.Errorf("users: service name %q: 1 to 64 letters, digits and . _ -", opts.Service)
	}
	if opts.Log == nil {
		opts.Log = slog.New(slog.DiscardHandler)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	l := &List{path: path, opts: opts}
	s, err := l.load()
	if err != nil {
		return nil, err
	}
	l.cur.Store(s)
	l.good = s
	l.next = opts.Now().Add(Every)
	n := allowed(s)
	if n == 0 {
		opts.Log.Warn("nobody on the users list may use this service: no one has its name in access", "file", path, "service", opts.Service, "people", len(s.people))
	} else {
		opts.Log.Info("users list loaded", "file", path, "service", opts.Service, "people", len(s.people), "allowed", n)
	}
	if v := vouching(s); len(v) > 0 {
		opts.Log.Info("services on the users list name the person behind each request, in their own header", "file", path, "service", opts.Service, "vouching", v)
	}
	l.sayExpired(s)
	l.sayOrphans(s)
	return l, nil
}

// vouching — доверенные службы, которых пускает эта служба, с их заголовками:
// в журнал при загрузке и при замене списка. Токен такой службы открывает
// дверь любому, у кого есть email в списке, и администратор должен видеть,
// что она есть.
func vouching(s *snapshot) []string {
	var out []string
	for _, e := range s.people {
		if e.Vouches != "" && e.Allowed {
			out = append(out, e.Name+" ("+e.Vouches+", from "+fromList(e.From)+")")
		}
	}
	return out
}

// sayExpired называет в журнале тех, кому служба доступна, но чей токен уже
// не подходит: срок вышел (при загрузке и при замене списка).
func (l *List) sayExpired(s *snapshot) {
	now := l.opts.Now()
	var names []string
	for _, e := range s.people {
		if e.Allowed && !e.Expires.IsZero() && !now.Before(e.Expires) {
			names = append(names, e.Name)
		}
	}
	if len(names) > 0 {
		l.opts.Log.Warn("tokens past their term: these people do not get in until they are given new ones (esgate users renew)", "file", l.path, "service", l.opts.Service, "people", names)
	}
}

// sayOrphans называет в журнале агентов, за которых никто не отвечает:
// человека из owner в списке нет (при загрузке и при замене списка). Иначе о
// вставшем ночном скрипте узнали бы утром, а отчего — не узнали бы.
func (l *List) sayOrphans(s *snapshot) {
	var names []string
	for _, e := range s.people {
		if e.Orphan {
			names = append(names, e.Name+" ("+e.Owner+")")
		}
	}
	if len(names) > 0 {
		l.opts.Log.Warn("nobody answers for these agents: the owner is not a person on the list, so no service lets them in until another owner is named (esgate users owner)", "file", l.path, "service", l.opts.Service, "agents", names)
	}
}

// Departments — чей отдел у каждого в списке people для страниц руководителя
// и одобрений: у человека — его, у агента без отдела — отдел ответственного:
// его запросы и действия видит тот, кто видит ответственного. Правилам
// (internal/policy) отдел агента — только свой: права по отделу человека его
// скрипту сами не достаются.
func Departments(people []Entry) map[string]string {
	out := make(map[string]string, len(people))
	for _, p := range people {
		out[p.Name] = p.Department
	}
	for _, p := range people {
		if p.Owner != "" && p.Department == "" {
			out[p.Name] = out[p.Owner]
		}
	}
	return out
}

// OwnAgents — агенты со своим токеном, за которых отвечает человек p из списка people
// (owner): их запросы и действия видит и он, в каком бы отделе они ни были (п. 154).
func OwnAgents(p Entry, people []Entry) (names []string) {
	for _, e := range people {
		if e.Owner != "" && e.Owner == p.Name {
			names = append(names, e.Name)
		}
	}
	return names
}

// Seen — кого человек p из списка people видит на страницах для людей (п. 81):
// all — всех, и людей без отдела, и тех, кого в списке нет; иначе names — себя, своих
// агентов (OwnAgents) и тех, чей отдел (Departments) есть в его sees.
func Seen(p Entry, people []Entry) (names map[string]bool, all bool) {
	if slices.Contains(p.Sees, AllDepartments) {
		return nil, true
	}
	names = map[string]bool{p.Name: true}
	for _, name := range OwnAgents(p, people) {
		names[name] = true
	}
	for name, d := range Departments(people) {
		if d != "" && slices.Contains(p.Sees, d) {
			names[name] = true
		}
	}
	return names, false
}

// Sees — видит ли человек p из списка people запросы и действия того, кого зовут
// name (Seen).
func Sees(p Entry, people []Entry) func(name string) bool {
	names, all := Seen(p, people)
	return func(name string) bool { return all || names[name] }
}

// Service — служба, чей это список: её имя в access.
func (l *List) Service() string { return l.opts.Service }

// Who — чей токен: name == "" — токена нет в списке; allowed — этому
// человеку можно в эту службу. Сверяются все записи, без раннего выхода:
// время ответа не говорит, близок ли токен к чьему-то.
//
// Срок токена вышел — allowed == false, как у человека без доступа.
func (l *List) Who(token string) (name string, allowed bool) {
	e, ok := l.Person(token)
	if !ok {
		return "", false
	}
	return e.Name, e.Allowed
}

// Person — человек, чей это токен: ok == false — токена нет в списке.
// Сверяются все записи, без раннего выхода: время ответа не говорит, близок
// ли токен к чьему-то. Срок токена вышел — Expired, и Allowed — false.
func (l *List) Person(token string) (e Entry, ok bool) {
	l.sweep()
	if token == "" {
		return Entry{}, false
	}
	sum := sha256.Sum256([]byte(token))
	for _, p := range l.cur.Load().people {
		if subtle.ConstantTimeCompare(sum[:], p.Token[:]) == 1 {
			e, ok = p, true
		}
	}
	if ok && !e.Expires.IsZero() && !l.opts.Now().Before(e.Expires) {
		e.Expired, e.Allowed = true, false
	}
	return e.clone(), ok
}

// clone — копия записи: списки внутри неё список в работе больше не держат.
func (e Entry) clone() Entry {
	e.Access, e.Sees, e.From = slices.Clone(e.Access), slices.Clone(e.Sees), slices.Clone(e.From)
	return e
}

// Can — человеку можно в службу service: она в его access и это не доверенная
// служба и не агент без человека (Owner), а человек. Срок токена здесь не в
// счёт (Expires).
func (e Entry) Can(service string) bool {
	return e.Vouches == "" && e.Owner == "" && slices.Contains(e.Access, service)
}

// People — список в работе: все люди, с отделами (копия). Expired — срок
// токена вышел; Allowed при этом — как в access: доступ у человека есть, войти
// ему не с чем.
func (l *List) People() []Entry {
	l.sweep()
	people := slices.Clone(l.cur.Load().people)
	now := l.opts.Now()
	for i := range people {
		people[i] = people[i].clone()
		if !people[i].Expires.IsZero() && !now.Before(people[i].Expires) {
			people[i].Expired = true
		}
	}
	return people
}

// Виды отказа Vouched (errors.Is): по ним служба выбирает ответ и строку
// журнала.
var (
	// ErrNotVouching — токена нет в списке или он не доверенной службы: её
	// заголовок для такого токена ничего не значит, отправитель — держатель
	// токена (Person).
	ErrNotVouching = errors.New("not the token of a service that vouches for people")
	// ErrNotFrom — токен службы пришёл не с её адреса (from): держатель
	// токена — не служба, а тот, к кому попала его копия.
	ErrNotFrom = errors.New("the service's token came from an address not on its from list")
	// ErrNotNamed — служба не назвала человека: заголовка нет, он пуст или в
	// нём не email.
	ErrNotNamed = errors.New("the service named nobody")
	// ErrNotListed — email, который назвала служба, ни у кого в списке, а
	// людей без записи она не называет (у неё нет domain).
	ErrNotListed = errors.New("nobody on the users list has this email")
	// ErrForeignDomain — email, которого нет в списке, не домена службы.
	ErrForeignDomain = errors.New("the email is not of the service's domain")
	// ErrBadName — почта до @ человека без записи — не имя списка.
	ErrBadName = errors.New("the email does not make a name")
	// ErrNameTaken — имя из почты человека без записи уже в списке: у
	// человека с другой почтой или без неё, у службы.
	ErrNameTaken = errors.New("the name the email makes is on the users list")
	// ErrNoAccess — этой службы нет в access у доверенной службы или у
	// человека.
	ErrNoAccess = errors.New("no access to this service")
	// ErrTermEnded — срок вышел у доверенной службы или у человека.
	ErrTermEnded = errors.New("the term ended")
)

// VouchError — отказ Vouched: кто ручался, кого назвал, почему нет. Текст —
// для ответа клиенту и для журнала.
type VouchError struct {
	Kind    error     // вид отказа: одна из Err… выше
	Service string    // эта служба — её имя в access
	Via     string    // доверенная служба; "" — токен не её (ErrNotVouching)
	Header  string    // заголовок, в котором служба называет человека
	Named   string    // что служба в нём прислала; длинное — обрезано
	Person  string    // кого назвала; "" — никого, или отказ самой службе
	Ended   time.Time // ErrTermEnded: когда вышел срок
	Remote  string    // ErrNotFrom: откуда пришёл токен
	Domain  string    // ErrForeignDomain: домен службы
	Taken   string    // ErrNameTaken: чьё это имя в списке
}

func (e *VouchError) Error() string {
	who := e.Person
	if who == "" {
		who = "the service " + e.Via
	}
	switch e.Kind {
	case ErrNotFrom:
		return fmt.Sprintf("the token of the service %s came from %s, an address it may not come from", e.Via, e.Remote)
	case ErrNotNamed:
		if e.Named == "" {
			return fmt.Sprintf("%s did not name the person: its %s header is missing or empty", e.Via, e.Header)
		}
		return fmt.Sprintf("%s did not name the person: its %s header holds %q, not an email", e.Via, e.Header, e.Named)
	case ErrNotListed:
		return fmt.Sprintf("%s named %s, and nobody on the users list has this email", e.Via, e.Named)
	case ErrForeignDomain:
		return fmt.Sprintf("%s named %s: nobody on the users list has this email, and of people not on the list %s may name only those with an email of %s", e.Via, e.Named, e.Via, e.Domain)
	case ErrBadName:
		return fmt.Sprintf("%s named %s, who is not on the users list, and the part of the email before @ is not a name the list takes (1 to 128 Latin letters, digits and . _ -)", e.Via, e.Named)
	case ErrNameTaken:
		return fmt.Sprintf("%s named %s, who is not on the users list, and the list has %s with another email or none: the name in the receipts would be someone else's", e.Via, e.Named, e.Taken)
	case ErrNoAccess:
		return fmt.Sprintf("%s may not use %s", who, e.Service)
	case ErrTermEnded:
		return fmt.Sprintf("the term of %s ended at %s", who, e.Ended.Format("2006-01-02 15:04"))
	}
	return e.Kind.Error()
}

func (e *VouchError) Unwrap() error { return e.Kind }

// Vouched — человек, за которого ручается доверенная служба: token — её
// токен, named — что она прислала в своём заголовке (Entry.Vouches), remote —
// откуда пришёл запрос (RemoteAddr: «10.0.0.5:51234» или голый адрес); via —
// имя службы. Адрес сверяется с from первым: держателю копии токена список
// не отвечает ничего, кроме отказа. Человек — тот, у кого email совпал с named без учёта регистра
// (Open WebUI пишет email, как его дал вход); пробелы по краям снимаются.
// Такого нет, а у службы есть domain, — человек без записи (unlisted,
// Entry.Unlisted).
// Пускают двое: у службы и у человека эта служба в access, и срок не вышел
// ни у неё, ни у него. Оба берутся из одного списка: замена списка посреди
// проверки их не разведёт. Токен сверяется со всеми записями без раннего
// выхода, как в Person.
//
// Отказ — *VouchError, вид — errors.Is с Err… выше.
func (l *List) Vouched(token, named, remote string) (person Entry, via string, err error) {
	l.sweep()
	s := l.cur.Load()
	now := l.opts.Now()
	var svc Entry
	found := false
	if token != "" {
		sum := sha256.Sum256([]byte(token))
		for _, p := range s.people {
			if subtle.ConstantTimeCompare(sum[:], p.Token[:]) == 1 {
				svc, found = p, true
			}
		}
	}
	if !found || svc.Vouches == "" {
		return Entry{}, "", &VouchError{Kind: ErrNotVouching, Service: l.opts.Service}
	}
	e := &VouchError{Service: l.opts.Service, Via: svc.Name, Header: svc.Vouches}
	if !svc.Admits(remote) {
		e.Kind, e.Remote = ErrNotFrom, clip(remote, 64)
		return Entry{}, "", e
	}
	switch {
	case termEnded(svc, now):
		e.Kind, e.Ended = ErrTermEnded, svc.Expires
		return Entry{}, "", e
	case !svc.Allowed:
		e.Kind = ErrNoAccess
		return Entry{}, "", e
	}
	named = strings.TrimSpace(named)
	if !ValidEmail(named) {
		e.Kind, e.Named = ErrNotNamed, clip(named, 128)
		return Entry{}, "", e
	}
	e.Named = named
	var p Entry
	matched := false
	for _, c := range s.people {
		// Email у службы список не пропускает (parse); проверка здесь —
		// чтобы служба не назвала службу и при другом пути записи в список.
		if c.Vouches == "" && strings.EqualFold(c.Email, named) {
			p, matched = c, true
		}
	}
	switch {
	case !matched && svc.Domain != "":
		p, err := unlisted(s.people, svc, named, e)
		if err != nil {
			return Entry{}, "", err
		}
		return p, svc.Name, nil
	case !matched:
		e.Kind = ErrNotListed
	case termEnded(p, now):
		e.Kind, e.Person, e.Ended = ErrTermEnded, p.Name, p.Expires
	case !p.Allowed:
		e.Kind, e.Person = ErrNoAccess, p.Name
	default:
		p.Sees = slices.Clone(p.Sees)
		return p, svc.Name, nil
	}
	return Entry{}, "", e
}

// unlisted — человек, которого служба svc назвала по named, а в списке этого
// email нет: пускается, только если почта домена службы. Имя — почта до @
// строчными. Запись с тем же именем в списке (человек с другой почтой или
// без неё, служба) — отказ: имя в квитанциях — одного человека, и чужой ящик
// с тем же началом не пишет под ним.
func unlisted(people []Entry, svc Entry, named string, e *VouchError) (Entry, error) {
	local, domain, _ := strings.Cut(named, "@") // ValidEmail: @ одна
	if !strings.EqualFold(domain, svc.Domain) {
		e.Kind, e.Domain = ErrForeignDomain, svc.Domain
		return Entry{}, e
	}
	name := strings.ToLower(local)
	if !ValidName(name) {
		e.Kind = ErrBadName
		return Entry{}, e
	}
	for _, c := range people {
		if strings.EqualFold(c.Name, name) {
			e.Kind, e.Taken = ErrNameTaken, c.Name
			return Entry{}, e
		}
	}
	return Entry{Name: name, Email: named, Allowed: true, Unlisted: true}, nil
}

// Unlisted — кого служба svc пустила бы по почте named, которой нет ни у кого
// в списке people (esgate policy can): у службы domain, почта — его, имя
// (почта до @ строчными) — ничьё в списке. Доступ и срок самой службы —
// забота вызывающего. Отказ — *VouchError, как у Vouched.
func Unlisted(people []Entry, svc Entry, named, service string) (Entry, error) {
	named = strings.TrimSpace(named)
	e := &VouchError{Service: service, Via: svc.Name, Header: svc.Vouches, Named: named}
	switch {
	case svc.Vouches == "":
		e.Kind = ErrNotVouching
		return Entry{}, e
	case !ValidEmail(named):
		e.Kind = ErrNotNamed
		return Entry{}, e
	case svc.Domain == "":
		e.Kind = ErrNotListed
		return Entry{}, e
	}
	return unlisted(people, svc, named, e)
}

// Admits — запрос этой записи с адреса remote (RemoteAddr: «10.0.0.5:51234»
// или голый адрес) принимается: у доверенной службы — только с адресов её
// from, у человека — откуда угодно. Токен службы с другой машины — копия,
// а не служба (п. 105): так его сверяют все, кто пускает службу, и те, кто
// пускает её как её саму, без человека из заголовка (esmcp, P-866).
func (e Entry) Admits(remote string) bool {
	if e.Vouches == "" {
		return true
	}
	a, ok := addrOf(remote)
	return ok && slices.ContainsFunc(e.From, func(n netip.Prefix) bool { return n.Contains(a) })
}

// termEnded — срок записи вышел к мигу now.
func termEnded(e Entry, now time.Time) bool {
	return !e.Expires.IsZero() && !now.Before(e.Expires)
}

// clip — s не длиннее n байт, без разрезанной буквы; обрезанное — с «…».
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// ParseFrom — элемент from: адрес (10.0.0.5, fd00::5) или подсеть
// (10.0.0.0/24); адрес — подсеть из него одного. IPv4 в записи IPv6
// (::ffff:10.0.0.5) — как IPv4, зона IPv6 не в счёт.
func ParseFrom(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		if a := p.Addr(); a.Is4In6() {
			if p.Bits() < 96 {
				return netip.Prefix{}, fmt.Errorf("%s: wider than the IPv4 space it is written in", s)
			}
			p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap() // зону PrefixFrom отбрасывает сам
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// addrOf — адрес из RemoteAddr запроса («10.0.0.5:51234», «[::1]:51234») или
// голый адрес; IPv4 в записи IPv6 — как IPv4, без зоны.
func addrOf(remote string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(remote)
	if err != nil {
		ap, err := netip.ParseAddrPort(remote)
		if err != nil {
			return netip.Addr{}, false
		}
		a = ap.Addr()
	}
	return a.Unmap().WithZone(""), true
}

// fromList — from строкой для журнала: «10.0.0.5, 10.0.1.0/24».
func fromList(from []netip.Prefix) string {
	s := make([]string, len(from))
	for i, n := range from {
		if n.IsSingleIP() {
			s[i] = n.Addr().String()
		} else {
			s[i] = n.String()
		}
	}
	return strings.Join(s, ", ")
}

// sweep сверяет файл со списком в работе, если подошёл срок. Сверку ведёт
// одна проверка; пришедшие в это время её не ждут и берут список в работе.
func (l *List) sweep() {
	if !l.mu.TryLock() {
		return
	}
	defer l.mu.Unlock()
	now := l.opts.Now()
	if now.Before(l.next) {
		return
	}
	l.next = now.Add(Every)
	old := l.cur.Load()
	s, err := l.load()
	var refused *checkError
	switch {
	case errors.As(err, &refused):
		// Отзыв токена, снятый доступ, другой отдел — и тогда, когда правку в
		// целом служба не приняла: иначе отозванный ею токен работал бы до
		// исправления списка, а esgate users revoke обещает «за 10 с во
		// всех службах» (P-659).
		n, off := narrow(l.good, refused.people)
		l.cur.Store(n)
		if err.Error() != l.lastErr {
			l.opts.Log.Error("users list not taken into use: it fails this service's check. Until it is corrected, whoever it takes off or changes does not get in, and whoever it adds waits",
				"file", l.path, "err", err, "not_let_in", off)
		}
		l.lastErr = err.Error()
	case err != nil:
		if err.Error() != l.lastErr {
			l.opts.Log.Error("users list not reloaded: the previous one stays in use, and whoever was taken off it still gets in", "file", l.path, "err", err)
		}
		l.lastErr = err.Error()
	case s.sum != old.sum || old.narrowed:
		l.lastErr = ""
		l.cur.Store(s)
		l.good = s
		in, out := changes(old, s)
		l.opts.Log.Info("users list reloaded", "file", l.path, "service", l.opts.Service, "people", len(s.people), "allowed", allowed(s), "now_allowed", in, "no_longer_allowed", out)
		if allowed(s) == 0 {
			l.opts.Log.Warn("nobody on the users list may use this service: no one has its name in access", "file", l.path, "service", l.opts.Service)
		}
		if v := vouching(s); !slices.Equal(v, vouching(old)) {
			l.opts.Log.Info("the services that name the person behind each request changed", "file", l.path, "service", l.opts.Service, "vouching", v)
		}
		l.sayExpired(s)
		l.sayOrphans(s)
	case l.lastErr != "":
		l.lastErr = ""
		l.opts.Log.Info("users list read again: the list in use did not change", "file", l.path)
	}
}

// load читает файл и проверяет список.
func (l *List) load() (*snapshot, error) {
	f, err := os.Open(l.path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxFile {
		return nil, fmt.Errorf("%s: larger than %d bytes", l.path, maxFile)
	}
	people, err := parse(raw, l.opts.Service)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", l.path, err)
	}
	if l.opts.Check != nil {
		if err := l.opts.Check(people); err != nil {
			return nil, &checkError{err: err, people: people}
		}
	}
	return &snapshot{sum: sha256.Sum256(raw), people: people}, nil
}

// narrow — список в работе, пока новый не проходит проверки службы:
// последний проверенный (good) без тех, чьи строки новый убрал или поменял, —
// они не входят сразу; кого новый добавил, тот ждёт исправления. Срок токена
// — более ранний из двух, access — общее у двух: снятый доступ к другой службе
// виден сразу, добавленный ждёт. off — кого служба пускала и теперь не пускает.
func narrow(good *snapshot, now []Entry) (n *snapshot, off []string) {
	byName := make(map[string]Entry, len(now))
	for _, e := range now {
		byName[e.Name] = e
	}
	n = &snapshot{sum: good.sum, narrowed: true}
	for _, e := range good.people {
		if c, ok := byName[e.Name]; ok && sameLine(e, c) {
			if !c.Expires.IsZero() && (e.Expires.IsZero() || c.Expires.Before(e.Expires)) {
				e.Expires = c.Expires
			}
			e.Access = slices.DeleteFunc(slices.Clone(e.Access), func(s string) bool { return !slices.Contains(c.Access, s) })
			n.people = append(n.people, e)
			continue
		}
		if e.Allowed {
			off = append(off, e.Name)
		}
	}
	return n, off
}

// sameLine — строка списка та же, кроме срока токена.
func sameLine(a, b Entry) bool {
	return a.Name == b.Name && a.Token == b.Token && a.Allowed == b.Allowed && a.Department == b.Department && slices.Equal(a.Sees, b.Sees) &&
		a.Vouches == b.Vouches && a.Email == b.Email && slices.Equal(a.From, b.From) && a.Domain == b.Domain && a.Groups == b.Groups && a.GroupIDs == b.GroupIDs &&
		a.Owner == b.Owner
}

// Person — строка файла.
type Person struct {
	Name       string   `json:"name"`
	Token      string   `json:"token_sha256"`
	Access     []string `json:"access"`
	Vouches    string   `json:"vouches,omitempty"`
	From       []string `json:"from,omitempty"`
	Email      string   `json:"email,omitempty"`
	Owner      string   `json:"owner,omitempty"`
	Department string   `json:"department,omitempty"`
	Sees       []string `json:"sees,omitempty"`
	Expires    string   `json:"expires,omitempty"`
	Domain     string   `json:"domain,omitempty"`
	Groups     string   `json:"groups,omitempty"`
	GroupIDs   string   `json:"group_ids,omitempty"`
}

// parse разбирает файл: неизвестное поле, повтор имени или токена, имя
// службы не по правилам — ошибка, а не молча пропущенная строка: опечатка в
// списке доступа закрыла бы или открыла службу без следа.
func parse(raw []byte, service string) ([]Entry, error) {
	raw, err := utf8file.Text(raw)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var f struct {
		Users []Person `json:"users"`
	}
	if err := dec.Decode(&f); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("text after the list")
	}
	if f.Users == nil {
		return nil, errors.New(`no "users" list`)
	}
	var errs []error
	names := map[string]bool{}
	emails := map[string]string{} // email строчными → чей
	tokens := map[[sha256.Size]byte]string{}
	empty := sha256.Sum256(nil)
	people := make([]Entry, 0, len(f.Users))
	for i, p := range f.Users {
		at := fmt.Sprintf("users[%d] (%s)", i, p.Name)
		if !ValidName(p.Name) {
			errs = append(errs, fmt.Errorf("users[%d]: name %q: 1 to 128 Latin letters, digits and . _ @ -", i, p.Name))
		}
		if names[p.Name] {
			errs = append(errs, fmt.Errorf("%s: the name is on the list twice", at))
		}
		names[p.Name] = true
		var e Entry
		h, err := hex.DecodeString(p.Token)
		switch {
		case err != nil || len(h) != sha256.Size:
			errs = append(errs, fmt.Errorf("%s: token_sha256 must be 64 hex characters (esgate -new-token prints one)", at))
		case bytes.Equal(h, empty[:]):
			errs = append(errs, fmt.Errorf("%s: token_sha256 is the hash of an empty token", at))
		default:
			copy(e.Token[:], h)
			if other, ok := tokens[e.Token]; ok {
				errs = append(errs, fmt.Errorf("%s: the same token as %s: each person needs a token of their own", at, other))
			}
			tokens[e.Token] = p.Name
		}
		for _, s := range p.Access {
			if !ValidService(s) {
				errs = append(errs, fmt.Errorf("%s: access %q: a service name is 1 to 64 letters, digits and . _ -", at, s))
			}
		}
		if p.Department != "" && !ValidDepartment(p.Department) {
			errs = append(errs, fmt.Errorf("%s: department %q: 1 to 64 letters, digits, spaces and . _ - ( ), without spaces at the ends", at, p.Department))
		}
		for _, d := range p.Sees {
			if d != AllDepartments && !ValidDepartment(d) {
				errs = append(errs, fmt.Errorf(`%s: sees %q: a department (1 to 64 letters, digits, spaces and . _ - ( )) or "*" for all`, at, d))
			}
		}
		if p.Expires != "" {
			t, err := ParseExpires(p.Expires)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", at, err))
			}
			e.Expires = t
		}
		// Email — ключ, по которому служба называет человека: один email у
		// двоих (и с разницей в регистре — служба пишет его как придётся) —
		// служба называла бы, неизвестно кого.
		if p.Email != "" {
			switch other, twice := emails[strings.ToLower(p.Email)]; {
			case !ValidEmail(p.Email):
				errs = append(errs, fmt.Errorf("%s: email %q: a mailbox such as petrova@office.kz, up to 254 characters", at, p.Email))
			case twice:
				errs = append(errs, fmt.Errorf("%s: email %q is %s's too (letter case aside): a service naming it would not say whom", at, p.Email, other))
			default:
				emails[strings.ToLower(p.Email)] = p.Name
			}
		}
		if p.Owner != "" {
			errs = append(errs, ownerErrors(at, p)...)
		}
		if p.Vouches != "" {
			switch {
			case !ValidHeader(p.Vouches):
				errs = append(errs, fmt.Errorf("%s: vouches %q: the name of a header, 1 to 64 Latin letters, digits, - and _", at, p.Vouches))
			case reservedHeader(p.Vouches):
				errs = append(errs, fmt.Errorf("%s: vouches %q: HTTP, a proxy or a client's login sets this header, not the service", at, p.Vouches))
			}
			if p.Department != "" || len(p.Sees) > 0 {
				errs = append(errs, fmt.Errorf("%s: a service that vouches for people has no department and no sees: those are people's", at))
			}
			if p.Email != "" {
				errs = append(errs, fmt.Errorf("%s: a service that vouches for people has no email: one service may not name another", at))
			}
			if len(p.From) == 0 {
				errs = append(errs, fmt.Errorf("%s: a service that vouches for people needs from, the addresses of its server: a copy of its token would speak for anyone from anywhere", at))
			}
			if p.Domain != "" && !ValidDomain(p.Domain) {
				errs = append(errs, fmt.Errorf("%s: domain %q: the domain of the company's email, such as office.kz", at, p.Domain))
			}
			errs = append(errs, groupHeaders(at, p)...)
		} else {
			if len(p.From) > 0 {
				errs = append(errs, fmt.Errorf("%s: from is for a service that vouches for people (vouches)", at))
			}
			if p.Domain != "" || p.Groups != "" || p.GroupIDs != "" {
				errs = append(errs, fmt.Errorf("%s: domain, groups and group_ids are for a service that vouches for people (vouches)", at))
			}
		}
		for _, f := range p.From {
			n, err := ParseFrom(f)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: from %q: an address or a subnet of the service's server, such as 10.0.0.5 or 10.0.0.0/24", at, f))
				continue
			}
			e.From = append(e.From, n)
		}
		e.Name, e.Allowed, e.Access = p.Name, slices.Contains(p.Access, service), slices.Clone(p.Access)
		e.Vouches, e.Email = p.Vouches, p.Email
		e.Domain, e.Groups, e.GroupIDs = strings.ToLower(p.Domain), p.Groups, p.GroupIDs
		e.Department, e.Sees = p.Department, slices.Clone(p.Sees)
		e.Owner = p.Owner
		people = append(people, e)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	orphans(people)
	return people, nil
}

// ownerErrors — ошибки записи агента без человека (owner): за себя не
// отвечают, и того, что бывает только у человека или службы, у агента нет.
func ownerErrors(at string, p Person) []error {
	var errs []error
	if !ValidName(p.Owner) {
		errs = append(errs, fmt.Errorf("%s: owner %q: the name of the person on this list who answers for the agent", at, p.Owner))
	}
	if p.Owner == p.Name {
		errs = append(errs, fmt.Errorf("%s: owner names the agent itself: a person answers for it", at))
	}
	if p.Vouches != "" {
		errs = append(errs, fmt.Errorf("%s: owner is for an agent nobody sits behind; a service that vouches names the person behind each request", at))
	}
	if p.Email != "" {
		errs = append(errs, fmt.Errorf("%s: an agent with an owner has no email: a service that vouches for people may not name a program", at))
	}
	if len(p.Sees) > 0 {
		errs = append(errs, fmt.Errorf("%s: an agent with an owner has no sees: the manager's page is for people", at))
	}
	return errs
}

// orphans отмечает агентов, за которых никто не отвечает: owner — не человек
// из этого списка (его убрали; или там служба или другой агент). Это не
// ошибка файла: с ошибкой в работе остался бы прежний список, и токен
// уволенного, которого из-за его скрипта «не убрать», работал бы дальше.
// Останавливается скрипт, а не отзыв.
func orphans(people []Entry) {
	person := map[string]bool{}
	for _, p := range people {
		if p.Owner == "" && p.Vouches == "" {
			person[p.Name] = true
		}
	}
	for i := range people {
		if e := &people[i]; e.Owner != "" && !person[e.Owner] {
			e.Orphan, e.Allowed = true, false
		}
	}
}

// groupHeaders проверяет заголовки групп службы: оба или ни одного (без
// номеров запятую в названии не поймать, NamedGroups), имена заголовков —
// как у vouches, все три разные.
func groupHeaders(at string, p Person) []error {
	if p.Groups == "" && p.GroupIDs == "" {
		return nil
	}
	if p.Groups == "" || p.GroupIDs == "" {
		return []error{fmt.Errorf("%s: groups and group_ids go together: without the numbers of the groups a comma in a group's name cannot be caught", at)}
	}
	var errs []error
	for _, h := range [][2]string{{"groups", p.Groups}, {"group_ids", p.GroupIDs}} {
		switch {
		case !ValidHeader(h[1]):
			errs = append(errs, fmt.Errorf("%s: %s %q: the name of a header, 1 to 64 Latin letters, digits, - and _", at, h[0], h[1]))
		case reservedHeader(h[1]):
			errs = append(errs, fmt.Errorf("%s: %s %q: HTTP, a proxy or a client's login sets this header, not the service", at, h[0], h[1]))
		}
	}
	if strings.EqualFold(p.Groups, p.GroupIDs) || strings.EqualFold(p.Groups, p.Vouches) || strings.EqualFold(p.GroupIDs, p.Vouches) {
		errs = append(errs, fmt.Errorf("%s: vouches, groups and group_ids are three different headers", at))
	}
	return errs
}

// allowed — сколько людей пускает служба.
func allowed(s *snapshot) int {
	n := 0
	for _, e := range s.people {
		if e.Allowed {
			n++
		}
	}
	return n
}

// changes — кого служба стала пускать и кого перестала: в журнал, при замене.
// Сменился только токен — в обоих списках.
func changes(old, cur *snapshot) (in, out []string) {
	was := map[string][sha256.Size]byte{}
	for _, e := range old.people {
		if e.Allowed {
			was[e.Name] = e.Token
		}
	}
	is := map[string][sha256.Size]byte{}
	for _, e := range cur.people {
		if e.Allowed {
			is[e.Name] = e.Token
		}
	}
	for name, tok := range is {
		if t, ok := was[name]; !ok || t != tok {
			in = append(in, name)
		}
	}
	for name, tok := range was {
		if t, ok := is[name]; !ok || t != tok {
			out = append(out, name)
		}
	}
	slices.Sort(in)
	slices.Sort(out)
	return in, out
}

// ParseExpires — срок токена из файла: дата «2027-06-30» — токен подходит
// до конца этого дня по часам машины службы; время RFC 3339 — до этого мига.
func ParseExpires(s string) (time.Time, error) {
	if t, err := time.ParseInLocation(time.DateOnly, s, time.Local); err == nil {
		return t.AddDate(0, 0, 1), nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("expires %q: a date (2027-06-30: the token works to the end of that day) or a time (2027-06-30T18:00:00+05:00)", s)
}

// ValidName — имя человека: 1–128 знаков из латиницы, цифр и . _ @ -. Оно
// идёт в квитанции всех служб, в журналы и в имя соединения с базой.
func ValidName(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '@' || c == '-') {
			return false
		}
	}
	return true
}

// ValidDepartment — имя отдела: 1–64 знака из букв (любого языка), цифр,
// пробела и . _ - ( ), без пробела по краям. Оно идёт на страницу и в
// журнал просмотров.
func ValidDepartment(s string) bool {
	if s == "" || utf8.RuneCountInString(s) > 64 || strings.TrimSpace(s) != s || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == ' ' || r == '.' || r == '_' || r == '-' || r == '(' || r == ')') {
			return false
		}
	}
	return true
}

// ValidService — имя службы в access: 1–64 знака из латиницы, цифр и . _ -.
func ValidService(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// ValidEmail — email, по которому доверенная служба называет человека: до 254
// знаков, одна @; до неё — до 64 знаков из латиницы, цифр и
// ! # $ % & ' * + / = ? ^ _ ` { | } ~ - с точками между ними (dot-atom RFC
// 5322), после — имя домена из латиницы, цифр и - с точками между частями.
// Он идёт в журналы и в ответ об отказе.
func ValidEmail(s string) bool {
	if len(s) > 254 {
		return false
	}
	local, domain, ok := strings.Cut(s, "@")
	return ok && len(local) <= 64 && dotAtom(local, "!#$%&'*+/=?^_`{|}~-") && dotAtom(domain, "-")
}

// ValidDomain — домен почты службы (domain): до 253 знаков, части через
// точку из латиницы, цифр и -, как после @ в ValidEmail.
func ValidDomain(s string) bool { return len(s) <= 253 && dotAtom(s, "-") }

// dotAtom — части через точку, ни одной пустой (пустая строка — одна пустая
// часть), из латиницы, цифр и extra.
func dotAtom(s, extra string) bool {
	for part := range strings.SplitSeq(s, ".") {
		if part == "" {
			return false
		}
		for i := 0; i < len(part); i++ {
			c := part[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(extra, c) >= 0) {
				return false
			}
		}
	}
	return true
}

// ValidHeader — имя заголовка для vouches: 1–64 знака из латиницы, цифр, - и _.
func ValidHeader(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// reservedHeader — заголовок, который не годится под vouches: его ставит не
// служба, а HTTP и посредники (Host, Forwarded, X-Forwarded-*), вход клиента
// или шлюза (Authorization, Cookie; x-es-token и x-es-user — заголовки esgate
// по умолчанию), браузер (Origin, Sec-*) или протокол MCP (Mcp-*). Человек,
// названный в таком заголовке, был бы назван не службой.
func reservedHeader(name string) bool {
	n := strings.ToLower(name)
	switch n {
	case "authorization", "proxy-authorization", "cookie", "host", "origin", "referer", "user-agent",
		"connection", "upgrade", "te", "trailer", "keep-alive", "transfer-encoding", "forwarded", "x-real-ip",
		"x-api-key", "api-key", "x-es-token", "x-es-user":
		return true
	}
	for _, p := range []string{"content-", "accept", "x-forwarded-", "proxy-", "sec-", "mcp-"} {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// NewToken — новый токен (TokenPrefix и 32 случайных байта в base64url) и
// его SHA-256 для token_sha256. Токен отдают человеку, хэш кладут в список.
func NewToken() (token, sum string) {
	b := make([]byte, 32)
	rand.Read(b)
	token = TokenPrefix + base64.RawURLEncoding.EncodeToString(b)
	h := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(h[:])
}

// ID — короткий след токена для квитанции: начало его token_sha256 в
// списке. Сам токен из него не восстановить, а запись в списке — найти.
func ID(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:6])
}
