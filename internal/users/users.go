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
	// Department — отдел человека; "" — без отдела. Sees — чьи отделы он
	// видит на странице руководителя (AllDepartments — все).
	Department string
	Sees       []string
	// Expires — до какого мига токен подходит; нулевое — без срока.
	// Expired — срок вышел к мигу проверки (Who, Person): тогда и Allowed
	// — false.
	Expires time.Time
	Expired bool
}

// AllDepartments — в sees: все отделы и люди без отдела.
const AllDepartments = "*"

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
// проверяется, как при загрузке, и идёт в работу. Файл не прочитался, список
// с ошибкой, проверка не пройдена — в работе остаётся прежний, причина — в
// журнал (строка на каждую новую причину), попытка — при следующей сверке.
type List struct {
	path string
	opts Options

	cur atomic.Pointer[snapshot] // список в работе

	mu      sync.Mutex // сверка: её ведёт одна проверка токена
	next    time.Time  // следующая сверка — не раньше
	lastErr string     // причина последнего отказа, уже записанная; "" — отказа нет
}

// snapshot — список, разобранный и проверенный.
type snapshot struct {
	sum    [sha256.Size]byte // хэш файла
	people []Entry
}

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
	l.next = opts.Now().Add(Every)
	n := allowed(s)
	if n == 0 {
		opts.Log.Warn("nobody on the users list may use this service: no one has its name in access", "file", path, "service", opts.Service, "people", len(s.people))
	} else {
		opts.Log.Info("users list loaded", "file", path, "service", opts.Service, "people", len(s.people), "allowed", n)
	}
	l.sayExpired(s)
	return l, nil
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
	e.Sees = slices.Clone(e.Sees)
	return e, ok
}

// People — список в работе: все люди, с отделами (копия).
func (l *List) People() []Entry {
	l.sweep()
	people := slices.Clone(l.cur.Load().people)
	for i := range people {
		people[i].Sees = slices.Clone(people[i].Sees)
	}
	return people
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
	switch {
	case err != nil:
		if err.Error() != l.lastErr {
			l.opts.Log.Error("users list not reloaded: the previous one stays in use, and whoever was taken off it still gets in", "file", l.path, "err", err)
		}
		l.lastErr = err.Error()
	case s.sum != old.sum:
		l.lastErr = ""
		l.cur.Store(s)
		in, out := changes(old, s)
		l.opts.Log.Info("users list reloaded", "file", l.path, "service", l.opts.Service, "people", len(s.people), "allowed", allowed(s), "now_allowed", in, "no_longer_allowed", out)
		if allowed(s) == 0 {
			l.opts.Log.Warn("nobody on the users list may use this service: no one has its name in access", "file", l.path, "service", l.opts.Service)
		}
		l.sayExpired(s)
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
			return nil, err
		}
	}
	return &snapshot{sum: sha256.Sum256(raw), people: people}, nil
}

// Person — строка файла.
type Person struct {
	Name       string   `json:"name"`
	Token      string   `json:"token_sha256"`
	Access     []string `json:"access"`
	Department string   `json:"department,omitempty"`
	Sees       []string `json:"sees,omitempty"`
	Expires    string   `json:"expires,omitempty"`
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
		e.Name, e.Allowed = p.Name, slices.Contains(p.Access, service)
		e.Department, e.Sees = p.Department, slices.Clone(p.Sees)
		people = append(people, e)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return people, nil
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
