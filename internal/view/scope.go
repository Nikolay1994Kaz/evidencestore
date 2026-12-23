package view

// КТО СМОТРИТ И ЧТО ЕМУ ВИДНО (шаг 2.3, DECISIONS, п. 81). Со списком
// сотрудников (Users) страница пускает по личному токену того, у кого в
// access есть её служба, и показывает ему запросы только тех сотрудников,
// чей отдел (department) есть в его sees, и его собственные; «*» — все, и люди
// без отдела, и имена, которых в списке нет (агенты, ушедшие). Агент без
// человека (owner, п. 124) без своего отдела — из отдела того, кто за него
// отвечает (users.Departments). Кому открыты только свои — own.go. Без списка —
// по одному общему токену, как раньше: кто с ним, видит всех.
//
// Кто что смотрел, пишется: открытие запроса — всегда, отбор списка (и
// счёт маршрутов, и список сотрудников) — когда он новый для этого человека
// или прошло viewRepeat: страница спрашивает список каждые 3 с. Строка
// журнала просмотров не легла — данных нет (503): просмотр без следа хуже
// отказа.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// viewer — кто смотрит. all — видит всех; иначе only — чьи запросы видит
// (он сам и сотрудники его отделов), depts — эти отделы. own — отделов нет: он
// видит только себя.
type viewer struct {
	name  string
	all   bool
	own   bool
	only  map[string]bool
	depts []string
}

type viewerKey struct{}

func viewerOf(ctx context.Context) *viewer {
	v, _ := ctx.Value(viewerKey{}).(*viewer)
	return v
}

// sharedViewer — общий токен страницы (без списка сотрудников).
var sharedViewer = &viewer{name: "token", all: true}

// newViewer — человек p из списка и что ему видно по отделам people.
func newViewer(p users.Entry, people []users.Entry) *viewer {
	v := &viewer{name: p.Name}
	if slices.Contains(p.Sees, users.AllDepartments) {
		v.all = true
		for _, q := range people {
			if q.Department != "" && !slices.Contains(v.depts, q.Department) {
				v.depts = append(v.depts, q.Department)
			}
		}
		slices.Sort(v.depts)
		return v
	}
	v.only = map[string]bool{p.Name: true}
	for _, d := range p.Sees {
		if !slices.Contains(v.depts, d) {
			v.depts = append(v.depts, d)
		}
	}
	slices.Sort(v.depts)
	v.own = len(v.depts) == 0
	for name, d := range users.Departments(people) {
		if d != "" && slices.Contains(v.depts, d) {
			v.only[name] = true
		}
	}
	return v
}

// scope — чьи запросы отбирать: видимое зрителю и, если задан, отдел dept
// (сотрудники отдела из списка people). nil — всех.
func (v *viewer) scope(dept string, people []users.Entry) map[string]bool {
	if dept == "" {
		if v.all {
			return nil
		}
		return v.only
	}
	out := map[string]bool{}
	if !v.all && !slices.Contains(v.depts, dept) {
		return out // чужой отдел — ничьих
	}
	for name, d := range users.Departments(people) {
		if d == dept {
			out[name] = true
		}
	}
	return out
}

// sees — видит ли зритель запросы сотрудника user.
func (v *viewer) sees(user string) bool { return v.all || v.only[user] }

// Sees — чьи запросы и действия видит человек p из списка people: по его sees,
// как на странице руководителя.
func Sees(p users.Entry, people []users.Entry) func(user string) bool {
	return newViewer(p, people).sees
}

// viewRepeat — тот же отбор того же человека пишется в журнал просмотров не
// чаще: страница повторяет его каждые 3 с, пока открыта.
const viewRepeat = 10 * time.Minute

// ViewLog — журнал просмотров страницы: строка JSON на просмотр. Файл
// только дописывается; сборщик берёт его в хранилище источником, как любой
// журнал. Без файла — строка INFO в журнал esview.
type ViewLog struct {
	mu   sync.Mutex
	f    *os.File
	log  *slog.Logger
	last map[string]time.Time
	now  func() time.Time
}

// OpenViewLog — журнал просмотров в файле path (дописывается); path "" — в
// журнал esview.
func OpenViewLog(path string, log *slog.Logger) (*ViewLog, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	v := &ViewLog{log: log, last: map[string]time.Time{}, now: time.Now}
	if path != "" {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, fmt.Errorf("view log: %w", err)
		}
		v.f = f
	}
	return v, nil
}

// Close закрывает файл журнала.
func (v *ViewLog) Close() error {
	if v == nil || v.f == nil {
		return nil
	}
	return v.f.Close()
}

// ViewEvent — строка журнала просмотров.
type ViewEvent struct {
	Time   time.Time  `json:"time"`
	Viewer string     `json:"viewer"`
	What   string     `json:"what"`           // request, requests, routes, users, ticket, tickets, action, actions
	Req    string     `json:"req,omitempty"`  // открытый запрос или действие
	User   string     `json:"user,omitempty"` // чей он
	Query  *ViewQuery `json:"query,omitempty"`
}

// ViewQuery — отбор списка, как его задал смотрящий (без страниц).
type ViewQuery struct {
	User       string `json:"user,omitempty"`
	Department string `json:"department,omitempty"`
	From       string `json:"from,omitempty"`
	To         string `json:"to,omitempty"`
	Text       string `json:"q,omitempty"`
	Route      string `json:"route,omitempty"`
	Why        string `json:"why,omitempty"`
	// Session, Ticket — один сеанс и одна задача (у страницы задачи — она).
	Session string `json:"session,omitempty"`
	Ticket  string `json:"ticket,omitempty"`
	// Source, Outcome — у отбора действий в базах.
	Source  string `json:"source,omitempty"`
	Outcome string `json:"outcome,omitempty"`
}

// errViewLog — строка журнала просмотров не легла.
var errViewLog = errors.New("the view log cannot be written")

// Record пишет просмотр ev в журнал: для esapprove, у которой своя страница.
// again — повтор того же в пределах viewRepeat не пишется.
func (v *ViewLog) Record(ev ViewEvent, again bool) error { return v.record(ev, again) }

// record пишет просмотр ev; again — отбор, повтор которого в пределах
// viewRepeat не пишется (открытие запроса пишется всегда).
func (v *ViewLog) record(ev ViewEvent, again bool) error {
	if v == nil {
		return nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	ev.Time = v.now().UTC()
	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	key := ""
	if again {
		e := ev
		e.Time = time.Time{}
		k, _ := json.Marshal(e)
		key = string(k)
		if at, ok := v.last[key]; ok && ev.Time.Sub(at) < viewRepeat {
			return nil
		}
	}
	if v.f == nil {
		v.log.Info("viewed", "viewer", ev.Viewer, "what", ev.What, "req", ev.Req, "user", ev.User, "query", ev.Query)
	} else if _, err := v.f.Write(append(line, '\n')); err != nil {
		v.log.Error("the view log cannot be written: the page refuses the data until it can", "err", err)
		return errViewLog
	}
	if key != "" {
		v.last[key] = ev.Time
		if len(v.last) > 10_000 { // память: старые повторы забываются
			for k, at := range v.last {
				if ev.Time.Sub(at) >= viewRepeat {
					delete(v.last, k)
				}
			}
		}
	}
	return nil
}
