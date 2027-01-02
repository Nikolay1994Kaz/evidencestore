package view

// HTTP руководителя: страница и API над списком (Source). Данные — только тому,
// у кого токен доступа (заголовок Authorization: Bearer): общий токен
// страницы или, со списком сотрудников, личный (scope.go: тогда человек
// видит только свои отделы, и кто что смотрел, пишется); сама страница — без
// токена: она его спрашивает и держит в sessionStorage вкладки.

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/quietlog"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

//go:embed ui
var ui embed.FS

// Server — страница и API.
type Server struct {
	src   Source
	acts  *Actions // действия агентов в базах; nil — источников нет
	token [sha256.Size]byte
	users *users.List // личные токены; nil — общий token
	views *ViewLog
	log   *slog.Logger
	mux   *http.ServeMux

	failMu   sync.Mutex
	failText string
	failAt   time.Time

	// gateway — имя шлюза в access списка сотрудников, silentDays — сколько
	// дней без запросов — молчание (silent.go).
	gateway    string
	silentDays int
	// own — страницу открывает и тот, кому можно только к шлюзу: он видит
	// свои запросы (own.go). passes — одноразовые билеты входа.
	own    bool
	passes passes
	// personal — журнал одного человека на его машине (Personal).
	personal bool
	now      func() time.Time

	// slots — места для запросов API (MaxRequests); nil — без предела.
	slots chan struct{}
	// strangers — строки журнала о запросах без годного токена, turnedAway — о тех, кого
	// страница знает и не пускает: чужие своих не прячут.
	strangers, turnedAway quietlog.Log
	// stats — счёт для показателей (metrics.go).
	stats viewStats
}

// NewToken — новый токен доступа и его SHA-256 (hex) для настроек: в
// настройках лежит только хэш. Токен — как у всех служб (users.NewToken), с
// приставкой estk_: по ней фильтр шлюза узнаёт его в тексте запроса.
func NewToken() (token, sum string, err error) {
	token, sum = users.NewToken()
	return token, sum, nil
}

// ServerConfig — кто пускается к данным и куда пишется, кто что смотрел.
type ServerConfig struct {
	// TokenSHA256 — SHA-256 общего токена страницы (hex): кто с ним, видит
	// всех. Или Users — список сотрудников: личные токены тех, у кого в
	// access есть служба страницы, и отделы (department, sees). Одно из двух.
	TokenSHA256 string
	Users       *users.List
	// Views — журнал просмотров; nil — просмотры не пишутся (тесты).
	Views *ViewLog
	Log   *slog.Logger
	// MaxRequests — сколько запросов API страница отвечает одновременно;
	// сверх — 503 с Retry-After (шаг 3.2). 0 — без предела.
	MaxRequests int
	// Actions — действия агентов в базах по квитанциям серверов esmcp
	// (actions.go); nil — вкладки действий на странице нет.
	Actions *Actions
	// GatewayService — имя шлюза в access списка сотрудников: от кого ждать
	// запросов и кто из них молчит (silent.go); "" — не ждать ни от кого. С
	// общим токеном списка нет, и молчать некому. SilentDays — сколько дней
	// без запросов — уже молчание; 0 — DefaultSilentDays.
	GatewayService string
	SilentDays     int
	// OwnJournal — страницу открывает личный токен любого, кому можно к шлюзу
	// (GatewayService): показывает ему его запросы и больше ничьи (own.go).
	OwnJournal bool
	// Personal — журнал одного человека на его собственной машине (esme, п.
	// 128): слова страницы — о нём, а действия (Actions) — его файлы.
	Personal bool
}

// NewServer — сервер над списком src с общим токеном; tokenSHA256 — его
// SHA-256 (hex).
func NewServer(src Source, tokenSHA256 string, log *slog.Logger) (*Server, error) {
	return NewServerWith(src, ServerConfig{TokenSHA256: tokenSHA256, Log: log})
}

// NewServerWith — сервер над списком src по настройкам cfg.
func NewServerWith(src Source, cfg ServerConfig) (*Server, error) {
	s := &Server{src: src, acts: cfg.Actions, users: cfg.Users, views: cfg.Views, log: cfg.Log, mux: http.NewServeMux(),
		gateway: cfg.GatewayService, silentDays: cfg.SilentDays, own: cfg.OwnJournal, personal: cfg.Personal, now: time.Now}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	switch {
	case s.gateway != "" && cfg.Users == nil:
		return nil, errors.New("view: who is silent is known with a users file only")
	case s.own && s.gateway == "":
		return nil, errors.New("view: a journal of one's own is for those who may use the gateway: its name on the users list is needed")
	case s.silentDays == 0:
		s.silentDays = DefaultSilentDays
	case s.silentDays < 0 || s.silentDays > MaxSilentDays:
		return nil, fmt.Errorf("view: silent days %d: from 1 to %d", s.silentDays, MaxSilentDays)
	}
	switch {
	case cfg.MaxRequests < 0:
		return nil, errors.New("view: max requests is negative")
	case cfg.MaxRequests > 0:
		s.slots = make(chan struct{}, cfg.MaxRequests)
	}
	switch {
	case cfg.Users != nil && cfg.TokenSHA256 != "":
		return nil, errors.New("view: a shared token_sha256 and a users file: one or the other")
	case cfg.Users == nil:
		h, err := hex.DecodeString(strings.TrimSpace(cfg.TokenSHA256))
		if err != nil || len(h) != sha256.Size {
			return nil, errors.New("view: token_sha256 must be 64 hex characters (esview -new-token prints one)")
		}
		copy(s.token[:], h)
	}
	static, err := fs.Sub(ui, "ui")
	if err != nil {
		return nil, err
	}
	s.mux.Handle("GET /", http.FileServerFS(static))
	en, err := englishPage()
	if err != nil {
		return nil, err
	}
	s.mux.Handle("GET /en/", en)
	s.mux.HandleFunc("GET /api/status", s.auth("status", s.status))
	s.mux.HandleFunc("GET /api/me", s.auth("me", s.me))
	s.mux.HandleFunc("GET /api/users", s.auth("users", s.listUsers))
	s.mux.HandleFunc("GET /api/requests", s.auth("requests", s.requests))
	s.mux.HandleFunc("GET /api/routes", s.auth("routes", s.routes))
	s.mux.HandleFunc("GET /api/requests/{req}", s.auth("request", s.detail))
	s.mux.HandleFunc("GET /api/tickets", s.auth("tickets", s.tickets))
	s.mux.HandleFunc("GET /api/tickets/{ticket}", s.auth("ticket", s.ticket))
	s.mux.HandleFunc("GET /api/actions", s.auth("actions", s.actions))
	s.mux.HandleFunc("GET /api/actions/{ref}", s.auth("action", s.action))
	s.mux.HandleFunc("GET /api/settings", s.auth("settings", s.settings))
	s.mux.HandleFunc("GET /api/report", s.auth("report", s.report))
	s.mux.HandleFunc("POST /api/passes", s.auth("pass", s.issuePass))
	s.mux.HandleFunc("POST /api/passes/redeem", s.redeemPass)
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	s.mux.ServeHTTP(w, r)
}

// moreRefused — слова quietlog о строках, которые не записаны.
const moreRefused = "more requests without a valid token were refused; their lines are not written"

// auth пускает к данным только с токеном и кладёт в запрос, кто смотрит;
// what — что спрашивают (для показателей).
func (s *Server) auth(what string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		tok := bearer(r)
		ok := tok != ""
		var v *viewer
		if s.users != nil {
			p, found := s.users.Person(tok)
			switch {
			// Токен доверенной службы — только с адресов её from (P-866).
			case ok && found && p.Allowed && p.Admits(r.RemoteAddr):
				v = newViewer(p, s.users.People())
			case ok && found && s.own && !p.Expired && p.Can(s.gateway):
				v = ownViewer(p, s.users.People())
			case ok && found && p.Expired:
				s.turnedAway.Line(s.log, s.now(), slog.LevelWarn, moreRefused, "a manager's token is past its term", "viewer", p.Name, "ended", p.Expires.Format(time.RFC3339))
			}
		} else if sum := sha256.Sum256([]byte(tok)); ok && subtle.ConstantTimeCompare(sum[:], s.token[:]) == 1 {
			v = sharedViewer
		}
		if v == nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="esview"`)
			s.strangers.Line(s.log, s.now(), slog.LevelWarn, moreRefused, "a request without a valid token", "remote", r.RemoteAddr, "path", r.URL.Path)
			s.stats.add(&s.stats.refused, "token")
			if s.personal {
				s.fail(w, http.StatusUnauthorized, "open the journal with the command esme: it signs you in")
				return
			}
			s.fail(w, http.StatusUnauthorized, "a valid access token is required")
			return
		}
		if s.slots != nil {
			select {
			case s.slots <- struct{}{}:
				defer func() {
					select {
					case <-s.slots:
					default:
					}
				}()
			default:
				// Страница спрашивает снова через 3 с сама; скрипт — по
				// Retry-After.
				w.Header().Set("Retry-After", "2")
				s.stats.add(&s.stats.refused, "busy")
				s.fail(w, http.StatusServiceUnavailable, "too many requests at once; try again in a moment")
				return
			}
		}
		s.stats.add(&s.stats.api, what)
		next(w, r.WithContext(context.WithValue(r.Context(), viewerKey{}, v)))
	}
}

// bearer — токен из заголовка Authorization; "" — его нет.
func bearer(r *http.Request) string {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return ""
	}
	return strings.TrimSpace(tok)
}

// people — список сотрудников в работе; без него — пусто.
func (s *Server) people() []users.Entry {
	if s.users == nil {
		return nil
	}
	return s.users.People()
}

// me — кто смотрит и какие отделы ему видны: страница строит по ним отбор.
func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	v := viewerOf(r.Context())
	names := func(xs []string) []string { return append([]string{}, xs...) } // [], а не null
	me := map[string]any{"viewer": v.name, "all": v.all, "own": v.own, "agents": names(v.agents), "departments": names(v.depts), "actions": s.acts != nil}
	if s.gateway != "" {
		me["silent_days"] = s.silentDays
	}
	if s.personal {
		me["personal"] = true
	}
	s.json(w, me)
}

// listUsers — сотрудники со счётом, видимые смотрящему, с их отделами, и те,
// от кого запросов ждут, а их нет (silent.go).
func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	v := viewerOf(r.Context())
	list, err := s.src.ListUsers()
	if err != nil {
		s.answer(w, nil, err)
		return
	}
	if !s.viewed(w, ViewEvent{Viewer: v.name, What: "users"}, true) {
		return
	}
	s.json(w, s.withSilent(v, list))
}

// viewed пишет просмотр; false — не лёг, ответ 503 уже ушёл.
func (s *Server) viewed(w http.ResponseWriter, ev ViewEvent, again bool) bool {
	if err := s.views.record(ev, again); err != nil {
		s.stats.add(&s.stats.refused, "view_log")
		s.fail(w, http.StatusServiceUnavailable, "the view log cannot be written, so nothing is shown; the reason is in esview's log")
		return false
	}
	return true
}

func (s *Server) requests(w http.ResponseWriter, r *http.Request) {
	q, ok := s.query(w, r)
	if !ok {
		return
	}
	if !s.viewed(w, ViewEvent{Viewer: viewerOf(r.Context()).name, What: "requests", Query: viewQuery(r)}, true) {
		return
	}
	rows, err := s.src.ListRequests(q)
	for i := range rows {
		rows[i].Route = rows[i].RouteOf()
	}
	s.answer(w, rows, err)
}

// viewQuery — отбор из адреса для журнала просмотров (без страниц).
func viewQuery(r *http.Request) *ViewQuery {
	v := r.URL.Query()
	return &ViewQuery{User: v.Get("user"), Department: v.Get("department"), From: v.Get("from"), To: v.Get("to"),
		Text: v.Get("q"), Route: v.Get("route"), Why: v.Get("why"), Session: v.Get("session"), Ticket: v.Get("ticket")}
}

// routes — куда ушли запросы отбора: в облако, к локальной модели и почему.
// route и why проверяются, как у списка, но не отбирают: счёт показывает, из
// чего выбирать (ListRoutes их не смотрит).
func (s *Server) routes(w http.ResponseWriter, r *http.Request) {
	q, ok := s.query(w, r)
	if !ok {
		return
	}
	if !s.viewed(w, ViewEvent{Viewer: viewerOf(r.Context()).name, What: "routes", Query: viewQuery(r)}, true) {
		return
	}
	routes, err := s.src.ListRoutes(q)
	s.answer(w, routes, err)
}

// reasonWord — вид находки или причины в отборе why: латинские строчные.
var reasonWord = regexp.MustCompile(`^[a-z]{1,32}$`)

// query — отбор из параметров адреса; ok false — ответ 400 уже ушёл.
func (s *Server) query(w http.ResponseWriter, r *http.Request) (q Query, ok bool) {
	v := r.URL.Query()
	q = Query{User: v.Get("user"), Text: v.Get("q"), Before: v.Get("before"), Route: v.Get("route"), Why: v.Get("why"),
		Session: v.Get("session"), Ticket: v.Get("ticket")}
	var err error
	if q.From, err = parseTime(v.Get("from"), false); err != nil {
		s.fail(w, http.StatusBadRequest, "from: "+err.Error())
		return q, false
	}
	if q.To, err = parseTime(v.Get("to"), true); err != nil {
		s.fail(w, http.StatusBadRequest, "to: "+err.Error())
		return q, false
	}
	if l := v.Get("limit"); l != "" {
		if q.Limit, err = strconv.Atoi(l); err != nil {
			s.fail(w, http.StatusBadRequest, "limit: not a number")
			return q, false
		}
	}
	// refused — не пропущенные правилами шлюза (п. 106): отбор «Отказано»
	// страницы (п. 108); exposed — ушедшие в облако с личным (п. 132), labelled — с
	// метками вместо него (п. 163).
	switch q.Route {
	case "", "local", "cloud", "refused", routeExposed, routeLabelled:
	default:
		s.fail(w, http.StatusBadRequest, "route: local, cloud, refused, exposed or labelled")
		return q, false
	}
	if len(q.Session) > pgKey || len(q.Ticket) > maxTicketID {
		s.fail(w, http.StatusBadRequest, "session, ticket: longer than any the gateway records")
		return q, false
	}
	if q.Why != "" && !reasonWord.MatchString(q.Why) {
		s.fail(w, http.StatusBadRequest, "why: a kind of find, such as iin, or sticky")
		return q, false
	}
	dept := v.Get("department")
	if dept != "" && !users.ValidDepartment(dept) {
		s.fail(w, http.StatusBadRequest, "department: not a department name")
		return q, false
	}
	q.Only = viewerOf(r.Context()).scope(dept, s.people())
	return q, true
}

// tickets — задачи под отбором: сотрудник, отдел, даты; q — часть номера.
func (s *Server) tickets(w http.ResponseWriter, r *http.Request) {
	q, ok := s.query(w, r)
	if !ok {
		return
	}
	if !s.viewed(w, ViewEvent{Viewer: viewerOf(r.Context()).name, What: "tickets", Query: viewQuery(r)}, true) {
		return
	}
	rows, err := s.src.ListTickets(q)
	s.answer(w, rows, err)
}

// ticket — страница задачи: то, что в ней видно смотрящему. Задача, в которой
// ему не видно ничего, — как неизвестная (404); о том, что в видимой есть и
// невидимое ему, ответ не говорит.
func (s *Server) ticket(w http.ResponseWriter, r *http.Request) {
	q, ok := s.query(w, r)
	if !ok {
		return
	}
	q.Ticket = r.PathValue("ticket")
	seen := viewQuery(r)
	seen.Ticket = q.Ticket
	v := viewerOf(r.Context())
	p, ok, err := s.src.OpenTicket(q)
	if err != nil {
		s.answer(w, nil, err)
		return
	}
	if !ok {
		s.fail(w, http.StatusNotFound, "no such task among the requests read")
		return
	}
	if !s.viewed(w, ViewEvent{Viewer: v.name, What: "ticket", Query: seen}, true) {
		return
	}
	dept := users.Departments(s.people())
	owner := map[string]string{}
	for _, e := range s.people() {
		owner[e.Name] = e.Owner
	}
	for i := range p.People {
		p.People[i].Department, p.People[i].Owner = dept[p.People[i].User], owner[p.People[i].User]
	}
	if s.acts != nil {
		p.Actions = s.acts.ByIDs(p.carried, v.sees)
	}
	p.Unread = max(0, len(p.carried)-len(p.Actions))
	if s.acts != nil {
		also := s.alsoDone(v, talksOf(&p), p.carried, func(c *Carrier) bool { return c.Ticket == p.Ticket })
		p.Actions = s.markPeople(byTime(append(p.Actions, also...)))
	}
	s.json(w, p)
}

// withCarriers — у действий — запросы, которые принесли модели их результаты, а нет
// таких — попросили сами действия (loose), если смотрящий v их видит. Результат действия
// из чата приносит чат, тому же человеку: номер его в запросе с личным токеном — слова
// того, кто запрос прислал. База списка не ответила — действия без них: они — из своих
// квитанций.
func (s *Server) withCarriers(v *viewer, acts []Action) []Action {
	ids := make([]string, len(acts))
	for i, a := range acts {
		ids[i] = a.ID
	}
	from, err := s.src.ListCarriers(ids)
	if err != nil {
		s.logFailure(err)
		return acts
	}
	for i := range acts {
		if c, ok := from[acts[i].ID]; ok && v.sees(c.User) && (acts[i].Via == "" || c.via == acts[i].Via && c.User == acts[i].Agent) {
			acts[i].From = &c
		}
	}
	s.loose(acts)
	return acts
}

// outcomeWord — исход в отборе действий: латинские строчные и дефис.
var outcomeWord = regexp.MustCompile(`^[a-z][a-z-]{0,31}$`)

// noActions — источников действий в настройках нет.
const noActions = "no sources of actions are configured (\"actions\" in the settings of esview)"

// actions — действия агентов в базах по отбору и сводка их источников.
// Отбор по сотруднику и отделу — как у запросов: агент сетевого сервера со
// списком сотрудников — человек; агента, которого в списке нет, видит тот,
// кто видит всех.
func (s *Server) actions(w http.ResponseWriter, r *http.Request) {
	if s.acts == nil {
		s.fail(w, http.StatusNotFound, noActions)
		return
	}
	v := r.URL.Query()
	q := ActionQuery{User: v.Get("user"), Text: v.Get("q"), Source: v.Get("source"), Outcome: v.Get("outcome"), Before: v.Get("before")}
	var err error
	if q.From, err = parseTime(v.Get("from"), false); err != nil {
		s.fail(w, http.StatusBadRequest, "from: "+err.Error())
		return
	}
	if q.To, err = parseTime(v.Get("to"), true); err != nil {
		s.fail(w, http.StatusBadRequest, "to: "+err.Error())
		return
	}
	if l := v.Get("limit"); l != "" {
		if q.Limit, err = strconv.Atoi(l); err != nil {
			s.fail(w, http.StatusBadRequest, "limit: not a number")
			return
		}
	}
	if q.Outcome != "" && !outcomeWord.MatchString(q.Outcome) {
		s.fail(w, http.StatusBadRequest, "outcome: committed, refused, failed, unknown or pending")
		return
	}
	dept := v.Get("department")
	if dept != "" && !users.ValidDepartment(dept) {
		s.fail(w, http.StatusBadRequest, "department: not a department name")
		return
	}
	viewer := viewerOf(r.Context())
	q.Only = viewer.scope(dept, s.people())
	query := viewQuery(r)
	query.Source, query.Outcome = q.Source, q.Outcome
	if !s.viewed(w, ViewEvent{Viewer: viewer.name, What: "actions", Query: query}, true) {
		return
	}
	s.json(w, map[string]any{"status": s.actionsStatus(viewer), "actions": s.markPeople(s.withCarriers(viewer, s.acts.List(q))), "reads": s.markReaders(s.acts.Reads(q))})
}

// action — действие целиком. Действие агента, которого смотрящему не видно,
// — как неизвестное (404).
func (s *Server) action(w http.ResponseWriter, r *http.Request) {
	if s.acts == nil {
		s.fail(w, http.StatusNotFound, noActions)
		return
	}
	v := viewerOf(r.Context())
	id := r.PathValue("ref")
	agent, ok := s.acts.Agent(id)
	if !ok || !v.sees(agent) {
		s.fail(w, http.StatusNotFound, "no such action among those read")
		return
	}
	if !s.viewed(w, ViewEvent{Viewer: v.name, What: "action", Req: id, User: agent}, false) {
		return
	}
	d, ok := s.acts.Detail(id)
	if !ok {
		s.fail(w, http.StatusNotFound, "no such action among those read")
		return
	}
	d.Action = s.markPeople(s.withCarriers(v, []Action{d.Action}))[0]
	if d.From != nil {
		q, err := s.src.Question(*d.From)
		if err != nil {
			s.logFailure(err)
		}
		d.From.Question = q
	}
	s.json(w, d)
}

// detail — запрос целиком. Запрос сотрудника, которого смотрящему не видно,
// — как неизвестный (404): что он есть, тоже не говорится.
func (s *Server) detail(w http.ResponseWriter, r *http.Request) {
	v := viewerOf(r.Context())
	d, ok, err := s.src.Open(r.PathValue("req"))
	if err != nil {
		s.answer(w, nil, err)
		return
	}
	if !ok || !v.sees(d.User) {
		s.fail(w, http.StatusNotFound, "no such request among those read")
		return
	}
	if !s.viewed(w, ViewEvent{Viewer: v.name, What: "request", Req: d.Req, User: d.User}, false) {
		return
	}
	d.Route = d.RouteOf()
	if s.acts != nil && len(d.Actions) > 0 {
		d.Acts = s.markPeople(s.acts.ByIDs(d.Actions, v.sees))
	}
	if s.acts != nil && d.Via != "" && d.Session != "" {
		// Действие, которое модель попросила в ответе на этот запрос, а результата не
		// получила: человек нажал «стоп».
		also := s.alsoDone(v, map[[2]string]bool{{d.User, d.Session}: true}, d.Actions, func(c *Carrier) bool { return c.Req == d.Req })
		d.Acts = append(d.Acts, s.markPeople(also)...)
	}
	s.json(w, d)
}

// parseTime — время RFC 3339 или дата (YYYY-MM-DD, по UTC); end — дата
// значит конец дня.
func parseTime(s string, end bool) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		return time.Time{}, errors.New("neither RFC 3339 nor YYYY-MM-DD")
	}
	if end {
		t = t.Add(24 * time.Hour)
	}
	return t, nil
}

// answer — v или, если список не ответил (база недоступна), 503: причина —
// в журнал esview, наружу — без подробностей.
func (s *Server) answer(w http.ResponseWriter, v any, err error) {
	if err != nil {
		s.logFailure(err)
		s.fail(w, http.StatusServiceUnavailable, "the database is not available; the reason is in esview's log")
		return
	}
	s.json(w, v)
}

// logFailure — отказ списка в журнал: новый — сразу, тот же — не чаще раза в
// минуту. Страница спрашивает каждые 5 с, а база может лежать час (сквозной
// прогон 01.12: строка на каждый вопрос страницы).
func (s *Server) logFailure(err error) {
	s.failMu.Lock()
	defer s.failMu.Unlock()
	now := time.Now()
	if text := err.Error(); text != s.failText || now.Sub(s.failAt) >= time.Minute {
		s.log.Error("the list did not answer", "err", err)
		s.failText, s.failAt = text, now
	}
}

func (s *Server) json(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func (s *Server) fail(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
