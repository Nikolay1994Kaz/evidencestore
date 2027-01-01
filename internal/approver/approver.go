// Package approver — служба одобрений (esapprove, DECISIONS, п. 127):
// страница, где человек видит, что агент просит выполнить, и решает, можно ли.
//
// Запрос рождается в esmcp: действие больше approve_over правила откачено, и
// в квитанции его исхода — что одобрять (gateway.Ask). Служба читает эти
// квитанции с этой же машины, как страница руководителя (view.Actions), со
// сверкой подписи и цепочки, и показывает точный текст из намерения. Решение —
// квитанция её собственной цепочки (approval.Decision.Draft), подписанная её
// ключом; esmcp сверяет его сам и ничего не принимает от службы на слово.
//
// Служба отдельная от страницы руководителя: та только показывает данные, и у
// неё нет ни ключа, ни права что-то решить.
package approver

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/metrics"
	"github.com/Nikolay1994Kaz/evidencestore/internal/quietlog"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
	"github.com/Nikolay1994Kaz/evidencestore/internal/view"
)

//go:embed ui
var ui embed.FS

// Config — что служба читает, кому верит и куда пишет решения.
type Config struct {
	// Actions — действия серверов esmcp по их квитанциям: в них запросы.
	Actions *view.Actions
	// Users — список сотрудников: решает тот, у кого в access есть служба, о
	// запросах тех, чьи отделы в его sees.
	Users *users.List
	// Chain — своя цепочка решений: файл, голова, ключ и имя; Keys — её
	// открытые ключи, по ним служба читает свои прежние решения.
	Chain gateway.Chain
	Keys  *gateway.KeySet
	Views *view.ViewLog // кто что открывал; nil — не пишется (тесты)
	Log   *slog.Logger
	Now   func() time.Time
}

// Server — страница и API.
type Server struct {
	cfg Config
	mux *http.ServeMux

	mu      sync.Mutex // решение: сверка и запись — одно целое
	decided map[string]approval.Decision
	stops   *approval.Stops // остановлены ли агенты: по своему же файлу (stop.go)

	// strangers — строки журнала о запросах без годного токена, turnedAway — о тех, кого
	// служба знает и решать не пускает: чужие своих не прячут.
	strangers, turnedAway quietlog.Log

	stats stats // показатели (metrics.go)
}

// New — служба по настройкам cfg; прежние решения она читает из своего файла.
func New(cfg Config) (*Server, error) {
	if cfg.Actions == nil || cfg.Users == nil {
		return nil, errors.New("approver: no receipts of the servers or no users list")
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	own := approval.Source{Path: cfg.Chain.Path, Keys: cfg.Keys, Gateway: cfg.Chain.Name}
	decided, err := own.All()
	if err != nil {
		return nil, fmt.Errorf("the decisions made before could not be read: %w", err)
	}
	s := &Server{cfg: cfg, mux: http.NewServeMux(), decided: decided, stops: own.Stops(),
		stats: stats{decided: map[string]int64{}, refused: map[string]int64{}, took: metrics.NewBuckets(decisionSeconds)}}
	static, err := fs.Sub(ui, "ui")
	if err != nil {
		return nil, err
	}
	s.mux.Handle("GET /", http.FileServerFS(static))
	s.mux.HandleFunc("GET /api/me", s.auth(s.me))
	s.mux.HandleFunc("GET /api/requests", s.auth(s.list))
	s.mux.HandleFunc("GET /api/requests/{ref}", s.auth(s.open))
	s.mux.HandleFunc("POST /api/requests/{ref}", s.auth(s.decide))
	s.mux.HandleFunc("POST /api/stop", s.auth(s.stop))
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	s.mux.ServeHTTP(w, r)
}

// person — кто решает: имя и чьи запросы ему видны (all — всех); owners — кто за какого
// агента отвечает по списку на этот миг.
type person struct {
	name, tokenID string
	all           bool
	sees          func(agent string) bool
	owners        map[string]string
}

// own — действие a — агента самого человека: по квитанции или по списку сейчас.
// Пока запрос ждал, агента могли передать ему, а его самого переименовать: сервер
// такое решение не примет (mcpcore), и запрос зря стоял бы разрешённым (P-1138).
func (p *person) own(a view.Action) bool {
	return approval.Own(p.name, a.Agent, a.Owner) || approval.Own(p.name, a.Agent, p.owners[a.Agent])
}

// moreRefused — слова quietlog о строках, которые не записаны.
const moreRefused = "more requests whose token may not decide were refused; their lines are not written"

// auth пускает человека с личным токеном, у которого в access есть служба.
// Агент (owner) и доверенная служба (Vouches) — не люди: их токены решать не
// могут, что бы ни стояло у них в access. Токен — только в заголовке, а не в
// cookie: чужая страница в том же браузере решить за человека не может.
func (s *Server) auth(next func(http.ResponseWriter, *http.Request, *person)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		tok = strings.TrimSpace(tok)
		p, found := s.cfg.Users.Person(tok)
		if !ok || !found || !p.Allowed || !p.Admits(r.RemoteAddr) {
			if found && p.Expired {
				s.turnedAway.Line(s.cfg.Log, s.cfg.Now(), slog.LevelWarn, moreRefused, "the token of a person who approves is past its term", "person", p.Name, "ended", p.Expires.Format(time.RFC3339))
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="esapprove"`)
			s.strangers.Line(s.cfg.Log, s.cfg.Now(), slog.LevelWarn, moreRefused, "a request without a valid token", "remote", r.RemoteAddr, "path", r.URL.Path)
			s.stats.refuse(whyToken)
			s.fail(w, http.StatusUnauthorized, "a valid access token is required")
			return
		}
		if p.Owner != "" || p.Vouches != "" {
			s.turnedAway.Line(s.cfg.Log, s.cfg.Now(), slog.LevelWarn, moreRefused, "a token that is not a person's was used to approve", "name", p.Name, "remote", r.RemoteAddr)
			s.stats.refuse(whyPerson)
			s.fail(w, http.StatusForbidden, "only a person decides: this token is of an agent or of a service")
			return
		}
		people, owners := s.cfg.Users.People(), map[string]string{}
		for _, e := range people {
			owners[e.Name] = e.Owner
		}
		next(w, r, &person{name: p.Name, tokenID: users.ID(tok), all: slices.Contains(p.Sees, "*"), sees: users.Sees(p, people), owners: owners})
	}
}

// Состояния запроса.
const (
	Waiting = "waiting" // ждёт решения
	Allowed = "allowed" // разрешено, агент ещё не воспользовался, решение годно
	Used    = "used"    // разрешено, и действие пошло
	Denied  = "denied"  // запрещено
	Expired = "expired" // разрешали, но агент не успел: можно разрешить снова
	Again   = "again"   // агент спросил о том же заново: решать — о новом запросе
	Late    = "late"    // не решено за approval.Wait: агент спросит заново
	Void    = "void"    // сервер подняли из копии, и запрос он забыл: решать не о чем
)

// Request — запрос на одобрение, как его видит смотрящий.
type Request struct {
	Ref        string    `json:"ref"`
	ID         string    `json:"id"` // номер, с которым агент повторит вызов
	Source     string    `json:"source"`
	Time       time.Time `json:"time"`
	Agent      string    `json:"agent"`
	Owner      string    `json:"owner,omitempty"`
	Via        string    `json:"via,omitempty"` // служба, назвавшая человека: вызов из чата
	Department string    `json:"department,omitempty"`
	Client     string    `json:"client,omitempty"`
	Tool       string    `json:"tool"`
	Reason     string    `json:"reason,omitempty"`
	Kind       string    `json:"kind,omitempty"`
	What       string    `json:"what"`
	WhatLen    int       `json:"what_len"`
	Undoes     string    `json:"undoes,omitempty"`
	Rows       int       `json:"rows"`
	More       bool      `json:"more,omitempty"` // строк не меньше Rows
	Over       int       `json:"over"`           // сколько агенту можно без человека
	Status     string    `json:"status"`
	// Until — у waiting: до какого мига ждёт; у allowed: до какого решение годно.
	Until time.Time `json:"until,omitzero"`
	// By, At, Comment — последнее решение.
	By      string    `json:"by,omitempty"`
	At      time.Time `json:"at,omitzero"`
	Comment string    `json:"comment,omitempty"`
	// Ran — действие, которое пошло по одобрению.
	Ran *view.UndoRef `json:"ran,omitempty"`
	// Mine — запрос агента самого смотрящего: решает другой.
	Mine bool `json:"mine,omitempty"`
	// Problem — квитанция не цела: решать по ней нельзя.
	Problem string `json:"problem,omitempty"`
}

// Detail — запрос с тем, что выполнится, целиком.
type Detail struct {
	Request
	// Sum — отпечаток показанного (approval.Sum): страница возвращает его с
	// решением, и служба сверяет, что решено о том, что показано.
	Sum string `json:"sum"`
	// Parts — команды SQL по порядку или операции 1С одним текстом.
	Parts []string `json:"parts"`
	// Change — изменение записи в системе с HTTP API (п. 130): «было → станет».
	Change *RecordChange `json:"change,omitempty"`
	// Undone — у отката: действие, чьи строки он вернёт.
	Undone *Undone `json:"undone,omitempty"`
	// Earlier — такое же изменение этого агента, которое уже ушло.
	Earlier *Earlier `json:"earlier,omitempty"`
}

// Earlier — такое же изменение, которое уже ушло по прежнему разрешению. О
// повторе решает человек (docs/http.md, «The same change again»), и он должен
// знать, что это повтор: исход первого бывает неизвестен, а «минус пять»,
// разрешённое второй раз, — ещё минус пять.
type Earlier struct {
	ID   string    `json:"id"`
	Time time.Time `json:"time"`
	By   string    `json:"by,omitempty"`
	// Outcome — committed, unknown, pending или lost: о том же просили до того,
	// как сервер подняли из копии, и выполнено ли оно, здесь не видно.
	Outcome string `json:"outcome"`
}

// lost — Earlier.Outcome запроса, о котором поднятый сервер ничего не знает.
const lost = "lost"

// RecordChange — запись и её поля: прежние значения сервер прочёл, когда
// остановил действие; если с тех пор запись поправят, одобрение не подойдёт.
type RecordChange struct {
	System string                 `json:"system"`
	Record string                 `json:"record"`
	Fields []gateway.ChangedField `json:"fields"`
}

// Undone — откатываемое действие.
type Undone struct {
	ID    string    `json:"id"`
	Agent string    `json:"agent"`
	Time  time.Time `json:"time"`
	Rows  int       `json:"rows"`
	What  string    `json:"what"`
}

// maxShown — сколько последних решённых запросов отдаёт список; те, по которым
// ещё есть что делать (Waiting, Expired, Allowed), — все.
const maxShown = 200

func (s *Server) me(w http.ResponseWriter, _ *http.Request, p *person) {
	servers := []string{}
	for _, src := range s.cfg.Actions.Status().Sources {
		servers = append(servers, src.Name)
	}
	s.json(w, map[string]any{"name": p.name, "valid_minutes": int(approval.Valid / time.Minute), "wait_hours": int(approval.Wait / time.Hour), "max_comment": approval.MaxComment, "servers": servers})
}

// request — запрос по действию a для смотрящего p на миг now; again — о том же
// агент спросил и позже.
func (s *Server) request(a view.Action, p *person, dept map[string]string, now time.Time, again bool) Request {
	q := Request{Ref: a.Ref, ID: a.ID, Source: a.Source, Time: a.Time, Agent: a.Agent, Owner: a.Owner, Via: a.Via, Department: dept[a.Agent], Client: a.Client,
		Tool: a.Tool, Reason: a.Reason, Kind: a.Kind, What: a.What, WhatLen: a.WhatLen, Undoes: a.Undoes,
		Rows: a.Ask.Rows, More: a.Ask.More, Over: a.Ask.Over, Ran: a.Ran, Mine: p.own(a)}
	if !a.Intact {
		q.Problem = a.Problem
	}
	s.mu.Lock()
	d := s.last(a)
	s.mu.Unlock()
	if d != nil {
		q.By, q.At, q.Comment = d.By, d.Time, d.Comment
	}
	q.Status, q.Until = status(a, d, now, again)
	return q
}

// last — последнее решение о запросе a; nil — не решали. Под s.mu.
func (s *Server) last(a view.Action) *approval.Decision {
	d, ok := s.decided[a.ID]
	if !ok || d.Server != a.Gateway || d.Agent != a.Agent || d.Sum != a.Ask.Sum {
		return nil
	}
	return &d
}

// status — что с запросом a, о котором решено d (nil — не решали), на миг now,
// и до какого мига это так; again — о том же агент спросил и позже.
func status(a view.Action, d *approval.Decision, now time.Time, again bool) (string, time.Time) {
	switch wait := a.Time.Add(approval.Wait); {
	case a.Ran != nil:
		return Used, time.Time{}
	case d != nil && !d.Allow:
		return Denied, time.Time{}
	case a.Void:
		return Void, time.Time{}
	case d != nil && now.Before(d.Time.Add(approval.Valid)):
		return Allowed, d.Time.Add(approval.Valid)
	case now.After(wait):
		return Late, time.Time{}
	case again:
		return Again, time.Time{}
	case d != nil:
		return Expired, wait
	default:
		return Waiting, wait
	}
}

// askedAgain — после запроса a агент просил о том же ещё раз: разрешение
// прошло раньше, чем сотрудник к нему вернулся, или строк стало больше, чем в
// a. Без этого человек видел бы два запроса об одном изменении и мог разрешить
// оба. Порядок — как у списка действий (view.Actions.List).
func (s *Server) askedAgain(a view.Action) bool {
	later := s.cfg.Actions.List(view.ActionQuery{Asks: true, User: a.Agent, Source: a.Source, From: a.Time, Limit: 500})
	return slices.ContainsFunc(later, func(x view.Action) bool {
		return x.Intact && x.Ask.Sum == a.Ask.Sum && (x.Time.After(a.Time) || x.Time.Equal(a.Time) && x.Ref > a.Ref)
	})
}

// earlier — такое же изменение этого агента, о котором человеку надо знать
// прежде, чем решать о запросе a; nil — нет.
//
// Это действие, которое пошло по разрешению за последние сутки; откаченное не
// считается (Ran). Или запрос, который сервер забыл, когда его подняли из копии
// (Void): прежний мог выполнить его уже после неё, если не запретили, а сам запрос
// — всё, что о нём известно. Срока у забытого нет: прежний сервер выполнил его или
// нет, когда бы агент ни спросил снова (P-1114). Такое же выполнили уже после
// подъёма — разрешивший это прочёл.
func (s *Server) earlier(a view.Action) *Earlier {
	restored, day := s.cfg.Actions.Status().Restored, a.Time.Add(-approval.Wait)
	told := restored == nil
	for before := a.Ref; ; {
		acts := s.cfg.Actions.List(view.ActionQuery{Asks: true, User: a.Agent, Source: a.Source, Before: before, Limit: asksPage})
		for _, x := range acts {
			if !x.Intact || x.Ran == nil && !x.Void || x.Ask.Sum != a.Ask.Sum {
				continue
			}
			if x.Ran != nil && x.Time.Before(day) {
				told = told || x.Time.After(restored.At)
				continue
			}
			s.mu.Lock()
			d := s.last(x)
			s.mu.Unlock()
			e := &Earlier{ID: x.ID, Time: x.Time, Outcome: lost}
			if x.Ran != nil {
				e.ID, e.Time, e.Outcome = x.Ran.ID, x.Ran.Time, x.Ran.Outcome
			} else if told || d != nil && !d.Allow {
				continue
			}
			if d != nil {
				e.By = d.By
			}
			return e
		}
		if len(acts) < asksPage || told && acts[len(acts)-1].Time.Before(day) {
			return nil
		}
		before = acts[len(acts)-1].Ref
	}
}

// asksPage — по сколько запросов читается список действий; тесты уменьшают.
var asksPage = 500

// list — запросы, которые человеку видны, новые первыми.
func (s *Server) list(w http.ResponseWriter, _ *http.Request, p *person) {
	if !s.viewed(w, view.ViewEvent{Viewer: p.name, What: "requests"}, true) {
		return
	}
	now, dept := s.cfg.Now(), users.Departments(s.cfg.Users.People())
	out := []Request{}
	over, before := 0, ""
	newer := map[[3]string]bool{} // о чём спрошено позже: список — от новых к старым
	for {
		acts := s.cfg.Actions.List(view.ActionQuery{Asks: true, Before: before, Limit: asksPage})
		for _, a := range acts {
			if !p.sees(a.Agent) {
				continue
			}
			about := [3]string{a.Source, a.Agent, a.Ask.Sum}
			q := s.request(a, p, dept, now, newer[about])
			newer[about] = newer[about] || a.Intact
			if q.Status == Used || q.Status == Denied || q.Status == Late || q.Status == Again || q.Status == Void {
				if over++; over > maxShown {
					continue
				}
			}
			out = append(out, q)
		}
		// Старше суток никто уже не ждёт: дальше — только решённые.
		if len(acts) < asksPage || over >= maxShown && now.Sub(acts[len(acts)-1].Time) > approval.Wait {
			break
		}
		before = acts[len(acts)-1].Ref
	}
	st := s.cfg.Actions.Status()
	answer := map[string]any{"requests": out, "read": st.Read, "problems": st.NotIntact}
	if r := st.Restored; r != nil && now.Sub(r.At) <= restoredShown {
		answer["restored"] = map[string]time.Time{"copied": r.Copied, "at": r.At}
	}
	h, err := s.halted(p)
	if err != nil {
		s.cfg.Log.Error("whether the agents are stopped could not be read", "err", err)
		s.fail(w, http.StatusServiceUnavailable, "whether the agents are stopped could not be read; the reason is in esapprove's log")
		return
	}
	if h != nil {
		answer["stopped"] = h
	}
	s.json(w, answer)
}

// restoredShown — сколько после подъёма из копии страница говорит, что запросов
// между копией и поломкой она не знает: спросит агент о том же позже — скажет сам
// запрос (earlier).
const restoredShown = 7 * 24 * time.Hour

// find — запрос ref, если он виден человеку; иначе ответ 404 уже ушёл. Чужой
// запрос — как неизвестный.
func (s *Server) find(w http.ResponseWriter, r *http.Request, p *person) (view.Action, bool) {
	d, ok := s.cfg.Actions.Detail(r.PathValue("ref"))
	if !ok || d.Ask == nil || d.Ask.Same != "" || !p.sees(d.Agent) {
		s.fail(w, http.StatusNotFound, "no such request among those read")
		return view.Action{}, false
	}
	return d.Action, true
}

// shown — то, что выполнится, из квитанции действия a, и отпечаток этого. Он
// обязан быть тем же, что записал esmcp: иначе человек решал бы об одном, а
// выполнилось бы другое.
func (s *Server) shown(a view.Action) (parts []string, change *RecordChange, sum string, err error) {
	body, err := s.cfg.Actions.Asked(a.Ref)
	if err != nil {
		return nil, nil, "", err
	}
	if sum, err = approval.Sum(body); err != nil {
		return nil, nil, "", err
	}
	if sum != a.Ask.Sum {
		return nil, nil, "", errors.New("the text of the action is not the one its server asks to approve")
	}
	var b struct {
		SQL        string          `json:"sql"`
		Statements []string        `json:"statements"`
		Ops        json.RawMessage `json:"ops"`
		Change     json.RawMessage `json:"change"`
	}
	if err := json.Unmarshal(body, &b); err != nil {
		return nil, nil, "", err
	}
	switch {
	case len(b.Statements) > 0:
		return b.Statements, nil, sum, nil
	case b.SQL != "":
		return []string{b.SQL}, nil, sum, nil
	case len(b.Ops) > 0 && string(b.Ops) != "null":
		return []string{string(b.Ops)}, nil, sum, nil
	case len(b.Change) > 0 && string(b.Change) != "null":
		c, err := gateway.ParseChange(b.Change)
		if err != nil {
			return nil, nil, "", err
		}
		return []string{}, &RecordChange{System: c.System, Record: c.RecordText(), Fields: c.Fields()}, sum, nil
	}
	return []string{}, nil, sum, nil // откат: что он вернёт, говорит Undone
}

// open — запрос целиком.
func (s *Server) open(w http.ResponseWriter, r *http.Request, p *person) {
	a, ok := s.find(w, r, p)
	if !ok || !s.viewed(w, view.ViewEvent{Viewer: p.name, What: "request", Req: a.Ref, User: a.Agent}, false) {
		return
	}
	d := Detail{Request: s.request(a, p, users.Departments(s.cfg.Users.People()), s.cfg.Now(), s.askedAgain(a)), Parts: []string{}}
	parts, change, sum, err := s.shown(a)
	if err != nil {
		// Без текста решать не о чем: страница покажет почему, кнопок не будет.
		s.cfg.Log.Warn("a request cannot be shown whole", "action", a.ID, "err", err)
		d.Problem = err.Error()
		s.json(w, d)
		return
	}
	d.Parts, d.Change, d.Sum, d.Earlier = parts, change, sum, s.earlier(a)
	if a.UndoesRef != "" {
		if t, ok := s.cfg.Actions.Detail(a.UndoesRef); ok && p.sees(t.Agent) {
			d.Undone = &Undone{ID: t.ID, Agent: t.Agent, Time: t.Time, Rows: t.Rows, What: t.Full}
		}
	}
	s.json(w, d)
}

// decide — решение человека: {"allow": true|false, "sum": отпечаток
// показанного, "comment": слова агенту}. Разрешить можно ждущее и то, чьё
// прежнее разрешение прошло; запретить — и разрешённое, пока агент им не
// воспользовался. Запрет окончательный: агенту он уже мог быть сказан.
func (s *Server) decide(w http.ResponseWriter, r *http.Request, p *person) {
	a, ok := s.find(w, r, p)
	if !ok {
		return
	}
	var ask struct {
		Allow   *bool  `json:"allow"`
		Sum     string `json:"sum"`
		Comment string `json:"comment"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ask); err != nil || ask.Allow == nil {
		s.fail(w, http.StatusBadRequest, `the decision is {"allow": true or false, "sum": "…", "comment": "…"}`)
		return
	}
	comment := oneLine(ask.Comment)
	if len(comment) > approval.MaxComment {
		s.fail(w, http.StatusBadRequest, fmt.Sprintf("the comment is longer than %d bytes", approval.MaxComment))
		return
	}
	if p.own(a) {
		s.cfg.Log.Warn("a person tried to decide on the change of their own agent", "person", p.name, "action", a.ID, "agent", a.Agent)
		s.stats.refuse(whyOwn)
		s.fail(w, http.StatusForbidden, "this is a change of your own agent: another person must decide")
		return
	}
	_, _, sum, err := s.shown(a)
	if err != nil {
		s.fail(w, http.StatusConflict, "the request cannot be decided on: "+err.Error())
		return
	}
	if ask.Sum != sum {
		s.fail(w, http.StatusConflict, "the page showed another text: open the request again")
		return
	}
	// Состояние — под тем же замком, что и запись: пока человек читал, решить
	// мог другой.
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Now()
	st, _ := status(a, s.last(a), now, s.askedAgain(a))
	if can := st == Waiting || st == Expired || st == Allowed && !*ask.Allow; !can {
		why := "the request is already " + st
		switch st {
		case Again:
			why = "the agent has asked for the same change again: decide on the newer request"
		case Void:
			why = "the server was restored from a copy and has forgotten this request: the agent has to ask again"
		}
		s.fail(w, http.StatusConflict, why)
		return
	}
	d := approval.Decision{Server: a.Gateway, Agent: a.Agent, Owner: a.Owner, Tool: a.Tool, Sum: sum, Rows: a.Ask.Rows, More: a.Ask.More,
		By: p.name, TokenID: p.tokenID, Comment: comment}
	app, err := s.cfg.Chain.Append(d.Draft(a.ID, *ask.Allow, now))
	if err != nil {
		s.cfg.Log.Error("the decision could not be written", "action", a.ID, "by", p.name, "err", err)
		s.fail(w, http.StatusServiceUnavailable, "the decision could not be written, so there is none; the reason is in esapprove's log")
		return
	}
	d.Allow, d.Time = *ask.Allow, app.Receipt.Time
	s.decided[a.ID] = d
	s.stats.decide(d.Allow, d.Time.Sub(a.Time))
	s.cfg.Log.Info("decided", "action", a.ID, "allow", d.Allow, "by", d.By, "agent", d.Agent, "server", a.Source, "rows", d.Rows, "comment", d.Comment)
	s.json(w, map[string]any{"ok": true})
}

// oneLine — слова человека одной строкой: они идут в ответ агенту и в
// квитанцию. Управляющие знаки и переводы строк — пробелы.
func oneLine(s string) string {
	s = strings.ToValidUTF8(s, string(utf8.RuneError))
	return strings.Join(strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }), " ")
}

// viewed пишет просмотр; false — не лёг, ответ 503 уже ушёл: смотреть, не
// оставляя следа, хуже, чем не смотреть (как на странице руководителя).
func (s *Server) viewed(w http.ResponseWriter, ev view.ViewEvent, again bool) bool {
	if err := s.cfg.Views.Record(ev, again); err != nil {
		s.fail(w, http.StatusServiceUnavailable, "the view log cannot be written, so nothing is shown; the reason is in esapprove's log")
		return false
	}
	return true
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
