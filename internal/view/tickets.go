package view

// ЗАДАЧИ (DECISIONS, п. 126). Номер задачи шлюз берёт из слов человека и
// держит до конца сеанса (llmgate, ticket.go); страница собирает по нему всё,
// что к задаче относится: сеансы разных людей, токены по моделям, отказы — и
// действия в базах.
//
// Действие с запросом связывает номер действия, а не время: сервер esmcp
// отдаёт его агенту, клиент несёт ответ модели следующим запросом, и шлюз
// пишет номер в квитанцию этого запроса (tool_results.actions). Запрос, в
// котором номер встретился ВПЕРВЫЕ, и есть тот, что принёс модели результат;
// дальше тот же номер бывает у повтора запроса и у клиента, который прислал
// хвост разговора заново.

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

const (
	// maxTicketID — номер задачи длиннее шлюз не пишет (приставка — до 32
	// букв, номер — до 9 цифр): такой — не от него.
	maxTicketID = 256
	// maxCarried — столько номеров действий страница берёт из квитанции
	// (llmgate, maxActions — 20).
	maxCarried = 50
	// maxTickets — задач в списке; остальные — отбором по датам и словам.
	maxTickets = 200
	// maxTicketParts — людей, сеансов и действий на странице задачи.
	maxTicketParts = 100
)

// TicketSum — счёт запросов: всей задачи или её части.
type TicketSum struct {
	Requests int `json:"requests"`
	// TokensIn, TokensOut — как их считает API модели. TokensCache — токены
	// входа, которых в этом счёте нет: Anthropic чтение и запись кэша считает
	// отдельно, и у Claude Code это почти весь вход; у OpenAI они уже в
	// TokensIn, и здесь — ноль.
	TokensIn    int64 `json:"tokens_in"`
	TokensCache int64 `json:"tokens_cache,omitempty"`
	TokensOut   int64 `json:"tokens_out"`
	// Errors — сбои запросов самой работы (не служебных: заголовок разговора,
	// проверка предела при запуске); Refused — не пропущено правилами шлюза.
	Errors  int       `json:"errors,omitempty"`
	Refused int       `json:"refused,omitempty"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
}

// TicketRow — задача в списке.
type TicketRow struct {
	Ticket string `json:"ticket"`
	TicketSum
	Sessions int      `json:"sessions"`
	People   []string `json:"people"`
}

// TicketPage — задача целиком: то, что видно смотрящему.
type TicketPage struct {
	Ticket string `json:"ticket"`
	TicketSum
	Cloud    int             `json:"cloud"`
	Local    int             `json:"local"`
	People   []TicketPerson  `json:"people"`
	Models   []TicketModel   `json:"models"`
	Sessions []TicketSession `json:"sessions"`
	// MoreSessions, MoreActions — сколько ещё не поместилось (maxTicketParts).
	MoreSessions int `json:"more_sessions,omitempty"`
	// Actions — что агенты сделали по задаче в базах; ставит сервер по номерам
	// carried. Unread — действий, чьих квитанций среди видимых нет.
	Actions     []Action `json:"actions"`
	MoreActions int      `json:"more_actions,omitempty"`
	Unread      int      `json:"unread_actions,omitempty"`

	carried []string // номера действий, результаты которых принесли запросы задачи
}

// TicketPerson — человек (или агент) в задаче. Department, Owner — по списку
// сотрудников сейчас, ставит сервер.
type TicketPerson struct {
	User       string `json:"user"`
	Department string `json:"department,omitempty"`
	Owner      string `json:"owner,omitempty"`
	TicketSum
	Sessions int `json:"sessions"`
}

// TicketModel — модель, работавшая над задачей.
type TicketModel struct {
	Model string `json:"model"`
	TicketSum
}

// TicketSession — сеанс в задаче: его запросы с этим номером. Session пуст у
// запросов без сеанса (сайт из браузера, клиент, который его не называет): у
// каждого человека они одной строкой.
type TicketSession struct {
	User    string `json:"user"`
	Session string `json:"session"`
	Client  string `json:"client,omitempty"` // программа, со слов клиента
	TicketSum
	Questions int `json:"questions"`
	// Req, Text — первый вопрос человека в сеансе по этой задаче.
	Req  string `json:"req,omitempty"`
	Text string `json:"text,omitempty"`
}

// Carrier — запрос, который первым принёс модели результат действия в базе; Asked —
// такого нет, и это запрос, в ответ на который модель попросила действие (loose.go).
type Carrier struct {
	Req     string    `json:"req"`
	User    string    `json:"user"`
	Time    time.Time `json:"time"`
	Session string    `json:"session,omitempty"`
	Ticket  string    `json:"ticket,omitempty"`
	Asked   bool      `json:"asked,omitempty"`
	// Question — вопрос человека, за которым шло действие (только в карточке).
	Question *Question `json:"question,omitempty"`
	// via — служба, которая назвала в запросе сотрудника (Entry.Via).
	via string
}

// Question — вопрос человека.
type Question struct {
	Req  string    `json:"req"`
	Time time.Time `json:"time"`
	Text string    `json:"text"`
}

// ticketID — номер задачи запроса; "" — не назван.
func (e *Entry) ticketID() string {
	if e.Ticket == nil {
		return ""
	}
	return e.Ticket.ID
}

// actionNumbers — номера действий из квитанции запроса: вида, в каком их
// пишет шлюз, без повторов и не больше maxCarried.
func actionNumbers(ids []string) []string {
	var out []string
	for _, id := range ids {
		if len(out) == maxCarried {
			break
		}
		if gateway.IsActionID(id) && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// workClasses — классы запросов самой работы. Прочие — служебные: их сбой
// человеку не помешал (P-760).
var workClasses = []string{"", "main", "subagent", "workflow", "compaction"}

// failed — запрос работы кончился ошибкой (не отказом по правилам).
func (e *Entry) failed() bool {
	return e.Error != refusedError && (e.Error != "" || e.Status >= 400) && slices.Contains(workClasses, e.Class)
}

// clientNotes — строки, которые пишет сам клиент рядом с результатами
// инструментов (P-706): вопросом человека они не делаются.
var clientNotes = []string{"Tool loaded."}

// asked — вопрос человека: текст его, а не субагента, не служебного запроса и
// не клиента.
func (e *Entry) asked() bool {
	return e.AgentID == "" && (e.Class == "" || e.Class == "main") && strings.TrimSpace(e.Text) != "" && !slices.Contains(clientNotes, strings.TrimSpace(e.Text))
}

// again — тот же вопрос второй раз: облако на него не ответило, и он ушёл к
// локальной модели (Down.Of). Спросили его однажды (P-1102).
func (e *Entry) again() bool { return e.Down != nil && e.Down.Of != "" }

// anthropicAPI — формат, чей счёт токенов входа не включает кэш
// (llmgate.APIAnthropic).
const anthropicAPI = "anthropic"

// add — запрос e в счёт.
func (s *TicketSum) add(e *Entry) {
	s.Requests++
	s.TokensIn += e.TokensIn
	s.TokensOut += e.TokensOut
	if e.API == anthropicAPI {
		s.TokensCache += e.TokensCache
	}
	if e.failed() {
		s.Errors++
	}
	if e.RouteOf() == "refused" {
		s.Refused++
	}
	if s.First.IsZero() || e.Time.Before(s.First) {
		s.First = e.Time
	}
	if e.Time.After(s.Last) {
		s.Last = e.Time
	}
}

// link — номера действий и задачи запроса e — в указатели списка. Под ix.mu.
func (ix *Index) link(e *Entry) {
	if e.Ticket != nil {
		ix.ticketed++
	}
	for _, id := range e.Actions {
		if was := ix.carried[id]; was == nil || e.Time.Before(was.Time) {
			ix.carried[id] = e
		}
	}
}

// unlink — запрос e уходит из списка (или его квитанция прочитана заново).
// Под ix.mu.
func (ix *Index) unlink(e *Entry) {
	if e.Ticket != nil {
		ix.ticketed--
	}
	for _, id := range e.Actions {
		if ix.carried[id] == e {
			delete(ix.carried, id)
		}
	}
}

// ListTickets — задачи отбора q, последние по времени первыми, не больше
// maxTickets; Text — часть номера.
func (ix *Index) ListTickets(q Query) ([]TicketRow, error) {
	text := strings.ToLower(strings.TrimSpace(q.Text))
	q = Query{User: q.User, From: q.From, To: q.To, Only: q.Only}
	type sums struct {
		row      *TicketRow
		sessions map[string]bool
		people   map[string]bool
	}
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	byID := map[string]*sums{}
	for _, e := range ix.entries {
		if e.Ticket == nil || text != "" && !strings.Contains(strings.ToLower(e.Ticket.ID), text) || !e.matches(q, "", false) {
			continue
		}
		s := byID[e.Ticket.ID]
		if s == nil {
			s = &sums{&TicketRow{Ticket: e.Ticket.ID}, map[string]bool{}, map[string]bool{}}
			byID[e.Ticket.ID] = s
		}
		s.row.add(e)
		s.people[e.User] = true
		if e.Session != "" {
			s.sessions[e.User+"\n"+e.Session] = true
		}
	}
	out := make([]TicketRow, 0, len(byID))
	for _, s := range byID {
		s.row.Sessions = len(s.sessions)
		for name := range s.people {
			s.row.People = append(s.row.People, name)
		}
		slices.Sort(s.row.People)
		out = append(out, *s.row)
	}
	slices.SortFunc(out, func(a, b TicketRow) int { return cmp.Or(b.Last.Compare(a.Last), cmp.Compare(a.Ticket, b.Ticket)) })
	return out[:min(len(out), maxTickets)], nil
}

// OpenTicket — задача q.Ticket: то, что в ней видно под отбором q (кто
// смотрит, сотрудник, даты). ok false — такой задачи среди видимого нет.
func (ix *Index) OpenTicket(q Query) (TicketPage, bool, error) {
	if q.Ticket == "" {
		return TicketPage{}, false, nil
	}
	q = Query{User: q.User, From: q.From, To: q.To, Only: q.Only, Ticket: q.Ticket}
	p := TicketPage{Ticket: q.Ticket}
	people, models, sessions := map[string]*TicketPerson{}, map[string]*TicketModel{}, map[[2]string]*TicketSession{}
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	for _, e := range ix.entries {
		if !e.matches(q, "", false) {
			continue
		}
		p.add(e)
		switch e.RouteOf() {
		case "cloud":
			p.Cloud++
		case "local":
			p.Local++
		}
		who := people[e.User]
		if who == nil {
			who = &TicketPerson{User: e.User}
			people[e.User] = who
		}
		who.add(e)
		if model := e.ModelOf(); model != "" {
			m := models[model]
			if m == nil {
				m = &TicketModel{Model: model}
				models[model] = m
			}
			m.add(e)
		}
		key := [2]string{e.User, e.Session}
		s := sessions[key]
		if s == nil {
			s = &TicketSession{User: e.User, Session: e.Session}
			sessions[key] = s
			if e.Session != "" {
				who.Sessions++
			}
		}
		// Вопрос и программа — самого раннего запроса: список читается по
		// файлам, и порядок в нём — не всегда порядок времени.
		if e.asked() {
			if q := ix.byReq[s.Req]; q == nil || e.Time.Before(q.Time) {
				s.Req, s.Text = e.Req, clip(e.Text, causeLen)
			}
			if !e.again() {
				s.Questions++
			}
		}
		if e.Client != "" && (s.Client == "" || e.Time.Before(s.First)) {
			s.Client = e.Client
		}
		s.add(e)
		for _, id := range e.Actions {
			if ix.carried[id] == e {
				p.carried = append(p.carried, id)
			}
		}
	}
	if p.Requests == 0 {
		return TicketPage{}, false, nil
	}
	for _, v := range people {
		p.People = append(p.People, *v)
	}
	for _, v := range models {
		p.Models = append(p.Models, *v)
	}
	for _, v := range sessions {
		p.Sessions = append(p.Sessions, *v)
	}
	p.arrange()
	return p, true, nil
}

// arrange — порядок и пределы частей страницы: люди и сеансы — последние по
// времени первыми, модели — где больше токенов, действия — новые первыми (их
// номер начинается со времени).
func (p *TicketPage) arrange() {
	slices.SortFunc(p.People, func(a, b TicketPerson) int { return cmp.Or(b.Last.Compare(a.Last), cmp.Compare(a.User, b.User)) })
	slices.SortFunc(p.Models, func(a, b TicketModel) int {
		return cmp.Or(cmp.Compare(b.tokens(), a.tokens()), cmp.Compare(a.Model, b.Model))
	})
	slices.SortFunc(p.Sessions, func(a, b TicketSession) int {
		return cmp.Or(b.Last.Compare(a.Last), cmp.Compare(a.User, b.User), cmp.Compare(a.Session, b.Session))
	})
	if n := len(p.Sessions) - maxTicketParts; n > 0 {
		p.Sessions, p.MoreSessions = p.Sessions[:maxTicketParts], p.MoreSessions+n
	}
	slices.Sort(p.carried)
	slices.Reverse(p.carried)
	if n := len(p.carried) - maxTicketParts; n > 0 {
		p.carried, p.MoreActions = p.carried[:maxTicketParts], p.MoreActions+n
	}
	if p.Models == nil {
		p.Models = []TicketModel{}
	}
	p.Actions = []Action{}
}

// tokens — все токены запроса: прочитанное моделью, вместе с взятым из её кэша, и написанное.
func (e *Entry) tokens() int64 {
	n := e.TokensIn + e.TokensOut
	if e.API == anthropicAPI {
		n += e.TokensCache
	}
	return n
}

// tokens — все токены счёта.
func (s *TicketSum) tokens() int64 { return s.TokensIn + s.TokensCache + s.TokensOut }

// ListCarriers — запросы, принёсшие модели результаты действий ids.
func (ix *Index) ListCarriers(ids []string) (map[string]Carrier, error) {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	out := map[string]Carrier{}
	for _, id := range ids {
		if e := ix.carried[id]; e != nil {
			out[id] = Carrier{Req: e.Req, User: e.User, Time: e.Time, Session: e.Session, Ticket: e.ticketID(), via: e.Via}
		}
	}
	return out, nil
}

// Question — вопрос человека, за которым шло действие: последний в том же
// сеансе и от той же службы до запроса c, принёсшего его результат; запрос, который
// действие попросил (c.Asked), и сам может быть вопросом. nil — сеанса клиент не назвал,
// или вопроса среди прочитанного нет.
func (ix *Index) Question(c Carrier) (*Question, error) {
	if c.Session == "" {
		return nil, nil
	}
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	var best *Entry
	for _, e := range ix.entries {
		if e.Session == c.Session && e.User == c.User && e.Via == c.via && (e.Req != c.Req || c.Asked) && !e.Time.After(c.Time) && e.asked() && (best == nil || e.Time.After(best.Time)) {
			best = e
		}
	}
	if best == nil {
		return nil, nil
	}
	return &Question{Req: best.Req, Time: best.Time, Text: clip(best.Text, causeLen)}, nil
}
