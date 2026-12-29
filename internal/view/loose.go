package view

// ДЕЙСТВИЕ, РЕЗУЛЬТАТА КОТОРОГО МОДЕЛЬ НЕ ПОЛУЧИЛА (DECISIONS, п. 157). С вопросом
// человека действие в базе связывает его номер: он лежит в квитанции запроса, который
// принёс модели результат (Carrier, tickets.go). Человек нажал в чате «стоп», чат
// перезапустили — и запроса такого не будет, а данные, может быть, уже другие. В
// задаче не было видно как раз того, что стоит проверить.
//
// Чат называет серверу базы тот же разговор, что и шлюзу, и номер разговора лежит в
// квитанции действия (session). По нему находится запрос, в ответ на который модель
// попросила действие: последний в этом разговоре у того же человека до действия
// (Carrier.Asked). Не раньше looseGap: модель просит инструмент сразу, и запрос
// часовой давности о другом.
//
// ТОЛЬКО ИЗ ЧАТА (P-1186). Номер разговора в запросе с личным токеном — слова того, кто
// его шлёт: так за удалением заказов встал бы вопрос «поправь опечатку». За действием из
// чата (Via) стоят только запросы, которые назвал той же службе он же, — и вопрос, и
// тот, что принёс результат.

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Loose — действие, для которого запроса с его результатом нет: чьё оно, в каком
// разговоре какой службы и когда шло.
type Loose struct {
	ID, User, Session, Via string
	At                     time.Time
}

const (
	// looseGap — сколько могло пройти от запроса до действия: ответ модели, прежние
	// вызовы того же ответа и ожидание решения человека (до часа, п. 128).
	looseGap = 2 * time.Hour
	// maxLoose — сколько таких действий ищется на страницу: их единицы, а больше —
	// когда квитанций шлюза среди прочитанного нет вовсе.
	maxLoose = 50
	// maxTalkActions — сколько действий разговоров смотреть, ища такие: последние.
	maxTalkActions = 500
)

// asks — запрос e мог попросить действие x того же разговора.
func (e *Entry) asks(x Loose) bool {
	return e.User == x.User && e.Via == x.Via && slices.Contains(workClasses, e.Class) && !e.Time.After(x.At) && x.At.Sub(e.Time) <= looseGap
}

// sqlVia — служба, которая назвала сотрудника, из квитанции запроса: своего столбца у неё
// нет. Кавычка без обратной черты перед ней бывает в JSON только у самих ключей и значений,
// и текстом вопроса такого не подделать.
const sqlVia = `coalesce(substring(request from '"via":"([^"]*)"'), '')`

// ListAskers — запросы, в ответ на которые модель попросила действия acts, по их
// номерам.
func (ix *Index) ListAskers(acts []Loose) (map[string]Carrier, error) {
	out := map[string]Carrier{}
	if len(acts) == 0 {
		return out, nil
	}
	bySession := map[string][]Loose{}
	for _, x := range acts {
		bySession[x.Session] = append(bySession[x.Session], x)
	}
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	for _, e := range ix.entries {
		if e.Session == "" {
			continue
		}
		for _, x := range bySession[e.Session] {
			if c, ok := out[x.ID]; e.asks(x) && (!ok || e.Time.After(c.Time) || e.Time.Equal(c.Time) && e.Req > c.Req) {
				out[x.ID] = Carrier{Req: e.Req, User: e.User, Time: e.Time, Session: e.Session, Ticket: e.ticketID(), Asked: true, via: e.Via}
			}
		}
	}
	return out, nil
}

func (p *PG) ListAskers(acts []Loose) (map[string]Carrier, error) {
	out := map[string]Carrier{}
	if len(acts) == 0 {
		return out, nil
	}
	rows := make([]string, len(acts))
	for i, x := range acts {
		rows[i] = fmt.Sprintf("(%s, %s, %s, %s, %s)", lit(x.ID), lit(x.Session), lit(x.User), lit(x.Via), ts(x.At))
	}
	res, err := p.query(fmt.Sprintf(`SELECT a.id, r.req, r.user_name, (extract(epoch from r.asked_at)*1000000)::bigint, r.session, r.ticket, a.via
FROM (VALUES %s) AS a(id, session, who, via, at) CROSS JOIN LATERAL (SELECT req, user_name, asked_at, session, ticket FROM %s.requests
WHERE session <> '' AND session = a.session AND user_name = a.who AND class = ANY(%s) AND asked_at <= a.at AND asked_at >= a.at - interval '%d seconds' AND %s = a.via
ORDER BY asked_at DESC, req DESC LIMIT 1) AS r`, strings.Join(rows, ", "), p.s, textArray(workClasses), int(looseGap/time.Second), sqlVia))
	if err != nil {
		return nil, dbError{err}
	}
	for _, r := range res[0].Rows {
		out[str(r[0])] = Carrier{Req: str(r[1]), User: str(r[2]), Time: micros(r[3]), Session: str(r[4]), Ticket: str(r[5]), Asked: true, via: str(r[6])}
	}
	return out, nil
}

// loose — у действий acts без запроса (From) — запросы, которые их попросили. Чьё
// действие, того и запрос: кто видит одно, видит и другой.
func (s *Server) loose(acts []Action) {
	var ask []Loose
	for _, a := range acts {
		if a.From == nil && a.Via != "" && a.Session != "" && len(ask) < maxLoose {
			ask = append(ask, Loose{ID: a.ID, User: a.Agent, Session: a.Session, Via: a.Via, At: a.Time})
		}
	}
	from, err := s.src.ListAskers(ask)
	if err != nil {
		s.logFailure(err)
		return
	}
	for i := range acts {
		if c, ok := from[acts[i].ID]; ok {
			acts[i].From = &c
		}
	}
}

// alsoDone — действия разговоров in (человек и номер разговора), результата которых
// модель не получила; known — номера, которые и так на странице. own — запрос, который
// действие попросил, — той же страницы.
func (s *Server) alsoDone(v *viewer, in map[[2]string]bool, known []string, own func(*Carrier) bool) []Action {
	if len(in) == 0 {
		return nil
	}
	acts := s.withCarriers(v, s.acts.InSessions(in, known))
	return slices.DeleteFunc(acts, func(a Action) bool { return a.From == nil || !a.From.Asked || !own(a.From) })
}

// InSessions — действия из чата в разговорах in (человек и номер разговора), кроме
// номеров known. Последние maxTalkActions.
func (a *Actions) InSessions(in map[[2]string]bool, known []string) []Action {
	a.mu.RLock()
	defer a.mu.RUnlock()
	var out []Action
	for _, e := range slices.Backward(a.entries) {
		if len(out) == maxTalkActions {
			break
		}
		if e.Via != "" && in[[2]string{e.Agent, e.Session}] && !slices.Contains(known, e.ID) {
			out = append(out, a.out(e))
		}
	}
	return out
}

// talksOf — разговоры задачи p.
func talksOf(p *TicketPage) map[[2]string]bool {
	in := map[[2]string]bool{}
	for _, t := range p.Sessions {
		if t.Session != "" {
			in[[2]string{t.User, t.Session}] = true
		}
	}
	return in
}

// byTime — действия по порядку: принесённые модели и нет — вместе.
func byTime(acts []Action) []Action {
	slices.SortStableFunc(acts, func(x, y Action) int { return cmp.Or(x.Time.Compare(y.Time), strings.Compare(x.Ref, y.Ref)) })
	return acts
}
