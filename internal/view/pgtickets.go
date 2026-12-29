package view

// Задачи (tickets.go) со списком в Postgres: счёт — по столбцам, как счёт
// маршрутов и сотрудников. Столбцы, по которым считают, показ строки сверяет с
// подписанными квитанциями (rebuild), поэтому первый вопрос сеанса страница
// показывает по столбцу, а открывается он своей карточкой — со сверкой.

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Слова SQL, повторяющие счёт в памяти: TicketSum.add, Entry.failed,
// Entry.RouteOf, Entry.asked, Entry.again.
var (
	sqlRefused = "(refused <> '' OR error = " + lit(refusedError) + ")"
	sqlFailed  = "(error <> " + lit(refusedError) + " AND (error <> '' OR status >= 400) AND class = ANY(" + textArray(workClasses) + "))"
	sqlAsked   = "(request IS NOT NULL AND agent_id = '' AND class IN ('', 'main') AND btrim(question, E' \\t\\r\\n') <> '' AND btrim(question, E' \\t\\r\\n') <> ALL(" + textArray(clientNotes) + "))"
	sqlAgain   = "(local = " + lit(localDown) + " AND strpos(request, '\"of\":\"') > 0)"
	sqlTokens  = "tokens_in + tokens_out + CASE WHEN api = " + lit(anthropicAPI) + " THEN tokens_cache ELSE 0 END"
	sqlSum     = "count(*), " + sqlTotal("tokens_in") + ", " + sqlTotal("CASE WHEN api = "+lit(anthropicAPI)+" THEN tokens_cache ELSE 0 END") + ", " + sqlTotal("tokens_out") +
		", count(*) FILTER (WHERE " + sqlFailed + "), count(*) FILTER (WHERE " + sqlRefused + ")" +
		", (extract(epoch from min(asked_at))*1000000)::bigint, (extract(epoch from max(asked_at))*1000000)::bigint"
	sqlSessions = "count(DISTINCT (user_name, session)) FILTER (WHERE session <> '')"
	sqlModel    = "COALESCE(NULLIF(model, ''), seen_model)" // как Entry.ModelOf
)

// sumCols — сколько столбцов даёт sqlSum.
const sumCols = 8

// sqlTotal — сумма столбца: у чужой квитанции в нём может быть любое число, и
// сумма, не влезшая в bigint, отказала бы всей странице.
func sqlTotal(x string) string {
	return "LEAST(coalesce(sum(" + x + "), 0), 9223372036854775807)::bigint"
}

// sumOf — счёт из столбцов sqlSum.
func sumOf(r []*string) TicketSum {
	return TicketSum{Requests: int(num(r[0])), TokensIn: num(r[1]), TokensCache: num(r[2]), TokensOut: num(r[3]),
		Errors: int(num(r[4])), Refused: int(num(r[5])), First: micros(r[6]), Last: micros(r[7])}
}

func (p *PG) ListTickets(q Query) ([]TicketRow, error) {
	where := append([]string{"ticket <> ''"}, p.where(Query{User: q.User, From: q.From, To: q.To, Only: q.Only}, false)...)
	if text := strings.ToLower(strings.TrimSpace(q.Text)); text != "" {
		where = append(where, "strpos(lower(ticket), "+lit(text)+") > 0")
	}
	res, err := p.query(fmt.Sprintf("SELECT %s, ticket, %s, array_to_json(array_agg(DISTINCT user_name))::text FROM %s.requests WHERE %s GROUP BY ticket ORDER BY max(asked_at) DESC, ticket LIMIT %d",
		sqlSum, sqlSessions, p.s, strings.Join(where, " AND "), maxTickets))
	if err != nil {
		return nil, dbError{err}
	}
	out := []TicketRow{}
	for _, r := range res[0].Rows {
		t := TicketRow{TicketSum: sumOf(r), Ticket: str(r[sumCols]), Sessions: int(num(r[sumCols+1]))}
		_ = json.Unmarshal([]byte(str(r[sumCols+2])), &t.People)
		out = append(out, t)
	}
	return out, nil
}

func (p *PG) OpenTicket(q Query) (TicketPage, bool, error) {
	if q.Ticket == "" {
		return TicketPage{}, false, nil
	}
	cond := strings.Join(p.where(Query{User: q.User, From: q.From, To: q.To, Only: q.Only, Ticket: q.Ticket}, false), " AND ")
	from := " FROM " + p.s + ".requests AS r WHERE " + cond
	first := func(x string) string {
		return "(array_agg(" + x + " ORDER BY asked_at, req) FILTER (WHERE " + sqlAsked + "))[1]"
	}
	res, err := p.query(strings.Join([]string{
		"SELECT " + sqlSum + ", count(*) FILTER (WHERE local <> '' AND NOT " + sqlRefused + "), count(*) FILTER (WHERE local = '' AND request IS NOT NULL AND NOT " + sqlRefused + ")," +
			" (SELECT count(*) FROM (SELECT 1" + from + " GROUP BY user_name, session) AS s)" + from,
		"SELECT " + sqlSum + ", user_name, count(DISTINCT session) FILTER (WHERE session <> '')" + from + " GROUP BY user_name ORDER BY max(asked_at) DESC, user_name LIMIT 1000",
		"SELECT " + sqlSum + ", " + sqlModel + from + " AND " + sqlModel + " <> '' GROUP BY " + sqlModel + " ORDER BY sum(" + sqlTokens + ") DESC, " + sqlModel + " LIMIT 1000",
		"SELECT " + sqlSum + ", user_name, session, count(*) FILTER (WHERE " + sqlAsked + " AND NOT " + sqlAgain + "), " + first("req") + ", " + first(fmt.Sprintf("left(question, %d)", causeLen)) +
			", (array_agg(client ORDER BY asked_at, req) FILTER (WHERE client <> ''))[1]" + from + fmt.Sprintf(" GROUP BY user_name, session ORDER BY max(asked_at) DESC, user_name, session LIMIT %d", maxTicketParts),
		// Номер, который раньше принёс модели другой запрос, — его, а не этот.
		"SELECT DISTINCT a.id FROM " + p.s + ".requests AS r, unnest(r.actions) AS a(id) WHERE " + cond + " AND r.actions <> '{}'" +
			" AND NOT EXISTS (SELECT 1 FROM " + p.s + ".requests AS e WHERE e.actions <> '{}' AND e.actions @> ARRAY[a.id] AND (e.asked_at, e.req) < (r.asked_at, r.req)) ORDER BY 1 DESC",
	}, ";\n"))
	if err != nil {
		return TicketPage{}, false, dbError{err}
	}
	if len(res) != 5 || len(res[0].Rows) != 1 || num(res[0].Rows[0][0]) == 0 {
		return TicketPage{}, false, nil
	}
	all := res[0].Rows[0]
	t := TicketPage{Ticket: q.Ticket, TicketSum: sumOf(all), Local: int(num(all[sumCols])), Cloud: int(num(all[sumCols+1]))}
	for _, r := range res[1].Rows {
		t.People = append(t.People, TicketPerson{TicketSum: sumOf(r), User: str(r[sumCols]), Sessions: int(num(r[sumCols+1]))})
	}
	for _, r := range res[2].Rows {
		t.Models = append(t.Models, TicketModel{TicketSum: sumOf(r), Model: str(r[sumCols])})
	}
	for _, r := range res[3].Rows {
		t.Sessions = append(t.Sessions, TicketSession{TicketSum: sumOf(r), User: str(r[sumCols]), Session: str(r[sumCols+1]), Questions: int(num(r[sumCols+2])),
			Req: str(r[sumCols+3]), Text: clip(str(r[sumCols+4]), causeLen), Client: str(r[sumCols+5])})
	}
	t.MoreSessions = max(0, int(num(all[sumCols+2]))-len(t.Sessions))
	for _, r := range res[4].Rows {
		t.carried = append(t.carried, str(r[0]))
	}
	t.arrange()
	return t, true, nil
}

func (p *PG) ListCarriers(ids []string) (map[string]Carrier, error) {
	out := map[string]Carrier{}
	if len(ids) == 0 {
		return out, nil
	}
	res, err := p.query(fmt.Sprintf(`SELECT DISTINCT ON (a.id) a.id, r.req, r.user_name, (extract(epoch from r.asked_at)*1000000)::bigint, r.session, r.ticket, %[3]s
FROM %[1]s.requests AS r, unnest(r.actions) AS a(id) WHERE r.actions <> '{}' AND r.actions && %[2]s AND a.id = ANY(%[2]s) ORDER BY a.id, r.asked_at, r.req`, p.s, textArray(ids), sqlVia))
	if err != nil {
		return nil, dbError{err}
	}
	for _, r := range res[0].Rows {
		out[str(r[0])] = Carrier{Req: str(r[1]), User: str(r[2]), Time: micros(r[3]), Session: str(r[4]), Ticket: str(r[5]), via: str(r[6])}
	}
	return out, nil
}

func (p *PG) Question(c Carrier) (*Question, error) {
	if c.Session == "" {
		return nil, nil
	}
	other := "req <> " + lit(c.Req)
	if c.Asked {
		other = "true"
	}
	res, err := p.query(fmt.Sprintf(`SELECT req, (extract(epoch from asked_at)*1000000)::bigint, left(question, %d) FROM %s.requests
WHERE session <> '' AND session = %s AND user_name = %s AND %s AND asked_at <= %s AND %s AND %s = %s ORDER BY asked_at DESC, req DESC LIMIT 1`,
		causeLen, p.s, lit(c.Session), lit(c.User), other, ts(c.Time), sqlAsked, sqlVia, lit(c.via)))
	if err != nil {
		return nil, dbError{err}
	}
	if len(res[0].Rows) == 0 {
		return nil, nil
	}
	r := res[0].Rows[0]
	return &Question{Req: str(r[0]), Time: micros(r[1]), Text: clip(str(r[2]), causeLen)}, nil
}
