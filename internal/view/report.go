package view

// ОТЧЁТ ДЛЯ ДИРЕКТОРА (DECISIONS, п. 166): одна страница на печать за месяц — сколько спрашивали
// модели, что личное ушло в облако, что поменяли агенты и кто это разрешил, что стало иначе в
// правилах, цел ли журнал.
//
// Всё здесь — счёт по тем же квитанциям, что показывает страница, и тому же смотрящему:
// директор видит весь офис, руководитель отдела — свой отдел. Запросы считает хранилище списка
// (память или PostgreSQL), действия — память страницы; с какого времени она их знает, отчёт
// говорит сам: пустой месяц и месяц, которого страница не застала, — не одно и то же.

import (
	"cmp"
	"fmt"
	"math"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// Пределы списков отчёта: он для одной страницы, остальное — на вкладках.
const (
	maxReportLeaks    = 10
	maxReportLargest  = 5
	maxReportSpenders = 10
	maxReportSettings = 20
	// stopGap — отказы остановленным агентам с таким промежутком — уже другая остановка.
	stopGap = 12 * time.Hour
)

// PersonSum — что отправил моделям один человек (или агент) под отбором.
type PersonSum struct {
	User       string `json:"user"`
	Department string `json:"department,omitempty"` // ставит сервер по списку сотрудников
	Requests   int    `json:"requests"`
	Cloud      int    `json:"cloud"`
	Local      int    `json:"local"`
	Refused    int    `json:"refused"`
	Exposed    int    `json:"exposed"`
	Labelled   int    `json:"labelled"`
	// Unchecked — ушло в облако, а проверено ли на личное — нет: проверка выключена или тело не
	// прочиталось. Без этого счёта «личного не ушло» говорил бы и отчёт, где никто не смотрел.
	Unchecked int `json:"unchecked"`
	// TokensCloud, TokensLocal — сколько токенов прочли и написали для него модели облака и своя;
	// TokensDay — облако в самые большие его сутки: по ним выбирают предел в правиле (п. 173).
	TokensCloud int64 `json:"tokens_cloud"`
	TokensLocal int64 `json:"tokens_local"`
	TokensDay   int64 `json:"tokens_day"`
	// Estimated — у скольких ответов токены прикинул шлюз, Uncounted — у скольких они
	// неизвестны.
	Estimated int `json:"estimated"`
	Uncounted int `json:"uncounted"`
	// Kinds — какое личное ушло у него в облако как есть и в скольких запросах.
	Kinds []Find `json:"kinds,omitempty"`
}

// unchecked — запрос ушёл в облако, ответ пришёл, а проверки на личное в квитанциях нет.
func (e *Entry) unchecked() bool {
	return e.Answered && !e.Checked && e.Exposed == "" && e.Labelled == "" && len(e.left("-")) > 0
}

// ListPeople — счёт по людям под отбором q, по имени. Сутки — от начала отбора: у отчёта это
// полночь смотрящего.
func (ix *Index) ListPeople(q Query) ([]PersonSum, error) {
	text := strings.ToLower(q.Text)
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	sums, kinds, days := map[string]*PersonSum{}, map[string]map[string]int{}, map[string]map[int64]int64{}
	for _, e := range ix.entries {
		if !e.matches(q, text, false) {
			continue
		}
		p := sums[e.User]
		if p == nil {
			p = &PersonSum{User: e.User}
			sums[e.User], kinds[e.User], days[e.User] = p, map[string]int{}, map[int64]int64{}
		}
		p.Requests++
		if e.Estimated {
			p.Estimated++
		}
		if e.Uncounted {
			p.Uncounted++
		}
		switch e.RouteOf() {
		case "local":
			p.Local++
			p.TokensLocal += e.tokens()
		case "refused":
			p.Refused++
		case "cloud":
			p.Cloud++
			p.TokensCloud += e.tokens()
			day := int64(math.Floor(e.Time.Sub(dayZero(q)).Seconds() / 86400))
			days[e.User][day] += e.tokens()
			p.TokensDay = max(p.TokensDay, days[e.User][day])
			if leaked := e.leaked(); len(leaked) > 0 {
				p.Exposed++
				for _, k := range leaked {
					kinds[e.User][k]++
				}
			}
			if len(e.left(e.Labelled)) > 0 {
				p.Labelled++
			}
			if e.unchecked() {
				p.Unchecked++
			}
		}
	}
	out := make([]PersonSum, 0, len(sums))
	for name, p := range sums {
		if p.Exposed > 0 {
			p.Kinds = sortedFinds(kinds[name])
		}
		out = append(out, *p)
	}
	slices.SortFunc(out, func(a, b PersonSum) int { return strings.Compare(a.User, b.User) })
	return out, nil
}

// dayZero — откуда считаются сутки отбора q.
func dayZero(q Query) time.Time {
	if q.From.IsZero() {
		return time.Unix(0, 0)
	}
	return q.From
}

// estimatedSQL, uncountedSQL — то же, что Entry.Estimated и Entry.Uncounted, по тексту квитанций:
// имя поля со своими кавычками бывает в нём только полем.
const (
	estimatedSQL = `response LIKE '%"estimated":true%'`
	uncountedSQL = `answered AND status = 200 AND error = '' AND response NOT LIKE '%"usage":{%' AND response NOT LIKE '%"seen":{%'`
)

// uncheckedSQL — то же, что Entry.unchecked: "checked" в тексте квитанции бывает только именем
// поля — в словах человека кавычки экранированы. Ответа ещё нет — response пуст, и условие не
// выполнено.
const uncheckedSQL = `exposed = '' AND exposed_after = '' AND labelled = '' AND ` + leftSQL + ` AND request NOT LIKE '%"checked":true%' AND response NOT LIKE '%"checked":true%'`

// ListPeople — то же из базы.
func (p *PG) ListPeople(q Query) ([]PersonSum, error) {
	cond := ""
	if w := p.where(q, false); len(w) > 0 {
		cond = " AND " + strings.Join(w, " AND ")
	}
	res, err := p.query(fmt.Sprintf(`SELECT user_name, count(*), count(*) FILTER (WHERE %[6]s), count(*) FILTER (WHERE %[13]s),
	count(*) FILTER (WHERE refused <> '' OR error = 'refused'), count(*) FILTER (WHERE %[3]s), count(*) FILTER (WHERE %[4]s), count(*) FILTER (WHERE %[5]s),
	%[7]s, %[8]s, count(*) FILTER (WHERE %[9]s), count(*) FILTER (WHERE %[10]s)
FROM %[1]s.requests WHERE true%[2]s GROUP BY user_name ORDER BY user_name COLLATE "C";
SELECT user_name, k, count(DISTINCT req) FROM %[1]s.requests, unnest(string_to_array(exposed || ',' || exposed_after, ',')) AS k WHERE k <> '' AND %[3]s%[2]s GROUP BY user_name, k;
SELECT user_name, max(n) FROM (SELECT user_name, %[11]s AS n FROM %[1]s.requests WHERE %[6]s%[2]s GROUP BY user_name, floor(extract(epoch FROM asked_at - %[12]s) / 86400)) AS d GROUP BY user_name`,
		p.s, cond, exposedSQL, labelledSQL, uncheckedSQL, cloudSQL, sqlTotal("CASE WHEN "+cloudSQL+" THEN "+sqlTokens+" END"), sqlTotal("CASE WHEN "+localSQL+" THEN "+sqlTokens+" END"),
		estimatedSQL, uncountedSQL, sqlTotal(sqlTokens), ts(dayZero(q)), localSQL))
	if err != nil {
		return nil, dbError{err}
	}
	kinds := map[string]map[string]int{}
	for _, r := range res[1].Rows {
		name := str(r[0])
		if kinds[name] == nil {
			kinds[name] = map[string]int{}
		}
		kinds[name][str(r[1])] = int(num(r[2]))
	}
	days := map[string]int64{}
	for _, r := range res[2].Rows {
		days[str(r[0])] = num(r[1])
	}
	out := make([]PersonSum, 0, len(res[0].Rows))
	for _, r := range res[0].Rows {
		s := PersonSum{User: str(r[0]), Requests: int(num(r[1])), Cloud: int(num(r[2])), Local: int(num(r[3])), Refused: int(num(r[4])), Exposed: int(num(r[5])), Labelled: int(num(r[6])), Unchecked: int(num(r[7])),
			TokensCloud: num(r[8]), TokensLocal: num(r[9]), Estimated: int(num(r[10])), Uncounted: int(num(r[11])), TokensDay: days[str(r[0])]}
		if s.Exposed > 0 {
			s.Kinds = sortedFinds(kinds[s.User])
		}
		out = append(out, s)
	}
	return out, nil
}

// SystemSum — что агенты сделали в одной системе (источник действий).
type SystemSum struct {
	Name string `json:"name"`
	// Done — действий, которые что-то изменили; Rows — сколько записей, NoCount — у скольких
	// действий это число неизвестно. Отмены сюда не идут: Undone — сколько из Done отменено.
	Done    int `json:"done"`
	Rows    int `json:"rows"`
	NoCount int `json:"no_count,omitempty"`
	Undone  int `json:"undone"`
	// Refused — остановлено до изменения: правилом, пределом, людьми (вопросы человеку — не
	// здесь, а в Asked); Failed — не вышло, и ничего не осталось; Unknown — исхода нет или он
	// неясен.
	Refused int `json:"refused"`
	Failed  int `json:"failed"`
	Unknown int `json:"unknown"`
	// Asked — сколько раз спросили человека; Allowed — по его разрешению выполнено; Denied — он
	// запретил, и агент об этом узнал.
	Asked   int `json:"asked"`
	Allowed int `json:"allowed"`
	Denied  int `json:"denied"`
}

// DeciderSum — кто решал за людей: сколько изменений разрешил (и сколько в них записей) и
// сколько запретил.
type DeciderSum struct {
	Name    string `json:"name"`
	Allowed int    `json:"allowed"`
	Rows    int    `json:"rows"`
	Denied  int    `json:"denied"`
}

// StopSum — остановка агентов, как её видно по отказам: кто остановил, первый и последний
// отказ, сколько их.
type StopSum struct {
	By    string    `json:"by"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
	Calls int       `json:"calls"`
}

// ActionReport — действия агентов за время отчёта.
type ActionReport struct {
	Since    time.Time    `json:"since,omitzero"` // раньше страница действий не знает
	Agents   int          `json:"agents"`         // под сколькими именами что-то менялось
	Systems  []SystemSum  `json:"systems"`
	Deciders []DeciderSum `json:"deciders"`
	Largest  []Action     `json:"largest"`
	Stops    []StopSum    `json:"stops"`
}

// Report — действия под отбором q (время и чьи): счёт, кто решал, крупнейшие.
func (a *Actions) Report(q ActionQuery) ActionReport {
	a.mu.RLock()
	defer a.mu.RUnlock()
	var (
		r        ActionReport
		sums     = make([]SystemSum, len(a.sources))
		at       = map[*actionSource]int{}
		deciders = map[string]*DeciderSum{}
		agents   = map[string]bool{}
		changed  []*Action
		stopped  []*Action
	)
	for i, s := range a.sources {
		sums[i].Name, at[s] = s.Name, i
	}
	decider := func(name string) *DeciderSum {
		d := deciders[name]
		if d == nil {
			d = &DeciderSum{Name: name}
			deciders[name] = d
		}
		return d
	}
	for _, e := range a.entries {
		if r.Since.IsZero() || e.Time.Before(r.Since) {
			r.Since = e.Time
		}
		if !e.matches(q, "") {
			continue
		}
		s := &sums[at[e.src]]
		switch {
		case e.Ask != nil:
			s.Asked++
		case e.Outcome == "refused":
			s.Refused++
			switch {
			case e.Cause == causeDenied:
				s.Denied++
				if e.By != "" {
					decider(e.By).Denied++
				}
			case e.Cause == causeStopped:
				stopped = append(stopped, e)
			}
		case e.Undoes != "": // отмена — не новое изменение: она видна у того, что вернула
		case e.Outcome == "committed":
			s.Done++
			s.Rows += e.Rows
			if e.RowsUnknown {
				s.NoCount++
			}
			if u := a.undoOf(e); u != nil && (u.Outcome == "committed" || u.Tool == toolUndo && u.Outcome == "pending") {
				s.Undone++
			}
			if p := e.Approved; p != nil {
				s.Allowed++
				d := decider(p.By)
				d.Allowed++
				d.Rows += e.Rows
			}
			agents[e.Agent] = true
			changed = append(changed, e)
		case e.Outcome == "failed":
			s.Failed++
		default:
			s.Unknown++
		}
	}
	r.Agents = len(agents)
	r.Systems = []SystemSum{}
	for _, s := range sums {
		if (s != SystemSum{Name: s.Name}) {
			r.Systems = append(r.Systems, s)
		}
	}
	r.Deciders = []DeciderSum{}
	for _, d := range deciders {
		r.Deciders = append(r.Deciders, *d)
	}
	slices.SortFunc(r.Deciders, func(x, y DeciderSum) int {
		if d := y.Allowed + y.Denied - x.Allowed - x.Denied; d != 0 {
			return d
		}
		return strings.Compare(x.Name, y.Name)
	})
	sort.SliceStable(changed, func(i, j int) bool {
		if changed[i].Rows != changed[j].Rows {
			return changed[i].Rows > changed[j].Rows
		}
		return changed[i].Time.After(changed[j].Time)
	})
	r.Largest = []Action{}
	for _, e := range changed {
		if len(r.Largest) == maxReportLargest || e.Rows < 2 {
			break // одна запись — не крупное
		}
		r.Largest = append(r.Largest, a.out(e))
	}
	r.Stops = stops(stopped)
	return r
}

// causeDenied, causeStopped — причины отказов, за которыми человек (mcpcore.CauseDenied,
// CauseStopped); toolUndo — программа, которой человек возвращает сделанное: исхода она не пишет.
const (
	causeDenied  = "denied"
	causeStopped = "stopped"
	toolUndo     = "esundo"
)

// stops — отказы остановленным агентам list по остановкам: кто остановил и когда.
func stops(list []*Action) []StopSum {
	slices.SortFunc(list, func(a, b *Action) int { return a.Time.Compare(b.Time) })
	out, last := []StopSum{}, map[string]int{}
	for _, e := range list {
		i, ok := last[e.By]
		if !ok || e.Time.Sub(out[i].Last) > stopGap {
			i = len(out)
			out, last[e.By] = append(out, StopSum{By: e.By, First: e.Time}), i
		}
		out[i].Last = e.Time
		out[i].Calls++
	}
	return out
}

// TeamSum — отдел: сколько в нём спрашивали и что личное из него ушло. Без имени — те, у кого
// отдела нет, и имена, которых в списке сотрудников нет.
type TeamSum struct {
	Name     string `json:"name"`
	People   int    `json:"people"`
	Requests int    `json:"requests"`
	Cloud    int    `json:"cloud"`
	Local    int    `json:"local"`
	Refused  int    `json:"refused"`
	Exposed  int    `json:"exposed"`
	Labelled int    `json:"labelled"`
	// TokensCloud, TokensLocal — сколько токенов прочли и написали для него модели облака и
	// своя.
	TokensCloud int64 `json:"tokens_cloud"`
	TokensLocal int64 `json:"tokens_local"`
}

// TokenSum — токены всех, о ком отчёт: у моделей облака и у своей, у скольких ответов они
// прикинуты шлюзом и у скольких неизвестны.
type TokenSum struct {
	Cloud     int64 `json:"cloud"`
	Local     int64 `json:"local"`
	Estimated int   `json:"estimated"`
	Uncounted int   `json:"uncounted"`
}

// Report — отчёт за время [From, To).
type Report struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
	// All — о всём офисе; иначе Departments — о каких отделах.
	All         bool     `json:"all"`
	Departments []string `json:"departments"`
	// Since — с какого времени страница знает запросы; нуль — не знает ни одного.
	Since time.Time `json:"since,omitzero"`
	// Requests, People — сколько запросов и от скольких отправителей.
	Requests int       `json:"requests"`
	People   int       `json:"people"`
	Routes   Routes    `json:"routes"`
	Teams    []TeamSum `json:"teams"`
	// Unchecked — сколько запросов ушло в облако без проверки на личное.
	Unchecked int `json:"unchecked"`
	// Tokens — сколько токенов вышло; Spenders — у кого больше в облаке, а потом — у своей
	// модели: платят за облако; SpendersMore — сколько людей сверх показанных.
	Tokens       TokenSum    `json:"tokens"`
	Spenders     []PersonSum `json:"spenders"`
	SpendersMore int         `json:"spenders_more,omitempty"`
	// Leaks — чьё личное ушло в облако как есть, чаще — раньше; LeaksMore — сколько людей сверх
	// показанных.
	Leaks     []PersonSum `json:"leaks"`
	LeaksMore int         `json:"leaks_more,omitempty"`
	// Actions — действия агентов; nil — страница их не читает.
	Actions *ActionReport `json:"actions,omitempty"`
	// Settings — смены правил и людей, новые сверху, — тому, кто видит всех.
	Settings     []Settings `json:"settings"`
	SettingsMore int        `json:"settings_more,omitempty"`
	// Receipts, NotIntact — сколько квитанций страница прочла за всё время и сколько не целы.
	Receipts  int `json:"receipts"`
	NotIntact int `json:"not_intact"`
}

// report — GET /api/report?from=&to=&department=: отчёт за время — тому, кто видит весь офис
// или хотя бы отдел.
func (s *Server) report(w http.ResponseWriter, r *http.Request) {
	v := viewerOf(r.Context())
	if v.own {
		s.fail(w, http.StatusForbidden, "the report is for those who see a department or everybody")
		return
	}
	q, ok := s.query(w, r)
	if !ok {
		return
	}
	if q.From.IsZero() || !q.To.After(q.From) {
		s.fail(w, http.StatusBadRequest, "the report is about a time: from and to, and to is later")
		return
	}
	dept := r.URL.Query().Get("department")
	q = Query{From: q.From, To: q.To, Only: q.Only} // отчёт — обо всех, кого видно
	if !s.viewed(w, ViewEvent{Viewer: v.name, What: "report", Query: &ViewQuery{Department: dept, From: r.URL.Query().Get("from"), To: r.URL.Query().Get("to")}}, true) {
		return
	}
	rep, err := s.reportOf(v, q, dept)
	s.answer(w, rep, err)
}

func (s *Server) reportOf(v *viewer, q Query, dept string) (*Report, error) {
	rep := &Report{From: q.From, To: q.To, All: v.all && dept == "", Departments: append([]string{}, v.depts...), Teams: []TeamSum{}, Spenders: []PersonSum{}, Leaks: []PersonSum{}, Settings: []Settings{}}
	if dept != "" {
		rep.Departments = []string{dept}
	}
	st, err := s.src.Summary()
	if err != nil {
		return nil, err
	}
	rep.Since, rep.Receipts, rep.NotIntact = st.Since, st.Receipts, st.NotIntact
	if rep.Routes, err = s.src.ListRoutes(q); err != nil {
		return nil, err
	}
	people, err := s.src.ListPeople(q)
	if err != nil {
		return nil, err
	}
	of := users.Departments(s.people())
	teams := map[string]*TeamSum{}
	for _, p := range people {
		p.Department = of[p.User]
		rep.Requests += p.Requests
		rep.Unchecked += p.Unchecked
		t := teams[p.Department]
		if t == nil {
			t = &TeamSum{Name: p.Department}
			teams[p.Department] = t
		}
		t.People++
		t.Requests += p.Requests
		t.Cloud += p.Cloud
		t.Local += p.Local
		t.Refused += p.Refused
		t.Exposed += p.Exposed
		t.Labelled += p.Labelled
		t.TokensCloud += p.TokensCloud
		t.TokensLocal += p.TokensLocal
		rep.Tokens.Cloud += p.TokensCloud
		rep.Tokens.Local += p.TokensLocal
		rep.Tokens.Estimated += p.Estimated
		rep.Tokens.Uncounted += p.Uncounted
		if p.Exposed > 0 {
			rep.Leaks = append(rep.Leaks, p)
		}
		if p.TokensCloud+p.TokensLocal > 0 {
			rep.Spenders = append(rep.Spenders, p)
		}
	}
	rep.People = len(people)
	for _, t := range teams {
		rep.Teams = append(rep.Teams, *t)
	}
	slices.SortFunc(rep.Teams, func(a, b TeamSum) int {
		if d := b.Requests - a.Requests; d != 0 {
			return d
		}
		return strings.Compare(a.Name, b.Name)
	})
	slices.SortStableFunc(rep.Spenders, func(a, b PersonSum) int {
		return cmp.Or(cmp.Compare(b.TokensCloud, a.TokensCloud), cmp.Compare(b.TokensLocal, a.TokensLocal))
	})
	if n := len(rep.Spenders) - maxReportSpenders; n > 0 {
		rep.Spenders, rep.SpendersMore = rep.Spenders[:maxReportSpenders], n
	}
	slices.SortStableFunc(rep.Leaks, func(a, b PersonSum) int { return b.Exposed - a.Exposed })
	if n := len(rep.Leaks) - maxReportLeaks; n > 0 {
		rep.Leaks, rep.LeaksMore = rep.Leaks[:maxReportLeaks], n
	}
	if s.acts != nil {
		a := s.acts.Report(ActionQuery{From: q.From, To: q.To, Only: q.Only})
		rep.Actions = &a
		as := s.acts.Status()
		rep.Receipts += as.Receipts
		rep.NotIntact += as.NotIntact
	}
	if rep.All {
		list, err := s.src.ListSettings()
		if err != nil {
			return nil, err
		}
		for _, c := range list {
			if c.First || c.Time.Before(q.From) || !c.Time.Before(q.To) {
				continue
			}
			if len(rep.Settings) == maxReportSettings {
				rep.SettingsMore++
				continue
			}
			rep.Settings = append(rep.Settings, c)
		}
	}
	return rep, nil
}
