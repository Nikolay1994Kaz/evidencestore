package view

// Облако не отвечало — ответила локальная модель (п. 148): причина в списке и
// счёте, в карточке — попытка в облако и ответ вместо неё, туда и обратно; в
// памяти, в Postgres и через API.

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// downed — запрос на маршруте с when_down. down — что шлюз записал о недоступном
// облаке (nil — запрос ушёл в облако), status и err — чем кончился.
func (g *gate) downed(user, session, text string, down map[string]any, status int, err string) string {
	g.t.Helper()
	g.n++
	req := fmt.Sprintf("%sreq%04d", g.prefix, g.n)
	body := map[string]any{"req": req, "route": "/cloud", "api": "openai", "upstream": "api.openai.com", "path": "/chat/completions", "model": "gpt-cloud",
		"session": session, "prompt": text, "messages": 1, "bytes": 100, "sha256": strings.Repeat("0", 64), "checked": true}
	if down != nil {
		body["down"], body["upstream"], body["model_sent"] = down, "127.0.0.1:4000", "own"
	}
	g.write(user, stepRequest, body)
	answer := map[string]any{"req": req, "status": status, "ms": 80, "bytes": 40}
	if err != "" {
		answer["error"] = err
	} else {
		answer["answer"], answer["complete"] = "ответ", true
	}
	g.write(user, stepResponse, answer)
	return req
}

type downData struct {
	before, lost, instead, straight, refused, agent, stays, still, private, other, failed, busy, free, calm, wrong string
}

func writeDown(g *gate) downData {
	var d downData
	why := func(kv ...any) map[string]any {
		m := map[string]any{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	d.before = g.downed("ivanov", "chat-1", "первый вопрос", nil, 200, "")
	d.lost = g.downed("ivanov", "chat-1", "второй вопрос", nil, 0, "upstream-unreachable")
	d.instead = g.downed("ivanov", "chat-1", "второй вопрос", why("why", "unreachable", "of", d.lost), 200, "")
	d.straight = g.downed("ivanov", "chat-1", "третий вопрос", why("why", "unreachable"), 200, "")
	d.refused = g.downed("petrov", "talk-1", "почини тест", nil, 529, "overloaded_error")
	d.agent = g.downed("petrov", "talk-1", "почини тест", why("why", "status 529", "of", d.refused), 200, "")
	d.stays = g.downed("petrov", "talk-1", "дальше", why("sticky", true), 200, "")
	d.still = g.downed("petrov", "talk-1", "и ещё", why("sticky", true), 200, "")
	// Разговор Иванова у локальной модели из-за личного, а не из-за облака: то,
	// что облако в нём не отвечало, причиной не будет.
	d.private = g.route("ivanov", "chat-1", "ещё вопрос", "127.0.0.1:4000", nil, true)
	// Номер разговора и попытку называет квитанция чужого человека: с Петровым и
	// Ивановым это не связано.
	d.other = g.downed("sidorov", "talk-1", "чужое", why("sticky", true), 200, "")
	d.failed = g.downed("sidorov", "", "чужая попытка", why("why", "unreachable", "of", d.refused), 502, "upstream-unreachable")
	// О перегрузке облако сказало внутри ответа: статус у него 200 (P-1091).
	d.busy = g.downed("kimova", "", "в разгар дня", nil, 200, "server_is_overloaded")
	d.free = g.downed("kimova", "", "в разгар дня", why("why", "overloaded", "of", d.busy), 200, "")
	// Облако ответило, а другая квитанция зовёт себя заменой: карточка того, на что
	// облако ответило, про ответ вместо него не говорит.
	d.calm = g.downed("kimova", "", "после обеда", nil, 200, "")
	d.wrong = g.downed("kimova", "", "после обеда", why("why", "unreachable", "of", d.calm), 200, "")
	return d
}

func checkDown(t *testing.T, src Source, d downData) {
	t.Helper()
	for _, c := range []struct {
		q    Query
		want []string
	}{
		{Query{Why: "down"}, []string{d.wrong, d.free, d.failed, d.other, d.still, d.stays, d.agent, d.straight, d.instead}},
		{Query{Route: "local", User: "ivanov"}, []string{d.private, d.straight, d.instead}},
		{Query{Route: "cloud"}, []string{d.calm, d.busy, d.refused, d.lost, d.before}},
		{Query{Why: "sticky"}, []string{d.private}},
	} {
		rows, err := src.ListRequests(c.q)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, e := range rows {
			got = append(got, e.Req)
			if !e.Intact {
				t.Errorf("%s: %s", e.Req, e.Problem)
			}
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%+v: %v, want %v", c.q, got, c.want)
		}
	}
	r, err := src.ListRoutes(Query{})
	if want := (Routes{Cloud: 5, Local: 10, Why: []Find{{"down", 9}, {"sticky", 1}}, ExposedWhy: []Find{}}); err != nil || !reflect.DeepEqual(r, want) {
		t.Errorf("routes: %+v %v, want %+v", r, err, want)
	}
	for _, c := range []struct {
		req, local     string
		down           *Down
		cause, instead string
	}{
		{d.before, "", nil, "", ""},
		{d.lost, "", nil, "", d.instead},
		{d.instead, "down", &Down{Why: "unreachable", Of: d.lost}, d.lost, ""},
		{d.straight, "down", &Down{Why: "unreachable"}, "", ""},
		{d.refused, "", nil, "", d.agent},
		{d.agent, "down", &Down{Why: "status 529", Of: d.refused}, d.refused, ""},
		{d.stays, "down", &Down{Sticky: true}, d.agent, ""},
		{d.still, "down", &Down{Sticky: true}, d.agent, ""},
		{d.private, "sticky", nil, "", ""},
		{d.other, "down", &Down{Sticky: true}, "", ""},
		{d.failed, "down", &Down{Why: "unreachable", Of: d.refused}, "", ""},
		{d.busy, "", nil, "", d.free},
		{d.free, "down", &Down{Why: "overloaded", Of: d.busy}, d.busy, ""},
		{d.calm, "", nil, "", ""},
		{d.wrong, "down", &Down{Why: "unreachable", Of: d.calm}, d.calm, ""},
	} {
		dt, ok, err := src.Open(c.req)
		if err != nil || !ok {
			t.Fatalf("open %s: %v %v", c.req, ok, err)
		}
		linked := func(c *Cause) string {
			if c == nil {
				return ""
			}
			if c.Text == "" || c.Time.IsZero() {
				t.Errorf("%s: a link without its text or time: %+v", dt.Req, c)
			}
			return c.Req
		}
		if dt.Local != c.local || !reflect.DeepEqual(dt.Down, c.down) || linked(dt.Cause) != c.cause || linked(dt.Instead) != c.instead {
			t.Errorf("%s: local %q, down %+v, cause %q, instead %q; want %q, %+v, %q, %q", c.req, dt.Local, dt.Down, linked(dt.Cause), linked(dt.Instead), c.local, c.down, c.cause, c.instead)
		}
	}
	// Попытка — ошибка, как и без замены; ответ вместо неё — нет.
	checkErrors(t, src, map[string]int{"ivanov": 1, "petrov": 1, "sidorov": 1, "kimova": 1})
}

func TestDownInMemory(t *testing.T) {
	g := newGate(t)
	d := writeDown(g)
	checkDown(t, g.index(), d)
}

func TestDownInPostgres(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	g.at = time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC) // раньше firstDown шлюз down не писал
	d := writeDown(g)
	p := l.open(g, PGConfig{})
	poll(t, p)
	checkDown(t, p, d)
	// Причина, стёртая в базе, расходится с квитанцией.
	s := pgwire.Ident(l.schema)
	l.exec(fmt.Sprintf("UPDATE %s.requests SET local = '' WHERE req = '%s'", s, d.straight))
	if rows := list(t, p, Query{User: "ivanov", Text: "третий"}); len(rows) != 1 || rows[0].Intact || !strings.Contains(rows[0].Problem, "(local)") {
		t.Errorf("a changed reason: %+v", rows)
	}
	// Таблицы прежних версий: прежний esview прочёл квитанции нового шлюза и
	// причины не записал. Перенос берёт её из квитанций; остального он не трогает.
	for _, from := range []int{6, 5} {
		p.Close()
		l.exec(fmt.Sprintf("UPDATE %[1]s.requests SET local = '' WHERE local = 'down'; UPDATE %[1]s.users SET errors = 1; UPDATE %[1]s.state SET version = %[2]d", s, from))
		p = l.open(g, PGConfig{})
		poll(t, p)
		if v := l.exec(fmt.Sprintf("SELECT version FROM %s.state", s)); *v[0].Rows[0][0] != fmt.Sprint(pgSchemaVersion) {
			t.Fatalf("from %d: version %s", from, *v[0].Rows[0][0])
		}
		checkDown(t, p, d)
	}
}

// Страница получает причину и связь полями down, cause и instead.
func TestServerDown(t *testing.T) {
	g := newGate(t)
	d := writeDown(g)
	token, sum, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(g.index(), sum, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string, v any) {
		t.Helper()
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		if err := json.Unmarshal(w.Body.Bytes(), v); w.Code != 200 || err != nil {
			t.Fatalf("%s: %d %v %s", path, w.Code, err, w.Body)
		}
	}
	type card struct {
		Req, Route, Local string
		Down              map[string]any
		Cause, Instead    struct{ Req string }
	}
	var rows []card
	if get("/api/requests?route=local&why=down&user=ivanov", &rows); len(rows) != 2 || rows[1].Req != d.instead || rows[1].Local != "down" || rows[1].Down["of"] != d.lost || rows[1].Down["why"] != "unreachable" {
		t.Errorf("the list: %+v", rows)
	}
	var one card
	if get("/api/requests/"+d.lost, &one); one.Route != "cloud" || one.Instead.Req != d.instead || one.Cause.Req != "" || one.Down != nil {
		t.Errorf("the attempt: %+v", one)
	}
	one = card{}
	if get("/api/requests/"+d.stays, &one); one.Route != "local" || one.Cause.Req != d.agent || one.Down["sticky"] != true || one.Instead.Req != "" {
		t.Errorf("a conversation that stays: %+v", one)
	}
}
