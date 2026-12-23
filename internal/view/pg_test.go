package view

// Список в Postgres на живой базе: ESVIEW_TEST_DSN="host=… user=… dbname=…"
// (в CI — Postgres образа ubuntu-24.04). Каждый тест — в своей схеме, схема
// удаляется после теста.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

type liveDB struct {
	t      *testing.T
	db     pgwire.Config
	schema string
}

func newLiveDB(t *testing.T) *liveDB {
	t.Helper()
	dsn := os.Getenv("ESVIEW_TEST_DSN")
	if dsn == "" {
		t.Skip("ESVIEW_TEST_DSN is not set: no live Postgres")
	}
	db, err := pgwire.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	l := &liveDB{t: t, db: db, schema: fmt.Sprintf("esview_test_%d", time.Now().UnixNano())}
	t.Cleanup(func() { l.exec("DROP SCHEMA IF EXISTS " + pgwire.Ident(l.schema) + " CASCADE") })
	return l
}

// open — esview над файлами files (как после запуска службы).
func (l *liveDB) open(g *gate, cfg PGConfig) *PG {
	l.t.Helper()
	if len(cfg.Files) == 0 {
		cfg.Files = []string{g.path}
	}
	cfg.Keys, cfg.DB, cfg.Schema = g.keys(), l.db, l.schema
	p, err := NewPG(cfg)
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(p.Close)
	return p
}

// pgList — квитанции g, прочитанные в базу; без живой базы тест пропускается.
func pgList(t *testing.T, g *gate) *PG {
	t.Helper()
	p := newLiveDB(t).open(g, PGConfig{})
	poll(t, p)
	return p
}

// exec — команды в базе мимо esview (как администратор базы).
func (l *liveDB) exec(sql string) []pgwire.Result {
	l.t.Helper()
	c := l.db
	c.AppName = "esview-test"
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second) // и в Cleanup, когда t.Context() уже отменён
	defer cancel()
	conn, err := pgwire.Dial(ctx, c)
	if err != nil {
		l.t.Fatal(err)
	}
	defer conn.Close()
	res, err := conn.Query(sql)
	if err != nil {
		l.t.Fatalf("%s: %v", sql, err)
	}
	return res
}

func poll(t *testing.T, p *PG) {
	t.Helper()
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}
}

func list(t *testing.T, p *PG, q Query) []Entry {
	t.Helper()
	rows, err := p.ListRequests(q)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func summary(t *testing.T, p *PG) Status {
	t.Helper()
	st, err := p.Summary()
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func userStats(t *testing.T, p *PG) []UserStats {
	t.Helper()
	u, err := p.ListUsers()
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// Запрос и ответ — одна строка; отбор по сотруднику, датам, страницам; поиск
// по словам вопроса и ответа с русской морфологией; сводки.
func TestPGPairsSearchesAndCounts(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	g.ask("ivanov", "удали заказ 15", "Заказ 15 удалён")
	g.ask("petrov", "отчёт за ноябрь по договорам", "Отчёт готов")
	g.ask("ivanov", "а заказ 16?", "Тоже удалён")
	p := l.open(g, PGConfig{})
	poll(t, p)
	rows := list(t, p, Query{})
	if len(rows) != 3 || rows[0].Text != "а заказ 16?" || rows[2].Text != "удали заказ 15" {
		t.Fatalf("rows: %+v", rows)
	}
	e := rows[2]
	if e.User != "ivanov" || !e.Answered || e.Answer != "Заказ 15 удалён" || e.Status != 200 || e.TokensIn != 10 || e.TokensOut != 5 ||
		e.Model != "claude-test" || !e.Intact || !e.Complete || e.Problem != "" {
		t.Fatalf("entry: %+v", e)
	}
	for q, want := range map[string]int{"НОЯБРЬ": 1, "договор": 1, "удалён": 2, "заказа": 2, "заказ -16": 1, `"заказ 15"`: 1, "нет такого": 0} {
		if got := list(t, p, Query{Text: q}); len(got) != want {
			t.Errorf("search %q: %d, want %d", q, len(got), want)
		}
	}
	if got := list(t, p, Query{User: "ivanov"}); len(got) != 2 {
		t.Fatalf("ivanov: %d requests", len(got))
	}
	if got := list(t, p, Query{Before: rows[0].Req}); len(got) != 2 || got[0].Req != rows[1].Req {
		t.Fatalf("the next page: %+v", got)
	}
	if got := list(t, p, Query{From: rows[1].Time, To: rows[0].Time}); len(got) != 1 || got[0].Req != rows[1].Req {
		t.Fatalf("from and to: %+v", got)
	}
	u := userStats(t, p)
	if len(u) != 2 || u[0].User != "ivanov" || u[0].Requests != 2 || u[0].TokensIn != 20 || u[0].Models["claude-test"] != 2 || u[1].Errors != 0 {
		t.Fatalf("users: %+v", u)
	}
	if st := summary(t, p); st.Receipts != 6 || st.Requests != 3 || st.NotIntact != 0 || st.Store != "postgres" || len(st.Files) != 1 {
		t.Fatalf("status: %+v", st)
	}
}

// После перезапуска чтение идёт с места: прочитанное второй раз не пишется и
// не считается; новое в файле и новый файл после поворота читаются.
func TestPGResumesWhereItStopped(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	g.ask("ivanov", "первый", "1")
	poll(t, l.open(g, PGConfig{Files: []string{g.path + "*"}}))
	g.ask("ivanov", "второй", "2")
	p := l.open(g, PGConfig{Files: []string{g.path + "*"}}) // перезапуск
	poll(t, p)
	poll(t, p)
	if err := os.Rename(g.path, g.path+".1"); err != nil {
		t.Fatal(err)
	}
	g.ask("petrov", "после поворота", "3")
	p = l.open(g, PGConfig{Files: []string{g.path + "*"}})
	poll(t, p)
	rows := list(t, p, Query{})
	if len(rows) != 3 || rows[0].Text != "после поворота" || !rows[0].Intact || !rows[2].Intact {
		t.Fatalf("rows: %+v", rows)
	}
	if st := summary(t, p); st.Receipts != 6 || st.Requests != 3 || st.NotIntact != 0 {
		t.Fatalf("status: %+v", st)
	}
	if u := userStats(t, p); len(u) != 2 || u[1].User != "ivanov" || u[1].Requests != 2 || u[1].TokensIn != 20 {
		t.Fatalf("users: %+v", u)
	}
}

// Цепочка сверяется и через перезапуск: состояние цепочек — в базе.
// Квитанции, вынутые из ещё не прочитанной части файла, видны как разрыв.
func TestPGChainAcrossRestart(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	g.ask("ivanov", "первый", "1")
	poll(t, l.open(g, PGConfig{}))
	data, err := os.ReadFile(g.path)
	if err != nil {
		t.Fatal(err)
	}
	g.ask("ivanov", "второй", "2")
	g.ask("ivanov", "третий", "3")
	all, err := os.ReadFile(g.path)
	if err != nil {
		t.Fatal(err)
	}
	rest := bytes.SplitAfter(all[len(data):], []byte("\n"))
	if err := os.WriteFile(g.path, append(data, bytes.Join(rest[2:], nil)...), 0o600); err != nil { // без «второго»
		t.Fatal(err)
	}
	p := l.open(g, PGConfig{})
	poll(t, p)
	rows := list(t, p, Query{})
	if len(rows) != 2 || rows[0].Text != "третий" || rows[0].Intact || !strings.Contains(rows[0].Problem, "missing") {
		t.Fatalf("rows: %+v", rows)
	}
	if st := summary(t, p); st.NotIntact != 1 {
		t.Fatalf("status: %+v", st)
	}
}

// База упала посреди работы: кусок, который она не приняла, читается заново
// и не теряется, а принятый — не повторяется.
func TestPGAfterTheDatabaseDropsTheConnection(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	g.ask("ivanov", "первый", "1")
	p := l.open(g, PGConfig{})
	poll(t, p)
	l.exec("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = 'esview' AND pid <> pg_backend_pid()")
	g.ask("ivanov", "второй", "2")
	if err := p.Poll(); err == nil {
		t.Fatal("a poll over a dropped connection")
	}
	poll(t, p)
	if st := summary(t, p); st.Receipts != 4 || st.Requests != 2 {
		t.Fatalf("status: %+v", st)
	}
	if u := userStats(t, p); len(u) != 1 || u[0].Requests != 2 || u[0].TokensIn != 20 {
		t.Fatalf("users: %+v", u)
	}
}

// Строку поправили в базе: страница показывает то, что в квитанции, и
// помечает строку. Квитанцию поправили в базе — не сходится подпись.
func TestPGSeesARowChangedInTheDatabase(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	a := g.ask("ivanov", "удали заказ 15", "Удалён")
	b := g.ask("ivanov", "удали заказ 17", "Удалён")
	c := g.ask("petrov", "покажи счёт", "Вот счёт")
	p := l.open(g, PGConfig{})
	poll(t, p)
	tbl := pgwire.Ident(l.schema) + ".requests"
	l.exec("UPDATE " + tbl + " SET answer = 'Не удалён' WHERE req = " + pgwire.Literal(a))
	l.exec("UPDATE " + tbl + " SET request = replace(request, 'заказ 17', 'заказ 18') WHERE req = " + pgwire.Literal(b))
	l.exec("UPDATE " + tbl + " SET user_name = 'nobody' WHERE req = " + pgwire.Literal(c))
	rows := list(t, p, Query{})
	byReq := map[string]Entry{}
	for _, e := range rows {
		byReq[e.Req] = e
	}
	if e := byReq[a]; e.Intact || e.Answer != "Удалён" || !strings.Contains(e.Problem, "(answer)") {
		t.Errorf("a changed column: %+v", e)
	}
	if e := byReq[b]; e.Intact || !strings.Contains(e.Problem, "signature") {
		t.Errorf("a changed receipt: %+v", e)
	}
	if e := byReq[c]; e.Intact || e.User != "petrov" || !strings.Contains(e.Problem, "(user_name)") {
		t.Errorf("a changed employee: %+v", e)
	}
	d, ok, err := p.Open(a)
	if err != nil || !ok || d.Intact || d.Full != "Удалён" {
		t.Errorf("detail of a changed row: %+v %v", d, err)
	}
}

// Квитанцию поправили в файле до чтения: не цела и в базе, как в памяти.
func TestPGSeesAChangedReceipt(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	g.ask("ivanov", "удали заказ 15", "Удалён")
	g.ask("ivanov", "удали заказ 17", "Удалён")
	data, err := os.ReadFile(g.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(g.path, bytes.Replace(data, []byte("заказ 15"), []byte("заказ 16"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	p := l.open(g, PGConfig{})
	poll(t, p)
	rows := list(t, p, Query{})
	if len(rows) != 2 || rows[1].Intact || rows[1].Problem == "" || !rows[0].Intact {
		t.Fatalf("rows: %+v", rows)
	}
	if st := summary(t, p); st.NotIntact != 1 || len(st.Problems) != 1 {
		t.Fatalf("status: %+v", st)
	}
}

// Копия файла квитанций рядом: её строки — повторы, они не целы, но в список
// и в счёт второй раз не идут.
func TestPGCopyOfTheFileIsNotCountedTwice(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	g.ask("ivanov", "первый", "1")
	g.ask("ivanov", "второй", "2")
	p := l.open(g, PGConfig{Files: []string{g.path + "*"}})
	poll(t, p)
	data, err := os.ReadFile(g.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(g.path+".copy", data, 0o600); err != nil {
		t.Fatal(err)
	}
	poll(t, p)
	poll(t, p)
	if st := summary(t, p); st.Receipts != 8 || st.Requests != 2 || st.NotIntact != 4 {
		t.Fatalf("status: %+v", st)
	}
	if u := userStats(t, p); len(u) != 1 || u[0].Requests != 2 || u[0].TokensIn != 20 {
		t.Fatalf("users: %+v", u)
	}
	if rows := list(t, p, Query{}); len(rows) != 2 || !rows[0].Intact || !rows[1].Intact {
		t.Fatalf("rows: %+v", rows)
	}
}

// keep_days: старые запросы уходят из базы, сводка по сотрудникам остаётся.
func TestPGKeepDays(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	g.ask("ivanov", "старый", "1")
	now := g.at.Add(40 * 24 * time.Hour)
	p := l.open(g, PGConfig{KeepDays: 30, Now: func() time.Time { return now }})
	poll(t, p)
	if rows := list(t, p, Query{}); len(rows) != 0 {
		t.Fatalf("rows: %+v", rows)
	}
	if st := summary(t, p); st.Requests != 0 || st.Receipts != 2 {
		t.Fatalf("status: %+v", st)
	}
	if u := userStats(t, p); len(u) != 1 || u[0].Requests != 1 {
		t.Fatalf("users: %+v", u)
	}
}

// Срок дольше ста лет в днях переполнил бы time.Duration: граница чистки
// ушла бы в будущее, и база удалила бы все запросы (шаг 2.4).
func TestPGKeepDaysBounds(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	keys := gateway.OneKey(pub)
	for days, ok := range map[int]bool{-1: false, 0: true, 1: true, MaxKeepDays: true, MaxKeepDays + 1: false, 200_000: false} {
		_, err := NewPG(PGConfig{Files: []string{"gate.jsonl"}, Keys: keys, KeepDays: days})
		if (err == nil) != ok {
			t.Errorf("keep_days %d: %v", days, err)
		}
	}
}

// Целый текст — из квитанции в базе: файл для этого не нужен.
func TestPGDetailWithoutTheFile(t *testing.T) {
	l := newLiveDB(t)
	g := newGate(t)
	long := strings.Repeat("длинный вопрос ", 400)
	req := g.ask("ivanov", long, strings.Repeat("ответ ", 400))
	p := l.open(g, PGConfig{})
	poll(t, p)
	if err := os.Remove(g.path); err != nil {
		t.Fatal(err)
	}
	e := list(t, p, Query{})[0]
	if len(e.Text) > previewLen || e.TextLen != len(strings.TrimSpace(long)) {
		t.Fatalf("the preview: %d bytes of %d", len(e.Text), e.TextLen)
	}
	d, ok, err := p.Open(req)
	if err != nil || !ok || d.Text != strings.TrimSpace(long) || !strings.HasPrefix(d.Prompt, "<system-reminder>") ||
		d.Full != strings.Repeat("ответ ", 400) || d.Note != "" || !d.Intact {
		t.Fatalf("detail: %v %v, text %d, prompt %d, answer %d, note %q", ok, err, len(d.Text), len(d.Prompt), len(d.Full), d.Note)
	}
	if _, ok, err := p.Open("nothing"); ok || err != nil {
		t.Fatal("a request that is not there")
	}
}

// База недоступна: Poll и API отвечают ошибкой, страница — 503, а не пустым
// списком. Живая база для этого не нужна.
func TestPGDatabaseUnavailable(t *testing.T) {
	g := newGate(t)
	g.ask("ivanov", "вопрос", "ответ")
	db, err := pgwire.ParseDSN("host=127.0.0.1 port=1 user=esview dbname=esview")
	if err != nil {
		t.Fatal(err)
	}
	db.Timeout = time.Second
	p, err := NewPG(PGConfig{Files: []string{g.path}, Keys: g.keys(), DB: db})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := p.Poll(); !errors.As(err, new(dbError)) {
		t.Fatalf("poll: %v", err)
	}
	if _, err := p.ListRequests(Query{}); err == nil {
		t.Fatal("requests without the database")
	}
	tok, sum, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	srv, err := NewServer(p, sum, slog.New(slog.NewTextHandler(&logged, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	for _, path := range []string{"/api/status", "/api/users", "/api/requests", "/api/requests/x", "/api/status", "/api/status"} {
		r, _ := http.NewRequest("GET", ts.URL+path, nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable || strings.Contains(string(b), "127.0.0.1") {
			t.Errorf("%s: %d %s", path, resp.StatusCode, b)
		}
	}
	// Тот же отказ — одна строка журнала, а не строка на каждый вопрос страницы.
	if n := strings.Count(logged.String(), "the list did not answer"); n != 1 {
		t.Errorf("%d log lines for one failure:\n%s", n, logged.String())
	}
}

// Схему для роли esview сделал администратор (CREATE SCHEMA … AUTHORIZATION),
// права CREATE в базе у роли нет: esview запускается и работает
// (docs/llm-gateway.md «The list in Postgres»). CREATE SCHEMA IF NOT EXISTS
// такая роль выполнить не может: Postgres проверяет право раньше, чем есть ли
// схема.
func TestPGSchemaMadeForTheRole(t *testing.T) {
	l := newLiveDB(t)
	role := l.schema + "_role"
	// Тестовой роли (в CI — владелец базы с CREATEROLE, не суперпользователь)
	// схему от имени другой роли можно сделать, только став её членом: с
	// Postgres 16 создатель роли получает её лишь с ADMIN OPTION.
	l.exec(fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD 'x'; GRANT %s TO CURRENT_USER; CREATE SCHEMA %s AUTHORIZATION %s",
		pgwire.Ident(role), pgwire.Ident(role), pgwire.Ident(l.schema), pgwire.Ident(role)))
	t.Cleanup(func() {
		l.exec(fmt.Sprintf("DROP SCHEMA IF EXISTS %s CASCADE; DROP ROLE IF EXISTS %s", pgwire.Ident(l.schema), pgwire.Ident(role)))
	})
	g := newGate(t)
	g.ask("ivanov", "вопрос", "ответ")
	db := l.db
	db.User, db.Password = role, "x"
	p, err := NewPG(PGConfig{Files: []string{g.path}, Keys: g.keys(), DB: db, Schema: l.schema})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	poll(t, p)
	if rows := list(t, p, Query{}); len(rows) != 1 || rows[0].Text != "вопрос" || !rows[0].Intact {
		t.Fatalf("rows: %+v", rows)
	}
}
