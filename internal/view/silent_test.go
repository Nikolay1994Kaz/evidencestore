package view

// Кто молчит (п. 133): люди из списка сотрудников, которым можно к шлюзу, а
// запросов от них нет; чужим отделам и без списка их не видно.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// quietOffice — запросы ivanov (10 дней назад), sidorov и kim (сегодня), бота
// не из списка (20 дней назад) и список, где ещё есть lena и oleg — от них не
// пришло ничего, — человек без доступа к шлюзу, доверенная служба, руководитель
// «Продаж» petrova, director, который видит всех, и два агента без человека, за
// которых отвечает ivanov: nightly писал 10 дней назад, weekly — ни разу.
func quietOffice(t *testing.T) (g *gate, people string, now time.Time) {
	t.Helper()
	g = newGate(t)
	now = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	for _, a := range []struct {
		user string
		days int
	}{{"agent-bot", 20}, {"nightly", 11}, {"ivanov", 10}, {"kim", 1}, {"sidorov", 0}} {
		g.at = now.Add(-time.Duration(a.days)*24*time.Hour - time.Hour)
		g.ask(a.user, "вопрос", "ответ")
	}
	people = filepath.Join(g.dir, "users.json")
	line := func(name, rest string) string {
		return fmt.Sprintf(`{"name": %q, "token_sha256": %q, %s}`, name, hexSum("tok-"+name), rest)
	}
	body := `{"users": [` + strings.Join([]string{
		line("ivanov", `"access": ["llm"], "department": "Продажи"`),
		line("sidorov", `"access": ["llm"], "department": "Склад"`),
		line("kim", `"access": ["llm"], "expires": "2026-12-20"`),
		line("oleg", `"access": ["llm"], "department": "Склад", "expires": "2026-12-20"`),
		line("lena", `"access": ["llm", "pg-shop"], "department": "Продажи"`),
		line("petrova", `"access": ["view"], "department": "Продажи", "sees": ["Продажи"]`),
		line("director", `"access": ["view"], "sees": ["*"]`),
		line("webui", `"access": ["llm"], "vouches": "X-Named-By", "from": ["10.0.0.5"]`),
		line("nightly", `"access": ["llm"], "owner": "ivanov"`),
		line("weekly", `"access": ["llm"], "owner": "ivanov"`),
	}, ",") + `]}`
	if err := os.WriteFile(people, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return g, people, now
}

// quietServer — страница над src со списком people; часы — now.
func quietServer(t *testing.T, src Source, people string, now time.Time, cfg ServerConfig) *Server {
	t.Helper()
	l, err := users.Load(people, users.Options{Service: "view", Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Users, cfg.Log = l, slog.New(slog.DiscardHandler)
	srv, err := NewServerWith(src, cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv.now = func() time.Time { return now }
	return srv
}

// said — сотрудники из /api/users словами: имя, отдел, запросов, молчит ли и
// вышел ли срок токена.
func said(list []UserStats) string {
	var out []string
	for _, u := range list {
		s := fmt.Sprintf("%s/%s %d", u.User, u.Department, u.Requests)
		if u.Silent {
			s += " silent"
		}
		if u.TokenExpired {
			s += " expired"
		}
		if u.Owner != "" {
			s += " of " + u.Owner
		}
		if u.Models == nil {
			s += " no models"
		}
		out = append(out, s)
	}
	return strings.Join(out, "; ")
}

// checkSilent — над любым хранилищем списка.
func checkSilent(t *testing.T, src Source, people string, now time.Time) {
	t.Helper()
	srv := quietServer(t, src, people, now, ServerConfig{GatewayService: "llm"})
	ts := httptest.NewServer(srv)
	defer ts.Close()
	get := func(path, token string, v any) { apiGet(t, ts.URL+path, token, v) }
	// Кому можно к шлюзу и от кого запросов нет: lena и oleg — ни одного,
	// ivanov — десять дней. Бота, которого в списке нет, не ждут; служба,
	// агенты без человека и люди без доступа к шлюзу — не молчат.
	var list []UserStats
	get("/api/users", "tok-director", &list)
	if want := "sidorov/Склад 1; kim/ 1 expired; ivanov/Продажи 1 silent; nightly/Продажи 1 of ivanov; agent-bot/ 1; lena/Продажи 0 silent; oleg/Склад 0 silent expired"; said(list) != want {
		t.Errorf("the director:\n %s\nwant\n %s", said(list), want)
	}
	// Руководителю «Продаж» — только свои: и агент того, кто там работает.
	get("/api/users", "tok-petrova", &list)
	if want := "ivanov/Продажи 1 silent; nightly/Продажи 1 of ivanov; lena/Продажи 0 silent"; said(list) != want {
		t.Errorf("petrova: %s, want %s", said(list), want)
	}
	var me struct {
		Days int `json:"silent_days"`
	}
	if get("/api/me", "tok-petrova", &me); me.Days != DefaultSilentDays {
		t.Errorf("silent_days %d", me.Days)
	}
	// Журнал начинается с первого запроса, о котором список знает.
	var st Status
	if get("/api/status", "tok-petrova", &st); !st.Since.Equal(now.Add(-20*24*time.Hour - time.Hour + time.Second)) {
		t.Errorf("since %s", st.Since)
	}
	m := srv.Metrics()
	if all, silent := metricOf(m, "esview_people"), metricOf(m, "esview_people_silent"); all != 5 || silent != 3 {
		t.Errorf("metrics: %v people, %v silent", all, silent)
	}
	// Срок молчания — из настроек, до мига.
	for days, want := range map[int]float64{10: 3, 11: 2} {
		if got := metricOf(quietServer(t, src, people, now, ServerConfig{GatewayService: "llm", SilentDays: days}).Metrics(), "esview_people_silent"); got != want {
			t.Errorf("%d days: %v silent, want %v", days, got, want)
		}
	}
	// Имя шлюза не названо — как прежде: ждать не от кого.
	quiet := quietServer(t, src, people, now, ServerConfig{})
	tq := httptest.NewServer(quiet)
	defer tq.Close()
	apiGet(t, tq.URL+"/api/users", "tok-director", &list)
	if want := "sidorov/Склад 1; kim/ 1; ivanov/Продажи 1; nightly/Продажи 1 of ivanov; agent-bot/ 1"; said(list) != want {
		t.Errorf("without the gateway's name: %s", said(list))
	}
	if metricOf(quiet.Metrics(), "esview_people") != -1 {
		t.Error("esview_people without the gateway's name")
	}
	me.Days = 0
	if apiGet(t, tq.URL+"/api/me", "tok-director", &me); me.Days != 0 {
		t.Errorf("silent_days without the gateway's name: %d", me.Days)
	}
}

func TestSilentInMemory(t *testing.T) {
	g, people, now := quietOffice(t)
	checkSilent(t, g.index(), people, now)
}

func TestSilentInPostgres(t *testing.T) {
	l := newLiveDB(t)
	g, people, now := quietOffice(t)
	p := l.open(g, PGConfig{})
	poll(t, p)
	checkSilent(t, p, people, now)
}

// failingUsers — список, счёт сотрудников которого не отвечает.
type failingUsers struct{ *Index }

func (failingUsers) ListUsers() ([]UserStats, error) { return nil, errors.New("the database is down") }

// Настройки: без списка сотрудников молчать некому; срок — в пределах. Список
// запросов не ответил — показателя нет, а не «молчат все».
func TestSilentSettings(t *testing.T) {
	g, people, now := quietOffice(t)
	_, sum, _ := NewToken()
	for name, cfg := range map[string]ServerConfig{
		"no users file": {TokenSHA256: sum, GatewayService: "llm"},
		"days below":    {TokenSHA256: sum, SilentDays: -1},
		"days above":    {TokenSHA256: sum, SilentDays: MaxSilentDays + 1},
	} {
		if _, err := NewServerWith(g.index(), cfg); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	if m := quietServer(t, failingUsers{g.index()}, people, now, ServerConfig{GatewayService: "llm"}).Metrics(); metricOf(m, "esview_people_silent") != -1 {
		t.Error("esview_people_silent with a list that does not answer")
	}
	if _, err := NewServerWith(g.index(), ServerConfig{TokenSHA256: sum, SilentDays: MaxSilentDays}); err != nil {
		t.Error(err)
	}
}

// apiGet читает адрес API с токеном token в v.
func apiGet(t *testing.T, url, token string, v any) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if v != nil {
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", url, resp.StatusCode)
		}
		// Срез прошлого ответа не дополняется: разбор — в пустое.
		reflect.ValueOf(v).Elem().SetZero()
		if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
			t.Fatal(err)
		}
	}
	return resp.StatusCode
}
