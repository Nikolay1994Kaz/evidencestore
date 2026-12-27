package view

// Свои агенты (п. 154): человек видит запросы и действия агентов, за которых отвечает
// (owner), в каком бы отделе они ни были и есть ли отделы у него самого.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// agentsOffice — запросы людей и их агентов. petrova видит «Продажи», а сама из
// «Дирекции»; kim — со страницей, но без отделов, его агент — из «Склада»; ivanov —
// только к шлюзу; sidorov — из «Продаж»; lost — агент, за которого никто не отвечает.
func agentsOffice(t *testing.T) (g *gate, people string, req map[string]string) {
	t.Helper()
	g = newGate(t)
	req = map[string]string{}
	for _, u := range []string{"kim-agent", "petrova", "petrova-agent", "kim", "ivanov", "ivanov-agent", "sidorov", "sidorov-agent", "lost", "kim-agent"} {
		req[u] = g.ask(u, "вопрос "+u, "ответ "+u)
	}
	people = g.dir + "/users.json"
	line := func(name, rest string) string {
		return fmt.Sprintf(`{"name": %q, "token_sha256": %q, %s}`, name, hexSum("tok-"+name), rest)
	}
	body := `{"users": [` + strings.Join([]string{
		line("petrova", `"access": ["view"], "department": "Дирекция", "sees": ["Продажи"]`),
		line("petrova-agent", `"access": ["llm"], "owner": "petrova"`),
		line("kim", `"access": ["view"]`),
		line("kim-agent", `"access": ["llm"], "owner": "kim", "department": "Склад"`),
		line("ivanov", `"access": ["llm"], "department": "Закупки", "sees": ["Продажи"]`),
		line("ivanov-agent", `"access": ["llm"], "owner": "ivanov"`),
		line("sidorov", `"access": ["llm"], "department": "Продажи"`),
		line("sidorov-agent", `"access": ["llm"], "owner": "sidorov"`),
		line("lost", `"access": ["llm"], "owner": "gone"`),
		line("director", `"access": ["view"], "sees": ["*"]`),
	}, ",") + `]}`
	if err := os.WriteFile(people, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return g, people, req
}

// ⭐ Кто чьи запросы видит — списком, по номеру, отбором, счётом и сводкой; в памяти и
// в PostgreSQL.
func TestAPersonSeesTheirOwnAgents(t *testing.T) {
	g, people, req := agentsOffice(t)
	both(t, g, func(t *testing.T, src Source) {
		open := httptest.NewServer(quietServer(t, src, people, ownNow, ServerConfig{GatewayService: "llm", OwnJournal: true}))
		defer open.Close()
		shut := httptest.NewServer(quietServer(t, src, people, ownNow, ServerConfig{GatewayService: "llm"}))
		defer shut.Close()
		for _, c := range []struct {
			who    string
			own    bool
			agents []string
			sees   []string
		}{
			{"petrova", false, []string{"petrova-agent"}, []string{"petrova", "petrova-agent", "sidorov", "sidorov-agent"}},
			{"kim", true, []string{"kim-agent"}, []string{"kim", "kim-agent"}},
			{"ivanov", true, []string{"ivanov-agent"}, []string{"ivanov", "ivanov-agent"}}, // sees — для страницы, а её у него нет
			{"director", false, []string{}, []string{"ivanov", "ivanov-agent", "kim", "kim-agent", "lost", "petrova", "petrova-agent", "sidorov", "sidorov-agent"}},
		} {
			tok := "tok-" + c.who
			if code := apiGet(t, shut.URL+"/api/requests", tok, nil); (code == http.StatusOK) == (c.who == "ivanov") {
				t.Errorf("%s, own_journal off: %d", c.who, code)
			}
			var rows []Entry
			apiGet(t, open.URL+"/api/requests", tok, &rows)
			names := map[string]int{}
			for _, e := range rows {
				names[e.User]++
			}
			var got []string
			for name := range names {
				got = append(got, name)
			}
			if slices.Sort(got); !slices.Equal(got, c.sees) {
				t.Errorf("%s sees %v, want %v", c.who, got, c.sees)
			}
			for user, id := range req {
				want := http.StatusNotFound
				if slices.Contains(c.sees, user) {
					want = http.StatusOK
				}
				if code := apiGet(t, open.URL+"/api/requests/"+id, tok, nil); code != want {
					t.Errorf("%s opens a request of %s: %d, want %d", c.who, user, code, want)
				}
				if apiGet(t, open.URL+"/api/requests?user="+user, tok, &rows); (len(rows) > 0) != (want == http.StatusOK) {
					t.Errorf("%s, the requests of %s: %d", c.who, user, len(rows))
				}
			}
			var list []UserStats
			apiGet(t, open.URL+"/api/users", tok, &list)
			got = nil
			for _, u := range list {
				if u.Requests > 0 {
					got = append(got, u.User)
				}
			}
			if slices.Sort(got); !slices.Equal(got, c.sees) {
				t.Errorf("%s, the list of people: %v, want %v", c.who, got, c.sees)
			}
			var me struct {
				Own    bool     `json:"own"`
				Agents []string `json:"agents"`
			}
			if apiGet(t, open.URL+"/api/me", tok, &me); me.Own != c.own || me.Agents == nil || !slices.Equal(me.Agents, c.agents) {
				t.Errorf("%s: %+v", c.who, me)
			}
		}
		// Сводка своего журнала — о себе и своих агентах: первый запрос и последний — агента.
		var st Status
		apiGet(t, open.URL+"/api/status", "tok-kim", &st)
		var rows []Entry
		if apiGet(t, open.URL+"/api/requests", "tok-kim", &rows); len(rows) != 3 || st.Requests != 3 || !st.Since.Equal(rows[2].Time) || st.Last.Before(rows[0].Time) || st.Receipts != 0 || len(st.Files) != 0 {
			t.Errorf("kim's own status: %+v; the requests: %+v", st, rows)
		}
	})
}

// Агента передали другому человеку: прежний его больше не видит, новый видит и прежние
// его запросы. Список меняется без перезапуска.
func TestAnAgentChangesHands(t *testing.T) {
	g, people, req := agentsOffice(t)
	now := ownNow
	list, err := users.Load(people, users.Options{Service: "view", Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewServerWith(g.index(), ServerConfig{Users: list, GatewayService: "llm"})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s)
	defer ts.Close()
	code := func(who string) int {
		return apiGet(t, ts.URL+"/api/requests/"+req["kim-agent"], "tok-"+who, nil)
	}
	if a, b := code("kim"), code("petrova"); a != http.StatusOK || b != http.StatusNotFound {
		t.Fatalf("before: kim %d, petrova %d", a, b)
	}
	raw, err := os.ReadFile(people)
	if err != nil {
		t.Fatal(err)
	}
	next := strings.Replace(string(raw), `"owner": "kim"`, `"owner": "petrova"`, 1)
	if err := os.WriteFile(people, []byte(next), 0o600); err != nil || next == string(raw) {
		t.Fatal("the list is not changed", err)
	}
	now = now.Add(time.Minute) // список перечитывается не чаще раза в 10 секунд
	if a, b := code("kim"), code("petrova"); a != http.StatusNotFound || b != http.StatusOK {
		t.Errorf("after: kim %d, petrova %d", a, b)
	}
}

// Действия своих агентов в базах — тоже: в списке, по номеру и в задаче.
func TestAPersonSeesWhatTheirOwnAgentsDid(t *testing.T) {
	g, people, _ := agentsOffice(t)
	pg := newMCP(t, t.TempDir(), "Склад", "esmcp", 3)
	pg.act("kim-agent", "execute", "сверка", "SELECT 1", map[string]any{"outcome": "committed"})
	pg.act("ivanov-agent", "execute", "остатки", "SELECT 2", map[string]any{"outcome": "committed"})
	ts := httptest.NewServer(quietServer(t, g.index(), people, ownNow, ServerConfig{GatewayService: "llm", OwnJournal: true, Actions: actionsOf(t, pg.source())}))
	defer ts.Close()
	refs := map[string]string{}
	for who, want := range map[string]string{"kim": "kim-agent", "ivanov": "ivanov-agent"} {
		var page struct {
			Status  json.RawMessage `json:"status"`
			Actions []Action        `json:"actions"`
		}
		apiGet(t, ts.URL+"/api/actions", "tok-"+who, &page)
		if len(page.Actions) != 1 || page.Actions[0].Agent != want {
			t.Fatalf("%s, the actions: %+v", who, page.Actions)
		}
		refs[who] = page.Actions[0].Ref
	}
	for who, ref := range refs {
		for _, reader := range []string{"kim", "ivanov"} {
			want := http.StatusNotFound
			if reader == who {
				want = http.StatusOK
			}
			if code := apiGet(t, ts.URL+"/api/actions/"+ref, "tok-"+reader, nil); code != want {
				t.Errorf("%s opens the action of %s's agent: %d, want %d", reader, who, code, want)
			}
		}
	}
}
