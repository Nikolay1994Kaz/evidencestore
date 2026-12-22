package view

import (
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
)

// ⭐ П. 124: в строке списка — программа и субагент со слов клиента и тот,
// кто отвечает за агента без человека. У запроса мимо шлюза программу
// называет телеметрия, у отправленного с сайта её нет.
func TestEntryNamesTheProgram(t *testing.T) {
	g := newGate(t)
	req := func(user, id string, more map[string]any) {
		body := map[string]any{"req": id, "route": "/anthropic", "api": "anthropic", "prompt": "вопрос", "bytes": 1, "sha256": strings.Repeat("0", 64)}
		for k, v := range more {
			body[k] = v
		}
		g.write(user, stepRequest, body)
	}
	req("ivanov", "main", map[string]any{"client": map[string]string{"name": "claude-cli", "version": "2.1.355"}})
	req("ivanov", "sub", map[string]any{"client": map[string]string{"name": "claude-cli", "version": "2.1.355"}, "agent_id": "a7", "class": "subagent"})
	req("nightly", "bot", map[string]any{"client": map[string]string{"name": "OpenAI/Python"}, "owner": "ivanov"})
	req("ivanov", "tel", map[string]any{"seen": map[string]any{"by": "telemetry", "client": "codex", "version": "0.172.0"}})
	req("ivanov", "web", map[string]any{"seen": map[string]any{"by": "browser", "client": "chatgpt.com", "version": "0.1.0"}})
	req("ivanov", "old", nil)
	got := map[string]Entry{}
	for _, e := range g.index().Requests(Query{}) {
		got[e.Req] = e
	}
	for id, want := range map[string][4]string{ // программа, версия, субагент, ответственный
		"main": {"claude-cli", "2.1.355", "", ""},
		"sub":  {"claude-cli", "2.1.355", "a7", ""},
		"bot":  {"OpenAI/Python", "", "", "ivanov"},
		"tel":  {"codex", "0.172.0", "", ""},
		"web":  {},
		"old":  {},
	} {
		if e := got[id]; [4]string{e.Client, e.ClientVersion, e.AgentID, e.Owner} != want {
			t.Errorf("%s: %q %q %q %q, want %q", id, e.Client, e.ClientVersion, e.AgentID, e.Owner, want)
		}
	}
}

// Агент без своего отдела виден тому, кто видит его ответственного, и на
// странице он подписан, кто за него отвечает; агент со своим отделом — из
// своего. Чужому отделу он не виден.
func TestAgentIsSeenWithItsOwner(t *testing.T) {
	o := newOffice(t)
	nightly := o.g.ask("nightly", "отчёт за ночь", "готов")
	stock := o.g.ask("stock-bot", "остатки", "готовы")
	raw, err := os.ReadFile(o.usersFile)
	if err != nil {
		t.Fatal(err)
	}
	more := `{"name": "nightly", "token_sha256": "` + hexSum("tok-nightly") + `", "access": ["llm"], "owner": "ivanov"},
	  {"name": "stock-bot", "token_sha256": "` + hexSum("tok-stock") + `", "access": ["llm"], "owner": "ivanov", "department": "Склад"},
	  {"name": "ivanov"`
	if err := os.WriteFile(o.usersFile, []byte(strings.Replace(string(raw), `{"name": "ivanov"`, more, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	get, _ := o.serve(t, o.g.index())
	var rows []Entry
	if code := get("/api/requests", "tok-petrova", &rows); code != 200 || strings.Join(reqs(rows), ",") != strings.Join(sorted(o.ivanov, nightly), ",") {
		t.Fatalf("petrova sees %d %v; want ivanov's request and his agent's", code, reqs(rows))
	}
	if code := get("/api/requests/"+stock, "tok-petrova", nil); code != http.StatusNotFound {
		t.Errorf("an agent of another department opens: %d", code)
	}
	var us []UserStats
	get("/api/users", "tok-petrova", &us)
	seen := map[string]UserStats{}
	for _, u := range us {
		seen[u.User] = u
	}
	if u := seen["nightly"]; len(us) != 2 || u.Owner != "ivanov" || u.Department != "Продажи" {
		t.Errorf("the employees petrova sees: %+v; want nightly of ivanov's department, with its owner", us)
	}
	rows = nil
	if get("/api/requests?department=%D0%A1%D0%BA%D0%BB%D0%B0%D0%B4", "tok-director", &rows); strings.Join(reqs(rows), ",") != strings.Join(sorted(o.sidorov, stock), ",") {
		t.Errorf("the department of the stock: %v; want its person and its agent", reqs(rows))
	}
}

// ⭐ П. 125: номер задачи — в строке списка и в карточке, как его записал
// шлюз: откуда он и каким запросом назван. Из памяти и из базы — одно.
func TestEntryNamesTheTicket(t *testing.T) {
	g := newGate(t)
	req := func(id string, ticket map[string]any) {
		body := map[string]any{"req": id, "route": "/anthropic", "api": "anthropic", "session": "s1", "prompt": "вопрос", "bytes": 1, "sha256": strings.Repeat("0", 64)}
		if ticket != nil {
			body["ticket"] = ticket
		}
		g.write("ivanov", stepRequest, body)
	}
	req("named", map[string]any{"id": "PAY-142", "by": "text"})
	req("held", map[string]any{"id": "PAY-142", "by": "session", "req": "named"})
	req("none", nil)
	req("empty", map[string]any{"by": "text"}) // не от шлюза: номера в нём нет
	want := map[string]*Ticket{"named": {ID: "PAY-142", By: "text"}, "held": {ID: "PAY-142", By: "session", Req: "named"}, "none": nil, "empty": nil}
	look := func(t *testing.T, src Source) {
		rows, err := src.ListRequests(Query{})
		if err != nil || len(rows) != len(want) {
			t.Fatalf("%d rows, %v", len(rows), err)
		}
		for _, e := range rows {
			if !reflect.DeepEqual(e.Ticket, want[e.Req]) {
				t.Errorf("%s: %+v, want %+v", e.Req, e.Ticket, want[e.Req])
			}
			if d, ok, err := src.Open(e.Req); err != nil || !ok || !d.Intact || !reflect.DeepEqual(d.Ticket, want[e.Req]) {
				t.Errorf("%s, opened: %+v %v %v", e.Req, d.Ticket, ok, err)
			}
		}
	}
	t.Run("memory", func(t *testing.T) { look(t, g.index()) })
	t.Run("postgres", func(t *testing.T) { look(t, pgList(t, g)) })
}
