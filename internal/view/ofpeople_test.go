package view

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// ⭐ П. 146: через сервер MCP действует агент, а в квитанции у личного токена —
// имя человека. Страница помечает такие действия — в списке, в карточке, у
// отката, в чтениях, на странице задачи и в карточке запроса, — и не помечает
// агента со своей записью, агента из настроек сервера, службу и esundo, которую
// запускает сам человек. Квитанции те же.
func TestActionsOfAPersonsAgentAreMarked(t *testing.T) {
	o := newOffice(t)
	k := writeTask(o.g)
	raw, err := os.ReadFile(o.usersFile)
	if err != nil {
		t.Fatal(err)
	}
	more := `{"name": "ivanov-agent", "token_sha256": "` + hexSum("tok-agent") + `", "access": ["pg-shop"], "owner": "ivanov"},
	  {"name": "webui", "token_sha256": "` + hexSum("tok-webui") + `", "access": ["pg-shop"], "vouches": "X-User-Email", "from": ["10.0.0.5"]},
	  {"name": "ivanov"`
	if err := os.WriteFile(o.usersFile, []byte(strings.Replace(string(raw), `{"name": "ivanov"`, more, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	committed := map[string]any{"outcome": "committed", "rows": 1}
	pg := newMCP(t, o.g.dir, "Склад (PostgreSQL)", "esmcp", 3)
	pg.real = true
	pg.at = time.Now().Add(-time.Hour)
	act := func(id string, body map[string]any, undoes string) string {
		if undoes != "" {
			body["undoes"], body["tool"] = undoes, "undo_apply"
		}
		id, whole := pg.intent(body["agent"].(string), "execute", "r", "update orders set paid = true", body)
		pg.settle(id, whole, committed)
		return id
	}
	his := act("", map[string]any{"agent": "ivanov"}, "")
	own := act("", map[string]any{"agent": "ivanov-agent", "owner": "ivanov"}, "")
	bot := act("", map[string]any{"agent": "sales-bot"}, "")
	chat := act("", map[string]any{"agent": "webui"}, "")                   // так служба входила сама до п. 156
	asked := act("", map[string]any{"agent": "ivanov", "via": "webui"}, "") // из чата, под именем человека
	gone := act("", map[string]any{"agent": "petrov"}, "")                  // в списке его больше нет
	back := act("", map[string]any{"agent": "sidorov"}, his)
	// Агент из настроек сервера, которого назвали именем человека, но с ответственным.
	odd := act("", map[string]any{"agent": "sidorov", "owner": "director"}, "")
	carried := map[string]any{"action_id": k.a1, "agent": "ivanov", "tool": "execute", "reason": "возврат", "sql": "UPDATE orders SET paid = false", "outcome": "pending"}
	pg.write(k.a1, stepIntent, carried)
	pg.settle(k.a1, carried, committed)
	for _, agent := range []string{"ivanov", "ivanov-agent", "sales-bot"} {
		pg.write("read-"+agent, stepOutcome, map[string]any{"action_id": "read-" + agent, "agent": agent, "tool": "query", "outcome": "read", "read": map[string]int{"rows": 1, "bytes": 10}})
	}
	undo := newMCP(t, o.g.dir, "Откаты (человек)", "esundo", 4)
	undo.at = pg.at
	undo.write("undo-1", stepUndo, map[string]any{"agent": "sidorov", "tool": "esundo", "reason": "ошибка", "undoes": own})
	before, _ := os.ReadFile(pg.path)

	acts := actionsOf(t, pg.source(), undo.source())
	people, err := users.Load(o.usersFile, users.Options{Service: users.View})
	if err != nil {
		t.Fatal(err)
	}
	type page struct {
		Actions []Action  `json:"actions"`
		Reads   []ReadsOf `json:"reads"`
	}
	serve := func(cfg ServerConfig) func(path string, v any) {
		t.Helper()
		cfg.Actions, cfg.Log = acts, slog.New(slog.NewTextHandler(io.Discard, nil))
		srv, err := NewServerWith(o.g.index(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		return func(path string, v any) {
			t.Helper()
			r := httptest.NewRequest("GET", path, nil)
			r.Header.Set("Authorization", "Bearer tok-director")
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, r)
			if err := json.Unmarshal(w.Body.Bytes(), v); w.Code != 200 || err != nil {
				t.Fatalf("%s: %d %v %s", path, w.Code, err, w.Body)
			}
		}
	}
	marked := func(p page) (out []string) {
		for _, a := range p.Actions {
			if a.OfPerson {
				out = append(out, a.ID)
			}
		}
		for _, r := range p.Reads {
			if r.OfPerson {
				out = append(out, "reads of "+r.Agent)
			}
		}
		slices.Sort(out)
		return out
	}
	get := serve(ServerConfig{Users: people})
	var p page
	get("/api/actions", &p)
	if got, want := marked(p), sorted(his, asked, back, k.a1, "reads of ivanov"); !slices.Equal(got, want) || len(p.Actions) != 10 || len(p.Reads) != 3 {
		t.Errorf("marked %q of %d actions and %d reads, want %q", got, len(p.Actions), len(p.Reads), want)
	}
	for _, a := range p.Actions {
		if want := map[bool]string{true: "webui"}[a.ID == asked]; a.Via != want {
			t.Errorf("%s of %s came through %q, want %q", a.ID, a.Agent, a.Via, want)
		}
		switch a.ID {
		case his:
			if a.Undo == nil || a.Undo.Agent != "sidorov" || !a.Undo.OfPerson {
				t.Errorf("the undo by a person's agent: %+v", a.Undo)
			}
		case own:
			if a.Undo == nil || a.Undo.Tool != "esundo" || a.Undo.OfPerson {
				t.Errorf("the undo by a person: %+v", a.Undo)
			}
		}
	}
	for id, want := range map[string]bool{his: true, asked: true, back: true, own: false, bot: false, chat: false, gone: false, odd: false} {
		var d ActionDetail
		if get("/api/actions/0."+id, &d); d.OfPerson != want {
			t.Errorf("the card of an action of %s (owner %q): marked %v", d.Agent, d.Owner, d.OfPerson)
		}
	}
	var task TicketPage
	if get("/api/tickets/PAY-142", &task); len(task.Actions) != 1 || !task.Actions[0].OfPerson {
		t.Errorf("the task: %+v", task.Actions)
	}
	var card struct {
		Acts []Action `json:"acts"`
	}
	if get("/api/requests/"+k.step, &card); len(card.Acts) != 1 || !card.Acts[0].OfPerson {
		t.Errorf("the card of the request: %+v", card.Acts)
	}
	// Без списка чьё имя в квитанции, не известно; в журнале одного человека
	// агенты все его.
	for name, cfg := range map[string]ServerConfig{"a shared token": {TokenSHA256: hexSum("tok-director")}, "a journal of one person": {Users: people, Personal: true}} {
		var p page
		if serve(cfg)("/api/actions", &p); len(marked(p)) != 0 || len(p.Actions) != 10 {
			t.Errorf("%s: %q", name, marked(p))
		}
	}
	if after, _ := os.ReadFile(pg.path); string(after) != string(before) {
		t.Error("the page changed the receipts")
	}
}
