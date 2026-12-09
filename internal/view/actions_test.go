package view

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// mcp — файл квитанций сервера esmcp (или esundo): намерение, потом исход,
// как их пишет ядро MCP, своим ключом и своей цепочкой.
type mcp struct {
	t       *testing.T
	name    string // имя источника на странице
	gateway string
	path    string
	head    string
	key     ed25519.PrivateKey
	at      time.Time
	n       int
}

func newMCP(t *testing.T, dir, name, gw string, seed byte) *mcp {
	t.Helper()
	path := filepath.Join(dir, gw+".jsonl")
	return &mcp{t: t, name: name, gateway: gw, path: path, head: gateway.DefaultHead(filepath.Join(dir, gw+".key"), path, gw),
		key: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize)), at: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)}
}

func (m *mcp) source() ActionSource {
	return ActionSource{Name: m.name, Files: []string{m.path + "*"}, Keys: gateway.OneKey(m.key.Public().(ed25519.PublicKey))}
}

func (m *mcp) write(action, step string, body map[string]any) {
	m.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		m.t.Fatal(err)
	}
	m.at = m.at.Add(time.Second)
	if _, err := gateway.AppendHead(m.path, m.head, m.key, m.gateway, gateway.Draft{Time: m.at, Action: action, Step: step, Body: raw}); err != nil {
		m.t.Fatal(err)
	}
}

// intent — намерение действия PostgreSQL; возвращает его номер и тело, чтобы
// исход повторил общие поля.
func (m *mcp) intent(agent, tool, reason, sql string, more map[string]any) (string, map[string]any) {
	m.t.Helper()
	m.n++
	id := fmt.Sprintf("%s-a%03d", m.gateway, m.n)
	body := map[string]any{"action_id": id, "time": m.at.Add(500 * time.Millisecond).Format(time.RFC3339Nano), "agent": agent, "tool": tool, "reason": reason,
		"outcome": "pending", "client": map[string]string{"name": "claude-code", "version": "2.1"}, "sql": sql, "xid": fmt.Sprint(700 + m.n)}
	for k, v := range more {
		body[k] = v
	}
	step := stepIntent
	if body["undoes"] != nil {
		step = stepUndo
	}
	m.write(id, step, body)
	return id, body
}

// act — действие с исходом.
func (m *mcp) act(agent, tool, reason, sql string, outcome map[string]any) string {
	m.t.Helper()
	id, body := m.intent(agent, tool, reason, sql, nil)
	m.settle(id, body, outcome)
	return id
}

func (m *mcp) settle(id string, body, outcome map[string]any) {
	m.t.Helper()
	for k, v := range outcome {
		body[k] = v
	}
	m.write(id, stepOutcome, body)
}

func actionsOf(t *testing.T, srcs ...ActionSource) *Actions {
	t.Helper()
	a, err := NewActions(ActionsConfig{Sources: srcs})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Poll(); err != nil {
		t.Fatal(err)
	}
	return a
}

func ids(rows []Action) string {
	var out []string
	for _, e := range rows {
		out = append(out, e.ID)
	}
	return strings.Join(out, " ")
}

// ⭐ Действия агента в базе — из квитанций его сервера: намерение и исход
// складываются в одну строку, отказ несёт причину, намерение без исхода так и
// показано, откат находит своё действие — и через источники (esundo пишет в
// свою цепочку).
func TestActionsFromTheServersReceipts(t *testing.T) {
	dir := t.TempDir()
	pg := newMCP(t, dir, "Склад (PostgreSQL)", "esmcp", 3)
	done := pg.act("ivanov", "execute", "возврат по обращению 4411", "update accounts set balance = balance - 100 where id in (1,2,3)",
		map[string]any{"outcome": "committed", "rows": 3, "tags": []string{"UPDATE 3"}})
	refused := pg.act("ivanov", "execute", "обнулить тестовые счета", "update accounts set balance = 0",
		map[string]any{"outcome": "refused", "cause": "row-limit", "rows": 100, "error": "it would change 100 rows, and one action may change at most 10"})
	deleted := pg.act("sidorov", "execute", "удалить отменённые заказы", "delete from orders where id <= 5", map[string]any{"outcome": "committed", "rows": 5})
	pending, _ := pg.intent("support-bot", "execute", "ночная сверка", "update orders set paid = true where id = 7", nil)
	undoID, undoBody := pg.intent("ivanov", "undo_apply", "возврат оформлен дважды", "", map[string]any{"undoes": done})
	pg.settle(undoID, undoBody, map[string]any{"outcome": "committed", "rows": 3})

	// esundo: своя цепочка, один шаг undo, исхода нет, номера действия в теле нет.
	undo := newMCP(t, dir, "Откаты (человек)", "esundo", 4)
	undo.at = pg.at
	undo.write("undo-705-x", stepUndo, map[string]any{"agent": "nikolay", "tool": "esundo", "reason": "заказы удалены по ошибке", "undoes": deleted, "xid8": "750", "steps": 5})

	// Файл замка действий агента лежит рядом и подходит под маску: не читается.
	if err := os.WriteFile(pg.path+".0123456789abcdef.lock", []byte("not a receipt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := actionsOf(t, pg.source(), undo.source())
	all := a.List(ActionQuery{})
	if got, want := ids(all), strings.Join([]string{"undo-705-x", undoID, pending, deleted, refused, done}, " "); got != want {
		t.Fatalf("the list, newest first:\n got %s\nwant %s", got, want)
	}
	by := map[string]Action{}
	for _, e := range all {
		by[e.ID] = e
	}
	if e := by[done]; e.Source != "Склад (PostgreSQL)" || e.Gateway != "esmcp" || e.Agent != "ivanov" || e.Tool != "execute" || e.Reason != "возврат по обращению 4411" ||
		e.Kind != "sql" || !strings.HasPrefix(e.What, "update accounts set balance = balance - 100") || !e.Settled || e.Outcome != "committed" || e.Rows != 3 ||
		e.XID != "701" || len(e.Tags) != 1 || e.Client != "claude-code 2.1" || !e.Intact || !e.Ended.After(e.Time) {
		t.Errorf("a committed action: %+v", e)
	}
	if u := by[done].Undo; u == nil || u.ID != undoID || u.Agent != "ivanov" || u.Tool != "undo_apply" || u.Outcome != "committed" {
		t.Errorf("the action undone by the agent: undo %+v", u)
	}
	if u := by[deleted].Undo; u == nil || u.ID != "undo-705-x" || u.Agent != "nikolay" || u.Tool != "esundo" || u.Outcome != "pending" {
		t.Errorf("the action undone by a person with esundo (another source, no outcome receipt): undo %+v", u)
	}
	if e := by[refused]; e.Outcome != "refused" || e.Cause != "row-limit" || e.Rows != 100 || !strings.Contains(e.Error, "at most 10") || e.Undo != nil {
		t.Errorf("a refused action: %+v", e)
	}
	if e := by[pending]; e.Settled || e.Outcome != "pending" || !e.Ended.IsZero() || e.Kind != "sql" {
		t.Errorf("an intent without an outcome: %+v", e)
	}
	if e := by[undoID]; e.Undoes != done || e.Kind != "" || e.What != "" || e.Outcome != "committed" {
		t.Errorf("the undo: %+v", e)
	}
	if e := by["undo-705-x"]; e.Source != "Откаты (человек)" || e.Agent != "nikolay" || e.Undoes != deleted || e.XID != "750" || e.Settled {
		t.Errorf("the undo by esundo: %+v", e)
	}

	for _, c := range []struct {
		name string
		q    ActionQuery
		want string
	}{
		{"by agent", ActionQuery{User: "sidorov"}, deleted},
		{"by outcome", ActionQuery{Outcome: "refused"}, refused},
		{"without an outcome", ActionQuery{Outcome: "pending"}, "undo-705-x " + pending},
		{"by source", ActionQuery{Source: "Откаты (человек)"}, "undo-705-x"},
		{"by the reason", ActionQuery{Text: "ОБРАЩЕНИЮ 4411"}, done},
		{"by the SQL", ActionQuery{Text: "from orders"}, deleted},
		{"by the transaction", ActionQuery{Text: "702"}, refused},
		{"by the error", ActionQuery{Text: "at most 10"}, refused},
		{"nothing", ActionQuery{Text: "drop table"}, ""},
		{"whom the viewer sees", ActionQuery{Only: map[string]bool{"sidorov": true}}, deleted},
		{"the viewer sees no one", ActionQuery{Only: map[string]bool{}}, ""},
		{"a page", ActionQuery{Limit: 2}, "undo-705-x " + undoID},
		{"the next page", ActionQuery{Limit: 2, Before: undoID}, pending + " " + deleted},
		{"a page after an unknown action", ActionQuery{Before: "nope"}, ""},
		{"from a time", ActionQuery{From: by[pending].Time}, "undo-705-x " + undoID + " " + pending},
		{"to a time", ActionQuery{To: by[refused].Time}, done},
	} {
		if got := ids(a.List(c.q)); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}

	st := a.Status()
	if st.Receipts != 10 || st.Actions != 6 || st.NotIntact != 0 || len(st.Sources) != 2 || st.Sources[0].Name != "Склад (PostgreSQL)" ||
		st.Sources[0].Receipts != 9 || st.Sources[0].Actions != 5 || st.Sources[1].Receipts != 1 || len(st.Sources[0].Files) != 1 || st.Last.IsZero() {
		t.Errorf("the status: %+v", st)
	}

	// Новое дочитывается: исход ждавшего действия и ещё одно.
	_, body := pg.intent("ivanov", "execute", "ещё одно", "insert into orders values (99, 1, 'x', false)", nil)
	_ = body
	pg.write(pending, stepOutcome, map[string]any{"action_id": pending, "agent": "support-bot", "tool": "execute", "outcome": "unknown", "cause": "unknown",
		"error": "the connection broke on COMMIT"})
	if err := a.Poll(); err != nil {
		t.Fatal(err)
	}
	if e := a.List(ActionQuery{Text: "ночная сверка"}); len(e) != 1 || e[0].Outcome != "unknown" || !e[0].Settled || e[0].What == "" {
		t.Errorf("the outcome read later: %+v", e)
	}
	if st := a.Status(); st.Actions != 7 || st.Receipts != 12 {
		t.Errorf("the status after more receipts: %+v", st)
	}
}

// 1С: операции и запрос вместо SQL, пользователь 1С, изменения объектов;
// изменений в строке списка — не больше maxActionChanges, в карточке — все.
func TestActionsOf1C(t *testing.T) {
	dir := t.TempDir()
	onec := newMCP(t, dir, "1С Торговля", "esmcp-1c", 5)
	var changes []map[string]string
	for i := 0; i < maxActionChanges+5; i++ {
		changes = append(changes, map[string]string{"op": "create", "type": "Справочник.Товары", "ref": fmt.Sprintf("ref-%d", i), "presentation": fmt.Sprintf("Хлеб %d", i)})
	}
	ops := json.RawMessage(`[{"op":"create","type":"Справочник.Товары","fields":{"Наименование":"Хлеб"}},{"op":"create","type":"Справочник.Товары","fields":{"Наименование":"Соль"}},{"op":"post","type":"Документ.Заказ","ref":"r1"}]`)
	id := "1c-a1"
	body := map[string]any{"action_id": id, "time": onec.at.Format(time.RFC3339Nano), "agent": "aigerim", "tool": "execute", "reason": "новые товары", "outcome": "pending",
		"ops": ops, "user_1c": "Агент ИИ"}
	onec.write(id, stepIntent, body)
	body["outcome"], body["rows"], body["changes"], body["changes_more"] = "committed", 30, changes, 5
	onec.write(id, stepOutcome, body)
	onec.write("1c-q1", stepOutcome, map[string]any{"action_id": "1c-q1", "agent": "aigerim", "tool": "query", "reason": "остатки", "outcome": "refused", "cause": "rate",
		"query": "ВЫБРАТЬ * ИЗ Справочник.Товары"})

	a := actionsOf(t, onec.source())
	rows := a.List(ActionQuery{})
	if len(rows) != 2 {
		t.Fatalf("%d actions, want 2", len(rows))
	}
	q, e := rows[0], rows[1]
	if e.ID != id || e.Kind != "ops" || e.What != "create Справочник.Товары ×2; post Документ.Заказ" || e.WhatLen != len(ops) || e.User1C != "Агент ИИ" || e.Rows != 30 ||
		len(e.Changes) != maxActionChanges || e.ChangesMore != 10 || e.Changes[0].Presentation != "Хлеб 0" {
		t.Errorf("an action in 1C: %+v", e)
	}
	// Чтение, отказанное до намерения: одна квитанция исхода.
	if q.ID != "1c-q1" || q.Kind != "query" || q.What != "ВЫБРАТЬ * ИЗ Справочник.Товары" || q.Outcome != "refused" || q.Cause != "rate" || !q.Settled {
		t.Errorf("a refused read: %+v", q)
	}
	if got := ids(a.List(ActionQuery{Text: "хлеб 24"})); got != "" {
		t.Errorf("the search looks into changes the list does not keep: %q", got)
	}
	if got := ids(a.List(ActionQuery{Text: "хлеб 7"})); got != id {
		t.Errorf("the search by a changed object: %q", got)
	}
	d, ok := a.Detail(id)
	if !ok || len(d.Changes) != maxActionChanges+5 || d.ChangesMore != 5 || d.Full != string(ops) || d.Note != "" {
		t.Errorf("the card: %v changes %d more %d full %q note %q", ok, len(d.Changes), d.ChangesMore, d.Full, d.Note)
	}
	for raw, want := range map[string]string{
		`[{"op":"update","type":"A"},{"op":"post","type":"A"},{"op":"post","type":"A"},{"op":"update","type":"A"}]`: "update A; post A ×2; update A",
		`{"op":"create"}`: `{"op":"create"}`,
		`[]`:              `[]`,
		`[{"op":"mark"}]`: "mark",
	} {
		if got := opsSummary(json.RawMessage(raw)); got != want {
			t.Errorf("opsSummary(%s) = %q, want %q", raw, got, want)
		}
	}
	// Файла нет — карточка говорит, что операций целиком не показать.
	if err := os.Remove(onec.path); err != nil {
		t.Fatal(err)
	}
	if d, _ := a.Detail(id); d.Full != e.What || d.Note == "" {
		t.Errorf("the card without the file: full %q note %q", d.Full, d.Note)
	}
}

// Изменённая квитанция сервера видна: строка действия и сводка не целы; чужой
// ключ — не целы все.
func TestActionsSeeAChangedReceipt(t *testing.T) {
	dir := t.TempDir()
	pg := newMCP(t, dir, "pg", "esmcp", 3)
	first := pg.act("ivanov", "execute", "первое", "update accounts set note = 'a' where id = 1", map[string]any{"outcome": "committed", "rows": 1})
	second := pg.act("ivanov", "execute", "второе", "update accounts set note = 'b' where id = 2", map[string]any{"outcome": "refused", "cause": "row-limit"})
	raw, _ := os.ReadFile(pg.path)
	changed := bytes.Replace(raw, []byte(`"outcome":"refused"`), []byte(`"outcome":"committed"`), 1)
	if bytes.Equal(raw, changed) {
		t.Fatal("the test did not change the file")
	}
	if err := os.WriteFile(pg.path, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	a := actionsOf(t, pg.source())
	rows := a.List(ActionQuery{})
	if len(rows) != 2 || rows[0].ID != second || rows[0].Intact || rows[0].Problem == "" || !rows[1].Intact || rows[1].ID != first {
		t.Fatalf("the rows: %+v", rows)
	}
	if st := a.Status(); st.NotIntact != 1 || len(st.Problems) != 1 || st.Sources[0].NotIntact != 1 {
		t.Errorf("the status: %+v", st)
	}

	other := pg.source()
	other.Keys = gateway.OneKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize)).Public().(ed25519.PublicKey))
	if err := os.WriteFile(pg.path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	b := actionsOf(t, other)
	if st := b.Status(); st.NotIntact != 4 {
		t.Errorf("receipts checked with another key: %d of 4 are not intact", st.NotIntact)
	}
	for _, e := range b.List(ActionQuery{}) {
		if e.Intact {
			t.Errorf("%s is intact under another key", e.ID)
		}
	}
}

// Карточка читает текст целиком из файла; повёрнутый файл второй раз не
// читается, а текст из него карточка находит под новым именем.
func TestActionsDetailAndRotation(t *testing.T) {
	dir := t.TempDir()
	pg := newMCP(t, dir, "pg", "esmcp", 3)
	long := "update accounts set note = '" + strings.Repeat("ж", previewLen) + "' where id = 1"
	id, body := pg.intent("ivanov", "execute", "длинное", long, nil)
	body["sql"], body["sql_sha256"] = "", strings.Repeat("0", 64) // в исход текст не поместился
	pg.settle(id, body, map[string]any{"outcome": "committed", "rows": 1})
	a := actionsOf(t, pg.source())
	e := a.List(ActionQuery{})[0]
	if len(e.What) > previewLen || e.WhatLen != len(long) || !strings.HasPrefix(long, e.What) || e.Kind != "sql" {
		t.Fatalf("the row keeps the start of the text: %d bytes of %d", len(e.What), e.WhatLen)
	}
	if d, ok := a.Detail(id); !ok || d.Full != long || d.Note != "" || d.Outcome != "committed" {
		t.Fatalf("the card: %v %d bytes, note %q", ok, len(d.Full), d.Note)
	}
	if _, ok := a.Detail("nope"); ok {
		t.Error("a card of an unknown action")
	}
	if agent, ok := a.Agent(id); !ok || agent != "ivanov" {
		t.Errorf("whose action: %q %v", agent, ok)
	}

	if err := os.Rename(pg.path, pg.path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := a.Poll(); err != nil {
		t.Fatal(err)
	}
	if st := a.Status(); st.Receipts != 2 || st.Actions != 1 {
		t.Errorf("a renamed file is read twice: %+v", st)
	}
	if d, _ := a.Detail(id); d.Full != long {
		t.Errorf("the card after the file was renamed: %d bytes, note %q", len(d.Full), d.Note)
	}
	if err := os.Remove(pg.path + ".1"); err != nil {
		t.Fatal(err)
	}
	if d, _ := a.Detail(id); d.Full != e.What || !strings.Contains(d.Note, "no longer there") {
		t.Errorf("the card after the file was removed: %d bytes, note %q", len(d.Full), d.Note)
	}
}

// Список держит последние MaxEntries действий; источники без имени, файлов
// или ключа не принимаются.
func TestActionsKeepTheLastAndCheckTheirSources(t *testing.T) {
	dir := t.TempDir()
	pg := newMCP(t, dir, "pg", "esmcp", 3)
	var last string
	for i := 0; i < 5; i++ {
		last = pg.act("ivanov", "execute", fmt.Sprint("действие ", i), "update accounts set note = 'x' where id = 1", map[string]any{"outcome": "committed", "rows": 1})
	}
	a, err := NewActions(ActionsConfig{Sources: []ActionSource{pg.source()}, MaxEntries: 2})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Poll(); err != nil {
		t.Fatal(err)
	}
	if rows := a.List(ActionQuery{}); len(rows) != 2 || rows[0].ID != last {
		t.Errorf("the list keeps %d actions, the newest %v", len(rows), rows)
	}
	if st := a.Status(); st.Actions != 2 || st.Sources[0].Actions != 5 || st.Receipts != 10 {
		t.Errorf("the status: %+v", st)
	}
	ok := pg.source()
	for name, srcs := range map[string][]ActionSource{
		"no sources":   nil,
		"no name":      {{Files: ok.Files, Keys: ok.Keys}},
		"no files":     {{Name: "pg", Keys: ok.Keys}},
		"no key":       {{Name: "pg", Files: ok.Files}},
		"a name twice": {ok, ok},
	} {
		if _, err := NewActions(ActionsConfig{Sources: srcs}); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	// Источник, чьих файлов пока нет, — не ошибка: сервер ещё ничего не писал.
	empty := ActionSource{Name: "later", Files: []string{filepath.Join(dir, "none.jsonl*")}, Keys: ok.Keys}
	if b := actionsOf(t, empty, ok); len(b.List(ActionQuery{})) != 5 {
		t.Error("a source without files yet hides the others")
	}
}

// ⭐ API действий: руководитель видит действия сотрудников своих отделов,
// директор — всех, и агента, которого в списке сотрудников нет; чужое
// действие по номеру — как неизвестное; кто что смотрел, пишется.
func TestServerShowsActionsByDepartment(t *testing.T) {
	o := newOffice(t)
	pg := newMCP(t, o.g.dir, "Склад (PostgreSQL)", "esmcp", 3)
	sales := pg.act("ivanov", "execute", "скидка клиенту", "update orders set item = 'x' where id = 1", map[string]any{"outcome": "committed", "rows": 1})
	stock := pg.act("sidorov", "execute", "списать брак", "delete from orders where id = 2", map[string]any{"outcome": "refused", "cause": "row-limit"})
	bot := pg.act("support-bot", "execute", "ночная сверка", "update orders set paid = true where id = 3", map[string]any{"outcome": "committed", "rows": 1})
	acts := actionsOf(t, pg.source())

	people, err := users.Load(o.usersFile, users.Options{Service: "view"})
	if err != nil {
		t.Fatal(err)
	}
	views, err := OpenViewLog(o.views, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer views.Close()
	serve := func(a *Actions) func(path, token string, v any) int {
		srv, err := NewServerWith(o.g.index(), ServerConfig{Users: people, Views: views, Actions: a, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(srv)
		t.Cleanup(ts.Close)
		return func(path, token string, v any) int {
			t.Helper()
			req, _ := http.NewRequest("GET", ts.URL+path, nil)
			req.Header.Set("Authorization", "Bearer "+token)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if v != nil && resp.StatusCode == 200 {
				if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
					t.Fatal(err)
				}
			}
			return resp.StatusCode
		}
	}
	get := serve(acts)
	type page struct {
		Status  ActionsStatus `json:"status"`
		Actions []Action      `json:"actions"`
	}
	list := func(path, token string) string {
		t.Helper()
		var p page
		if code := get(path, token, &p); code != 200 {
			t.Fatalf("%s as %s: %d", path, token, code)
		}
		if len(p.Status.Sources) != 1 || p.Status.Receipts != 6 {
			t.Errorf("%s: the status %+v", path, p.Status)
		}
		return ids(p.Actions)
	}
	for _, c := range []struct{ path, token, want string }{
		{"/api/actions", "tok-director", bot + " " + stock + " " + sales},
		{"/api/actions", "tok-petrova", sales},
		{"/api/actions?department=" + "%D0%A1%D0%BA%D0%BB%D0%B0%D0%B4", "tok-director", stock},
		{"/api/actions?department=" + "%D0%A1%D0%BA%D0%BB%D0%B0%D0%B4", "tok-petrova", ""},
		{"/api/actions?user=sidorov", "tok-petrova", ""},
		{"/api/actions?outcome=refused", "tok-director", stock},
		{"/api/actions?q=" + "%D1%81%D0%B2%D0%B5%D1%80%D0%BA%D0%B0", "tok-director", bot},
		{"/api/actions?source=" + "nope", "tok-director", ""},
		{"/api/actions?limit=1&before=" + bot, "tok-director", stock},
	} {
		if got := list(c.path, c.token); got != c.want {
			t.Errorf("%s as %s: %q, want %q", c.path, c.token, got, c.want)
		}
	}
	var d ActionDetail
	if code := get("/api/actions/"+sales, "tok-petrova", &d); code != 200 || d.ID != sales || d.Full != "update orders set item = 'x' where id = 1" {
		t.Errorf("the card of an action of her department: %d %+v", code, d)
	}
	for _, c := range []struct {
		path, token string
		code        int
	}{
		{"/api/actions/" + stock, "tok-petrova", 404},
		{"/api/actions/" + bot, "tok-petrova", 404},
		{"/api/actions/" + bot, "tok-director", 200},
		{"/api/actions/nope", "tok-director", 404},
		{"/api/actions", "tok-kim", 401},
		{"/api/actions", "nope", 401},
		{"/api/actions?outcome=Refused!", "tok-director", 400},
		{"/api/actions?from=yesterday", "tok-director", 400},
		{"/api/actions?limit=many", "tok-director", 400},
		{"/api/actions?department=a/b", "tok-director", 400},
	} {
		if code := get(c.path, c.token, nil); code != c.code {
			t.Errorf("%s as %s: %d, want %d", c.path, c.token, code, c.code)
		}
	}
	var me map[string]any
	if get("/api/me", "tok-petrova", &me); me["actions"] != true {
		t.Errorf("/api/me does not say that actions are there: %v", me)
	}

	var actionsSeen, cardsSeen int
	for _, ev := range viewLines(t, o.views) {
		switch {
		case ev.What == "actions" && ev.Viewer == "tok-petrova":
			t.Error("the view log names a token, not a person")
		case ev.What == "actions" && ev.Viewer == "director" && ev.Query != nil && ev.Query.Outcome == "refused":
			actionsSeen++
		case ev.What == "action" && ev.Viewer == "petrova" && ev.Req == sales && ev.User == "ivanov":
			cardsSeen++
		case ev.What == "action" && ev.Viewer == "petrova":
			t.Errorf("the view log has a card she was refused: %+v", ev)
		}
	}
	if actionsSeen != 1 || cardsSeen != 1 {
		t.Errorf("the view log: %d filtered lists by the director, %d cards by petrova; want 1 and 1", actionsSeen, cardsSeen)
	}

	// Без источников действий вкладки нет.
	none := serve(nil)
	if code := none("/api/actions", "tok-director", nil); code != 404 {
		t.Errorf("/api/actions without sources: %d", code)
	}
	if code := none("/api/actions/"+sales, "tok-director", nil); code != 404 {
		t.Errorf("/api/actions/ID without sources: %d", code)
	}
	if none("/api/me", "tok-director", &me); me["actions"] != false {
		t.Errorf("/api/me without sources: %v", me)
	}
}
