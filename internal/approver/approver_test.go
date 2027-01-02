package approver

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcp1c"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcphttp"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
	"github.com/Nikolay1994Kaz/evidencestore/internal/view"
)

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func hash(token string) string { h := sha256.Sum256([]byte(token)); return hex.EncodeToString(h[:]) }

// people — кто решает: petrova — о своём отделе, director — обо всех; kim —
// без access; ci — агент petrova с access, chat — доверенная служба.
var people = `{"users": [
  {"name": "ivanov", "token_sha256": "` + hash("t-ivanov") + `", "access": ["pg-shop", "approve"], "department": "Разработка", "sees": ["Разработка"]},
  {"name": "petrova", "token_sha256": "` + hash("t-petrova") + `", "access": ["approve"], "department": "Разработка", "sees": ["Разработка"]},
  {"name": "sidorova", "token_sha256": "` + hash("t-sidorova") + `", "access": ["approve"], "department": "Склад", "sees": ["Склад"]},
  {"name": "director", "token_sha256": "` + hash("t-director") + `", "access": ["approve"], "sees": ["*"]},
  {"name": "kim", "token_sha256": "` + hash("t-kim") + `", "access": ["pg-shop"], "department": "Разработка", "sees": ["*"]},
  {"name": "nightly", "token_sha256": "` + hash("t-nightly") + `", "access": ["pg-shop", "approve"], "owner": "petrova"},
  {"name": "chat", "token_sha256": "` + hash("t-chat") + `", "access": ["approve"], "vouches": "X-User-Email", "from": ["192.0.2.1"]}
]}`

// bench — служба над файлом квитанций одного сервера esmcp.
type bench struct {
	t      *testing.T
	s      *Server
	acts   *view.Actions
	key    ed25519.PrivateKey // сервера
	chain  gateway.Chain      // его цепочка
	own    gateway.Chain      // решения службы
	list   *users.List
	now    time.Time
	views  string
	logged *bytes.Buffer
}

func newBench(t *testing.T) *bench {
	t.Helper()
	dir := t.TempDir()
	usersPath := filepath.Join(dir, "users.json")
	if err := os.WriteFile(usersPath, []byte(people), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := users.Load(usersPath, users.Options{Service: "approve"})
	if err != nil {
		t.Fatal(err)
	}
	b := &bench{t: t, key: newKey(t), list: list, now: time.Now().UTC().Truncate(time.Millisecond), views: filepath.Join(dir, "views.jsonl"), logged: &bytes.Buffer{}}
	b.chain = gateway.Chain{Path: filepath.Join(dir, "esmcp.jsonl"), Head: filepath.Join(dir, "esmcp.head"), Key: b.key, Name: "esmcp"}
	b.own = gateway.Chain{Path: filepath.Join(dir, "decisions.jsonl"), Head: filepath.Join(dir, "decisions.head"), Key: newKey(t), Name: "esapprove"}
	b.start()
	return b
}

// start — служба заново, как после перезапуска.
func (b *bench) start() {
	b.t.Helper()
	acts, err := view.NewActions(view.ActionsConfig{Sources: []view.ActionSource{{Name: "Магазин", Files: []string{b.chain.Path}, Keys: gateway.OneKey(b.key.Public().(ed25519.PublicKey))}}})
	if err != nil {
		b.t.Fatal(err)
	}
	views, err := view.OpenViewLog(b.views, nil)
	if err != nil {
		b.t.Fatal(err)
	}
	b.t.Cleanup(func() { views.Close() })
	b.acts = acts
	if b.s, err = New(Config{Actions: acts, Users: b.list, Chain: b.own, Keys: gateway.OneKey(b.own.Key.Public().(ed25519.PublicKey)), Views: views,
		Log: slog.New(slog.NewTextHandler(b.logged, nil)), Now: func() time.Time { return b.now }}); err != nil {
		b.t.Fatal(err)
	}
}

// restart — сервер подняли из копии, снятой только что, и службу запустили заново.
func (b *bench) restart() {
	b.t.Helper()
	b.restartFrom(b.now)
	b.start()
	b.poll()
}

func (b *bench) restartFrom(copied time.Time) {
	b.t.Helper()
	for _, c := range []*gateway.Chain{&b.chain, &b.own} {
		c.Now = func() time.Time { return b.now }
		if _, done, err := c.Restart(copied); err != nil || done {
			b.t.Fatalf("restart: %v, %v", done, err)
		}
	}
}

// append — квитанция сервера шага step о действии id.
func (b *bench) append(id, step string, body map[string]any) {
	b.t.Helper()
	body["action_id"], body["time"] = id, b.now.Format(time.RFC3339Nano)
	if body["tool"] == nil {
		body["tool"] = "execute"
	}
	raw, _ := json.Marshal(body)
	if _, err := b.chain.Append(gateway.Draft{Time: b.now, Action: id, Step: step, Body: raw}); err != nil {
		b.t.Fatal(err)
	}
}

// ask — действие агента, остановленное до решения: намерение с текстом и
// исход с запросом. Отдаёт ref.
func (b *bench) ask(id, agent string, what map[string]any, rows int) string {
	b.t.Helper()
	body := map[string]any{"agent": agent, "outcome": "pending", "reason": "закрыть старые заказы"}
	for k, v := range what {
		body[k] = v
	}
	if body["tool"] == nil {
		body["tool"] = "execute"
	}
	raw, _ := json.Marshal(body)
	sum, err := approval.Sum(raw)
	if err != nil {
		b.t.Fatal(err)
	}
	b.append(id, "intent", body)
	body["outcome"], body["cause"], body["rows"] = "refused", "needs-approval", rows
	body["ask"] = map[string]any{"sum": sum, "rows": rows, "over": 50}
	b.append(id, "outcome", body)
	b.poll()
	return "0." + id
}

func (b *bench) poll() {
	b.t.Helper()
	if err := b.acts.Poll(); err != nil {
		b.t.Fatal(err)
	}
}

// call — запрос к API с токеном token; ответ — код и тело.
func (b *bench) call(token, method, path string, body any, out any) int {
	b.t.Helper()
	var r io.Reader
	switch x := body.(type) {
	case nil:
	case string:
		r = strings.NewReader(x)
	default:
		raw, _ := json.Marshal(x)
		r = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, r)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	b.s.ServeHTTP(w, req)
	if out != nil {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			b.t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
	}
	return w.Code
}

func (b *bench) requests(token string) []Request {
	b.t.Helper()
	var out struct{ Requests []Request }
	if code := b.call(token, "GET", "/api/requests", nil, &out); code != 200 {
		b.t.Fatalf("the list for %s: %d", token, code)
	}
	return out.Requests
}

func (b *bench) open(token, ref string) Detail {
	b.t.Helper()
	var d Detail
	if code := b.call(token, "GET", "/api/requests/"+ref, nil, &d); code != 200 {
		b.t.Fatalf("%s opens %s: %d", token, ref, code)
	}
	return d
}

// decide — решение token о ref с отпечатком показанного; ответ — код и слова.
func (b *bench) decide(token, ref string, allow bool, comment string) (int, string) {
	b.t.Helper()
	d := b.open(token, ref)
	var out map[string]any
	code := b.call(token, "POST", "/api/requests/"+ref, map[string]any{"allow": allow, "sum": d.Sum, "comment": comment}, &out)
	return code, fmt.Sprint(out["error"])
}

const x, y = "20261222T100000Z-aabbccddeeff", "20261222T100001Z-aabbccddeeff"

// ⭐ Человек видит точный текст, решает, и решение — подписанная квитанция, по
// которой esmcp пустит именно это действие.
func TestDecision(t *testing.T) {
	b := newBench(t)
	stmts := []string{"UPDATE orders SET note = '<b>\u202e' WHERE id < 121", "DELETE FROM cart"}
	ref := b.ask(x, "ivanov", map[string]any{"sql": strings.Join(stmts, ";\n"), "statements": stmts, "client": map[string]any{"name": "claude-code", "version": "2.1.355"}}, 120)
	list := b.requests("t-petrova")
	if len(list) != 1 || list[0].Ref != ref || list[0].ID != x || list[0].Status != Waiting || list[0].Rows != 120 || list[0].Over != 50 || list[0].Department != "Разработка" ||
		list[0].Client != "claude-code 2.1.355" || list[0].Reason != "закрыть старые заказы" || list[0].Mine || !list[0].Until.Equal(b.now.Add(24*time.Hour)) {
		t.Fatalf("the list: %+v", list)
	}
	d := b.open("t-petrova", ref)
	if len(d.Parts) != 2 || d.Parts[0] != stmts[0] || d.Parts[1] != stmts[1] || len(d.Sum) != 64 {
		t.Fatalf("the request: %+v", d)
	}
	if code, why := b.decide("t-petrova", ref, true, " можно,\nно только сегодня\x00 "); code != 200 {
		t.Fatalf("%d %s", code, why)
	}
	src := approval.Source{Path: b.own.Path, Keys: gateway.OneKey(b.own.Key.Public().(ed25519.PublicKey)), Gateway: "esapprove"}
	got, err := src.Find(x)
	if err != nil || got == nil || !got.Allow || got.By != "petrova" || got.TokenID != users.ID("t-petrova") || got.Server != "esmcp" || got.Agent != "ivanov" ||
		got.Tool != "execute" || got.Sum != d.Sum || got.Rows != 120 || got.More || got.Comment != "можно, но только сегодня" || !got.Time.Equal(b.now) {
		t.Fatalf("the decision: %+v, %v", got, err)
	}
	if r := b.requests("t-petrova")[0]; r.Status != Allowed || r.By != "petrova" || !r.Until.Equal(b.now.Add(15*time.Minute)) {
		t.Fatalf("after the decision: %+v", r)
	}
	if !strings.Contains(b.logged.String(), "msg=decided action="+x+" allow=true by=petrova") {
		t.Errorf("the log: %s", b.logged)
	}
}

// ⭐ Кто решает: только человек со службой в access, о запросах своих отделов
// и не о своём агенте. Чужой запрос — как неизвестный.
func TestWhoDecides(t *testing.T) {
	b := newBench(t)
	ref := b.ask(x, "ivanov", map[string]any{"sql": "DELETE FROM cart"}, 60)
	mine := b.ask(y, "nightly", map[string]any{"sql": "DELETE FROM cart", "owner": "petrova"}, 60)
	// Имя ответственного в настройках сервера пишут руками: с другой буквы —
	// тот же человек.
	typed := b.ask("20261222T100002Z-aabbccddeeff", "nightly", map[string]any{"sql": "DELETE FROM a", "owner": "Petrova"}, 60)
	// Пока запрос ждал, агента передали: просил он за ivanov, а отвечает теперь
	// petrova. Он свой обоим (P-1138).
	passed := b.ask("20261222T100003Z-aabbccddeeff", "nightly", map[string]any{"sql": "DELETE FROM b", "owner": "ivanov"}, 60)
	for token, want := range map[string]int{"": 401, "no": 401, "t-kim": 401, "t-nightly": 403, "t-chat": 403, "t-petrova": 200, "t-director": 200} {
		if code := b.call(token, "GET", "/api/requests", nil, nil); code != want {
			t.Errorf("the list with the token %q: %d, want %d", token, code, want)
		}
		if want != 200 {
			if code := b.call(token, "POST", "/api/requests/"+ref, map[string]any{"allow": true, "sum": "x"}, nil); code != want {
				t.Errorf("a decision with the token %q: %d, want %d", token, code, want)
			}
		}
	}
	// Склад запросов Разработки не видит и решить не может.
	if list := b.requests("t-sidorova"); len(list) != 0 {
		t.Errorf("another department sees %+v", list)
	}
	for _, m := range []string{"GET", "POST"} {
		if code := b.call("t-sidorova", m, "/api/requests/"+ref, map[string]any{"allow": true}, nil); code != 404 {
			t.Errorf("another department, %s: %d", m, code)
		}
	}
	// Своему агенту — нет: ни своему вызову, ни агенту, за которого отвечаешь.
	for _, c := range []struct{ token, ref string }{{"t-ivanov", ref}, {"t-petrova", mine}, {"t-petrova", typed}, {"t-ivanov", passed}, {"t-petrova", passed}} {
		if d := b.open(c.token, c.ref); !d.Mine {
			t.Errorf("%s: %s is not marked as their own", c.token, c.ref)
		}
		for _, allow := range []bool{true, false} {
			if code, why := b.decide(c.token, c.ref, allow, ""); code != 403 || !strings.Contains(why, "another person") {
				t.Errorf("%s decides on their own agent: %d %s", c.token, code, why)
			}
		}
	}
	if data, _ := os.ReadFile(b.own.Path); len(data) != 0 {
		t.Fatalf("a decision was written: %s", data)
	}
	for _, ref := range []string{mine, passed} {
		if code, why := b.decide("t-director", ref, true, ""); code != 200 {
			t.Errorf("another person: %d %s", code, why)
		}
	}
}

// Запрос своего агента человек видит всегда, есть ли его отдел в sees (п. 154): что он
// ждёт, что выполнится и кто решил. Решить о нём он по-прежнему не может, и другим
// агент от этого виднее не стал.
func TestAPersonWatchesTheirOwnAgent(t *testing.T) {
	b := newBench(t)
	path := filepath.Join(t.TempDir(), "users.json")
	if err := os.WriteFile(path, []byte(`{"users": [
  {"name": "petrova", "token_sha256": "`+hash("t-petrova")+`", "access": ["approve"], "department": "Дирекция"},
  {"name": "petrova-agent", "token_sha256": "`+hash("t-petrova-agent")+`", "access": ["pg-shop"], "owner": "petrova"},
  {"name": "sidorova", "token_sha256": "`+hash("t-sidorova")+`", "access": ["approve"], "department": "Склад", "sees": ["Склад"]},
  {"name": "director", "token_sha256": "`+hash("t-director")+`", "access": ["approve"], "sees": ["*"]}
]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var err error
	if b.list, err = users.Load(path, users.Options{Service: "approve"}); err != nil {
		t.Fatal(err)
	}
	b.start()
	ref := b.ask(x, "petrova-agent", map[string]any{"sql": "DELETE FROM cart", "owner": "petrova"}, 60)
	if list := b.requests("t-petrova"); len(list) != 1 || !list[0].Mine || list[0].Status != Waiting {
		t.Fatalf("petrova's list: %+v", list)
	}
	if d := b.open("t-petrova", ref); !d.Mine || !slices.Equal(d.Parts, []string{"DELETE FROM cart"}) {
		t.Errorf("petrova opens it: %+v", d)
	}
	for _, allow := range []bool{true, false} {
		if code, why := b.decide("t-petrova", ref, allow, ""); code != 403 || !strings.Contains(why, "another person") {
			t.Errorf("petrova decides on her own agent: %d %s", code, why)
		}
	}
	if list, code := b.requests("t-sidorova"), b.call("t-sidorova", "GET", "/api/requests/"+ref, nil, nil); len(list) != 0 || code != 404 {
		t.Errorf("another department: %+v, %d", list, code)
	}
	if code, why := b.decide("t-director", ref, true, ""); code != 200 {
		t.Fatalf("another person: %d %s", code, why)
	}
	if list := b.requests("t-petrova"); len(list) != 1 || list[0].Status != Allowed || list[0].By != "director" {
		t.Errorf("petrova's list after the decision: %+v", list)
	}
}

// Решают о том, что показано: другой отпечаток, непонятное тело, чужие слова —
// отказ, и решения нет.
func TestDecisionIsAboutWhatWasShown(t *testing.T) {
	b := newBench(t)
	ref := b.ask(x, "ivanov", map[string]any{"sql": "DELETE FROM cart"}, 60)
	sum := b.open("t-petrova", ref).Sum
	for body, want := range map[string]int{
		`{"allow": true, "sum": "` + strings.Repeat("0", 64) + `"}`: 409,
		`{"allow": true}`:                                              409,
		`{"sum": "` + sum + `"}`:                                       400,
		`{"allow": "yes", "sum": "` + sum + `"}`:                       400,
		`{"allow": true, "sum": "` + sum + `", "until": "2030-01-01"}`: 400,
		`{"allow": false, "sum": "` + sum + `", "comment": "` + strings.Repeat("ж", 251) + `"}`: 400,
		`allow`: 400,
	} {
		if code := b.call("t-petrova", "POST", "/api/requests/"+ref, body, nil); code != want {
			t.Errorf("%s: %d, want %d", body, code, want)
		}
	}
	if code := b.call("t-petrova", "POST", "/api/requests/0."+y, map[string]any{"allow": true, "sum": sum}, nil); code != 404 {
		t.Errorf("an unknown request: %d", code)
	}
	if data, _ := os.ReadFile(b.own.Path); len(data) != 0 {
		t.Fatalf("a decision was written: %s", data)
	}
	if code := b.call("t-petrova", "POST", "/api/requests/"+ref, map[string]any{"allow": false, "sum": sum, "comment": strings.Repeat("ж", 250)}, nil); code != 200 {
		t.Errorf("a comment of 500 bytes: %d", code)
	}
}

// Состояния: разрешённое можно отозвать, прошедшее — разрешить снова, запрет
// окончательный; действие пошло — решать нечего; сутки — поздно.
func TestStatuses(t *testing.T) {
	b := newBench(t)
	ref := b.ask(x, "ivanov", map[string]any{"sql": "DELETE FROM cart"}, 60)
	status := func(want string) {
		t.Helper()
		if got := b.requests("t-director")[0].Status; got != want {
			t.Fatalf("status %s, want %s", got, want)
		}
	}
	decide := func(allow bool, want int) {
		t.Helper()
		if code, why := b.decide("t-petrova", ref, allow, ""); code != want {
			t.Fatalf("allow %v: %d %s, want %d", allow, code, why, want)
		}
	}
	status(Waiting)
	decide(true, 200)
	status(Allowed)
	decide(true, 409) // уже разрешено
	b.now = b.now.Add(15 * time.Minute)
	status(Expired)
	decide(true, 200) // агент не успел: снова
	status(Allowed)
	b.start() // решения переживают перезапуск службы
	b.poll()
	status(Allowed)
	decide(false, 200) // отозвать
	status(Denied)
	decide(true, 409)
	decide(false, 409)

	// Действие по одобрению пошло: намерения уже довольно, откаченное — нет.
	ref = b.ask(y, "ivanov", map[string]any{"sql": "DELETE FROM a"}, 60)
	decide(true, 200)
	ran := map[string]any{"agent": "ivanov", "sql": "DELETE FROM a", "outcome": "pending", "approved": map[string]any{"id": y, "by": "petrova"}}
	b.append("20261222T100002Z-aabbccddeeff", "intent", ran)
	b.poll()
	at := func(id string) Request {
		t.Helper()
		for _, r := range b.requests("t-director") {
			if r.ID == id {
				return r
			}
		}
		t.Fatalf("no request %s", id)
		return Request{}
	}
	if r := at(y); r.Status != Used || r.Ran == nil || r.Ran.Outcome != "pending" {
		t.Fatalf("the action runs: %+v", r)
	}
	ran["outcome"] = "failed"
	b.append("20261222T100002Z-aabbccddeeff", "outcome", ran)
	b.poll()
	if r := at(y); r.Status != Allowed || r.Ran != nil {
		t.Fatalf("it was rolled back: %+v", r)
	}
	ran["outcome"] = "committed"
	b.append("20261222T100003Z-aabbccddeeff", "intent", ran)
	b.append("20261222T100003Z-aabbccddeeff", "outcome", ran)
	b.poll()
	if r := at(y); r.Status != Used || r.Ran == nil || r.Ran.Outcome != "committed" || r.By != "petrova" {
		t.Fatalf("it ran: %+v", r)
	}
	decide(false, 409)

	// Агент не успел и спросил заново: решать — о новом, а не о двух.
	const p, q = "20261222T100005Z-aabbccddeeff", "20261222T100006Z-aabbccddeeff"
	ref = b.ask(p, "ivanov", map[string]any{"sql": "DELETE FROM c"}, 60)
	decide(true, 200)
	b.now = b.now.Add(16 * time.Minute)
	b.ask("20261222T100007Z-aabbccddeeff", "ivanov", map[string]any{"sql": "DELETE FROM d"}, 60)
	b.ask("20261222T100008Z-aabbccddeeff", "nightly", map[string]any{"sql": "DELETE FROM c"}, 60)
	if r := at(p); r.Status != Expired {
		t.Fatalf("nobody asked for the same again: %+v", r)
	}
	b.ask(q, "ivanov", map[string]any{"sql": "DELETE FROM c"}, 60)
	if r := at(p); r.Status != Again || !r.Until.IsZero() {
		t.Fatalf("asked again: %+v", r)
	}
	if d := b.open("t-petrova", ref); d.Status != Again {
		t.Fatalf("asked again, opened: %+v", d.Request)
	}
	decide(true, 409)
	if r := at(q); r.Status != Waiting {
		t.Fatalf("the new request: %+v", r)
	}
	// Не решено, а строк стало больше: старый запрос тоже уступает новому.
	b.now = b.now.Add(time.Second)
	b.ask("20261222T100009Z-aabbccddeeff", "ivanov", map[string]any{"sql": "DELETE FROM c"}, 61)
	if r := at(q); r.Status != Again {
		t.Fatalf("asked again for more rows: %+v", r)
	}

	const z = "20261222T100004Z-aabbccddeeff"
	ref = b.ask(z, "ivanov", map[string]any{"sql": "DELETE FROM b"}, 60)
	b.now = b.now.Add(24*time.Hour + time.Second)
	if r := at(z); r.Status != Late {
		t.Fatalf("a day later: %+v", r)
	}
	decide(true, 409)
}

// ⭐ Решённые запросы не вытесняют из списка тот, что ещё ждёт: их в нём не
// больше maxShown, ждущие — все.
func TestWaitingStaysInTheList(t *testing.T) {
	b := newBench(t)
	ref := b.ask(x, "ivanov", map[string]any{"sql": "DELETE FROM cart"}, 60)
	body := map[string]any{"agent": "ivanov", "sql": "DELETE FROM a", "outcome": "refused", "cause": "needs-approval"}
	raw, _ := json.Marshal(map[string]any{"tool": "execute", "sql": "DELETE FROM a"})
	sum, err := approval.Sum(raw)
	if err != nil {
		t.Fatal(err)
	}
	body["ask"] = map[string]any{"sum": sum, "rows": 60, "over": 50}
	for i := range maxShown + 5 {
		id := fmt.Sprintf("20261222T1100%02dZ-%012x", i%60, i)
		b.append(id, "outcome", body)
		ran := map[string]any{"agent": "ivanov", "sql": "DELETE FROM a", "outcome": "committed", "approved": map[string]any{"id": id, "by": "petrova"}}
		b.append(fmt.Sprintf("20261222T1200%02dZ-%012x", i%60, i), "outcome", ran)
	}
	b.poll()
	list := b.requests("t-petrova")
	waits := 0
	for _, r := range list {
		if r.Status == Waiting && r.Ref == ref {
			waits++
		}
	}
	if waits != 1 || len(list) != maxShown+1 {
		t.Errorf("%d requests in the list, %d of them the one that waits", len(list), waits)
	}
}

// Одну и ту же просьбу двумя решениями разом не разобрать: проходит одно.
func TestTwoPeopleAtOnce(t *testing.T) {
	b := newBench(t)
	ref := b.ask(x, "ivanov", map[string]any{"sql": "DELETE FROM cart"}, 60)
	sum := b.open("t-petrova", ref).Sum
	var wg sync.WaitGroup
	codes := make([]int, 8)
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = b.call([]string{"t-petrova", "t-director"}[i%2], "POST", "/api/requests/"+ref, map[string]any{"allow": true, "sum": sum}, nil)
		}()
	}
	wg.Wait()
	ok := 0
	for _, c := range codes {
		if c == 200 {
			ok++
		} else if c != 409 {
			t.Errorf("code %d", c)
		}
	}
	if ok != 1 {
		t.Errorf("%d of the same approvals were written", ok)
	}
}

// ⭐ Квитанция не цела или её текст не тот, что просит сервер, — решать нельзя.
func TestRequestThatCannotBeTrusted(t *testing.T) {
	b := newBench(t)
	// Текст намерения не тот, о котором запрос: отпечаток не сойдётся.
	body := map[string]any{"agent": "ivanov", "sql": "DELETE FROM cart", "outcome": "pending"}
	b.append(x, "intent", body)
	body["outcome"], body["cause"], body["ask"] = "refused", "needs-approval", map[string]any{"sum": strings.Repeat("0", 64), "rows": 60, "over": 50}
	b.append(x, "outcome", body)
	b.poll()
	// Запрос, дописанный в файл без ключа сервера.
	forged := gateway.Chain{Path: b.chain.Path, Head: b.chain.Path + ".forged", Key: newKey(t), Name: "esmcp"}
	raw := json.RawMessage(`{"action_id":"` + y + `","agent":"ivanov","tool":"execute","sql":"DROP","outcome":"refused","cause":"needs-approval","ask":{"sum":"1","rows":1,"over":0}}`)
	if _, err := forged.Append(gateway.Draft{Time: b.now, Action: y, Step: "outcome", Body: raw}); err != nil {
		t.Fatal(err)
	}
	b.poll()
	for _, id := range []string{x, y} {
		d := b.open("t-petrova", "0."+id)
		if d.Problem == "" || d.Sum != "" || len(d.Parts) != 0 {
			t.Errorf("%s is shown as good: %+v", id, d)
		}
		var out map[string]any
		if code := b.call("t-petrova", "POST", "/api/requests/0."+id, map[string]any{"allow": true, "sum": d.Sum}, &out); code != 409 {
			t.Errorf("%s: a decision on it: %d %v", id, code, out)
		}
	}
	if data, _ := os.ReadFile(b.own.Path); len(data) != 0 {
		t.Fatalf("a decision was written: %s", data)
	}
}

// Откат: человек видит, какое действие вернётся; повтор того же запроса — не
// ещё один запрос; обычные действия в список не идут.
func TestUndoAndRepeats(t *testing.T) {
	b := newBench(t)
	done := map[string]any{"agent": "ivanov", "sql": "UPDATE orders SET status = 'closed'", "outcome": "committed", "rows": 120}
	b.append(x, "outcome", done)
	ref := b.ask(y, "ivanov", map[string]any{"tool": "undo_apply", "undoes": x}, 120)
	same := map[string]any{"agent": "ivanov", "sql": "UPDATE orders SET status = 'closed'", "outcome": "refused", "cause": "needs-approval", "ask": map[string]any{"sum": "s", "rows": 1, "over": 0, "same": y}}
	b.append("20261222T100009Z-aabbccddeeff", "outcome", same)
	b.poll()
	if list := b.requests("t-petrova"); len(list) != 1 || list[0].ID != y || list[0].Tool != "undo_apply" || list[0].Undoes != x {
		t.Fatalf("the list: %+v", list)
	}
	d := b.open("t-petrova", ref)
	if len(d.Parts) != 0 || d.Sum == "" || d.Undone == nil || d.Undone.ID != x || d.Undone.Rows != 120 || d.Undone.What != "UPDATE orders SET status = 'closed'" {
		t.Fatalf("the undo: %+v", d)
	}
	if code := b.call("t-petrova", "GET", "/api/requests/0.20261222T100009Z-aabbccddeeff", nil, nil); code != 404 {
		t.Errorf("a repeated request opens: %d", code)
	}
	if code := b.call("t-petrova", "GET", "/api/requests/0."+x, nil, nil); code != 404 {
		t.Errorf("an ordinary action opens: %d", code)
	}
}

// Такое же изменение уже ушло, и чем оно кончилось, неизвестно: решая о
// повторе, человек видит, что это повтор. Откаченное, другое изменение и
// изменение другого агента повтором не делают.
func TestRepeatIsNamed(t *testing.T) {
	b := newBench(t)
	drop := map[string]any{"sql": "UPDATE stock SET n = n - 5"}
	id := func(n int) string { return fmt.Sprintf("20261222T1001%02dZ-aabbccddeeff", n) }
	run := func(n int, ask, outcome string) {
		body := map[string]any{"agent": "ivanov", "sql": "UPDATE stock SET n = n - 5", "outcome": "pending", "approved": map[string]any{"id": ask, "by": "petrova"}}
		b.append(id(n), "intent", body)
		body["outcome"] = outcome
		b.append(id(n), "outcome", body)
		b.now = b.now.Add(time.Second)
		b.poll()
	}
	first := b.ask(id(1), "ivanov", drop, 60)
	if d := b.open("t-petrova", first); d.Earlier != nil {
		t.Fatalf("the first request: %+v", d.Earlier)
	}
	b.decide("t-petrova", first, true, "")
	run(2, id(1), "failed")
	if d := b.open("t-petrova", b.ask(id(3), "ivanov", drop, 60)); d.Earlier != nil {
		t.Fatalf("what was rolled back is no repeat: %+v", d.Earlier)
	}
	b.decide("t-petrova", "0."+id(3), true, "")
	sent := b.now
	run(4, id(3), "unknown")
	d := b.open("t-petrova", b.ask(id(5), "ivanov", drop, 60))
	if e := d.Earlier; e == nil || e.ID != id(4) || e.Outcome != "unknown" || e.By != "petrova" || !e.Time.Equal(sent) || d.Status != Waiting {
		t.Fatalf("the repeat of a change nobody knows the end of: %s %+v", d.Status, e)
	}
	if d := b.open("t-petrova", b.ask(id(6), "ivanov", map[string]any{"sql": "UPDATE stock SET n = n - 6"}, 60)); d.Earlier != nil {
		t.Errorf("another change: %+v", d.Earlier)
	}
	if d := b.open("t-petrova", b.ask(id(7), "kim", drop, 60)); d.Earlier != nil {
		t.Errorf("another agent: %+v", d.Earlier)
	}
	// Сутки прошли — человек о прошлом разе уже не спрашивает.
	b.now = b.now.Add(approval.Wait + time.Minute)
	if d := b.open("t-petrova", b.ask(id(8), "ivanov", drop, 60)); d.Earlier != nil {
		t.Errorf("a day later: %+v", d.Earlier)
	}
	// И на сервере из копии: о спрошенном уже на нём всё известно.
	b.restart()
	b.now = b.now.Add(time.Second)
	fresh := map[string]any{"sql": "UPDATE stock SET n = n - 7"}
	b.ask(id(9), "ivanov", fresh, 60)
	if d := b.open("t-petrova", b.ask(id(10), "ivanov", fresh, 60)); d.Earlier != nil {
		t.Errorf("asked after the restore and not done: %+v", d.Earlier)
	}
}

// ⭐ Сервер подняли из копии (п. 149): запросы из неё решать не о чем — ни
// ждущий, ни разрешённый; о том же спросили снова — страница говорит, что
// прежний мог и выполниться. Решённое до копии и выполненное — как было, и
// решения службы, поднятой из копии, на месте.
func TestRequestsAfterARestore(t *testing.T) {
	b := newBench(t)
	id := func(n int) string { return fmt.Sprintf("20261222T1002%02dZ-aabbccddeeff", n) }
	sql := func(n int) map[string]any {
		return map[string]any{"sql": fmt.Sprintf("UPDATE stock SET n = n - %d", n)}
	}
	for n := 1; n <= 4; n++ {
		b.ask(id(n), "ivanov", sql(n), 60)
		b.now = b.now.Add(time.Second)
	}
	b.decide("t-petrova", "0."+id(2), true, "")
	b.decide("t-petrova", "0."+id(3), false, "нельзя")
	b.decide("t-petrova", "0."+id(4), true, "")
	ran := map[string]any{"agent": "ivanov", "sql": "UPDATE stock SET n = n - 4", "outcome": "committed", "approved": map[string]any{"id": id(4), "by": "petrova"}}
	b.append(id(10), "intent", ran)
	b.append(id(10), "outcome", ran)
	b.restart()
	want := map[string]string{id(1): Void, id(2): Void, id(3): Denied, id(4): Used}
	list := b.requests("t-petrova")
	for _, r := range list {
		if r.Status != want[r.ID] || !r.Until.IsZero() || r.ID == id(2) && r.By != "petrova" {
			t.Errorf("%s: %s by %s until %v, want %s", r.ID, r.Status, r.By, r.Until, want[r.ID])
		}
	}
	if len(list) != len(want) {
		t.Errorf("%d requests, want %d", len(list), len(want))
	}
	for _, n := range []int{1, 2} {
		if code, why := b.decide("t-petrova", "0."+id(n), true, ""); code != 409 || !strings.Contains(why, "restored from a copy") || !strings.Contains(why, "ask again") {
			t.Errorf("a decision on %s: %d %s", id(n), code, why)
		}
	}

	// Агент просит заново: решать — можно, а о прежнем запросе сказано.
	for n, earlier := range map[int]*Earlier{
		1: {ID: id(1), Outcome: "lost"}, 2: {ID: id(2), By: "petrova", Outcome: "lost"},
		3: nil, // запрещённое прежний сервер выполнить не мог
		4: {ID: id(10), By: "petrova", Outcome: "committed"}, 5: nil,
	} {
		d := b.open("t-petrova", b.ask(id(20+n), "ivanov", sql(n), 60))
		if d.Status != Waiting || (d.Earlier == nil) != (earlier == nil) {
			t.Errorf("%d: %s, earlier %+v, want %+v", n, d.Status, d.Earlier, earlier)
			continue
		}
		if e := d.Earlier; e != nil && (e.ID != earlier.ID || e.By != earlier.By || e.Outcome != earlier.Outcome || e.Time.IsZero()) {
			t.Errorf("%d: earlier %+v, want %+v", n, e, earlier)
		}
		if code, why := b.decide("t-petrova", "0."+id(20+n), true, ""); code != 200 {
			t.Errorf("%d: a decision on the new request: %d %s", n, code, why)
		}
	}
	for _, r := range b.requests("t-petrova") {
		if want[r.ID] == Void && r.Status != Void {
			t.Errorf("%s after the agent asked again: %s", r.ID, r.Status)
		}
	}
}

// restored — строка о подъёме из копии, как её отдаёт список запросов.
func (b *bench) restored(token string) *struct{ Copied, At time.Time } {
	b.t.Helper()
	var out struct {
		Restored *struct{ Copied, At time.Time }
	}
	if code := b.call(token, "GET", "/api/requests", nil, &out); code != 200 {
		b.t.Fatalf("the list for %s: %d", token, code)
	}
	return out.Restored
}

// Забытое при подъёме — без предела по времени: прежний сервер мог его выполнить,
// когда бы агент ни спросил снова (P-1114). Пока такое же не выполнили уже здесь:
// разрешивший это прочёл.
func TestForgottenAtARestoreHasNoTerm(t *testing.T) {
	sql := func(n int) map[string]any {
		return map[string]any{"sql": fmt.Sprintf("UPDATE stock SET n = n - %d", n)}
	}
	defer func(n int) { asksPage = n }(asksPage)
	asksPage = 3 // между ними — больше, чем читается за раз
	for _, later := range []time.Duration{20 * time.Hour, 25 * time.Hour, 72 * time.Hour, 60 * 24 * time.Hour} {
		b := newBench(t)
		id := func(n int) string { return fmt.Sprintf("20261222T1003%02dZ-aabbccddeeff", n) }
		b.ask(id(1), "ivanov", sql(1), 60)
		b.now = b.now.Add(time.Second)
		b.ask(id(2), "ivanov", sql(2), 60)
		b.decide("t-petrova", "0."+id(2), false, "нельзя")
		b.restart()
		b.now = b.now.Add(later)
		for n := range 7 {
			b.ask(id(30+n), "ivanov", sql(1000+n), 60)
		}
		first := b.open("t-petrova", b.ask(id(11), "ivanov", sql(1), 60))
		if e := first.Earlier; e == nil || e.ID != id(1) || e.Outcome != "lost" {
			t.Errorf("%s after the restore the repeat of a forgotten request says %+v", later, e)
		}
		if d := b.open("t-petrova", b.ask(id(12), "ivanov", sql(2), 60)); d.Earlier != nil {
			t.Errorf("%s: a denied request ran nowhere: %+v", later, d.Earlier)
		}
		// Запретили — и о следующем говорится то же. Выполнили после подъёма —
		// сутки говорится об этом, а дальше ни о чём: разрешивший это прочёл.
		b.decide("t-petrova", "0."+id(11), false, "сперва посмотрю")
		if d := b.open("t-petrova", b.ask(id(13), "ivanov", sql(1), 60)); d.Earlier == nil || d.Earlier.ID != id(1) {
			t.Errorf("%s: asked twice and not done: %+v", later, d.Earlier)
		}
		b.decide("t-petrova", "0."+id(13), true, "")
		done := map[string]any{"agent": "ivanov", "sql": "UPDATE stock SET n = n - 1", "outcome": "committed", "approved": map[string]any{"id": id(13), "by": "petrova"}}
		b.append(id(14), "intent", done)
		b.append(id(14), "outcome", done)
		b.now = b.now.Add(time.Second)
		if d := b.open("t-petrova", b.ask(id(15), "ivanov", sql(1), 60)); d.Earlier == nil || d.Earlier.ID != id(14) || d.Earlier.Outcome != "committed" {
			t.Errorf("%s: done after the restore: %+v", later, d.Earlier)
		}
		b.now = b.now.Add(25 * time.Hour)
		if d := b.open("t-petrova", b.ask(id(16), "ivanov", sql(1), 60)); d.Earlier != nil {
			t.Errorf("%s: a day after it was done here: %+v", later, d.Earlier)
		}
	}
}

// Такое же выполнили до копии, раньше забытого запроса или позже: о забытом
// говорится всё равно — то, что было до подъёма, о нём не отвечает.
func TestForgottenNextToWhatRanBefore(t *testing.T) {
	sql := map[string]any{"sql": "UPDATE stock SET n = n - 1"}
	for _, forgotten := range []int{1, 2} { // первым спросили его или то, что выполнено
		b := newBench(t)
		id := func(n int) string { return fmt.Sprintf("20261222T1005%02dZ-aabbccddeeff", n) }
		for n := 1; n <= 2; n++ {
			b.ask(id(n), "ivanov", sql, 60)
			if n != forgotten {
				b.decide("t-petrova", "0."+id(n), true, "")
				done := map[string]any{"agent": "ivanov", "sql": "UPDATE stock SET n = n - 1", "outcome": "committed", "approved": map[string]any{"id": id(n), "by": "petrova"}}
				b.append(id(9), "intent", done)
				b.append(id(9), "outcome", done)
			}
			b.now = b.now.Add(time.Minute)
		}
		b.restart()
		b.now = b.now.Add(48 * time.Hour)
		if d := b.open("t-petrova", b.ask(id(11), "ivanov", sql, 60)); d.Earlier == nil || d.Earlier.ID != id(forgotten) || d.Earlier.Outcome != "lost" {
			t.Errorf("forgotten was request %d: %+v", forgotten, d.Earlier)
		}
	}
}

// Сервер подняли из копии — на странице неделю стоит строка об этом: запросов
// между копией и поломкой она не знает.
func TestListSaysTheServerWasRestored(t *testing.T) {
	b := newBench(t)
	b.ask(x, "ivanov", map[string]any{"sql": "DELETE FROM cart"}, 60)
	if r := b.restored("t-petrova"); r != nil {
		t.Fatalf("nobody restored it: %+v", r)
	}
	b.now = b.now.Add(3 * time.Hour)
	copied, at := b.now.Add(-2*time.Hour).Truncate(time.Second), b.now
	b.restartFrom(copied)
	b.start()
	b.poll()
	for after, want := range map[time.Duration]bool{0: true, 7*24*time.Hour - time.Minute: true, 7*24*time.Hour + time.Minute: false} {
		b.now = at.Add(after)
		if r := b.restored("t-sidorova"); (r != nil) != want || want && (!r.Copied.Equal(copied) || !r.At.Equal(at)) {
			t.Errorf("%s after the restore: %+v", after, r)
		}
	}
}

// Кто что открывал, пишется; журнал не пишется — не показывается ничего. Не
// записалось решение — его нет.
func TestViewLogAndUnwrittenDecision(t *testing.T) {
	b := newBench(t)
	ref := b.ask(x, "ivanov", map[string]any{"sql": "DELETE FROM cart"}, 60)
	b.requests("t-petrova")
	d := b.open("t-petrova", ref)
	raw, _ := os.ReadFile(b.views)
	if !strings.Contains(string(raw), `"viewer":"petrova","what":"requests"`) || !strings.Contains(string(raw), `"viewer":"petrova","what":"request","req":"`+ref+`","user":"ivanov"`) {
		t.Errorf("the view log: %s", raw)
	}
	b.s.cfg.Chain.Path = t.TempDir() // каталог вместо файла
	if code := b.call("t-petrova", "POST", "/api/requests/"+ref, map[string]any{"allow": true, "sum": d.Sum}, nil); code != 503 {
		t.Errorf("a decision that could not be written: %d", code)
	}
	if r := b.requests("t-petrova")[0]; r.Status != Waiting {
		t.Errorf("status %s", r.Status)
	}
	b.s.cfg.Views.Close()
	if code := b.call("t-petrova", "GET", "/api/requests/"+ref, nil, nil); code != 503 {
		t.Errorf("a request without a view log: %d", code)
	}
}

// ⭐ Весь путь по-настоящему: esmcp (адаптер 1С) откатывает действие и просит
// одобрения, человек решает на странице, esmcp сверяет решение сам и пускает
// действие; себе то же самое не разрешить.
func TestApprovalEndToEnd(t *testing.T) {
	b := newBench(t)
	var sent []float64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := func(v any) { json.NewEncoder(w).Encode(v) }
		switch {
		case strings.HasSuffix(r.URL.Path, "/self"):
			answer(map[string]any{"service": "evidencestore-1c", "version": "1", "user": "esmcp", "log_levels": []string{"information"}})
		case strings.HasSuffix(r.URL.Path, "/action"):
			var req map[string]any
			json.NewDecoder(r.Body).Decode(&req)
			budget := req["budget"].(float64)
			sent = append(sent, budget)
			if budget < 3 {
				answer(map[string]any{"action_id": req["action_id"], "outcome": "refused", "rows": 3})
				return
			}
			answer(map[string]any{"action_id": req["action_id"], "outcome": "committed", "rows": 3})
		default:
			answer(map[string]any{"action_id": filepath.Base(r.URL.Path), "outcome": "fenced"})
		}
	}))
	defer srv.Close()
	page := approval.Source{Path: b.own.Path, Keys: gateway.OneKey(b.own.Key.Public().(ed25519.PublicKey)), Gateway: "esapprove"}
	agent := mcp1c.New(mcp1c.Config{Agent: "ivanov", URL: srv.URL, User: "esmcp", ReceiptsPath: b.chain.Path, HeadPath: b.chain.Head, Key: b.key, Gateway: "esmcp",
		Rules: func() mcpcore.Grant {
			return mcpcore.Grant{Version: "v", Rule: 1, Write: true, Limits: mcpcore.Limits{RowLimit: 100, WindowRows: 1000, Window: time.Hour, Approve: true, ApproveOver: 2}}
		},
		Approvals: &mcpcore.Approvals{Source: page, Stops: page.Stops(), URL: "https://approve.example.com/"}}, nil)
	execute := func(by string) string {
		t.Helper()
		args := `{"ops":[{"op":"mark","type":"Справочник.Товары","ref":"1","value":true}],"reason":"<лишний> & старый","approval":"` + by + `"}`
		out := agent.Core().HandleContext(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"execute","arguments":`+args+`}}`))
		return string(out)
	}
	first := execute("")
	m := regexp.MustCompile(`https://approve\.example\.com/#(\S+) `).FindStringSubmatch(first)
	if m == nil {
		t.Fatalf("no link to the request: %s", first)
	}
	b.now = time.Now()
	b.poll()
	list := b.requests("t-petrova")
	if len(list) != 1 || list[0].ID != m[1] || !list[0].More || list[0].Rows != 3 || list[0].Kind != "ops" {
		t.Fatalf("the list: %+v", list)
	}
	if code, _ := b.decide("t-ivanov", list[0].Ref, true, ""); code != 403 {
		t.Fatalf("the agent's own person: %d", code)
	}
	if out := execute(m[1]); !strings.Contains(out, "nobody has decided") {
		t.Fatalf("before the decision: %s", out)
	}
	if code, why := b.decide("t-petrova", list[0].Ref, true, ""); code != 200 {
		t.Fatalf("%d %s", code, why)
	}
	if out := execute(m[1]); !strings.Contains(out, `\"outcome\":\"committed\"`) {
		t.Fatalf("after the decision: %s", out)
	}
	if out := execute(m[1]); !strings.Contains(out, "is spent") {
		t.Fatalf("the second run: %s", out)
	}
	b.poll()
	if r := b.requests("t-petrova")[0]; r.Status != Used || r.Ran == nil || r.Ran.Outcome != "committed" {
		t.Fatalf("on the page: %+v", r)
	}
	// Остановка на той же странице доходит до того же сервера (п. 164).
	if code, why := b.press("t-petrova", true, "разбираемся"); code != 200 {
		t.Fatalf("%d %s", code, why)
	}
	if out := execute(""); !strings.Contains(out, `petrova has stopped all agents (`) || !strings.Contains(out, `разбираемся`) {
		t.Errorf("stopped: %s", out)
	}
	if fmt.Sprint(sent) != "[2 100]" {
		t.Errorf("1C got the budgets %v", sent)
	}
	b.press("t-petrova", false, "")
	if out := execute(""); !strings.Contains(out, "needs a person's approval") || len(sent) != 3 {
		t.Errorf("the agents go on: %s", out)
	}
}

// ⭐ То же с системой с HTTP API (п. 130): человек видит «было → станет» и
// решает раньше, чем в систему что-то ушло. Запись поправили после решения —
// одобрение не подходит, и на странице появляется новый запрос.
func TestApprovalOfARecordEndToEnd(t *testing.T) {
	b := newBench(t)
	var mu sync.Mutex
	stage, sent, robot := `"<Новая>"`, 0, false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodPatch {
			var f struct {
				Stage json.RawMessage `json:"stage"`
			}
			json.NewDecoder(r.Body).Decode(&f)
			if stage = string(f.Stage); robot {
				stage = `"Доставка"`
			}
			sent++
		}
		fmt.Fprintf(w, `{"id": 410, "stage": %s, "sum": 9007199254740993.10}`, stage)
	}))
	defer srv.Close()
	d, err := mcphttp.Parse([]byte(`{"name": "crm", "tools": {
	 "get_deal": {"kind": "read", "args": {"id": "integer"}, "request": {"method": "GET", "path": "deals/{id}"}, "show": ["stage", "sum"]},
	 "update_deal": {"kind": "update", "read": "get_deal", "args": {"id": "integer", "fields": {"stage": "string", "sum": "number"}},
	  "request": {"method": "PATCH", "path": "deals/{id}", "body": "{fields}"}, "ok": {"/id": "{id}"}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	agent := mcphttp.New(mcphttp.Config{Agent: "ivanov", Description: d, Address: mcphttp.Address{BaseURL: srv.URL}, ReceiptsPath: b.chain.Path, HeadPath: b.chain.Head, Key: b.key, Gateway: "esmcp",
		Rules: func() mcpcore.Grant {
			return mcpcore.Grant{Version: "v", Rule: 1, Write: true, Limits: mcpcore.Limits{RowLimit: 1, WindowRows: 50, Window: time.Hour, Approve: true}}
		},
		Approvals: &mcpcore.Approvals{Source: approval.Source{Path: b.own.Path, Keys: gateway.OneKey(b.own.Key.Public().(ed25519.PublicKey)), Gateway: "esapprove"}, URL: "https://approve.example.com/"}}, nil)
	update := func(by string) string {
		t.Helper()
		args := `{"id":410,"fields":{"stage":"Оплачено & \"закрыто\""},"reason":"клиент оплатил","approval":"` + by + `"}`
		return string(agent.Core().HandleContext(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"update_deal","arguments":`+args+`}}`)))
	}
	ask := func() string {
		t.Helper()
		first := update("")
		m := regexp.MustCompile(`https://approve\.example\.com/#(\S+) `).FindStringSubmatch(first)
		if m == nil {
			t.Fatalf("no link to the request: %s", first)
		}
		b.now = time.Now()
		b.poll()
		return m[1]
	}
	id := ask()
	list := b.requests("t-petrova")
	if len(list) != 1 || list[0].ID != id || list[0].Kind != "change" || list[0].Rows != 1 || list[0].What != `id 410: stage <Новая> → Оплачено & "закрыто"` {
		t.Fatalf("the list: %+v", list)
	}
	var shown Detail
	if code := b.call("t-petrova", "GET", "/api/requests/"+list[0].Ref, nil, &shown); code != 200 || shown.Problem != "" || shown.Change == nil || shown.Change.System != "crm" || shown.Change.Record != "id 410" ||
		len(shown.Change.Fields) != 1 || *shown.Change.Fields[0].Before != "<Новая>" || *shown.Change.Fields[0].After != `Оплачено & "закрыто"` || len(shown.Parts) != 0 {
		t.Fatalf("the request: %d %+v %+v", code, shown.Request, shown.Change)
	}
	if code, why := b.decide("t-petrova", list[0].Ref, true, ""); code != 200 {
		t.Fatalf("%d %s", code, why)
	}
	// Пока человек думал, запись поправили: одобрено другое «было».
	mu.Lock()
	stage = `"Переговоры"`
	mu.Unlock()
	if out := update(id); !strings.Contains(out, "the record has changed since the person saw it") || sent != 0 {
		t.Fatalf("the record has changed: %s; sent %d", out, sent)
	}
	again := ask()
	if again == id {
		t.Fatal("the change of another record is the same request")
	}
	b.poll()
	for _, r := range b.requests("t-petrova") {
		if r.ID == again {
			if code, why := b.decide("t-petrova", r.Ref, true, ""); code != 200 {
				t.Fatalf("%d %s", code, why)
			}
		}
	}
	if out := update(again); !strings.Contains(out, `\"outcome\":\"committed\"`) || sent != 1 {
		t.Fatalf("after the decision: %s; sent %d", out, sent)
	}
	b.poll()
	for _, r := range b.requests("t-petrova") {
		if r.ID == again && (r.Status != Used || r.Ran == nil || r.Ran.Outcome != "committed" || r.Ran.Seen != "new") {
			t.Fatalf("on the page: %+v", r)
		}
	}
	// Разрешённое сделано, а робот системы тут же двинул запись дальше: страница
	// знает, что стоит в ней не то, что разрешили.
	mu.Lock()
	stage, robot = `"Новая"`, true
	mu.Unlock()
	id = ask()
	for _, r := range b.requests("t-petrova") {
		if r.ID == id {
			b.decide("t-petrova", r.Ref, true, "")
		}
	}
	if out := update(id); !strings.Contains(out, `\"now\":{\"stage\":\"Доставка\"}`) {
		t.Fatalf("the record is moved on: %s", out)
	}
	b.poll()
	for _, r := range b.requests("t-petrova") {
		if r.ID == id && (r.Status != Used || r.Ran.Outcome != "committed" || r.Ran.Seen != "other") {
			t.Fatalf("on the page: %+v", r.Ran)
		}
	}
}

// ⭐ Изменение, посланное из чата (п. 156): сотрудник просит словами, а токен у
// чата один на всех. Запрос — его, а не чата: сам он себе не разрешит, видит
// запрос его отдел, а вызов чата ждёт решения и сам идёт дальше.
func TestApprovalFromTheChatEndToEnd(t *testing.T) {
	b := newBench(t)
	var mu sync.Mutex
	stage := `"NEW"`
	crm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodPatch {
			var f struct {
				Stage json.RawMessage `json:"stage"`
			}
			json.NewDecoder(r.Body).Decode(&f)
			stage = string(f.Stage)
		}
		fmt.Fprintf(w, `{"id": 410, "stage": %s}`, stage)
	}))
	defer crm.Close()
	d, err := mcphttp.Parse([]byte(`{"name": "crm", "tools": {
	 "get_deal": {"kind": "read", "args": {"id": "integer"}, "request": {"method": "GET", "path": "deals/{id}"}, "show": ["stage"]},
	 "update_deal": {"kind": "update", "read": "get_deal", "args": {"id": "integer", "fields": {"stage": "string"}},
	  "request": {"method": "PATCH", "path": "deals/{id}", "body": "{fields}"}, "ok": {"/id": "{id}"}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "users.json")
	if err := os.WriteFile(path, []byte(`{"users": [
  {"name": "ivanov", "token_sha256": "`+hash("t-ivanov")+`", "access": ["crm"], "email": "ivanov@office.example", "department": "Разработка"},
  {"name": "webui", "token_sha256": "`+hash("t-webui")+`", "access": ["crm"], "vouches": "X-OpenWebUI-User-Email", "from": ["127.0.0.1", "::1"]}
]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	office, err := users.Load(path, users.Options{Service: "crm"})
	if err != nil {
		t.Fatal(err)
	}
	door := mcpcore.NewHTTP(mcpcore.HTTPConfig{Users: office, Core: func(agent string) *mcpcore.Core {
		return mcphttp.New(mcphttp.Config{Agent: agent, Description: d, Address: mcphttp.Address{BaseURL: crm.URL}, ReceiptsPath: b.chain.Path, HeadPath: b.chain.Head, Key: b.key, Gateway: "esmcp",
			Rules: func() mcpcore.Grant {
				return mcpcore.Grant{Version: "v", Rule: 1, Write: true, Limits: mcpcore.Limits{RowLimit: 1, WindowRows: 50, Window: time.Hour, Approve: true}}
			},
			Approvals: &mcpcore.Approvals{Source: approval.Source{Path: b.own.Path, Keys: gateway.OneKey(b.own.Key.Public().(ed25519.PublicKey)), Gateway: "esapprove"},
				URL: "https://approve.example.com/", Wait: time.Minute}}, nil).Core()
	}})
	srv := httptest.NewServer(door)
	defer srv.Close()
	defer door.Drain()
	update := func(by string) string {
		req, _ := http.NewRequest("POST", srv.URL+mcpcore.MCPPath, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"update_deal",`+
			`"arguments":{"id":410,"fields":{"stage":"WON"},"reason":"клиент оплатил","approval":"`+by+`"}}}`))
		for k, v := range map[string]string{"Authorization": "Bearer t-webui", "X-OpenWebUI-User-Email": "Ivanov@office.example", "Accept": "application/json, text/event-stream", "X-ES-Wait": "3600"} {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return err.Error()
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return string(out)
	}
	first := update("")
	m := regexp.MustCompile(`https://approve\.example\.com/#(\S+) `).FindStringSubmatch(first)
	if m == nil {
		t.Fatalf("no link to the request: %s", first)
	}
	b.now = time.Now()
	b.poll()
	list := b.requests("t-petrova")
	if len(list) != 1 || list[0].ID != m[1] || list[0].Agent != "ivanov" || list[0].Via != "webui" || list[0].Department != "Разработка" || list[0].Mine {
		t.Fatalf("the list of their department: %+v", list)
	}
	if other := b.requests("t-sidorova"); len(other) != 0 {
		t.Errorf("another department sees %+v", other)
	}
	done := make(chan string, 1)
	go func() { done <- update(m[1]) }()
	// Тот, кто просил в чате, на странице одобрений — тот же человек.
	if mine := b.requests("t-ivanov"); len(mine) != 1 || !mine[0].Mine {
		t.Fatalf("the list of whoever asked: %+v", mine)
	}
	if code, why := b.decide("t-ivanov", list[0].Ref, true, ""); code != 403 || !strings.Contains(why, "another person") {
		t.Fatalf("whoever asked decides: %d %s", code, why)
	}
	select {
	case out := <-done:
		t.Fatalf("the call did not wait: %s", out)
	case <-time.After(300 * time.Millisecond):
	}
	if code, why := b.decide("t-petrova", list[0].Ref, true, ""); code != 200 {
		t.Fatalf("%d %s", code, why)
	}
	select {
	case out := <-done:
		if !strings.Contains(out, `\"outcome\":\"committed\"`) {
			t.Fatalf("after the decision: %s", out)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the call goes on waiting after the decision")
	}
	b.poll()
	if r := b.requests("t-petrova")[0]; r.Status != Used || r.Ran == nil || r.Ran.Agent != "ivanov" || r.Ran.Outcome != "committed" {
		t.Fatalf("on the page: %+v", r)
	}
}

// Страница отдаётся без токена и ничего чужого не грузит.
func TestPage(t *testing.T) {
	b := newBench(t)
	for _, path := range []string{"/", "/app.js", "/app.css", "/favicon.svg"} {
		w := httptest.NewRecorder()
		b.s.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'self'; frame-ancestors 'none'") {
			t.Errorf("%s: %d %v", path, w.Code, w.Header())
		}
		if regexp.MustCompile(`(src|href)="(https?:)?//`).MatchString(w.Body.String()) {
			t.Errorf("%s loads something from elsewhere", path)
		}
	}
	var me map[string]any
	if code := b.call("t-petrova", "GET", "/api/me", nil, &me); code != 200 || me["name"] != "petrova" || me["valid_minutes"] != 15.0 || me["wait_hours"] != 24.0 {
		t.Errorf("me: %d %v", code, me)
	}
}
