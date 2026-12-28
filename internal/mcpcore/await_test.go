package mcpcore

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// waitAdapter — система агента, чьё действие execute меняет rows строк: как
// адаптеры баз, оно сверяет одобрение и спрашивает человека.
type waitAdapter struct {
	benchAdapter
	core *Core
}

type waitArgs struct {
	SQL      string `json:"sql"`
	Rows     int    `json:"rows"`
	Approval string `json:"approval"`
}

func (a *waitAdapter) Refusal(_ string, args json.RawMessage) Body {
	var x waitArgs
	json.Unmarshal(args, &x)
	if x.SQL == "PANIC" {
		panic("the adapter fell")
	}
	return &sqlBody{SQL: x.SQL}
}

func (a *waitAdapter) Call(ctx context.Context, name string, args json.RawMessage) (string, error) {
	var x waitArgs
	json.Unmarshal(args, &x)
	if name != "execute" {
		return "read " + x.SQL, nil
	}
	b, body := a.b, &sqlBody{SQL: x.SQL}
	err := a.core.Act(ctx, name, body, func(st *Step) error {
		if err := st.UseApproval(x.Approval); err != nil {
			return err
		}
		if st.Over(x.Rows) {
			return st.Ask(x.Rows, false)
		}
		if err := st.Intent(); err != nil {
			return err
		}
		b.mu.Lock()
		b.ran++
		if b.whoRan == nil {
			b.whoRan = map[string]int{}
		}
		b.whoRan[a.agent+": "+x.SQL]++
		b.mu.Unlock()
		st.Changed(x.Rows)
		st.Committed()
		return nil
	})
	if body.Ask != nil {
		b.mu.Lock()
		b.asked[body.ActionID] = body.Action
		b.mu.Unlock()
	}
	if err != nil {
		return "", err
	}
	return "done " + x.SQL, nil
}

// waiting — ядро агента dev, чьи вызовы ждут решения не дольше wait; знак
// клиенту — сразу и потом раз в beat.
func (b *bench) waiting(wait, beat time.Duration) *Core { return b.waitingOf("dev", wait, beat) }

// waitingOf — то же ядро у агента agent.
func (b *bench) waitingOf(agent string, wait, beat time.Duration) *Core {
	a := &waitAdapter{benchAdapter: benchAdapter{b: b, agent: agent}}
	a.core = New(Config{Now: func() time.Time { return b.now }, Rules: func() Grant {
		return Grant{Version: "v1", Rule: 1, Write: !b.readOnly, Undo: true, Limits: b.lim, Owner: b.owner}
	}, Approvals: &Approvals{Source: b.desk.Source(), URL: deskURL, Wait: wait, poll: 5 * time.Millisecond, beat: beat}}, a)
	return a.core
}

func (b *bench) went() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.ran
}

// door — дверь сетевого режима этого агента: сервер, у которого клиент —
// настоящий.
type door struct {
	b    *bench
	h    *HTTP
	url  string
	list string        // файл сотрудников
	now  chan struct{} // часы списка сотрудников: закрыт — прошла минута
}

const devToken = "estk_dev"

// openDoor — дверь, чьи вызовы ждут не дольше wait. Знак клиенту — один,
// сразу: следующий через час.
func openDoor(t *testing.T, wait time.Duration) *door { return openDoorTelling(t, wait, time.Hour) }

func openDoorTelling(t *testing.T, wait, beat time.Duration) *door {
	t.Helper()
	b := newBench(t)
	d := &door{b: b, list: filepath.Join(t.TempDir(), "users.json"), now: make(chan struct{})}
	d.people(t, "pg-shop")
	start := time.Now()
	list, err := users.Load(d.list, users.Options{Service: "pg-shop", Now: func() time.Time {
		select {
		case <-d.now:
			return start.Add(time.Minute)
		default:
			return start
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	d.h = NewHTTP(HTTPConfig{Users: list, Core: func(string) *Core { return b.waiting(wait, beat) }})
	s := httptest.NewServer(d.h)
	t.Cleanup(func() {
		d.h.Drain()
		soon(t, "the server is stopped", s.Close)
	})
	d.url = s.URL + MCPPath
	return d
}

// people пишет список: dev с доступом к службе access.
func (d *door) people(t *testing.T, access string) {
	t.Helper()
	sum := sha256.Sum256([]byte(devToken))
	body := `{"users": [{"name": "dev", "token_sha256": "` + hex.EncodeToString(sum[:]) + `", "access": ["` + access + `"]}]}`
	if err := os.WriteFile(d.list, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// answer — ответ сервера: обычный или потоком.
type answer struct {
	res    *http.Response
	events chan map[string]any // сообщения потока или один ответ; закрыт — ответ кончился
}

const (
	legacyPatient = "User-Agent: claude-code/2.1.355 (cli)"
	streams       = "Accept: application/json, text/event-stream"
)

// client — клиент, который не ждёт начала ответа вечно: сервер, что молчит, —
// отказ теста, а не тест, что висит.
var client = &http.Client{Transport: &http.Transport{ResponseHeaderTimeout: 20 * time.Second}}

// call шлёт вызов execute; id — id запроса. Заголовки hdr — «Имя: значение».
func (d *door) call(ctx context.Context, t *testing.T, id int, args string, hdr ...string) *answer {
	t.Helper()
	return d.post(ctx, t, fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"execute","arguments":%s,"_meta":{"progressToken":%d}}}`, id, args, 100+id), hdr...)
}

func (d *door) post(ctx context.Context, t *testing.T, body string, hdr ...string) *answer {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+devToken)
	for _, h := range hdr {
		k, v, _ := strings.Cut(h, ": ")
		req.Header.Set(k, v)
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	a := &answer{res: res, events: make(chan map[string]any, 100)}
	go func() {
		defer close(a.events)
		defer res.Body.Close()
		if !strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
			var m map[string]any
			if json.NewDecoder(res.Body).Decode(&m) == nil {
				a.events <- m
			}
			return
		}
		for lines := bufio.NewScanner(res.Body); lines.Scan(); {
			if data, ok := strings.CutPrefix(lines.Text(), "data: "); ok {
				var m map[string]any
				if err := json.Unmarshal([]byte(data), &m); err != nil {
					m = map[string]any{"broken": data}
				}
				a.events <- m
			}
		}
	}()
	return a
}

// next — следующее сообщение ответа; nil — ответ кончился.
func (a *answer) next(t *testing.T) map[string]any {
	t.Helper()
	select {
	case m := <-a.events:
		return m
	case <-time.After(20 * time.Second):
		t.Fatal("nothing comes from the server")
		return nil
	}
}

// last — сам ответ на вызов: текст инструмента (или ошибки JSON-RPC) после
// всех уведомлений; сколько их было — beats.
func (a *answer) last(t *testing.T) (text string, beats int) {
	t.Helper()
	for {
		m := a.next(t)
		if m == nil {
			t.Fatalf("the answer ended after %d notifications", beats)
		}
		if m["method"] == nil {
			return textOf(m), beats
		}
		beats++
	}
}

func textOf(m map[string]any) string {
	if e, ok := m["error"].(map[string]any); ok {
		return fmt.Sprint("error ", e["code"], ": ", e["message"])
	}
	r, _ := m["result"].(map[string]any)
	list, _ := r["content"].([]any)
	if len(list) == 0 {
		return fmt.Sprint(m)
	}
	return fmt.Sprint(list[0].(map[string]any)["text"])
}

// asks — вызов без номера: остановлен до решения, и его номер.
func (d *door) asks(t *testing.T, id int, sql string) string {
	t.Helper()
	text, _ := d.call(t.Context(), t, id, `{"sql":"`+sql+`","rows":120}`, streams).last(t)
	_, rest, ok := strings.Cut(text, deskURL+"#")
	if !ok {
		t.Fatalf("no request in the answer: %s", text)
	}
	return rest[:len("20261222T100000Z-aabbccddeeff")]
}

func (b *bench) decideWaiting(id, by string, allow bool, change func(*approval.Decision)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.decide(id, by, allow, change)
}

// soon — f кончается сразу: ожидание, которое ничто не кончит, — отказ теста, а
// не тест, что висит.
func soon(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatalf("%s: goes on waiting", what)
	}
}

func with(sql, id string) string { return `{"sql":"` + sql + `","rows":120,"approval":"` + id + `"}` }

// ⭐ П. 128: вызов с номером ждёт решения человека, а решено — сам делает
// изменение и отдаёт результат. Пока он ждёт, клиенту идут уведомления о ходе,
// а прочие вызовы агента не стоят.
func TestAwaitTheDecision(t *testing.T) {
	d := openDoorTelling(t, time.Minute, 20*time.Millisecond)
	text, _ := d.call(t.Context(), t, 1, `{"sql":"DELETE FROM a","rows":120}`, streams).last(t)
	for _, w := range []string{"would change 120 rows", "waits for a decision at " + deskURL + "#", ` and at once call execute again with exactly the same arguments and "approval": "`, ": that call waits for the decision", "Do not split"} {
		if !strings.Contains(text, w) {
			t.Errorf("no %q in the answer: %s", w, text)
		}
	}
	x := d.asks(t, 2, "DELETE FROM b")
	a := d.call(t.Context(), t, 3, with("DELETE FROM b", x), streams, legacyPatient)
	if h := a.res.Header; a.res.StatusCode != 200 || h.Get("Content-Type") != "text/event-stream" || h.Get("X-Accel-Buffering") != "no" || h.Get("Cache-Control") != "no-store" {
		t.Fatalf("the stream: %d %v", a.res.StatusCode, h)
	}
	was := 0.0
	for range 3 {
		m := a.next(t)
		p, _ := m["params"].(map[string]any)
		n, _ := p["progress"].(float64)
		if m["method"] != "notifications/progress" || p["progressToken"] != 103.0 || n <= was || p["message"] != "waiting for a person's decision on action "+x+" at "+deskURL+"#"+x {
			t.Fatalf("a notification: %v after %v", m, was)
		}
		was = n
	}
	// Тем временем агент читает и спрашивает о другом.
	if text, _ := d.post(t.Context(), t, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"query","arguments":{"sql":"SELECT 1"}}}`, streams).last(t); text != "read SELECT 1" {
		t.Errorf("another call meanwhile: %s", text)
	}
	if text, _ := d.call(t.Context(), t, 5, `{"sql":"DELETE FROM b","rows":120}`, streams).last(t); !strings.Contains(text, "already waits for a decision") || !strings.Contains(text, "To wait for that decision, call execute again") {
		t.Errorf("the same change again: %s", text)
	}
	// Решение о том же номере, но не об этом запросе, — не решение.
	d.b.decideWaiting(x, "petrova", true, func(q *approval.Decision) { q.Server = "esmcp-crm" })
	for range 4 {
		if m := a.next(t); m["method"] != "notifications/progress" {
			t.Fatalf("a decision for another server ended the wait: %v", m)
		}
	}
	if n := d.b.went(); n != 0 {
		t.Fatalf("%d actions before the decision", n)
	}
	d.b.decideWaiting(x, "petrova", true, nil)
	if text, _ := a.last(t); text != "done DELETE FROM b" {
		t.Fatalf("after the decision: %s", text)
	}
	if m := a.next(t); m != nil {
		t.Errorf("after the answer: %v", m)
	}
	rs := d.b.envelopes()
	if in, out := rs[len(rs)-2], rs[len(rs)-1]; in.Approval == nil || out.Step != "outcome" || !strings.Contains(string(out.Body), `"approved":{"id":"`+x+`","by":"petrova"}`) {
		t.Errorf("the receipts of the action: %+v %s", in.Approval, out.Body)
	}
	if text, _ := d.call(t.Context(), t, 6, with("DELETE FROM b", x), streams, legacyPatient).last(t); !strings.Contains(text, "is spent") || d.b.went() != 1 {
		t.Errorf("the second run: %s, %d actions", text, d.b.went())
	}
}

// Запрет и негодное разрешение — тоже решение: ожидание кончается ответом, и
// изменения нет.
func TestAwaitEndsWithTheDenial(t *testing.T) {
	d := openDoor(t, time.Minute)
	x, y := d.asks(t, 1, "DELETE FROM a"), d.asks(t, 2, "DELETE FROM b")
	a := d.call(t.Context(), t, 3, with("DELETE FROM a", x), streams, legacyPatient)
	b := d.call(t.Context(), t, 4, with("DELETE FROM b", y), streams, legacyPatient)
	d.b.decideWaiting(x, "petrova", false, func(q *approval.Decision) { q.Comment = "сначала копия" })
	d.b.decideWaiting(y, "ivanov", true, nil)
	if text, _ := a.last(t); !strings.Contains(text, "petrova denied action "+x+": сначала копия") {
		t.Errorf("the denial: %s", text)
	}
	if text, _ := b.last(t); !strings.Contains(text, "another person must decide") {
		t.Errorf("the approval of the agent's own person: %s", text)
	}
	if n := d.b.went(); n != 0 {
		t.Errorf("%d actions", n)
	}
}

// Никто не решил, сколько вызов мог ждать, — ответ об этом, запрос остаётся, и
// позвать можно снова.
func TestAwaitRunsOut(t *testing.T) {
	d := openDoor(t, 60*time.Millisecond)
	x := d.asks(t, 1, "DELETE FROM a")
	text, _ := d.call(t.Context(), t, 2, with("DELETE FROM a", x), streams, legacyPatient).last(t)
	for _, w := range []string{"nobody has decided on action " + x + " in 1 s yet", "goes on waiting for a decision at " + deskURL + "#" + x + " and stop", "ask you to wait on, call execute again in the same way"} {
		if !strings.Contains(text, w) {
			t.Errorf("no %q in the answer: %s", w, text)
		}
	}
	d.b.decideWaiting(x, "petrova", true, nil)
	if text, beats := d.call(t.Context(), t, 3, with("DELETE FROM a", x), streams, legacyPatient).last(t); text != "done DELETE FROM a" || beats != 0 {
		t.Errorf("a decision that is there already: %s after %d notifications", text, beats)
	}
}

// Ждать нечего — ответ сразу и без потока: номер чужой, изменение другое,
// решение уже есть, одобрений правило не требует, сервер ждать не велит.
func TestAwaitOnlyWhatIsUndecided(t *testing.T) {
	d := openDoor(t, time.Minute)
	x := d.asks(t, 1, "DELETE FROM a")
	at := func(name, args, want string) {
		t.Helper()
		a := d.call(t.Context(), t, 9, args, streams, legacyPatient)
		if text, _ := a.last(t); !strings.Contains(text, want) || a.res.Header.Get("Content-Type") != "application/json" {
			t.Errorf("%s: %s (%s)", name, text, a.res.Header.Get("Content-Type"))
		}
	}
	at("another change", with("DELETE FROM b", x), "asked for another change")
	at("an unknown number", with("DELETE FROM a", "20261222T100000Z-aabbccddeeff"), "no change of this agent waits")
	at("not a number", with("DELETE FROM a", "yes"), "not the number of an action")
	b := newBench(t)
	c := b.waiting(time.Minute, time.Hour)
	line := func(tool, args string) []byte {
		return []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + args + `}}`)
	}
	c.Handle(line("execute", `{"sql":"DELETE FROM a","rows":120}`))
	var id string
	for id = range b.asked {
	}
	good := line("execute", with("DELETE FROM a", id))
	if c.hold(good) == nil {
		t.Fatal("an undecided change does not wait")
	}
	for name, bad := range map[string][]byte{
		"a read":         line("query", with("DELETE FROM a", id)),
		"a notification": []byte(strings.Replace(string(good), `"id":1,`, "", 1)),
		"another method": []byte(strings.Replace(string(good), "tools/call", "tools/list", 1)),
		"no arguments":   []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"execute"}}`),
		"a panic":        line("execute", with("PANIC", id)),
	} {
		if c.hold(bad) != nil {
			t.Errorf("%s waits", name)
		}
	}
	b.lim.Approve = false
	if c.hold(good) != nil {
		t.Error("the rule does not ask for approvals, and the call waits")
	}
	b.lim.Approve, b.readOnly = true, true
	if c.hold(good) != nil {
		t.Error("the rule lets the agent only read, and the call waits")
	}
	b.readOnly = false
	c.cfg.Approvals.Wait = 0
	if c.hold(good) != nil {
		t.Error("the server does not let calls wait, and the call waits")
	}
	c.cfg.Approvals.Wait = time.Minute
	path := c.cfg.Approvals.Source.Path
	c.cfg.Approvals.Source.Path = t.TempDir()
	if c.hold(good) != nil {
		t.Error("the decisions cannot be read, and the call waits for one")
	}
	c.cfg.Approvals.Source.Path = path
	// Потраченное не ждёт и тогда, когда файла решений уже нет.
	b.decide(id, "petrova", true, nil)
	if out := string(c.Handle(good)); !strings.Contains(out, "done DELETE FROM a") {
		t.Fatal(out)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if c.hold(good) != nil {
		t.Error("the approval is spent, and the call waits")
	}
}

// ⭐ Клиент ушёл или отменил вызов — ожидание кончено: человек разрешит, а
// изменения не будет, о нём никто бы не узнал. Запрос остаётся, и позвать с
// его номером можно снова.
func TestAwaitWithoutTheClient(t *testing.T) {
	for _, how := range []string{"the connection is closed", "notifications/cancelled"} {
		t.Run(how, func(t *testing.T) {
			d := openDoor(t, time.Minute)
			x := d.asks(t, 1, "DELETE FROM a")
			ctx, leave := context.WithCancel(t.Context())
			defer leave()
			a := d.call(ctx, t, 2, with("DELETE FROM a", x), streams, legacyPatient)
			a.next(t)
			if how == "notifications/cancelled" {
				res := d.post(t.Context(), t, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2,"reason":"Esc"}}`).res
				if res.StatusCode != http.StatusAccepted {
					t.Fatal(res.Status)
				}
				for m := a.next(t); m != nil; m = a.next(t) {
					if m["method"] == nil {
						t.Fatalf("an answer to a cancelled call: %v", m)
					}
				}
			} else {
				leave()
			}
			s := d.h.session("dev")
			for deadline := time.Now().Add(10 * time.Second); s.waiting.Load() != 0; time.Sleep(time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("the call still waits")
				}
			}
			d.b.decideWaiting(x, "petrova", true, nil)
			time.Sleep(50 * time.Millisecond)
			if n := d.b.went(); n != 0 {
				t.Fatalf("%d actions nobody waits for", n)
			}
			if text, _ := d.call(t.Context(), t, 3, with("DELETE FROM a", x), streams, legacyPatient).last(t); text != "done DELETE FROM a" {
				t.Errorf("the call again: %s", text)
			}
		})
	}
}

// ⭐ Пока вызов ждал, человека убрали из списка: разрешение ему уже ни к чему.
func TestAwaitChecksTheAccessAgain(t *testing.T) {
	d := openDoor(t, time.Minute)
	x := d.asks(t, 1, "DELETE FROM a")
	a := d.call(t.Context(), t, 2, with("DELETE FROM a", x), streams, legacyPatient)
	a.next(t)
	d.people(t, "another")
	close(d.now)
	d.b.decideWaiting(x, "petrova", true, nil)
	if text, _ := a.last(t); !strings.Contains(text, "error -32600: unauthorized: the access of this token ended while the call waited") {
		t.Errorf("the answer: %s", text)
	}
	if n := d.b.went(); n != 0 {
		t.Errorf("%d actions of someone without access", n)
	}
}

// Сервер останавливается: ожидания кончаются сразу, агент знает, что делать.
func TestAwaitEndsWithTheServer(t *testing.T) {
	d := openDoor(t, time.Minute)
	x := d.asks(t, 1, "DELETE FROM a")
	a := d.call(t.Context(), t, 2, with("DELETE FROM a", x), streams, legacyPatient)
	a.next(t)
	d.h.Drain()
	if text, _ := a.last(t); !strings.Contains(text, "error -32603: the server is stopping, and nobody has decided yet: call again in the same way") {
		t.Errorf("the answer: %s", text)
	}
}

// Ждущие не занимают всех мест агента: сверх maxHeld ответ — сразу.
func TestAwaitLeavesRoomForOtherCalls(t *testing.T) {
	d := openDoor(t, time.Minute)
	x := d.asks(t, 1, "DELETE FROM a")
	for i := range maxHeld {
		d.call(t.Context(), t, 10+i, with("DELETE FROM a", x), streams, legacyPatient).next(t)
	}
	if text, beats := d.call(t.Context(), t, 50, with("DELETE FROM a", x), streams, legacyPatient).last(t); beats != 0 || !strings.Contains(text, "nobody has decided on action "+x+" yet") {
		t.Errorf("one more: %s after %d notifications", text, beats)
	}
	if text, _ := d.post(t.Context(), t, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"query","arguments":{"sql":"SELECT 1"}}}`, streams).last(t); text != "read SELECT 1" {
		t.Errorf("a read: %s", text)
	}
}

// ⭐ Несколько вызовов ждут об одном (два сеанса агента): по одному разрешению
// идёт один.
func TestAwaitOfTwoSessions(t *testing.T) {
	d := openDoor(t, time.Minute)
	x := d.asks(t, 1, "DELETE FROM a")
	var all []*answer
	for i := range 4 {
		a := d.call(t.Context(), t, 10+i, with("DELETE FROM a", x), streams, legacyPatient)
		a.next(t)
		all = append(all, a)
	}
	d.b.decideWaiting(x, "petrova", true, nil)
	done := 0
	for _, a := range all {
		switch text, _ := a.last(t); {
		case text == "done DELETE FROM a":
			done++
		case !strings.Contains(text, "is spent"):
			t.Errorf("%s", text)
		}
	}
	if done != 1 || d.b.went() != 1 {
		t.Errorf("%d calls went, %d actions", done, d.b.went())
	}
}

// Сколько ждать: клиент сказал сам; Claude Code — сколько велит сервер, пока
// ему идут уведомления; прочие бросают вызов через минуту — меньше неё.
func TestAwaitAsLongAsTheClientDoes(t *testing.T) {
	b := newBench(t)
	c := b.waiting(time.Hour, time.Hour)
	c.Handle([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"execute","arguments":{"sql":"DELETE FROM a","rows":120}}}`))
	var id string
	for id = range b.asked {
	}
	const token = `"progressToken":7`
	modern := `"io.modelcontextprotocol/clientInfo":{"name":"claude-code","version":"2.1.355"}`
	for _, x := range []struct {
		name, meta string
		hdr        []string
		want       time.Duration
	}{
		{"Claude Code", token, []string{streams, legacyPatient}, time.Hour},
		{"Claude Code, the new revision", token + "," + modern, []string{streams}, time.Hour},
		{"Claude Code that asks for no progress", "", []string{streams, legacyPatient}, shortWait},
		{"Claude Code that takes no streams", token, []string{legacyPatient}, shortWait},
		{"another client", token, []string{streams, "User-Agent: codex/0.175.0"}, shortWait},
		{"a client that says", token, []string{streams, "User-Agent: codex/0.175.0", WaitHeader + ": 600"}, 10 * time.Minute},
		{"a client that says more than the server waits", "", []string{WaitHeader + ": 86400"}, time.Hour},
		{"a client that says nonsense", token, []string{streams, WaitHeader + ": long"}, shortWait},
		{"a client that says a negative number", token, []string{streams, WaitHeader + ": -5"}, shortWait},
	} {
		q := c.hold([]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"execute","arguments":` + with("DELETE FROM a", id) + `,"_meta":{` + x.meta + `}}}`))
		if q == nil {
			t.Fatalf("%s: does not wait", x.name)
		}
		r := httptest.NewRequest(http.MethodPost, MCPPath, nil)
		for _, h := range x.hdr {
			k, v, _ := strings.Cut(h, ": ")
			r.Header.Set(k, v)
		}
		ctx, cancel := context.WithCancelCause(t.Context())
		cancel(errClientGone)
		h, s := NewHTTP(HTTPConfig{}), &agentSession{}
		s.waiting.Add(1)
		var err error
		soon(t, x.name+", without the client", func() { _, err = h.await(ctx, httptest.NewRecorder(), r, s, caller{agent: "dev"}, q) })
		if !errors.Is(err, errClientGone) || s.waiting.Load() != 0 {
			t.Errorf("%s: %v", x.name, err)
		}
		if q.limit != x.want {
			t.Errorf("%s: waits up to %s, want %s", x.name, q.limit, x.want)
		}
	}
	// Не ждёт вовсе — и потока не начинает.
	q := c.hold([]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"execute","arguments":` + with("DELETE FROM a", id) + `}}`))
	r := httptest.NewRequest(http.MethodPost, MCPPath, nil)
	r.Header.Set(WaitHeader, "0")
	r.Header.Set("Accept", "text/event-stream")
	if stream, err := NewHTTP(HTTPConfig{}).await(t.Context(), httptest.NewRecorder(), r, &agentSession{}, caller{agent: "dev"}, q); stream != nil || err != nil {
		t.Errorf("a client that does not wait: %v, %v", stream, err)
	}
}

// Клиент, который не берёт потоков: ответ — один JSON, когда решат.
func TestAwaitWithoutAStream(t *testing.T) {
	d := openDoor(t, time.Minute)
	x := d.asks(t, 1, "DELETE FROM a")
	got := make(chan string, 1)
	go func() {
		a := d.call(t.Context(), t, 2, with("DELETE FROM a", x), "Accept: application/json")
		text, beats := a.last(t)
		got <- fmt.Sprint(text, " ", beats, " ", a.res.Header.Get("Content-Type"))
	}()
	s := d.h.session("dev")
	for deadline := time.Now().Add(10 * time.Second); s.waiting.Load() == 0 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	d.b.decideWaiting(x, "petrova", true, nil)
	if text := <-got; text != "done DELETE FROM a 0 application/json" {
		t.Errorf("the answer: %s", text)
	}
}

// Клиент, который о ходе не просил (нет progressToken), уведомлений не
// получает: в потоке до ответа — только комментарии, что держат соединение.
func TestAwaitTellsOnlyWhoAsks(t *testing.T) {
	d := openDoorTelling(t, time.Minute, 5*time.Millisecond)
	x := d.asks(t, 1, "DELETE FROM a")
	a := d.post(t.Context(), t, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"execute","arguments":`+with("DELETE FROM a", x)+`}}`, streams, WaitHeader+": 30")
	if h := a.res.Header.Get("Content-Type"); h != "text/event-stream" {
		t.Fatalf("the answer is not a stream: %s", h)
	}
	time.Sleep(50 * time.Millisecond)
	d.b.decideWaiting(x, "petrova", true, nil)
	if text, beats := a.last(t); text != "done DELETE FROM a" || beats != 0 {
		t.Errorf("%s after %d notifications nobody asked for", text, beats)
	}
}

// pipe — сервер по stdio и его клиент: строки туда и обратно.
type pipe struct {
	t    *testing.T
	in   *io.PipeWriter
	out  *bufio.Scanner
	done chan error
	seen []map[string]any // всё, что прочитано
}

func stdio(t *testing.T, c *Core) *pipe {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	p := &pipe{t: t, in: inW, out: bufio.NewScanner(outR), done: make(chan error, 1)}
	go func() {
		p.done <- c.Serve(inR, outW)
		outW.Close()
	}()
	// Сервер, что молчит, — отказ теста, а не тест, что висит.
	quiet := time.AfterFunc(30*time.Second, func() { outR.CloseWithError(errors.New("nothing comes from the server")) })
	t.Cleanup(func() { quiet.Stop() })
	return p
}

func (p *pipe) send(msg string) {
	p.t.Helper()
	if _, err := io.WriteString(p.in, msg+"\n"); err != nil {
		p.t.Fatal(err)
	}
}

func (p *pipe) read() map[string]any {
	p.t.Helper()
	if !p.out.Scan() {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(p.out.Bytes(), &m); err != nil {
		p.t.Fatalf("%s: %v", p.out.Bytes(), err)
	}
	p.seen = append(p.seen, m)
	return m
}

// answer — ответ на запрос id; уведомления до него — в seen.
func (p *pipe) answer(id float64) string {
	p.t.Helper()
	for {
		m := p.read()
		if m == nil {
			p.t.Fatalf("no answer to %v", id)
		}
		if m["id"] == id && m["method"] == nil {
			return textOf(m)
		}
	}
}

// ⭐ То же по stdio: вызов ждёт рядом, сервер читает дальше; отмена и закрытый
// ввод кончают ожидание, и изменения нет.
func TestAwaitOverStdio(t *testing.T) {
	b := newBench(t)
	p := stdio(t, b.waiting(time.Minute, 20*time.Millisecond))
	execute := func(id int, args string) {
		p.send(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"execute","arguments":%s,"_meta":{"progressToken":"t%d"}}}`, id, args, id))
	}
	asks := func(id int, sql string) string {
		t.Helper()
		execute(id, `{"sql":"`+sql+`","rows":120}`)
		_, rest, _ := strings.Cut(p.answer(float64(id)), deskURL+"#")
		return rest[:len("20261222T100000Z-aabbccddeeff")]
	}
	p.send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"claude-code","version":"2"}}}`)
	p.answer(1)
	x, y, z := asks(2, "DELETE FROM a"), asks(3, "DELETE FROM b"), asks(4, "DELETE FROM c")
	execute(5, with("DELETE FROM a", x))
	execute(6, with("DELETE FROM b", y))
	p.send(`{"jsonrpc":"2.0","id":7,"method":"ping"}`)
	p.answer(7)
	p.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":6}}`)
	p.send(`{"jsonrpc":"2.0","id":8,"method":"ping"}`)
	p.answer(8)
	b.decideWaiting(y, "petrova", true, nil)
	b.decideWaiting(x, "petrova", true, nil)
	if text := p.answer(5); text != "done DELETE FROM a" {
		t.Fatalf("after the decision: %s", text)
	}
	told := false
	for _, m := range p.seen {
		p, _ := m["params"].(map[string]any)
		told = told || m["method"] == "notifications/progress" && p["progressToken"] == "t5"
		if m["id"] == 6.0 {
			t.Errorf("an answer to a cancelled call: %v", m)
		}
	}
	if !told {
		t.Errorf("no notification while it waited: %v", p.seen)
	}
	// Ввод закрыли, пока вызов ждёт: сервер кончает сразу.
	execute(9, with("DELETE FROM c", z))
	for {
		m := p.read()
		if params, _ := m["params"].(map[string]any); params["progressToken"] == "t9" {
			break
		}
		if m["method"] != "notifications/progress" {
			t.Fatalf("instead of a notification: %v", m)
		}
	}
	p.in.Close()
	go func() {
		for p.read() != nil {
		}
	}()
	select {
	case err := <-p.done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the server waits for a decision without its client")
	}
	b.decideWaiting(z, "petrova", true, nil)
	if n := b.went(); n != 1 {
		t.Errorf("%d actions, want one", n)
	}
}

// По stdio с клиентом, который бросает вызов через минуту, ждать меньше; а
// запрос с тем же id и лишний — без ожидания.
func TestAwaitOverStdioAsLongAsTheClientDoes(t *testing.T) {
	b := newBench(t)
	c := b.waiting(time.Hour, time.Hour)
	c.Handle([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"execute","arguments":{"sql":"DELETE FROM a","rows":120}}}`))
	var id string
	for id = range b.asked {
	}
	for name, want := range map[string]time.Duration{"claude-code": time.Hour, "codex-mcp-client": shortWait, "": shortWait} {
		c.client = json.RawMessage(`{"name":"` + name + `"}`)
		line := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"execute","arguments":` + with("DELETE FROM a", id) + `,"_meta":{"progressToken":1}}}`)
		ctx, cancel := context.WithCancel(t.Context())
		w := &stdioWaits{c: c, out: io.Discard, turn: new(sync.Mutex), ctx: ctx, calls: map[string]context.CancelCauseFunc{}}
		h := c.hold(line)
		if !w.start(line, h) || h.limit != want {
			t.Errorf("%q waits up to %s, want %s", name, h.limit, want)
		}
		if w.start(line, c.hold(line)) {
			t.Errorf("%q: a request with the same id waits too", name)
		}
		for i := range maxHeld - 1 {
			more := []byte(strings.Replace(string(line), `"id":2`, fmt.Sprintf(`"id":%d`, 10+i), 1))
			if !w.start(more, c.hold(more)) {
				t.Errorf("%q: call %d does not wait", name, i+2)
			}
		}
		more := []byte(strings.Replace(string(line), `"id":2`, `"id":99`, 1))
		if w.start(more, c.hold(more)) {
			t.Errorf("%q: more than %d calls wait", name, maxHeld)
		}
		cancel()
		soon(t, name+", the input is closed", w.running.Wait)
	}
}
