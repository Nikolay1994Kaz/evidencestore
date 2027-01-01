// Package coretest — договор ядра MCP с адаптером системы (DECISIONS,
// п. 72): что верно у действия агента в любой системе. Адаптер отдаёт себя
// Run с подставной системой (System), и договор проверяет:
//
//   - намерение записано раньше первого изменения в системе и ссылается на
//     него;
//   - исход пишется после любого конца функции адаптера: фиксации, отказа
//     системы, обрыва на фиксации;
//   - исход unknown (обрыв на фиксации) идёт в счёт окна своими строками;
//   - отказ (предел частоты) оставляет квитанцию, а в систему не идёт;
//   - время в квитанции — после замка действий агента;
//   - клиент отказался до фиксации — фиксации нет, ответа нет; у системы,
//     где изменение и фиксация — один вызов (OneCall, 1С), — исход в
//     квитанции тот, что вышел в системе;
//   - сторож ядра: зафиксировано без намерения — причина no-intent и ERROR;
//   - действие, чья квитанция исхода не записалась (как у сервера, убитого
//     посреди действия), получает исход от системы раньше следующего
//     действия: committed, если система зафиксировала, иначе failed (у
//     системы без журнала действий, NoLog, — unknown), — с пометкой settled
//     (mcpcore.Settler);
//   - вызов из чата (токен доверенной службы, человек — в её заголовке) идёт
//     под именем человека, в его пределах, а служба названа в каждой его
//     квитанции — и в исходе, который выяснен потом (п. 156);
//   - люди остановили агентов — вызов в систему не идёт, а начатое изменение не
//     фиксируется; пустили снова — идёт (п. 164).
//
// PostgreSQL проходит договор в internal/mcpserver (TestCoreContract).
package coretest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/approval/approvaltest"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/mcpcore"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// Adapter — адаптер под договором.
type Adapter struct {
	// New — ядро адаптера одного агента agent над подставной системой sys:
	// квитанции — r, пределы — lim, журнал сервера — log. Ядра одного теста
	// над одним r — сеансы одного агента.
	New func(t *testing.T, agent string, r mcpcore.Receipts, lim mcpcore.Limits, log *slog.Logger, sys *System) *mcpcore.Core
	// Tool и Args — вызов инструмента, который меняет систему одним
	// действием (аргументы — JSON-объект).
	Tool, Args string
	// OneCall — изменение и фиксация уходят в систему одним вызовом (1С:
	// действие целиком в HTTP-сервисе расширения): отказ клиента после того,
	// как вызов ушёл, действие не останавливает — система доводит его до
	// конца, и адаптер пишет настоящий исход, а не «откачено». Отказ до вызова
	// адаптер проверяет своими тестами: подставная система о нём не узнаёт.
	OneCall bool
	// NoLog — система не ведёт журнала действий и не закрывает их номеров (HTTP
	// API, DECISIONS, п. 130): намерению не на что ссылаться, а об оборванном
	// действии, которого в ней не видно, она не скажет, что его не было и не
	// будет, — исход такого unknown (mcpcore.CauseCannotTell), а не failed.
	NoLog bool
	// Next — аргументы действия, которое идёт после первого, когда повтор
	// первого уже ничего не меняет (в записи стоит то же). Пусто — Args.
	Next string
}

// System — подставная система. Адаптер под договором говорит ей, что
// изменение агента дошло до системы (Change), и что он фиксирует (Commit);
// договор решает, чем она ответит, и смотрит, что в ней было.
type System struct {
	// Approvals — служба одобрений теста: New отдаёт её ядру; nil — её нет.
	Approvals *mcpcore.Approvals
	// Patient — пока изменение в системе, договор зовёт сервер ещё раз, а тот пишет
	// квитанции на диск: короткого срока ответа системы на медленной машине не хватит.
	Patient bool

	mu       sync.Mutex
	fail     bool   // Change отвергнет изменение
	lose     bool   // Commit оборвётся: зафиксировано ли, неизвестно
	onChange func() // зовётся в Change: что договор делает, пока изменение в системе
	changes  int
	commits  int
}

// Change — изменение агента дошло до системы (до фиксации). Ошибка — система
// его отвергла: действие не фиксируется.
func (s *System) Change() error {
	s.mu.Lock()
	s.changes++
	hook, fail := s.onChange, s.fail
	s.mu.Unlock()
	if hook != nil {
		hook()
	}
	if fail {
		return errors.New("the system refused the change")
	}
	return nil
}

// Commit — адаптер фиксирует действие. Ошибка — связь оборвалась на
// фиксации: зафиксировано ли, неизвестно.
func (s *System) Commit() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lose {
		return errors.New("the connection to the system was lost during the commit")
	}
	s.commits++
	return nil
}

func (s *System) counts() (changes, commits int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.changes, s.commits
}

// receipt — квитанция из файла: конверт и общие поля тела.
type receipt struct {
	gateway.Receipt
	body gateway.Action
}

// read — квитанции файла path по порядку, каждая — подписана ключом key.
func read(t *testing.T, path string, key ed25519.PrivateKey) []receipt {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	var out []receipt
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		r, err := gateway.ParseReceipt(line)
		if err != nil || r.Verify(key.Public().(ed25519.PublicKey)) != nil {
			t.Fatalf("not a signed receipt of the gateway: %v\n%s", err, line)
		}
		rc := receipt{Receipt: r}
		if err := json.Unmarshal(r.Body, &rc.body); err != nil {
			t.Fatalf("the body of a receipt: %v\n%s", err, r.Body)
		}
		out = append(out, rc)
	}
	return out
}

// env — файл квитанций теста и ключ шлюза.
type env struct {
	r   mcpcore.Receipts
	key ed25519.PrivateKey
}

func newEnv(t *testing.T) env {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	return env{r: mcpcore.Receipts{Path: path, Head: path + ".head", Key: key, Gateway: "esmcp"}, key: key}
}

// call — tools/call инструмента адаптера: ответ ядра (nil — ответа нет).
func call(c *mcpcore.Core, ctx context.Context, a Adapter) []byte {
	return c.HandleContext(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+a.Tool+`","arguments":`+a.Args+`}}`))
}

// answered — ответ ядра: результат, isError и текст.
func answered(t *testing.T, out []byte) (text string, isErr bool) {
	t.Helper()
	var m struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal(out, &m); err != nil || len(m.Result.Content) != 1 {
		t.Fatalf("not a result of tools/call: %v %s", err, out)
	}
	return m.Result.Content[0].Text, m.Result.IsError
}

// outcome — квитанция исхода действия, последняя в rs; nil — нет.
func outcome(rs []receipt) *receipt {
	for i := len(rs) - 1; i >= 0; i-- {
		if rs[i].Step == alert.StepOutcome {
			return &rs[i]
		}
	}
	return nil
}

// Run проверяет адаптер a против договора ядра.
func Run(t *testing.T, a Adapter) {
	t.Run("the intent goes before the first change", func(t *testing.T) {
		e, sys := newEnv(t), &System{}
		c := a.New(t, "support-bot", e.r, mcpcore.Limits{}, nil, sys)
		var atChange []receipt
		sys.onChange = func() { atChange = read(t, e.r.Path, e.key) }
		text, isErr := answered(t, call(c, context.Background(), a))
		if isErr {
			t.Fatalf("the action failed: %s", text)
		}
		if len(atChange) != 1 || (atChange[0].Step != alert.StepIntent && atChange[0].Step != alert.StepUndo) ||
			atChange[0].body.Outcome != mcpcore.OutcomePending || (len(atChange[0].Refs) == 0) != a.NoLog {
			t.Fatalf("when the change reached the system, the receipts were %+v; want one intent, pending, with a reference to the change", atChange)
		}
		rs := read(t, e.r.Path, e.key)
		if len(rs) != 2 || rs[1].Step != alert.StepOutcome || rs[1].Action != atChange[0].Action || rs[1].Prev != rs[0].Hash ||
			rs[1].body.Outcome != "committed" {
			t.Fatalf("after the action: %+v; want its intent, then its outcome committed", rs)
		}
		if _, commits := sys.counts(); commits != 1 {
			t.Fatalf("%d commits", commits)
		}
	})
	t.Run("the outcome is written however the action ends", func(t *testing.T) {
		for _, end := range []struct {
			name, outcome, cause string
			fail, lose           bool
		}{
			{"the system refuses the change", "failed", "", true, false},
			{"the commit is lost", "unknown", mcpcore.CauseUnknown, false, true},
		} {
			e, sys := newEnv(t), &System{fail: end.fail, lose: end.lose}
			c := a.New(t, "support-bot", e.r, mcpcore.Limits{}, nil, sys)
			if _, isErr := answered(t, call(c, context.Background(), a)); !isErr {
				t.Fatalf("%s: answered as done", end.name)
			}
			rs := read(t, e.r.Path, e.key)
			o := outcome(rs)
			if len(rs) != 2 || rs[0].Step == alert.StepOutcome || o == nil || o.Action != rs[0].Action || o.body.Outcome != end.outcome ||
				o.body.Cause != end.cause || o.body.Error == "" {
				t.Fatalf("%s: receipts %+v; want the intent, then the outcome %s (cause %q) with the error", end.name, rs, end.outcome, end.cause)
			}
		}
	})
	t.Run("an action that may be committed counts toward the window", func(t *testing.T) {
		// Исход unknown — действие могло зафиксироваться: его строки идут в
		// счёт окна, иначе обрыв на фиксации открывал бы окно заново (P-258;
		// у 1С строк в таком исходе не было вовсе — разбор 06.12).
		e, sys := newEnv(t), &System{lose: true}
		c := a.New(t, "support-bot", e.r, mcpcore.Limits{WindowRows: 1000, Window: time.Hour}, nil, sys)
		if _, isErr := answered(t, call(c, context.Background(), a)); !isErr {
			t.Fatal("answered as done")
		}
		o := outcome(read(t, e.r.Path, e.key))
		if o == nil {
			t.Fatal("no outcome")
		}
		if o.body.Outcome != "unknown" || o.body.Rows <= 0 {
			t.Fatalf("the outcome %+v; want unknown, with the rows the action may have changed", o.body)
		}
		if _, rows, _, err := c.Usage(time.Now(), ""); err != nil || rows != o.body.Rows {
			t.Fatalf("the window counts %d rows (%v); want the %d of the unknown outcome", rows, err, o.body.Rows)
		}
	})
	t.Run("a refusal leaves a receipt and does not reach the system", func(t *testing.T) {
		e, sys := newEnv(t), &System{}
		c := a.New(t, "support-bot", e.r, mcpcore.Limits{ActionsPerMinute: 1}, nil, sys)
		if text, isErr := answered(t, call(c, context.Background(), a)); isErr {
			t.Fatalf("the first action: %s", text)
		}
		changes, _ := sys.counts()
		text, isErr := answered(t, call(c, context.Background(), a))
		if !isErr || !strings.Contains(text, "1 actions in the last minute") {
			t.Fatalf("over the limit: %v %s", isErr, text)
		}
		rs := read(t, e.r.Path, e.key)
		if o := outcome(rs); len(rs) != 3 || o.body.Outcome != "refused" || o.body.Cause != mcpcore.CauseRate {
			t.Fatalf("receipts %+v; want the refusal's outcome, refused for the rate", rs)
		}
		if now, commits := sys.counts(); now != changes || commits != 1 {
			t.Fatalf("the refused action reached the system: %d changes, %d commits", now, commits)
		}
	})
	t.Run("the time of the action is after the lock", func(t *testing.T) {
		e, sys := newEnv(t), &System{}
		c := a.New(t, "support-bot", e.r, mcpcore.Limits{}, nil, sys)
		holder := a.New(t, "support-bot", e.r, mcpcore.Limits{}, nil, &System{})
		unlock, err := holder.ActionLock(nil)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan []byte, 1)
		go func() { done <- call(c, context.Background(), a) }()
		time.Sleep(200 * time.Millisecond) // действие ждёт замка
		released := time.Now()
		unlock()
		select {
		case out := <-done:
			if text, isErr := answered(t, out); isErr {
				t.Fatalf("the action: %s", text)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the action did not take the lock once it was free")
		}
		o := outcome(read(t, e.r.Path, e.key))
		at, err := time.Parse(time.RFC3339Nano, o.body.Time)
		if err != nil || at.Before(released) {
			t.Fatalf("the action's time %s is before the lock was free (%s): %v", o.body.Time, released.UTC().Format(time.RFC3339Nano), err)
		}
	})
	t.Run("a client that gives up before the commit stops it", func(t *testing.T) {
		if a.OneCall {
			oneCallCancel(t, a)
			return
		}
		e, sys := newEnv(t), &System{}
		c := a.New(t, "support-bot", e.r, mcpcore.Limits{}, nil, sys)
		ctx, cancel := context.WithCancelCause(context.Background())
		sys.onChange = func() { cancel(errors.New("the client closed the connection")) }
		if out := call(c, ctx, a); out != nil {
			t.Fatalf("a cancelled call was answered: %s", out)
		}
		if _, commits := sys.counts(); commits != 0 {
			t.Fatalf("the cancelled action was committed (%d)", commits)
		}
		if o := outcome(read(t, e.r.Path, e.key)); o == nil || o.body.Outcome == "committed" || o.body.Cause != mcpcore.CauseCancelled {
			t.Fatalf("the outcome of the cancelled action: %+v", o)
		}
	})
	t.Run("agents stopped by a person do nothing", func(t *testing.T) { stoppedByPeople(t, a) })
	t.Run("the core guards against a commit without its intent", func(t *testing.T) {
		Guard(t)
	})
	t.Run("a call from the chat goes under the person it names", func(t *testing.T) { fromChat(t, a) })
	t.Run("an outcome settled later still says that the call came from the chat", func(t *testing.T) { cutOffFromChat(t, a) })
	t.Run("an answer of the chat given again does not change the data a second time", func(t *testing.T) { askedAgain(t, a) })
	t.Run("nor while the first one is still changing them", func(t *testing.T) { askedWhileRunning(t, a) })
	t.Run("an action without its outcome receipt gets its outcome from the system before the next one", func(t *testing.T) {
		for _, refused := range []bool{false, true} {
			e, sys := newEnv(t), &System{fail: refused}
			c := a.New(t, "support-bot", e.r, mcpcore.Limits{}, nil, sys)
			// Пока изменение в системе, голова цепочки квитанций — каталог:
			// квитанция исхода не запишется, намерение останется без исхода —
			// как у сервера, убитого между ними.
			head := e.r.Head
			sys.onChange = func() {
				if err := os.Rename(head, head+".kept"); err == nil {
					os.Mkdir(head, 0o700)
				}
			}
			if text, isErr := answered(t, call(c, context.Background(), a)); !isErr || !strings.Contains(text, "receipt could not be written") {
				t.Fatalf("refused %v: %v %s", refused, isErr, text)
			}
			cut := read(t, e.r.Path, e.key)
			if len(cut) != 1 || outcome(cut) != nil {
				t.Fatalf("refused %v: the receipts of the cut-off action are %+v; want its intent alone", refused, cut)
			}
			os.Remove(head)
			if err := os.Rename(head+".kept", head); err != nil {
				t.Fatal(err)
			}
			sys.mu.Lock()
			sys.onChange, sys.fail = nil, false
			sys.mu.Unlock()
			next := a
			if a.Next != "" {
				next.Args = a.Next
			}
			if text, isErr := answered(t, call(c, context.Background(), next)); isErr {
				t.Fatalf("refused %v: the next action: %s", refused, text)
			}
			rs := read(t, e.r.Path, e.key)
			want := "committed"
			switch {
			case refused && a.NoLog:
				want = "unknown"
			case refused:
				want = "failed"
			}
			if len(rs) != 4 || rs[1].Step != alert.StepOutcome || rs[1].Action != cut[0].Action || rs[1].body.Outcome != want ||
				!strings.Contains(string(rs[1].Body), `"settled"`) || rs[3].body.Outcome != "committed" {
				t.Fatalf("refused %v: %+v; want the intent, its outcome %s from the system with settled, then the next action", refused, rs, want)
			}
		}
	})
}

// office — дверь сетевого режима над адаптером: люди ivanov и petrova со
// своими токенами и чат webui, который называет их по почте. sent шлёт вызов
// действия (args) с токеном token; email — почта из заголовка чата.
type office struct {
	door *mcpcore.HTTP
	a    Adapter
}

const chatHeader = "X-OpenWebUI-User-Email"

func newOffice(t *testing.T, a Adapter, e env, lim mcpcore.Limits, sys *System) *office {
	t.Helper()
	line := func(name, more string) string {
		sum := sha256.Sum256([]byte("tok-" + name))
		return `{"name": "` + name + `", "token_sha256": "` + hex.EncodeToString(sum[:]) + `", "access": ["desk"]` + more + `}`
	}
	path := filepath.Join(t.TempDir(), "users.json")
	list := `{"users": [` + line("ivanov", `, "email": "Ivanov@office.example"`) + `, ` + line("petrova", `, "email": "petrova@office.example"`) + `, ` +
		line("webui", `, "vouches": "`+chatHeader+`", "from": ["192.0.2.0/24"]`) + `]}`
	if err := os.WriteFile(path, []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
	people, err := users.Load(path, users.Options{Service: "desk"})
	if err != nil {
		t.Fatal(err)
	}
	o := &office{a: a, door: mcpcore.NewHTTP(mcpcore.HTTPConfig{Users: people, Core: func(agent string) *mcpcore.Core {
		return a.New(t, agent, e.r, lim, nil, sys)
	}})}
	t.Cleanup(o.door.Close)
	return o
}

// sent — вызов действия args; headers — ещё заголовки, парами: имя и значение.
func (o *office) sent(t *testing.T, token, email, args string, headers ...string) (text string, isErr bool) {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, mcpcore.MCPPath, // запрос идёт с 192.0.2.1
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+o.a.Tool+`","arguments":`+args+`}}`))
	r.Header.Set("Authorization", "Bearer "+token)
	if email != "" {
		r.Header.Set(chatHeader, email)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	o.door.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("%s, %q: %d %s", token, email, w.Code, w.Body.String())
	}
	return answered(t, w.Body.Bytes())
}

// fromChat — вызовы из чата: каждый под своим человеком, служба — в каждой
// квитанции; пределы у человека одни, откуда бы он ни звал.
func fromChat(t *testing.T, a Adapter) {
	next := a.Args
	if a.Next != "" {
		next = a.Next
	}
	e, sys := newEnv(t), &System{}
	o := newOffice(t, a, e, mcpcore.Limits{ActionsPerMinute: 1}, sys)
	for _, x := range []struct {
		token, email, args string
		refused            bool // действие этой минуты у человека уже было
		steps              int  // квитанций
		agent, via         string
	}{
		{"tok-webui", "ivanov@office.example", a.Args, false, 2, "ivanov", "webui"},
		{"tok-ivanov", "", a.Args, true, 1, "ivanov", ""},
		{"tok-webui", "IVANOV@OFFICE.EXAMPLE", a.Args, true, 1, "ivanov", "webui"},
		{"tok-webui", "petrova@office.example", next, false, 2, "petrova", "webui"},
		{"tok-petrova", "ivanov@office.example", next, true, 1, "petrova", ""},
	} {
		before := len(read(t, e.r.Path, e.key))
		text, isErr := o.sent(t, x.token, x.email, x.args)
		if isErr != x.refused || isErr && !strings.Contains(text, "1 actions in the last minute") {
			t.Fatalf("%s, %s: refused %v: %s", x.token, x.email, isErr, text)
		}
		rs := read(t, e.r.Path, e.key)[before:]
		if len(rs) != x.steps {
			t.Fatalf("%s, %s: %d receipts, want %d", x.token, x.email, len(rs), x.steps)
		}
		for _, r := range rs {
			if r.body.Agent != x.agent || r.body.Via != x.via {
				t.Errorf("%s, %s: the receipt %s names %q through %q; want %q through %q", x.token, x.email, r.Step, r.body.Agent, r.body.Via, x.agent, x.via)
			}
		}
	}
	if _, commits := sys.counts(); commits != 2 {
		t.Errorf("%d commits, want one of each person", commits)
	}
}

// cutOffFromChat — действие из чата осталось без квитанции исхода (сервер
// упал). Исход пишется по состоянию цепочки, при следующем действии человека, —
// и называет чат, хотя это действие он делает уже со своим токеном.
func cutOffFromChat(t *testing.T, a Adapter) {
	e, sys := newEnv(t), &System{}
	o := newOffice(t, a, e, mcpcore.Limits{}, sys)
	head := e.r.Head
	sys.onChange = func() {
		if err := os.Rename(head, head+".kept"); err == nil {
			os.Mkdir(head, 0o700)
		}
	}
	if text, isErr := o.sent(t, "tok-webui", "ivanov@office.example", a.Args); !isErr || !strings.Contains(text, "receipt could not be written") {
		t.Fatalf("%v %s", isErr, text)
	}
	os.Remove(head)
	if err := os.Rename(head+".kept", head); err != nil {
		t.Fatal(err)
	}
	sys.mu.Lock()
	sys.onChange = nil
	sys.mu.Unlock()
	next := a.Args
	if a.Next != "" {
		next = a.Next
	}
	if text, isErr := o.sent(t, "tok-ivanov", "", next); isErr {
		t.Fatalf("the next action: %s", text)
	}
	rs := read(t, e.r.Path, e.key)
	if len(rs) != 4 || rs[1].Action != rs[0].Action || !strings.Contains(string(rs[1].Body), `"settled"`) {
		t.Fatalf("%+v; want the intent, its outcome from the system, then the next action", rs)
	}
	for i, via := range []string{"webui", "webui", "", ""} {
		if rs[i].body.Agent != "ivanov" || rs[i].body.Via != via {
			t.Errorf("receipt %d (%s) names %q through %q; want ivanov through %q", i, rs[i].Step, rs[i].body.Agent, rs[i].body.Via, via)
		}
	}
}

// askedAgain — человек нажал в чате «Попробовать снова»: вызов нового ответа стоит в
// разговоре там же, где вызов прежнего, и до системы не доходит — и когда кнопку нажал
// другой человек того же разговора. Следующий вопрос — на своём месте, и он проходит.
// Разговор и ответ названы в квитанциях, но только со слов чата: у личного токена те же
// заголовки ничего не значат.
func askedAgain(t *testing.T, a Adapter) {
	next := a.Args
	if a.Next != "" {
		next = a.Next
	}
	e, sys := newEnv(t), &System{}
	o := newOffice(t, a, e, mcpcore.Limits{RowLimit: 50}, sys)
	at := func(after, answer string) []string {
		return []string{"X-OpenWebUI-Chat-Id", "talk-1", "X-OpenWebUI-Message-Id", answer, "X-OpenWebUI-User-Message-Parent-Id", after}
	}
	for _, x := range []struct {
		name, token, email, args string
		headers                  []string
		again                    bool
		session, turn            string
		commits                  int
	}{
		{"the first answer", "tok-webui", "ivanov@office.example", a.Args, at("", "answer-1"), false, "talk-1", `"turn":{"answer":"answer-1"}`, 1},
		{"the answer again", "tok-webui", "ivanov@office.example", next, at("", "answer-2"), true, "talk-1", `"turn":{"answer":"answer-2"}`, 1},
		{"the answer again, for another person", "tok-webui", "petrova@office.example", next, at("", "answer-2p"), true, "talk-1", `"turn":{"answer":"answer-2p"}`, 1},
		{"the next question", "tok-webui", "ivanov@office.example", next, at("answer-1", "answer-3"), false, "talk-1", `"turn":{"after":"answer-1","answer":"answer-3"}`, 2},
		{"the same headers with one's own token", "tok-ivanov", "", a.Args, at("answer-1", "answer-4"), false, "", "", 3},
	} {
		before := len(read(t, e.r.Path, e.key))
		text, isErr := o.sent(t, x.token, x.email, x.args, x.headers...)
		if isErr != x.again || isErr && (!strings.Contains(text, "this question was answered before") || !strings.Contains(text, "nothing changed")) {
			t.Fatalf("%s: refused %v: %s", x.name, isErr, text)
		}
		if _, commits := sys.counts(); commits != x.commits {
			t.Errorf("%s: %d commits, want %d", x.name, commits, x.commits)
		}
		rs := read(t, e.r.Path, e.key)
		for _, r := range rs[before:] {
			if r.body.Session != x.session || strings.Contains(string(r.Body), `"turn"`) != (x.turn != "") || !strings.Contains(string(r.Body), x.turn) {
				t.Errorf("%s: the receipt %s: %s", x.name, r.Step, r.Body)
			}
		}
		if last := rs[len(rs)-1]; x.again && (len(rs) != before+1 || last.body.Cause != mcpcore.CauseAskedAgain || last.body.Repeats != rs[0].Action) {
			t.Errorf("%s: %d receipts, the last: %s", x.name, len(rs)-before, last.Body)
		}
	}
}

// askedWhileRunning — другой человек разговора нажал «Попробовать снова», пока первый
// ответ ещё меняет данные: намерение первого уже записано, а чем он кончится, не
// известно. Второе изменение не идёт.
func askedWhileRunning(t *testing.T, a Adapter) {
	e, sys := newEnv(t), &System{Patient: true}
	o := newOffice(t, a, e, mcpcore.Limits{RowLimit: 50}, sys)
	at := func(answer string) []string {
		return []string{"X-OpenWebUI-Chat-Id", "talk-1", "X-OpenWebUI-Message-Id", answer, "X-OpenWebUI-User-Message-Parent-Id", ""}
	}
	var again string
	refused := false
	sys.onChange = func() {
		if again == "" {
			again, refused = o.sent(t, "tok-webui", "petrova@office.example", a.Args, at("answer-2")...)
		}
	}
	if text, isErr := o.sent(t, "tok-webui", "ivanov@office.example", a.Args, at("answer-1")...); isErr {
		t.Fatalf("the first answer: %s", text)
	}
	if !refused || !strings.Contains(again, "to another person of this conversation, and that answer may have changed the data already") || !strings.Contains(again, "it is still running") {
		t.Fatalf("the answer again: refused %v: %s", refused, again)
	}
	if changes, commits := sys.counts(); changes != 1 || commits != 1 {
		t.Errorf("%d changes, %d commits; want one of each", changes, commits)
	}
}

// oneCallCancel — у системы одного вызова (Adapter.OneCall) клиент
// отказался, когда изменение уже в системе: она фиксирует его, и квитанция
// исхода говорит committed — не «откачено» и не «отменено»: агент, который
// прочтёт квитанции, не повторит сделанного.
func oneCallCancel(t *testing.T, a Adapter) {
	e, sys := newEnv(t), &System{}
	c := a.New(t, "support-bot", e.r, mcpcore.Limits{}, nil, sys)
	ctx, cancel := context.WithCancelCause(context.Background())
	sys.onChange = func() { cancel(errors.New("the client closed the connection")) }
	call(c, ctx, a)
	if _, commits := sys.counts(); commits != 1 {
		t.Fatalf("%d commits; want the system to finish the call it got", commits)
	}
	if o := outcome(read(t, e.r.Path, e.key)); o == nil || o.body.Outcome != "committed" || o.body.Cause != "" {
		t.Fatalf("the outcome of the action the client gave up on: %+v; want committed, as in the system", o)
	}
}

// stoppedByPeople — люди остановили агентов: вызов до системы не доходит, и в ответе — кто
// остановил и почему; начатое изменение не фиксируется; пустили снова — всё идёт. У
// системы, где изменение и фиксация — один вызов, начатое проверяет сам адаптер.
func stoppedByPeople(t *testing.T, a Adapter) {
	desk := approvaltest.New(t)
	src := desk.Source()
	e, sys := newEnv(t), &System{Approvals: &mcpcore.Approvals{Source: src, Stops: src.Stops()}}
	c := a.New(t, "support-bot", e.r, mcpcore.Limits{ActionsPerMinute: 2}, nil, sys)
	stopped := func(what string, changes int) {
		t.Helper()
		text, isErr := answered(t, call(c, context.Background(), a))
		if !isErr || !strings.Contains(text, "director has stopped all agents") || !strings.Contains(text, `"prices went wrong"`) {
			t.Fatalf("%s: %v %s", what, isErr, text)
		}
		if got, commits := sys.counts(); got != changes || commits != 0 {
			t.Fatalf("%s: %d changes, %d commits", what, got, commits)
		}
		if o := outcome(read(t, e.r.Path, e.key)); o == nil || o.body.Outcome != "refused" || o.body.Cause != mcpcore.CauseStopped || o.body.By != "director" || o.body.Agent != "support-bot" {
			t.Fatalf("%s: the outcome %+v", what, o)
		}
	}
	desk.Stop(t, "director", "prices went wrong", true, time.Now())
	for range 3 { // в предел действий за минуту отказы не идут
		stopped("the agents are stopped", 0)
	}
	desk.Stop(t, "director", "", false, time.Now())
	if !a.OneCall {
		sys.onChange = func() { desk.Stop(t, "director", "prices went wrong", true, time.Now()) }
		stopped("stopped while the change was in the system", 1)
		sys.onChange = nil
		desk.Stop(t, "director", "", false, time.Now())
	}
	if text, isErr := answered(t, call(c, context.Background(), a)); isErr {
		t.Fatalf("the agents may go on: %s", text)
	}
	if _, commits := sys.counts(); commits != 1 {
		t.Fatalf("the agents may go on: %d commits", commits)
	}
}

// body — тело квитанции подставного адаптера: общие поля и только.
type body struct{ gateway.Action }

func (b *body) JSON(bool) json.RawMessage { return mcpcore.BodyOf(b, b.Info) }

// careless — адаптер, который фиксирует, не записав намерения: на нём —
// сторож ядра.
type careless struct{ settings mcpcore.Settings }

func (careless) Info() mcpcore.Info {
	return mcpcore.Info{Name: "careless", Version: "test", ActionTools: []string{"change"}}
}
func (a careless) Settings() mcpcore.Settings { return a.settings }
func (careless) Tools() []map[string]any      { return nil }
func (careless) Idle() bool                   { return true }
func (careless) Close()                       {}
func (careless) Refusal(string, json.RawMessage) mcpcore.Body {
	return &body{}
}
func (careless) Call(context.Context, string, json.RawMessage) (string, error) {
	return "", mcpcore.UnknownTool("")
}

// Guard — сторож ядра (Act): действие зафиксировано без намерения — в
// квитанции исхода причина no-intent, в журнал сервера — ERROR.
func Guard(t *testing.T) {
	t.Helper()
	e := newEnv(t)
	var logs bytes.Buffer
	c := mcpcore.New(mcpcore.Config{Log: slog.New(slog.NewTextHandler(&logs, nil))},
		careless{settings: mcpcore.Settings{Agent: "support-bot", Receipts: e.r}})
	b := &body{}
	if err := c.Act(context.Background(), "change", b, func(st *mcpcore.Step) error {
		st.Committed()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rs := read(t, e.r.Path, e.key)
	if len(rs) != 1 || rs[0].body.Outcome != "committed" || rs[0].body.Cause != mcpcore.CauseNoIntent {
		t.Fatalf("receipts %+v; want the outcome committed with the cause %s", rs, mcpcore.CauseNoIntent)
	}
	if !strings.Contains(logs.String(), "level=ERROR") || !strings.Contains(logs.String(), "without its intent") {
		t.Fatalf("the server's log: %s", logs.String())
	}
}
