package mcpcore

// Кто пришёл (door.go): человек, которого назвал чат, отказы у двери и строки о
// них, чужая отмена, список, который заменили на ходу, ожидание решения из
// чата. То же с настоящими адаптерами — в договоре (coretest) и в
// internal/mcpserver.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/quietlog"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

const emailHeader = "X-OpenWebUI-User-Email"

// who — строка списка сотрудников: имя, токен "tok-<имя>" и прочие поля.
func who(name, access, more string) string {
	sum := sha256.Sum256([]byte("tok-" + name))
	return fmt.Sprintf(`{"name": %q, "token_sha256": "%s", "access": [%s]%s}`, name, hex.EncodeToString(sum[:]), access, more)
}

// chat — запись чата: называет людей с адресов httptest (192.0.2.1) и своей
// машины.
func chat(name, access, more string) string {
	return who(name, access, `, "vouches": "`+emailHeader+`", "from": ["192.0.2.0/24", "127.0.0.1", "::1"]`+more)
}

// staff — список сотрудников службы pg-shop, который можно заменить на ходу.
type staff struct {
	path string
	list *users.List
	mu   sync.Mutex
	now  time.Time
}

func newStaff(t *testing.T, lines ...string) *staff {
	t.Helper()
	s := &staff{path: filepath.Join(t.TempDir(), "users.json"), now: time.Now()}
	s.write(t, lines...)
	list, err := users.Load(s.path, users.Options{Service: "pg-shop", Now: func() time.Time {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.now
	}})
	if err != nil {
		t.Fatal(err)
	}
	s.list = list
	return s
}

func (s *staff) write(t *testing.T, lines ...string) {
	t.Helper()
	// Файл целиком и сразу: список перечитывают и посреди теста.
	next := s.path + ".next"
	if err := os.WriteFile(next, []byte(`{"users": [`+strings.Join(lines, ",\n")+`]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Под Windows на место файла, который в этот миг читают, другой не встаёт: ещё раз.
	err := os.Rename(next, s.path)
	for end := time.Now().Add(10 * time.Second); err != nil && runtime.GOOS == "windows" && time.Now().Before(end); err = os.Rename(next, s.path) {
		time.Sleep(time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// change — новый список, и служба его уже прочла.
func (s *staff) change(t *testing.T, lines ...string) {
	t.Helper()
	s.write(t, lines...)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now = s.now.Add(users.Every)
}

// chatDoor — дверь со списком s; журнал сервера — logs.
func chatDoor(t *testing.T, s *staff, agents ...string) (th *testHTTP, logs *syncBuffer) {
	t.Helper()
	th, logs = newTestHTTP(t, agents...), &syncBuffer{}
	th.h.cfg.Users = s.list
	th.h.log = slog.New(slog.NewTextHandler(logs, nil))
	return th, logs
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// ⭐ Токен чата называет не его, а человека из заголовка; кого назвать нельзя —
// тому отказ словами для администратора, без чужих записей списка и без ядра.
// Подробности — в журнале сервера.
func TestDoorNamesThePersonOfTheChat(t *testing.T) {
	s := newStaff(t,
		who("ivanov", `"llm", "pg-shop"`, `, "email": "Ivanov@office.example", "department": "Sales"`),
		who("petrova", `"llm"`, `, "email": "petrova@office.example"`),
		who("ermek", `"pg-shop"`, `, "email": "ermek@office.example", "expires": "2020-01-01T00:00:00Z"`),
		who("kim", `"pg-shop"`, ""), // без почты: чат его не назовёт
		who("nightly", `"pg-shop"`, `, "owner": "ivanov"`),
		chat("webui", `"llm", "pg-shop"`, `, "domain": "office.example"`),
		chat("listed-only", `"pg-shop"`, ""),
		chat("no-access", `"llm"`, `, "domain": "office.example"`),
		chat("ended", `"pg-shop"`, `, "expires": "2020-01-01T00:00:00Z"`),
		who("elsewhere", `"pg-shop"`, `, "vouches": "`+emailHeader+`", "from": ["10.0.0.5"]`),
	)
	const notListed = "nobody on the users list has this email. Only people on that list may act here"
	for _, x := range []struct {
		name, token, email string
		code               int
		says, log          string // в ответе; в журнале
	}{
		{"a person", "tok-webui", "ivanov@office.example", 200, "", `msg=call agent=ivanov via=webui`},
		{"other letters, spaces at the ends", "tok-webui", "  IVANOV@Office.Example ", 200, "", `msg=call agent=ivanov via=webui`},
		{"no header", "tok-webui", "-", 403, "webui did not name the person: its X-OpenWebUI-User-Email header is missing or empty. It may act here only for a person it names.", "service=webui"},
		{"an empty header", "tok-webui", "", 403, "webui did not name the person", "service=webui"},
		{"not an email", "tok-webui", "ivanov", 403, `header holds \"ivanov\", not an email`, "named=ivanov"},
		{"nobody with this email", "tok-listed-only", "new@office.example", 403, "listed-only named new@office.example, and " + notListed, "named=new@office.example"},
		// Почта домена: к моделям такого человека пускают, к базе — нет.
		{"a person of the domain without an entry", "tok-webui", "new@office.example", 403, "webui named new@office.example, and " + notListed, "may name such a person to the models"},
		{"an email of another domain", "tok-webui", "guest@elsewhere.example", 403, "webui named guest@elsewhere.example, and " + notListed, "only those with an email of office.example"},
		{"an email that makes somebody's name", "tok-webui", "kim@office.example", 403, "webui named kim@office.example, and " + notListed, "the list has kim with another email or none"},
		{"an email that makes no name", "tok-webui", "a+b@office.example", 403, "webui named a+b@office.example, and " + notListed, "is not a name the list takes"},
		{"a person without access", "tok-webui", "petrova@office.example", 403, "petrova may not use pg-shop. Ask your administrator to add pg-shop to access of petrova", "user=petrova"},
		{"a person whose term ended", "tok-webui", "ermek@office.example", 403, "the term of ermek ended at 20", "user=ermek"},
		{"a service without access", "tok-no-access", "ivanov@office.example", 403, "the service no-access may not use pg-shop. Ask your administrator to add pg-shop to access of no-access", "service=no-access"},
		{"a service whose term ended", "tok-ended", "ivanov@office.example", 403, "the term of the service ended ended at 20", "service=ended"},
		{"a copy of a service's token", "tok-elsewhere", "ivanov@office.example", 401, "must carry the token of an agent of this server", "service=elsewhere peer=192.0.2.1"},
		{"an unknown token", "tok-nobody", "ivanov@office.example", 401, "must carry the token of an agent of this server", "without a valid token"},
		// Личный токен называет своего человека, что бы ни стояло в заголовке.
		{"a personal token beside somebody's email", "tok-kim", "ivanov@office.example", 200, "", "msg=call agent=kim tool="},
		{"an agent's token beside somebody's email", "tok-nightly", "ivanov@office.example", 200, "", "msg=call agent=nightly tool="},
		{"a token of the settings beside somebody's email", "tok-bot", "ivanov@office.example", 200, "", "msg=call agent=bot tool="},
	} {
		th, logs := chatDoor(t, s, "bot")
		body, hdr := modernCall("execute", `{"sql":"UPDATE t SET a = 1"}`)
		hdr = append(hdr, "Authorization: Bearer "+x.token)
		if x.email != "-" {
			hdr = append(hdr, emailHeader+": "+x.email)
		}
		w := th.post(body, hdr...)
		if w.Code != x.code || !strings.Contains(w.Body.String(), x.says) {
			t.Errorf("%s: %d %s\nwant %d and %q", x.name, w.Code, w.Body.String(), x.code, x.says)
		}
		if !strings.Contains(logs.String(), x.log) {
			t.Errorf("%s: the log has no %q:\n%s", x.name, x.log, logs.String())
		}
		if x.code == 200 {
			continue
		}
		if len(th.fakes) != 0 {
			t.Errorf("%s: a core for whoever was refused: %v", x.name, th.fakes)
		}
		if has := w.Header().Get("WWW-Authenticate") != ""; has != (x.code == 401) {
			t.Errorf("%s: %d with WWW-Authenticate %v", x.name, x.code, has)
		}
		// Чужие записи, домены и причины — не для того, кто пришёл.
		for _, secret := range []string{"kim with", "domain", "models", "10.0.0.5"} {
			if strings.Contains(w.Body.String(), secret) {
				t.Errorf("%s: the answer tells of %q: %s", x.name, secret, w.Body.String())
			}
		}
		if n := strings.Count(logs.String(), "\n"); n != 1 {
			t.Errorf("%s: %d lines in the log:\n%s", x.name, n, logs.String())
		}
	}
}

// Отказы у двери журнала не заполняют (P-734): quietlog.First строк в минуту о
// тех, кого сервер не знает, и столько же о своих, остальные — счётом.
// Незнакомцы строк об отказах своим не отнимают.
func TestDoorKeepsTheLogShort(t *testing.T) {
	s := newStaff(t, who("petrova", `"llm"`, `, "email": "petrova@office.example"`), who("ivanov", `"pg-shop"`, `, "email": "ivanov@office.example"`),
		chat("webui", `"pg-shop"`, ""), who("elsewhere", `"pg-shop"`, `, "vouches": "`+emailHeader+`", "from": ["10.0.0.5"]`))
	th, logs := chatDoor(t, s)
	now := time.Now()
	th.h.now = func() time.Time { return now }
	lines := func(part string) int { return strings.Count(logs.String(), part) }
	body, hdr := modernCall("execute", `{"sql":"x"}`)
	send := func(want int, more ...string) {
		t.Helper()
		if w := th.post(body, append(slices.Clone(hdr), more...)...); w.Code != want {
			t.Fatalf("%v: %d %s", more, w.Code, w.Body.String())
		}
	}
	for range quietlog.First {
		send(401)
		send(401, "Authorization: Bearer tok-elsewhere", emailHeader+": ivanov@office.example")
		send(403, "Origin: https://evil.example")
	}
	if n := lines("\n"); n != quietlog.First {
		t.Fatalf("%d lines about strangers, want %d:\n%s", n, quietlog.First, logs.String())
	}
	for range quietlog.First {
		send(403, "Authorization: Bearer tok-webui", emailHeader+": petrova@office.example")
		send(403, "Authorization: Bearer tok-webui")
		send(401, "Authorization: Bearer tok-petrova")
	}
	if n := lines("\n"); n != 2*quietlog.First || lines("user=petrova") == 0 {
		t.Fatalf("%d lines, want %d about strangers and as many about people:\n%s", n, quietlog.First, logs.String())
	}
	// Кого пускают, о том — строка на вызов.
	for range quietlog.First + 5 {
		send(200, "Authorization: Bearer tok-ivanov")
	}
	if n := lines("msg=call "); n != quietlog.First+5 {
		t.Errorf("%d lines of calls", n)
	}
	now = now.Add(quietlog.Every)
	send(401)
	send(403, "Authorization: Bearer tok-webui")
	if n := lines("requests=40 "); n != 2 || lines("more requests were refused before they became calls") != 2 {
		t.Errorf("after a minute, no count of what was left out:\n%s", logs.String())
	}
	// Строка коротка, что бы незнакомец ни прислал: заголовок бывает до мегабайта.
	before := len(logs.String())
	send(403, "Origin: https://"+strings.Repeat("я", 100_000))
	if n := len(logs.String()) - before; n == 0 || n > 1000 {
		t.Errorf("%d bytes of the log for one request", n)
	}
}

// ⭐ Двое из одного чата — двое: токен один, id запросов у клиентов чата
// совпадают (каждый считает с нуля), а отмена одного чужого вызова не трогает.
func TestDoorCancelStaysWithThePerson(t *testing.T) {
	s := newStaff(t, who("ivanov", `"pg-shop"`, `, "email": "ivanov@office.example"`), who("petrova", `"pg-shop"`, `, "email": "petrova@office.example"`),
		chat("webui", `"pg-shop"`, ""))
	th, logs := chatDoor(t, s)
	g := newGate()
	th.adapter = func(string) *fakeAdapter { return &fakeAdapter{gate: g} }
	as := func(email string) []string {
		return []string{"Authorization: Bearer tok-webui", emailHeader + ": " + email}
	}
	const held = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"execute","arguments":{"sql":"SELECT pg_sleep(1)"}}}`
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- th.post(held, as("ivanov@office.example")...) }()
	<-g.in
	cancel := `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`
	if w := th.post(cancel, as("petrova@office.example")...); w.Code != http.StatusAccepted {
		t.Fatalf("a notification: %d", w.Code)
	}
	if !strings.Contains(logs.String(), "a cancellation for no single call of the agent was ignored\" agent=petrova via=webui") {
		t.Errorf("the log: %s", logs.String())
	}
	g.out <- struct{}{}
	if w := waitPost(t, done); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "done") {
		t.Fatalf("a call of ivanov after petrova cancelled hers: %d %s", w.Code, w.Body.String())
	}
	// Свою отмену человек шлёт — вызов её видит.
	go func() { done <- th.post(held, as("ivanov@office.example")...) }()
	<-g.in
	th.h.mu.Lock()
	mine, hers, service, all := th.h.sessions["ivanov"], th.h.sessions["petrova"], th.h.sessions["webui"], len(th.h.sessions)
	th.h.mu.Unlock()
	if mine == nil || hers == nil || service != nil || all != 2 {
		g.out <- struct{}{}
		t.Fatalf("%d queues: of ivanov %v, of petrova %v, of the chat itself %v; want one for each person", all, mine != nil, hers != nil, service != nil)
	}
	mine.mu.Lock()
	n := len(mine.calls)
	mine.mu.Unlock()
	if n != 1 {
		t.Errorf("%d calls of ivanov", n)
	}
	if w := th.post(cancel, as("IVANOV@office.example")...); w.Code != http.StatusAccepted {
		t.Fatalf("a notification: %d", w.Code)
	}
	g.out <- struct{}{}
	waitPost(t, done)
	if !strings.Contains(logs.String(), "agent=ivanov via=webui") || strings.Count(logs.String(), "a cancellation for no single call") != 1 {
		t.Errorf("the log: %s", logs.String())
	}
}

// Клиент в квитанции — этого вызова: у человека их бывает два сразу, чат и
// Claude Code, а ядро у них одно (P-1153).
func TestDoorKnowsTheClientOfEachCall(t *testing.T) {
	b := newBench(t)
	s := newStaff(t, who("dev", `"pg-shop"`, `, "email": "dev@office.example"`), chat("webui", `"pg-shop"`, ""))
	h := NewHTTP(HTTPConfig{Users: s.list, Core: func(agent string) *Core { return b.waiting(0, time.Hour) }})
	post := func(body string, hdr ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, MCPPath, strings.NewReader(body))
		for _, x := range hdr {
			k, v, _ := strings.Cut(x, ": ")
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		return w
	}
	own, fromChat := "Authorization: Bearer tok-dev", []string{"Authorization: Bearer tok-webui", emailHeader + ": dev@office.example"}
	hello := func(name string, hdr ...string) string {
		w := post(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"`+name+`","version":"1"}}}`, hdr...)
		return "Mcp-Session-Id: " + w.Header().Get("Mcp-Session-Id")
	}
	n := 0
	run := func(want, via string, hdr ...string) {
		t.Helper()
		n++
		sql := fmt.Sprintf("DELETE FROM t%d", n)
		if text := textOf(rpc(t, post(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"execute","arguments":{"sql":"`+sql+`","rows":1}}}`, hdr...))); text != "done "+sql {
			t.Fatal(text)
		}
		for _, r := range b.envelopes()[2*(n-1):] {
			var a gateway.Action
			var cl struct{ Name string }
			json.Unmarshal(r.Body, &a)
			json.Unmarshal(a.Client, &cl)
			if cl.Name != want || a.Via != via {
				t.Errorf("call %d, %s: the client %q through %q, want %q through %q", n, r.Step, cl.Name, a.Via, want, via)
			}
		}
	}
	claude := hello("claude-code", own)
	run("claude-code", "", own, claude)
	openwebui := hello("open-webui", fromChat...)
	run("open-webui", "webui", append(fromChat, openwebui)...)
	run("claude-code", "", own, claude)
	codex := hello("codex", own)
	run("claude-code", "", own, claude)
	run("codex", "", own, codex)
	// Чей сеанс сервер не помнит (перезапуск), о том — ничего, а не чужое имя.
	run("", "", own, "Mcp-Session-Id: forgotten")
	run("", "webui", fromChat...)
	// Забывается не больше, чем надо: сеансов помнится maxClients.
	for range maxClients - 1 {
		hello("many", own)
	}
	run("codex", "", own, codex)
	run("", "", own, claude)
}

// ⭐ Пока вызов ждал очереди за другими, человека убрали из списка: вызов не
// начинается. То же — когда доступа лишился чат.
func TestDoorChecksAgainAfterTheQueue(t *testing.T) {
	ivanov := who("ivanov", `"pg-shop"`, `, "email": "ivanov@office.example"`)
	fromChat := []string{"Authorization: Bearer tok-webui", emailHeader + ": ivanov@office.example"}
	for _, x := range []struct {
		name string
		hdr  []string
		then []string // список, пока вызов ждёт
		code int
		says string
	}{
		{"the person is off the list", fromChat, []string{chat("webui", `"pg-shop"`, "")}, 403, "forbidden: the access of ivanov through webui ended while the call waited; nothing was done"},
		{"the chat may not use this server any more", fromChat, []string{ivanov, chat("webui", `"llm"`, "")}, 403, "forbidden: the access of ivanov through webui ended"},
		{"the chat has a new token", fromChat, []string{ivanov, strings.Replace(chat("webui", `"pg-shop"`, ""), hash("tok-webui"), hash("tok-new"), 1)}, 401, "unauthorized: the access of this token ended"},
		{"the email is somebody else's now", fromChat, []string{who("petrova", `"pg-shop"`, `, "email": "ivanov@office.example"`), who("ivanov", `"pg-shop"`, ""), chat("webui", `"pg-shop"`, "")}, 403, "forbidden: the access of ivanov through webui ended"},
		{"a person with a token of their own is off the list", []string{"Authorization: Bearer tok-ivanov"}, []string{chat("webui", `"pg-shop"`, "")}, 401, "unauthorized: the access of this token ended while the call waited"},
		{"nothing changed", fromChat, []string{ivanov, chat("webui", `"pg-shop"`, "")}, 200, "done"},
	} {
		s := newStaff(t, ivanov, chat("webui", `"pg-shop"`, ""))
		th, logs := chatDoor(t, s)
		g := newGate()
		th.adapter = func(string) *fakeAdapter { return &fakeAdapter{gate: g} }
		call := func(sql string) (string, []string) {
			body, hdr := modernCall("execute", `{"sql":"`+sql+`"}`)
			return body, append(hdr, x.hdr...)
		}
		first, second := make(chan *httptest.ResponseRecorder, 1), make(chan *httptest.ResponseRecorder, 1)
		go func() { body, hdr := call("SELECT pg_sleep(1)"); first <- th.post(body, hdr...) }()
		<-g.in
		go func() { body, hdr := call("UPDATE t SET a = 2"); second <- th.post(body, hdr...) }()
		th.h.mu.Lock()
		slots := th.h.sessions["ivanov"].slots
		th.h.mu.Unlock()
		for start := time.Now(); len(slots) < 2; time.Sleep(time.Millisecond) {
			if time.Since(start) > 5*time.Second {
				t.Fatal("the second call is not on the server")
			}
		}
		time.Sleep(20 * time.Millisecond) // место занято до очереди
		s.change(t, x.then...)
		g.out <- struct{}{}
		if w := waitPost(t, first); w.Code != 200 {
			t.Errorf("%s: the call that ran already: %d", x.name, w.Code)
		}
		w := waitPost(t, second)
		if w.Code != x.code || !strings.Contains(w.Body.String(), x.says) {
			t.Errorf("%s: %d %s\nwant %d %q", x.name, w.Code, w.Body.String(), x.code, x.says)
		}
		if has := w.Header().Get("WWW-Authenticate") != ""; has != (x.code == 401) {
			t.Errorf("%s: WWW-Authenticate %v", x.name, has)
		}
		a := th.fakes["ivanov"]
		a.mu.Lock()
		if want := map[bool]int{true: 2, false: 1}[x.code == 200]; len(a.calls) != want {
			t.Errorf("%s: calls %q, want %d", x.name, a.calls, want)
		}
		a.mu.Unlock()
		if x.code != 200 && !strings.Contains(logs.String(), "whoever sent it has no access any more\" agent=ivanov") {
			t.Errorf("%s: the log: %s", x.name, logs.String())
		}
		// Очередь не занята отказанным: следующий вызов человека не висит.
		s.change(t, ivanov, chat("webui", `"pg-shop"`, ""))
		third := make(chan *httptest.ResponseRecorder, 1)
		go func() { body, hdr := call("SELECT 1"); third <- th.post(body, hdr...) }()
		if w := waitPost(t, third); w.Code != 200 {
			t.Errorf("%s: the next call: %d %s", x.name, w.Code, w.Body.String())
		}
	}
}

func hash(token string) string { h := sha256.Sum256([]byte(token)); return hex.EncodeToString(h[:]) }

// ⭐ Список меняют, пока идут вызовы: каждый вызов — под тем, кого список
// назвал в этот миг, и никогда — под именем чата или под чужим.
func TestDoorWhileTheListChanges(t *testing.T) {
	ivanov, petrova := who("ivanov", `"pg-shop"`, `, "email": "ivanov@office.example"`), who("petrova", `"pg-shop"`, `, "email": "petrova@office.example"`)
	service := chat("webui", `"pg-shop"`, "")
	lists := [][]string{
		{ivanov, petrova, service},
		{petrova, service},
		{ivanov, petrova, chat("webui", `"llm"`, "")},
		{who("ivanov", `"llm"`, `, "email": "ivanov@office.example"`), petrova, service},
		// Почты поменялись местами: каждый — тот, чья почта сейчас.
		{who("ivanov", `"pg-shop"`, `, "email": "petrova@office.example"`), who("petrova", `"pg-shop"`, `, "email": "ivanov@office.example"`), service},
	}
	s := newStaff(t, lists[0]...)
	b := newBench(t)
	h := NewHTTP(HTTPConfig{Users: s.list, Core: func(agent string) *Core { return b.waitingOf(agent, 0, time.Hour) }})
	stop := make(chan struct{})
	var changing, calling sync.WaitGroup
	changing.Add(1)
	go func() {
		defer changing.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				s.change(t, lists[i%len(lists)]...)
			}
		}
	}()
	// Зовут, пока не было всего: у каждого человека — обеих почт (они менялись
	// местами) и отказов.
	var mu sync.Mutex
	codes := map[int]int{}
	enough := func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		mu.Lock()
		defer mu.Unlock()
		return len(b.whoRan) == 4 && codes[403] > 0
	}
	for _, email := range []string{"ivanov@office.example", "petrova@office.example"} {
		for range 2 {
			calling.Add(1)
			go func() {
				defer calling.Done()
				for i, start := 0, time.Now(); !enough() && time.Since(start) < 30*time.Second; i++ {
					r := httptest.NewRequest(http.MethodPost, MCPPath, strings.NewReader(
						fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"execute","arguments":{"sql":"SET %s","rows":1}}}`, i, email)))
					r.Header.Set("Authorization", "Bearer tok-webui")
					r.Header.Set(emailHeader, email)
					w := httptest.NewRecorder()
					h.ServeHTTP(w, r)
					mu.Lock()
					codes[w.Code]++
					mu.Unlock()
				}
			}()
		}
	}
	calling.Wait()
	close(stop)
	changing.Wait()
	if len(b.whoRan) != 4 || codes[200] == 0 || codes[403] == 0 || len(codes) != 2 {
		t.Errorf("answers: %v, who ran what: %v; want calls of both people under both emails, refusals, and nothing else", codes, b.whoRan)
	}
	for _, r := range b.envelopes() {
		var a struct {
			gateway.Action
			SQL string `json:"sql"`
		}
		json.Unmarshal(r.Body, &a)
		if a.Via != "webui" || b.whoRan[a.Agent+": "+a.SQL] == 0 {
			t.Fatalf("a receipt of %q through %q: %s", a.Agent, a.Via, a.SQL)
		}
	}
}

// ⭐ Большое изменение, посланное из чата: оно ждёт решения человека, а решено —
// само идёт дальше, под тем же именем. Пока оно ждёт, сверяются и человек, и
// чат.
func TestAwaitFromTheChat(t *testing.T) {
	dev := who("dev", `"pg-shop"`, `, "email": "dev@office.example"`)
	service := chat("webui", `"pg-shop"`, "")
	fromChat := []string{streams, "Authorization: Bearer tok-webui", emailHeader + ": Dev@office.example", WaitHeader + ": 3600"}
	open := func(t *testing.T) (*door, *staff) {
		b, s := newBench(t), newStaff(t, dev, service)
		d := &door{b: b, h: NewHTTP(HTTPConfig{Users: s.list, Core: func(agent string) *Core { return b.waitingOf(agent, time.Hour, time.Hour) }})}
		srv := httptest.NewServer(d.h)
		t.Cleanup(func() {
			d.h.Drain()
			soon(t, "the server is stopped", srv.Close)
		})
		d.url = srv.URL + MCPPath
		return d, s
	}
	ask := func(t *testing.T, d *door) string {
		t.Helper()
		text, _ := d.call(t.Context(), t, 1, `{"sql":"DELETE FROM a","rows":120}`, fromChat...).last(t)
		_, rest, ok := strings.Cut(text, deskURL+"#")
		if !ok {
			t.Fatalf("no request in the answer: %s", text)
		}
		return rest[:len("20261222T100000Z-aabbccddeeff")]
	}
	for _, x := range []struct {
		name  string
		allow bool
		then  []string // список, пока вызов ждёт; nil — прежний
		says  string
		ran   int
	}{
		{"allowed", true, nil, "done DELETE FROM a", 1},
		{"denied", false, nil, "petrova denied", 0},
		{"the person is off the list", true, []string{service}, "error -32600: forbidden: the access of dev through webui ended while the call waited; nothing was done", 0},
		{"the chat has no access any more", true, []string{dev, chat("webui", `"llm"`, "")}, "error -32600: forbidden: the access of dev through webui ended", 0},
		{"the chat is off the list", true, []string{dev}, "error -32600: unauthorized: the access of this token ended while the call waited", 0},
	} {
		t.Run(x.name, func(t *testing.T) {
			d, s := open(t)
			id := ask(t, d)
			a := d.call(t.Context(), t, 2, with("DELETE FROM a", id), fromChat...)
			if m := a.next(t); m["method"] != "notifications/progress" {
				t.Fatalf("the call does not wait: %v", m)
			}
			if x.then != nil {
				s.change(t, x.then...)
			}
			d.b.decideWaiting(id, "petrova", x.allow, nil)
			if text, _ := a.last(t); !strings.Contains(text, x.says) {
				t.Errorf("the answer: %s\nwant %q", text, x.says)
			}
			if n := d.b.went(); n != x.ran {
				t.Errorf("%d actions, want %d", n, x.ran)
			}
			for _, r := range d.b.envelopes() {
				var a gateway.Action
				json.Unmarshal(r.Body, &a)
				if a.Agent != "dev" || a.Via != "webui" {
					t.Errorf("%s: %q through %q", r.Step, a.Agent, a.Via)
				}
			}
		})
	}
	// Срок ожидания вышел, а не решил никто: агенту сказано, что делать.
	t.Run("nobody decides", func(t *testing.T) {
		d, _ := open(t)
		id := ask(t, d)
		a := d.call(t.Context(), t, 2, with("DELETE FROM a", id), append(slices.Clone(fromChat[:3]), WaitHeader+": 1")...)
		if text, _ := a.last(t); !strings.Contains(text, "nobody has decided") || d.b.went() != 0 {
			t.Errorf("%s; %d actions", text, d.b.went())
		}
	})
	// Спросил в чате, а продолжил в Claude Code: запрос — человека, а не чата.
	t.Run("asked in the chat, repeated with one's own token", func(t *testing.T) {
		d, _ := open(t)
		id := ask(t, d)
		d.b.decideWaiting(id, "petrova", true, nil)
		text, _ := d.call(t.Context(), t, 2, with("DELETE FROM a", id), streams, "Authorization: Bearer tok-dev").last(t)
		if text != "done DELETE FROM a" {
			t.Fatal(text)
		}
		all := d.b.envelopes()
		var first, last gateway.Action
		json.Unmarshal(all[0].Body, &first)
		json.Unmarshal(all[len(all)-1].Body, &last)
		if first.Via != "webui" || last.Via != "" || last.Outcome != "committed" {
			t.Errorf("asked through %q, done through %q: %s", first.Via, last.Via, last.Outcome)
		}
	})
}

// Поля строк журнала не разделяют памяти: у двух строк одного вызова — свои.
func TestCallerWith(t *testing.T) {
	c := caller{agent: "ivanov", via: "webui"}
	a, b := c.with("x", 1), c.with("y", 2)
	if fmt.Sprint(a) != "[agent ivanov via webui x 1]" || fmt.Sprint(b) != "[agent ivanov via webui y 2]" {
		t.Errorf("%v, %v", a, b)
	}
	if got := fmt.Sprint(caller{agent: "kim"}.with("x", 1)); got != "[agent kim x 1]" {
		t.Error(got)
	}
	if viaOf(context.Background()) != "" || viaOf(withVia(context.Background(), "webui")) != "webui" {
		t.Error("viaOf")
	}
}
