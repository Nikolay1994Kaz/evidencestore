package llmgate

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/quietlog"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// rawRequest шлёт запрос байтами, как есть (клиент Go сам правит Connection),
// и отдаёт код ответа.
func rawRequest(t *testing.T, front, req string) int {
	t.Helper()
	u, err := url.Parse(front)
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(c, req); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// ⭐ P-733: заголовок, названный клиентом в Connection, до API не доходит —
// и шлюз его не читает. Обычный JSON с «Content-Encoding: gzip» и
// «Connection: Content-Encoding» API получало без заголовка и отвечало на
// вопрос, а в подписанной квитанции стояло «сжато, не прочитано».
func TestHeadersNamedInConnectionAreNotRead(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	var headers []http.Header
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies, headers = append(bodies, string(body)), append(headers, r.Header.Clone())
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"content":[{"type":"text","text":"the answer"}],"stop_reason":"end_turn"}`)
	})
	body := `{"model":"claude-test","max_tokens":10,"messages":[{"role":"user","content":"THE-REAL-QUESTION"}]}`
	send := func(hdr string) int {
		return rawRequest(t, b.front.URL, "POST "+msgPath+" HTTP/1.1\r\nHost: gate\r\nContent-Type: application/json\r\n"+hdr+fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(body), body))
	}
	for _, hdr := range []string{
		"x-es-user: ivanov\r\nContent-Encoding: gzip\r\nConnection: Content-Encoding\r\n",
		"x-es-user: ivanov\r\nContent-Encoding: gzip\r\nConnection: close,  content-encoding , x-extra\r\nX-Extra: 1\r\n",
		"x-es-user: ivanov\r\nContent-Encoding: gzip\r\nConnection: close\r\nConnection: Content-Encoding\r\n",
		"x-es-user: ivanov\r\n" + headerSession + ": sess-1\r\nConnection: " + headerSession + "\r\n",
	} {
		if code := send(hdr); code != 200 {
			t.Fatalf("%q: %d", hdr, code)
		}
	}
	// Квитанции запросов по порядку (исход прошлого запроса ложится и после
	// квитанции следующего).
	asked := func() (out []requestBody) {
		for _, r := range b.chain() {
			if r.Step == StepRequest {
				out = append(out, r.Request)
			}
		}
		return out
	}
	recs := asked()
	if len(recs) != 4 || len(bodies) != 4 {
		t.Fatalf("%d request receipts, %d requests at the API", len(recs), len(bodies))
	}
	for i := 0; i < 4; i++ {
		q := recs[i]
		if q.Encoding != "" || q.Unparsed || q.Prompt != "THE-REAL-QUESTION" || q.Session != "" {
			t.Errorf("request %d: the receipt says encoding %q, unparsed %v, prompt %q, session %q", i, q.Encoding, q.Unparsed, q.Prompt, q.Session)
		}
		if h := headers[i]; bodies[i] != body || h.Get("Content-Encoding") != "" || h.Get("X-Extra") != "" || h.Get(headerSession) != "" {
			t.Errorf("request %d: the API got %q with %v", i, bodies[i], h)
		}
	}
	// Заголовок без упоминания в Connection читается, как раньше.
	if code := send("x-es-user: ivanov\r\nContent-Encoding: gzip\r\n"); code != 200 {
		t.Fatal(code)
	}
	if q := asked()[4]; q.Encoding != "gzip" || !q.Unparsed || headers[4].Get("Content-Encoding") != "gzip" {
		t.Errorf("a body named compressed end to end: receipt %+v, the API got %q", q, headers[4].Get("Content-Encoding"))
	}
	// Имя отправителя, названное в Connection, — не имя: запрос не уходит.
	if code := send("x-es-user: ivanov\r\nConnection: x-es-user\r\n"); code != 403 || len(bodies) != 5 {
		t.Errorf("the sender's name as a hop header: %d, %d requests at the API", code, len(bodies))
	}
	// TE посредник разбирает сам: остаётся. Upgrade снимается: других протоколов
	// шлюз не передаёт.
	if code := send("x-es-user: ivanov\r\nTE: trailers\r\nConnection: TE\r\n"); code != 200 || headers[5].Get("Te") != "trailers" {
		t.Errorf("TE: %d, the API got %v", code, headers[5])
	}
	for i, hdr := range []string{"Upgrade: websocket\r\nConnection: Upgrade\r\n", "Upgrade: \xff\r\nConnection: upgrade\r\n", "Upgrade: h2c\r\n"} {
		if code := send("x-es-user: ivanov\r\n" + hdr); code != 200 || headers[6+i].Get("Upgrade") != "" || headers[6+i].Get("Connection") != "" {
			t.Errorf("%q: %d, the API got %v", hdr, code, headers[6+i])
		}
	}
}

// lockedBuffer — журнал теста: шлюз пишет в него из своих горутин.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// P-734: о том, кого шлюз не знает, в журнале не строка на запрос: первые
// quietlog.First за минуту — как есть, остальные — одной строкой со счётом. Иначе
// любой, кто дотянулся до порта, заполняет том, где лежат и квитанции.
func TestStrangersDoNotFillTheLog(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{"data":[]}`) }, func(c *Config) { c.Now = clock })
	log := &lockedBuffer{}
	b.g.log = slog.New(slog.NewTextHandler(log, nil))
	lines := func(part string) int { return strings.Count(log.String(), part) }
	for i := 0; i < quietlog.First+30; i++ {
		if resp, _ := b.post(msgPath, `{}`, nil); resp.StatusCode != 403 {
			t.Fatal(resp.StatusCode)
		}
	}
	for i := 0; i < 7; i++ { // список моделей без имени — туда же
		resp, err := http.Get(b.front.URL + "/openai/models")
		if err != nil || resp.StatusCode != 200 {
			t.Fatal(resp, err)
		}
		resp.Body.Close()
	}
	if n := lines("a request without a sender name is refused"); n != quietlog.First || lines("msg=models") != 0 || lines("more requests") != 0 {
		t.Fatalf("%d lines of refusals, %d of models, %d of the count:\n%s", n, lines("msg=models"), lines("more requests"), log.String())
	}
	// С именем — как раньше, строка на запрос.
	req, _ := http.NewRequest("GET", b.front.URL+"/openai/models", nil)
	req.Header.Set("x-es-user", "ivanov")
	for i := 0; i < 3; i++ {
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	if n := lines("msg=models user=ivanov"); n != 3 {
		t.Errorf("%d lines of a named model list, want 3", n)
	}
	// Через минуту — счёт пропущенных и снова первые строки.
	mu.Lock()
	now = now.Add(quietlog.Every)
	mu.Unlock()
	b.post(msgPath, `{}`, nil)
	if lines("more requests") != 1 || !strings.Contains(log.String(), "requests=37 ") || lines("a request without a sender name is refused") != quietlog.First+1 {
		t.Errorf("after a minute:\n%s", log.String())
	}
	mu.Lock()
	now = now.Add(quietlog.Every)
	mu.Unlock()
	b.post(msgPath, `{}`, nil)
	if lines("more requests") != 1 {
		t.Errorf("a minute with nothing left out is counted too:\n%s", log.String())
	}
}

// Список моделей спрашивают и без имени. API оборвал ответ или не отвечает вовсе — строк об
// этом у незнакомых тоже не больше quietlog.First за минуту, а того, кто назвался, видно всего.
func TestStrangersDoNotFillTheLogWithFailedLists(t *testing.T) {
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		io.WriteString(w, `{"data":[`)
	})
	log := &logLines{}
	gate := func() string { // свежий шлюз: журнал тот же, счёт с нуля
		g, err := New(b.g.cfg, slog.New(slog.NewTextHandler(log, nil)))
		if err != nil {
			t.Fatal(err)
		}
		front := httptest.NewServer(g)
		t.Cleanup(front.Close)
		return front.URL
	}
	list := func(front string, n int, name string) {
		for range n {
			req, _ := http.NewRequest("GET", front+"/openai/models", nil)
			if name != "" {
				req.Header.Set("x-es-user", name)
			}
			if resp, err := http.DefaultClient.Do(req); err == nil {
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}
	}
	list(gate(), quietlog.First+30, "")
	if n := log.count("read error during body copy"); n != quietlog.First {
		t.Errorf("%d lines of answers that broke off, want %d", n, quietlog.First)
	}
	const failed = "the request did not get an answer from the model API"
	b.up.Close()
	front := gate()
	list(front, quietlog.First+30, "")
	n := log.count(failed)
	if n == 0 || n > quietlog.First {
		t.Errorf("%d lines of lists that did not come, want 1 to %d", n, quietlog.First)
	}
	if list(front, 3, "ivanov"); log.count(failed) != n+3 {
		t.Errorf("%d lines of three lists of a named person, want 3", log.count(failed)-n)
	}
}

// Тот, кого шлюз знает и не пускает — токен, чей срок вышел, агент без хозяина, человек без
// доступа, тот, кого назвал чат, а в списке его нет, — журнала тоже не заполняет. Счёт у таких
// строк свой: поток чужих их не прячет.
func TestThoseTurnedAwayDoNotFillTheLog(t *testing.T) {
	tokens, sums := map[string]string{}, map[string]string{}
	for _, who := range []string{"old", "orphan", "kim", "webui"} {
		tokens[who], sums[who] = users.NewToken()
	}
	path := filepath.Join(t.TempDir(), "users.json")
	if err := os.WriteFile(path, []byte(`{"users": [
	  {"name": "old", "token_sha256": "`+sums["old"]+`", "access": ["llm"], "expires": "2020-01-01T00:00:00Z"},
	  {"name": "orphan", "token_sha256": "`+sums["orphan"]+`", "access": ["llm"], "owner": "nobody"},
	  {"name": "kim", "token_sha256": "`+sums["kim"]+`", "access": ["pg-shop"]},
	  {"name": "webui", "token_sha256": "`+sums["webui"]+`", "access": ["llm"], "vouches": "X-User-Email", "from": ["127.0.0.1"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := users.Load(path, users.Options{Service: "llm"})
	if err != nil {
		t.Fatal(err)
	}
	b := newBench(t, plainAPI, func(c *Config) { c.Users, c.TokenHeader = list, "x-es-token" })
	log := b.logTo()
	for range quietlog.First + 5 {
		b.post(msgPath, askBody, nil) // чужой
	}
	kinds := map[string]string{"old": "a request with a token past its term is refused", "orphan": "an agent nobody answers for is refused",
		"kim": "a person without access to this gateway is refused", "webui": "a request a service vouched for is refused"}
	for who, line := range kinds {
		if resp, _ := b.post(msgPath, askBody, map[string]string{"x-es-token": tokens[who], "X-User-Email": "stranger@office.example"}); resp.StatusCode != http.StatusForbidden || log.count(line) != 1 {
			t.Errorf("%s: %d, %d lines after a flood of strangers, want 403 and 1", who, resp.StatusCode, log.count(line))
		}
	}
	for who, line := range kinds {
		for range quietlog.First {
			b.post(msgPath, askBody, map[string]string{"x-es-token": tokens[who], "X-User-Email": "stranger@office.example"})
		}
		said := 0
		for _, l := range kinds {
			said += log.count(l)
		}
		if said != quietlog.First {
			t.Errorf("%d lines of those turned away after a flood of %s (%d of %q), want %d", said, who, log.count(line), line, quietlog.First)
		}
	}
	if n := log.count("a request without a personal token is refused"); n != quietlog.First {
		t.Errorf("%d lines of strangers, want %d", n, quietlog.First)
	}
}
