package mcpcore

// Сколько соединений с системой открыто у агентов разом (places.go; DECISIONS, п. 172).

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// system — система, которая видит все соединения к себе: чьи открыты и сколько их было
// разом.
type system struct {
	mu   sync.Mutex
	open []string
	most int
}

func (s *system) who() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(slices.Sorted(slices.Values(s.open)), " ")
}

// placedAdapter — агент name этой системы: вызов открывает соединение, actions — нет.
type placedAdapter struct {
	*fakeAdapter
	name string
	of   *system
	took time.Duration // сколько идёт вызов
}

func (a *placedAdapter) Call(ctx context.Context, name string, args json.RawMessage) (string, error) {
	if name == "actions" {
		return `{}`, nil
	}
	a.of.mu.Lock()
	if !slices.Contains(a.of.open, a.name) {
		a.of.open = append(a.of.open, a.name)
		a.of.most = max(a.of.most, len(a.of.open))
	}
	a.of.mu.Unlock()
	time.Sleep(a.took)
	return a.fakeAdapter.Call(ctx, name, args)
}

func (a *placedAdapter) Close() {
	a.of.mu.Lock()
	a.of.open = slices.DeleteFunc(a.of.open, func(n string) bool { return n == a.name })
	a.of.mu.Unlock()
	a.fakeAdapter.Close()
}

// placedHTTP — дверь к system для агентов names, с соединением не больше чем у most разом.
func placedHTTP(names []string, most int, took time.Duration, g *gate) (*testHTTP, *system) {
	sys := &system{}
	var agents []HTTPAgent
	for _, n := range names {
		agents = append(agents, HTTPAgent{Name: n, Token: sha256.Sum256([]byte("tok-" + n))})
	}
	h := NewHTTP(HTTPConfig{Agents: agents, IdleClose: time.Minute, MaxOpen: most, Core: func(agent string) *Core {
		return New(Config{}, &placedAdapter{&fakeAdapter{gate: g}, agent, sys, took})
	}})
	return &testHTTP{h: h}, sys
}

func (th *testHTTP) call(ctx context.Context, agent, tool, args string) *httptest.ResponseRecorder {
	body, hdr := modernCall(tool, args)
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, MCPPath, strings.NewReader(body))
	for _, h := range append(hdr, "Authorization: Bearer tok-"+agent) {
		k, v, _ := strings.Cut(h, ": ")
		r.Header.Add(k, v)
	}
	w := httptest.NewRecorder()
	th.h.ServeHTTP(w, r)
	return w
}

// ⭐ Агентов больше, чем можно соединений: лишнего не открывается, закрывается то, что
// простояло дольше всех, и отказа не получает никто.
func TestConnectionsOfManyAgents(t *testing.T) {
	th, sys := placedHTTP([]string{"a", "b", "c", "d"}, 2, 0, nil)
	now := time.Now()
	th.h.now = func() time.Time { now = now.Add(time.Second); return now }
	for _, c := range []struct{ agent, tool, want string }{
		{"a", "query", "a"}, {"b", "query", "a b"}, {"a", "query", "a b"},
		{"c", "query", "a c"}, // b молчит дольше
		{"d", "query", "c d"}, {"a", "query", "a d"},
		{"b", "actions", "a"}, // место понадобилось, а соединение — нет: его не держат
		{"c", "query", "a c"}, {"d", "query", "c d"},
	} {
		if w := th.call(t.Context(), c.agent, c.tool, `{}`); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "error") {
			t.Errorf("%s: %d %s", c.agent, w.Code, w.Body.String())
		}
		if got := sys.who(); got != c.want {
			t.Errorf("after %s %s the connections are of %q, want %q", c.agent, c.tool, got, c.want)
		}
	}
	// Простояли свой срок — мест столько же, сколько было.
	now = now.Add(time.Hour)
	th.h.CloseIdle()
	if sys.who() != "" || len(th.h.places) != 0 {
		t.Errorf("an hour later: %q, %d places held", sys.who(), len(th.h.places))
	}
}

// ⭐ Соединение, по которому идёт вызов, не закрывается: другой агент ждёт, пока вызов
// кончится, и получает место сразу. Ждать он готов не вечно, и ушедшего клиента не держат.
func TestConnectionsWhileACallRuns(t *testing.T) {
	g := newGate()
	th, sys := placedHTTP([]string{"a", "b", "c"}, 1, 0, g)
	long := make(chan *httptest.ResponseRecorder, 1)
	go func() { long <- th.call(t.Context(), "a", "query", `{"sql":"SELECT pg_sleep(60)"}`) }()
	<-g.in
	next := make(chan *httptest.ResponseRecorder, 1)
	go func() { next <- th.call(t.Context(), "b", "query", `{}`) }()
	for th.h.crowd.Load() != 1 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	if sys.who() != "a" {
		t.Fatalf("connections of %q while the call of a runs", sys.who())
	}
	// Третий ушёл, не дождавшись.
	ctx, leave := context.WithCancel(t.Context())
	gone := make(chan *httptest.ResponseRecorder, 1)
	go func() { gone <- th.call(ctx, "c", "query", `{}`) }()
	for th.h.crowd.Load() != 2 {
		time.Sleep(time.Millisecond)
	}
	leave()
	waitPost(t, gone)
	g.out <- struct{}{}
	for _, ch := range []chan *httptest.ResponseRecorder{long, next} {
		if w := waitPost(t, ch); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "error") {
			t.Errorf("%d %s", w.Code, w.Body.String())
		}
	}
	if sys.who() != "b" || sys.most != 1 || th.h.crowd.Load() != 0 {
		t.Errorf("after all: connections of %q, %d at once, %d waiting", sys.who(), sys.most, th.h.crowd.Load())
	}

	// Не дождался — отказ, который говорит почему; очередь агента свободна.
	defer func(was time.Duration) { placeWait = was }(placeWait)
	placeWait = 30 * time.Millisecond
	go func() { long <- th.call(t.Context(), "a", "query", `{"sql":"SELECT pg_sleep(60)"}`) }()
	<-g.in
	if w := th.call(t.Context(), "b", "query", `{}`); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "other agents have held all the connections") {
		t.Errorf("%d %s", w.Code, w.Body.String())
	}
	// Служба останавливается — ждущий не начинается.
	placeWait = time.Minute
	go func() { next <- th.call(t.Context(), "b", "query", `{}`) }()
	for th.h.crowd.Load() != 1 {
		time.Sleep(time.Millisecond)
	}
	th.h.Drain()
	if w := waitPost(t, next); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "shutting down") {
		t.Errorf("%d %s", w.Code, w.Body.String())
	}
	g.out <- struct{}{}
	waitPost(t, long)
	th.h.Close()
	if sys.who() != "" || len(th.h.places) != 0 {
		t.Errorf("closed: %q, %d places held", sys.who(), len(th.h.places))
	}
}

// ⭐ Агент, у которого вызовы стоят друг за другом, места у других не держит: кончился один — идёт
// тот, кто ждёт соединения, а не следующий вызов того же агента.
func TestConnectionsGoRoundInACrowd(t *testing.T) {
	g := newGate()
	th, sys := placedHTTP([]string{"a", "b"}, 1, 0, g)
	slow := `{"sql":"SELECT pg_sleep(60)"}`
	var wg sync.WaitGroup
	call := func(agent, args string) {
		wg.Go(func() {
			if w := th.call(t.Context(), agent, "query", args); w.Code != http.StatusOK {
				t.Errorf("%s: %d %s", agent, w.Code, w.Body.String())
			}
		})
	}
	call("a", slow)
	<-g.in
	call("a", slow) // ждёт своей очереди за первым
	s := th.h.session("a")
	for len(s.slots) != 2 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	call("b", slow)
	for th.h.crowd.Load() != 1 {
		time.Sleep(time.Millisecond)
	}
	g.out <- struct{}{} // первый вызов a кончился
	<-g.in
	if sys.who() != "b" {
		t.Errorf("the connection is of %q: the call of b was waiting before the second one of a", sys.who())
	}
	for range 2 {
		g.out <- struct{}{}
		select {
		case <-g.in:
		case <-time.After(50 * time.Millisecond): // последний
		}
	}
	wg.Wait()
	th.h.Close()
}

// Сколько бы агентов ни звало разом, соединений не больше, чем можно, отвечают всем, и под
// конец ни одно место не потеряно.
func TestConnectionsUnderARandomLoad(t *testing.T) {
	var names []string
	for i := range 30 {
		names = append(names, fmt.Sprint("p", i))
	}
	th, sys := placedHTTP(names, 4, time.Millisecond, nil)
	var wg sync.WaitGroup
	for i, n := range names {
		wg.Go(func() {
			r := rand.New(rand.NewPCG(uint64(i), 1))
			for range 20 {
				tool := "query"
				if r.IntN(5) == 0 {
					tool = "actions"
				}
				if w := th.call(t.Context(), n, tool, `{}`); w.Code != http.StatusOK {
					t.Errorf("%s: %d %s", n, w.Code, w.Body.String())
				}
				time.Sleep(time.Duration(r.IntN(3)) * time.Millisecond)
			}
		})
	}
	wg.Wait()
	if sys.most != 4 {
		t.Errorf("%d connections at once, want 4", sys.most)
	}
	if n := len(strings.Fields(sys.who())); n != len(th.h.places) || n > 4 {
		t.Errorf("%d connections are open, %d places held", n, len(th.h.places))
	}
	th.h.Close()
	if sys.who() != "" || len(th.h.places) != 0 {
		t.Errorf("closed: %q, %d places held", sys.who(), len(th.h.places))
	}
}

// Без предела у каждого агента своё соединение, как раньше.
func TestConnectionsWithoutALimit(t *testing.T) {
	th, sys := placedHTTP([]string{"a", "b", "c"}, 0, 0, nil)
	for _, n := range []string{"a", "b", "c"} {
		if w := th.call(t.Context(), n, "query", `{}`); w.Code != http.StatusOK {
			t.Errorf("%d %s", w.Code, w.Body.String())
		}
	}
	if sys.who() != "a b c" {
		t.Errorf("connections of %q", sys.who())
	}
	th.h.Close()
}
