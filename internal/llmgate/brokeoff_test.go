package llmgate

// Личное, которое МОГЛО уйти (P-1068): ответа от облака нет, и вопрос в том, начал
// ли шлюз отправлять запрос. Не начал — соединения не было — личное осталось у
// шлюза. Начал — оно могло дойти: исход другой, тревога и счёт — как у ушедшего.

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// brokeAsk — вопрос с ИИН; calmAsk — без личного: им открывают соединение в запас.
const (
	brokeAsk = `{"model":"gpt-test","messages":[{"role":"user","content":"Письмо клиенту с ИИН ` + testIIN + `"}]}`
	calmAsk  = `{"model":"gpt-test","messages":[{"role":"user","content":"Здравствуйте"}]}`
)

// brokeBench — шлюз с настоящим транспортом и маршрутом /cloud без своей модели.
func brokeBench(t *testing.T, w *watchExposed, upstream string, opts ...func(*Config, *http.Transport)) *bench {
	t.Helper()
	tr := NewTransport()
	tr.Proxy = nil // посредник машины, на которой идут тесты, — не облако
	return newBench(t, nil, w.opt, func(c *Config) {
		c.Transport = tr
		c.Routes = []Route{{Path: "/cloud", API: APIOpenAI, Upstream: mustURL(upstream + "/v1")}}
		for _, o := range opts {
			o(c, tr)
		}
	})
}

// send — вопрос body через шлюз; ctx — терпение клиента. 0 — клиент ушёл.
func (b *bench) send(ctx context.Context, body string) int {
	b.t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.front.URL+"/cloud/chat/completions", strings.NewReader(body))
	if err != nil {
		b.t.Fatal(err)
	}
	req.Header.Set("x-es-user", "ivanov")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		if ctx.Err() == nil {
			b.t.Fatal(err)
		}
		return 0
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// talker — API на голом соединении, которое решает, что делать с n-м запросом
// (с единицы, по всем соединениям): вернуть true — соединение жить дальше.
type talker struct {
	net.Listener
	asked atomic.Int64
}

func newTalker(t *testing.T, on func(n int64, c net.Conn) bool) *talker {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	a := &talker{Listener: l}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for r := bufio.NewReader(c); ; {
					req, err := http.ReadRequest(r)
					if err != nil {
						return
					}
					_, _ = io.Copy(io.Discard, req.Body)
					if !on(a.asked.Add(1), c) {
						return
					}
				}
			}()
		}
	}()
	return a
}

func (a *talker) url() string { return "http://" + a.Addr().String() }

// goAway — облако HTTP/2, которое берёт запрос целиком и отвечает «ничего не
// принято» (GOAWAY), а порт закрывает: повторить запрос негде.
func goAway(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		l.Close()
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}})
		defer tc.Close()
		r := bufio.NewReader(tc)
		_, _ = io.ReadFull(r, make([]byte, 24)) // «PRI * HTTP/2.0…»
		_, _ = tc.Write([]byte{0, 0, 0, 4, 0, 0, 0, 0, 0})
		for { // кадры до конца тела запроса
			h := make([]byte, 9)
			if _, err := io.ReadFull(r, h); err != nil {
				return
			}
			_, _ = io.CopyN(io.Discard, r, int64(h[0])<<16|int64(h[1])<<8|int64(h[2]))
			if h[3] == 0 && h[4]&1 != 0 {
				break
			}
		}
		_, _ = tc.Write([]byte{0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}) // последний поток 0, NO_ERROR
		time.Sleep(time.Second)
	}()
	return "https://" + l.Addr().String()
}

// ⭐ P-1068. В каждом случае: исход в квитанции, тревога, показатели.
func TestPrivateDataThatMayHaveLeft(t *testing.T) {
	refused := func(t *testing.T) string { // порт, который никто не слушает
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return "http://" + l.Addr().String()
	}
	for _, c := range []struct {
		name string
		// ask задаёт вопрос с личным шлюзу, который сам же и строит.
		ask                func(t *testing.T, w *watchExposed) *bench
		outcome            string
		tries              int
		alarms, failed, to float64 // тревог; esgate_upstream_failures_total; esgate_private_to_cloud_requests_total
	}{
		{"the port is closed", func(t *testing.T, w *watchExposed) *bench {
			b := brokeBench(t, w, refused(t))
			b.send(t.Context(), brokeAsk)
			return b
		}, "upstream-unreachable", 0, 0, 1, 0},
		{"the name is not found", func(t *testing.T, w *watchExposed) *bench {
			b := brokeBench(t, w, "http://cloud.invalid", func(_ *Config, tr *http.Transport) {
				tr.DialContext = (&net.Dialer{Resolver: &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
					return nil, errors.New("no name server")
				}}}).DialContext
			})
			b.send(t.Context(), brokeAsk)
			return b
		}, "upstream-unreachable", 0, 0, 1, 0},
		{"the certificate is a stranger's", func(t *testing.T, w *watchExposed) *bench {
			cloud := http2Cloud(t, NewTransport(), answerWith("ок"))
			b := brokeBench(t, w, cloud.URL)
			b.send(t.Context(), brokeAsk)
			return b
		}, "upstream-unreachable", 0, 0, 1, 0},
		{"the cloud read the request and closed the connection", func(t *testing.T, w *watchExposed) *bench {
			b := brokeBench(t, w, newTalker(t, func(int64, net.Conn) bool { return false }).url())
			b.send(t.Context(), brokeAsk)
			return b
		}, "upstream-broke-off", 0, 1, 1, 1},
		{"the same over HTTP/2", func(t *testing.T, w *watchExposed) *bench {
			tr := NewTransport()
			tr.Proxy = nil
			var proto atomic.Value
			var cloud *httptest.Server
			cloud = http2Cloud(t, tr, func(_ http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				proto.Store(r.Proto)
				cloud.CloseClientConnections()
			})
			b := brokeBench(t, w, cloud.URL, func(c *Config, _ *http.Transport) { c.Transport = tr })
			b.send(t.Context(), brokeAsk)
			if proto.Load() != "HTTP/2.0" {
				t.Errorf("the cloud was asked over %v", proto.Load())
			}
			return b
		}, "upstream-broke-off", 0, 1, 1, 1},
		{"the first try broke off, and the second found no connection", func(t *testing.T, w *watchExposed) *bench {
			var a *talker
			a = newTalker(t, func(n int64, c net.Conn) bool {
				if n == 1 {
					_, _ = io.WriteString(c, rawAnswer)
					return true
				}
				a.Close()
				return false
			})
			b := brokeBench(t, w, a.url())
			if code := b.send(t.Context(), calmAsk); code != http.StatusOK {
				t.Fatalf("the question before: %d", code)
			}
			b.send(t.Context(), brokeAsk)
			if n := a.asked.Load(); n != 2 {
				t.Errorf("the cloud got %d requests, want 2", n)
			}
			return b
		}, "upstream-broke-off", 2, 1, 1, 1},
		{"HTTP/2 gave the request back, and there is no new connection", func(t *testing.T, w *watchExposed) *bench {
			tr := NewTransport()
			tr.Proxy = nil
			cert := http2Cloud(t, tr, answerWith("ок")).TLS.Certificates[0]
			b := brokeBench(t, w, goAway(t, cert), func(c *Config, _ *http.Transport) { c.Transport = tr })
			b.send(t.Context(), brokeAsk)
			return b
		}, "upstream-broke-off", 0, 1, 1, 1},
		{"the old connection was dead before a byte went, and there is no new one", func(t *testing.T, w *watchExposed) *bench {
			var gone atomic.Bool
			a := newTalker(t, func(_ int64, c net.Conn) bool {
				_, _ = io.WriteString(c, rawAnswer)
				return true
			})
			b := brokeBench(t, w, a.url(), func(_ *Config, tr *http.Transport) {
				dial := tr.DialContext
				tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
					conn, err := dial(ctx, network, addr)
					if err != nil {
						return nil, err
					}
					return &mortal{conn, &gone}, nil
				}
			})
			if code := b.send(t.Context(), calmAsk); code != http.StatusOK {
				t.Fatalf("the question before: %d", code)
			}
			gone.Store(true)
			a.Close()
			b.send(t.Context(), brokeAsk)
			if n := a.asked.Load(); n != 1 {
				t.Errorf("the cloud got %d requests, want 1", n)
			}
			return b
		}, "upstream-unreachable", 0, 0, 1, 0},
		{"the client left while the cloud was thinking", func(t *testing.T, w *watchExposed) *bench {
			ctx, leave := context.WithCancel(t.Context())
			b := brokeBench(t, w, newTalker(t, func(_ int64, c net.Conn) bool {
				leave()
				_, _ = c.Read(make([]byte, 1)) // пока шлюз не закроет
				return false
			}).url())
			if code := b.send(ctx, brokeAsk); code != 0 {
				t.Errorf("the client got %d", code)
			}
			return b
		}, "client-gone", 0, 1, 0, 1},
		{"the client left before there was a connection", func(t *testing.T, w *watchExposed) *bench {
			ctx, leave := context.WithCancel(t.Context())
			b := brokeBench(t, w, refused(t), func(_ *Config, tr *http.Transport) {
				tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
					leave()
					<-ctx.Done()
					return nil, ctx.Err()
				}
			})
			if code := b.send(ctx, brokeAsk); code != 0 {
				t.Errorf("the client got %d", code)
			}
			return b
		}, "not-forwarded", 0, 0, 0, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			var w watchExposed
			b := c.ask(t, &w)
			eventually(t, "the gateway is done with the request", func() bool { return b.g.stats.inFlight.Load() == 0 })
			recs := b.chain()
			q, a := recs[len(recs)-2].Request, recs[len(recs)-1].Response
			if a.Error != c.outcome || a.Status != 0 || a.Tries != c.tries || a.Req != q.Req {
				t.Errorf("the outcome: %q, status %d, tries %d; want %q, 0, %d", a.Error, a.Status, a.Tries, c.outcome, c.tries)
			}
			if kinds(q.Exposed) != "iin 1" || kinds(a.Exposed) != "iin 1" {
				t.Errorf("found: %q in the question, %q in the body", kinds(q.Exposed), kinds(a.Exposed))
			}
			x := w.all()
			if len(x) != int(c.alarms) || len(x) == 1 && (x[0].Req != q.Req || x[0].BrokeOff != (c.outcome == "upstream-broke-off")) {
				t.Errorf("alarms, want %v: %+v", c.alarms, x)
			}
			failed, to, iin := gateMetric(b.g, "esgate_upstream_failures_total", "/cloud"), metricOf(b.g.Metrics(), "esgate_private_to_cloud_requests_total"), gateMetric(b.g, "esgate_private_to_cloud_total", "iin")
			if failed != c.failed || to != c.to || iin != c.to {
				t.Errorf("counters: %v failures, %v requests with private data, %v with an iin; want %v, %v, %v", failed, to, iin, c.failed, c.to, c.to)
			}
		})
	}
}

// Запрос к своей модели из офиса не выходил: оборвался он или нет, личное в нём
// осталось у себя, и тревоги нет. Исход тот же, что у облака.
func TestAnOwnModelThatBreaksOffRaisesNoAlarm(t *testing.T) {
	for name, route := range map[string]func(own string) Route{
		"private data went to the own model": func(own string) Route {
			return Route{Path: "/cloud", API: APIOpenAI, Upstream: mustURL("http://cloud.invalid/v1"), Private: mustURL(own + "/v1")}
		},
		"a route to the own model": func(own string) Route {
			return Route{Path: "/cloud", API: APIOpenAI, Upstream: mustURL(own + "/v1"), Local: true}
		},
	} {
		t.Run(name, func(t *testing.T) {
			var w watchExposed
			own := newTalker(t, func(int64, net.Conn) bool { return false })
			b := brokeBench(t, &w, "http://unused.invalid", func(c *Config, _ *http.Transport) { c.Routes = []Route{route(own.url())} })
			b.send(t.Context(), brokeAsk)
			recs := b.chain()
			if own.asked.Load() != 1 || recs[1].Response.Error != "upstream-broke-off" || len(w.all()) != 0 || metricOf(b.g.Metrics(), "esgate_private_to_cloud_requests_total") != 0 {
				t.Errorf("asked %d times; %+v; alarms %+v", own.asked.Load(), recs[1].Response, w.all())
			}
			if n := gateMetric(b.g, "esgate_upstream_failures_total", "/cloud"); n != 1 {
				t.Errorf("%v failures, want 1", n)
			}
		})
	}
}

// Облако спрашивают снова и снова (when_down): первая попытка оборвалась, до других
// дело не дошло — соединения больше нет. Исход — «мог дойти»: первая могла.
func TestDownTheFirstTryMayHaveLeft(t *testing.T) {
	b := newDownBench(t, noRules)
	b.times(func(d *downTimes) { d.agents = 200 * time.Millisecond })
	b.cloud.behave(func(http.ResponseWriter, *http.Request) {
		b.net.Store(netRefused)
		panic(http.ErrAbortHandler)
	})
	code, raw := b.claude("s")
	want(t, "an agent", "own", code, raw)
	p := b.pairs()
	if x := p[0].a; len(p) != 2 || b.cloud.asked.Load() != 1 || x.Error != "upstream-broke-off" || x.Status != 0 || x.Tries < 2 {
		t.Errorf("the cloud was asked %d times; the attempt: %+v", b.cloud.asked.Load(), x)
	}
}
