package llmgate

// Соединения шлюза с API модели (NewTransport, pass): что из их обрывов —
// недоступность, а что — нет (down.go; P-1066, P-1067). И список моделей, пока
// облако недоступно.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// relay — посредник TCP перед сервером: freeze — дальше не идёт ни байта, а
// соединения открыты, как при пропавшей сети.
type relay struct {
	net.Listener
	to     string
	frozen chan struct{}
	done   chan struct{}
}

func newRelay(t *testing.T, to string) *relay {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &relay{Listener: l, to: to, frozen: make(chan struct{}), done: make(chan struct{})}
	t.Cleanup(func() { close(r.done); l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go r.carry(c)
		}
	}()
	return r
}

func (r *relay) carry(c net.Conn) {
	defer c.Close()
	s, err := net.Dial("tcp", r.to)
	if err != nil {
		return
	}
	defer s.Close()
	pipe := func(dst, src net.Conn) {
		buf := make([]byte, 32<<10)
		for {
			n, err := src.Read(buf)
			select {
			case <-r.frozen:
				<-r.done // сеть пропала: байты ушли в никуда
				return
			default:
			}
			if n > 0 {
				dst.Write(buf[:n])
			}
			if err != nil {
				dst.Close()
				return
			}
		}
	}
	go pipe(s, c)
	pipe(c, s)
}

// http2Cloud — облако по HTTPS и HTTP/2, как настоящие; tr ему верит.
func http2Cloud(t *testing.T, tr *http.Transport, h http.HandlerFunc, opts ...func(*http.Server)) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(h)
	s.EnableHTTP2 = true
	for _, o := range opts {
		o(s.Config)
	}
	s.StartTLS()
	t.Cleanup(s.Close)
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	tr.TLSClientConfig.RootCAs = pool
	return s
}

// ⭐ P-1066: сеть пропала молча под открытым соединением HTTP/2 — ни отказа, ни
// конца. Шлюз узнаёт об этом пингом, и вопрос отвечает своя модель, а не висит,
// пока не сдастся TCP.
func TestDownNetworkGoesSilentUnderAConnection(t *testing.T) {
	tr := NewTransport()
	if tr.HTTP2 == nil || tr.HTTP2.SendPingTimeout != 15*time.Second {
		t.Fatalf("the gateway's transport does not ping a silent HTTP/2 connection: %+v", tr.HTTP2)
	}
	tr.HTTP2.SendPingTimeout, tr.HTTP2.PingTimeout = 200*time.Millisecond, 2*time.Second
	tr.TLSHandshakeTimeout = 2 * time.Second // пинг мог закрыть соединение раньше вопроса — тогда вопрос открывает новое
	var proto atomic.Value
	cloud := http2Cloud(t, tr, func(w http.ResponseWriter, r *http.Request) {
		proto.Store(r.Proto)
		if bytes.Contains([]byte(r.URL.Path), []byte("/chat/")) {
			time.Sleep(700 * time.Millisecond) // дольше срока, после которого идёт пинг: думающая модель — не пропавшая сеть
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"choices":[{"index":0,"message":{"content":"I am cloud"},"finish_reason":"stop"}]}`)
	})
	own := newFakeModel(t, "own")
	line := newRelay(t, cloud.Listener.Addr().String())
	b := newBench(t, nil, func(c *Config) {
		c.Transport = tr
		c.Routes = []Route{{Path: "/cloud", API: APIOpenAI, Upstream: mustURL("https://" + line.Addr().String() + "/v1"),
			Private: mustURL(own.srv.URL + "/v1"), WhenDown: WhenDownLocal}}
	})
	b.g.clouds.times.answer = 300 * time.Millisecond
	ask := func() string {
		resp, raw := b.post("/cloud/chat/completions", downAsk, map[string]string{"x-es-user": "ivanov"})
		return fmt.Sprint(resp.StatusCode, " ", string(raw))
	}
	if got := ask(); !strings.Contains(got, "I am cloud") || proto.Load() != "HTTP/2.0" {
		t.Fatalf("the network is up: %s over %v", got, proto.Load())
	}
	close(line.frozen)
	start := time.Now()
	if got := ask(); !strings.Contains(got, "I am own") {
		t.Fatalf("the network is gone: %s", got)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("the answer took %v", d)
	}
}

// ⭐ P-1067: облако закрывает соединение HTTP/2 (GOAWAY), и запрос, попавший на
// этот миг, оно не приняло. Транспорт повторяет его по новому соединению:
// клиент получает ответ облака, а не отказ и не свою модель.
func TestARequestThatMeetsAClosingConnection(t *testing.T) {
	tr := NewTransport()
	cloud := http2Cloud(t, tr, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		for _, h := range []string{"Idempotency-Key", "X-Idempotency-Key"} {
			if _, ok := r.Header[h]; ok {
				t.Errorf("the model API got a header %s nobody sent", h)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"choices":[{"index":0,"message":{"content":"%d bytes"},"finish_reason":"stop"}]}`, len(body))
	})
	// Первое соединение принимает запрос и отвечает GOAWAY «ничего не принято»;
	// следующие идут к серверу.
	var met atomic.Int64
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	cert := cloud.TLS.Certificates[0]
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			if met.Add(1) > 1 {
				go func() {
					defer c.Close()
					s, err := net.Dial("tcp", cloud.Listener.Addr().String())
					if err != nil {
						return
					}
					defer s.Close()
					go io.Copy(s, c)
					io.Copy(c, s)
				}()
				continue
			}
			go func() {
				tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}})
				defer tc.Close()
				r := bufio.NewReader(tc)
				io.ReadFull(r, make([]byte, 24)) // «PRI * HTTP/2.0…»
				tc.Write([]byte{0, 0, 0, 4, 0, 0, 0, 0, 0})
				for { // кадры до HEADERS
					h := make([]byte, 9)
					if _, err := io.ReadFull(r, h); err != nil {
						return
					}
					io.CopyN(io.Discard, r, int64(h[0])<<16|int64(h[1])<<8|int64(h[2]))
					if h[3] == 1 {
						break
					}
				}
				time.Sleep(100 * time.Millisecond)                                  // тело запроса уже в пути
				tc.Write([]byte{0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}) // GOAWAY, последний поток 0, NO_ERROR
				time.Sleep(time.Second)
			}()
		}
	}()
	b := newBench(t, nil, func(c *Config) {
		c.Transport = tr
		c.Routes = []Route{{Path: "/cloud", API: APIOpenAI, Upstream: mustURL("https://" + l.Addr().String() + "/v1")}}
	})
	resp, raw := b.post("/cloud/chat/completions", downAsk, map[string]string{"x-es-user": "ivanov"})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), fmt.Sprint(len(downAsk), " bytes")) {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	if met.Load() != 2 || metricOf(b.g.Metrics(), "esgate_upstream_failures_total", "route", "/cloud") != 0 {
		t.Errorf("%d connections, want 2; or the metrics count a failure", met.Load())
	}
}

// То же у HTTP/1.1 (LiteLLM и прочие прокси на своей машине): сервер закрыл
// соединение из запаса, приняв на нём запрос и не ответив ни байта.
func TestARequestOnAClosedIdleConnection(t *testing.T) {
	api := newRawModel(t, func(n int) string {
		if n > 0 {
			return ""
		}
		return rawAnswer
	})
	b := newBench(t, nil, func(c *Config) {
		c.Transport = NewTransport()
		c.Routes = []Route{{Path: "/cloud", API: APIOpenAI, Upstream: mustURL(api.url)}}
	})
	for i := range 3 {
		if resp, raw := b.post("/cloud/chat/completions", downAsk, map[string]string{"x-es-user": "ivanov"}); resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d: %d %s", i, resp.StatusCode, raw)
		}
	}
	// Второй ушёл по соединению первого, и сервер его закрыл: ещё раз — по
	// новому. Третьему брать из запаса уже нечего.
	if api.conns.Load() != 3 || api.requests.Load() != 4 {
		t.Errorf("%d connections, %d requests; want 3 and 4: the second is sent once more over a new connection", api.conns.Load(), api.requests.Load())
	}
	b.wait()
	if tries := b.tries(); tries != "[0 2 0]" {
		t.Errorf("tries in the receipts: %v; want 2 at the second", tries)
	}
}

// Ответ начался и оборвался на заголовках: API запрос уже взяло, и второй раз он
// не уходит.
func TestARequestIsNotRepeatedAfterTheFirstByte(t *testing.T) {
	api := newRawModel(t, func(n int) string {
		if n > 0 {
			return "HTTP/1.1 200 OK\r\nContent-Ty"
		}
		return rawAnswer
	})
	b := newBench(t, nil, func(c *Config) {
		c.Transport = NewTransport()
		c.Routes = []Route{{Path: "/cloud", API: APIOpenAI, Upstream: mustURL(api.url)}}
	})
	for i, want := range []int{http.StatusOK, http.StatusBadGateway} {
		if resp, raw := b.post("/cloud/chat/completions", downAsk, map[string]string{"x-es-user": "ivanov"}); resp.StatusCode != want {
			t.Fatalf("request %d: %d %s", i, resp.StatusCode, raw)
		}
	}
	b.wait()
	if api.requests.Load() != 2 || b.tries() != "[0 0]" {
		t.Errorf("the model API got %d requests, want 2; tries in the receipts: %s", api.requests.Load(), b.tries())
	}
}

// latch — соединение, которое ждёт рукопожатия, пока его не отпустят (open).
// ended — шлюз узнал о конце: из чтения или из прощания TLS, после которого
// закрывает сам; trap — первые же байты уходят в никуда, и соединение закрыто.
type latch struct {
	net.Conn
	open, ended chan struct{}
	once        sync.Once
	trap        atomic.Bool
}

func (c *latch) Read(p []byte) (int, error) {
	<-c.open
	n, err := c.Conn.Read(p)
	if err != nil {
		c.once.Do(func() { close(c.ended) })
	}
	return n, err
}

func (c *latch) Close() error {
	c.once.Do(func() { close(c.ended) })
	return c.Conn.Close()
}

func (c *latch) Write(p []byte) (int, error) {
	if c.trap.Load() {
		c.Conn.Close()
		return len(p), nil
	}
	return c.Conn.Write(p)
}

// latchFirst — первое соединение транспорта tr: придёт в канал, как откроется.
// Звать раньше newWire: у него свой список соединений.
func latchFirst(tr *http.Transport) chan *latch {
	first, dial := make(chan *latch, 1), tr.DialContext
	var n atomic.Int64
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dial(ctx, network, addr)
		if err != nil || n.Add(1) > 1 {
			return conn, err
		}
		l := &latch{Conn: conn, open: make(chan struct{}), ended: make(chan struct{})}
		first <- l
		return l, nil
	}
	return first
}

// ⭐ P-1131: сервер закрыл соединение из запаса в тот миг, когда шлюз его взял.
// Запрос никуда не ушёл, и дело не в нём: по новому соединению он дойдёт.
func TestARequestTakesAConnectionThatIsJustClosed(t *testing.T) {
	var asked atomic.Int64
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		io.Copy(w, r.Body)
	}))
	defer api.Close()
	tr := NewTransport()
	first := latchFirst(tr)
	w := newWire(tr, slog.New(slog.DiscardHandler))
	var conn *latch
	for i := range 2 {
		ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
			ConnectDone: func(string, string, error) {
				if conn == nil {
					go func() { conn = <-first; close(conn.open) }()
				}
			},
			GotConn: func(info httptrace.GotConnInfo) {
				if i == 0 || !info.Reused {
					return
				}
				api.CloseClientConnections()
				<-conn.ended
				time.Sleep(50 * time.Millisecond)
			},
		})
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, api.URL, strings.NewReader("a question"))
		resp, err := w.RoundTrip(req)
		if err != nil {
			t.Fatalf("request %d: %v (fault %v)", i, err, faultOf(err))
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(raw) != "a question" {
			t.Errorf("request %d: the API got %q", i, raw)
		}
	}
	if asked.Load() != 2 {
		t.Errorf("the API got %d requests, want 2", asked.Load())
	}
}

// ⭐ P-1131: пока шлюз открывал соединение, клиент ушёл, и оно осталось в запасе,
// ни разу не послужив. Облако его закрыло: до следующего вопроса или под ним.
// Облако живо, и следующий вопрос получает ответ.
func TestAConnectionOpenedForOneWhoLeft(t *testing.T) {
	for _, under := range []bool{false, true} {
		tr := NewTransport()
		serves := make(chan struct{}, 8)
		cloud := http2Cloud(t, tr, func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"choices":[{"index":0,"message":{"content":"I am cloud"},"finish_reason":"stop"}]}`)
		}, func(s *http.Server) {
			s.ConnState = func(_ net.Conn, st http.ConnState) {
				if st == http.StateIdle {
					serves <- struct{}{}
				}
			}
		})
		first := latchFirst(tr)
		b := newBench(t, nil, func(c *Config) {
			c.Transport = tr
			c.Routes = []Route{{Path: "/cloud", API: APIOpenAI, Upstream: mustURL(cloud.URL + "/v1")}}
		})
		ctx, leave := context.WithCancel(context.Background())
		left := make(chan struct{})
		go func() {
			defer close(left)
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, b.front.URL+"/cloud/chat/completions", strings.NewReader(downAsk))
			req.Header.Set("x-es-user", "ivanov")
			if resp, err := http.DefaultClient.Do(req); err == nil {
				resp.Body.Close()
				t.Error("the first question got an answer")
			}
		}()
		conn := <-first
		leave()
		<-left
		eventually(t, "the gateway sees that the client has left", func() bool { return b.g.stats.inFlight.Load() == 0 })
		close(conn.open)
		<-serves
		time.Sleep(50 * time.Millisecond) // соединение ложится в запас
		if under {
			conn.trap.Store(true)
		} else {
			cloud.CloseClientConnections()
			<-conn.ended
			time.Sleep(50 * time.Millisecond)
		}
		resp, raw := b.post("/cloud/chat/completions", downAsk, map[string]string{"x-es-user": "ivanov"})
		want(t, fmt.Sprintf("the next question (the connection closes under it: %v)", under), "cloud", resp.StatusCode, string(raw))
		b.wait()
		if tries := b.tries(); tries != "[0 2]" {
			t.Errorf("tries in the receipts: %s; want 2 at the second question", tries)
		}
	}
}

// Запрос, который HTTP/2 писать не берётся, не ушёл по своей вине: второй раз
// его не шлют, и об API такая неудача не говорит ничего (P-1089).
func TestACrookedRequestIsNotSentAgain(t *testing.T) {
	var asked atomic.Int64
	tr := NewTransport()
	api := http2Cloud(t, tr, func(w http.ResponseWriter, r *http.Request) { asked.Add(1) }, func(s *http.Server) { s.MaxHeaderBytes = 64 << 10 })
	w := newWire(tr, slog.New(slog.DiscardHandler))
	for i, h := range []http.Header{{}, {"X-Big": {strings.Repeat("a", 100<<10)}}, {"Upgrade": {"h2c"}}} {
		req, _ := http.NewRequest(http.MethodPost, api.URL, strings.NewReader("a question"))
		req.Header = h
		resp, err := w.RoundTrip(req)
		if err == nil {
			resp.Body.Close()
		}
		if i == 0 && err != nil {
			t.Fatal(err)
		}
		if i > 0 && (err == nil || faultOf(err) != notSent) {
			t.Errorf("a crooked request %d: %v, fault %v; want %v", i, err, faultOf(err), notSent)
		}
	}
	if asked.Load() != 1 {
		t.Errorf("the API got %d requests, want 1", asked.Load())
	}
}

// Соединение из запаса умерло раньше, чем по нему ушёл хоть байт, а нового уже
// не открыть: облака нет, и спросили его один раз.
func TestDownTheOldConnectionIsDeadAndThereIsNoNew(t *testing.T) {
	var gone atomic.Bool
	b := newDownBench(t, func(c *Config) {
		tr, host := c.Transport.(*http.Transport), c.Routes[0].Upstream.Host
		tr.DisableKeepAlives = false
		dial := tr.DialContext
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dial(ctx, network, addr)
			if err != nil || addr != host {
				return conn, err
			}
			return &mortal{conn, &gone}, nil
		}
	})
	code, raw := b.chat("", downAsk)
	want(t, "the cloud is there", "cloud", code, raw)
	gone.Store(true)
	b.net.Store(netRefused)
	code, raw = b.chat("", downAsk)
	want(t, "the cloud is gone", "own", code, raw)
	if p := b.pairs(); b.why("/cloud") != WhyUnreachable || len(p) != 3 || p[1].a.Error != "upstream-unreachable" || p[1].a.Tries != 0 {
		t.Errorf("the cloud is %q; the attempt: %+v", b.why("/cloud"), p[1].a)
	}
}

// Новых соединений с облаком нет, а старое ещё открыто: по нему проба сказала бы,
// что всё хорошо, а следующий вопрос, которому нужно своё, не дошёл бы.
func TestDownTheProbeOpensAConnectionOfItsOwn(t *testing.T) {
	b := newDownBench(t, func(c *Config) { c.Transport.(*http.Transport).DisableKeepAlives = false })
	code, raw := b.chat("", downAsk)
	want(t, "the cloud is there", "cloud", code, raw)
	b.net.Store(netRefused)
	b.g.cloudLost(b.g.routes["/cloud"])
	eventually(t, "the probe asks for a new connection", func() bool { return b.dials.Load() >= 3 })
	if b.why("/cloud") != WhyUnreachable {
		t.Errorf("no new connection opens, and the cloud is %q", b.why("/cloud"))
	}
}

// mortal — соединение, по которому, когда gone, не уходит ни байта.
type mortal struct {
	net.Conn
	gone *atomic.Bool
}

func (c *mortal) Write(p []byte) (int, error) {
	if c.gone.Load() {
		return 0, syscall.EPIPE
	}
	return c.Conn.Write(p)
}

const rawAnswer = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 14\r\n\r\n{\"choices\":[]}"

// rawModel — API на голом соединении. answer — что пишет в ответ на n-й запрос
// соединения; не целый ответ — и соединение закрывается.
type rawModel struct {
	url             string
	conns, requests atomic.Int64
}

func newRawModel(t *testing.T, answer func(n int) string) *rawModel {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	m := &rawModel{url: "http://" + l.Addr().String() + "/v1"}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			m.conns.Add(1)
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				for n := 0; ; n++ {
					req, err := http.ReadRequest(r)
					if err != nil {
						return
					}
					body, _ := io.ReadAll(req.Body)
					m.requests.Add(1)
					if n == 0 && string(body) != downAsk {
						t.Errorf("the model API got %q", body)
					}
					a := answer(n)
					if io.WriteString(c, a); a != rawAnswer {
						return
					}
				}
			}()
		}
	}()
	return m
}

// tries — сколько раз спрошена модель, по порядку квитанций ответа; 0 — один.
func (b *bench) tries() string {
	b.t.Helper()
	var n []int
	for _, r := range b.chain() {
		if r.Step == StepResponse {
			n = append(n, r.Response.Tries)
		}
	}
	return fmt.Sprint(n)
}

// ⭐ P-1092: облако приняло вопрос целиком и оборвало соединение, а в запасе у
// шлюза их много. Вопрос уходит ещё один раз, а не по каждому из запаса — и у
// клиента, который сам назвал его повторяемым.
func TestAQuestionIsRepeatedOnce(t *testing.T) {
	for _, key := range []string{"", "Idempotency-Key", "X-Idempotency-Key"} {
		var asked atomic.Int64
		all := make(chan struct{})
		cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if bytes.Contains(body, []byte("cut me")) {
				asked.Add(1)
				if key != "" && r.Header.Get(key) != "k1" {
					t.Errorf("the model API got %s: %q", key, r.Header.Get(key))
				}
				panic(http.ErrAbortHandler)
			}
			<-all // разом: у каждого своё соединение
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"choices":[]}`)
		}))
		defer cloud.Close()
		b := newBench(t, nil, func(c *Config) {
			c.Transport = NewTransport()
			c.Routes = []Route{{Path: "/cloud", API: APIOpenAI, Upstream: mustURL(cloud.URL + "/v1")}}
		})
		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				b.post("/cloud/chat/completions", downAsk, map[string]string{"x-es-user": "ivanov"})
			}()
		}
		eventually(t, "eight requests at once", func() bool { return b.g.stats.inFlight.Load() == 8 })
		time.Sleep(50 * time.Millisecond)
		close(all)
		wg.Wait()
		h := map[string]string{"x-es-user": "ivanov"}
		if key != "" {
			h[key] = "k1"
		}
		resp, raw := b.post("/cloud/chat/completions", strings.Replace(downAsk, "сколько", "cut me: сколько", 1), h)
		if resp.StatusCode != http.StatusBadGateway || asked.Load() != 2 {
			t.Errorf("%q: %d %s; the model API got the question %d times, want 2", key, resp.StatusCode, raw, asked.Load())
		}
	}
}

// models — список моделей маршрута route, как его спрашивает чат: с ключом key;
// query — строка запроса.
func (b *downBench) models(route, key string, query ...string) (int, string) {
	b.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, b.front.URL+route+"/models?"+strings.Join(query, "&"), nil)
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Get("Content-Type") + " " + string(raw)
}

const cloudList = `application/json {"object":"list","data":[{"id":"cloud-model"}]}`

// ⭐ Пока облако недоступно, чат получает последний список моделей: без него
// модели облака пропали бы из чата, и вопрос к ним до шлюза не дошёл бы.
func TestDownTheListOfModels(t *testing.T) {
	b := newDownBench(t)
	b.times(func(d *downTimes) { d.quick, d.probe, d.list = time.Hour, time.Hour, 200*time.Millisecond })
	get := func(what, route, key string, code int, body string) {
		t.Helper()
		if c, raw := b.models(route, key); c != code || !strings.Contains(raw, body) {
			t.Fatalf("%s: %d %s; want %d %s", what, c, raw, code, body)
		}
	}
	get("the cloud is up", "/cloud", "chat", 200, cloudList)
	if code, raw := b.chat("", downAsk); code != 200 {
		t.Fatal(code, raw)
	}
	b.cloud.status.Store(503)
	get("the cloud refuses the list", "/cloud", "chat", 200, cloudList)
	get("the cloud refuses the list of another", "/cloud", "stranger", 503, "Overloaded")
	if b.why("/cloud") != "" {
		t.Fatalf("a refused list made the cloud unavailable: %q", b.why("/cloud"))
	}
	b.cloud.status.Store(0)
	// Чёрная дыра: ответ приходит раньше, чем уходит чат, и шлюз узнаёт, что
	// облака нет.
	b.net.Store(netSilent)
	start := time.Now()
	get("the network is gone", "/cloud", "chat", 200, cloudList)
	if d := time.Since(start); d < 150*time.Millisecond || d > 3*time.Second {
		t.Errorf("the list took %v", d)
	}
	if b.why("/cloud") != WhyUnreachable {
		t.Fatalf("the list did not show that the cloud is gone: %q", b.why("/cloud"))
	}
	code, raw := b.chat("", downAsk)
	want(t, "a question right after it", "own", code, raw)
	dials := b.dials.Load()
	for range 3 {
		get("the cloud is known to be down", "/cloud", "chat", 200, cloudList)
	}
	if d := b.dials.Load() - dials; d != 0 {
		t.Errorf("three lists took %d dials: they are to come from memory", d)
	}
	b.net.Store(netRefused)
	get("another key", "/cloud", "stranger", 502, unreachableText)
	get("a route without when_down", "/plain", "chat", 502, unreachableText)
	b.net.Store(netOK)
	get("the list answers: the cloud can be reached", "/cloud", "stranger", 200, cloudList)
	if b.why("/cloud") != "" {
		t.Errorf("the list came, and the cloud is still down: %q", b.why("/cloud"))
	}
	if recs := b.chain(); len(recs) != 4 {
		t.Errorf("%d receipts, want 4: lists have none", len(recs))
	}
}

// Ответ списка отказов статусом не отменяет: он говорит только, что до облака
// доходят. Слишком длинный список и сжатый идут как есть, но не запоминаются;
// оборванный — не ответ.
func TestDownWhichListIsKept(t *testing.T) {
	b := newDownBench(t)
	b.refuse("/cloud", "gpt-5.2", 529, 529, 529)
	b.models("/cloud", "chat")
	if b.why("/cloud") != "status 529" {
		t.Errorf("a list ended the refusals: %q", b.why("/cloud"))
	}
	b.g.cloudAnswered(b.g.routes["/cloud"], "gpt-5.2")
	long := `{"data":["` + strings.Repeat("x", maxModelList) + `"]}`
	b.cloud.behave(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, long) })
	if code, raw := b.models("/cloud", "chat"); code != 200 || !strings.HasSuffix(raw, long) {
		t.Errorf("a long list: %d, %d bytes of %d", code, len(raw), len(long))
	}
	b.cloud.behave(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "br")
		io.WriteString(w, "squeezed")
	})
	if code, raw := b.models("/cloud", "chat"); code != 200 || !strings.HasSuffix(raw, "squeezed") {
		t.Errorf("a compressed list: %d %s", code, raw)
	}
	b.cloud.behave(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		io.WriteString(w, `{"data":[`)
	})
	if code, raw := b.models("/cloud", "chat"); code != 200 || raw != cloudList {
		t.Errorf("a broken list: %d %s; want the last one", code, raw)
	}
	if code, raw := b.models("/cloud", "stranger"); code != 502 {
		t.Errorf("a broken list and none before it: %d %s", code, raw)
	}
}

// Списков шлюз помнит несколько (P-1099): кто-то спросил своим ключом, и чат из-за
// этого без списка не остаётся. Отказ запомнить нечем: чужой ключ никого не
// вытесняет.
func TestDownListsOfSeveralKeys(t *testing.T) {
	b := newDownBench(t)
	b.models("/cloud", "chat")
	for i := range maxModelLists - 1 {
		b.models("/cloud", fmt.Sprint("key-", i))
	}
	b.cloud.status.Store(401)
	for i := range 20 {
		b.models("/cloud", fmt.Sprint("wrong-", i))
	}
	b.cloud.status.Store(0)
	for range maxModelLists { // свой список сменяет свой, а не чужие
		b.models("/cloud", "chat")
	}
	b.net.Store(netRefused)
	for _, key := range []string{"chat", "key-0", "key-6"} {
		if code, raw := b.models("/cloud", key); code != 200 || raw != cloudList {
			t.Errorf("the list of %s: %d %s", key, code, raw)
		}
	}
	if code, _ := b.models("/cloud", "wrong-1"); code != http.StatusBadGateway {
		t.Errorf("a key that was refused gets a list: %d", code)
	}
	// Codex говорит в строке запроса свою версию, и список зависит от неё.
	if code, _ := b.models("/cloud", "chat", "client_version=0.172.0"); code != http.StatusBadGateway {
		t.Errorf("a list for another question of the same key: %d", code)
	}
	b.net.Store(netOK)
	b.models("/cloud", "one more")
	if n := len(b.g.clouds.of["/cloud"].lists); n != maxModelLists {
		t.Errorf("%d lists are kept, want %d", n, maxModelLists)
	}
}

// ⭐ Список, который идёт дольше срока, — не обрыв, раз соединение есть (P-1090):
// чат получает прошлый, а облако остаётся доступным.
func TestDownASlowListIsNotABreak(t *testing.T) {
	b := newDownBench(t)
	b.times(func(d *downTimes) { d.list = 50 * time.Millisecond })
	b.models("/cloud", "chat")
	stop := make(chan struct{})
	b.cloud.behave(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-stop:
		case <-r.Context().Done():
		}
	})
	if code, raw := b.models("/cloud", "chat"); code != 200 || raw != cloudList {
		t.Errorf("a slow list: %d %s; want the last one", code, raw)
	}
	close(stop)
	if b.log.count("does not answer") != 0 || b.why("/cloud") != "" {
		t.Errorf("a slow list made the cloud unavailable:\n%s", b.lines())
	}
}

// Списки, вопросы и пробы разом, а сеть то есть, то нет: каждому — чей-нибудь
// ответ, и цепочка квитанций цела (гонки ловит -race).
func TestDownFlappingNetwork(t *testing.T) {
	b := newDownBench(t, func(c *Config) { c.Rules = nil })
	b.times(func(d *downTimes) {
		d.agents, d.quick, d.probe = 30*time.Millisecond, 5*time.Millisecond, 5*time.Millisecond
	})
	b.models("/cloud", "chat")
	stop := make(chan struct{})
	var flap, wg sync.WaitGroup
	flap.Add(1)
	go func() {
		defer flap.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				b.net.Store(netOK)
				return
			case <-time.After(20 * time.Millisecond):
				b.net.Store(int32(i % 2))
				b.cloud.status.Store(int64(i % 3 / 2 * 503))
			}
		}
	}()
	var answered atomic.Int64
	for i := range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range 15 {
				var code int
				var raw string
				switch i % 3 {
				case 0:
					code, raw = b.chat("", downAsk)
				case 1:
					code, raw = b.claude(fmt.Sprint(i, n/5))
				default:
					code, raw = b.models("/cloud", "chat")
				}
				switch code {
				case 200:
					answered.Add(1)
				case 502, 503:
				default:
					t.Errorf("%d %s", code, raw)
				}
			}
		}()
	}
	wg.Wait()
	close(stop)
	flap.Wait()
	if answered.Load() == 0 {
		t.Error("nobody got an answer")
	}
	for _, p := range b.pairs() {
		if p.q.Down == nil && p.q.Upstream != b.g.routes["/cloud"].Upstream.Host || p.q.Down != nil && p.q.Upstream != b.g.routes["/cloud"].Private.Host {
			t.Errorf("the receipt names another upstream: %+v", p.q)
		}
	}
}
