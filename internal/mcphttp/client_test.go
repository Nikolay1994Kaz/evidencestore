package mcphttp

import (
	"context"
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
	"sync/atomic"
	"testing"
	"time"
)

func secretFile(t *testing.T, value string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Адрес и ключи сверяются с описанием до запуска: каждое имя задано один раз,
// ключ идёт только по https, а в описании его нет.
func TestAddressCheck(t *testing.T) {
	d := parse(t, small) // ждёт {token}
	key := map[string]string{"token": "crm.key"}
	for name, tc := range map[string]struct {
		a    Address
		want string
	}{
		"good":                 {Address{BaseURL: "https://example.amocrm.ru", Secrets: key}, ""},
		"with a path":          {Address{BaseURL: "https://api.moysklad.ru/api/remap/1.2/", Secrets: key}, ""},
		"a key in the path":    {Address{BaseURL: "https://b24.kz/rest/1/{hook}", Secrets: map[string]string{"token": "a", "hook": "b"}}, ""},
		"a value, not a key":   {Address{BaseURL: "https://x.kz", Values: map[string]string{"token": "1234"}}, ""},
		"this machine":         {Address{BaseURL: "http://127.0.0.1:8080/api", Secrets: key}, ""},
		"this machine by name": {Address{BaseURL: "http://localhost:8080", Secrets: key}, ""},
		"no address":           {Address{Secrets: key}, "base_url: the address of the system's API"},
		"open network":         {Address{BaseURL: "http://crm.example.com", Secrets: key}, "base_url: the key of the system and its data go over it, so it must be https"},
		"not an address":       {Address{BaseURL: "example.amocrm.ru", Secrets: key}, "base_url: an address such as"},
		"another scheme":       {Address{BaseURL: "ftp://example.com", Secrets: key}, "base_url: an address such as"},
		"a password in it":     {Address{BaseURL: "https://bot:pass@example.com", Secrets: key}, "base_url: no user"},
		"a query in it":        {Address{BaseURL: "https://example.com/api?key=1", Secrets: key}, "base_url: no user, no ?"},
		"a key for a host":     {Address{BaseURL: "https://{hook}.example.com", Secrets: map[string]string{"token": "a", "hook": "b"}}, "in the path only, not in the name of the host"},
		"no key":               {Address{BaseURL: "https://x.kz"}, "secrets.token: the description needs it"},
		"a key nobody needs":   {Address{BaseURL: "https://x.kz", Secrets: map[string]string{"token": "a", "tokn": "b"}}, "secrets.tokn: neither the description nor base_url uses it"},
		"a value nobody needs": {Address{BaseURL: "https://x.kz", Secrets: key, Values: map[string]string{"org": "1"}}, "values.org: neither"},
		"named twice":          {Address{BaseURL: "https://x.kz", Secrets: key, Values: map[string]string{"token": "1"}}, "token is both in secrets and in values"},
		"an empty value":       {Address{BaseURL: "https://x.kz", Values: map[string]string{"token": ""}}, "values.token: it is empty"},
	} {
		err := tc.a.Check(d)
		if (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want %q", name, err, tc.want)
		}
	}
}

func TestReadSecret(t *testing.T) {
	for text, want := range map[string]string{
		"abcdefgh":                    "",
		"\ufeff  abcdefgh \r\n":       "",
		"":                            "it is empty",
		"\n":                          "it is empty",
		"short":                       "5 characters: a key this short cannot be kept out of the answers",
		"abcdefgh\nijkl":              "a line break",
		"пароль-по-русски":            "a letter outside ASCII",
		strings.Repeat("k", 100) + "": "",
	} {
		s, err := readSecret(secretFile(t, text))
		if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) || err == nil && s != strings.TrimFunc(text, func(c rune) bool { return c == '\ufeff' || c <= ' ' }) {
			t.Errorf("%q: %q, %v; want %q", text, s, err, want)
		}
	}
	if _, err := readSecret(filepath.Join(t.TempDir(), "none")); err == nil {
		t.Error("a key without a file")
	}
}

// ⭐ Ключ сервера не выходит за его пределы: ни в ответ агенту, ни в журнал —
// ни из ошибки сети (net/http кладёт в неё адрес целиком), ни из ответа самой
// системы, которая его повторила.
func TestTheKeyDoesNotLeak(t *testing.T) {
	const key = "s3cr3t/k3y+with=signs"
	file := `{"name":"crm","headers":{"Authorization":"Bearer {token}"},"error":"/error","tools":{"get":{"kind":"read","args":{"id":"integer"},"request":{"method":"GET","path":"deals/{id}"},"show":["A","B"]}}}`
	lower := strings.NewReplacer("/", "%2f", "+", "%2b", "=", "%3d").Replace(key)
	forms := []string{key, url.PathEscape(key), url.QueryEscape(key), lower, "s3cr3t", "k3y+with"}
	var mode atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.EscapedPath(), "/"+url.PathEscape(key)+"/deals/") || r.Header.Get("Authorization") != "Bearer "+key {
			t.Errorf("the system got no key: %s %s", r.URL, r.Header)
		}
		switch mode.Load() {
		case "echo in a record":
			reply(w, 200, map[string]any{"A": "token " + key, "B": []any{map[string]any{"link": "https://x/" + url.PathEscape(key) + "/a", key: "a name"}}})
		case "echo in an error":
			reply(w, 403, map[string]any{"error": "the token " + key + " has no right"})
		case "echo in small letters": // так адрес пишет не только Go
			reply(w, 403, map[string]any{"error": "GET /x?t=" + lower})
		case "echo as a name":
			reply(w, 403, map[string]any{"error": map[string]any{"Bearer " + key: "expired"}})
		case "echo in a page":
			w.WriteHeader(500)
			fmt.Fprintf(w, "<pre>GET %s?t=%s</pre>", r.URL.Path, url.QueryEscape(key))
		case "echo at the edge": // ключ — там, где текст ошибки кончается
			w.WriteHeader(500)
			fmt.Fprint(w, strings.Repeat("x", maxErrorText-10)+" "+key)
		case "echo that is not HTTP": // net/http повторяет в ошибке то, чего не понял
			conn, _, _ := w.(http.Hijacker).Hijack()
			fmt.Fprintf(conn, "%s\r\n\r\n", key)
			conn.Close()
		case "cut":
			cut(w)
		case "slow":
			<-r.Context().Done()
		}
	}))
	defer srv.Close()
	var logs strings.Builder
	at := secretFile(t, key)
	s := New(Config{Description: parse(t, file), Address: Address{BaseURL: srv.URL + "/{hook}", Secrets: map[string]string{"token": at, "hook": at}}, ReplyTimeout: 300 * time.Millisecond},
		slog.New(slog.NewTextHandler(&logs, nil)))
	for _, m := range []string{"echo in a record", "echo in an error", "echo in small letters", "echo as a name", "echo in a page", "echo at the edge", "echo that is not HTTP", "cut", "slow", "down"} {
		mode.Store(m)
		if m == "down" {
			srv.Close()
		}
		text, isErr := callTool(t, s, "get", `{"id":1}`)
		// И адреса системы в ошибке нет: он — в настройках сервера.
		if isErr == (m == "echo in a record") || strings.Contains(text, srv.URL) {
			t.Errorf("%s: %v %s", m, isErr, text)
		}
		for _, f := range forms {
			if strings.Contains(text+logs.String(), f) {
				t.Errorf("%s: %q is told: %s\nthe log: %s", m, f, text, logs.String())
			}
		}
	}
}

// Ключ бывает и числом, и началом другого ключа, и вписан прямо в адрес —
// Битрикс24 так его и выдаёт: из ответов вычеркнут каждый и целиком.
func TestKeysOfOtherKinds(t *testing.T) {
	const short, long, inURL = "998877665544", "998877665544332211", "k7f0a1b2c3d4e5f6"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"r":{"A":[%s,%s,12],"B":"%s and %s of %s"}}`, short, long, long, short, r.URL.Path)
	}))
	defer srv.Close()
	file := strings.Replace(small, `{"X-Key":"{token}"}`, `{"X-Key":"{token}","X-Old":"{old}"}`, 1)
	addr := Address{BaseURL: srv.URL + "/rest/1/" + inURL, Secrets: map[string]string{"old": secretFile(t, short), "token": secretFile(t, long)}}
	text, isErr := callTool(t, New(Config{Description: parse(t, file), Address: addr}, nil), "get", `{"id":1}`)
	if want := `{"A":["` + hidden + `","` + hidden + `",12],"B":"` + hidden + ` and ` + hidden + ` of /rest/1/` + hidden + `/deals/1"}`; isErr || text != want {
		t.Errorf("%v %s\nwant %s", isErr, text, want)
	}
	if text, raw := addr.Text(); !raw || text != srv.URL+"/rest/1/"+hidden {
		t.Errorf("the address in words: %v %s", raw, text)
	}
	// Обычный путь — не ключ, а ключ по имени — на своём месте.
	for _, plain := range []string{"https://api.moysklad.ru/api/remap/1.2", "https://example.bitrix24.kz/rest/1/{webhook}", "https://example.atlassian.net", "https://x.kz/accounts/administration"} {
		if text, raw := (Address{BaseURL: plain}).Text(); raw || text != plain {
			t.Errorf("%s: %v %s", plain, raw, text)
		}
	}
}

// Ответ, который не прочесть, наружу не идёт ни буквой: в нём может быть вся
// запись, с полями, которых агенту не показывают, — и так же отказ без слов по
// месту error.
func TestFieldsOutsideShow(t *testing.T) {
	const deal = `{"r":{"A":"Ромашка","PHONE":"+7 700 123 45 67"}}`
	for name, tc := range map[string]struct {
		code   int
		answer string
		want   string
	}{
		"a warning after the JSON":        {200, deal + "\n<b>Warning</b>: Undefined index", "crm answered 200 with something that is not JSON (N bytes)"},
		"a warning before the JSON":       {200, "<b>Deprecated</b>\n" + deal, "something that is not JSON (N bytes)"},
		"a cut answer":                    {200, deal[:len(deal)-2], "something that is not JSON (N bytes)"},
		"a refusal with the record":       {500, deal, "crm answered 500: Internal Server Error"},
		"a refusal that is a page":        {403, "<pre>" + deal, "crm answered 403: Forbidden, with something that is not JSON (N bytes)"},
		"no such record, says the record": {404, deal, "crm has no such record (404): Not Found"},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.code)
			io.WriteString(w, tc.answer)
		}))
		s := New(Config{Description: parse(t, small), Address: Address{BaseURL: srv.URL, Secrets: map[string]string{"token": secretFile(t, "the key of the CRM")}}}, nil)
		tc.want = strings.Replace(tc.want, "N bytes", fmt.Sprint(len(tc.answer), " bytes"), 1)
		if text, isErr := callTool(t, s, "get", `{"id":1}`); !isErr || !strings.HasSuffix(text, tc.want) || strings.Contains(text, "700") || strings.Contains(text, "Ромашка") {
			t.Errorf("%s: %v %s; want %s", name, isErr, text, tc.want)
		}
		srv.Close()
	}
}

// Новый ключ действует без перезапуска; пока файла с ним нет, запросов нет.
func TestTheKeyIsReadAnew(t *testing.T) {
	var got atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Store(r.Header.Get("X-Key"))
		reply(w, 200, map[string]any{"r": map[string]any{"A": "x", "B": "it was the first key"}})
	}))
	defer srv.Close()
	path := secretFile(t, "the first key")
	s := New(Config{Description: parse(t, small), Address: Address{BaseURL: srv.URL, Secrets: map[string]string{"token": path}}}, nil)
	for _, key := range []string{"the first key", "the second key"} {
		os.WriteFile(path, []byte(key), 0o600)
		// Прежний ключ после смены — тоже тайна: система может помнить его.
		if text, isErr := callTool(t, s, "get", `{"id":1}`); isErr || got.Load() != key || strings.Contains(text, "the first key") {
			t.Errorf("%s: the system got %v; %s", key, got.Load(), text)
		}
	}
	got.Store("")
	os.WriteFile(path, nil, 0o600) // файл переписывают
	if text, isErr := callTool(t, s, "get", `{"id":1}`); !isErr || got.Load() != "" || !strings.Contains(text, "could not be read") {
		t.Errorf("an empty key file: the system got %q; %s", got.Load(), text)
	}
}

// Ключ не уходит за адрес из настроек: перенаправление — не ответ.
func TestNoRedirects(t *testing.T) {
	var stolen atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { stolen.Add(1) }))
	defer evil.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+r.URL.Path, http.StatusFound)
	}))
	defer srv.Close()
	s := New(Config{Description: parse(t, small), Address: Address{BaseURL: srv.URL, Secrets: map[string]string{"token": secretFile(t, "the key of the CRM")}}}, nil)
	text, isErr := callTool(t, s, "get", `{"id":1}`)
	if !isErr || !strings.Contains(text, "crm answered 302") || stolen.Load() != 0 {
		t.Errorf("%v %s; %d requests went elsewhere", isErr, text, stolen.Load())
	}
}

// ⭐ Один запрос — одно соединение: на том, что уже послужило, net/http
// повторил бы запрос сам. Здесь система рвёт каждое соединение после запроса,
// не ответив, — и видит каждый запрос ровно один раз.
func TestEachRequestGoesOnce(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var conns, requests atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func() {
				defer conn.Close()
				buf := make([]byte, 64<<10)
				for {
					conn.SetReadDeadline(time.Now().Add(2 * time.Second))
					n, err := conn.Read(buf)
					if err != nil {
						return
					}
					if strings.HasPrefix(string(buf[:n]), "GET") || strings.HasPrefix(string(buf[:n]), "PATCH") {
						if requests.Add(1) == 1 {
							io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 13\r\n\r\n{\"r\":{\"A\":1}}")
							continue // соединение остаётся открытым — его можно взять снова
						}
						return // дальше — без ответа
					}
				}
			}()
		}
	}()
	d := parse(t, small)
	s := New(Config{Description: d, Address: Address{BaseURL: "http://" + ln.Addr().String(), Secrets: map[string]string{"token": secretFile(t, "the key of the CRM")}}, ReplyTimeout: 2 * time.Second, ActionTimeout: 2 * time.Second}, nil)
	in := input{args: map[string]any{"id": num("1")}, fields: map[string]any{"A": "x"}}
	if _, err := s.c.do(context.Background(), time.Second, d.tools["get"], in); err != nil {
		t.Fatal(err)
	}
	for i, tool := range []string{"get", "set", "set"} {
		if _, err := s.c.do(context.Background(), time.Second, d.tools[tool], in); err == nil || notSent(err) {
			t.Errorf("%s: %v; want an answer cut off", tool, err)
		}
		if n := requests.Load(); n != int32(i+2) {
			t.Fatalf("after %d calls the system has seen %d requests", i+2, n)
		}
	}
	if conns.Load() != 4 {
		t.Errorf("%d connections for 4 requests", conns.Load())
	}
}

// Ответ без предела не читается, хвост после JSON — не JSON.
func TestStrangeAnswers(t *testing.T) {
	var answer func(w http.ResponseWriter)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { answer(w) }))
	defer srv.Close()
	s := New(Config{Description: parse(t, small), Address: Address{BaseURL: srv.URL, Secrets: map[string]string{"token": secretFile(t, "the key of the CRM")}}}, nil)
	text := func(s string) func(http.ResponseWriter) { return func(w http.ResponseWriter) { io.WriteString(w, s) } }
	for name, tc := range map[string]struct {
		answer func(http.ResponseWriter)
		want   string
	}{
		"a page":              {text("<html>\n<b>Login</b>"), "crm answered 200 with something that is not JSON (19 bytes)"},
		"JSON and a tail":     {text(`{"r":{"A":1}} Notice: undefined`), "something that is not JSON (31 bytes)"},
		"nothing":             {text(""), "crm has no such record: its answer (200) is empty"},
		"no record":           {text(`{"r":null}`), `crm has no such record: its answer has nothing at "/r"`},
		"no place":            {text(`{"x":1}`), `its answer has nothing at "/r"`},
		"a word for a record": {text(`{"r":"none"}`), `the answer of crm has no record at "/r", but a word`},
		"an error with 200":   {text(`{"r":null,"error":"No\u0000 access"}`), "crm: No access"},
		"too long": {func(w http.ResponseWriter) {
			chunk := strings.Repeat("x", 1<<20)
			io.WriteString(w, `{"r":{"A":"`)
			for range 5 {
				io.WriteString(w, chunk)
			}
		}, "longer than 4194304 bytes"},
		"503": {func(w http.ResponseWriter) { w.WriteHeader(503) }, "crm answered 503: Service Unavailable"},
		"404": {func(w http.ResponseWriter) { reply(w, 404, map[string]any{"error": "Deal not found"}) }, "crm has no such record (404): Deal not found"},
	} {
		answer = tc.answer
		if got, isErr := callTool(t, s, "get", `{"id":1}`); !isErr || !strings.Contains(got, tc.want) {
			t.Errorf("%s: %v %.300s; want %s", name, isErr, got, tc.want)
		}
	}
	answer = text("\ufeff {\"r\":{\"A\":1,\"C\":2}}\r\n")
	if got, isErr := callTool(t, s, "get", `{"id":1}`); isErr || got != `{"A":1}` {
		t.Errorf("a BOM and spaces around: %v %s", isErr, got)
	}
}

// ⭐ Система, которая умеет HTTP/2, — а в облаке такие почти все: адаптер
// говорит с ней по HTTP/1.1 и предлагает только его. Список протоколов TLS,
// который приносит обычный транспорт Go, вёл к ответу кадрами HTTP/2, и ни один
// вызов не проходил.
func TestASystemThatSpeaksHTTP2(t *testing.T) {
	var mu sync.Mutex
	got := map[string]int{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		got[r.Method+" "+r.Proto]++
		if r.Method == http.MethodPatch {
			reply(w, 200, map[string]any{"id": 1})
			return
		}
		reply(w, 200, map[string]any{"r": map[string]any{"A": map[bool]string{false: "old", true: "new"}[got["PATCH HTTP/1.1"] > 0]}})
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	// Тот транспорт, которым с нею говорит сам Go: по HTTP/2.
	tr := srv.Client().Transport.(*http.Transport).Clone()
	resp, err := (&http.Client{Transport: tr}).Get(srv.URL)
	if err != nil || resp.ProtoMajor != 2 {
		t.Fatalf("the system of the test does not speak HTTP/2: %v", err)
	}
	resp.Body.Close()
	s := New(quick(Config{Description: parse(t, small), Address: Address{BaseURL: srv.URL, Secrets: map[string]string{"token": secretFile(t, "the key of the CRM")}}, Transport: tr, Limits: limits}), nil)
	if text, isErr := callTool(t, s, "set", `{"id":1,"fields":{"A":"new"},"reason":"r"}`); isErr || !strings.Contains(text, `"committed"`) {
		t.Errorf("a change: %v %s", isErr, text)
	}
	mu.Lock()
	defer mu.Unlock()
	if got["PATCH HTTP/1.1"] != 1 || got["GET HTTP/1.1"] != 2 || len(got) != 3 { // третий — «GET HTTP/2.0» самого теста
		t.Errorf("the requests: %v", got)
	}
	if p := transport(nil).Transport.(*http.Transport).TLSClientConfig.NextProtos; len(p) != 1 || p[0] != "http/1.1" {
		t.Errorf("without settings of its own the adapter offers %v", p)
	}
}

// ⭐ На ответ 101 net/http отдаёт само соединение, и срок запроса на его чтение
// не действует: система молчала бы — и вызов висел бы вечно, а с ним замок
// действий агента и остановка сервера.
func TestSwitchingProtocols(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buf := make([]byte, 64<<10)
				n, _ := conn.Read(buf)
				if strings.HasPrefix(string(buf[:n]), "GET /deals/1 ") {
					io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"r\":{\"A\":\"x\"}}")
					return
				}
				io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
				io.Copy(io.Discard, conn) // молчим, пока клиент не закроет
			}()
		}
	}()
	r := newReceipts(t)
	s := New(quick(Config{Agent: "bot", Description: parse(t, small), Address: Address{BaseURL: "http://" + ln.Addr().String(), Secrets: map[string]string{"token": secretFile(t, "the key of the CRM")}},
		Limits: limits, ReceiptsPath: r.Path, HeadPath: r.Head, Key: r.Key, Gateway: r.Gateway}), nil)
	done := make(chan string, 2)
	go func() {
		for _, c := range [][2]string{{"get", `{"id":2}`}, {"set", `{"id":1,"fields":{"A":"y"},"reason":"r"}`}} {
			text, _ := callTool(t, s, c[0], c[1])
			done <- text
		}
	}()
	for _, want := range []string{"crm did not answer: it answered 101", "Do not repeat it: ask a person to check the record"} {
		select {
		case text := <-done:
			if !strings.Contains(text, want) {
				t.Errorf("%s; want %s", text, want)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("the call hangs")
		}
	}
	if rs := readReceipts(t, r); len(rs) != 2 || rs[1].Outcome != "unknown" {
		t.Errorf("receipts: %+v", rs)
	}
}

// Мелкие значения в памяти занимают в десятки раз больше своего текста, а ответ
// бывает и сжат: счёт значений — до разбора.
func TestTooManyValues(t *testing.T) {
	for text, want := range map[string]int{`1`: 1, `[1,2]`: 3, `{"a":[1,2,{"b":"x,[{\",{"}]}`: 6, `"a,b"`: 1, ``: 1} {
		if n := values([]byte(text)); n != want {
			t.Errorf("%s: %d values, want %d", text, n, want)
		}
	}
	n := maxValues - 5
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"r":{"A":[0`+strings.Repeat(",0", n)+`]}}`)
	}))
	defer srv.Close()
	s := New(Config{Description: parse(t, small), Address: Address{BaseURL: srv.URL, Secrets: map[string]string{"token": secretFile(t, "the key of the CRM")}}}, nil)
	if text, isErr := callTool(t, s, "get", `{"id":1}`); isErr {
		t.Errorf("%d values: %.200s", n+4, text)
	}
	n = maxValues
	if text, isErr := callTool(t, s, "get", `{"id":1}`); !isErr || !strings.Contains(text, "and at most 100000 are taken") {
		t.Errorf("%d values: %v %.200s", n+4, isErr, text)
	}
}

// Свой УЦ системы — настройками сервера; чужому сертификату не верим.
func TestTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reply(w, 200, map[string]any{"r": map[string]any{"A": 1}})
	}))
	defer srv.Close()
	srv.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	addr := Address{BaseURL: srv.URL, Secrets: map[string]string{"token": secretFile(t, "the key of the CRM")}}
	if got, isErr := callTool(t, New(Config{Description: parse(t, small), Address: addr}, nil), "get", `{"id":1}`); !isErr || !strings.Contains(got, "certificate") {
		t.Errorf("a certificate nobody vouches for: %v %s", isErr, got)
	}
	tr := srv.Client().Transport.(*http.Transport)
	if got, isErr := callTool(t, New(Config{Description: parse(t, small), Address: addr, Transport: tr}, nil), "get", `{"id":1}`); isErr {
		t.Errorf("the CA of the settings: %s", got)
	}
}
