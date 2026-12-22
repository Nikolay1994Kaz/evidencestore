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
	forms := []string{key, url.PathEscape(key), url.QueryEscape(key), "s3cr3t", "k3y+with"}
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
	for _, m := range []string{"echo in a record", "echo in an error", "echo in a page", "echo at the edge", "echo that is not HTTP", "cut", "slow", "down"} {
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
		"a page":              {text("<html>\n<b>Login</b>"), "crm answered 200 without JSON: <html> <b>Login</b>"},
		"JSON and a tail":     {text(`{"r":{"A":1}} Notice: undefined`), "without JSON"},
		"nothing":             {text(""), "crm has no such record: its answer (200) is empty"},
		"no record":           {text(`{"r":null}`), `crm has no such record: its answer has nothing at "/r"`},
		"no place":            {text(`{"x":1}`), `its answer has nothing at "/r"`},
		"a word for a record": {text(`{"r":"none"}`), `the answer of crm has no record at "/r", but "none"`},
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
