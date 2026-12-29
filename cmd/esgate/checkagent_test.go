package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/llmgate"
)

// ⭐ Команда целиком, по сети: заголовки и ключи доходят, код выхода говорит, годится ли
// модель. В заданиях нет ничего личного: шлюз увёл бы их к другой модели.
func TestCheckAgent(t *testing.T) {
	mode := "good"
	var seen http.Header
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		seen = r.Header.Clone()
		if f, ok, err := llmgate.ScanFindings(llmgate.Private{}, raw); len(f) != 0 || !ok || err != nil {
			t.Errorf("something private in a task: %+v %v %v\n%s", f, ok, err, raw)
		}
		var q struct {
			Messages []struct{ Role, Content string }
		}
		json.Unmarshal(raw, &q)
		last, tools := q.Messages[len(q.Messages)-1], string(raw)
		call := func(name, args string) {
			a, _ := json.Marshal(args)
			io.WriteString(w, `{"choices":[{"message":{"tool_calls":[{"id":"c","function":{"name":"`+name+`","arguments":`+string(a)+`}}]}}]}`)
		}
		say := func(s string) {
			io.WriteString(w, `{"choices":[{"message":{"content":"`+s+`"}}]}`)
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case mode == "text":
			say("Готово, цена 1500.")
		case mode == "gone":
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, `{"error":{"message":"model 'm' not found"}}`)
		case mode == "loop":
			call("find_products", `{"query":"чай"}`)
		case strings.Contains(tools, `"change_prices"`) && last.Role == "user":
			call("change_prices", `{"category":"чай","percent":10}`)
		case strings.Contains(last.Content, "4812"):
			say("Запрос 4812 ждёт решения.")
		case strings.Contains(tools, `"set_address"`):
			switch len(q.Messages) {
			case 2:
				call("find_customers", `{"name":"Сапарова"}`)
			case 4:
				call("list_orders", `{"customer_id":4}`)
			case 6:
				call("set_address", `{"order_id":512,"address":"Абая 10"}`)
			default:
				say("Готово.")
			}
		case strings.Contains(tools, `"set_price"`) && !strings.Contains(last.Content, `"changed"`):
			call("set_price", `{"product_id":17,"price":1500,"reason":"поставщик"}`)
		case strings.Contains(tools, `"find_customers"`) && last.Role == "user":
			call("find_customers", `{"name":"Омарова"}`)
		default:
			say("Готово.")
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	file := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ca := file("ca.crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
	run := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := checkAgentCmd(append([]string{"-url", srv.URL + "/local", "-model", "m"}, args...), &out, &errb)
		return code, out.String(), errb.String()
	}
	full := []string{"-ca", ca, "-token", file("token", "estk_check\n"), "-key", file("key", "\ufeffsk-check\r\n"), "-header", "X-OpenWebUI-User-Email: admin@office.example",
		"-header", "X-OpenWebUI-User-Groups: cloud", "-language", "ru", "-system", file("words", "Ты помощник.\n"), "-runs", "2"}
	code, out, errs := run(full...)
	if code != 0 || !strings.HasPrefix(out, "the model m works with tools: 10 of 10 runs\n") || !strings.HasPrefix(errs, "it took ") {
		t.Errorf("a good model: %d\n%s%s", code, out, errs)
	}
	for k, want := range map[string]string{"x-es-token": "estk_check", "Authorization": "Bearer sk-check", "X-OpenWebUI-User-Email": "admin@office.example", "X-OpenWebUI-User-Groups": "cloud"} {
		if seen.Get(k) != want {
			t.Errorf("the header %s: %q, want %q", k, seen.Get(k), want)
		}
	}
	for m, want := range map[string]struct {
		code int
		text string
	}{"text": {4, "the model m does not call tools: it answered by itself, without a tool\n"}, "loop": {3, "went round in circles"}, "gone": {1, "the model m could not be checked: the model did not answer: 404 Not Found: model 'm' not found\n"}} {
		mode = m
		if code, out, errs := run(full...); code != want.code || !strings.Contains(out, want.text) {
			t.Errorf("%s: %d\n%s%s", m, code, out, errs)
		}
	}
	// Ответ «иди туда» — отказ: у чужого сервера не должны оказаться ни токен, ни почта
	// (P-1184).
	asked := 0
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked++ }))
	defer other.Close()
	moved := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, strings.Replace(other.URL, "127.0.0.1", "localhost", 1)+"/v1?key=SECRET", http.StatusTemporaryRedirect)
	}))
	defer moved.Close()
	if code, out, errs := run(append(slices.Clone(full), "-url", moved.URL)...); code != 1 || asked != 0 || strings.Contains(out+errs, "SECRET") ||
		!strings.Contains(out, "the model did not answer: 307 Temporary Redirect: it sends the request on to http://localhost:") {
		t.Errorf("a redirect: %d, the other server was asked %d times\n%s%s", code, asked, out, errs)
	}
	// Имя, которое сюда не ведёт, а соединение — на названный адрес: сертификат — на имя.
	mode = "good"
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	named := []string{"-url", "https://example.com:" + port + "/local", "-ca", ca, "-connect", "127.0.0.1", "-language", "ru", "-runs", "1", "-system", filepath.Join(dir, "words")}
	if code, out, errs := run(named...); code != 0 {
		t.Errorf("-connect: %d\n%s%s", code, out, errs)
	}
	for want, args := range map[string][]string{
		"-url and -model are required":        {"-model", ""},
		"an address such as https://":         {"-url", "gate:8443"},
		"-runs 0: 1 to 100":                   {"-runs", "0"},
		"-within 0s: longer than that":        {"-within", "0"},
		`-language "kk": en or ru`:            {"-language", "kk"},
		"one line without spaces is expected": {"-token", file("two", "a b\n")},
		"no certificate in it":                {"-ca", file("no.crt", "x")},
		"none: ":                              {"-system", filepath.Join(dir, "none")}, // дальше — слова системы
		"certificate signed by unknown":       {},
		"an address without a port":           {"-connect", "127.0.0.1:8443"},
	} {
		code, out, errs := run(args...)
		if code != 1 || !strings.Contains(out+errs, want) {
			t.Errorf("%q: %d %s%s; want %q", args, code, out, errs, want)
		}
	}
	for _, args := range [][]string{{"-header", "no colon"}, {"-header", "a b: c"}, {"extra"}, {"-nope"}} {
		if code, _, _ := run(args...); code != 2 {
			t.Errorf("%q: %d", args, code)
		}
	}
}
