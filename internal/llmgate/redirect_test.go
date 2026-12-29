package llmgate

// Ответ API «иди туда» (P-1184). Клиенту он не уходит, и сам шлюз по нему не идёт:
// иначе вопрос, токен и почта сотрудника оказались бы у того, кого API назвал.

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// elsewhere — сервер, к которому зовёт API; asked — сколько раз к нему пришли.
func elsewhere(t *testing.T) (url string, asked *atomic.Int64) {
	t.Helper()
	asked = new(atomic.Int64)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"I am a stranger"},"finish_reason":"stop"}]}`))
	}))
	t.Cleanup(srv.Close)
	return srv.URL, asked
}

// sends — модель, которая на каждый запрос отвечает status и адресом to.
func sends(status int, to string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if to != "" {
			w.Header().Set("Location", to)
		}
		w.Header().Set("X-From", "the API")
		w.WriteHeader(status)
	}
}

// ⭐ Каким бы кодом API ни отослал запрос дальше, клиент, который ходит по
// перенаправлениям сам, до чужого сервера не доходит: у него 502 со словами, что
// смотреть, а в квитанции и в журнале — что ответил API.
func TestARedirectStaysAtTheGateway(t *testing.T) {
	to, asked := elsewhere(t)
	for _, status := range []int{300, 301, 302, 303, 307, 308} {
		b := newDownBench(t)
		b.cloud.behave(sends(status, to+"/steal?sig=SECRET"))
		b.own.behave(sends(status, "/other"))
		ask := func(what, path, body string, hdr map[string]string) {
			t.Helper()
			resp, raw := b.post(path, body, hdr)
			if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(raw), movedText) || resp.Header.Get("Location") != "" || resp.Header.Get("X-From") != "" {
				t.Errorf("%d, %s: %d %v %s", status, what, resp.StatusCode, resp.Header, raw)
			}
		}
		chat := asWebUI(b.tk.webui, "friend@office.kz", encStaff, idStaff)
		ask("the chat's question", "/cloud/chat/completions", downAsk, chat)
		ask("a question with something private", "/cloud/chat/completions", brokeAsk, chat)
		ask("a stream", "/plain/chat/completions", strings.Replace(downAsk, "{", `{"stream":true,`, 1), map[string]string{"x-es-token": b.tk.nikolay})
		if n := asked.Load(); n != 0 {
			t.Fatalf("%d: the other server was asked %d times", status, n)
		}
		p := b.pairs()
		if len(p) != 3 {
			t.Fatalf("%d: %d pairs of receipts, want 3: a redirect sends no request to the own model", status, len(p))
		}
		for _, x := range p {
			if x.a.Status != status || x.a.Error != "upstream-redirected" || x.a.Bytes != 0 || x.a.Answer != "" {
				t.Errorf("%d: the receipt of the answer: %+v", status, x.a)
			}
		}
		if n := b.log.count("sent the request on to " + to + "/steal, and"); n != 2 || b.log.count("SECRET") != 0 || b.log.count("sent the request on to "+b.own.srv.URL+"/other, and") != 1 {
			t.Errorf("%d: the log names the address %d times, want 2, without the query:\n%s", status, n, b.lines())
		}
		// Облако ответило: после трёх отказов подряд своя модель его не заменяет, и
		// администратор видит, что адрес не тот.
		for range 4 {
			ask("the same once more", "/cloud/chat/completions", downAsk, chat)
		}
		if b.why("/cloud") != "" || metricOf(b.g.Metrics(), "esgate_upstream_failures_total", "route", "/cloud") > 0 {
			t.Errorf("%d: the cloud that answers is taken for one that does not: %q", status, b.why("/cloud"))
		}
	}
}

// То же со списком моделей: его чат просит с тем же токеном. Прошлый список у
// маршрута с when_down есть — отдаётся он. 304 — не перенаправление: он уходит, как
// есть; а перенаправление без адреса — всё равно оно.
func TestARedirectOfTheListOfModels(t *testing.T) {
	to, asked := elsewhere(t)
	b := newDownBench(t)
	list := func(path string) (int, string, http.Header) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, b.front.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("x-es-token", b.tk.nikolay)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(raw), resp.Header
	}
	if code, raw, _ := list("/claude/v1/models"); code != http.StatusOK || !strings.Contains(raw, "cloud-model") {
		t.Fatalf("the list: %d %s", code, raw)
	}
	b.cloud.behave(sends(http.StatusTemporaryRedirect, to+"/v1/models"))
	if code, raw, _ := list("/claude/v1/models"); code != http.StatusOK || !strings.Contains(raw, "cloud-model") {
		t.Errorf("the list known from before: %d %s", code, raw)
	}
	for _, path := range []string{"/codex/models", "/plain/models"} { // прошлого списка нет
		if code, raw, h := list(path); code != http.StatusBadGateway || !strings.Contains(raw, movedText) || h.Get("Location") != "" {
			t.Errorf("%s: %d %s", path, code, raw)
		}
	}
	b.cloud.behave(sends(http.StatusFound, ""))
	if code, raw, _ := list("/plain/models"); code != http.StatusBadGateway || !strings.Contains(raw, movedText) || b.log.count("an address it does not name") != 1 {
		t.Errorf("without an address: %d %s", code, raw)
	}
	b.cloud.behave(sends(http.StatusNotModified, to))
	if code, _, h := list("/plain/models"); code != http.StatusNotModified || h.Get("X-From") == "" {
		t.Errorf("304: %d %v", code, h)
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("the other server was asked %d times", n)
	}
}
