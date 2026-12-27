package llmgate

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// vouchTokens — токены списка vouchList.
type vouchTokens struct{ webui, farsvc, own, petrova string }

// vouchList — список сотрудников с доверенными службами (DECISIONS п.
// 104–105): webui пускают к моделям с 127.0.0.1 и ::1 (оттуда шлёт тест),
// farsvc — только с 10.0.0.5, own называет человека в своём заголовке;
// petrova и sidorova — с email и доступом к моделям, ivanov — с email, но
// только в базу.
func vouchList(t *testing.T) (*users.List, vouchTokens) {
	t.Helper()
	var tk vouchTokens
	var sumW, sumF, sumO, sumP string
	tk.webui, sumW = users.NewToken()
	tk.farsvc, sumF = users.NewToken()
	tk.own, sumO = users.NewToken()
	tk.petrova, sumP = users.NewToken()
	_, sumS := users.NewToken()
	_, sumI := users.NewToken()
	body := `{"users": [` +
		`{"name": "webui", "token_sha256": "` + sumW + `", "access": ["llm"], "vouches": "X-OpenWebUI-User-Email", "from": ["127.0.0.1", "::1"]},` +
		`{"name": "farsvc", "token_sha256": "` + sumF + `", "access": ["llm"], "vouches": "X-OpenWebUI-User-Email", "from": ["10.0.0.5"]},` +
		`{"name": "own", "token_sha256": "` + sumO + `", "access": ["llm"], "vouches": "X-User-Email", "from": ["127.0.0.1"]},` +
		`{"name": "petrova", "token_sha256": "` + sumP + `", "access": ["llm"], "email": "petrova@office.kz", "department": "Продажи"},` +
		`{"name": "sidorova", "token_sha256": "` + sumS + `", "access": ["llm"], "email": "sidorova@office.kz"},` +
		`{"name": "ivanov", "token_sha256": "` + sumI + `", "access": ["pg-shop"], "email": "ivanov@office.kz"}]}`
	path := filepath.Join(t.TempDir(), "users.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := users.Load(path, users.Options{Service: "llm"})
	if err != nil {
		t.Fatal(err)
	}
	return list, tk
}

// webUIChat — номер разговора в заголовках webUIHeaders.
const webUIChat = "1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed"

// webUIHeaders — заголовки запроса Open WebUI к подключению модели: токен
// службы в своём заголовке подключения, сведения о сотруднике и номер
// разговора (ENABLE_FORWARD_USER_INFO_HEADERS), ключ LiteLLM — в
// Authorization, как его ставит Open WebUI из ключа подключения.
func webUIHeaders(token, email string) map[string]string {
	return map[string]string{
		"x-es-token":             token,
		"Authorization":          "Bearer sk-litellm",
		"X-OpenWebUI-User-Name":  "%D0%9F%D0%B5%D1%82%D1%80%D0%BE%D0%B2%D0%B0",
		"X-OpenWebUI-User-Id":    "6f1c2a7e-0d4b-4a59-9c1e-2b7d3f8a9e10",
		"X-OpenWebUI-User-Email": email,
		"X-OpenWebUI-User-Role":  "user",
		"X-OpenWebUI-Chat-Id":    webUIChat,
	}
}

const (
	chatAsk    = `{"model":"qwen","messages":[{"role":"user","content":"какой остаток по товару 15"}]}`
	chatAnswer = `{"id":"c1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"12 штук"},"finish_reason":"stop"}],"usage":{"prompt_tokens":9,"completion_tokens":3}}`
)

// requests — квитанции запросов по порядку: квитанция ответа одного запроса
// может лечь и после квитанции запроса следующего.
func requests(recs []rec) []rec {
	var out []rec
	for _, r := range recs {
		if r.Step == StepRequest {
			out = append(out, r)
		}
	}
	return out
}

// ⭐ Этап 3 подключения Open WebUI (DECISIONS п. 105): запрос с токеном
// службы записан на сотрудника, которого она назвала, — под его логином, с
// via и token_id службы; номер разговора — сеанс, служебный запрос Open WebUI
// (название разговора) — класс title_generation. До модели не доходят ни
// заголовки Open WebUI, ни токен, а ключ LiteLLM доходит; email нет ни там, ни
// в квитанции. Личный токен с заголовком Open WebUI — по-прежнему его
// владелец: чужой email не в счёт.
func TestServiceNamesTheSender(t *testing.T) {
	list, tk := vouchList(t)
	var mu sync.Mutex
	var got []http.Header
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.Header.Clone())
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, chatAnswer)
	}, func(c *Config) { c.Users, c.TokenHeader = list, "x-es-token" })
	title := webUIHeaders(tk.webui, "petrova@office.kz")
	title["X-OpenWebUI-Task"] = "title_generation"
	for i, h := range []map[string]string{
		webUIHeaders(tk.webui, "Petrova@Office.kz"),
		title,
		webUIHeaders(tk.petrova, "director@office.kz"),
	} {
		if resp, raw := b.post("/openai/chat/completions", chatAsk, h); resp.StatusCode != http.StatusOK || string(raw) != chatAnswer {
			t.Fatalf("request %d: %d %s", i+1, resp.StatusCode, raw)
		}
	}
	recs := b.chain()
	reqs := requests(recs)
	if len(recs) != 6 || len(reqs) != 3 {
		t.Fatalf("%d receipts, %d of requests; want 6 and 3", len(recs), len(reqs))
	}
	if r := reqs[0]; r.Action != "petrova" || r.Request.Via != "webui" || r.Request.TokenID != users.ID(tk.webui) || r.Request.Session != webUIChat || r.Request.Class != "" {
		t.Errorf("the chat's request: %s via %q, token_id %q, session %q, class %q", r.Action, r.Request.Via, r.Request.TokenID, r.Request.Session, r.Request.Class)
	}
	if r := reqs[1]; r.Action != "petrova" || r.Request.Via != "webui" || r.Request.Session != webUIChat || r.Request.Class != "title_generation" {
		t.Errorf("the chat's title request: %s via %q, session %q, class %q", r.Action, r.Request.Via, r.Request.Session, r.Request.Class)
	}
	if r := reqs[2]; r.Action != "petrova" || r.Request.Via != "" || r.Request.TokenID != users.ID(tk.petrova) {
		t.Errorf("a personal token with a header of Open WebUI: %s via %q, token_id %q", r.Action, r.Request.Via, r.Request.TokenID)
	}
	for _, r := range recs {
		if strings.Contains(string(r.Body), "office.kz") {
			t.Errorf("an email in the receipt: %s", r.Body)
		}
	}
	if len(got) != 3 {
		t.Fatalf("the model saw %d requests", len(got))
	}
	for i, h := range got {
		for k := range h {
			if strings.HasPrefix(strings.ToLower(k), "x-openwebui-") || strings.EqualFold(k, "x-es-token") {
				t.Errorf("request %d: %s reached the model", i+1, k)
			}
		}
		if h.Get("Authorization") != "Bearer sk-litellm" {
			t.Errorf("request %d: the key of LiteLLM did not reach it: %q", i+1, h.Get("Authorization"))
		}
	}
	if n := metricOf(b.g.Metrics(), "esgate_requests_vouched_total", "via", "webui"); n != 2 {
		t.Errorf("esgate_requests_vouched_total{via=webui} = %v, want 2", n)
	}
}

// Отказы запросам службы — 403 permission_error с причиной словами, без
// квитанции и мимо модели; счёт — esgate_refused_total{why="vouch"}. Отказ
// тому, кого служба назвала, — строка журнала с его именем; токен службы не
// с её адреса — строка о незнакомце.
func TestServiceRefusals(t *testing.T) {
	list, tk := vouchList(t)
	b := newBench(t, plainAPI, func(c *Config) { c.Users, c.TokenHeader = list, "x-es-token" })
	log := b.logTo()
	noEmail := webUIHeaders(tk.webui, "")
	delete(noEmail, "X-OpenWebUI-User-Email")
	for _, c := range []struct {
		name string
		hdr  map[string]string
		want string
	}{
		{"no email", noEmail, "webui did not name the person: its X-OpenWebUI-User-Email header is missing or empty"},
		{"an email nobody has", webUIHeaders(tk.webui, "nobody@office.kz"), "webui named nobody@office.kz, and nobody on the users list has this email"},
		{"a person without the models", webUIHeaders(tk.webui, "ivanov@office.kz"), "ivanov may not use llm"},
		{"the service from another address", webUIHeaders(tk.farsvc, "petrova@office.kz"), "the token of the service farsvc came from 127.0.0.1:"},
	} {
		resp, raw := b.post("/openai/chat/completions", chatAsk, c.hdr)
		var e struct {
			Error struct{ Type, Message string }
		}
		_ = json.Unmarshal(raw, &e)
		if resp.StatusCode != http.StatusForbidden || e.Error.Type != "permission_error" || !strings.Contains(e.Error.Message, c.want) ||
			!strings.HasSuffix(e.Error.Message, ": ask your administrator") {
			t.Errorf("%s: %d %s; want 403 permission_error saying %q", c.name, resp.StatusCode, raw, c.want)
		}
	}
	// Чужой личный токен — отказ отправителю, не службе.
	if resp, _ := b.post("/openai/chat/completions", chatAsk, map[string]string{"x-es-token": users.TokenPrefix + "nope"}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("a token not on the list: %d", resp.StatusCode)
	}
	if n := b.hits.Load(); n != 0 {
		t.Fatalf("%d refused requests reached the model", n)
	}
	if recs := b.chain(); len(recs) != 0 {
		t.Fatalf("refused requests left %d receipts", len(recs))
	}
	m := b.g.Metrics()
	if metricOf(m, "esgate_refused_total", "why", "vouch") != 4 || metricOf(m, "esgate_refused_total", "why", "sender") != 1 || metricOf(m, "esgate_requests_vouched_total", "via", "webui") != 0 {
		t.Errorf("metrics: vouch %v, sender %v, vouched %v", metricOf(m, "esgate_refused_total", "why", "vouch"),
			metricOf(m, "esgate_refused_total", "why", "sender"), metricOf(m, "esgate_requests_vouched_total", "via", "webui"))
	}
	if log.count("came from an address not on its from list") != 1 || log.count("a request a service vouched for is refused") != 3 || log.count("user=ivanov") != 1 {
		t.Errorf("the log:\n%s", log.buf.String())
	}
}

// Служба со своим заголовком: человек назван в нём, и заголовок до модели не
// доходит — ни с запросом, ни со списком моделей.
func TestServiceOwnHeaderIsDropped(t *testing.T) {
	list, tk := vouchList(t)
	var mu sync.Mutex
	var got []http.Header
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.Header.Clone())
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/models") {
			io.WriteString(w, `{"object":"list","data":[{"id":"qwen","object":"model"}]}`)
			return
		}
		io.WriteString(w, chatAnswer)
	}, func(c *Config) { c.Users, c.TokenHeader = list, "x-es-token" })
	h := map[string]string{"x-es-token": tk.own, "X-User-Email": "sidorova@office.kz"}
	if resp, raw := b.post("/openai/chat/completions", chatAsk, h); resp.StatusCode != http.StatusOK {
		t.Fatalf("a request of the service: %d %s", resp.StatusCode, raw)
	}
	req, err := http.NewRequest(http.MethodGet, b.front.URL+"/openai/models", nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range h {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the model list: %d", resp.StatusCode)
	}
	if reqs := requests(b.chain()); len(reqs) != 1 || reqs[0].Action != "sidorova" || reqs[0].Request.Via != "own" {
		t.Fatalf("receipts: %+v", reqs)
	}
	if len(got) != 2 {
		t.Fatalf("the model saw %d requests", len(got))
	}
	for i, h := range got {
		if v := h.Get("X-User-Email"); v != "" {
			t.Errorf("request %d: the service's header reached the model: %q", i+1, v)
		}
	}
}

// Места — у людей, а не у службы: у каждого, кого назвала служба, свои
// max_requests_per_person. Иначе весь офис в чате делил бы места одной записи
// webui.
func TestPeopleOfAServiceHoldTheirOwnShare(t *testing.T) {
	list, tk := vouchList(t)
	release := make(chan struct{})
	reached := make(chan struct{}, 4)
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {
		reached <- struct{}{}
		<-release
		plainAPI(w, r)
	}, func(c *Config) {
		c.Users, c.TokenHeader = list, "x-es-token"
		c.MaxRequests, c.MaxPerPerson = 4, 1
	})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	defer free()
	var wg sync.WaitGroup
	for _, email := range []string{"petrova@office.kz", "sidorova@office.kz"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if resp, raw := b.post(msgPath, askBody, webUIHeaders(tk.webui, email)); resp.StatusCode != http.StatusOK {
				t.Errorf("%s within the limits: %d %s", email, resp.StatusCode, raw)
			}
		}()
		select {
		case <-reached:
		case <-time.After(10 * time.Second):
			free()
			t.Fatalf("the request named %s did not reach the model: the people of a service share its places", email)
		}
	}
	resp, err := quickPost(b, webUIHeaders(tk.webui, "petrova@office.kz"))
	if err != nil {
		free()
		t.Fatalf("over petrova's limit, no answer at once: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests || !strings.Contains(string(body), "petrova has 1 requests") {
		free()
		t.Fatalf("over petrova's limit: %d %s", resp.StatusCode, body)
	}
	free()
	wg.Wait()
}
