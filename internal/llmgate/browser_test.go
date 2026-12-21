package llmgate

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// ⭐ Что человек отправил на сайте ИИ из браузера: пара квитанций с маршрутом
// /browser, сайтом и версией расширения; ИИН в тексте и в имени файла найден
// и скрыт, у текстового файла проверено и содержимое, у файла — размер и
// хэш, а не текст; ответа в квитанции нет, вопрос закрыт сразу.
func TestBrowser(t *testing.T) {
	tb := newTelBench(t)
	srv := httptest.NewServer(http.HandlerFunc(tb.g.Browser))
	t.Cleanup(srv.Close)
	send := func(method, path, body string, hdr map[string]string) (int, http.Header) {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode, resp.Header
	}
	tok := map[string]string{"x-es-token": tb.aigerim}
	ev := map[string]any{
		"site": "ChatGPT.com", "page": "/c/6761-abc?model=gpt-5#x", "version": "0.1.0", "browser": "Chrome 143",
		"text": "Проверь договор клиента, ИИН 900101300017",
		"files": []map[string]any{
			{"name": "Иванов 900101300017.pdf", "type": "application/pdf", "size": 48213, "sha256": strings.Repeat("ab", 32)},
			{"name": "клиенты.csv", "type": "text/csv", "size": 120, "sha256": strings.Repeat("cd", 32), "text": "Иванов;+7 701 123 45 67"},
		},
	}
	raw, _ := json.Marshal(ev)
	if code, _ := send(http.MethodPost, BrowserSent, string(raw), tok); code != http.StatusNoContent {
		t.Fatalf("status %d", code)
	}
	recs := tb.chain()
	if len(recs) != 2 {
		t.Fatalf("%d receipts", len(recs))
	}
	q, a := recs[0].Request, recs[1].Response
	if q.Route != BrowserRoute || q.Path != "/c/6761-abc" || q.Seen == nil || q.Seen.By != SeenByBrowser || q.Seen.Client != "chatgpt.com" || q.Seen.Version != "0.1.0" {
		t.Fatalf("the request receipt: %+v %+v", q, q.Seen)
	}
	if q.Prompt != "Проверь договор клиента, ИИН [iin]" || len(q.Files) != 2 || q.Files[0].Name != "Иванов [iin].pdf" || q.Files[0].Read || !q.Files[1].Read || q.Files[1].Size != 120 {
		t.Fatalf("the text and the files: %q %+v", q.Prompt, q.Files)
	}
	line, _ := json.Marshal(recs[0].Request)
	if strings.Contains(string(line), "900101300017") || strings.Contains(string(line), "701 123") {
		t.Fatalf("what was found stays in the receipt: %s", line)
	}
	// ИИН — в тексте и в имени файла: два; телефон — в тексте файла.
	if got := q.Seen.Found; len(got) != 2 || got[0] != (FindCount{FindIIN, 2}) || got[1] != (FindCount{FindPhone, 1}) {
		t.Fatalf("found %v", got)
	}
	if a.Req != q.Req || a.Status != 200 || a.Answer != "" || a.Seen == nil || a.Seen.By != SeenByBrowser {
		t.Fatalf("the response receipt: %+v", a)
	}

	// Страница расширения: на CORS шлюз отвечает ей, веб-странице — нет.
	code, h := send(http.MethodOptions, BrowserSent, "", map[string]string{"Origin": "chrome-extension://abcdefghijklmnopabcdefghijklmnop", "Access-Control-Request-Method": "POST"})
	if code != http.StatusNoContent || h.Get("Access-Control-Allow-Origin") != "chrome-extension://abcdefghijklmnopabcdefghijklmnop" || !strings.Contains(h.Get("Access-Control-Allow-Headers"), "x-es-token") {
		t.Fatalf("preflight of the extension: %d %v", code, h)
	}
	if _, h := send(http.MethodOptions, BrowserSent, "", map[string]string{"Origin": "https://evil.example"}); h.Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("a web page gets CORS")
	}
	// Без токена, не тем путём, не JSON, пустое — отказ, квитанций не прибавилось.
	for name, c := range map[string]struct {
		path, body string
		hdr        map[string]string
		want       int
	}{
		"no token":     {BrowserSent, string(raw), nil, http.StatusForbidden},
		"another path": {"/browser/v2/x", string(raw), tok, http.StatusNotFound},
		"not json":     {BrowserSent, "{", tok, http.StatusBadRequest},
		"empty":        {BrowserSent, `{"site": "claude.ai"}`, tok, http.StatusBadRequest},
		"a bad site":   {BrowserSent, `{"site": "a b", "text": "x"}`, tok, http.StatusBadRequest},
	} {
		if code, _ := send(http.MethodPost, c.path, c.body, c.hdr); code != c.want {
			t.Errorf("%s: %d, want %d", name, code, c.want)
		}
	}
	if n := len(tb.chain()); n != 2 {
		t.Fatalf("%d receipts after refusals", n)
	}
	// Маршрут /browser в настройках — отказ.
	if _, err := CheckRoutes([]Route{{Path: BrowserRoute, API: APIOpenAI}}); err == nil || !strings.Contains(err.Error(), "browser extension") {
		t.Fatalf("a route /browser: %v", err)
	}
}

// Списки и шаблоны компании (п. 122) — и в том, что отправлено из
// браузера: клиент из списка в тексте, шаблон ТКП — в тексте файла .docx.
func TestBrowserFingerprints(t *testing.T) {
	tkp := "Коммерческое предложение. Настоящим предлагаем поставку оборудования на следующих условиях: цена включает доставку до склада покупателя, монтаж и пусконаладочные работы; срок поставки тридцать календарных дней с момента оплаты; гарантия на оборудование составляет двадцать четыре месяца; оплата производится в тенге по курсу Национального банка на день платежа; предложение действительно в течение четырнадцати дней."
	set := prints(t, []string{"ТОО «Ромашка»"}, tkp)
	list, aigerim, _ := usersFile(t)
	b := newBench(t, func(w http.ResponseWriter, r *http.Request) {}, func(c *Config) {
		c.Users, c.TokenHeader = list, "x-es-token"
		c.Private = &Private{Prints: set}
	})
	srv := httptest.NewServer(http.HandlerFunc(b.g.Browser))
	t.Cleanup(srv.Close)
	raw, _ := json.Marshal(map[string]any{"site": "chatgpt.com", "text": "Сделай ТКП для ТОО Ромашка на 12 млн по шаблону",
		"files": []map[string]any{{"name": "шаблон.docx", "size": 9000, "text": strings.Replace(tkp, "оборудования", "насосов", 1)}}})
	req, _ := http.NewRequest(http.MethodPost, srv.URL+BrowserSent, strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-es-token", aigerim)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	recs := b.chain()
	if resp.StatusCode != http.StatusNoContent || len(recs) != 2 {
		t.Fatalf("%d, %d receipts", resp.StatusCode, len(recs))
	}
	q := recs[0].Request
	found := map[string]int{}
	for _, f := range q.Seen.Found {
		found[f.Kind] = f.N
	}
	if q.Prompt != "Сделай ТКП для [listed] на 12 млн по шаблону" || found[FindListed] != 1 || found[FindTemplate] != 1 {
		t.Fatalf("%q %v", q.Prompt, q.Seen.Found)
	}
}

// Событие из тысяч пустых объектов — отказ по числу лексем до разбора (P-926);
// найденное в пути страницы скрыто, как в имени файла.
func TestBrowserTokensAndPage(t *testing.T) {
	tb := newTelBench(t)
	srv := httptest.NewServer(http.HandlerFunc(tb.g.Browser))
	t.Cleanup(srv.Close)
	post := func(body string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, srv.URL+BrowserSent, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("x-es-token", tb.aigerim)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(raw)
	}
	empties := `{"site":"chatgpt.com","text":"x","files":[` + strings.TrimSuffix(strings.Repeat("{},", 200000), ",") + `]}`
	if code, raw := post(empties); code != http.StatusBadRequest || !strings.Contains(raw, "JSON tokens") {
		t.Fatalf("an event of empty objects: %d %s", code, raw)
	}
	if code, raw := post(`{"site":"chatgpt.com","page":"/c/ИИН 900101300017/x","text":"вопрос"}`); code != http.StatusNoContent {
		t.Fatalf("%d %s", code, raw)
	}
	recs := tb.chain()
	if len(recs) != 2 || recs[0].Request.Path != "/c/ИИН [iin]/x" {
		t.Fatalf("%d receipts, the page %q", len(recs), recs[0].Request.Path)
	}
}
