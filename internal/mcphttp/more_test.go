package mcphttp

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ⭐ Список, в котором не всё, так и назван: иначе агент посчитает по первым 50 и
// скажет «просроченных задач — 50» (P-994). Говорит об этом сама система (more —
// место) или полная страница (more — число).
func TestMore(t *testing.T) {
	const place, none = `"more": "/next", `, ``
	for name, tc := range map[string]struct {
		more string // слово описания
		next any    // что стоит в ответе по месту /next; nil — места нет
		cut  bool
	}{
		"no such place":                {place, nil, false},
		"a null":                       {place, json.RawMessage("null"), false},
		"no":                           {place, false, false},
		"zero":                         {place, 0, false},
		"an empty text":                {place, "", false},
		"an empty list":                {place, []any{}, false},
		"a number":                     {place, 50, true},
		"a token":                      {place, "CAEaAggD", true},
		"yes":                          {place, true, true},
		"a link":                       {place, map[string]any{"href": "x"}, true},
		"the description says nothing": {none, 50, false},
		"a full page":                  {`"more": 5, `, nil, true},
		"more than a page":             {`"more": 4, `, nil, true},
		"less than a page":             {`"more": 6, `, nil, false},
		"a page, whatever is in /next": {`"more": 6, `, 50, false},
	} {
		t.Run(name, func(t *testing.T) {
			c := newCRM(t, nil)
			c.next = tc.next
			s := c.server(newReceipts(t), limits, nil)
			s.d = parse(t, strings.Replace(crmFile, place, tc.more, 1))
			s.c.d = s.d
			text, isErr := callTool(t, s, "list_deals", `{}`)
			if isErr || strings.Count(text, `"ID"`) != 5 {
				t.Fatalf("%v %s", isErr, text)
			}
			if got := strings.Contains(text, `"truncated":true`); got != tc.cut || got != strings.Contains(text, "do not count by it and do not say that nothing else is there") {
				t.Errorf("cut: %v, want %v: %s", got, tc.cut, text)
			}
		})
	}
	// Описание словами говорит, как это узнаётся.
	text := strings.Join(parse(t, crmFile).Text(), "\n")
	if !strings.Contains(text, "and the agent sees ID, TITLE; there are more records when /next has something") {
		t.Errorf("in words:\n%s", text)
	}
	text = strings.Join(parse(t, strings.Replace(crmFile, place, `"more": 50, `, 1)).Text(), "\n")
	if !strings.Contains(text, "and the agent sees ID, TITLE; there may be more records when it gives 50") {
		t.Errorf("in words:\n%s", text)
	}
}

// ⭐ Готовые описания: список, который система отдала не целиком, назван таким.
// Ответы — той формы, какую называет документация каждой.
func TestReadyListsSayWhenTheyAreCut(t *testing.T) {
	page := func(n int, rec string) string {
		return "[" + strings.TrimSuffix(strings.Repeat(rec+",", n), ",") + "]"
	}
	lists := map[string]struct{ args, cut, whole string }{
		"amocrm find_leads": {`{"words":"окна"}`,
			`{"_page":1,"_links":{"self":{"href":"x"},"next":{"href":"https://example.amocrm.ru/api/v4/leads?page=2"}},"_embedded":{"leads":[{"id":1}]}}`,
			`{"_page":1,"_links":{"self":{"href":"x"}},"_embedded":{"leads":[{"id":1}]}}`},
		"bitrix24 find_deals":        {`{"title":"а"}`, `{"result":[{"ID":"1"}],"next":50,"total":73}`, `{"result":[{"ID":"1"}],"total":1}`},
		"jira find_issues":           {`{"jql":"project = SUP"}`, `{"issues":[{"key":"SUP-1"}],"nextPageToken":"CAEaAggD","isLast":false}`, `{"issues":[{"key":"SUP-1"}],"isLast":true}`},
		"kaspi list_orders":          {`{"state":"NEW","since":1766300000000,"page":0}`, `{"data":` + page(100, `{"id":"1"}`) + `}`, `{"data":` + page(99, `{"id":"1"}`) + `}`},
		"moysklad find_orders":       {`{"words":"а"}`, `{"meta":{"size":73,"limit":50,"offset":0,"nextHref":"https://api.moysklad.ru/x"},"rows":[{"id":"1"}]}`, `{"meta":{"size":1,"limit":50,"offset":0},"rows":[{"id":"1"}]}`},
		"yandex-tracker find_issues": {`{"query":"Queue: SUP"}`, page(50, `{"key":"SUP-1"}`), page(49, `{"key":"SUP-1"}`)},
	}
	files, err := filepath.Glob(filepath.Join("..", "..", "configs", "systems", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no ready descriptions: %v", err)
	}
	tried := 0
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		d := parse(t, string(raw))
		for _, name := range d.names {
			tool := d.tools[name]
			x, known := lists[d.Name+" "+name]
			if says := tool.more != "" || tool.page > 0; says != known {
				t.Errorf("%s of %s says when its list is cut: %v; the test knows it: %v", name, d.Name, says, known)
			}
			if !known {
				continue
			}
			tried++
			answer := ""
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, answer) }))
			defer srv.Close()
			addr := Address{BaseURL: srv.URL, Secrets: map[string]string{}}
			for _, need := range d.Needs() {
				addr.Secrets[need] = secretFile(t, "k0123456789")
			}
			s := New(quick(Config{Agent: "bot", Description: d, Address: addr, Limits: limits}), nil)
			for _, tc := range []struct {
				answer string
				cut    bool
			}{{x.cut, true}, {x.whole, false}} {
				answer = tc.answer
				if text, isErr := callTool(t, s, name, x.args); isErr || !strings.Contains(text, `"records":[{`) || strings.Contains(text, `"truncated":true`) != tc.cut {
					t.Errorf("%s of %s: %v %.300s; want it cut: %v", name, d.Name, isErr, text, tc.cut)
				}
			}
		}
	}
	if tried != len(lists) {
		t.Errorf("%d lists tried of %d", tried, len(lists))
	}
}
