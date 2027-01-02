package view

import (
	"encoding/json"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// У каждой русской строки страницы есть английская, и лишних в словаре нет.
func TestEnglishHasEveryWord(t *testing.T) {
	var words map[string]string
	if err := json.Unmarshal(enWords, &words); err != nil {
		t.Fatal(err)
	}
	used := map[string]bool{}
	files, err := fs.ReadDir(ui, "ui")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		raw, _ := fs.ReadFile(ui, "ui/"+f.Name())
		list, err := pieces(f.Name(), string(raw))
		if err != nil {
			t.Fatalf("%s: %v", f.Name(), err)
		}
		for _, p := range list {
			if p.text && cyrillic(p.s) && words[p.s] == "" {
				t.Errorf("%s: no English for %q: add it to en.json", f.Name(), p.s)
			}
		}
		out, err := translate(f.Name(), string(raw), words, used)
		if err != nil {
			continue
		}
		if strings.Count(out, "\n") != strings.Count(string(raw), "\n") {
			t.Errorf("%s: %d lines in English and %d in Russian: an error in the browser would name the wrong line", f.Name(), strings.Count(out, "\n"), strings.Count(string(raw), "\n"))
		}
		out = strings.Replace(out, ">Русский<", "><", 1)                              // имя другого языка — на нём самом
		out = regexp.MustCompile(`(?m)^const HIDDEN = .*$`).ReplaceAllString(out, "") // метки бывают на обоих языках
		for _, left := range regexp.MustCompile(`.{0,30}[А-Яа-яЁё]+.{0,30}`).FindAllString(out, -1) {
			t.Errorf("%s: Russian is left in English: %q", f.Name(), left)
		}
	}
	for ru, en := range words {
		if !used[ru] {
			t.Errorf("en.json: %q is not on the page any more", ru)
		}
		// Строки складываются из кусков: пробел, потерянный на краю, склеил бы слова.
		if strings.HasSuffix(ru, " ") != strings.HasSuffix(en, " ") {
			t.Errorf("en.json: %q ends unlike %q", en, ru)
		}
		if regexp.MustCompile(`^[ ,.;:)]`).MatchString(ru) && !regexp.MustCompile(`^[ ,.;:)]|^[KM]$`).MatchString(en) {
			t.Errorf("en.json: %q would be glued to the word before it", en)
		}
	}
}

func TestJSPieces(t *testing.T) {
	src := "const a = \"раз\"; // \"два\"\n/* \"три\"\n*/ const re = /[\"/]\\/\"/g, b = a / 2, c = \"с \\\"кавычкой\\\" // и чертой\"; x = b / c;\n"
	list, err := jsPieces(src)
	if err != nil {
		t.Fatal(err)
	}
	var texts []string
	all := ""
	for _, p := range list {
		all += p.s
		if p.text {
			texts = append(texts, p.s)
		}
	}
	if strings.Join(texts, "|") != `раз|с \"кавычкой\" // и чертой` {
		t.Errorf("strings %q", texts)
	}
	if want := "const a = \"раз\"; \n\n const re = /[\"/]\\/\"/g, b = a / 2, c = \"с \\\"кавычкой\\\" // и чертой\"; x = b / c;\n"; all != want {
		t.Errorf("the rest\n%q\nwant\n%q", all, want)
	}
	for _, bad := range []string{"a = 'одна'", "a = `три`", "a = \"без конца\n\"", "a = \"без конца\nb = 1;\n", "/* без конца", "a = /без конца\n/"} {
		if _, err := jsPieces(bad); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
}

func TestTranslateSaysWhatIsMissing(t *testing.T) {
	words := map[string]string{"да": `so "yes"`, "Имя": "Name <b>", "ещё ·": "more ·"}
	for _, c := range []struct{ name, src, want, fails string }{
		{"a.js", `x = "да" + "ok";`, `x = "so \"yes\"" + "ok";`, ""},
		{"a.js", `x = "нет";`, "", `a.js: no English for "нет"`},
		{"a.html", "<html lang=\"ru\"><a href=\"en/\">ok</a><p title=\"Имя\">\n Имя </p>", "<html lang=\"en\"><a href=\"../\">ok</a><p title=\"Name &lt;b&gt;\">\n Name &lt;b&gt; </p>", ""},
		{"a.html", `<p placeholder="Слово">`, "", `a.html: no English for "Слово"`},
		{"a.css", "a { content:\"ещё · \"; } /* два\nслова */ b {}", "a { content:\"more · \"; } \n b {}", ""},
		{"a.svg", "<svg>Имя</svg>", "<svg>Имя</svg>", ""},
	} {
		got, err := translate(c.name, c.src, words, nil)
		switch {
		case c.fails != "":
			if err == nil || err.Error() != c.fails {
				t.Errorf("%s %q: %v, want %q", c.name, c.src, err, c.fails)
			}
		case err != nil || got != c.want:
			t.Errorf("%s %q: %q %v, want %q", c.name, c.src, got, err, c.want)
		}
	}
}

// Страница по-английски отдаётся под /en/ с теми же запретами и без токена, а чужого там нет.
func TestEnglishPageIsServed(t *testing.T) {
	_, sum, _ := NewToken()
	g := newGate(t)
	g.ask("ivanov", "вопрос", "ответ")
	s, err := NewServer(g.index(), sum, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		return w
	}
	page := get("/en/")
	for _, want := range []string{`<html lang="en">`, "Requests to models", `<script src="app.js">`, `href="../"`, ">Русский<"} {
		if !strings.Contains(page.Body.String(), want) {
			t.Errorf("the page in English has no %q", want)
		}
	}
	if page.Code != 200 || !strings.HasPrefix(page.Header().Get("Content-Type"), "text/html") || page.Header().Get("Content-Security-Policy") == "" {
		t.Errorf("the page in English: %d %v", page.Code, page.Header())
	}
	js := get("/en/app.js")
	if js.Code != 200 || !strings.Contains(js.Header().Get("Content-Type"), "javascript") || !strings.Contains(js.Body.String(), `"just now"`) || !strings.Contains(js.Body.String(), `"en-GB"`) {
		t.Errorf("/en/app.js: %d %s", js.Code, js.Header().Get("Content-Type"))
	}
	if ru := get("/"); !strings.Contains(ru.Body.String(), `<html lang="ru">`) || !strings.Contains(ru.Body.String(), `href="en/"`) || !strings.Contains(ru.Body.String(), "Запросы к моделям") {
		t.Error("the page in Russian is not the one it was")
	}
	if w := get("/en"); w.Code/100 != 3 || w.Header().Get("Location") != "/en/" {
		t.Errorf("/en: %d to %q, want the page", w.Code, w.Header().Get("Location"))
	}
	for _, path := range []string{"/en/en.json", "/en/ui/app.js", "/en/api/status"} {
		if w := get(path); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d, want 404", path, w.Code)
		}
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest("POST", "/en/", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /en/: %d", w.Code)
	}
}
