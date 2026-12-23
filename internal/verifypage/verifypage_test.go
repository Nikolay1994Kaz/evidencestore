package verifypage

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func testParts(t *testing.T) Parts {
	t.Helper()
	der, err := os.ReadFile("../../configs/tsa/digicert/DigiCertTrustedRootG4.crt")
	if err != nil {
		t.Fatal(err)
	}
	return Parts{Program: append([]byte("\x00asm\x01\x00\x00\x00"), strings.Repeat("тело ", 1000)...), Glue: "globalThis.Go = class {};\n", Roots: []Root{{"Служба <1>", "Authority <1>", der}}}
}

var element = regexp.MustCompile(`(?s)<(script|style)([^>]*)>(.*?)</(?:script|style)>`)

// ⭐ Страница целая: программа в ней — та же, скрипты и стиль разрешены по их
// хэшам и других нет, а наружу ей идти некуда.
func TestBuild(t *testing.T) {
	p := testParts(t)
	out, err := Build(p)
	if err != nil {
		t.Fatal(err)
	}
	html := string(out)
	if again, _ := Build(p); !bytes.Equal(out, again) {
		t.Error("the same parts give another page")
	}
	if strings.Contains(html, "{{") {
		t.Error("a part of the page is not filled in")
	}
	csp := regexp.MustCompile(`http-equiv="Content-Security-Policy" content="([^"]+)"`).FindStringSubmatch(html)
	if csp == nil || !strings.HasPrefix(csp[1], "default-src 'none'; ") || strings.Contains(csp[1], "unsafe-inline") || strings.Contains(csp[1], "'unsafe-eval'") || strings.Contains(csp[1], "http") {
		t.Fatalf("CSP: %q", csp)
	}
	data := map[string]string{}
	code := 0
	for _, m := range element.FindAllStringSubmatch(html, -1) {
		if id := regexp.MustCompile(`type="([^"]+)" id="(\w+)"`).FindStringSubmatch(m[2]); id != nil {
			data[id[2]] = m[3]
			continue
		}
		code++
		if m[2] != "" || !strings.Contains(csp[1], hash(m[3])) {
			t.Errorf("a %s the page's rules do not allow: %.60q", m[1], m[3])
		}
	}
	if code != 4 || strings.Count(csp[1], "'sha256-") != 4 {
		t.Errorf("%d scripts and styles, CSP %q", code, csp[1])
	}
	packed, err := base64.StdEncoding.DecodeString(data["program"])
	if err != nil {
		t.Fatal(err)
	}
	z, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(z); err != nil || !bytes.Equal(got, p.Program) {
		t.Errorf("the program in the page is another one: %v", err)
	}
	var roots []struct {
		Name map[string]string
		DER  []byte
	}
	if err := json.Unmarshal([]byte(data["roots"]), &roots); err != nil || len(roots) != 1 || roots[0].Name["ru"] != "Служба <1>" || roots[0].Name["en"] != "Authority <1>" || !bytes.Equal(roots[0].DER, p.Roots[0].DER) || strings.Contains(data["roots"], "<") {
		t.Errorf("the roots: %v in %s", err, data["roots"])
	}
	// Ни одной загрузки: только ссылка, по которой идёт сам человек.
	if n := regexp.MustCompile(`(?i)\s(?:src|srcset|action|data|poster|background)\s*=`).FindAllString(page, -1); len(n) > 0 {
		t.Errorf("the page loads something: %q", n)
	}
	if links := regexp.MustCompile(`href="[^"]*"`).FindAllString(page, -1); !slices.Equal(links, []string{`href="https://github.com/Nikolay1994Kaz/evidencestore/releases"`}) {
		t.Errorf("links: %q", links)
	}
	for _, s := range []string{engine, app, style} {
		if m := regexp.MustCompile(`\bfetch\(|XMLHttpRequest|WebSocket|sendBeacon|EventSource|importScripts|\bimport\(|innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|@import|url\(`).FindString(s); m != "" {
			t.Errorf("the page's own code uses %q", m)
		}
	}
}

func TestBuildRefuses(t *testing.T) {
	for name, spoil := range map[string]func(*Parts){
		"not a program":           func(p *Parts) { p.Program = []byte("\x7fELF") },
		"no program":              func(p *Parts) { p.Program = nil },
		"no roots":                func(p *Parts) { p.Roots = nil },
		"a root that is not one":  func(p *Parts) { p.Roots = append(p.Roots, Root{"x", "x", []byte("x")}) },
		"a script that ends":      func(p *Parts) { p.Glue += `"</ScRiPt>"` },
		"a script with a comment": func(p *Parts) { p.Glue += `"<!--"` },
	} {
		p := testParts(t)
		spoil(&p)
		if out, err := Build(p); err == nil || out != nil {
			t.Errorf("%s: %d bytes, %v", name, len(out), err)
		}
	}
}

// Слова со знаком «<» своего элемента не кончают и до страницы доходят целыми.
func TestWordsEndNoElement(t *testing.T) {
	old := notes
	defer func() { notes = old }()
	const words = `[["a </script><script>alert(1)</script> note", "x"]]`
	notes = words
	out, err := Build(testParts(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range element.FindAllStringSubmatch(string(out), -1) {
		if !strings.Contains(m[2], `id="notes"`) {
			continue
		}
		var got, want any
		if json.Unmarshal([]byte(m[3]), &got) != nil || json.Unmarshal([]byte(words), &want) != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("the words in the page: %.80q", m[3])
		}
		return
	}
	t.Error("no words in the page")
}

// said — все строки программ, которые пишут отчёт проверки.
func said(t *testing.T) string {
	t.Helper()
	var all strings.Builder
	for _, dir := range []string{"../proof", "../../cmd/esverify"} {
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			raw, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			all.Write(raw)
		}
	}
	if all.Len() == 0 {
		t.Fatal("no sources")
	}
	return all.String()
}

// ⭐ У каждого пункта отчёта есть русские слова, и лишних нет: новый пункт
// проверки не останется на странице без перевода.
func TestEveryCheckIsTranslated(t *testing.T) {
	src := said(t)
	var known map[string]string
	if err := json.Unmarshal([]byte(checks), &known); err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, re := range []string{`\badd\(\s*"([^"]+)"`, `Check\{\{?Name: "([^"]+)"`, `CheckName = "([^"]+)"`} {
		for _, m := range regexp.MustCompile(re).FindAllStringSubmatch(src, -1) {
			names[m[1]] = true
		}
	}
	if len(names) < 40 {
		t.Fatalf("only %d checks are found in the sources", len(names))
	}
	for n := range names {
		if strings.TrimSpace(known[n]) == "" {
			t.Errorf("no words for the check %q", n)
		}
	}
	for n, ru := range known {
		if !names[n] && !strings.Contains(src, `"`+n+`"`) {
			t.Errorf("words for a check that is not there: %q", n)
		}
		if !regexp.MustCompile(`[а-я]`).MatchString(ru) {
			t.Errorf("%q: not Russian: %q", n, ru)
		}
	}
}

// Примечания узнаются по началу фразы: она должна быть фразой программы.
func TestNotesAreTheProgramsOwn(t *testing.T) {
	src := said(t)
	var known []struct{ En, Ru string }
	if err := json.Unmarshal([]byte(notes), &known); err != nil {
		t.Fatal(err)
	}
	for i, n := range known {
		if len(n.En) < 25 || !strings.Contains(src, `"`+n.En) {
			t.Errorf("not the beginning of a note: %q", n.En)
		}
		if !regexp.MustCompile(`[а-я]`).MatchString(n.Ru) {
			t.Errorf("%q: %q", n.En, n.Ru)
		}
		for _, m := range known[:i] {
			if strings.HasPrefix(n.En, m.En) {
				t.Errorf("%q is never reached: %q comes first", n.En, m.En)
			}
		}
	}
}
