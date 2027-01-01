package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/view"
)

// Страница витрины — страница esview и сверх неё три строки: запреты, стили полоски и её
// программа, которая встаёт раньше скриптов страницы.
func TestDress(t *testing.T) {
	for _, english := range []bool{false, true} {
		files, err := view.Files(english)
		if err != nil {
			t.Fatal(err)
		}
		root := ""
		if english {
			root = "../"
		}
		raw, err := dress(files["index.html"], root, english)
		if err != nil {
			t.Fatal(err)
		}
		page := string(raw)
		scripts := regexp.MustCompile(`<script src="([^"]+)">`).FindAllStringSubmatch(page, -1)
		if len(scripts) < 3 || scripts[0][1] != root+"showcase.js" {
			t.Errorf("english %t: the scripts of the page: %v", english, scripts)
		}
		for _, want := range []string{policy, `<link rel="stylesheet" href="` + root + `showcase.css">`, `property="og:title"`} {
			if strings.Count(page, want) != 1 {
				t.Errorf("english %t: %d of %s", english, strings.Count(page, want), want)
			}
		}
		if i, j := strings.Index(page, policy), strings.Index(page, "<link"); i < 0 || i > j {
			t.Errorf("english %t: the policy stands after what it is for", english)
		}
		if english && regexp.MustCompile(`content="[^"]*[А-Яа-я]`).MatchString(page) {
			t.Error("the page in English describes itself in Russian")
		}
		// Без полоски это та же страница, буква в букву.
		rest := page
		for _, x := range []string{"\n" + policy, `<script src="` + root + "showcase.js\"></script>\n", "\n" + `<link rel="stylesheet" href="` + root + `showcase.css">`} {
			rest = strings.Replace(rest, x, "", 1)
		}
		rest = regexp.MustCompile(`\n<meta (?:name="description"|property="og:[a-z]+")[^>]*>`).ReplaceAllString(rest, "")
		if rest != string(files["index.html"]) {
			t.Errorf("english %t: the demo changes the page itself", english)
		}
	}
	if _, err := dress([]byte("<html></html>"), "", false); err == nil {
		t.Error("a page without a head was dressed")
	}
}

// Витрина не ложится поверх чужой папки, а свою прежнюю заменяет целиком.
func TestWrite(t *testing.T) {
	dir := t.TempDir()
	mine, foreign := filepath.Join(dir, "site"), filepath.Join(dir, "foreign")
	files := map[string][]byte{"showcase.wasm.gz": []byte("1"), "en/index.html": []byte("2")}
	if err := write(mine, files); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mine, "old.js"), []byte("3"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := write(mine, files); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(mine, "old.js")); err == nil {
		t.Error("a file of the former demo is left")
	}
	if raw, err := os.ReadFile(filepath.Join(mine, "en", "index.html")); err != nil || string(raw) != "2" {
		t.Errorf("en/index.html: %q %v", raw, err)
	}
	os.MkdirAll(foreign, 0o700)
	os.WriteFile(filepath.Join(foreign, "contract.txt"), []byte("4"), 0o600)
	if err := write(foreign, files); err == nil || !strings.Contains(err.Error(), "name another folder") {
		t.Errorf("a folder with someone's files: %v", err)
	}
	if _, err := os.Stat(filepath.Join(foreign, "contract.txt")); err != nil {
		t.Error("someone's file is gone")
	}
}

// Полоска говорит на обоих языках одно и то же: у каждой русской строки рядом английская.
func TestBarSpeaksBothLanguages(t *testing.T) {
	raw, err := site.ReadFile("site/showcase.js")
	if err != nil {
		t.Fatal(err)
	}
	src := regexp.MustCompile(`(?m)//.*$|/\*.*?\*/`).ReplaceAllString(string(raw), "")
	russian := regexp.MustCompile(`"[^"]*[А-Яа-яЁё][^"]*"`).FindAllString(src, -1)
	pairs := regexp.MustCompile(`say\(("[^"]*[А-Яа-яЁё][^"]*"),\s*"[^"А-Яа-яЁё]+"\)`).FindAllStringSubmatch(src, -1)
	if len(pairs) < 8 || len(pairs) != len(russian) {
		t.Errorf("%d Russian strings and %d of them have English beside them", len(russian), len(pairs))
	}
}
