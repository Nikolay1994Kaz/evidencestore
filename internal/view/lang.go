package view

// Страница руководителя по-английски (DECISIONS, п. 167): те же файлы ui, где каждая русская
// строка заменена по словарю en.json. Второй страницы нет, и новое на русской появляется на
// английской вместе с переводом: без него не проходит тест.

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"html"
	"io/fs"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

//go:embed en.json
var enWords []byte

// cyrillic — есть ли в строке что переводить.
func cyrillic(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r >= 'А' && r <= 'я' || r == 'Ё' || r == 'ё' })
}

// piece — кусок файла: строка, которую показывают человеку (text), или прочее.
type piece struct {
	s    string
	text bool
}

// jsPieces режет программу на строки в двойных кавычках и прочее; пояснения выпадают, строки
// файла остаются на своих местах. Строк в обратных кавычках и в одиночных на странице нет, и
// тест следит, чтобы не появились.
func jsPieces(src string) (out []piece, err error) {
	from := 0
	code := func(to int) {
		if to > from {
			out = append(out, piece{s: src[from:to]})
		}
	}
	prev := byte('(') // последний значащий знак: по нему «/» — деление или выражение
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case strings.HasPrefix(src[i:], "//"):
			code(i)
			if n := strings.IndexByte(src[i:], '\n'); n >= 0 {
				i += n
			} else {
				i = len(src)
			}
			from = i
		case strings.HasPrefix(src[i:], "/*"):
			code(i)
			n := strings.Index(src[i:], "*/")
			if n < 0 {
				return nil, fmt.Errorf("a comment without an end")
			}
			out = append(out, piece{s: strings.Repeat("\n", strings.Count(src[i:i+n], "\n"))})
			i += n + 2
			from = i
		case c == '"':
			j := i + 1
			for j < len(src) && src[j] != '"' && src[j] != '\n' {
				if src[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(src) || src[j] != '"' {
				return nil, fmt.Errorf("a string without an end: %.40q", src[i:])
			}
			code(i + 1)
			out = append(out, piece{s: src[i+1 : j], text: true})
			from, i, prev = j, j+1, '"'
		case c == '\'' || c == '`':
			return nil, fmt.Errorf("a string in %c: the page has them in double quotes only: %.40q", c, src[i:])
		case c == '/' && strings.IndexByte("(,=:[!&|?{};+-*%~^<>", prev) >= 0:
			class := false
			j := i + 1
			for ; j < len(src) && (class || src[j] != '/'); j++ {
				switch src[j] {
				case '\\':
					j++
				case '[':
					class = true
				case ']':
					class = false
				case '\n':
					return nil, fmt.Errorf("an expression without an end: %.40q", src[i:])
				}
			}
			i, prev = j+1, '/'
		default:
			if c != ' ' && c != '\n' && c != '\t' {
				prev = c
			}
			i++
		}
	}
	code(len(src))
	return out, nil
}

// Тексты разметки: между тегами и в свойствах, которые видит или слышит человек.
var htmlText = regexp.MustCompile(`>([^<]+)<|(?: placeholder| aria-label| title| alt)="([^"]*)"`)

// cssText — слова, которые дописывают стили.
var cssText = regexp.MustCompile(`content:"([^"]*)"|(/\*(?s:.*?)\*/)`)

// pieces режет файл страницы на то, что переводят, и прочее.
func pieces(name, src string) ([]piece, error) {
	var re *regexp.Regexp
	switch {
	case strings.HasSuffix(name, ".js"):
		return jsPieces(src)
	case strings.HasSuffix(name, ".html"):
		re = htmlText
	case strings.HasSuffix(name, ".css"):
		re = cssText
	default:
		return []piece{{s: src}}, nil
	}
	var out []piece
	at := 0
	for {
		m := re.FindStringSubmatchIndex(src[at:])
		if m == nil {
			return append(out, piece{s: src[at:]}), nil
		}
		for g := 1; g < len(m)/2; g++ {
			if m[2*g] < 0 {
				continue
			}
			a, b := at+m[2*g], at+m[2*g+1]
			if strings.HasPrefix(src[a:], "/*") {
				out = append(out, piece{s: src[at:a]}, piece{s: strings.Repeat("\n", strings.Count(src[a:b], "\n"))})
				at = b
				break
			}
			s := src[a:b]
			trim := strings.TrimSpace(s)
			lead := strings.Index(s, trim)
			out = append(out, piece{s: src[at : a+lead]}, piece{s: trim, text: true})
			at = a + lead + len(trim)
			break
		}
	}
}

// quoted — слова внутри двойных кавычек программы.
var quoted = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// translate переводит файл страницы; без перевода — ошибка с самой строкой. used — что из
// словаря пригодилось.
func translate(name, src string, words map[string]string, used map[string]bool) (string, error) {
	list, err := pieces(name, src)
	if err != nil {
		return "", fmt.Errorf("%s: %w", name, err)
	}
	var b strings.Builder
	for _, p := range list {
		s := p.s
		if p.text && strings.HasSuffix(name, ".html") {
			s = html.UnescapeString(s)
		}
		to, ok := words[s]
		switch {
		case !p.text:
			b.WriteString(p.s)
		case ok:
			if used != nil {
				used[s] = true
			}
			if strings.HasSuffix(name, ".html") {
				to = html.EscapeString(to)
			} else {
				to = quoted.Replace(to)
			}
			b.WriteString(to)
		case cyrillic(s):
			return "", fmt.Errorf("%s: no English for %q", name, s)
		default:
			b.WriteString(p.s)
		}
	}
	out := b.String()
	if strings.HasSuffix(name, ".html") {
		out = strings.NewReplacer(`<html lang="ru">`, `<html lang="en">`, `href="en/"`, `href="../"`).Replace(out)
	}
	return out, nil
}

// Files — файлы страницы: имя → содержимое; english — те же по-английски.
func Files(english bool) (map[string][]byte, error) {
	var words map[string]string
	if err := json.Unmarshal(enWords, &words); err != nil {
		return nil, fmt.Errorf("en.json: %w", err)
	}
	out := map[string][]byte{}
	files, err := fs.ReadDir(ui, "ui")
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		raw, err := fs.ReadFile(ui, "ui/"+f.Name())
		if err != nil {
			return nil, err
		}
		if english {
			s, err := translate(f.Name(), string(raw), words, nil)
			if err != nil {
				return nil, err
			}
			raw = []byte(s)
		}
		out[f.Name()] = raw
	}
	return out, nil
}

var inEnglish = sync.OnceValues(func() (map[string][]byte, error) { return Files(true) })

// englishPage отдаёт страницу по-английски под /en/. Данные у обеих одни: /api/ от языка не
// зависит.
func englishPage() (http.Handler, error) {
	files, err := inEnglish()
	if err != nil {
		return nil, fmt.Errorf("view: the page in English: %w", err)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/en/")
		if name == "" {
			name = "index.html"
		}
		raw, ok := files[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(raw))
	}), nil
}
