package users

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/utf8file"
)

// clock — часы теста.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// logBuf — журнал теста.
type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) { l.mu.Lock(); defer l.mu.Unlock(); return l.b.Write(p) }
func (l *logBuf) String() string              { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func sum(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func list(people ...string) string {
	return `{"users": [` + strings.Join(people, ",") + `]}`
}

func entry(name, token string, access ...string) string {
	q := make([]string, len(access))
	for i, a := range access {
		q[i] = `"` + a + `"`
	}
	return fmt.Sprintf(`{"name": %q, "token_sha256": %q, "access": [%s]}`, name, sum(token), strings.Join(q, ", "))
}

func TestWhoNamesTheHolderAndTheirAccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	write(t, path, list(entry("aigerim", "tok-a", "llm", "pg-shop"), entry("kim", "tok-k", "llm")))
	for _, c := range []struct {
		service, token, name string
		allowed              bool
	}{
		{"llm", "tok-a", "aigerim", true},
		{"llm", "tok-k", "kim", true},
		{"pg-shop", "tok-a", "aigerim", true},
		{"pg-shop", "tok-k", "kim", false},
		{"llm", "tok-x", "", false},
		{"llm", "", "", false},
		{"llm", "tok-a ", "", false}, // токен — как есть, без подрезки
	} {
		l, err := Load(path, Options{Service: c.service})
		if err != nil {
			t.Fatal(err)
		}
		if name, allowed := l.Who(c.token); name != c.name || allowed != c.allowed {
			t.Errorf("%s: Who(%q) = %q, %v; want %q, %v", c.service, c.token, name, allowed, c.name, c.allowed)
		}
	}
}

func TestLoadRefusesABadList(t *testing.T) {
	ok := entry("kim", "tok-k", "llm")
	for _, c := range []struct{ name, body, want string }{
		{"unknown field", `{"users": [{"name": "kim", "token_sha256": "` + sum("t") + `", "acess": ["llm"]}]}`, `unknown field "acess"`},
		{"no list", `{}`, `no "users" list`},
		{"not json", `{"users": [`, `unexpected EOF`},
		{"text after", list(ok) + ` {}`, `text after the list`},
		{"name twice", list(ok, entry("kim", "tok-2", "llm")), `the name is on the list twice`},
		{"token twice", list(ok, entry("lee", "tok-k", "llm")), `the same token as kim`},
		{"bad name", list(entry("kim smith", "tok-k", "llm")), `name "kim smith"`},
		{"empty name", list(entry("", "tok-k", "llm")), `name ""`},
		{"bad hash", `{"users": [{"name": "kim", "token_sha256": "abc", "access": []}]}`, `64 hex characters`},
		{"empty token", `{"users": [{"name": "kim", "token_sha256": "` + sum("") + `", "access": []}]}`, `hash of an empty token`},
		{"bad service", list(entry("kim", "tok-k", "pg shop")), `access "pg shop"`},
		{"long name", list(entry(strings.Repeat("k", 129), "tok-k", "llm")), `name "kkk`},
		{"long service", list(entry("kim", "tok-k", strings.Repeat("s", 65))), `access "sss`},
	} {
		path := filepath.Join(t.TempDir(), "users.json")
		write(t, path, c.body)
		_, err := Load(path, Options{Service: "llm"})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: Load error %v; want it to say %q", c.name, err, c.want)
		}
	}
	path := filepath.Join(t.TempDir(), "users.json")
	write(t, path, list(ok))
	if _, err := Load(path, Options{Service: "llm shop"}); err == nil {
		t.Error("a service name with a space is accepted")
	}
	if _, err := Load(filepath.Join(t.TempDir(), "none.json"), Options{Service: "llm"}); err == nil {
		t.Error("a missing file is accepted")
	}
	big := filepath.Join(t.TempDir(), "big.json")
	write(t, big, list(ok)+strings.Repeat(" ", maxFile))
	if _, err := Load(big, Options{Service: "llm"}); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("a file over the limit: %v", err)
	}
}

func TestReloadTakesAChangeAfterEvery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	write(t, path, list(entry("aigerim", "tok-a", "llm"), entry("kim", "tok-k", "llm")))
	clk := &clock{t: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)}
	var log logBuf
	l, err := Load(path, Options{Service: "llm", Now: clk.now, Log: slog.New(slog.NewTextHandler(&log, nil))})
	if err != nil {
		t.Fatal(err)
	}
	// kim снят с доступа, lee добавлен, aigerim выдан новый токен.
	write(t, path, list(entry("aigerim", "tok-a2", "llm"), entry("kim", "tok-k"), entry("lee", "tok-l", "llm")))
	clk.add(Every - time.Second)
	if _, allowed := l.Who("tok-k"); !allowed {
		t.Fatal("the file was read again before Every")
	}
	clk.add(time.Second)
	if name, allowed := l.Who("tok-k"); name != "kim" || allowed {
		t.Errorf("after Every: Who(kim) = %q, %v; want kim, not allowed", name, allowed)
	}
	if _, allowed := l.Who("tok-l"); !allowed {
		t.Error("a person added to the list is not let in")
	}
	if name, _ := l.Who("tok-a"); name != "" {
		t.Errorf("a replaced token still names %q", name)
	}
	if name, allowed := l.Who("tok-a2"); name != "aigerim" || !allowed {
		t.Errorf("the new token: %q, %v", name, allowed)
	}
	// Сменился только токен — человек в обоих списках.
	if s := log.String(); !strings.Contains(s, "now_allowed=\"[aigerim lee]\"") || !strings.Contains(s, "no_longer_allowed=\"[aigerim kim]\"") {
		t.Errorf("the log does not name who came and went:\n%s", s)
	}
	// Срок следующей сверки — от этой: изменение через секунду ждёт Every.
	write(t, path, list(entry("aigerim", "tok-a2", "llm"), entry("kim", "tok-k"), entry("lee", "tok-l")))
	clk.add(time.Second)
	if _, allowed := l.Who("tok-l"); !allowed {
		t.Error("the file was read again a second after the previous reading")
	}
	// Строку убрали совсем — токен не подходит.
	write(t, path, list(entry("aigerim", "tok-a2", "llm")))
	clk.add(Every)
	if name, _ := l.Who("tok-k"); name != "" {
		t.Errorf("a token taken off the list is still known as %q", name)
	}
}

func TestReloadKeepsTheListInUseOnABadFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	write(t, path, list(entry("kim", "tok-k", "llm")))
	clk := &clock{t: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)}
	var log logBuf
	l, err := Load(path, Options{Service: "llm", Now: clk.now, Log: slog.New(slog.NewTextHandler(&log, nil))})
	if err != nil {
		t.Fatal(err)
	}
	write(t, path, `{"users": [{"name": "kim"`)
	for range 3 {
		clk.add(Every)
		if _, allowed := l.Who("tok-k"); !allowed {
			t.Fatal("a broken file took the list in use out of work")
		}
	}
	if n := strings.Count(log.String(), "users list not reloaded"); n != 1 {
		t.Errorf("the same failure is logged %d times, want once:\n%s", n, log.String())
	}
	write(t, path, list(entry("kim", "tok-k")))
	clk.add(Every)
	if _, allowed := l.Who("tok-k"); allowed {
		t.Error("a fixed file is not taken")
	}
}

func TestCheckGuardsLoadAndReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	write(t, path, list(entry("kim", "tok-k", "llm")))
	clk := &clock{t: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)}
	bot := errors.New("the name of an agent in the config")
	check := func(people []Entry) error {
		for _, p := range people {
			if p.Name == "bot" {
				return bot
			}
		}
		return nil
	}
	l, err := Load(path, Options{Service: "llm", Now: clk.now, Check: check})
	if err != nil {
		t.Fatal(err)
	}
	write(t, path, list(entry("kim", "tok-k"), entry("bot", "tok-b", "llm")))
	clk.add(Every)
	if _, allowed := l.Who("tok-k"); !allowed {
		t.Error("a list that failed the check went to work")
	}
	if _, err := Load(path, Options{Service: "llm", Check: check}); !errors.Is(err, bot) {
		t.Errorf("Load with a failing check: %v", err)
	}
}

func TestNobodyAllowedIsWarned(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	write(t, path, list(entry("kim", "tok-k", "pg-shp")))
	var log logBuf
	if _, err := Load(path, Options{Service: "pg-shop", Log: slog.New(slog.NewTextHandler(&log, nil))}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "level=WARN") || !strings.Contains(log.String(), "nobody on the users list may use this service") {
		t.Errorf("a service nobody may use is not warned about:\n%s", log.String())
	}
	// И при перечитывании: последнего, кого пускали, убрали из access.
	write(t, path, list(entry("kim", "tok-k", "pg-shop")))
	clk := &clock{t: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)}
	var log2 logBuf
	l, err := Load(path, Options{Service: "pg-shop", Now: clk.now, Log: slog.New(slog.NewTextHandler(&log2, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(log2.String(), "level=WARN") {
		t.Fatalf("a warning with kim let in:\n%s", log2.String())
	}
	write(t, path, list(entry("kim", "tok-k", "llm")))
	clk.add(Every)
	l.Who("tok-k")
	if !strings.Contains(log2.String(), "level=WARN") || !strings.Contains(log2.String(), "nobody on the users list may use this service") {
		t.Errorf("a reload that lets nobody in is not warned about:\n%s", log2.String())
	}
}

func TestNewToken(t *testing.T) {
	tok, s := NewToken()
	if !strings.HasPrefix(tok, TokenPrefix) || len(tok) != len(TokenPrefix)+43 {
		t.Fatalf("token %q: want %s and 43 characters of base64url", tok, TokenPrefix)
	}
	if s != sum(tok) {
		t.Errorf("sum %s is not the SHA-256 of the token", s)
	}
	if ID(tok) != s[:12] {
		t.Errorf("ID %s is not the start of the sum %s", ID(tok), s)
	}
	if again, _ := NewToken(); again == tok {
		t.Error("two tokens are the same")
	}
}

// TestDepartmentsAndSees — отдел человека и чьи отделы он видит на странице
// руководителя (шаг 2.3): Person отдаёт их по токену, People — всех, копией;
// имя отдела — буквы любого языка, цифры, пробел и . _ - ( ), без пробела по
// краям; «*» в sees — все; ошибка в них — ошибка списка, как опечатка в
// access.
func TestDepartmentsAndSees(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	write(t, path, `{"users": [
	  {"name": "ivanov", "token_sha256": "`+sum("tok-i")+`", "access": ["llm"], "department": "Продажи"},
	  {"name": "petrova", "token_sha256": "`+sum("tok-p")+`", "access": ["view"], "department": "Продажи", "sees": ["Продажи", "Склад (Караганда)"]},
	  {"name": "director", "token_sha256": "`+sum("tok-d")+`", "access": ["view"], "sees": ["*"]}
	]}`)
	l, err := Load(path, Options{Service: "view"})
	if err != nil {
		t.Fatal(err)
	}
	p, ok := l.Person("tok-p")
	if !ok || p.Name != "petrova" || !p.Allowed || p.Department != "Продажи" || fmt.Sprint(p.Sees) != "[Продажи Склад (Караганда)]" {
		t.Fatalf("Person: %+v %v", p, ok)
	}
	p.Sees[0] = "changed"
	if again, _ := l.Person("tok-p"); again.Sees[0] != "Продажи" {
		t.Fatal("Person gives away the list in use")
	}
	if d, ok := l.Person("tok-d"); !ok || fmt.Sprint(d.Sees) != "[*]" || d.Department != "" {
		t.Fatalf("Person: %+v", d)
	}
	if i, ok := l.Person("tok-i"); !ok || i.Allowed {
		t.Fatalf("a person without the page in access: %+v", i)
	}
	if _, ok := l.Person("tok-x"); ok {
		t.Fatal("an unknown token names someone")
	}
	if _, ok := l.Person(""); ok {
		t.Fatal("an empty token names someone")
	}
	people := l.People()
	if len(people) != 3 || people[0].Department != "Продажи" {
		t.Fatalf("People: %+v", people)
	}
	people[1].Sees[0] = "changed"
	if again := l.People(); again[1].Sees[0] != "Продажи" {
		t.Fatal("People gives away the list in use")
	}
	for _, c := range []struct{ name, field, want string }{
		{"space at the end", `"department": "Продажи "`, `department "Продажи "`},
		{"a slash", `"department": "a/b"`, `department "a/b"`},
		{"too long", `"department": "` + strings.Repeat("я", 65) + `"`, `department "яяя`},
		{"empty in sees", `"sees": [""]`, `sees ""`},
		{"a quote in sees", `"sees": ["a\"b"]`, `sees "a\"b"`},
	} {
		path := filepath.Join(t.TempDir(), "users.json")
		write(t, path, `{"users": [{"name": "kim", "token_sha256": "`+sum("t")+`", "access": ["view"], `+c.field+`}]}`)
		if _, err := Load(path, Options{Service: "view"}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: Load error %v; want it to say %q", c.name, err, c.want)
		}
	}
	for _, ok := range []string{"Продажи", "IT", "Склад (Караганда)", "Отдел 2.1", "a_b-c", strings.Repeat("я", 64)} {
		if !ValidDepartment(ok) {
			t.Errorf("%q is not a department", ok)
		}
	}
}

// Шаг 3.4: срок токена. Дата — до конца того дня по часам машины службы,
// время RFC 3339 — до этого мига. Срок вышел — человек в списке, но не
// входит ни в одну службу (Allowed false, Expired true); в журнале при
// загрузке — кто это.
func TestTokensHaveATerm(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	day := time.Date(2026, 12, 8, 0, 0, 0, 0, time.Local)
	c := &clock{t: day.Add(23 * time.Hour)}
	write(t, path, list(
		`{"name": "a", "token_sha256": "`+sum("ta")+`", "access": ["llm"], "expires": "2026-12-08"}`,
		`{"name": "b", "token_sha256": "`+sum("tb")+`", "access": ["llm"], "expires": "2026-12-07"}`,
		`{"name": "c", "token_sha256": "`+sum("tc")+`", "access": ["llm"], "expires": "`+day.Add(24*time.Hour+time.Minute).Format(time.RFC3339)+`"}`,
		entry("d", "td", "llm"),
	))
	var lb logBuf
	l, err := Load(path, Options{Service: "llm", Now: c.now, Log: slog.New(slog.NewTextHandler(&lb, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(lb.String(), "tokens past their term") || !strings.Contains(lb.String(), "people=[b]") {
		t.Fatalf("log: %s", lb.String())
	}
	check := func(token, name string, allowed, expired bool) {
		t.Helper()
		if n, ok := l.Who(token); n != name || ok != allowed {
			t.Errorf("Who(%s) = %q %v, want %q %v", token, n, ok, name, allowed)
		}
		if e, found := l.Person(token); !found || e.Allowed != allowed || e.Expired != expired {
			t.Errorf("Person(%s) = %+v", token, e)
		}
	}
	check("ta", "a", true, false) // в последний час своего дня
	check("tb", "b", false, true)
	check("tc", "c", true, false)
	check("td", "d", true, false) // без срока
	c.add(time.Hour)              // полночь: день a кончился
	check("ta", "a", false, true)
	check("tc", "c", true, false)
	c.add(time.Minute)
	check("tc", "c", false, true)
	check("td", "d", true, false)

	write(t, filepath.Join(dir, "bad.json"), list(`{"name": "x", "token_sha256": "`+sum("tx")+`", "access": ["llm"], "expires": "31.12.2026"}`))
	if _, err := Load(filepath.Join(dir, "bad.json"), Options{Service: "llm"}); err == nil || !strings.Contains(err.Error(), `expires "31.12.2026"`) {
		t.Fatalf("a term not in the format: %v", err)
	}
}

// Шаг 3.4: правка файла. Файла нет — пустой список; запись проверяется,
// как загрузка службой, и неверный список не пишется; прежний — копией в
// .bak; строка на человека, отдел — буквами, как написан.
func TestFileEditing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	f, err := Open(path)
	if err != nil || len(f.People) != 0 {
		t.Fatalf("no file: %v %+v", err, f)
	}
	_, s1 := NewToken()
	f.People = append(f.People, Person{Name: "aigerim", Token: s1, Access: []string{"llm"}, Department: "Продажи"})
	if err := f.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + ".bak"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a copy of a list that was not there: %v", err)
	}
	_, s2 := NewToken()
	f.People = append(f.People, Person{Name: "kim", Token: s2, Access: []string{"llm", "view"}, Sees: []string{"*"}, Expires: "2027-06-30"})
	if err := f.Save(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	want := "{\"users\": [\n" +
		`  {"name":"aigerim","token_sha256":"` + s1 + `","access":["llm"],"department":"Продажи"},` + "\n" +
		`  {"name":"kim","token_sha256":"` + s2 + `","access":["llm","view"],"sees":["*"],"expires":"2027-06-30"}` + "\n]}\n"
	if string(raw) != want {
		t.Fatalf("the file:\n%s\nwant:\n%s", raw, want)
	}
	bak, _ := os.ReadFile(path + ".bak")
	if strings.Contains(string(bak), "kim") || !strings.Contains(string(bak), "aigerim") {
		t.Fatalf("the copy of the previous list: %s", bak)
	}
	g, err := Open(path)
	if err != nil || len(g.People) != 2 || g.Find("kim") != 1 || g.Find("nobody") != -1 {
		t.Fatalf("reopened: %v %+v", err, g)
	}
	// Неверный список не пишется: файл и копия — прежние.
	g.People = append(g.People, Person{Name: "kim", Token: s1, Access: []string{"llm"}})
	if err := g.Save(); err == nil || !strings.Contains(err.Error(), "not written") {
		t.Fatalf("a list with kim twice: %v", err)
	}
	if again, _ := os.ReadFile(path); string(again) != want {
		t.Fatal("the file changed after a refused save")
	}
	if l, err := Load(path, Options{Service: "view"}); err != nil {
		t.Fatal(err)
	} else if p, ok := l.Person("x"); ok || p.Name != "" {
		t.Fatal("a token not on the list")
	}
	write(t, path, `{"users": [{"name": "x"}]}`)
	if _, err := Open(path); err == nil {
		t.Fatal("a broken file is opened for editing")
	}
}

// P-728: список сотрудников, сохранённый под Windows: метка BOM не мешает,
// Windows-1251 (русское имя отдела) — отказ со словами о кодировке.
func TestParseAFileSavedByWindows(t *testing.T) {
	plain := `{"users": [{"name": "petrova", "token_sha256": "` + strings.Repeat("ab", 32) + `", "access": ["view"], "department": "Продажи", "sees": ["Продажи"]}]}`
	a, err := parse([]byte(plain), "view")
	if err != nil || len(a) != 1 {
		t.Fatalf("%v %v", a, err)
	}
	b, err := parse([]byte("\xEF\xBB\xBF"+plain), "view")
	if err != nil || len(b) != 1 || b[0].Name != a[0].Name || b[0].Department != "Продажи" {
		t.Errorf("with a BOM: %+v %v", b, err)
	}
	cp := strings.ReplaceAll(plain, "Продажи", "\xCF\xF0\xEE\xE4\xE0\xE6\xE8")
	if _, err := parse([]byte(cp), "view"); !errors.Is(err, utf8file.ErrEncoding) {
		t.Errorf("Windows-1251: %v", err)
	}
}
