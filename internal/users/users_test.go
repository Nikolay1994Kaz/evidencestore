package users

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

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
	if _, allowed := l.Who("tok-b"); allowed {
		t.Error("a list that failed the check went to work")
	}
	// Доступ, который правка сняла, снят и так (P-659).
	if _, allowed := l.Who("tok-k"); allowed {
		t.Error("access the refused edit took off still lets in")
	}
	if _, err := Load(path, Options{Service: "llm", Check: check}); !errors.Is(err, bot) {
		t.Errorf("Load with a failing check: %v", err)
	}
}

// ⭐ Правка, которую служба отвергает своей проверкой (у esmcp — человек с
// именем агента), не держит отозванных (P-659): кого она убрала или чью
// строку поменяла (токен, отдел), служба перестаёт пускать сразу, срок токена
// — более ранний; кого добавила — пускает после исправления; прочих — как
// пускала. Исправленный список идёт в работу целиком, и тот же, что был до
// правки, — тоже.
func TestARefusedEditStillRevokes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	dept := func(e, d string) string { return strings.TrimSuffix(e, "}") + `, "department": "` + d + `"}` }
	good := list(entry("kim", "tok-k", "llm"), entry("lee", "tok-l", "llm"), dept(entry("max", "tok-m", "llm"), "sales"), entry("ann", "tok-a", "llm"))
	write(t, path, good)
	clk := &clock{t: time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)}
	check := func(people []Entry) error {
		for _, p := range people {
			if p.Name == "bot" {
				return errors.New("bot is also an agent in agents")
			}
		}
		return nil
	}
	var log logBuf
	l, err := Load(path, Options{Service: "llm", Now: clk.now, Check: check, Log: slog.New(slog.NewTextHandler(&log, nil))})
	if err != nil {
		t.Fatal(err)
	}
	soon := clk.now().Add(time.Hour).Format(time.RFC3339)
	// kim отозвана, у lee новый токен, max — в другом отделе, у ann — срок,
	// и тут же — человек с именем агента.
	write(t, path, list(entry("lee", "tok-l2", "llm"), dept(entry("max", "tok-m", "llm"), "support"),
		strings.TrimSuffix(entry("ann", "tok-a", "llm"), "}")+`, "expires": "`+soon+`"}`, entry("bot", "tok-b", "llm"), entry("neo", "tok-n", "llm")))
	clk.add(Every)
	for _, c := range []struct {
		token string
		want  bool
	}{{"tok-k", false}, {"tok-l", false}, {"tok-l2", false}, {"tok-m", false}, {"tok-a", true}, {"tok-b", false}, {"tok-n", false}} {
		if _, allowed := l.Who(c.token); allowed != c.want {
			t.Errorf("%s: let in %v, want %v", c.token, allowed, c.want)
		}
	}
	if !strings.Contains(log.String(), "fails this service's check") || !strings.Contains(log.String(), "not_let_in") || !strings.Contains(log.String(), "kim") {
		t.Fatalf("the log:\n%s", log.String())
	}
	clk.add(2 * time.Hour)
	if _, allowed := l.Who("tok-a"); allowed {
		t.Error("the earlier term of the refused edit does not hold")
	}
	// Ещё одна отвергнутая правка возвращает kim как была: она снова входит —
	// сужается последний проверенный список, а не уже суженный.
	write(t, path, list(entry("kim", "tok-k", "llm"), entry("bot", "tok-b", "llm")))
	clk.add(Every)
	if _, allowed := l.Who("tok-k"); !allowed {
		t.Error("a line the next refused edit leaves as it was does not let in")
	}
	// Исправлено: агента в списке нет — список целиком в работе.
	corrected := list(entry("lee", "tok-l2", "llm"), dept(entry("max", "tok-m", "llm"), "support"), entry("neo", "tok-n", "llm"))
	write(t, path, corrected)
	clk.add(Every)
	if _, allowed := l.Who("tok-n"); !allowed {
		t.Error("the corrected list is not taken")
	}
	if e, ok := l.Person("tok-m"); !ok || !e.Allowed || e.Department != "support" {
		t.Errorf("max after the correction: %v %+v", ok, e)
	}
	// Снова отвергнутая правка (neo убран), потом тот же исправленный файл
	// байт в байт — он снова в работе целиком.
	write(t, path, list(entry("lee", "tok-l2", "llm"), entry("bot", "tok-b", "llm")))
	clk.add(Every)
	if _, allowed := l.Who("tok-n"); allowed {
		t.Error("whom the refused edit took off still gets in")
	}
	write(t, path, corrected)
	clk.add(Every)
	if _, allowed := l.Who("tok-n"); !allowed {
		t.Error("the list from before the refused edit, back byte for byte, is not taken")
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

// service — строка доверенной службы для list: vouches и access; from —
// 127.0.0.1, откуда шлют запросы тесты (here).
func service(name, token, vouches string, access ...string) string {
	q := make([]string, len(access))
	for i, a := range access {
		q[i] = `"` + a + `"`
	}
	return fmt.Sprintf(`{"name": %q, "token_sha256": %q, "access": [%s], "vouches": %q, "from": ["127.0.0.1"]}`, name, sum(token), strings.Join(q, ", "), vouches)
}

// ⭐ Доверенная служба (DECISIONS п. 104): токен службы и email из её
// заголовка называют человека — под его логином, с его отделом; регистр
// email и пробелы по краям не мешают; via — имя службы. Личный токен того же
// человека называет его, как прежде, — тем же именем.
func TestVouchedNamesThePersonByEmail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	write(t, path, list(
		service("webui", "tok-w", "X-OpenWebUI-User-Email", "llm", "pg-shop"),
		`{"name": "petrova", "token_sha256": "`+sum("tok-p")+`", "access": ["llm"], "email": "Petrova@Office.kz", "department": "Продажи", "sees": ["Продажи"]}`,
	))
	l, err := Load(path, Options{Service: "llm"})
	if err != nil {
		t.Fatal(err)
	}
	for _, named := range []string{"petrova@office.kz", "PETROVA@OFFICE.KZ", " Petrova@Office.kz\t"} {
		p, via, err := l.Vouched("tok-w", named, here)
		if err != nil || p.Name != "petrova" || via != "webui" || !p.Allowed || p.Department != "Продажи" || p.Email != "Petrova@Office.kz" || p.Vouches != "" {
			t.Errorf("Vouched(webui, %q) = %+v, %q, %v", named, p, via, err)
		}
	}
	p, _, err := l.Vouched("tok-w", "petrova@office.kz", here)
	if err != nil || len(p.Sees) != 1 {
		t.Fatalf("Vouched(webui, petrova): %+v %v", p, err)
	}
	p.Sees[0] = "changed"
	if again, _, _ := l.Vouched("tok-w", "petrova@office.kz", here); again.Sees[0] != "Продажи" {
		t.Fatal("Vouched gives away the list in use")
	}
	// По своему токену служба — запись со своим заголовком: так шлюз узнаёт,
	// что заголовок надо читать.
	if s, ok := l.Person("tok-w"); !ok || s.Vouches != "X-OpenWebUI-User-Email" || !s.Allowed || s.Email != "" {
		t.Errorf("Person(webui) = %+v, %v", s, ok)
	}
	if name, ok := l.Who("tok-p"); name != "petrova" || !ok {
		t.Errorf("the personal token of petrova: %q, %v", name, ok)
	}
}

// Отказы Vouched: служба не назвала человека, назвала не email, назвала
// того, кого нет (или без email — согласия), того, у кого нет доступа или
// вышел срок; срок или доступ кончились у самой службы; токен не службы —
// заголовок ничего не значит. Каждый отказ — со своим видом и словами.
func TestVouchedRefusals(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	write(t, path, list(
		service("webui", "tok-w", "X-OpenWebUI-User-Email", "llm"),
		`{"name": "oldsvc", "token_sha256": "`+sum("tok-o")+`", "access": ["llm"], "vouches": "X-OpenWebUI-User-Email", "from": ["127.0.0.1"], "expires": "2026-12-01"}`,
		service("dbsvc", "tok-d", "X-OpenWebUI-User-Email", "pg-shop"),
		`{"name": "petrova", "token_sha256": "`+sum("tok-p")+`", "access": ["llm"], "email": "petrova@office.kz"}`,
		`{"name": "ivanov", "token_sha256": "`+sum("tok-i")+`", "access": ["pg-shop"], "email": "ivanov@office.kz"}`,
		`{"name": "kim", "token_sha256": "`+sum("tok-k")+`", "access": ["llm"], "email": "kim@office.kz", "expires": "2026-12-01"}`,
		entry("lee", "tok-l", "llm"),
	))
	clk := &clock{t: time.Date(2026, 12, 12, 12, 0, 0, 0, time.Local)}
	l, err := Load(path, Options{Service: "llm", Now: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("a", 300) + "@office.kz"
	for _, c := range []struct {
		token, named string
		kind         error
		via, person  string
		says         string
	}{
		{"tok-w", "", ErrNotNamed, "webui", "", "webui did not name the person: its X-OpenWebUI-User-Email header is missing or empty"},
		{"tok-w", "   ", ErrNotNamed, "webui", "", "header is missing or empty"},
		{"tok-w", "petrova", ErrNotNamed, "webui", "", `holds "petrova", not an email`},
		{"tok-w", "petrova@office.kz, director@office.kz", ErrNotNamed, "webui", "", "not an email"},
		{"tok-w", "petrova@office.kz\r\nX-Evil: 1", ErrNotNamed, "webui", "", `\r\nX-Evil`},
		{"tok-w", long, ErrNotNamed, "webui", "", "aaa…"},
		{"tok-w", "nobody@office.kz", ErrNotListed, "webui", "", "webui named nobody@office.kz, and nobody on the users list has this email"},
		{"tok-w", "lee@office.kz", ErrNotListed, "webui", "", "nobody on the users list has this email"}, // без email — не назовут
		{"tok-w", "ivanov@office.kz", ErrNoAccess, "webui", "ivanov", "ivanov may not use llm"},
		{"tok-w", "kim@office.kz", ErrTermEnded, "webui", "kim", "the term of kim ended at 2026-12-02 00:00"},
		{"tok-o", "petrova@office.kz", ErrTermEnded, "oldsvc", "", "the term of the service oldsvc ended at 2026-12-02 00:00"},
		{"tok-d", "petrova@office.kz", ErrNoAccess, "dbsvc", "", "the service dbsvc may not use llm"},
		{"tok-p", "petrova@office.kz", ErrNotVouching, "", "", "not the token of a service"}, // заголовок от личного токена
		{"tok-x", "petrova@office.kz", ErrNotVouching, "", "", "not the token of a service"},
		{"", "petrova@office.kz", ErrNotVouching, "", "", "not the token of a service"},
		{"tok-w ", "petrova@office.kz", ErrNotVouching, "", "", "not the token of a service"}, // токен — как есть
	} {
		p, via, err := l.Vouched(c.token, c.named, here)
		var ve *VouchError
		if !errors.Is(err, c.kind) || !errors.As(err, &ve) {
			t.Errorf("Vouched(%q, %q): error %v; want %v", c.token, c.named, err, c.kind)
			continue
		}
		if p.Name != "" || via != "" {
			t.Errorf("Vouched(%q, %q): a refusal names %+v via %q", c.token, c.named, p, via)
		}
		if ve.Via != c.via || ve.Person != c.person || ve.Service != "llm" || !strings.Contains(err.Error(), c.says) {
			t.Errorf("Vouched(%q, %q): %+v %q; want via %q, person %q, words %q", c.token, c.named, ve, err, c.via, c.person, c.says)
		}
		if len(ve.Named) > 128+len("…") {
			t.Errorf("Vouched(%q, …): the named value is kept whole, %d bytes", c.token, len(ve.Named))
		}
	}
	// Обрезанное — без разрезанной буквы.
	_, _, err = l.Vouched("tok-w", "a"+strings.Repeat("я", 100), here)
	if ve := (*VouchError)(nil); !errors.As(err, &ve) || !utf8.ValidString(ve.Named) || !strings.HasSuffix(ve.Named, "я…") {
		t.Errorf("a long named value cut: %v", err)
	}
	// Срок — до своего мига, как у личного токена: в сам миг уже нет.
	clk.t = time.Date(2026, 12, 2, 0, 0, 0, 0, time.Local)
	if _, _, err := l.Vouched("tok-w", "kim@office.kz", here); !errors.Is(err, ErrTermEnded) {
		t.Errorf("kim at the instant the term ended: %v", err)
	}
	if _, _, err := l.Vouched("tok-o", "petrova@office.kz", here); !errors.Is(err, ErrTermEnded) {
		t.Errorf("oldsvc at the instant its term ended: %v", err)
	}
	// Накануне oldsvc пускала, и kim — тоже.
	clk.add(-12 * time.Hour)
	if p, via, err := l.Vouched("tok-o", "petrova@office.kz", here); err != nil || p.Name != "petrova" || via != "oldsvc" {
		t.Errorf("before its term ended: %+v %q %v", p, via, err)
	}
	if p, _, err := l.Vouched("tok-w", "kim@office.kz", here); err != nil || p.Name != "kim" {
		t.Errorf("kim before the term ended: %+v %v", p, err)
	}
}

// Служба не называет службу и тогда, когда в список, который читает Vouched,
// email службы попал не через parse.
func TestVouchedNeverNamesAService(t *testing.T) {
	var tw, to [sha256.Size]byte
	copy(tw[:], must(hex.DecodeString(sum("tok-w"))))
	copy(to[:], must(hex.DecodeString(sum("tok-o"))))
	l := &List{opts: Options{Service: "llm", Now: time.Now, Log: slog.New(slog.DiscardHandler)}, next: time.Now().Add(time.Hour)}
	l.cur.Store(&snapshot{people: []Entry{
		{Name: "webui", Token: tw, Allowed: true, Vouches: "X-OpenWebUI-User-Email", From: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}},
		{Name: "other", Token: to, Allowed: true, Vouches: "X-User", Email: "other@office.kz", From: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}},
	}})
	if p, _, err := l.Vouched("tok-w", "other@office.kz", here); !errors.Is(err, ErrNotListed) {
		t.Fatalf("a service named a service: %+v %v", p, err)
	}
}

// here — адрес, с которого шлёт запросы служба в тестах: он в её from.
const here = "127.0.0.1:50123"

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// vouches и email в файле: заголовок — по правилам имени и не из тех, что
// ставят HTTP, посредники, вход или MCP; у службы нет отдела, sees и email;
// email — почтовый адрес, у каждого свой, без учёта регистра. Ошибка — ошибка
// списка, как опечатка в access.
func TestVouchesAndEmailOnTheList(t *testing.T) {
	svc := func(extra string) string {
		return `{"name": "webui", "token_sha256": "` + sum("tok-w") + `", "access": ["llm"], "from": ["127.0.0.1"], ` + extra + `}`
	}
	person := func(name, email string) string {
		return `{"name": "` + name + `", "token_sha256": "` + sum("tok-"+name) + `", "access": ["llm"], "email": "` + email + `"}`
	}
	for _, c := range []struct{ name, body, want string }{
		{"a space in the header", list(svc(`"vouches": "X OpenWebUI"`)), `vouches "X OpenWebUI": the name of a header`},
		{"a colon in the header", list(svc(`"vouches": "X-User:"`)), `vouches "X-User:": the name of a header`},
		{"a long header", list(svc(`"vouches": "` + strings.Repeat("h", 65) + `"`)), `the name of a header`},
		{"Authorization", list(svc(`"vouches": "Authorization"`)), `vouches "Authorization": HTTP, a proxy or a client's login`},
		{"authorization", list(svc(`"vouches": "authorization"`)), `vouches "authorization": HTTP`},
		{"a proxy's header", list(svc(`"vouches": "X-Forwarded-User"`)), `vouches "X-Forwarded-User": HTTP`},
		{"Forwarded", list(svc(`"vouches": "Forwarded"`)), `vouches "Forwarded": HTTP`},
		{"Cookie", list(svc(`"vouches": "Cookie"`)), `vouches "Cookie": HTTP`},
		{"Host", list(svc(`"vouches": "Host"`)), `vouches "Host": HTTP`},
		{"the gateway's token header", list(svc(`"vouches": "x-es-token"`)), `vouches "x-es-token": HTTP`},
		{"the gateway's name header", list(svc(`"vouches": "X-Es-User"`)), `vouches "X-Es-User": HTTP`},
		{"an MCP header", list(svc(`"vouches": "Mcp-Session-Id"`)), `vouches "Mcp-Session-Id": HTTP`},
		{"a content header", list(svc(`"vouches": "Content-Type"`)), `vouches "Content-Type": HTTP`},
		{"Accept", list(svc(`"vouches": "Accept-Language"`)), `vouches "Accept-Language": HTTP`},
		{"a browser's header", list(svc(`"vouches": "Sec-Fetch-Site"`)), `vouches "Sec-Fetch-Site": HTTP`},
		{"Origin", list(svc(`"vouches": "Origin"`)), `vouches "Origin": HTTP`},
		{"a service with a department", list(svc(`"vouches": "X-User", "department": "IT"`)), `no department and no sees`},
		{"a service with sees", list(svc(`"vouches": "X-User", "sees": ["*"]`)), `no department and no sees`},
		{"a service with an email", list(svc(`"vouches": "X-User", "email": "webui@office.kz"`)), `has no email: one service may not name another`},
		{"not an email", list(person("kim", "kim")), `email "kim": a mailbox`},
		{"no local part", list(person("kim", "@office.kz")), `email "@office.kz"`},
		{"no domain", list(person("kim", "kim@")), `email "kim@"`},
		{"a space", list(person("kim", "k im@office.kz")), `email "k im@office.kz"`},
		{"two dots", list(person("kim", "kim@office..kz")), `email "kim@office..kz"`},
		{"a dot first", list(person("kim", ".kim@office.kz")), `email ".kim@office.kz"`},
		{"two @", list(person("kim", "kim@x@office.kz")), `email "kim@x@office.kz"`},
		{"a long local part", list(person("kim", strings.Repeat("k", 65)+"@office.kz")), `email "kkk`},
		{"too long", list(person("kim", "k@"+strings.Repeat("o.", 126)+"kz")), `email "k@o.o.`},
		{"Cyrillic", list(person("kim", "ким@office.kz")), `email "ким@office.kz"`},
		{"an email twice", list(person("kim", "Kim@Office.kz"), person("lee", "kim@office.KZ")), `email "kim@office.KZ" is kim's too (letter case aside)`},
	} {
		path := filepath.Join(t.TempDir(), "users.json")
		write(t, path, c.body)
		_, err := Load(path, Options{Service: "llm"})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: Load error %v; want it to say %q", c.name, err, c.want)
		}
	}
	for _, ok := range []string{"petrova@office.kz", "a.kim+webui@office.kz", "o'brien@corp.local", "admin@localhost",
		"Petrova@Office.KZ", "x_y-z@sub.domain.example.com", strings.Repeat("k", 64) + "@office.kz"} {
		if !ValidEmail(ok) {
			t.Errorf("%q is not an email", ok)
		}
	}
	for _, ok := range []string{"X-OpenWebUI-User-Email", "x_user", "X-User-Email", strings.Repeat("h", 64)} {
		if !ValidHeader(ok) || reservedHeader(ok) {
			t.Errorf("%q is not a header for vouches", ok)
		}
	}
	path := filepath.Join(t.TempDir(), "users.json")
	write(t, path, list(svc(`"vouches": "X-OpenWebUI-User-Email"`), person("kim", "kim@office.kz"), entry("lee", "tok-lee", "llm")))
	l, err := Load(path, Options{Service: "llm"})
	if err != nil {
		t.Fatal(err)
	}
	people := l.People()
	if people[0].Vouches != "X-OpenWebUI-User-Email" || people[1].Email != "kim@office.kz" || people[2].Email != "" || people[2].Vouches != "" {
		t.Fatalf("People: %+v", people)
	}
}

// Список перечитывается и для службы: человека убрали — служба его больше не
// назовёт (с её токеном всё в порядке), службу убрали — её токен никого не
// называет; кто ручается, — в журнале при загрузке и когда это меняется.
func TestVouchedFollowsTheReloadedList(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	petrova := `{"name": "petrova", "token_sha256": "` + sum("tok-p") + `", "access": ["llm"], "email": "petrova@office.kz"}`
	ivanov := `{"name": "ivanov", "token_sha256": "` + sum("tok-i") + `", "access": ["llm"], "email": "ivanov@office.kz"}`
	write(t, path, list(service("webui", "tok-w", "X-OpenWebUI-User-Email", "llm"), petrova, ivanov))
	clk := &clock{t: time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)}
	var log logBuf
	l, err := Load(path, Options{Service: "llm", Now: clk.now, Log: slog.New(slog.NewTextHandler(&log, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), `vouching="[webui (X-OpenWebUI-User-Email, from 127.0.0.1)]"`) {
		t.Fatalf("the load does not name the service that vouches:\n%s", log.String())
	}
	// Службу, которую эта служба не пускает, журнал не называет.
	var other logBuf
	if _, err := Load(path, Options{Service: "pg-shop", Log: slog.New(slog.NewTextHandler(&other, nil))}); err != nil || strings.Contains(other.String(), "vouching") {
		t.Fatalf("a service not let in is named: %v\n%s", err, other.String())
	}
	// petrova снята (esgate users revoke): через Every служба её не называет,
	// а ivanov — называет.
	write(t, path, list(service("webui", "tok-w", "X-OpenWebUI-User-Email", "llm"), ivanov))
	clk.add(Every)
	if _, _, err := l.Vouched("tok-w", "petrova@office.kz", here); !errors.Is(err, ErrNotListed) {
		t.Errorf("petrova taken off the list: %v", err)
	}
	if p, _, err := l.Vouched("tok-w", "ivanov@office.kz", here); err != nil || p.Name != "ivanov" {
		t.Errorf("ivanov: %+v %v", p, err)
	}
	if strings.Contains(log.String(), "services that name the person behind each request changed") {
		t.Errorf("a reload that left the services as they were says they changed:\n%s", log.String())
	}
	// Заголовок службы сменился — журнал говорит.
	write(t, path, list(service("webui", "tok-w", "X-User-Email", "llm"), ivanov))
	clk.add(Every)
	if p, _, err := l.Vouched("tok-w", "ivanov@office.kz", here); err != nil || p.Name != "ivanov" {
		t.Errorf("after the header changed: %+v %v", p, err)
	}
	if s, _ := l.Person("tok-w"); s.Vouches != "X-User-Email" {
		t.Errorf("the service's header after the reload: %q", s.Vouches)
	}
	if !strings.Contains(log.String(), `services that name the person behind each request changed`) || !strings.Contains(log.String(), `vouching="[webui (X-User-Email, from 127.0.0.1)]"`) {
		t.Errorf("a new header of the service is not in the log:\n%s", log.String())
	}
	// Службу убрали: её токен никого не называет.
	write(t, path, list(ivanov))
	clk.add(Every)
	if _, _, err := l.Vouched("tok-w", "ivanov@office.kz", here); !errors.Is(err, ErrNotVouching) {
		t.Errorf("a service taken off the list: %v", err)
	}
	if !strings.Contains(log.String(), "vouching=[]") {
		t.Errorf("a service gone is not in the log:\n%s", log.String())
	}
}

// ⭐ Привязка службы к адресу (DECISIONS п. 105): токен службы называет людей
// только с адресов её from, с другого — ErrNotFrom, и раньше прочих проверок:
// держатель копии токена не узнаёт ни о сроках, ни о том, чей email в списке.
// Адрес — с портом и без, IPv6 и подсети, IPv4 в записи IPv6, зона IPv6.
func TestVouchedComesOnlyFromItsServer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	write(t, path, list(
		`{"name": "webui", "token_sha256": "`+sum("tok-w")+`", "access": ["llm"], "vouches": "X-OpenWebUI-User-Email", "from": ["10.0.0.5", "fd00:1::/64", "fe80::/10"]}`,
		`{"name": "oldsvc", "token_sha256": "`+sum("tok-o")+`", "access": ["llm"], "vouches": "X-OpenWebUI-User-Email", "from": ["10.0.0.5"], "expires": "2020-01-01"}`,
		`{"name": "petrova", "token_sha256": "`+sum("tok-p")+`", "access": ["llm"], "email": "petrova@office.kz"}`,
	))
	l, err := Load(path, Options{Service: "llm"})
	if err != nil {
		t.Fatal(err)
	}
	for _, remote := range []string{"10.0.0.5:50123", "10.0.0.5", "[::ffff:10.0.0.5]:50123", "[fd00:1::7]:443", "fd00:1::ffff", "[fe80::1%eth0]:5000"} {
		if p, via, err := l.Vouched("tok-w", "petrova@office.kz", remote); err != nil || p.Name != "petrova" || via != "webui" {
			t.Errorf("from %s: %+v %q %v", remote, p, via, err)
		}
	}
	for _, remote := range []string{"10.0.0.6:50123", "10.0.0.50:1", "[fd00:2::1]:443", "127.0.0.1:1", "", "nonsense", "10.0.0.5:x"} {
		_, _, err := l.Vouched("tok-w", "petrova@office.kz", remote)
		var ve *VouchError
		if !errors.Is(err, ErrNotFrom) || !errors.As(err, &ve) || ve.Via != "webui" || ve.Named != "" || ve.Person != "" {
			t.Errorf("from %q: %v; want ErrNotFrom with nobody named", remote, err)
		}
	}
	for _, c := range []struct{ token, named string }{{"tok-o", "petrova@office.kz"}, {"tok-w", ""}, {"tok-w", "nobody@office.kz"}} {
		if _, _, err := l.Vouched(c.token, c.named, "10.9.9.9:1"); !errors.Is(err, ErrNotFrom) {
			t.Errorf("%s naming %q from elsewhere: %v; want ErrNotFrom first", c.token, c.named, err)
		}
	}
	_, _, err = l.Vouched("tok-w", "petrova@office.kz", "10.9.9.9:443")
	if err == nil || err.Error() != "the token of the service webui came from 10.9.9.9:443, an address it may not come from" {
		t.Errorf("the words of the refusal: %v", err)
	}
	// Person и People отдают копию from: правка вызывающего списка в работе не
	// меняет.
	s, _ := l.Person("tok-w")
	if len(s.From) != 3 || s.From[0].String() != "10.0.0.5/32" {
		t.Fatalf("Person(webui).From = %v", s.From)
	}
	s.From[0] = netip.MustParsePrefix("10.9.9.9/32")
	l.People()[0].From[0] = netip.MustParsePrefix("10.9.9.9/32")
	if _, _, err := l.Vouched("tok-w", "petrova@office.kz", "10.0.0.5:1"); err != nil {
		t.Errorf("after a caller changed its copy of from: %v", err)
	}
	if _, _, err := l.Vouched("tok-w", "petrova@office.kz", "10.9.9.9:1"); !errors.Is(err, ErrNotFrom) {
		t.Errorf("a caller's copy of from let 10.9.9.9 in: %v", err)
	}
}

// from в файле: у службы обязателен, у человека — ошибка; адрес или подсеть,
// иначе ошибка списка; подсеть с заданными битами хоста — подсеть, IPv4 в
// записи IPv6 — IPv4.
func TestFromOnTheList(t *testing.T) {
	svc := func(from string) string {
		return `{"name": "webui", "token_sha256": "` + sum("tok-w") + `", "access": ["llm"], "vouches": "X-OpenWebUI-User-Email"` + from + `}`
	}
	for _, c := range []struct{ name, body, want string }{
		{"a service without from", list(svc(``)), `needs from, the addresses of its server`},
		{"a service with an empty from", list(svc(`, "from": []`)), `needs from`},
		{"from of a person", list(`{"name": "kim", "token_sha256": "` + sum("tok-k") + `", "access": ["llm"], "from": ["10.0.0.5"]}`), `from is for a service that vouches for people`},
		{"not an address", list(svc(`, "from": ["10.0.0.300"]`)), `from "10.0.0.300": an address or a subnet`},
		{"a host name", list(svc(`, "from": ["webui.office.kz"]`)), `from "webui.office.kz"`},
		{"too many bits", list(svc(`, "from": ["10.0.0.0/33"]`)), `from "10.0.0.0/33"`},
		{"a zone in a subnet", list(svc(`, "from": ["fe80::1%eth0/64"]`)), `from "fe80::1%eth0/64"`},
		{"IPv4 in IPv6, too wide", list(svc(`, "from": ["::ffff:10.0.0.0/90"]`)), `from "::ffff:10.0.0.0/90"`},
		{"empty", list(svc(`, "from": [""]`)), `from ""`},
	} {
		path := filepath.Join(t.TempDir(), "users.json")
		write(t, path, c.body)
		if _, err := Load(path, Options{Service: "llm"}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: Load error %v; want it to say %q", c.name, err, c.want)
		}
	}
	for in, want := range map[string]string{
		"10.0.0.5": "10.0.0.5/32", "10.0.0.7/24": "10.0.0.0/24", "::ffff:10.0.0.5": "10.0.0.5/32", "::ffff:10.0.0.0/120": "10.0.0.0/24",
		"fd00::5": "fd00::5/128", "fe80::1%eth0": "fe80::1/128", "0.0.0.0/0": "0.0.0.0/0", "::/0": "::/0",
	} {
		if p, err := ParseFrom(in); err != nil || p.String() != want {
			t.Errorf("ParseFrom(%q) = %v %v; want %s", in, p, err, want)
		}
	}
}

// ⭐ Admits: человек — с любого адреса; доверенная служба — только с адресов
// своего from, IPv4 в записи IPv6 — как IPv4; адрес, который не разобрать, —
// отказ (P-866).
func TestAdmits(t *testing.T) {
	person := Entry{Name: "ivanov"}
	svc := Entry{Name: "webui", Vouches: "X-OpenWebUI-User-Email", From: []netip.Prefix{netip.MustParsePrefix("10.0.0.5/32"), netip.MustParsePrefix("fd00::/64")}}
	for remote, want := range map[string]bool{"10.0.0.5:51234": true, "[::ffff:10.0.0.5]:1": true, "10.0.0.5": true, "[fd00::7]:443": true,
		"10.0.0.6:51234": false, "192.0.2.1:1234": false, "": false, "not an address": false, "[fe80::1%eth0]:1": false} {
		if got := svc.Admits(remote); got != want {
			t.Errorf("the service from %q: %v, want %v", remote, got, want)
		}
		if !person.Admits(remote) {
			t.Errorf("a person from %q is refused", remote)
		}
	}
	if (Entry{Name: "webui", Vouches: "X-OpenWebUI-User-Email"}).Admits("127.0.0.1:1") {
		t.Error("a service without from is let in")
	}
}

// Access — все службы человека, а не только эта (п. 133): по нему страница
// руководителя знает, от кого шлюзу ждать запросов. Доверенная служба и агент
// без человека — не люди. Правка, которую служба не приняла, снятый доступ
// снимает сразу, а новый — нет; копия списка — своя у каждого, кто спросил.
func TestAccessToOtherServices(t *testing.T) {
	c := &clock{t: time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)}
	path := filepath.Join(t.TempDir(), "users.json")
	service := `{"name": "webui", "token_sha256": "` + sum("s") + `", "access": ["llm"], "vouches": "X-Named", "from": ["10.0.0.5"]},
		{"name": "nightly", "token_sha256": "` + sum("n") + `", "access": ["llm", "pg"], "owner": "kim"}`
	write(t, path, list(entry("kim", "k", "view", "llm"), entry("lee", "l", "view"), service))
	bad := false
	l, err := Load(path, Options{Service: "view", Now: c.now, Check: func([]Entry) error {
		if bad {
			return errors.New("open to everyone")
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	can := func() string {
		var out []string
		for _, e := range l.People() {
			out = append(out, fmt.Sprintf("%s view=%v llm=%v pg=%v", e.Name, e.Can("view"), e.Can("llm"), e.Can("pg")))
		}
		return strings.Join(out, "; ")
	}
	if got, want := can(), "kim view=true llm=true pg=false; lee view=true llm=false pg=false; webui view=false llm=false pg=false; nightly view=false llm=false pg=false"; got != want {
		t.Fatalf("%s, want %s", got, want)
	}
	p, _ := l.Person("k")
	p.Access[0], l.People()[0].Access[1] = "x", "x"
	if p, _ := l.Person("k"); !p.Can("view") || !p.Can("llm") {
		t.Errorf("a copy changed the list in use: %v", p.Access)
	}
	bad = true
	write(t, path, list(entry("kim", "k", "view", "pg"), entry("lee", "l", "view", "llm"), service))
	c.add(Every)
	if got, want := can(), "kim view=true llm=false pg=false; lee view=true llm=false pg=false; webui view=false llm=false pg=false; nightly view=false llm=false pg=false"; got != want {
		t.Errorf("after an edit the service refused: %s, want %s", got, want)
	}
}

// People называет вышедший срок: доступ в access у человека есть, а войти ему
// не с чем.
func TestPeopleKnowWhoseTermEnded(t *testing.T) {
	c := &clock{t: time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)}
	path := filepath.Join(t.TempDir(), "users.json")
	write(t, path, `{"users": [{"name": "kim", "token_sha256": "`+sum("k")+`", "access": ["llm"], "expires": "2026-12-22T10:00:00Z"}]}`)
	l, err := Load(path, Options{Service: "llm", Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	if p := l.People()[0]; p.Expired || !p.Allowed {
		t.Errorf("before the term: %+v", p)
	}
	c.add(time.Hour)
	if p := l.People()[0]; !p.Expired || !p.Allowed || !p.Can("llm") {
		t.Errorf("after the term: %+v", p)
	}
	if p, _ := l.Person("k"); !p.Expired || p.Allowed {
		t.Errorf("the token after its term: %+v", p)
	}
}
