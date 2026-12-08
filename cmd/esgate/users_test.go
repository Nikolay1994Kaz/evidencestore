package main

import (
	"bytes"
	"encoding/csv"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

var usersNow = func() time.Time { return time.Date(2026, 12, 8, 10, 0, 0, 0, time.Local) }

// users — esgate users … в тесте: код выхода, stdout, stderr.
func usersRun(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := usersCmd(args, strings.NewReader(stdin), &out, &errb, usersNow)
	return code, out.String(), errb.String()
}

// who — чей токен по файлу, как его видит служба service.
func who(t *testing.T, path, service, token string) (string, bool) {
	t.Helper()
	l, err := users.Load(path, users.Options{Service: service, Now: usersNow})
	if err != nil {
		t.Fatal(err)
	}
	return l.Who(token)
}

// ⭐ Шаг 3.4: добавить человека — токен в stdout один раз, в файле — его
// хэш, и служба его пускает; новый токен — прежний не подходит; убрать —
// токен не подходит нигде.
func TestUsersAddRenewRevoke(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	code, out, errs := usersRun(t, "", "add", "-file", path, "-name", "aigerim", "-access", "llm,pg-shop", "-department", "Продажи", "-expires", "90d")
	if code != 0 {
		t.Fatalf("add: %d %s", code, errs)
	}
	token := strings.TrimSpace(out)
	if !strings.HasPrefix(token, users.TokenPrefix) || strings.Count(out, "\n") != 1 || !strings.Contains(errs, "expires 2027-03-08") {
		t.Fatalf("add printed %q, %q", out, errs)
	}
	if raw, _ := os.ReadFile(path); strings.Contains(string(raw), token) {
		t.Fatal("the token itself is in the file")
	}
	if name, ok := who(t, path, "llm", token); name != "aigerim" || !ok {
		t.Fatalf("the gateway does not let the new person in: %q %v", name, ok)
	}
	if code, _, errs := usersRun(t, "", "add", "-file", path, "-name", "aigerim", "-access", "llm"); code != 1 || !strings.Contains(errs, "already on the list") {
		t.Fatalf("add twice: %d %s", code, errs)
	}

	code, out, errs = usersRun(t, "", "renew", "-file", path, "-name", "aigerim")
	if code != 0 {
		t.Fatalf("renew: %d %s", code, errs)
	}
	renewed := strings.TrimSpace(out)
	if renewed == token || !strings.Contains(errs, "expires 2027-03-08") {
		t.Fatalf("renew: %q %s", out, errs)
	}
	if name, _ := who(t, path, "llm", token); name != "" {
		t.Fatal("the old token still works after renew")
	}
	if name, ok := who(t, path, "pg-shop", renewed); name != "aigerim" || !ok {
		t.Fatal("the new token does not work")
	}
	if f, _ := users.Open(path); f.People[0].Department != "Продажи" || strings.Join(f.People[0].Access, ",") != "llm,pg-shop" {
		t.Fatalf("renew lost the person's access or department: %+v", f.People[0])
	}

	if code, _, errs := usersRun(t, "", "revoke", "-file", path, "-name", "aigerim"); code != 0 || !strings.Contains(errs, "off the list") {
		t.Fatalf("revoke: %d %s", code, errs)
	}
	if name, _ := who(t, path, "llm", renewed); name != "" {
		t.Fatal("the token works after revoke")
	}
	if code, _, errs := usersRun(t, "", "revoke", "-file", path, "-name", "aigerim"); code != 1 || !strings.Contains(errs, "not on the list") {
		t.Fatalf("revoke twice: %d %s", code, errs)
	}
	if code, _, errs := usersRun(t, "", "renew", "-file", path, "-name", "aigerim"); code != 1 || !strings.Contains(errs, "not on the list") {
		t.Fatalf("renew someone not on the list: %d %s", code, errs)
	}
}

// Срок вышел — renew без нового срока отказывает, с новым — выпускает.
func TestUsersRenewAfterTheTerm(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	if code, _, errs := usersRun(t, "", "add", "-file", path, "-name", "kim", "-access", "llm", "-expires", "2026-12-01"); code != 0 {
		t.Fatalf("add: %s", errs)
	}
	if code, _, errs := usersRun(t, "", "renew", "-file", path, "-name", "kim"); code != 1 || !strings.Contains(errs, "term of kim ended") {
		t.Fatalf("renew past the term: %d %s", code, errs)
	}
	code, out, errs := usersRun(t, "", "renew", "-file", path, "-name", "kim", "-expires", "2027-12-31")
	if code != 0 {
		t.Fatalf("renew with a new term: %s", errs)
	}
	if name, ok := who(t, path, "llm", strings.TrimSpace(out)); name != "kim" || !ok {
		t.Fatal("the renewed token does not work")
	}
	code, out, _ = usersRun(t, "", "list", "-file", path)
	if code != 0 || !strings.Contains(out, "kim") || !strings.Contains(out, "2027-12-31") || strings.Contains(out, "(ended)") {
		t.Fatalf("list: %s", out)
	}
}

// ⭐ Токены списком: CSV с людьми — все в файле, в stdout — CSV с токенами;
// одна ошибка — никого.
func TestUsersIssueFromCSV(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	people := "name,access,department,sees,expires\n" +
		"aigerim,llm;pg-shop,Продажи,,\n" +
		"petrova,view,Продажи,Продажи,2027-01-31\n" +
		"director,view,,*,\n"
	code, out, errs := usersRun(t, people, "issue", "-file", path, "-csv", "-", "-expires", "2027-06-30")
	if code != 0 {
		t.Fatalf("issue: %d %s", code, errs)
	}
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil || len(rows) != 4 || strings.Join(rows[0], ",") != "name,token,expires" {
		t.Fatalf("issued: %v %q", err, out)
	}
	wantTerm := map[string]string{"aigerim": "2027-06-30", "petrova": "2027-01-31", "director": "2027-06-30"}
	for _, r := range rows[1:] {
		if r[2] != wantTerm[r[0]] {
			t.Errorf("%s: term %q, want %q", r[0], r[2], wantTerm[r[0]])
		}
		service := "view"
		if r[0] == "aigerim" {
			service = "pg-shop"
		}
		if name, ok := who(t, path, service, r[1]); name != r[0] || !ok {
			t.Errorf("%s: the issued token does not work for %s", r[0], service)
		}
	}
	f, _ := users.Open(path)
	if p := f.People[f.Find("director")]; strings.Join(p.Sees, ",") != "*" || p.Department != "" {
		t.Fatalf("director: %+v", p)
	}
	before, _ := os.ReadFile(path)
	for name, c := range map[string]struct{ csv, want string }{
		"someone on the list": {"name,access\nkim,llm\naigerim,llm\n", "aigerim is already on the list"},
		"a name twice":        {"name,access\nkim,llm\nkim,view\n", "kim is on line 2 too"},
		"an unknown column":   {"name,access,phone\nkim,llm,1\n", `column "phone"`},
		"no access column":    {"name\nkim\n", "no access column"},
		"a bad term":          {"name,access,expires\nkim,llm,завтра\n", `expires "завтра"`},
		"a bad name":          {"name,access\nkim smith,llm\n", "not written"},
		"only the header":     {"name,access\n", "at least one person"},
	} {
		code, _, errs := usersRun(t, c.csv, "issue", "-file", path, "-csv", "-")
		if code != 1 || !strings.Contains(errs, c.want) {
			t.Errorf("%s: %d %s; want an error naming %q", name, code, errs, c.want)
		}
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("a refused issue changed the file")
	}
}

func TestUsersCommandErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{nil, 2, "esgate users add"},
		{[]string{"rename"}, 2, "esgate users add"},
		{[]string{"add", "-name", "x", "-access", "llm"}, 2, "-file names the users file"},
		{[]string{"add", "-file", path, "-name", "x"}, 1, "-name and -access are required"},
		{[]string{"add", "-file", path, "-name", "x", "-access", "llm", "-expires", "0d"}, 1, "a number of days"},
		{[]string{"add", "-file", path, "-name", "x", "-access", "llm", "extra"}, 2, `unexpected "extra"`},
		{[]string{"issue", "-file", path}, 1, "-csv names the CSV"},
	} {
		code, _, errs := usersRun(t, "", c.args...)
		if code != c.code || !strings.Contains(errs, c.want) {
			t.Errorf("%v: %d %s; want %d and %q", c.args, code, errs, c.code, c.want)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("a refused command wrote the file")
	}
}
