package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/Nikolay1994Kaz/evidencestore/internal/clientsetup"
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
		"a bad name":          {"name,access\nkim smith,llm\n", `line 2: name "kim smith"`},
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

// P-692: отдел с пробелом в имени в -sees остаётся одним отделом.
func TestUsersSeesADepartmentWithASpace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	code, _, errs := usersRun(t, "", "add", "-file", path, "-name", "boss", "-access", "view llm", "-department", "Отдел продаж", "-sees", "Отдел продаж, Бухгалтерия;Склад")
	if code != 0 {
		t.Fatalf("add: %d %s", code, errs)
	}
	f, _ := users.Open(path)
	if p := f.People[f.Find("boss")]; strings.Join(p.Sees, "|") != "Отдел продаж|Бухгалтерия|Склад" || strings.Join(p.Access, "|") != "view|llm" {
		t.Fatalf("boss: %+v", p)
	}
}

// P-691: файл людей, как его сохраняет Excel на русской Windows, — точка с
// запятой между столбцами, Windows-1251 или UTF-16 с табуляцией, русские
// имена столбцов, пустые строки — читается; ответ с токенами — с тем же
// разделителем.
func TestUsersIssueFromExcelCSV(t *testing.T) {
	win1251 := func(s string) string {
		var b []byte
		for _, r := range s {
			switch {
			case r < 0x80:
				b = append(b, byte(r))
			case r >= 'А' && r <= 'я':
				b = append(b, byte(r-'А')+0xC0)
			case r == 'Ё':
				b = append(b, 0xA8)
			default:
				t.Fatalf("no %q in the test's Windows-1251", r)
			}
		}
		return string(b)
	}
	utf16le := func(s string) string {
		b := []byte{0xFF, 0xFE}
		for _, u := range utf16.Encode([]rune(s)) {
			b = append(b, byte(u), byte(u>>8))
		}
		return string(b)
	}
	semi := "name;access;department;sees;expires\r\nivanov;llm;Бухгалтерия;;\r\n;;;;\r\npetrova;llm,view;Отдел продаж (Ёлки);Бухгалтерия, Отдел продаж (Ёлки);2027-01-31\r\n"
	for name, c := range map[string]struct {
		csv   string
		comma rune
	}{
		"semicolons, UTF-8":            {semi, ';'},
		"semicolons, UTF-8 with a BOM": {"\uFEFF" + semi, ';'},
		"semicolons, Windows-1251":     {win1251(semi), ';'},
		"tabs, UTF-16":                 {utf16le(strings.ReplaceAll(semi, ";", "\t")), '\t'},
		"commas, Windows-1251":         {win1251("name,access,department,sees,expires\nivanov,llm,Бухгалтерия,,\npetrova,llm;view,Отдел продаж (Ёлки),Бухгалтерия;Отдел продаж (Ёлки),2027-01-31\n"), ','},
		"Russian column names":         {strings.Replace(semi, "name;access;department;sees;expires", "Логин; Доступ;Отдел;Видит;Срок", 1), ';'},
	} {
		path := filepath.Join(t.TempDir(), "users.json")
		code, out, errs := usersRun(t, c.csv, "issue", "-file", path, "-csv", "-")
		if code != 0 {
			t.Errorf("%s: %d %s", name, code, errs)
			continue
		}
		r := csv.NewReader(strings.NewReader(out))
		r.Comma = c.comma
		rows, err := r.ReadAll()
		if err != nil || len(rows) != 3 || len(rows[0]) != 3 || rows[1][0] != "ivanov" || rows[2][0] != "petrova" || rows[2][2] != "2027-01-31" {
			t.Errorf("%s: the tokens: %v %q", name, err, out)
			continue
		}
		f, _ := users.Open(path)
		iv, pe := f.People[f.Find("ivanov")], f.People[f.Find("petrova")]
		if iv.Department != "Бухгалтерия" || len(iv.Sees) != 0 || strings.Join(iv.Access, ",") != "llm" {
			t.Errorf("%s: ivanov: %+v", name, iv)
		}
		if pe.Department != "Отдел продаж (Ёлки)" || strings.Join(pe.Access, ",") != "llm,view" || strings.Join(pe.Sees, "|") != "Бухгалтерия|Отдел продаж (Ёлки)" {
			t.Errorf("%s: petrova: %+v", name, pe)
		}
		if got, ok := who(t, path, "view", rows[2][1]); got != "petrova" || !ok {
			t.Errorf("%s: the issued token does not work", name)
		}
	}
	path := filepath.Join(t.TempDir(), "users.json")
	for name, c := range map[string]struct{ csv, want string }{
		"a full name for a login":       {"name;access\nkim;llm\n\nИванов И.;llm\n", `line 4: name "Иванов И.": 1 to 128 Latin letters`},
		"a letter outside Windows-1251": {win1251("name;access;department\nkim;llm;?аржы\n"), "save the sheet as «CSV UTF-8»"},
		"a bad department":              {"name;access;department\nkim;llm;Отдел/2\n", `line 2: department "Отдел/2"`},
		"a binary file":                 {"PK\x03\x04\x00\x00name", "not text"},
		"UTF-16 cut short":              {"\xFF\xFEn\x00a", "cut short"},
		"an unknown Russian column":     {"имя;телефон\nkim;1\n", `column "телефон"`},
	} {
		code, _, errs := usersRun(t, c.csv, "issue", "-file", path, "-csv", "-")
		if code != 1 || !strings.Contains(errs, c.want) {
			t.Errorf("%s: %d %s; want an error naming %q", name, code, errs, c.want)
		}
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("a refused issue wrote the file")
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

// ⭐ Доверенная служба (DECISIONS п. 104): add -vouches заводит службу — её
// токен в stdout, в stderr — что он в настройки службы, а не человеку;
// человек — с -email; list показывает email и заголовок; служба называет
// человека по email; renew сохраняет заголовок. Служба с отделом или email,
// занятый заголовок, неверный или чужой email — отказ, файл не тронут.
func TestUsersAddAServiceThatVouches(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	code, out, errs := usersRun(t, "", "add", "-file", path, "-name", "webui", "-access", "llm,pg-shop", "-vouches", "X-OpenWebUI-User-Email", "-from", "10.0.0.5, 10.0.1.0/24", "-expires", "365d")
	if code != 0 {
		t.Fatalf("add webui: %d %s", code, errs)
	}
	svc := strings.TrimSpace(out)
	if !strings.HasPrefix(svc, users.TokenPrefix) || !strings.Contains(errs, "the token of the service webui (expires 2027-12-08)") ||
		!strings.Contains(errs, "settings") || !strings.Contains(errs, "X-OpenWebUI-User-Email") || strings.Contains(errs, "give it to the person") {
		t.Fatalf("add webui printed %q, %q", out, errs)
	}
	if code, _, errs := usersRun(t, "", "add", "-file", path, "-name", "petrova", "-access", "llm", "-email", "petrova@office.kz", "-department", "Продажи"); code != 0 {
		t.Fatalf("add petrova: %d %s", code, errs)
	}
	l, err := users.Load(path, users.Options{Service: "llm", Now: usersNow})
	if err != nil {
		t.Fatal(err)
	}
	if p, via, err := l.Vouched(svc, "Petrova@Office.kz", "10.0.1.7:50123"); err != nil || p.Name != "petrova" || via != "webui" || p.Department != "Продажи" {
		t.Fatalf("webui does not name petrova: %+v %q %v", p, via, err)
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), `"access":["llm","pg-shop"],"vouches":"X-OpenWebUI-User-Email","from":["10.0.0.5","10.0.1.0/24"]`) || !strings.Contains(string(raw), `"email":"petrova@office.kz"`) {
		t.Fatalf("the file:\n%s", raw)
	}
	code, out, _ = usersRun(t, "", "list", "-file", path)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	// Столбец — по месту под своим заголовком (в буквах: отдел — кириллицей).
	column := func(line, s string) int {
		i := strings.Index(line, s)
		if i < 0 {
			return -1
		}
		return utf8.RuneCountInString(line[:i])
	}
	if code != 0 || len(lines) != 3 || strings.Join(strings.Fields(lines[0]), " ") != "NAME ACCESS DEPARTMENT SEES EXPIRES EMAIL VOUCHES FROM DOMAIN GROUPS OWNER" ||
		column(lines[1], "X-OpenWebUI-User-Email") != column(lines[0], "VOUCHES") || column(lines[1], "10.0.0.5,10.0.1.0/24") != column(lines[0], "FROM") ||
		column(lines[2], "petrova@office.kz") != column(lines[0], "EMAIL") {
		t.Fatalf("list:\n%s", out)
	}
	code, out, errs = usersRun(t, "", "renew", "-file", path, "-name", "webui")
	if code != 0 || !strings.Contains(errs, "the token of the service webui") {
		t.Fatalf("renew webui: %d %s", code, errs)
	}
	if f, _ := users.Open(path); f.People[0].Vouches != "X-OpenWebUI-User-Email" {
		t.Fatalf("renew lost the header: %+v", f.People[0])
	}
	if l, _ := users.Load(path, users.Options{Service: "llm", Now: usersNow}); l != nil {
		if _, _, err := l.Vouched(svc, "petrova@office.kz", "10.0.0.5"); err == nil {
			t.Fatal("the service's old token still names people after renew")
		}
		if p, _, err := l.Vouched(strings.TrimSpace(out), "petrova@office.kz", "10.0.0.5"); err != nil || p.Name != "petrova" {
			t.Fatalf("the renewed token: %+v %v", p, err)
		}
	}
	before, _ := os.ReadFile(path)
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"a service with a department": {[]string{"-name", "bot", "-access", "llm", "-vouches", "X-User", "-from", "10.0.0.5", "-department", "IT"}, "no department and no sees"},
		"a service with sees":         {[]string{"-name", "bot", "-access", "llm", "-vouches", "X-User", "-from", "10.0.0.5", "-sees", "*"}, "no department and no sees"},
		"a service with an email":     {[]string{"-name", "bot", "-access", "llm", "-vouches", "X-User", "-from", "10.0.0.5", "-email", "bot@office.kz"}, "has no email"},
		"a header the login sets":     {[]string{"-name", "bot", "-access", "llm", "-vouches", "Authorization", "-from", "10.0.0.5"}, `vouches "Authorization"`},
		"not a header":                {[]string{"-name", "bot", "-access", "llm", "-vouches", "X User", "-from", "10.0.0.5"}, `vouches "X User"`},
		"a service without -from":     {[]string{"-name", "bot", "-access", "llm", "-vouches", "X-User"}, "needs from"},
		"a bad -from":                 {[]string{"-name", "bot", "-access", "llm", "-vouches", "X-User", "-from", "webui.office.kz"}, `from "webui.office.kz"`},
		"-from of a person":           {[]string{"-name", "kim", "-access", "llm", "-from", "10.0.0.5"}, "from is for a service"},
		"not an email":                {[]string{"-name", "kim", "-access", "llm", "-email", "kim"}, `email "kim"`},
		"an email taken":              {[]string{"-name", "kim", "-access", "llm", "-email", "PETROVA@office.kz"}, "is petrova's too"},
	} {
		code, out, errs := usersRun(t, "", append([]string{"add", "-file", path}, c.args...)...)
		if code != 1 || out != "" || !strings.Contains(errs, c.want) {
			t.Errorf("%s: %d %q %s; want a refusal naming %q", name, code, out, errs, c.want)
		}
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("a refused add changed the file")
	}
}

// Токены списком — со столбцом email (и русским «почта»): у кого он есть,
// того служба назовёт; неверный email — отказ с номером строки, один email на
// двоих — отказ списка; файл не тронут.
func TestUsersIssueWithEmail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	if code, _, errs := usersRun(t, "", "add", "-file", path, "-name", "webui", "-access", "llm", "-vouches", "X-OpenWebUI-User-Email", "-from", "10.0.0.5"); code != 0 {
		t.Fatalf("add webui: %s", errs)
	}
	code, _, errs := usersRun(t, "Логин;Доступ;Отдел;Почта\npetrova;llm;Продажи;petrova@office.kz\nivanov;llm;;\n", "issue", "-file", path, "-csv", "-")
	if code != 0 {
		t.Fatalf("issue: %d %s", code, errs)
	}
	f, _ := users.Open(path)
	if f.People[f.Find("petrova")].Email != "petrova@office.kz" || f.People[f.Find("ivanov")].Email != "" {
		t.Fatalf("issued: %+v", f.People)
	}
	before, _ := os.ReadFile(path)
	for name, c := range map[string]struct{ csv, want string }{
		"not an email":   {"name,access,email\nkim,llm,kim\n", `line 2: email "kim"`},
		"an email twice": {"name,access,e-mail\nkim,llm,kim@office.kz\nlee,llm,KIM@office.kz\n", "is kim's too"},
		"an email taken": {"name,access,email\nkim,llm,Petrova@Office.kz\n", "is petrova's too"},
	} {
		if code, _, errs := usersRun(t, c.csv, "issue", "-file", path, "-csv", "-"); code != 1 || !strings.Contains(errs, c.want) {
			t.Errorf("%s: %d %s; want an error naming %q", name, code, errs, c.want)
		}
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("a refused issue changed the file")
	}
}

// usersCA — сертификат УЦ в файле: PEM, как его пишет esgate cert.
func usersCA(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "office-ca.crt")
	if code := certCmd([]string{"-name", "gate.office.example", "-dir", dir}, io.Discard, io.Discard); code != 0 {
		t.Fatalf("esgate cert: %d", code)
	}
	return path
}

// ⭐ Файл сотрудника для essetup: add и renew пишут его вместе с выпуском
// токена — адрес шлюза, сертификат УЦ, серверы и тот самый токен, с которым
// служба пускает человека; читать файл может только тот, кто его сделал.
// renew заменяет файл: прежний токен не подходит.
func TestUsersSetupFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	ca := usersCA(t, dir)
	file := filepath.Join(dir, "ivanov.essetup")
	code, out, errs := usersRun(t, "", "add", "-file", path, "-name", "ivanov", "-access", "llm,pg-shop",
		"-setup", file, "-gateway", "https://gate.office.example:8443", "-ca", ca, "-mcp", "pg-shop:8444", "-codex-route", "openai")
	if code != 0 || !strings.Contains(errs, "a double click on essetup.exe; Linux: sudo ./essetup") {
		t.Fatalf("add -setup: %d %s", code, errs)
	}
	token := strings.TrimSpace(out)
	s, err := clientsetup.Read(file)
	if err != nil {
		t.Fatal(err)
	}
	pem, _ := os.ReadFile(ca)
	if s.Name != "ivanov" || s.Token != token || s.Gateway != "https://gate.office.example:8443" || s.CA != string(pem) || s.CodexRoute != "openai" || len(s.Mcp) != 1 || s.Mcp[0] != "pg-shop:8444" {
		t.Fatalf("the employee's file: %+v", s)
	}
	if name, ok := who(t, path, "llm", s.Token); name != "ivanov" || !ok {
		t.Fatalf("the gateway does not let in the token of the file: %q %v", name, ok)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(file); fi.Mode().Perm() != 0o600 {
			t.Fatalf("the file with the token is %v, want 0600", fi.Mode().Perm())
		}
	}

	code, out, errs = usersRun(t, "", "renew", "-file", path, "-name", "ivanov", "-setup", file, "-gateway", "https://gate.office.example:8443")
	if code != 0 {
		t.Fatalf("renew -setup: %d %s", code, errs)
	}
	s2, err := clientsetup.Read(file)
	if err != nil || s2.Token != strings.TrimSpace(out) || s2.Token == token || s2.CA != "" {
		t.Fatalf("the file after renew: %+v, %v", s2, err)
	}
	if _, ok := who(t, path, "llm", token); ok {
		t.Fatal("the previous token still lets in")
	}
}

// -observe пишет в файл сотрудника режим наблюдения; без -setup он — отказ,
// и человек в список не попадает.
func TestUsersSetupFileObserve(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	file := filepath.Join(dir, "petrov.essetup")
	code, _, errs := usersRun(t, "", "add", "-file", path, "-name", "petrov", "-access", "llm",
		"-setup", file, "-gateway", "https://gate.office.example:8443", "-observe")
	if code != 0 {
		t.Fatalf("add -setup -observe: %d %s", code, errs)
	}
	s, err := clientsetup.Read(file)
	if err != nil || s.Mode != clientsetup.ModeObserve || !s.Observe() {
		t.Fatalf("the employee's file: %+v, %v", s, err)
	}
	code, _, errs = usersRun(t, "", "add", "-file", path, "-name", "sidorov", "-access", "llm", "-observe")
	if code == 0 || !strings.Contains(errs, "-observe go with -setup") {
		t.Fatalf("-observe without -setup: %d %s", code, errs)
	}
	if name, _ := who(t, path, "llm", "estk_"+strings.Repeat("A", 43)); name == "sidorov" {
		t.Fatal("sidorov is on the list")
	}
}

// ⭐ Отказ — до выпуска токена: без адреса шлюза, с адресом не https, с
// сертификатом, который не сертификат, с параметрами не той команды человек
// в список не попадает (иначе его токен пришлось бы выпускать заново), и
// файла нет.
func TestUsersSetupFileErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	if code, _, errs := usersRun(t, "", "add", "-file", path, "-name", "director", "-access", "view", "-sees", "*"); code != 0 {
		t.Fatal(errs)
	}
	before, _ := os.ReadFile(path)
	junk := filepath.Join(dir, "junk.crt")
	os.WriteFile(junk, []byte("not a certificate"), 0o644)
	file := filepath.Join(dir, "ivanov.essetup")
	add := []string{"add", "-file", path, "-name", "ivanov", "-access", "llm"}
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"no gateway":           {append(slices.Clone(add), "-setup", file), "-gateway"},
		"http":                 {append(slices.Clone(add), "-setup", file, "-gateway", "http://gate.office.example:8443"), "https"},
		"a path":               {append(slices.Clone(add), "-setup", file, "-gateway", "https://gate.office.example:8443/anthropic"), "without a path"},
		"junk for a CA":        {append(slices.Clone(add), "-setup", file, "-gateway", "https://gate.office.example:8443", "-ca", junk), "certificate"},
		"no such CA":           {append(slices.Clone(add), "-setup", file, "-gateway", "https://gate.office.example:8443", "-ca", filepath.Join(dir, "no.crt")), "no.crt"},
		"a server":             {append(slices.Clone(add), "-setup", file, "-gateway", "https://gate.office.example:8443", "-mcp", "pg-shop"), "mcp"},
		"a route":              {append(slices.Clone(add), "-setup", file, "-gateway", "https://gate.office.example:8443", "-codex-route", "anthropic"), "codex_route"},
		"a gateway, no -setup": {append(slices.Clone(add), "-gateway", "https://gate.office.example:8443"), "go with -setup"},
		"-setup-dir with add":  {append(slices.Clone(add), "-setup-dir", dir, "-gateway", "https://gate.office.example:8443"), "-setup-dir goes with issue"},
		"-setup with revoke":   {[]string{"revoke", "-file", path, "-name", "director", "-setup", file, "-gateway", "https://gate.office.example:8443"}, "-setup goes with add and renew"},
		"-setup with issue":    {[]string{"issue", "-file", path, "-csv", "-", "-setup", file, "-gateway", "https://gate.office.example:8443"}, "-setup goes with add and renew"},
		"a service that vouches": {[]string{"add", "-file", path, "-name", "webui", "-access", "llm", "-vouches", "X-OpenWebUI-User-Email", "-from", "10.0.0.5",
			"-setup", file, "-gateway", "https://gate.office.example:8443"}, "service that vouches"},
	} {
		code, out, errs := usersRun(t, "name,access\nkim,llm\n", tc.args...)
		if code != 1 || out != "" || !strings.Contains(errs, tc.want) {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want an error naming %q", name, code, out, errs, tc.want)
		}
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Fatalf("a refused command changed the users file:\n%s", after)
	}
	if _, err := os.Stat(file); err == nil {
		t.Fatal("a refused command wrote the employee's file")
	}
}

// ⭐ issue -setup-dir: файл на каждого человека списка, каждый — с его
// токеном из CSV на stdout.
func TestUsersIssueSetupDir(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	people := filepath.Join(dir, "people")
	code, out, errs := usersRun(t, "name,access,department\nivanov,llm,Sales\na.kim,llm,Sales\n", "issue", "-file", path, "-csv", "-",
		"-setup-dir", people, "-gateway", "https://10.0.0.5:8443")
	if code != 0 || !strings.Contains(errs, "one for each person") {
		t.Fatalf("issue -setup-dir: %d %s", code, errs)
	}
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil || len(rows) != 3 {
		t.Fatalf("the tokens on stdout: %v, %v", rows, err)
	}
	for _, row := range rows[1:] {
		s, err := clientsetup.Read(filepath.Join(people, row[0]+".essetup"))
		if err != nil || s.Name != row[0] || s.Token != row[1] || s.Gateway != "https://10.0.0.5:8443" {
			t.Fatalf("the file of %s: %+v, %v", row[0], s, err)
		}
		if name, ok := who(t, path, "llm", s.Token); name != row[0] || !ok {
			t.Fatalf("the gateway does not let in the token of the file of %s", row[0])
		}
	}
	if found, _ := filepath.Glob(filepath.Join(people, "*")); len(found) != 2 {
		t.Fatalf("the folder has %v", found)
	}
}

// issue -new: таблица офиса выросла — токены только новым, прежние остаются
// с тем, что у них было; без -new — отказ, и он говорит о -new.
func TestUsersIssueNew(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	const first = "name,access,department\nivanov,llm,Sales\n"
	code, out, errs := usersRun(t, first, "issue", "-file", path, "-csv", "-")
	if code != 0 {
		t.Fatalf("issue: %d %s", code, errs)
	}
	ivanov := strings.Split(strings.Split(out, "\n")[1], ",")[1]
	const grown = "name,access,department\nivanov,\"llm,view\",Law\na.kim,llm,Sales\n"
	before, _ := os.ReadFile(path)
	if code, _, errs = usersRun(t, grown, "issue", "-file", path, "-csv", "-"); code == 0 || !strings.Contains(errs, "ivanov is already on the list") || !strings.Contains(errs, "-new") {
		t.Fatalf("a person of the list in the table: %d %s", code, errs)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("a refused issue changed the file")
	}
	code, out, errs = usersRun(t, grown, "issue", "-new", "-file", path, "-csv", "-")
	if code != 0 || strings.Contains(out, "ivanov") || !strings.Contains(out, "a.kim,estk_") || !strings.Contains(errs, "1 people of - are on the list already") {
		t.Fatalf("issue -new: %d %q %s", code, out, errs)
	}
	if name, ok := who(t, path, "llm", ivanov); name != "ivanov" || !ok {
		t.Fatal("the token of a person who was on the list does not work after issue -new")
	}
	if _, ok := who(t, path, "view", ivanov); ok {
		t.Fatal("issue -new changed the access of a person who was on the list")
	}
	before, _ = os.ReadFile(path)
	if code, out, errs = usersRun(t, grown, "issue", "-new", "-file", path, "-csv", "-"); code != 0 || out != "" || !strings.Contains(errs, "nobody new") {
		t.Fatalf("the same table again: %d %q %s", code, out, errs)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("a table without anybody new changed the file")
	}
}

// serverJSON пишет файл сервера (как установщик на Linux) и подставляет его
// путь команде на время теста.
func serverJSON(t *testing.T, dir, text string) string {
	t.Helper()
	path := filepath.Join(dir, "server.json")
	if text != "" {
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := serverFile
	serverFile = path
	t.Cleanup(func() { serverFile = old })
	return path
}

// ⭐ Файл сервера (п. 113): на машине, которую ставил install-server.sh,
// команде не называют ни список, ни адрес шлюза, ни сертификат УЦ — они из
// /etc/evidencestore/server.json. Названное в команде главнее: другой список,
// другой адрес, -ca "" — без сертификата.
func TestUsersTakeTheServerFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	if err := os.WriteFile(path, []byte(`{"users": []}`+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	ca := usersCA(t, dir)
	raw, _ := json.Marshal(map[string]any{"users_file": path, "gateway": "https://gate.office.example:8443", "ca": ca,
		"names": []string{"gate.office.example"}, "tls": "own"})
	serverJSON(t, dir, string(raw))
	file := filepath.Join(dir, "ivanov.essetup")

	code, out, errs := usersRun(t, "", "add", "-name", "ivanov", "-access", "llm", "-setup", file)
	if code != 0 {
		t.Fatalf("add without -file, -gateway and -ca: %d %s", code, errs)
	}
	s, err := clientsetup.Read(file)
	pem, _ := os.ReadFile(ca)
	if err != nil || s.Gateway != "https://gate.office.example:8443" || s.CA != string(pem) || s.Token != strings.TrimSpace(out) {
		t.Fatalf("the employee's file: %+v, %v", s, err)
	}
	if name, ok := who(t, path, "llm", s.Token); name != "ivanov" || !ok {
		t.Fatalf("the person is not on the server's users file: %q %v", name, ok)
	}
	if code, out, _ := usersRun(t, "", "list"); code != 0 || !strings.Contains(out, "ivanov") {
		t.Fatalf("list without -file: %d %s", code, out)
	}

	// Названное в команде главнее файла сервера.
	code, _, errs = usersRun(t, "", "renew", "-name", "ivanov", "-setup", file, "-gateway", "https://10.0.0.5:9443", "-ca", "")
	s, err = clientsetup.Read(file)
	if code != 0 || err != nil || s.Gateway != "https://10.0.0.5:9443" || s.CA != "" {
		t.Fatalf("renew with -gateway and -ca \"\": %d %s; %+v, %v", code, errs, s, err)
	}
	// Названо одно из двух — второе из файла сервера: свой адрес с
	// сертификатом сервера; адрес сервера без сертификата.
	code, _, errs = usersRun(t, "", "renew", "-name", "ivanov", "-setup", file, "-gateway", "https://10.0.0.5:9443")
	s, err = clientsetup.Read(file)
	if code != 0 || err != nil || s.Gateway != "https://10.0.0.5:9443" || s.CA != string(pem) {
		t.Fatalf("renew with -gateway alone: %d %s; %+v, %v", code, errs, s, err)
	}
	code, _, errs = usersRun(t, "", "renew", "-name", "ivanov", "-setup", file, "-ca", "")
	s, err = clientsetup.Read(file)
	if code != 0 || err != nil || s.Gateway != "https://gate.office.example:8443" || s.CA != "" {
		t.Fatalf("renew with -ca \"\" alone: %d %s; %+v, %v", code, errs, s, err)
	}
	// Свой список в команде остаётся своим и тогда, когда адрес шлюза для
	// файла сотрудника берётся из файла сервера.
	other, hers := filepath.Join(dir, "other.json"), filepath.Join(dir, "petrova.essetup")
	if code, _, errs := usersRun(t, "", "add", "-file", other, "-name", "petrova", "-access", "llm", "-setup", hers); code != 0 {
		t.Fatalf("add -file -setup: %d %s", code, errs)
	}
	if s, err = clientsetup.Read(hers); err != nil || s.Gateway != "https://gate.office.example:8443" || s.CA != string(pem) {
		t.Fatalf("the employee's file of a person on another list: %+v, %v", s, err)
	}
	if code, out, _ := usersRun(t, "", "list", "-file", other); code != 0 || !strings.Contains(out, "petrova") || strings.Contains(out, "ivanov") {
		t.Fatalf("list -file other: %d %s", code, out)
	}
	if code, out, _ := usersRun(t, "", "list"); code != 0 || strings.Contains(out, "petrova") {
		t.Fatalf("the person of another list is on the server's: %d %s", code, out)
	}
	// Файлы на каждого (issue -setup-dir) берут адрес и сертификат оттуда же.
	people := filepath.Join(dir, "people")
	if code, _, errs := usersRun(t, "name,access,department\na.kim,llm,Sales\n", "issue", "-csv", "-", "-setup-dir", people); code != 0 {
		t.Fatalf("issue -setup-dir without -gateway: %d %s", code, errs)
	}
	if s, err = clientsetup.Read(filepath.Join(people, "a.kim.essetup")); err != nil || s.Gateway != "https://gate.office.example:8443" || s.CA != string(pem) {
		t.Fatalf("the file of a person of issue: %+v, %v", s, err)
	}
	// Без -setup адрес и сертификат из файла сервера команде не нужны: их
	// отсутствие в команде — не «-gateway без -setup».
	if code, _, errs := usersRun(t, "", "renew", "-name", "ivanov"); code != 0 {
		t.Fatalf("renew without -setup: %d %s", code, errs)
	}
}

// Новый список, заведённый root, служба под своим пользователем не прочтёт и не
// поднимется: команда говорит, что сделать. О готовом списке и не под root —
// молчит.
func TestUsersNewListOfRoot(t *testing.T) {
	was := geteuid
	defer func() { geteuid = was }()
	const note = "only root may read it"
	path := filepath.Join(t.TempDir(), "users.json")
	geteuid = func() int { return 0 }
	if code, _, errs := usersRun(t, "", "add", "-file", path, "-name", "ivanov", "-access", "llm"); code != 0 || !strings.Contains(errs, note) || !strings.Contains(errs, path) {
		t.Fatalf("a new list of root: %d %s", code, errs)
	}
	if code, _, errs := usersRun(t, "", "add", "-file", path, "-name", "petrova", "-access", "llm"); code != 0 || strings.Contains(errs, note) {
		t.Fatalf("a list that was there: %d %s", code, errs)
	}
	geteuid = func() int { return 1000 }
	if code, _, errs := usersRun(t, "", "add", "-file", path+".2", "-name", "ivanov", "-access", "llm"); code != 0 || strings.Contains(errs, note) {
		t.Fatalf("a new list of a user: %d %s", code, errs)
	}
}

// ⭐ П. 143: серверы баз этой машины попадают в файл человека сами — те, что
// названы в его правах, и только с адресом шлюза этой же машины. Названное в
// -mcp главнее. Новое право говорит, что машина человека сервера ещё не знает.
func TestUsersSetupTakesTheServersOfTheAccess(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	raw, _ := json.Marshal(map[string]any{"users_file": path, "gateway": "https://gate.office.example:8443",
		"names": []string{"gate.office.example", "10.0.0.5"}, "servers": map[string]int{"pg-shop": 8444, "jira": 8445}})
	server := serverJSON(t, dir, string(raw))
	file := filepath.Join(dir, "ivanov.essetup")
	mcp := func(file string) string {
		t.Helper()
		s, err := clientsetup.Read(file)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(s.Mcp, ",")
	}

	code, _, errs := usersRun(t, "", "add", "-name", "ivanov", "-access", "llm,pg-shop", "-setup", file)
	if code != 0 || mcp(file) != "pg-shop:8444" || !strings.Contains(errs, "the servers for their agents (pg-shop:8444)") {
		t.Fatalf("add: %d %s; %s", code, errs, mcp(file))
	}
	// Новое право: токен прежний, а в файле, что уже на машине, сервера нет.
	code, _, errs = usersRun(t, "", "access", "-name", "ivanov", "-access", "llm,pg-shop,jira")
	if code != 0 || !strings.Contains(errs, "a machine set up before does not know jira: esgate users renew -name ivanov -setup ivanov.essetup") {
		t.Fatalf("access: %d %s", code, errs)
	}
	if code, _, errs = usersRun(t, "", "access", "-name", "ivanov", "-access", "llm,jira"); code != 0 || strings.Contains(errs, "note:") {
		t.Fatalf("access without a new server: %d %s", code, errs)
	}
	if code, _, errs = usersRun(t, "", "renew", "-name", "ivanov", "-setup", file); code != 0 || mcp(file) != "jira:8445" {
		t.Fatalf("renew: %d %s; %s", code, errs, mcp(file))
	}
	// Своё: названные серверы, ни одного; эта же машина под другим адресом;
	// чужой шлюз.
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"-mcp", "crm:9000"}, "crm:9000"},
		{[]string{"-mcp", ""}, ""},
		{[]string{"-gateway", "https://10.0.0.5:8443"}, "jira:8445"},
		{[]string{"-gateway", "https://other.office.example:8443"}, ""},
	} {
		args := append([]string{"renew", "-name", "ivanov", "-setup", file}, c.args...)
		if code, _, errs = usersRun(t, "", args...); code != 0 || mcp(file) != c.want || (c.want == "") != !strings.Contains(errs, "servers for their agents") {
			t.Fatalf("%v: %d %s; %q", c.args, code, errs, mcp(file))
		}
	}
	// Список людей: каждому — свои.
	people := filepath.Join(dir, "people")
	if code, _, errs = usersRun(t, "name,access\na.kim,llm;pg-shop;jira\nb.lee,llm\n", "issue", "-csv", "-", "-setup-dir", people); code != 0 {
		t.Fatalf("issue: %d %s", code, errs)
	}
	if a, b := mcp(filepath.Join(people, "a.kim.essetup")), mcp(filepath.Join(people, "b.lee.essetup")); a != "pg-shop:8444,jira:8445" || b != "" {
		t.Fatalf("issue: %q and %q", a, b)
	}
	// Порт, которого не бывает, — отказ до выпуска токена.
	was, _ := os.ReadFile(path)
	if err := os.WriteFile(server, bytes.ReplaceAll(raw, []byte("8445"), []byte("0")), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errs = usersRun(t, "", "renew", "-name", "ivanov", "-setup", file); code != 1 || !strings.Contains(errs, "servers: jira: 0 is not a port") {
		t.Fatalf("a port that is none: %d %s", code, errs)
	}
	if now, _ := os.ReadFile(path); !bytes.Equal(was, now) {
		t.Fatal("a refused command changed the users file")
	}
}

// ⭐ Файл сервера, с которым команду не выполнить: без адреса шлюза (сервер
// ставили без --name) — отказ с подсказкой, до выпуска токена; сертификата УЦ
// по названному им пути нет — отказ называет файл сервера; сам файл не JSON —
// отказ, а не «назовите -file»; файла нет — как прежде.
func TestUsersServerFileErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	file := filepath.Join(dir, "ivanov.essetup")
	server := serverJSON(t, dir, "")
	write := func(v map[string]any) {
		raw, _ := json.Marshal(v)
		if err := os.WriteFile(server, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	if code, _, errs := usersRun(t, "", "add", "-name", "x", "-access", "llm"); code != 2 || !strings.Contains(errs, "-file names the users file") {
		t.Fatalf("no server file: %d %s", code, errs)
	}
	write(map[string]any{"users_file": path})
	code, _, errs := usersRun(t, "", "add", "-name", "ivanov", "-access", "llm", "-setup", file)
	if code != 1 || !strings.Contains(errs, "-gateway: the gateway's address") || !strings.Contains(errs, "install-server.ps1 -Name NAME, records it in "+server) {
		t.Fatalf("a server file without the gateway: %d %s", code, errs)
	}
	write(map[string]any{"users_file": path, "gateway": "https://gate.office.example:8443", "ca": filepath.Join(dir, "gone.crt")})
	code, _, errs = usersRun(t, "", "add", "-name", "ivanov", "-access", "llm", "-setup", file)
	if code != 1 || !strings.Contains(errs, "gone.crt") || !strings.Contains(errs, server+" names this CA; -ca names another") {
		t.Fatalf("a server file with a CA that is not there: %d %s", code, errs)
	}
	// Сертификат назван в команде — файл сервера в отказе ни при чём.
	code, _, errs = usersRun(t, "", "add", "-name", "ivanov", "-access", "llm", "-setup", file, "-ca", filepath.Join(dir, "mine.crt"))
	if code != 1 || !strings.Contains(errs, "mine.crt") || strings.Contains(errs, "names this CA") {
		t.Fatalf("a CA of the command that is not there: %d %s", code, errs)
	}
	if err := os.WriteFile(server, []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := usersRun(t, "", "list"); code != 1 || !strings.Contains(errs, "server.json") {
		t.Fatalf("a server file that is not JSON: %d %s", code, errs)
	}
	// Файл сервера есть, но не читается (здесь — папка на его месте): отказ,
	// а не «файла нет».
	if err := os.Remove(server); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(server, 0o755); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := usersRun(t, "", "list"); code != 1 || !strings.Contains(errs, "server.json") {
		t.Fatalf("a server file that cannot be read: %d %s", code, errs)
	}
	for _, f := range []string{path, file} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Fatalf("a refused command wrote %s", f)
		}
	}
}

// ⭐ П. 124: агент без человека — свой токен и тот, кто за него отвечает;
// ответственного меняют без нового токена, а убранный человек оставляет
// агента за дверью, и команда об этом говорит.
func TestUsersAgentWithAnOwner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	for _, name := range []string{"ivanov", "petrova"} {
		if code, _, errs := usersRun(t, "", "add", "-file", path, "-name", name, "-access", "llm"); code != 0 {
			t.Fatalf("add %s: %s", name, errs)
		}
	}
	code, out, errs := usersRun(t, "", "add", "-file", path, "-name", "nightly", "-access", "llm", "-owner", "ivanov")
	if code != 0 || !strings.Contains(errs, "the token of the agent nightly") || !strings.Contains(errs, "ivanov answers for what is done with it") {
		t.Fatalf("add the agent: %d %s", code, errs)
	}
	token := strings.TrimSpace(out)
	if name, ok := who(t, path, "llm", token); name != "nightly" || !ok {
		t.Fatalf("the gateway does not let the agent in: %q %v", name, ok)
	}
	if code, _, errs := usersRun(t, "", "owner", "-file", path, "-name", "nightly", "-owner", "petrova"); code != 0 || !strings.Contains(errs, "petrova answers for nightly now (it was ivanov)") {
		t.Fatalf("owner: %d %s", code, errs)
	}
	if name, ok := who(t, path, "llm", token); name != "nightly" || !ok {
		t.Fatal("a new owner changed the agent's token")
	}
	if code, _, errs := usersRun(t, "", "revoke", "-file", path, "-name", "petrova"); code != 0 || !strings.Contains(errs, "nobody answers for nightly now") {
		t.Fatalf("revoke the owner: %d %s", code, errs)
	}
	if name, ok := who(t, path, "llm", token); name != "nightly" || ok {
		t.Fatalf("an agent nobody answers for is let in: %q %v", name, ok)
	}
	if _, out, _ := usersRun(t, "", "list", "-file", path); !strings.Contains(out, "petrova (not a person on the list: nobody lets it in)") {
		t.Fatalf("list does not say that nobody answers for the agent:\n%s", out)
	}
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"an owner not on the list": {[]string{"add", "-name", "b2", "-access", "llm", "-owner", "nobody"}, "-owner nobody is not on the list"},
		"an agent for an agent":    {[]string{"add", "-name", "b2", "-access", "llm", "-owner", "nightly"}, "-owner nightly is not a person"},
		"owner of a person":        {[]string{"owner", "-name", "ivanov", "-owner", "ivanov"}, "ivanov is not an agent with an owner"},
		"no such agent":            {[]string{"owner", "-name", "b3", "-owner", "ivanov"}, "b3 is not on the list"},
		"nobody named":             {[]string{"owner", "-name", "nightly"}, "-name (the agent) and -owner"},
	} {
		if code, _, errs := usersRun(t, "", append(c.args, "-file", path)...); code != 1 || !strings.Contains(errs, c.want) {
			t.Errorf("%s: %d %s; want an error saying %q", name, code, errs, c.want)
		}
	}
}

// Права меняют командой: токен прежний, не названное в команде — как было, и
// сказано, что было. Список, который службы не примут, не пишется.
func TestUsersAccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	_, out, _ := usersRun(t, "", "add", "-file", path, "-name", "petrova", "-access", "llm", "-department", "Склад", "-email", "p@office.kz")
	token := strings.TrimSpace(out)
	if code, _, errs := usersRun(t, "", "add", "-file", path, "-name", "nightly", "-access", "llm", "-owner", "petrova"); code != 0 {
		t.Fatal(errs)
	}
	person := func() users.Person {
		t.Helper()
		f, err := users.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		return f.People[f.Find("petrova")]
	}
	was := person()
	for _, x := range []struct {
		args         []string
		access, sees []string
		want         string
	}{
		{[]string{"-access", "llm,approve", "-sees", "Склад;Отдел продаж"}, []string{"llm", "approve"}, []string{"Склад", "Отдел продаж"},
			"petrova may use llm,approve now (it was llm) and sees Склад,Отдел продаж (it was nobody); the token is the same"},
		{[]string{"-access", "approve"}, []string{"approve"}, []string{"Склад", "Отдел продаж"}, "petrova may use approve now (it was llm,approve); the token is the same"},
		{[]string{"-sees", "*"}, []string{"approve"}, []string{"*"}, "sees * (it was Склад,Отдел продаж)"},
		{[]string{"-sees", ""}, []string{"approve"}, nil, "sees nobody (it was *)"},
	} {
		code, out, errs := usersRun(t, "", append([]string{"access", "-file", path, "-name", "petrova"}, x.args...)...)
		if code != 0 || out != "" || !strings.Contains(errs, x.want) {
			t.Fatalf("%q: %d %q %s; want %q", x.args, code, out, errs, x.want)
		}
		got := person()
		if !slices.Equal(got.Access, x.access) || !slices.Equal(got.Sees, x.sees) || got.Token != was.Token || got.Department != was.Department || got.Email != was.Email {
			t.Fatalf("%q: %+v", x.args, got)
		}
	}
	if _, ok := who(t, path, "llm", token); ok {
		t.Error("the gateway lets in a person whose access has lost it")
	}
	if name, ok := who(t, path, "approve", token); name != "petrova" || !ok {
		t.Errorf("the page of approvals does not let the person in with the same token: %q %v", name, ok)
	}
	before, _ := os.ReadFile(path)
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"nothing to change":  {[]string{"-name", "petrova"}, "-name and what to change are required"},
		"nobody named":       {[]string{"-access", "llm"}, "-name and what to change are required"},
		"no service":         {[]string{"-name", "petrova", "-access", ""}, "-access names no service: esgate users revoke"},
		"not on the list":    {[]string{"-name", "sidorov", "-access", "llm"}, "sidorov is not on the list"},
		"a wrong service":    {[]string{"-name", "petrova", "-access", "a/b"}, "the list would be wrong"},
		"an agent with sees": {[]string{"-name", "nightly", "-sees", "*"}, "the list would be wrong"},
	} {
		if code, _, errs := usersRun(t, "", append([]string{"access", "-file", path}, c.args...)...); code != 1 || !strings.Contains(errs, c.want) {
			t.Errorf("%s: %d %s; want an error saying %q", name, code, errs, c.want)
		}
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Error("a refused command changed the list")
	}
}

// ⭐ Почту и отдел человеку, который в списке уже есть, ставит команда, а не правка
// файла руками: токен и права прежние, не названное в команде — как было, пустое —
// снято. Список, который службы не примут, не пишется.
func TestUsersSet(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	add := func(args ...string) string {
		t.Helper()
		code, out, errs := usersRun(t, "", append([]string{"add", "-file", path}, args...)...)
		if code != 0 {
			t.Fatal(errs)
		}
		return strings.TrimSpace(out)
	}
	token := add("-name", "petrova", "-access", "llm,view", "-sees", "Склад")
	add("-name", "ivanov", "-access", "llm", "-email", "ivanov@office.kz")
	add("-name", "nightly", "-access", "llm", "-owner", "petrova")
	add("-name", "webui", "-access", "llm", "-vouches", "X-OpenWebUI-User-Email", "-from", "127.0.0.1")
	person := func() users.Person {
		t.Helper()
		f, err := users.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		return f.People[f.Find("petrova")]
	}
	was := person()
	for _, x := range []struct {
		args              []string
		email, department string
		want              string
	}{
		{[]string{"-email", "p@office.kz"}, "p@office.kz", "", "petrova has email p@office.kz (it was none) now; the token is the same\n"},
		{[]string{"-department", "Отдел продаж"}, "p@office.kz", "Отдел продаж", "petrova has department Отдел продаж (it was none) now; the token is the same\nnote: the rules go by the department"},
		{[]string{"-email", "petrova@office.kz", "-department", "Склад"}, "petrova@office.kz", "Склад",
			"petrova has email petrova@office.kz (it was p@office.kz) and department Склад (it was Отдел продаж) now; the token is the same\n"},
		{[]string{"-department", ""}, "petrova@office.kz", "", "department none (it was Склад)"},
		{[]string{"-email", ""}, "", "", "email none (it was petrova@office.kz)"},
	} {
		code, out, errs := usersRun(t, "", append([]string{"set", "-file", path, "-name", "petrova"}, x.args...)...)
		if code != 0 || out != "" || !strings.Contains(errs, x.want) {
			t.Fatalf("%q: %d %q %s; want %q", x.args, code, out, errs, x.want)
		}
		got := person()
		if got.Email != x.email || got.Department != x.department || got.Token != was.Token || !slices.Equal(got.Access, was.Access) || !slices.Equal(got.Sees, was.Sees) {
			t.Fatalf("%q: %+v", x.args, got)
		}
	}
	if name, ok := who(t, path, "llm", token); name != "petrova" || !ok {
		t.Errorf("the token of the person: %q %v", name, ok)
	}
	before, _ := os.ReadFile(path)
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"nothing to change":     {[]string{"-name", "petrova"}, "-name and what to change are required"},
		"nobody named":          {[]string{"-email", "x@office.kz"}, "-name and what to change are required"},
		"not on the list":       {[]string{"-name", "sidorov", "-email", "x@office.kz"}, "sidorov is not on the list"},
		"somebody else's email": {[]string{"-name", "petrova", "-email", "IVANOV@office.kz"}, "the list would be wrong"},
		"not an email":          {[]string{"-name", "petrova", "-email", "petrova"}, "the list would be wrong"},
		"an email of an agent":  {[]string{"-name", "nightly", "-email", "n@office.kz"}, "the list would be wrong"},
		"a service":             {[]string{"-name", "webui", "-department", "Склад"}, "the list would be wrong"},
	} {
		if code, _, errs := usersRun(t, "", append([]string{"set", "-file", path}, c.args...)...); code != 1 || !strings.Contains(errs, c.want) {
			t.Errorf("%s: %d %s; want an error saying %q", name, code, errs, c.want)
		}
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Error("a refused command changed the list")
	}
}

// Таблицей — тоже: столбец «Ответственный»; тот, кто отвечает, может стоять
// ниже своего агента, а ответственного не из списка таблица не проносит.
func TestUsersIssueWithOwner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	if code, _, errs := usersRun(t, "Логин;Доступ;Ответственный\nnightly;llm;ivanov\nivanov;llm;\n", "issue", "-file", path, "-csv", "-"); code != 0 {
		t.Fatalf("issue: %d %s", code, errs)
	}
	if f, _ := users.Open(path); f.People[f.Find("nightly")].Owner != "ivanov" || f.People[f.Find("ivanov")].Owner != "" {
		t.Fatalf("issued: %+v", f.People)
	}
	if code, _, errs := usersRun(t, "name,access,owner\nb2,llm,sidorov\n", "issue", "-file", path, "-csv", "-"); code != 1 || !strings.Contains(errs, "line 2: -owner sidorov is not on the list") {
		t.Fatalf("an owner not on the list: %d %s", code, errs)
	}
}

// ⭐ Публичная почта — не домен компании (P-1164): службу с таким domain не завести, и
// установщик чата узнаёт это заранее, до первой записи. Домен компании проходит.
func TestUsersPublicMailIsNoDomain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	service := func(domain string) (int, string) {
		code, _, errs := usersRun(t, "", "add", "-file", path, "-name", "webui", "-access", "llm", "-vouches", "X-OpenWebUI-User-Email", "-from", "127.0.0.1", "-domain", domain)
		return code, errs
	}
	if code, errs := service("gmail.com"); code != 1 || !strings.Contains(errs, "-domain gmail.com: a public mail service: anybody can open a mailbox there") || !strings.Contains(errs, "-email ivanov@gmail.com") {
		t.Errorf("a public mail service: exit %d, %s", code, errs)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("the list is written: %v", err)
	}
	if code, errs := service("office.example"); code != 0 {
		t.Errorf("the company's domain: exit %d, %s", code, errs)
	}
	for _, x := range []struct {
		domain, says string
		code         int
	}{
		{"office.example", "office.example: none of the public mail services esgate knows\n", 0},
		{"Yandex.kz", "Yandex.kz: a public mail service: anybody can open a mailbox there, so it says nothing about who works in the company\n", 3},
		{"a b", "", 1},
		{"", "", 1},
	} {
		if code, out, errs := usersRun(t, "", "domain", "-domain", x.domain); code != x.code || out != x.says || (errs != "") != (code == 1) {
			t.Errorf("%q: exit %d, %q, %q; want %d, %q", x.domain, code, out, errs, x.code, x.says)
		}
	}
	if code, _, _ := usersRun(t, "", "domain", "office.example"); code != 2 {
		t.Errorf("a domain without -domain: exit %d", code)
	}
}

// ⭐ Снятый со списка сотрудник остаётся у чата, который называет людей по домену
// (P-1165): revoke говорит об этом и о том, что сделать в чате. Кого чат и так не назовёт,
// о тех ни слова.
func TestUsersRevokeOfAPersonTheChatStillNames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	for _, a := range [][]string{
		{"-name", "ivanov", "-email", "Ivanov@Office.example"},
		{"-name", "petrov"},
		{"-name", "guest", "-email", "guest@gmail.com"},
		{"-name", "webui", "-vouches", "X-OpenWebUI-User-Email", "-from", "127.0.0.1", "-domain", "office.example"},
		{"-name", "listed-only", "-vouches", "X-OpenWebUI-User-Email", "-from", "127.0.0.1"},
		{"-name", "petrov-agent", "-owner", "petrov"},
	} {
		if code, _, errs := usersRun(t, "", append([]string{"add", "-file", path, "-access", "llm"}, a...)...); code != 0 {
			t.Fatalf("%q: %s", a, errs)
		}
	}
	for _, x := range []struct {
		name string
		note bool
	}{{"ivanov", true}, {"petrov-agent", false}, {"petrov", true}, {"guest", false}, {"listed-only", false}} {
		_, _, errs := usersRun(t, "", "revoke", "-file", path, "-name", x.name)
		if want := "note: webui names people by any email of office.example, on the list or not: if " + x.name + " has an account there, they still ask the models from it."; strings.Contains(errs, want) != x.note ||
			strings.Count(errs, "note:") != map[bool]int{true: 1}[x.note] || !strings.Contains(errs, x.name+" is off the list") {
			t.Errorf("%s: %s", x.name, errs)
		}
	}
	// Чат снят сам — называть людей некому.
	usersRun(t, "", "add", "-file", path, "-access", "llm", "-name", "kim", "-email", "kim@office.example")
	usersRun(t, "", "revoke", "-file", path, "-name", "webui")
	if _, _, errs := usersRun(t, "", "revoke", "-file", path, "-name", "kim"); strings.Contains(errs, "note:") || !strings.Contains(errs, "kim is off the list") {
		t.Errorf("without the chat: %s", errs)
	}
}
