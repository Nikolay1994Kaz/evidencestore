package users

import (
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// webuiQuote кодирует, как Open WebUI 0.14.0 значение заголовка подключения:
// quote(value, safe=string.punctuation + ' \t') — как есть остаются знаки
// ASCII от пробела до «~» и табуляция, остальные байты — %XX.
func webuiQuote(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if c := s[i]; c == '\t' || c >= ' ' && c < 0x7f {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// ⭐ Группы службы (п. 107): названия раскодированы, порядок и номера — как
// прислала служба; запятая в названии видна по числу номеров; «%», который не
// кодирует байт не из ASCII, — «%» в самом названии; ни то, ни другое не
// принимается целиком, а не по частям.
func TestNamedGroups(t *testing.T) {
	// Векторы — от quote самого Python (стенд, P-787), не от webuiQuote.
	if got := webuiQuote("Склад,Сотрудники"); got != "%D0%A1%D0%BA%D0%BB%D0%B0%D0%B4,%D0%A1%D0%BE%D1%82%D1%80%D1%83%D0%B4%D0%BD%D0%B8%D0%BA%D0%B8" {
		t.Fatalf("webuiQuote: %s", got)
	}
	for _, c := range []struct {
		names, ids string
		groups     []string
		err        string
	}{
		{"", "", nil, ""},
		{"Staff", "a1", []string{"Staff"}, ""},
		{webuiQuote("Сотрудники"), "6f1c-1", []string{"Сотрудники"}, ""},
		{webuiQuote("Склад,Сотрудники"), "id_1,id-2", []string{"Склад", "Сотрудники"}, ""},
		{strings.ToLower(webuiQuote("Склад")), "x", []string{"Склад"}, ""}, // %d0 — тоже
		{webuiQuote("Продажи опт"), "x", []string{"Продажи опт"}, ""},      // пробел — как есть
		{webuiQuote("R&D (опыт)"), "x", []string{"R&D (опыт)"}, ""},
		// tkp на стенде: «Продажи, опт» пришло двумя названиями.
		{webuiQuote("Сотрудники,R&D,Продажи, опт"), "1,2,3", nil, "4 names of groups for 3 numbers: the name of a group has a comma in it"},
		{"Склад", "", nil, "1 names of groups for 0 numbers"},
		{"", "x", nil, "0 names of groups for 1 numbers"},
		{webuiQuote("R%26D"), "x", nil, `a "%" that is not the encoding of a letter`},
		{"100%", "x", nil, `a "%" that is not`},
		{"%", "x", nil, `a "%" that is not`},
		{"%D", "x", nil, `a "%" that is not`},
		{"%zz", "x", nil, `a "%" that is not`},
		{"%7F", "x", nil, `a "%" that is not`},
		{webuiQuote("Склад\n"), "x", nil, `a "%" that is not`}, // %0A
		{"%D0", "x", nil, "not UTF-8 once decoded"},
		{"\xd0", "x", nil, "not UTF-8 once decoded"},
		{"a,,b", "1,2,3", nil, "an empty name of a group"},
		{"a,b", "1,", nil, "the number of a group \"\""},
		{"a", "x y", nil, `the number of a group "x y"`},
		{"a\tb", "x", nil, "control character"},
		{"%C2%85", "x", nil, "control character"}, // U+0085
		{strings.Repeat("g,", MaxGroups) + "g", strings.Repeat("1,", MaxGroups) + "1", nil, fmt.Sprintf("%d groups, more than %d", MaxGroups+1, MaxGroups)},
		{strings.Repeat("я", maxGroupsHeader), "x", nil, "longer than 4096 bytes"},
		{"a", strings.Repeat("1", maxGroupsHeader+1), nil, "longer than 4096 bytes"},
	} {
		groups, ids, err := NamedGroups(c.names, c.ids)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) || groups != nil || ids != nil {
				t.Errorf("%q / %q: %v %v %v; want error %q", c.names, c.ids, groups, ids, err, c.err)
			}
			continue
		}
		var wantIDs []string
		if c.ids != "" {
			wantIDs = strings.Split(c.ids, ",")
		}
		if err != nil || !reflect.DeepEqual(groups, c.groups) || !reflect.DeepEqual(ids, wantIDs) {
			t.Errorf("%q / %q: %q %q %v; want %q", c.names, c.ids, groups, ids, err, c.groups)
		}
	}
	// Ровно MaxGroups — принимается.
	if g, _, err := NamedGroups(strings.Repeat("g,", MaxGroups-1)+"g", strings.Repeat("1,", MaxGroups-1)+"1"); err != nil || len(g) != MaxGroups {
		t.Errorf("%d groups: %d, %v", MaxGroups, len(g), err)
	}
}

// Название группы службы в файле правил: то, что может прийти целым.
func TestValidGroupName(t *testing.T) {
	for _, ok := range []string{"Сотрудники", "Продажи опт", "R&D", "a", strings.Repeat("я", 128)} {
		if !ValidGroupName(ok) {
			t.Errorf("%q is not taken", ok)
		}
	}
	for _, bad := range []string{"", " Склад", "Склад ", "Продажи, опт", "R%26D", "100%", "a\tb", "a\nb", "\u0085", strings.Repeat("я", 129), "\xd0"} {
		if ValidGroupName(bad) {
			t.Errorf("%q is taken", bad)
		}
	}
}

// ⭐ Служба с domain называет и людей не из списка (п. 107): имя — почта до @
// строчными, без отдела, пускает служба. Почта не того домена, имя не по
// правилам списка, имя, которое в списке уже есть (у человека с другой
// почтой, без почты, у службы), — отказ, каждый со своим видом и словами.
// Человек из списка остаётся собой: и без доступа он не становится
// человеком без записи. Без domain — только список, как раньше.
func TestVouchedNamesPeopleOfTheDomain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	write(t, path, list(
		`{"name": "webui", "token_sha256": "`+sum("tok-w")+`", "access": ["llm"], "vouches": "X-OpenWebUI-User-Email", "from": ["127.0.0.1"], "domain": "Office.KZ"}`,
		service("strict", "tok-s", "X-OpenWebUI-User-Email", "llm"),
		`{"name": "tkp", "token_sha256": "`+sum("tok-t")+`", "access": ["llm"], "email": "tkp@example.com", "department": "Продажи"}`,
		`{"name": "gone", "token_sha256": "`+sum("tok-g")+`", "access": ["view"], "email": "gone@office.kz"}`,
		entry("Nikolay", "tok-n", "llm"),
	))
	l, err := Load(path, Options{Service: "llm"})
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := l.Person("tok-w"); s.Domain != "office.kz" {
		t.Errorf("domain %q: kept in lowercase", s.Domain)
	}
	for _, named := range []string{"petrova@office.kz", "Petrova@Office.KZ", " petrova@OFFICE.kz "} {
		p, via, err := l.Vouched("tok-w", named, here)
		if err != nil || p.Name != "petrova" || !p.Unlisted || p.Email != strings.TrimSpace(named) || via != "webui" || !p.Allowed || p.Department != "" {
			t.Errorf("Vouched(webui, %q) = %+v, %q, %v", named, p, via, err)
		}
	}
	if p, _, err := l.Vouched("tok-w", "tkp@example.com", here); err != nil || p.Name != "tkp" || p.Unlisted || p.Department != "Продажи" {
		t.Errorf("a person on the list: %+v, %v", p, err)
	}
	for _, c := range []struct {
		token, named string
		kind         error
		says         string
	}{
		{"tok-w", "guest@other.org", ErrForeignDomain, "webui named guest@other.org: nobody on the users list has this email, and of people not on the list webui may name only those with an email of office.kz"},
		{"tok-w", "guest@sub.office.kz", ErrForeignDomain, "only those with an email of office.kz"},
		{"tok-w", "a+b@office.kz", ErrBadName, "webui named a+b@office.kz, who is not on the users list, and the part of the email before @ is not a name the list takes"},
		{"tok-w", "tkp@office.kz", ErrNameTaken, "webui named tkp@office.kz, who is not on the users list, and the list has tkp with another email or none"},
		{"tok-w", "nikolay@office.kz", ErrNameTaken, "the list has Nikolay with another email or none"},
		{"tok-w", "webui@office.kz", ErrNameTaken, "the list has webui with another email"},
		{"tok-w", "gone@office.kz", ErrNoAccess, "gone may not use llm"},
		{"tok-s", "petrova@office.kz", ErrNotListed, "strict named petrova@office.kz, and nobody on the users list has this email"},
	} {
		p, via, err := l.Vouched(c.token, c.named, here)
		var ve *VouchError
		if !errors.Is(err, c.kind) || !errors.As(err, &ve) || !strings.Contains(err.Error(), c.says) || p.Name != "" || via != "" {
			t.Errorf("Vouched(%s, %q) = %+v %q %v; want %v saying %q", c.token, c.named, p, via, err, c.kind, c.says)
			continue
		}
		if ve.Person != "" && c.kind == ErrNameTaken {
			t.Errorf("%s: the person refused is not %s: %+v", c.named, ve.Person, ve)
		}
	}
	// Unlisted (esgate policy can) решает так же.
	people := l.People()
	svc := people[0]
	if p, err := Unlisted(people, svc, "Petrova@office.kz", "llm"); err != nil || p.Name != "petrova" || !p.Unlisted {
		t.Errorf("Unlisted: %+v %v", p, err)
	}
	for named, kind := range map[string]error{"tkp@office.kz": ErrNameTaken, "x@other.org": ErrForeignDomain, "petrova": ErrNotNamed} {
		if _, err := Unlisted(people, svc, named, "llm"); !errors.Is(err, kind) {
			t.Errorf("Unlisted(%q): %v; want %v", named, err, kind)
		}
	}
	if _, err := Unlisted(people, people[1], "petrova@office.kz", "llm"); !errors.Is(err, ErrNotListed) {
		t.Errorf("Unlisted by a service without a domain: %v", err)
	}
	if _, err := Unlisted(people, people[2], "petrova@office.kz", "llm"); !errors.Is(err, ErrNotVouching) {
		t.Errorf("Unlisted by a person: %v", err)
	}
}

// domain, groups и group_ids — только у службы; заголовки групп — парой,
// по правилам vouches и разные; домен — как после @.
func TestDomainAndGroupsOnTheList(t *testing.T) {
	svc := func(extra string) string {
		return `{"name": "webui", "token_sha256": "` + sum("tok-w") + `", "access": ["llm"], "vouches": "X-OpenWebUI-User-Email", "from": ["127.0.0.1"], ` + extra + `}`
	}
	for _, c := range []struct{ name, body, want string }{
		{"a person with a domain", list(`{"name": "kim", "token_sha256": "` + sum("k") + `", "access": ["llm"], "domain": "office.kz"}`), "kim): domain, groups and group_ids are for a service that vouches"},
		{"a person with groups", list(`{"name": "kim", "token_sha256": "` + sum("k") + `", "access": ["llm"], "groups": "X-G", "group_ids": "X-I"}`), "domain, groups and group_ids are for a service"},
		{"two dots", list(svc(`"domain": "office..kz"`)), `domain "office..kz": the domain of the company's email`},
		{"an @", list(svc(`"domain": "@office.kz"`)), `domain "@office.kz"`},
		{"Cyrillic", list(svc(`"domain": "офис.kz"`)), `domain "офис.kz"`},
		{"too long", list(svc(`"domain": "` + strings.Repeat("o.", 127) + `kz"`)), `domain "o.o.`},
		{"groups alone", list(svc(`"groups": "X-OpenWebUI-User-Groups"`)), "groups and group_ids go together"},
		{"ids alone", list(svc(`"group_ids": "X-OpenWebUI-User-Group-Ids"`)), "groups and group_ids go together"},
		{"a space", list(svc(`"groups": "X Groups", "group_ids": "X-I"`)), `groups "X Groups": the name of a header`},
		{"Cookie", list(svc(`"groups": "X-G", "group_ids": "Cookie"`)), `group_ids "Cookie": HTTP, a proxy`},
		{"the same header", list(svc(`"groups": "X-G", "group_ids": "x-g"`)), "vouches, groups and group_ids are three different headers"},
		{"the vouches header", list(svc(`"groups": "X-OpenWebUI-User-Email", "group_ids": "X-I"`)), "three different headers"},
	} {
		path := filepath.Join(t.TempDir(), "users.json")
		write(t, path, c.body)
		_, err := Load(path, Options{Service: "llm"})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: Load error %v; want it to say %q", c.name, err, c.want)
		}
	}
	path := filepath.Join(t.TempDir(), "users.json")
	write(t, path, list(svc(`"domain": "office.kz", "groups": "X-OpenWebUI-User-Groups", "group_ids": "X-OpenWebUI-User-Group-Ids"`)))
	l, err := Load(path, Options{Service: "llm"})
	if err != nil {
		t.Fatal(err)
	}
	if s := l.People()[0]; s.Domain != "office.kz" || s.Groups != "X-OpenWebUI-User-Groups" || s.GroupIDs != "X-OpenWebUI-User-Group-Ids" {
		t.Errorf("People: %+v", s)
	}
	for _, ok := range []string{"office.kz", "localhost", "sub.office-1.example.com"} {
		if !ValidDomain(ok) {
			t.Errorf("%q is not a domain", ok)
		}
	}
}
