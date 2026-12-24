package policy

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// dbExample — правила двух баз рядом с правилами шлюза: у каждой службы
// свои слова, номер правила — место в файле среди правил всех служб.
const dbExample = `{
  "groups": [
    {"name": "devs", "departments": ["Разработка"]},
    {"name": "boss", "people": ["director"]},
    {"name": "acct", "departments": ["Бухгалтерия"]}
  ],
  "rules": [
    {"service": "llm", "who": "*", "route": "/local"},
    {"service": "pg-shop", "who": "boss", "access": "write", "row_limit": 100, "window_rows": 1000, "window": "1h", "undo": true},
    {"service": "pg-shop", "who": "devs", "access": "write", "row_limit": 5, "window_rows": 20, "window": "30m", "actions_per_minute": 3, "max_rows": 50},
    {"service": "1c-buh", "who": "acct", "access": "write", "row_limit": 20, "window_rows": 200, "window": "1h"},
    {"service": "pg-shop", "who": "*", "access": "read"},
    {"service": "1c-buh", "who": "*", "access": "read", "max_rows": 30}
  ]
}`

// ⭐ Решает первое подошедшее правило своей службы (п. 118): права и
// пределы числами, со значениями по умолчанию; не подошло ни одно — нельзя
// ничего. Чужие правила (шлюза, другой базы) не решают.
func TestGrant(t *testing.T) {
	pg, err := Parse([]byte(dbExample), "pg-shop", DB)
	if err != nil {
		t.Fatal(err)
	}
	buh, err := Parse([]byte(dbExample), "1c-buh", DB)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		r    *Rules
		p    Person
		want Grant
	}{
		{pg, Person{Name: "director"}, Grant{Rule: 2, Write: true, Undo: true, MaxRows: 200, RowLimit: 100, WindowRows: 1000, Window: time.Hour, ActionsPerMinute: 10}},
		{pg, Person{Name: "director", Department: "Разработка"}, Grant{Rule: 2, Write: true, Undo: true, MaxRows: 200, RowLimit: 100, WindowRows: 1000, Window: time.Hour, ActionsPerMinute: 10}},
		{pg, Person{Name: "dev", Department: "Разработка"}, Grant{Rule: 3, Write: true, MaxRows: 50, RowLimit: 5, WindowRows: 20, Window: 30 * time.Minute, ActionsPerMinute: 3}},
		{pg, Person{Name: "ivanov", Department: "Продажи"}, Grant{Rule: 5, MaxRows: 200}},
		{pg, Person{Name: "agent-bot"}, Grant{Rule: 5, MaxRows: 200}},
		{buh, Person{Name: "acc", Department: "Бухгалтерия"}, Grant{Rule: 4, Write: true, MaxRows: 200, RowLimit: 20, WindowRows: 200, Window: time.Hour, ActionsPerMinute: 10}},
		{buh, Person{Name: "dev", Department: "Разработка"}, Grant{Rule: 6, MaxRows: 30}},
		{buh, Person{Name: "director"}, Grant{Rule: 6, MaxRows: 30}}, // правило pg-shop здесь не решает
	} {
		if got := c.r.Grant(c.p); got != c.want {
			t.Errorf("%s %+v: %+v; want %+v", c.r.Service(), c.p, got, c.want)
		}
	}
	if pg.Kind() != DB || len(pg.Own()) != 3 || pg.Own()[1].N != 3 || pg.Others() != 3 {
		t.Errorf("kind %s, own %+v, others %d", pg.Kind(), pg.Own(), pg.Others())
	}
	if got := strings.Join(pg.OtherServices(), ","); got != "llm,1c-buh" {
		t.Errorf("other services %q", got)
	}
	// Слова правила — как в файле (для журнала и esgate policy show).
	if x := pg.Own()[1].Rule; x.Access != "write" || x.RowLimit != 5 || x.Window != "30m" || x.ActionsPerMinute != 3 || x.MaxRows != 50 || x.Undo {
		t.Errorf("rule as in the file: %+v", x)
	}
	// Без правила для всех — человеку не из групп нельзя ничего.
	strict, err := Parse([]byte(`{"groups": [{"name": "devs", "people": ["dev"]}], "rules": [
	  {"service": "pg-shop", "who": "devs", "access": "read"}]}`), "pg-shop", DB)
	if err != nil {
		t.Fatal(err)
	}
	if got := strict.Grant(Person{Name: "other"}); got != (Grant{}) {
		t.Errorf("no rule: %+v", got)
	}
	// Вид службы — свой у каждого вопроса: шлюз базы не решает, база — шлюза.
	if d := pg.Decide(Person{Name: "x"}, "/local"); d != (Decision{}) {
		t.Errorf("Decide on DB rules: %+v", d)
	}
	llm, err := Parse([]byte(dbExample), "llm", LLM)
	if err != nil {
		t.Fatal(err)
	}
	if g := llm.Grant(Person{Name: "director"}); g != (Grant{}) {
		t.Errorf("Grant on LLM rules: %+v", g)
	}
	if d := llm.Decide(Person{Name: "x"}, "/local"); d.Rule != 1 {
		t.Errorf("Decide: %+v", d)
	}
}

// ⭐ approve_over (п. 127): больше стольких строк — с одобрением человека; 0 —
// каждое изменение; слова нет — одобрений нет. Человеку правило говорит об
// этом словами, журналу — как в файле.
func TestGrantApprove(t *testing.T) {
	const file = `{"groups": [{"name": "devs", "people": ["dev"]}, {"name": "bots", "people": ["bot"]}], "rules": [
	  {"service": "pg-shop", "who": "devs", "access": "write", "row_limit": 500, "approve_over": 50, "window_rows": 1000, "window": "1h"},
	  {"service": "pg-shop", "who": "bots", "access": "write", "row_limit": 500, "approve_over": 0, "window_rows": 1000, "window": "1h"},
	  {"service": "pg-shop", "who": "*", "access": "write", "row_limit": 5, "window_rows": 1000, "window": "1h"}]}`
	r, err := Parse([]byte(file), "pg-shop", DB)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		who   string
		ask   bool
		over  int
		words string
	}{
		{"dev", true, 50, "write: 500 rows an action and more than 50 with a person's approval, 1000 rows in 1h, 10 actions a minute, reads of up to 200 rows"},
		{"bot", true, 0, "write: 500 rows an action and each with a person's approval, 1000 rows in 1h"},
		{"other", false, 0, "write: 5 rows an action, 1000 rows in 1h"},
	} {
		g := r.Grant(Person{Name: c.who})
		if g.Approve != c.ask || g.ApproveOver != c.over || !strings.HasPrefix(GrantText(g), c.words) {
			t.Errorf("%s: %+v, %q", c.who, g, GrantText(g))
		}
	}
	own := ownRules(r)
	if own[0]["approve_over"] != 50.0 || own[1]["approve_over"] != 0.0 || own[2]["approve_over"] != nil {
		t.Errorf("the rules of the log: %v", own)
	}
}

// Ошибки правил базы: что не так и где. Запись без предела одного действия
// и окна — ошибка файла; у чтения слов записи нет; слова шлюза у базы и
// слова базы у шлюза — лишние.
func TestParseDBErrors(t *testing.T) {
	rule := func(s string) string { return `{"rules": [` + s + `]}` }
	w := `"service": "pg-shop", "who": "*", "access": "write"`
	for _, c := range []struct{ file, err string }{
		{rule(`{"service": "pg-shop", "who": "*"}`), `rule 1: no "access": "read" (to read only) or "write"`},
		{rule(`{"service": "pg-shop", "who": "*", "access": "admin"}`), `rule 1: access "admin"`},
		{rule(`{"service": "pg-shop", "who": "*", "access": "Read"}`), `access "Read"`},
		{rule(`{"service": "pg-shop", "who": "*", "access": "read", "row_limit": 5}`), `row_limit: for "access": "write" only`},
		{rule(`{"service": "pg-shop", "who": "*", "access": "read", "window_rows": 9, "undo": false}`), `window_rows, undo: for "access": "write" only`},
		{rule(`{"service": "pg-shop", "who": "*", "access": "read", "window": "1h"}`), `window: for "access": "write", or with window_read_rows`},
		{rule(`{"service": "pg-shop", "who": "*", "access": "read", "actions_per_minute": 5}`), `actions_per_minute: for "access": "write" only`},
		{rule(`{"service": "pg-shop", "who": "*", "access": "read", "max_rows": 0}`), `max_rows 0: the rows one read gives, from 1 to 100000`},
		{rule(`{"service": "pg-shop", "who": "*", "access": "read", "max_rows": 100001}`), `max_rows 100001`},
		{rule(`{"service": "pg-shop", "who": "*", "access": "read", "max_rows": 1.5}`), `cannot unmarshal number 1.5`},
		{rule(`{` + w + `}`), `"access": "write" needs row_limit`},
		{rule(`{` + w + `}`), `"access": "write" needs window_rows and window`},
		{rule(`{` + w + `, "row_limit": 5, "window_rows": 20}`), `needs window_rows and window`},
		{rule(`{` + w + `, "row_limit": 5, "window": "1h"}`), `needs window_rows and window`},
		{rule(`{` + w + `, "row_limit": 0, "window_rows": 20, "window": "1h"}`), `row_limit 0: the rows one action may change, from 1 to 1000000`},
		{rule(`{` + w + `, "row_limit": -1, "window_rows": 20, "window": "1h"}`), `row_limit -1`},
		{rule(`{` + w + `, "row_limit": 1000001, "window_rows": 2000000, "window": "1h"}`), `row_limit 1000001`},
		{rule(`{` + w + `, "row_limit": 5, "window_rows": 0, "window": "1h"}`), `window_rows 0: the rows all actions may change in the window`},
		{rule(`{` + w + `, "row_limit": 5, "window_rows": 100000001, "window": "1h"}`), `window_rows 100000001`},
		{rule(`{` + w + `, "row_limit": 50, "window_rows": 20, "window": "1h"}`), `window_rows 20 is less than row_limit 50`},
		{rule(`{` + w + `, "row_limit": 5, "window_rows": 20, "window": "59s"}`), `window "59s": from 1m to 24h`},
		{rule(`{` + w + `, "row_limit": 5, "window_rows": 20, "window": "25h"}`), `window "25h"`},
		{rule(`{` + w + `, "row_limit": 5, "window_rows": 20, "window": "1d"}`), `window "1d"`},
		{rule(`{` + w + `, "row_limit": 5, "window_rows": 20, "window": 3600}`), `cannot unmarshal number`},
		{rule(`{` + w + `, "row_limit": 5, "window_rows": 20, "window": "1h", "actions_per_minute": 0}`), `actions_per_minute 0: from 1 to 1000`},
		{rule(`{` + w + `, "row_limit": 5, "window_rows": 20, "window": "1h", "actions_per_minute": 1001}`), `actions_per_minute 1001`},
		{rule(`{` + w + `, "row_limit": 5, "window_rows": 20, "window": "1h", "undo": "yes"}`), `cannot unmarshal string`},
		{rule(`{` + w + `, "row_limit": 5, "window_rows": 20, "window": "1h", "approve_over": -1}`), `approve_over -1: how many rows an action may change without a person's approval, 0 for none`},
		{rule(`{` + w + `, "row_limit": 5, "window_rows": 20, "window": "1h", "approve_over": 5}`), `approve_over 5 is not less than row_limit 5`},
		{rule(`{` + w + `, "row_limit": 5, "window_rows": 20, "window": "1h", "approve_over": true}`), `cannot unmarshal bool`},
		{rule(`{"service": "pg-shop", "who": "*", "access": "read", "approve_over": 0}`), `approve_over: for "access": "write" only`},
		{rule(`{` + w + `, "row_limit": 5, "window_rows": 20, "window": "1h", "route": "/local"}`), `unknown field "route"`},
		{rule(`{"service": "pg-shop", "who": "*", "access": "read", "tables": ["orders"]}`), `unknown field "tables"`},
		{rule(`{"service": "pg-shop", "who": "*", "access": "read"}, {"service": "pg-shop", "who": "*", "access": "write", "row_limit": 5}`), `rule 2: "access": "write" needs window_rows`},
	} {
		_, err := Parse([]byte(c.file), "pg-shop", DB)
		if err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s\n  err %v\n  want %q", c.file, err, c.err)
		}
	}
	// Ошибки одного правила — одной строкой, все сразу.
	_, err := Parse([]byte(rule(`{`+w+`, "row_limit": 0, "window_rows": 0, "window": "2d", "actions_per_minute": 0}`)), "pg-shop", DB)
	if err == nil || strings.Count(err.Error(), "\n") != 0 {
		t.Fatalf("one line: %v", err)
	}
	for _, want := range []string{"rule 1: ", "row_limit 0", "window_rows 0", `window "2d"`, "actions_per_minute 0"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%v\n  no %q", err, want)
		}
	}
	// Слова базы у правила шлюза — лишние.
	if _, err := Parse([]byte(rule(`{"service": "llm", "who": "*", "route": "/local", "access": "read"}`)), "llm", LLM); err == nil || !strings.Contains(err.Error(), `unknown field "access"`) {
		t.Errorf("a word of a database in a rule of the gateway: %v", err)
	}
	// Слова базы у чужого правила шлюз не читает: это дело базы.
	if _, err := Parse([]byte(rule(`{"service": "llm", "who": "*", "route": "/local"}, {"service": "pg-shop", "who": "*", "access": "write"}`)), "llm", LLM); err != nil {
		t.Errorf("the gateway reads the words of a database: %v", err)
	}
	if _, err := Parse([]byte(rule(`{"service": "pg-shop", "who": "*", "access": "read"}`)), "pg-shop", "web"); err == nil || !strings.Contains(err.Error(), `kind of the service "web"`) {
		t.Errorf("an unknown kind: %v", err)
	}
	// Правил базы нет — файл годен, и никому ничего (P-852): так базу и
	// закрывают, убрав её правила.
	none, err := Parse([]byte(rule(`{"service": "llm", "who": "*", "route": "/local"}`)), "pg-shop", DB)
	if err != nil || len(none.Own()) != 0 || none.Grant(Person{Name: "nikolay"}).Rule != 0 || none.Grant(Person{Name: "nikolay"}).Write {
		t.Errorf("no rules of the database: %v", err)
	}
	if empty, err := Parse([]byte(`{"rules": []}`), "pg-shop", DB); err != nil || empty.Grant(Person{Name: "nikolay"}).Rule != 0 {
		t.Errorf("an empty file for a database: %v", err)
	}
}

// ⭐ Убрать все правила базы — закрыть её (P-852): версия без них действует
// со следующего прочтения, прежняя с правом записи не остаётся.
func TestFileDBWithoutItsRulesCloses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	write := func(s string) {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"groups": [{"name": "bots", "people": ["nightly"]}], "rules": [{"service": "llm", "who": "*", "route": "/local"}, {"service": "pg-shop", "who": "bots", "access": "write", "row_limit": 100, "window_rows": 1000, "window": "1h", "actions_per_minute": 10}]}`)
	now := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	f, err := Load(path, Options{Service: "pg-shop", Kind: DB, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if g := f.Rules().Grant(Person{Name: "nightly"}); !g.Write {
		t.Fatalf("before: %+v", g)
	}
	write(`{"groups": [{"name": "bots", "people": ["nightly"]}], "rules": [{"service": "llm", "who": "*", "route": "/local"}]}`)
	now = now.Add(Every + time.Second)
	if g := f.Rules().Grant(Person{Name: "nightly"}); g.Rule != 0 || g.Write {
		t.Errorf("the rules of pg-shop are gone, and nightly still has %+v", g)
	}
	// И сервер с таким файлом запускается: правило можно дописать без
	// перезапуска.
	if _, err := Load(path, Options{Service: "pg-shop", Kind: DB}); err != nil {
		t.Errorf("a database server does not start without rules of its own: %v", err)
	}
}

// Файл правил базы: при загрузке и замене журнал называет правила своей
// службы со словами базы.
func TestFileDB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	if err := os.WriteFile(path, []byte(dbExample), 0o600); err != nil {
		t.Fatal(err)
	}
	log := &logBuf{}
	f, err := Load(path, Options{Service: "pg-shop", Kind: DB, Log: slog.New(slog.NewTextHandler(log, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if g := f.Rules().Grant(Person{Name: "dev", Department: "Разработка"}); g.Rule != 3 || g.RowLimit != 5 {
		t.Errorf("grant %+v", g)
	}
	for _, want := range []string{`service=pg-shop`, ` rules=3 `, `other_services_rules=3`,
		`{\"access\":\"write\",\"actions_per_minute\":3,\"max_rows\":50,\"n\":3,\"row_limit\":5,\"who\":\"devs\",\"window\":\"30m\",\"window_rows\":20}`} {
		if log.count(want) != 1 {
			t.Errorf("no %s in the log:\n%s", want, log.buf.String())
		}
	}
}

// Правила словами (esgate policy show, esmcp -check): у базы — права и
// пределы, окно — как в файле.
func TestDBText(t *testing.T) {
	pg, err := Parse([]byte(dbExample), "pg-shop", DB)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(pg.Text("rules.json"), "\n")
	for _, want := range []string{
		"rules rules.json, version " + pg.Version() + ": 3 rules of pg-shop (and 3 of other services, which this server skips)",
		"group devs: departments Разработка",
		"rule 2: group boss -> write: 100 rows an action, 1000 rows in 1h, 10 actions a minute, reads of up to 200 rows, undo of their actions",
		"rule 3: group devs -> write: 5 rows an action, 20 rows in 30m, 3 actions a minute, reads of up to 50 rows",
		"rule 5: everyone the server lets in -> read: reads of up to 200 rows",
		"a call no rule lets through is refused",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	for d, want := range map[time.Duration]string{time.Hour: "1h", 30 * time.Minute: "30m", 90 * time.Minute: "1h30m", 24 * time.Hour: "24h", 90 * time.Second: "1m30s", 1500 * time.Millisecond: "1.5s"} {
		if got := windowText(Grant{Window: d}); got != want {
			t.Errorf("%v: %q, want %q", d, got, want)
		}
	}
}

// ⭐ Чтения (п. 141): предел за окно строками и килобайтами — и у правила
// читать; с пределом квитанции чтений пишутся сами; log_reads без предела —
// только счёт. Окно правила, где меняют, — одно на изменения и чтения.
func TestGrantReads(t *testing.T) {
	const file = `{"groups": [{"name": "devs", "people": ["dev"]}, {"name": "bots", "people": ["bot"]}, {"name": "all", "people": ["ivanov"]}], "rules": [
	  {"service": "crm", "who": "devs", "access": "write", "row_limit": 5, "window_rows": 20, "window": "30m", "window_read_kb": 512, "undo": true},
	  {"service": "crm", "who": "bots", "access": "read", "max_rows": 200, "window_read_rows": 2000, "window_read_kb": 300, "window": "1h"},
	  {"service": "crm", "who": "all", "access": "read", "log_reads": true},
	  {"service": "crm", "who": "*", "access": "read"}]}`
	r, err := Parse([]byte(file), "crm", DB)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		who      string
		log      bool
		rows, kb int
		window   time.Duration
		words    string
	}{
		{"dev", true, 0, 512, 30 * time.Minute, "write: 5 rows an action, 20 rows in 30m, 10 actions a minute, reads of up to 200 rows, undo of their actions, all reads up to 512 KB in 30m, a receipt for each read"},
		{"bot", true, 2000, 300, time.Hour, "read: reads of up to 200 rows, all reads up to 2000 rows and 300 KB in 1h, a receipt for each read"},
		{"ivanov", true, 0, 0, 0, "read: reads of up to 200 rows, a receipt for each read"},
		{"other", false, 0, 0, 0, "read: reads of up to 200 rows"},
	} {
		g := r.Grant(Person{Name: c.who})
		if g.LogReads != c.log || g.ReadRows != c.rows || g.ReadKB != c.kb || g.Window != c.window || GrantText(g) != c.words {
			t.Errorf("%s: %+v, %q", c.who, g, GrantText(g))
		}
	}
	own := ownRules(r)
	if own[1]["window_read_rows"] != 2000.0 || own[1]["window_read_kb"] != 300.0 || own[1]["window"] != "1h" || own[2]["log_reads"] != true || own[3]["log_reads"] != nil {
		t.Errorf("the rules of the log: %v", own)
	}
	for rule, want := range map[string]string{
		`"window_read_rows": 2000`:                                                   "need window",
		`"window_read_kb": 5`:                                                        "need window",
		`"window_read_rows": 199, "window": "1h"`:                                    "window_read_rows 199 is less than max_rows 200",
		`"window_read_rows": 0, "window": "1h"`:                                      "window_read_rows 0: the rows all reads may give",
		`"window_read_rows": 100000001, "window": "1h"`:                              "from 1 to 100000000",
		`"window_read_kb": 0, "window": "1h"`:                                        "window_read_kb 0: the kilobytes",
		`"window_read_kb": 100000001, "window": "1h"`:                                "window_read_kb 100000001",
		`"window_read_rows": 2000, "window": "25h"`:                                  `window "25h"`,
		`"window_read_rows": 2000, "window": "1h", "log_reads": false`:               "log_reads: false with a limit of reads",
		`"log_reads": true, "window": "1h"`:                                          `window: for "access": "write", or with window_read_rows`,
		`"window_read_rows": 2000, "window": "1h", "window_rows": 5, "row_limit": 5`: `row_limit, window_rows: for "access": "write" only`,
	} {
		_, err := Parse([]byte(`{"rules": [{"service": "crm", "who": "*", "access": "read", `+rule+`}]}`), "crm", DB)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", rule, err, want)
		}
	}
	if _, err := Parse([]byte(`{"rules": [{"service": "crm", "who": "*", "access": "read", "log_reads": false}]}`), "crm", DB); err != nil {
		t.Errorf("log_reads: false alone: %v", err)
	}
}
