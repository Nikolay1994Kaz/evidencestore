package setlog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// desk — файлы людей и правил и шлюз, который за ними следит.
type desk struct {
	t             *testing.T
	people, rules string
	now           time.Time
	got           []Body
	lines         []string // действие, шаг и тело каждой квитанции
	fail          error    // запись квитанции отказывает
	half          bool     // …но строка легла
	log           bytes.Buffer
	w             *Watch
}

func newDesk(t *testing.T) *desk {
	t.Helper()
	dir := t.TempDir()
	d := &desk{t: t, people: filepath.Join(dir, "users.json"), rules: filepath.Join(dir, "rules.json"), now: time.Date(2027, 1, 2, 9, 0, 0, 0, time.UTC)}
	d.write(d.people, `{"users": [
  {"name": "ivanov", "token_sha256": "`+token("a")+`", "access": ["llm"], "department": "Склад"},
  {"name": "petrova", "token_sha256": "`+token("b")+`", "access": ["view", "approve"], "email": "petrova@office.kz", "sees": ["*"]}
]}`)
	clock = func() time.Time { return d.now }
	t.Cleanup(func() { clock = time.Now })
	d.write(d.rules, `{"groups": [{"name": "sales", "departments": ["Продажи"]}], "rules": [{"service": "llm", "who": "*", "route": "/cloud", "limit": "50/day"}, {"service": "pg-shop", "who": "sales", "access": "read"}]}`)
	d.start()
	return d
}

func token(c string) string { return strings.Repeat(c, 64) }

// start — шлюз запущен, как после перезапуска.
func (d *desk) start() {
	d.w = New(Config{People: d.people, Rules: d.rules, State: filepath.Join(filepath.Dir(d.people), "gate.settings"), Now: func() time.Time { return d.now },
		Log: slog.New(slog.NewTextHandler(&d.log, nil)),
		Write: func(action, step string, at time.Time, body any) (bool, error) {
			if d.fail != nil && !d.half {
				return false, d.fail
			}
			raw, _ := json.Marshal(body)
			d.got, d.lines = append(d.got, body.(Body)), append(d.lines, action+" "+step+" "+string(raw))
			return true, d.fail
		}})
}

// write — файл правили: давно, так что записки о нём ждать уже нечего.
func (d *desk) write(path, text string) {
	d.t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		d.t.Fatal(err)
	}
	d.old(path)
}

func (d *desk) old(path string) {
	d.t.Helper()
	long := d.now.Add(-time.Minute)
	if err := os.Chtimes(path, long, long); err != nil {
		d.t.Fatal(err)
	}
}

func (d *desk) text(path string) string {
	d.t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		d.t.Fatal(err)
	}
	return string(raw)
}

// edit — в файле path старое слово заменено новым; отдаёт прежний текст.
func (d *desk) edit(path, old, new string) string {
	d.t.Helper()
	was := d.text(path)
	if strings.Count(was, old) != 1 {
		d.t.Fatalf("%q is not once in %s", old, was)
	}
	d.write(path, strings.Replace(was, old, new, 1))
	return was
}

// check — сверка спустя Every: что записано за неё.
func (d *desk) check() []Body {
	d.now = d.now.Add(Every)
	n := len(d.got)
	d.w.Check()
	return d.got[n:]
}

// one — сверка, за которую записана одна квитанция.
func (d *desk) one() Body {
	d.t.Helper()
	got := d.check()
	if len(got) != 1 {
		d.t.Fatalf("%d receipts, want one: %+v\n%s", len(got), got, d.log.String())
	}
	return got[0]
}

// told — изменения одной строкой.
func told(b Body) string {
	var out []string
	for _, c := range b.Changes {
		at := c.Person
		if c.Group != "" {
			at += "group " + c.Group
		}
		if c.Rule > 0 {
			at = fmt.Sprint("rule ", c.Rule)
		}
		s := at + ": " + string(c.Was) + " -> " + string(c.Now)
		if c.Token {
			s += " new token"
		}
		out = append(out, s)
	}
	return strings.Join(out, "\n")
}

// ⭐ Шлюз увидел файлы впервые — записал их целиком, без отпечатков токенов; не сменилось
// ничего — не пишет ничего, и после перезапуска тоже.
func TestFirstRecord(t *testing.T) {
	d := newDesk(t)
	got := d.check()
	if len(got) != 2 || got[0].What != People || got[1].What != Rules || !got[0].First || !got[1].First || got[0].Was != "" || got[0].Hand || got[0].Stopped || got[0].Since != nil {
		t.Fatalf("the first record: %+v", got)
	}
	if got[0].Count != 2 || told(got[0]) != `ivanov:  -> {"access":["llm"],"department":"Склад","name":"ivanov"}`+"\n"+`petrova:  -> {"access":["view","approve"],"email":"petrova@office.kz","name":"petrova","sees":["*"]}` {
		t.Errorf("the people: %d\n%s", got[0].Count, told(got[0]))
	}
	if got[1].Count != 2 || told(got[1]) != `group sales:  -> {"departments":["Продажи"],"name":"sales"}`+"\n"+`rule 1:  -> {"limit":"50/day","route":"/cloud","service":"llm","who":"*"}`+"\n"+`rule 2:  -> {"access":"read","service":"pg-shop","who":"sales"}` {
		t.Errorf("the rules: %d\n%s", got[1].Count, told(got[1]))
	}
	if got[0].Now != sumOf([]byte(d.text(d.people))) || got[1].Now != sumOf([]byte(d.text(d.rules))) || got[0].File != d.people || got[1].File != d.rules {
		t.Errorf("the fingerprints: %+v", got)
	}
	if !strings.HasPrefix(d.lines[0], "settings:people settings ") || !strings.HasPrefix(d.lines[1], "settings:rules settings ") {
		t.Errorf("the receipts: %q", d.lines)
	}
	state := d.text(d.w.cfg.State)
	for _, secret := range []string{token("a"), token("b")} {
		if strings.Contains(strings.Join(d.lines, ""), secret) || strings.Contains(state, secret) {
			t.Error("the hash of a token is in the receipt or in the state")
		}
	}
	if got := d.check(); len(got) != 0 {
		t.Errorf("nothing has changed: %+v", got)
	}
	d.start()
	if got := d.check(); len(got) != 0 {
		t.Errorf("nothing has changed while the gateway was down: %+v", got)
	}
}

// ⭐ Люди: добавлен, убран, поменян, новый токен. Порядок строк ничего не значит, но новый
// отпечаток записан.
func TestChangesOfPeople(t *testing.T) {
	d := newDesk(t)
	d.check()
	first := d.text(d.people)
	d.write(d.people, `{"users": [
  {"name": "kim", "token_sha256": "`+token("c")+`", "access": ["llm", "pg-shop"]},
  {"name": "petrova", "token_sha256": "`+token("d")+`", "access": ["view", "approve"], "email": "petrova@office.kz", "sees": ["Склад"]}
]}`)
	b := d.one()
	if b.What != People || b.First || b.Stopped || b.Count != 2 || b.Was != sumOf([]byte(first)) || b.Now != sumOf([]byte(d.text(d.people))) || b.Since == nil || !b.Since.Equal(time.Date(2027, 1, 2, 9, 0, 10, 0, time.UTC)) {
		t.Errorf("the receipt: %+v", b)
	}
	if want := `ivanov: {"access":["llm"],"department":"Склад","name":"ivanov"} -> ` + "\n" +
		`kim:  -> {"access":["llm","pg-shop"],"name":"kim"}` + "\n" +
		`petrova: {"access":["view","approve"],"email":"petrova@office.kz","name":"petrova","sees":["*"]} -> {"access":["view","approve"],"email":"petrova@office.kz","name":"petrova","sees":["Склад"]} new token`; told(b) != want {
		t.Errorf("the changes:\n%s\nwant\n%s", told(b), want)
	}
	d.edit(d.people, token("c"), token("e"))
	if b = d.one(); told(b) != "kim:  ->  new token" {
		t.Errorf("only a token: %s", told(b))
	}
	lines := strings.Split(d.text(d.people), "\n")
	d.write(d.people, strings.Join([]string{lines[0], lines[2] + ",", strings.TrimSuffix(lines[1], ","), lines[3]}, "\n"))
	if b = d.one(); len(b.Changes) != 0 || b.Was == b.Now {
		t.Errorf("another order: %+v", b)
	}
}

// ⭐ Правила: имени у них нет, а место решает. Вставка в середину — одно новое правило, а не
// перемены у всех, что ниже; переезд — убрано и добавлено.
func TestChangesOfRules(t *testing.T) {
	rule := func(names ...string) string {
		out := make([]string, len(names))
		for i, n := range names {
			out[i] = `{"service": "` + n + `", "who": "*", "access": "read"}`
		}
		return `{"rules": [` + strings.Join(out, ", ") + `]}`
	}
	text := func(n string) string { return `{"access":"read","service":"` + n + `","who":"*"}` }
	for _, c := range []struct {
		name     string
		was, now []string
		want     string
	}{
		{"one more in the middle", []string{"a", "b", "c"}, []string{"a", "x", "b", "c"}, "rule 2:  -> " + text("x")},
		{"one less", []string{"a", "b", "c"}, []string{"a", "c"}, "rule 2: " + text("b") + " -> "},
		{"another in its place", []string{"a", "b", "c"}, []string{"a", "x", "c"}, "rule 2: " + text("b") + " -> \nrule 2:  -> " + text("x")},
		{"moved up", []string{"a", "b", "c"}, []string{"c", "a", "b"}, "rule 1:  -> " + text("c") + "\nrule 3: " + text("c") + " -> "},
		{"two in the place of one", []string{"a", "b"}, []string{"a", "x", "y"}, "rule 2: " + text("b") + " -> \nrule 2:  -> " + text("x") + "\nrule 3:  -> " + text("y")},
		{"one in the place of two, and the last", []string{"a", "b", "c", "d", "e"}, []string{"a", "x", "d", "y"},
			"rule 2: " + text("b") + " -> \nrule 3: " + text("c") + " -> \nrule 2:  -> " + text("x") + "\nrule 5: " + text("e") + " -> \nrule 4:  -> " + text("y")},
		{"all gone but one", []string{"a", "b", "c"}, []string{"b"}, "rule 1: " + text("a") + " -> \nrule 3: " + text("c") + " -> "},
	} {
		d := newDesk(t)
		d.write(d.rules, rule(c.was...))
		d.check()
		d.write(d.rules, rule(c.now...))
		if b := d.one(); told(b) != c.want || b.What != Rules || b.Count != len(c.now) {
			t.Errorf("%s: %d rules\n%s\nwant\n%s", c.name, b.Count, told(b), c.want)
		}
	}
	// Правила об одном — одно изменённое правило, где бы рядом ни вставили другое: сперва те же
	// люди и маршрут, потом — та же служба.
	d := newDesk(t)
	a, b, c := `{"limit":"5/day","route":"/a","service":"llm","who":"*"}`, `{"access":"write","row_limit":9,"service":"pg","who":"devs"}`, `{"access":"read","service":"pg","who":"*"}`
	d.write(d.rules, `{"rules": [`+a+`, `+b+`, `+c+`]}`)
	d.check()
	a2, b2, c2 := strings.Replace(a, "5/day", "7/day", 1), strings.Replace(b, "9", "7", 1), strings.Replace(c, `"*"`, `"all"`, 1)
	x := `{"route":"/b","service":"llm","who":"*"}`
	d.write(d.rules, `{"rules": [`+x+`, `+a2+`, `+c2+`, `+b2+`]}`)
	if got, want := told(d.one()), "rule 1:  -> "+x+"\nrule 2: "+a+" -> "+a2+"\nrule 3: "+c+" -> "+c2+"\nrule 4: "+b+" -> "+b2; got != want {
		t.Errorf("pairs:\n%s\nwant\n%s", got, want)
	}
	// Длинный файл: одно новое правило сверху или снизу — одно, а не весь файл заново.
	long := make([]string, 2100)
	for i := range long {
		long[i] = fmt.Sprint("s", i)
	}
	d = newDesk(t)
	d.write(d.rules, rule(long...))
	d.check()
	d.write(d.rules, rule(append([]string{"top"}, long...)...))
	if got, want := told(d.one()), "rule 1:  -> "+text("top"); got != want {
		t.Errorf("a long file, one on top: %.300s", got)
	}
	d.write(d.rules, rule(append(append([]string{"top"}, long...), "end")...))
	if got, want := told(d.one()), "rule 2102:  -> "+text("end"); got != want {
		t.Errorf("a long file, one at the end: %.300s", got)
	}
	d = newDesk(t)
	d.check()
	d.edit(d.rules, `"departments": ["Продажи"]`, `"departments": ["Продажи", "Склад"], "people": ["kim"]`)
	if b := d.one(); told(b) != `group sales: {"departments":["Продажи"],"name":"sales"} -> {"departments":["Продажи","Склад"],"name":"sales","people":["kim"]}` {
		t.Errorf("a group: %s", told(b))
	}
	d.write(d.rules, d.text(d.rules))
	if got := d.check(); len(got) != 0 {
		t.Errorf("the same text written again: %+v", got)
	}
	d.write(d.rules, strings.Replace(d.text(d.rules), `"who": "*"`, `"who":  "*"`, 1))
	if b := d.one(); len(b.Changes) != 0 || b.Was == b.Now {
		t.Errorf("another text of the same rules is another version: %+v", b)
	}
}

// ⭐ Кто поменял — по запискам команд; правили руками, до команды или после, — видно.
func TestWhoChangedIt(t *testing.T) {
	t.Setenv("SUDO_USER", "akhmetov")
	d := newDesk(t)
	d.check()
	note := func(was *string, with string) {
		t.Helper()
		var old []byte
		if was != nil {
			old = []byte(*was)
		}
		if err := Note(d.people, old, []byte(d.text(d.people)), with); err != nil {
			t.Fatal(err)
		}
	}
	by := func(b Body) string {
		var s []string
		for _, x := range b.By {
			if x.Time.IsZero() {
				t.Errorf("a note without its time: %+v", x)
			}
			s = append(s, x.Name+": "+x.With)
		}
		return fmt.Sprintf("%s, by hand %v", strings.Join(s, "; "), b.Hand)
	}
	d.edit(d.people, `"Склад"`, `"Закупки"`)
	if got := by(d.one()); got != ", by hand true" {
		t.Errorf("no note: %s", got)
	}
	step := func(name string, want string, edits ...func()) {
		t.Helper()
		for _, f := range edits {
			d.now = d.now.Add(time.Second)
			f()
		}
		if got := by(d.one()); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	command := func(old, new, with string) func() {
		return func() { was := d.edit(d.people, old, new); note(&was, with) }
	}
	hand := func(old, new string) func() { return func() { d.edit(d.people, old, new) } }
	step("a command", "akhmetov: esgate users set, by hand false", command(`"Закупки"`, `"Sales"`, "esgate users set"))
	step("two commands in one look", "akhmetov: esgate users set; akhmetov: esgate users access, by hand false", command(`"Sales"`, `"IT"`, "esgate users set"), command(`"llm"`, `"llm", "pg"`, "esgate users access"))
	step("a hand after the command", "akhmetov: esgate users set, by hand true", command(`"IT"`, `"HR"`, "esgate users set"), hand(`"pg"`, `"pg-shop"`))
	step("a hand before the command", "akhmetov: esgate users set, by hand true", hand(`"pg-shop"`, `"pg"`), command(`"HR"`, `"IT"`, "esgate users set"))
	step("a command that does not know what was there", "akhmetov: install-chat.sh, by hand false", func() { d.edit(d.people, `"IT"`, `"HR"`); note(nil, "install-chat.sh") })
	step("only a hand, with old notes there", ", by hand true", hand(`"HR"`, `"IT"`))
	// Записку может написать кто угодно: её слова — одной строкой.
	step("a note written by hand", "a b: x, by hand false", func() {
		was := d.edit(d.people, `"IT"`, `"Склад"`)
		line := fmt.Sprintf(`{"name":"a\nb","with":"x\u202e","time":%q,"was":%q,"now":%q}`, d.now.Format(time.RFC3339), sumOf([]byte(was)), sumOf([]byte(d.text(d.people))))
		if err := os.WriteFile(d.people+".by", []byte(line+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	})
	d.edit(d.people, `"Склад"`, `"IT"`)
	d.one()
	// Записки нельзя прочесть или в них мусор — кто, неизвестно.
	step("torn notes", ", by hand true", command(`"IT"`, `"HR"`, "esgate users set"), func() {
		if err := os.WriteFile(d.people+".by", []byte("{\"name\":\n\x00"), 0o600); err != nil {
			t.Fatal(err)
		}
	})
	if s := d.log.String(); strings.Contains(s, "who changed a settings file cannot be read") {
		t.Errorf("torn notes are read, and there is nothing to say: %s", s)
	}
	step("notes that cannot be read", ", by hand true", hand(`"HR"`, `"IT"`), func() { os.Remove(d.people + ".by"); os.Mkdir(d.people+".by", 0o700) })
	if s := d.log.String(); strings.Count(s, "who changed a settings file cannot be read") != 1 || !strings.Contains(s, ".by") {
		t.Errorf("the log: %s", s)
	}
}

// Файл записан только что, а записки ещё нет: команда пишет их не разом — шлюз ждёт до
// следующей сверки, и только потом говорит «руками».
func TestTheNoteMayComeLater(t *testing.T) {
	d := newDesk(t)
	d.check()
	fresh := func(old, new string) { // за секунду до следующей сверки
		t.Helper()
		d.edit(d.people, old, new)
		at := d.now.Add(Every - time.Second)
		if err := os.Chtimes(d.people, at, at); err != nil {
			t.Fatal(err)
		}
	}
	fresh(`"Склад"`, `"IT"`)
	if got := d.check(); len(got) != 0 {
		t.Fatalf("recorded before the note could come: %+v", got)
	}
	if b := d.one(); !b.Hand || len(b.By) != 0 || b.Stopped {
		t.Errorf("no note came: %+v", b)
	}
	// С запиской ждать нечего.
	was := d.text(d.people)
	fresh(`"IT"`, `"HR"`)
	d.now = d.now.Add(time.Second)
	if err := Note(d.people, []byte(was), []byte(d.text(d.people)), "esgate users set"); err != nil {
		t.Fatal(err)
	}
	if b := d.one(); b.Hand || len(b.By) != 1 {
		t.Errorf("with its note: %+v", b)
	}
}

// Поменяли, пока шлюз стоял, — он увидит это при запуске и так и скажет. Состояние испорчено —
// файлы записаны как впервые, и в журнале строка.
func TestChangedWhileTheGatewayWasDown(t *testing.T) {
	d := newDesk(t)
	d.check()
	d.edit(d.people, `"Склад"`, `"IT"`)
	d.start()
	if b := d.one(); !b.Stopped || b.First || told(b) != `ivanov: {"access":["llm"],"department":"Склад","name":"ivanov"} -> {"access":["llm"],"department":"IT","name":"ivanov"}` {
		t.Errorf("%+v\n%s", b, told(b))
	}
	d.edit(d.people, `"IT"`, `"HR"`)
	if b := d.one(); b.Stopped {
		t.Errorf("the gateway runs: %+v", b)
	}
	for _, broken := range []string{`{"people": `, `{"people": {"sum": "x"}, "rules": 5}`} {
		d.write(d.w.cfg.State, broken)
		d.log.Reset()
		d.start()
		if got := d.check(); len(got) != 2 || !got[0].First || !got[1].First || !strings.Contains(d.log.String(), "recorded as if for the first time") {
			t.Errorf("a broken state %s: %+v\n%s", broken, got, d.log.String())
		}
	}
}

// Файл, которого службы не возьмут, — ещё не смена: строка в журнале одна, квитанция — когда
// его исправят, и говорит она о том, что было до поломки.
func TestAFileNobodyTakes(t *testing.T) {
	d := newDesk(t)
	d.check()
	good := d.text(d.rules)
	for _, bad := range []string{`{"rules": [`, `{"rules": [], "rules": []}`, `{"groups": []}`, `{"rules": [], "note": "x"}`, `[]`} {
		d.write(d.rules, bad)
		d.log.Reset()
		if got := append(d.check(), d.check()...); len(got) != 0 {
			t.Errorf("%s: %+v", bad, got)
		}
		if n := strings.Count(d.log.String(), "level=WARN"); n != 1 {
			t.Errorf("%s: %d warnings\n%s", bad, n, d.log.String())
		}
	}
	os.Remove(d.rules)
	if got := d.check(); len(got) != 0 {
		t.Errorf("no file: %+v", got)
	}
	d.write(d.rules, good)
	if got := d.check(); len(got) != 0 {
		t.Errorf("the same as before: %+v", got)
	}
	// Исправили, и та же беда снова — снова строка.
	os.Remove(d.rules)
	d.log.Reset()
	if d.check(); strings.Count(d.log.String(), "level=WARN") != 1 {
		t.Errorf("the same trouble once more: %s", d.log.String())
	}
	d.write(d.rules, good)
	d.check()
	d.write(d.people, strings.Replace(d.text(d.people), `"ivanov"`, `"petrova"`, 1)) // имя дважды
	if got := d.check(); len(got) != 0 {
		t.Errorf("a list with a name twice: %+v", got)
	}
}

// Квитанция не записалась — следующая сверка пробует снова; легла, но диск ответил ошибкой, —
// второй раз не пишется. Состояние не сохранилось — после перезапуска она будет ещё раз.
func TestTheReceiptThatIsNotWritten(t *testing.T) {
	d := newDesk(t)
	d.check()
	d.edit(d.people, `"Склад"`, `"IT"`)
	d.fail = errors.New("no space left on device")
	if got := d.check(); len(got) != 0 || !strings.Contains(d.log.String(), "level=ERROR") {
		t.Errorf("%+v\n%s", got, d.log.String())
	}
	d.fail = nil
	if b := d.one(); b.Stopped || len(b.Changes) != 1 {
		t.Errorf("tried again: %+v", b)
	}
	d.edit(d.people, `"IT"`, `"HR"`)
	d.fail, d.half = errors.New("fsync"), true
	d.one()
	d.fail, d.half = nil, false
	if got := d.check(); len(got) != 0 {
		t.Errorf("the line is in the file already: %+v", got)
	}
	d.edit(d.people, `"HR"`, `"IT"`)
	state := d.w.cfg.State
	d.w.cfg.State = filepath.Join(filepath.Dir(state), "nowhere", "gate.settings")
	d.log.Reset()
	d.one()
	if !strings.Contains(d.log.String(), "could not be kept") {
		t.Errorf("the log: %s", d.log.String())
	}
	if got := d.check(); len(got) != 0 {
		t.Errorf("the gateway still knows: %+v", got)
	}
	d.start()
	if b := d.one(); !b.Stopped {
		t.Errorf("after a restart: %+v", b)
	}
}

// Файла правил в настройках шлюза больше нет — это смена, и самая большая: правил нет ни у
// кого. Появился снова — тоже.
func TestTheRulesAreTakenOut(t *testing.T) {
	d := newDesk(t)
	d.check()
	path := d.rules
	d.rules = ""
	d.start()
	b := d.one()
	if b.What != Rules || b.Now != "" || b.Was == "" || b.File != path || b.Count != 0 || b.Hand || len(b.Changes) != 3 || b.Changes[0].Now != nil {
		t.Errorf("%+v", b)
	}
	if got := d.check(); len(got) != 0 {
		t.Errorf("said once: %+v", got)
	}
	d.rules = path
	d.start()
	if b = d.one(); b.First || b.Was != "" || b.Now == "" || len(b.Changes) != 3 {
		t.Errorf("back again: %+v", b)
	}
	// Шлюз без правил с самого начала о них и не говорит.
	d = newDesk(t)
	d.rules = ""
	d.start()
	if got := d.check(); len(got) != 1 || got[0].What != People {
		t.Errorf("no rules from the first day: %+v", got)
	}
}

// Сотни людей сразу — квитанция держит, сколько поместится, остальных — счётом.
func TestManyChanges(t *testing.T) {
	d := newDesk(t)
	d.check()
	var b strings.Builder
	b.WriteString(`{"users": [`)
	const n = 9000
	for i := range n {
		if i > 0 {
			b.WriteString(",\n")
		}
		fmt.Fprintf(&b, `{"name": "person%d", "token_sha256": "%064x", "access": ["llm"], "email": "person%d@office.kz"}`, i, i+1, i)
	}
	b.WriteString(`]}`)
	d.write(d.people, b.String())
	got := d.one()
	raw, _ := json.Marshal(got)
	if got.Count != n || got.More == 0 || got.More+len(got.Changes) != n+2 || len(raw) > 900<<10 {
		t.Errorf("%d people, %d changes and %d more, %d bytes", got.Count, len(got.Changes), got.More, len(raw))
	}
}

// Записок — не больше maxNotes, имя и команда — одной строкой, права — как у самого файла.
func TestNotes(t *testing.T) {
	t.Setenv("SUDO_USER", "niko\nlay\u202e")
	path := filepath.Join(t.TempDir(), "rules.json")
	if err := os.WriteFile(path, []byte("x"), 0o640); err != nil {
		t.Fatal(err)
	}
	for i := range maxNotes + 7 {
		if err := Note(path, nil, []byte(fmt.Sprint(i)), strings.Repeat("ы", 300)); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path + ".by")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	var last note
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &last); err != nil || len(lines) != maxNotes || last.Now != sumOf([]byte(fmt.Sprint(maxNotes+6))) || last.Name != "niko lay" || last.With != strings.Repeat("ы", 100) {
		t.Errorf("%d notes, %v, the last %+v", len(lines), err, last)
	}
	if fi, err := os.Stat(path + ".by"); err != nil || os.PathSeparator == '/' && fi.Mode().Perm() != 0o640 {
		t.Errorf("the notes' rights: %v %v", fi.Mode(), err)
	}
	if err := Note(filepath.Join(t.TempDir(), "no", "rules.json"), nil, nil, "x"); err == nil {
		t.Error("a note nobody could write")
	}
}
