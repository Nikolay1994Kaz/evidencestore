package view

// Смены правил и людей на странице руководителя (DECISIONS, п. 165).

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
	"github.com/Nikolay1994Kaz/evidencestore/internal/policy"
	"github.com/Nikolay1994Kaz/evidencestore/internal/setlog"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// changed — шлюз записал смену n: людей или правил.
func (g *gate) changed(what string, n int) {
	g.t.Helper()
	action := map[string]string{setlog.People: setlog.ActionPeople, setlog.Rules: setlog.ActionRules}[what]
	g.write(action, setlog.Step, setlog.Body{What: what, File: "/etc/" + what + ".json", Was: "a", Now: fmt.Sprint("b", n), Count: n,
		By: []setlog.By{{Name: "akhmetov", With: "esgate users add", Time: g.at}}, Changes: []setlog.Change{{Person: fmt.Sprint("person", n), Now: json.RawMessage(`{"access":["llm"]}`)}}})
}

// ⭐ Смены — среди квитанций запросов: в списке запросов их нет и за сотрудников они не
// сходят, а вкладка видит их, новые сверху, — в памяти и в базе одинаково.
func TestSettings(t *testing.T) {
	g := newGate(t)
	g.changed(setlog.People, 1)
	g.ask("ivanov", "вопрос", "ответ")
	g.changed(setlog.Rules, 2)
	g.write("ivanov", setlog.Step, setlog.Body{What: setlog.People}) // чужое действие с тем же шагом
	both(t, g, func(t *testing.T, src Source) {
		list, err := src.ListSettings()
		if err != nil || len(list) != 2 {
			t.Fatalf("%d changes, %v", len(list), err)
		}
		if s := list[0]; s.What != setlog.Rules || s.Count != 2 || !s.Intact || s.Seq != 4 || s.Time.IsZero() || len(s.Changes) != 1 || s.Changes[0].Person != "person2" || len(s.By) != 1 || s.By[0].Name != "akhmetov" {
			t.Errorf("the newest: %+v", s)
		}
		if list[1].What != setlog.People || !list[1].Time.Before(list[0].Time) {
			t.Errorf("the order: %+v", list)
		}
		rows, err := src.ListRequests(Query{})
		if err != nil || len(rows) != 1 {
			t.Errorf("%d requests, %v", len(rows), err)
		}
		people, err := src.ListUsers()
		if err != nil || len(people) != 1 || people[0].User != "ivanov" {
			t.Errorf("the people who asked: %+v, %v", people, err)
		}
		if st, err := src.Summary(); err != nil || !st.Settings || st.NotIntact != 0 {
			t.Errorf("the summary: %+v, %v", st, err)
		}
	})
	g = newGate(t)
	g.ask("ivanov", "вопрос", "ответ")
	both(t, g, func(t *testing.T, src Source) {
		if list, err := src.ListSettings(); err != nil || len(list) != 0 {
			t.Errorf("none: %v, %v", list, err)
		}
		if st, err := src.Summary(); err != nil || st.Settings {
			t.Errorf("none: %+v, %v", st, err)
		}
	})
}

// Смена, которую поправили в файле, показана и помечена; правка в базе — тоже; старше
// keep_days — уходит вместе с запросами.
func TestSettingsThatWereTouched(t *testing.T) {
	g := newGate(t)
	g.changed(setlog.People, 1)
	g.changed(setlog.People, 2)
	raw, err := os.ReadFile(g.path)
	if err == nil {
		err = os.WriteFile(g.path, bytes.Replace(raw, []byte(`"person2"`), []byte(`"person9"`), 1), 0o600)
	}
	if err != nil {
		t.Fatal(err)
	}
	both(t, g, func(t *testing.T, src Source) {
		list, err := src.ListSettings()
		if err != nil || len(list) != 2 {
			t.Fatalf("%d changes, %v", len(list), err)
		}
		if s := list[0]; s.Intact || s.Problem == "" || strings.Contains(s.Problem, "in the database") || s.Changes[0].Person != "person9" {
			t.Errorf("edited in the file: %+v", s)
		}
		if !list[1].Intact || list[1].Problem != "" {
			t.Errorf("the one before it: %+v", list[1])
		}
	})
	l := newLiveDB(t)
	g = newGate(t)
	g.changed(setlog.People, 1)
	g.changed(setlog.Rules, 2)
	p := l.open(g, PGConfig{})
	poll(t, p)
	s := pgwire.Ident(l.schema)
	l.exec(fmt.Sprintf("UPDATE %s.settings SET receipt = replace(receipt, 'person1', 'person8')", s))
	l.exec(fmt.Sprintf("INSERT INTO %s.settings (hash, at, receipt) VALUES ('x', '2020-01-01', 'не квитанция')", s))
	list, err := p.ListSettings()
	if err != nil || len(list) != 3 || !list[0].Intact || list[1].Intact || !strings.Contains(list[1].Problem, "changed in the database") || list[2].Intact {
		t.Errorf("edited in the database: %+v, %v", list, err)
	}
	p.Close()
	// Прочтённое второй раз второй раз не пишется; срок хранения — тот же, что у запросов.
	p = l.open(g, PGConfig{KeepDays: 30, Now: func() time.Time { return g.at }})
	defer p.Close()
	poll(t, p)
	if list, err = p.ListSettings(); err != nil || len(list) != 2 {
		t.Errorf("after keep_days: %+v, %v", list, err)
	}
}

// Список в памяти держит последние maxSettings, и копия файла второй раз не считается.
func TestSettingsKept(t *testing.T) {
	g := newGate(t)
	for i := range maxSettings + 3 {
		g.changed(setlog.People, i)
	}
	ix := g.index()
	list, _ := ix.ListSettings()
	if len(list) != maxSettings || list[0].Count != maxSettings+2 || list[len(list)-1].Count != 3 {
		t.Errorf("%d changes, from %d to %d", len(list), list[0].Count, list[len(list)-1].Count)
	}
	g = newGate(t)
	g.changed(setlog.People, 1)
	raw, err := os.ReadFile(g.path)
	if err == nil {
		err = os.WriteFile(g.path+".copy", raw, 0o600)
	}
	if err != nil {
		t.Fatal(err)
	}
	if list, _ = g.index(g.path, g.path+".copy").ListSettings(); len(list) != 1 {
		t.Errorf("a copy of the file: %d changes", len(list))
	}
}

// Видят смены те, кто видит все отделы: в них — имена и права всех.
func TestWhoSeesSettings(t *testing.T) {
	o := newOffice(t)
	o.g.changed(setlog.People, 1)
	get, _ := o.serve(t, o.g.index())
	for name, all := range map[string]bool{"director": true, "petrova": false} {
		want := map[bool]int{true: http.StatusOK, false: http.StatusForbidden}[all]
		var list []Settings
		if code := get("/api/settings", "tok-"+name, &list); code != want || (len(list) == 1) != all {
			t.Errorf("%s: %d, %d changes", name, code, len(list))
		}
		var st Status
		if code := get("/api/status", "tok-"+name, &st); code != http.StatusOK || st.Settings != all {
			t.Errorf("%s: the status: %d %+v", name, code, st)
		}
	}
	if code := get("/api/settings", "tok-ivanov", nil); code != http.StatusUnauthorized { // его пускает только шлюз
		t.Errorf("ivanov: %d", code)
	}
	// Кто смотрел — в журнале просмотров, и только тот, кому показали.
	var seen []string
	for _, v := range viewLines(t, o.views) {
		if v.What == "settings" {
			seen = append(seen, v.Viewer)
		}
	}
	if !slices.Equal(seen, []string{"director"}) {
		t.Errorf("the log of views: %v", seen)
	}
	// Один общий токен — тот же, кто видит всех.
	var list []Settings
	if code := serve(t, o.g)("/api/settings", &list); code != http.StatusOK || len(list) != 1 {
		t.Errorf("a shared token: %d, %d changes", code, len(list))
	}
}

// У каждого слова правил и списка людей есть слово на вкладке: новое без него руководитель
// увидел бы как в файле.
func TestPageKnowsTheWordsOfRulesAndPeople(t *testing.T) {
	js, err := ui.ReadFile("ui/settings.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		of   any
		word string // как слово записано в сценарии
		skip string
	}{
		{policy.Rule{}, `(?:say|many)\("%s", |delete rest\.%s;`, "service who"},
		{policy.Group{}, `(?m)^const WORDS = .*\b%s: "`, "name"},
		{users.Person{}, `(?s)const FIELDS = \{[^}]*\b%s: "`, "name token_sha256"},
	} {
		typ, n := reflect.TypeOf(x.of), 0
		for i := range typ.NumField() {
			name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
			if name == "" || name == "-" || slices.Contains(strings.Fields(x.skip), name) {
				continue
			}
			if n++; !regexp.MustCompile(strings.ReplaceAll(x.word, "%s", name)).Match(js) {
				t.Errorf("settings.js has no words for %q of %s", name, typ)
			}
		}
		if n < 3 {
			t.Errorf("only %d words of %s", n, typ)
		}
	}
}

// Свой журнал (esme, own_journal) о сменах не говорит: в них имена всех.
func TestOwnJournalHasNoSettings(t *testing.T) {
	g, people, _ := ownOffice(t)
	g.changed(setlog.People, 1)
	ts := httptest.NewServer(quietServer(t, g.index(), people, ownNow, ServerConfig{GatewayService: "llm", OwnJournal: true}))
	defer ts.Close()
	var st Status
	if code := apiGet(t, ts.URL+"/api/status", "tok-ivanov", &st); code != http.StatusOK || st.Settings {
		t.Errorf("the status: %d %+v", code, st)
	}
	if code := apiGet(t, ts.URL+"/api/settings", "tok-ivanov", nil); code != http.StatusForbidden {
		t.Errorf("the changes: %d", code)
	}
}
