package users

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ownerFile — список: человек, его ночной скрипт и служба чата.
func ownerFile(t *testing.T, path, lines string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(`{"users": [`+lines+`]}`), 0o600); err != nil {
		t.Fatal(err)
	}
}

// ⭐ П. 124: агент без человека входит своим токеном и под своим именем, а
// список называет, кто за него отвечает. Ответственного убрали — агента не
// пускает ни одна служба, а не «файл с ошибкой»: иначе в работе остался бы
// прежний список вместе с токеном убранного.
func TestAgentWithAnOwner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	ivanov, sumI := NewToken()
	bot, sumB := NewToken()
	person := `{"name": "ivanov", "token_sha256": "` + sumI + `", "access": ["llm"], "department": "Продажи"}`
	agent := `{"name": "nightly", "token_sha256": "` + sumB + `", "access": ["llm"], "owner": "ivanov"}`
	ownerFile(t, path, person+","+agent)
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	var logs bytes.Buffer
	l, err := Load(path, Options{Service: "llm", Now: func() time.Time { return now }, Log: slog.New(slog.NewTextHandler(&logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if e, ok := l.Person(bot); !ok || !e.Allowed || e.Name != "nightly" || e.Owner != "ivanov" || e.Orphan {
		t.Fatalf("the agent: %+v %v; want nightly let in, ivanov answers", e, ok)
	}
	if e, _ := l.Person(ivanov); e.Owner != "" {
		t.Fatalf("a person got an owner: %+v", e)
	}
	// Правилам у агента отдела нет, странице — отдел ответственного.
	if e, _ := l.Person(bot); e.Department != "" {
		t.Errorf("the agent took its owner's department for the rules: %q", e.Department)
	}
	if d := Departments(l.People()); d["nightly"] != "Продажи" || d["ivanov"] != "Продажи" {
		t.Errorf("departments for the page: %v", d)
	}

	ownerFile(t, path, agent)
	now = now.Add(Every)
	if e, ok := l.Person(bot); !ok || e.Allowed || !e.Orphan {
		t.Fatalf("the owner is off the list, and the agent: %+v %v; want it on the list and not let in", e, ok)
	}
	if _, ok := l.Person(ivanov); ok {
		t.Fatal("the token of a person taken off the list still works: the agent held the previous list in use")
	}
	if s := logs.String(); !strings.Contains(s, "nobody answers for these agents") || !strings.Contains(s, "nightly (ivanov)") {
		t.Errorf("the log does not name the agent without an owner:\n%s", s)
	}
}

// Отвечает человек: не служба, не другой агент и не сам агент; того, что
// бывает у людей и служб, у агента нет.
func TestOwnerIsAPerson(t *testing.T) {
	sums := make([]string, 4)
	for i := range sums {
		_, sums[i] = NewToken()
	}
	webui := `{"name": "webui", "token_sha256": "` + sums[1] + `", "access": ["llm"], "vouches": "X-OpenWebUI-User-Email", "from": ["10.0.0.5"]}`
	other := `{"name": "other", "token_sha256": "` + sums[2] + `", "access": ["llm"], "owner": "ivanov"}`
	ivanov := `{"name": "ivanov", "token_sha256": "` + sums[3] + `", "access": ["llm"]}`
	agent := func(rest string) string {
		return `{"name": "nightly", "token_sha256": "` + sums[0] + `", "access": ["llm"], ` + rest + `}`
	}
	for owner, orphan := range map[string]bool{"ivanov": false, "webui": true, "other": true, "nobody": true} {
		people, err := parse([]byte(`{"users": [`+agent(`"owner": "`+owner+`"`)+`,`+webui+`,`+other+`,`+ivanov+`]}`), "llm")
		if err != nil {
			t.Fatalf("owner %s: %v", owner, err)
		}
		if e := people[0]; e.Orphan != orphan || e.Allowed == orphan {
			t.Errorf("owner %s: orphan %v, allowed %v; want orphan %v", owner, e.Orphan, e.Allowed, orphan)
		}
	}
	for rest, want := range map[string]string{
		`"owner": "nightly"`:                                          "owner names the agent itself",
		`"owner": "Иванов"`:                                           "owner \"Иванов\": the name of the person",
		`"owner": "ivanov", "email": "n@office.kz"`:                   "has no email",
		`"owner": "ivanov", "sees": ["*"]`:                            "has no sees",
		`"owner": "ivanov", "vouches": "X-Who", "from": ["10.0.0.5"]`: "owner is for an agent nobody sits behind",
	} {
		if _, err := parse([]byte(`{"users": [`+agent(rest)+`,`+ivanov+`]}`), "llm"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v; want an error saying %q", rest, err, want)
		}
	}
}

// Список, который не прошёл проверки службы: агент, чей ответственный
// сменился, — изменённая строка и ждёт исправления вместе с остальными.
func TestOwnerIsPartOfTheLine(t *testing.T) {
	a := Entry{Name: "nightly", Owner: "ivanov", Allowed: true}
	b := a
	if !sameLine(a, b) {
		t.Fatal("the same line is told from itself")
	}
	if b.Owner = "petrova"; sameLine(a, b) {
		t.Error("another owner is the same line")
	}
}
