package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
	"github.com/Nikolay1994Kaz/evidencestore/internal/policy"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// office — сервер pg-shop с одобрениями, правилами и списком сотрудников.
type office struct {
	t   *testing.T
	cfg *Config
}

func newOffice(t *testing.T, extra string) *office {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := write(t, `{`+common+`, "listen": "127.0.0.1:8444", "users_file": "users.json"`+extra+`,
	  "approvals": {"receipts": "decisions.jsonl", "gateway_key": "`+hex.EncodeToString(pub)+`"}}`)
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	return &office{t, c}
}

func (o *office) put(path, text string) {
	o.t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		o.t.Fatal(err)
	}
}

// peopleText — users.json по строкам «имя access поле=значение…»; access и sees —
// через запятую.
func peopleText(lines ...string) string {
	var out []string
	for _, line := range lines {
		f := strings.Fields(line)
		sum := sha256.Sum256([]byte("token of " + f[0]))
		s := fmt.Sprintf(`{"name": %q, "token_sha256": "%x", "access": ["%s"]`, f[0], sum, strings.ReplaceAll(f[1], ",", `", "`))
		for _, x := range f[2:] {
			k, v, _ := strings.Cut(x, "=")
			switch k {
			case "sees":
				s += `, "sees": ["` + strings.ReplaceAll(v, ",", `", "`) + `"]`
			default:
				s += fmt.Sprintf(`, %q: %q`, k, v)
			}
		}
		out = append(out, s+"}")
	}
	return `{"users": [` + strings.Join(out, ",\n") + `]}`
}

// warnings — что -check предупреждает о тех, чьи изменения некому разрешить: без
// последней строки, одной на всех. Код выхода от этого не меняется.
func (o *office) warnings(file string) []string {
	o.t.Helper()
	var out, errs bytes.Buffer
	if code := checkRules(o.cfg, file, &out, &errs); code != 0 {
		o.t.Fatalf("code %d\n%s%s", code, out.String(), errs.String())
	}
	var w []string
	for line := range strings.Lines(out.String()) {
		if s, ok := strings.CutPrefix(strings.TrimSpace(line), "warning: "); ok {
			w = append(w, s)
		}
	}
	const last = "a change that nobody can decide on waits 24 hours and is closed. Let one more person decide (approve and sees on the users list), or give the agent a rule without approve_over (docs/approvals.md, A small company)"
	if len(w) > 0 {
		if w[len(w)-1] != last {
			o.t.Fatalf("the last line does not say what to do: %q", w)
		}
		w = w[:len(w)-1]
	}
	return w
}

// staffRules — сотрудники меняют до 50 строк сами и до 500 с разрешения;
// остальные читают.
const staffRules = `{"groups": [{"name": "staff", "people": ["ivanov", "kim", "director", "director-agent", "ci-bot", "nightly"], "departments": ["Склад"]}],
 "rules": [
  {"service": "pg-shop", "who": "staff", "access": "write", "row_limit": 500, "approve_over": 50, "window_rows": 1000, "window": "1h"},
  {"service": "pg-shop", "who": "*", "access": "read"}]}`

const director = "director view,approve sees=*"

// ⭐ П. 147: у каждого агента, чьё правило просит одобрения, есть ли человек,
// который может решить. Один решающий — его агенту решать некому; второй — есть
// кому, если он видит отдел агента, срок его токена не вышел и он человек.
func TestNobodyCanDecide(t *testing.T) {
	const own = "nobody can decide on changes of more than 50 rows by director-agent: director has approve, but it is their own agent"
	for _, c := range []struct {
		name   string
		people []string
		want   []string
	}{
		{"один решающий", []string{director, "ivanov pg-shop", "director-agent pg-shop owner=director"}, []string{own}},
		{"его агент — с его же токеном", []string{"director approve,pg-shop sees=*", "ivanov pg-shop"},
			[]string{"nobody can decide on changes of more than 50 rows by director: director has approve, but it is their own agent"}},
		{"второй решающий", []string{director, "deputy approve sees=*", "director-agent pg-shop owner=director"}, nil},
		{"второй решающий с отделом агента", []string{director, "deputy approve sees=Руководство", "director-agent pg-shop owner=director department=Руководство"}, nil},
		{"второй не видит отдела агента", []string{director, "deputy approve sees=Склад", "director-agent pg-shop owner=director department=Руководство"},
			[]string{own + "; deputy has approve, but the department Руководство is not in their sees"}},
		{"у второго вышел срок", []string{director, "deputy approve sees=* expires=2020-01-01", "director-agent pg-shop owner=director"},
			[]string{own + "; deputy has approve, but the token has ended"}},
		{"второй — агент", []string{director, "director-agent pg-shop owner=director", "deputy-agent approve owner=director"}, []string{own}},
		{"не решает никто", []string{"ivanov pg-shop", "kim pg-shop", "petrova pg-shop department=Продажи"},
			[]string{"nobody can decide on changes of more than 50 rows by ivanov, kim: nobody on the users list has approve in access"}},
		{"отдел правила", []string{"head approve sees=Продажи", "petrov pg-shop department=Склад", "ivanov pg-shop department=Продажи"},
			[]string{"nobody can decide on changes of more than 50 rows by petrov: head has approve, but the department Склад is not in their sees"}},
		{"у каждой причины своя строка", []string{"head approve,pg-shop department=Склад sees=Склад", "ivanov pg-shop", "kim pg-shop", "petrov pg-shop department=Склад"},
			[]string{"nobody can decide on changes of more than 50 rows by head: head has approve, but it is their own agent",
				`nobody can decide on changes of more than 50 rows by ivanov, kim: head has approve, but the agent has no department, and "*" is not in their sees`}},
		// Кто менять не может или не придёт, о том и речи нет.
		{"только читает", []string{"petrova pg-shop department=Продажи"}, nil},
		{"сервера нет в access", []string{"ivanov llm"}, nil},
		{"срок агента вышел", []string{"ivanov pg-shop expires=2020-01-01"}, nil},
		{"за агента никто не отвечает", []string{"nightly pg-shop owner=gone"}, nil},
	} {
		o := newOffice(t, "")
		o.put(o.cfg.Policy, staffRules)
		o.put(o.cfg.UsersFile, peopleText(c.people...))
		if got := o.warnings(""); strings.Join(got, "\n") != strings.Join(c.want, "\n") {
			t.Errorf("%s:\n%s\nwant\n%s", c.name, strings.Join(got, "\n"), strings.Join(c.want, "\n"))
		}
	}
}

// Агенты из настроек сервера — с тем, кто за них отвечает; своё правило без
// approve_over снимает вопрос; у approve_over 0 решения ждёт любое изменение.
func TestNobodyCanDecideOnAgentsOfTheConfig(t *testing.T) {
	agent := func(name, owner string) string {
		return fmt.Sprintf(`{"name": %q, "token_sha256": "%x", "owner": %q}`, name, sha256.Sum256([]byte(name)), owner)
	}
	o := newOffice(t, `, "agents": [`+agent("ci-bot", "Director")+`, `+agent("nightly", "ivanov")+`]`)
	o.put(o.cfg.Policy, staffRules)
	o.put(o.cfg.UsersFile, peopleText(director, "ivanov pg-shop"))
	want := "nobody can decide on changes of more than 50 rows by ci-bot: director has approve, but it is their own agent"
	if got := o.warnings(""); len(got) != 1 || got[0] != want {
		t.Errorf("%q", got)
	}
	// Новые правила — до того, как они заменят прежние.
	next := filepath.Join(t.TempDir(), "next.json")
	o.put(next, strings.Replace(staffRules, `"rules": [`, `"rules": [
	  {"service": "pg-shop", "who": "ci", "access": "write", "row_limit": 100, "window_rows": 1000, "window": "1h"},`, 1))
	o.put(next, strings.Replace(readFile(t, next), `"groups": [`, `"groups": [{"name": "ci", "people": ["ci-bot"]}, `, 1))
	if got := o.warnings(next); len(got) != 0 {
		t.Errorf("a rule without approve_over: %q", got)
	}
	o.put(next, strings.Replace(staffRules, `"approve_over": 50`, `"approve_over": 0`, 1))
	if got := o.warnings(next); len(got) != 1 || !strings.HasPrefix(got[0], "nobody can decide on changes by ci-bot: ") {
		t.Errorf("every change waits: %q", got)
	}
	// У системы с HTTP API порог больше нуля не спросит никого, ноль — всех.
	rules, err := loadRules(o.cfg.Policy, "pg-shop", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	every, err := loadRules(next, "pg-shop", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	people, err := loadPeople(o.cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	web := *o.cfg
	web.System = "http"
	if got := undecided(&web, rules.Rules(), people); len(got) != 0 {
		t.Errorf("a system with an HTTP API, approve_over 50: %q", got)
	}
	if got := undecided(&web, every.Rules(), people); len(got) != 2 {
		t.Errorf("a system with an HTTP API, approve_over 0: %q", got)
	}
	if got := undecided(o.cfg, rules.Rules(), nil); got != nil {
		t.Errorf("a server without the users list: %q", got)
	}
}

// Списка не прочесть — с -rules об этом строка, а новые правила проверены и так.
func TestNobodyCanDecideWithoutTheList(t *testing.T) {
	o := newOffice(t, "")
	o.put(o.cfg.Policy, staffRules)
	run := func(file string) (int, string, string) {
		var out, errs bytes.Buffer
		code := checkRules(o.cfg, file, &out, &errs)
		return code, out.String(), errs.String()
	}
	const note = "note: whether somebody can decide on the changes is not checked: "
	code, out, errs := run(o.cfg.Policy)
	if code != 0 || errs != "" || !strings.Contains(out, note) || strings.Contains(out, "warning:") {
		t.Errorf("no list, -rules: %d %s%s", code, out, errs)
	}
	if code, out, _ := run(""); code != 0 || strings.Contains(out, note) || !strings.Contains(out, "note: users_file is not checked") {
		t.Errorf("no list: it is said once: %d %s", code, out)
	}
	o.put(o.cfg.UsersFile, `{"users": [`)
	if code, out, _ := run(o.cfg.Policy); code != 0 || !strings.Contains(out, note) {
		t.Errorf("a broken list, -rules: %d %s", code, out)
	}
	// Без одобрений список сотрудников новым правилам ни к чему.
	o.cfg.Approvals = nil
	o.put(o.cfg.Policy, strings.Replace(staffRules, `"approve_over": 50, `, "", 1))
	if code, out, _ := run(o.cfg.Policy); code != 0 || strings.Contains(out, "note:") {
		t.Errorf("a server without approvals: %d %s", code, out)
	}
}

// Запуск говорит то же в журнале — и сервер работает: одобрять некому, но
// читать и менять понемногу агентам это не мешает.
func TestStartsWithNobodyToDecide(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := httpConfig(t, "http://127.0.0.1:1", strings.Replace(writeRule, `"row_limit": 1,`, `"row_limit": 1, "approve_over": 0,`, 1),
		`, "approvals": {"receipts": "decisions.jsonl", "gateway_key": "`+hex.EncodeToString(pub)+`"}`)
	text := strings.Replace(readFile(t, path), `"agent": "sales-bot"`, `"listen": "127.0.0.1:0", "users_file": "users.json"`, 1)
	for name, body := range map[string]string{path: text, filepath.Join(filepath.Dir(path), "users.json"): peopleText(director, "director-agent crm owner=director", "ivanov crm")} {
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	logs := &syncBuffer{}
	cmd := program(t, "-config", path)
	cmd.Stderr = logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	for end := time.Now().Add(20 * time.Second); !strings.Contains(logs.String(), "esmcp is listening"); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the server does not start:\n%s", logs)
		}
	}
	for _, want := range []string{`level=WARN msg="nobody can decide on changes by director-agent: director has approve, but it is their own agent"`, `level=WARN msg="a change that nobody can decide on waits 24 hours and is closed.`} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("no %q in\n%s", want, logs)
		}
	}
}

// ⭐ Три примера справки (docs/approvals.md, «A small company») — такие, какими
// их скопируют: люди из команд esgate users add, правила из блока JSON. В каждом
// о любом изменении есть кому решить, агент директора в пределах, о которых
// сказано, а предупреждение в тексте — то, что программа и печатает.
func TestSmallCompanyInTheDocs(t *testing.T) {
	page := strings.ReplaceAll(readFile(t, "../../docs/approvals.md"), "\r\n", "\n")
	_, page, _ = strings.Cut(page, "\n## A small company\n")
	page, _, _ = strings.Cut(page, "\n## ")
	block := func(text, lang string) string {
		_, rest, found := strings.Cut(text, "```"+lang+"\n")
		body, _, closed := strings.Cut(rest, "```")
		if !found || !closed {
			t.Fatalf("no block %s in\n%s", lang, text)
		}
		return body
	}
	// people — строки списка по командам: -agent-access заводит и агента.
	people := func(commands string) []string {
		var out []string
		for line := range strings.Lines(commands) {
			f := strings.Fields(strings.ReplaceAll(line, `"`, ""))
			if len(f) == 0 {
				continue
			}
			if strings.Join(f[:4], " ") != "sudo esgate users add" {
				t.Fatalf("the command: %s", line)
			}
			v := map[string]string{}
			for i := 4; i+1 < len(f); i += 2 {
				v[f[i]] = f[i+1]
			}
			out = append(out, v["-name"]+" "+v["-access"]+" sees="+v["-sees"])
			if a := v["-agent-access"]; a != "" {
				out = append(out, v["-name"]+"-agent "+a+" owner="+v["-name"])
			}
		}
		return out
	}
	ways := strings.Split(page, "\n**")[1:]
	const staff, own = "write: 500 rows an action and more than 50 with a person's approval, 1000 rows in 1h", "write: 100 rows an action, 300 rows in 1h"
	var offices []*office
	for i, want := range []map[string][2]string{
		{"director-agent": {staff, "petrova"}, "ivanov": {staff, "director, petrova"}, "kim": {staff, "director, petrova"}},
		{"director-agent": {own, ""}, "ivanov": {staff, "director"}, "kim": {staff, "director"}},
		{"ivanov": {staff, "director"}, "kim": {staff, "director"}},
	} {
		if !strings.HasPrefix(ways[i], fmt.Sprintf("%d. ", i+1)) {
			t.Fatalf("not the way %d: %s", i+1, ways[i])
		}
		o := newOffice(t, "")
		offices = append(offices, o)
		o.put(o.cfg.Policy, block(ways[i], "json"))
		o.put(o.cfg.UsersFile, peopleText(append(people(block(ways[i], "sh")), "ivanov llm,pg-shop", "kim llm,pg-shop")...))
		if w := o.warnings(""); len(w) != 0 {
			t.Errorf("way %d: %q", i+1, w)
		}
		rules, err := loadRules(o.cfg.Policy, "pg-shop", true, nil)
		if err != nil {
			t.Fatal(err)
		}
		list, err := loadPeople(o.cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range list.People() {
			w, agent := want[e.Name]
			if e.Allowed != agent {
				t.Errorf("way %d: %s comes to the server: %v", i+1, e.Name, e.Allowed)
			}
			if !agent {
				continue
			}
			g := rules.Rules().Grant(policy.Person{Name: e.Name})
			who, _ := approval.NewDeciders(list.People(), users.Approve).About(e.Name, e.Owner)
			if !g.Approve {
				who = nil
			}
			if text := policy.GrantText(g); !strings.HasPrefix(text, w[0]+", 10 actions a minute") || strings.Join(who, ", ") != w[1] {
				t.Errorf("way %d, %s: %s, decides %q; want %s, %q", i+1, e.Name, text, who, w[0], w[1])
			}
		}
	}
	// Агент директора — в staff первого примера, а решает один директор.
	alone := offices[1]
	alone.put(alone.cfg.Policy, block(ways[0], "json"))
	var out, errs bytes.Buffer
	if code := checkRules(alone.cfg, "", &out, &errs); code != 0 {
		t.Fatalf("code %d: %s", code, errs.String())
	}
	if warned := block(ways[3], "text"); !strings.HasSuffix(out.String(), "\n"+warned) {
		t.Errorf("the page shows\n%s\nand the program says\n%s", warned, out.String())
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
