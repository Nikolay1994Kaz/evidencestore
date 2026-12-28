package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// esmcp -check говорит, кого чат здесь назовёт: по почте и только тех, кому сюда
// можно; кого назвать нечем — тоже. Служба без этого сервера в access и служба с
// вышедшим сроком никого не приводят.
func TestCheckSaysWhomTheChatCanName(t *testing.T) {
	const from = `: `
	chat := "webui pg-shop vouches=X-OpenWebUI-User-Email"
	for _, c := range []struct {
		name   string
		people []string
		want   string
	}{
		{"no chat", []string{"ivanov pg-shop email=ivanov@office.example"}, ""},
		{"the chat may not use this server", []string{"ivanov pg-shop email=ivanov@office.example", "webui llm vouches=X-OpenWebUI-User-Email"}, ""},
		{"its term ended", []string{"ivanov pg-shop email=ivanov@office.example", chat + " expires=2020-01-01"}, ""},
		{"everybody has an email", []string{"ivanov pg-shop email=ivanov@office.example", chat},
			"service webui names the person behind each call by email in X-OpenWebUI-User-Email, from 127.0.0.1, 10.0.0.0/24" + from + "it can name ivanov"},
		{"some have none", []string{"ivanov pg-shop email=ivanov@office.example", "kim pg-shop", "petrova pg-shop", chat,
			"nightly pg-shop owner=kim", "sidorov llm", "ermek pg-shop expires=2020-01-01"},
			"service webui names the person behind each call by email in X-OpenWebUI-User-Email, from 127.0.0.1, 10.0.0.0/24" + from + "it can name ivanov; not kim, petrova, without an email on the users list"},
		{"nobody has one", []string{"kim pg-shop", chat},
			"service webui names the person behind each call by email in X-OpenWebUI-User-Email, from 127.0.0.1, 10.0.0.0/24" + from + "it can name nobody, because nobody who may use this server has an email on the users list"},
	} {
		o := newOffice(t, "")
		o.put(o.cfg.Policy, staffRules)
		o.put(o.cfg.UsersFile, strings.ReplaceAll(peopleText(c.people...), `"vouches"`, `"from": ["127.0.0.1", "10.0.0.0/24"], "vouches"`))
		var out, errs bytes.Buffer
		if code := checkRules(o.cfg, "", &out, &errs); code != 0 {
			t.Fatalf("%s: code %d\n%s%s", c.name, code, out.String(), errs.String())
		}
		var got []string
		for line := range strings.Lines(out.String()) {
			if strings.HasPrefix(line, "service ") {
				got = append(got, strings.TrimSpace(line))
			}
		}
		if strings.Join(got, "\n") != c.want {
			t.Errorf("%s:\n%s\nwant\n%s", c.name, strings.Join(got, "\n"), c.want)
		}
	}
}

// Служба, которая называет людей, сама здесь ничего не меняет: о том, что её
// изменения некому разрешить, не говорится.
func TestNobodyDecidesForTheChatItself(t *testing.T) {
	o := newOffice(t, "")
	o.put(o.cfg.Policy, `{"rules": [{"service": "pg-shop", "who": "*", "access": "write", "row_limit": 500, "approve_over": 50, "window_rows": 1000, "window": "1h"}]}`)
	o.put(o.cfg.UsersFile, strings.Replace(peopleText("ivanov pg-shop email=ivanov@office.example", "director approve sees=*", "deputy approve,pg-shop sees=*", "webui pg-shop vouches=X-OpenWebUI-User-Email"),
		`"vouches"`, `"from": ["127.0.0.1"], "vouches"`, 1))
	if got := o.warnings(""); len(got) != 0 {
		t.Errorf("%q", got)
	}
	// А того, кого решить некому, — по-прежнему: director здесь никого не видит.
	o.put(o.cfg.UsersFile, strings.Replace(peopleText("ivanov pg-shop email=ivanov@office.example", "director approve", "webui pg-shop vouches=X-OpenWebUI-User-Email"),
		`"vouches"`, `"from": ["127.0.0.1"], "vouches"`, 1))
	if got := o.warnings(""); len(got) != 1 || !strings.Contains(got[0], "by ivanov: ") || strings.Contains(got[0], "webui") {
		t.Errorf("%q", got)
	}
}

// ⭐ Весь путь настоящей программой (п. 156): esmcp у системы с HTTP API, список
// сотрудников, правила по отделам и чат, у которого на всех один токен. Отдел
// продаж меняет, поддержка только читает, предел человека один на чат и на его
// Claude Code, а кого в списке нет — к тому и правило «всем» не относится.
func TestTheProgramAndTheChat(t *testing.T) {
	crm := newDeals(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := l.Addr().String()
	l.Close()
	config := httpConfig(t, crm.srv.URL, `{"groups": [{"name": "sales", "departments": ["Sales"]}], "rules": [
	  {"service": "crm", "who": "sales", "access": "write", "row_limit": 1, "window_rows": 2, "window": "1h"},
	  {"service": "crm", "who": "*", "access": "read"}]}`, "")
	raw, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(config)
	for path, text := range map[string]string{
		config: strings.Replace(string(raw), `"agent": "sales-bot"`, `"listen": "`+listen+`", "users_file": "users.json"`, 1),
		filepath.Join(dir, "users.json"): strings.Replace(peopleText("ivanov crm email=ivanov@office.example department=Sales", "petrova crm email=petrova@office.example department=Support",
			"webui llm,crm vouches=X-OpenWebUI-User-Email domain=office.example"), `"vouches"`, `"from": ["127.0.0.1"], "vouches"`, 1),
	} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p, logs := program(t, "-config", config), &syncBuffer{}
	p.Stderr = logs
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { p.Process.Kill(); p.Wait() }()
	client := &http.Client{Timeout: 10 * time.Second}
	call := func(token, email, tool, args string) (int, string) {
		req, _ := http.NewRequest("POST", "http://"+listen+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+tool+`","arguments":`+args+`}}`))
		req.Header.Set("Authorization", "Bearer token of "+token)
		if email != "" {
			req.Header.Set("X-OpenWebUI-User-Email", email)
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	const read, change = `{"id":410}`, `{"id":410,"fields":{"stage":"%s"},"reason":"asked in the chat"}`
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if code, _ := call("webui", "ivanov@office.example", "get_deal", read); code == 200 {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("the server does not answer: %d\n%s", code, logs)
		}
	}
	for _, x := range []struct {
		name, token, email, tool, args string
		code                           int
		says                           string
	}{
		{"sales, from the chat", "webui", "Ivanov@office.example", "update_deal", fmt.Sprintf(change, "WON"), 200, `\"outcome\":\"committed\"`},
		{"support, from the chat", "webui", "petrova@office.example", "update_deal", fmt.Sprintf(change, "LOSE"), 200, "rule 2 lets petrova only read here"},
		{"support reads", "webui", "petrova@office.example", "get_deal", read, 200, "WON"},
		{"sales, with their own token", "ivanov", "", "update_deal", fmt.Sprintf(change, "PREPARATION"), 200, `\"outcome\":\"committed\"`},
		{"sales, over their own limit", "webui", "ivanov@office.example", "update_deal", fmt.Sprintf(change, "NEW"), 200, "2"},
		{"nobody on the list", "webui", "guest@office.example", "get_deal", read, 403, "nobody on the users list has this email"},
		{"nobody named", "webui", "", "get_deal", read, 403, "webui did not name the person"},
	} {
		if code, answer := call(x.token, x.email, x.tool, x.args); code != x.code || !strings.Contains(answer, x.says) {
			t.Errorf("%s: %d %s\nwant %d %q", x.name, code, answer, x.code, x.says)
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, "receipts", "receipts.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for line := range strings.Lines(string(data)) {
		r, err := gateway.ParseReceipt([]byte(strings.TrimSpace(line)))
		if err != nil {
			t.Fatal(err)
		}
		var a gateway.Action
		json.Unmarshal(r.Body, &a)
		got = append(got, strings.Join([]string{a.Agent, a.Via, a.Outcome, a.Cause, fmt.Sprint(a.Policy.Rule)}, "/"))
	}
	want := []string{"ivanov/webui/pending//1", "ivanov/webui/committed//1", "petrova/webui/refused/read-only/2", "ivanov//pending//1", "ivanov//committed//1", "ivanov/webui/refused/window-rows/1"}
	if !slices.Equal(got, want) || crm.updates != 2 {
		t.Errorf("receipts %q, want %q; %d changes reached the CRM", got, want, crm.updates)
	}
	if t.Failed() {
		t.Logf("%s", logs)
	}
}
