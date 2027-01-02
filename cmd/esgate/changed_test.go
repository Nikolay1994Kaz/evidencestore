package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
	"github.com/Nikolay1994Kaz/evidencestore/internal/llmgate"
	"github.com/Nikolay1994Kaz/evidencestore/internal/metrics"
	"github.com/Nikolay1994Kaz/evidencestore/internal/setlog"
	"github.com/Nikolay1994Kaz/evidencestore/internal/users"
)

// settings — квитанции о смене правил и людей в файле шлюза, по порядку; все квитанции файла —
// подписанные звенья одной цепочки.
func settings(t *testing.T, cfg *Config) (out []setlog.Body, actions []string) {
	t.Helper()
	key, err := gateway.LoadKey(cfg.Key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(cfg.Receipts)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		t.Fatal(err)
	}
	prev := gateway.Genesis
	for line := range bytes.Lines(raw) {
		r, err := gateway.ParseReceipt(bytes.TrimSpace(line))
		if err != nil || r.Verify(key.Public().(ed25519.PublicKey)) != nil || r.Prev != prev {
			t.Fatalf("not the next receipt of the gateway: %v %s", err, line)
		}
		prev = r.Hash
		if r.Step != setlog.Step {
			continue
		}
		var b setlog.Body
		if err := json.Unmarshal(r.Body, &b); err != nil {
			t.Fatal(err)
		}
		out, actions = append(out, b), append(actions, r.Action)
	}
	return out, actions
}

// ⭐ П. 165: работающий шлюз пишет в свою цепочку, что поменялось в списке людей и в правилах, —
// командой, с именем и самой командой, и руками, — без единого запроса; запросы между тем идут.
// Перезапуск прежнего не повторяет.
func TestTheGatewayRecordsChanges(t *testing.T) {
	old := settingsEvery
	settingsEvery = 20 * time.Millisecond
	t.Cleanup(func() { settingsEvery = old })
	t.Setenv("SUDO_USER", "akhmetov")
	path, tokens := startBench(t)
	var cfg *Config
	log := &syncLog{}
	run := func() (g *llmgate.Gateway, stop func()) {
		var gc llmgate.Config
		cfg, gc = started(t, path)
		l := slog.New(slog.NewTextHandler(log, nil))
		ctx, cancel := context.WithCancel(context.Background())
		ln, g, err := open(cfg, gc, l)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- serve(ctx, cfg, ln, nil, g, nil, l) }()
		return g, func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("the gateway: %v", err)
			}
		}
	}
	wait := func(n int) []setlog.Body {
		t.Helper()
		for until := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			if got, _ := settings(t, cfg); len(got) >= n {
				return got
			}
			if time.Now().After(until) {
				t.Fatalf("no receipt of the change:\n%s", log)
			}
		}
	}
	g, stop := run()
	wait(2)
	got, actions := settings(t, cfg)
	if !got[0].First || !got[1].First || actions[0] != setlog.ActionPeople || actions[1] != setlog.ActionRules || got[0].Count != 2 || got[1].Count != 1 {
		t.Errorf("the first look: %+v %v", got, actions)
	}
	dir := filepath.Dir(path)
	var errs bytes.Buffer
	if code := usersCmd([]string{"access", "-file", filepath.Join(dir, "users.json"), "-name", "petrova", "-access", "llm,pg-shop"}, nil, io.Discard, &errs, time.Now); code != 0 {
		t.Fatalf("esgate users access: %d %s", code, &errs)
	}
	if b := wait(3)[2]; b.What != setlog.People || b.Hand || b.Stopped || len(b.By) != 1 || b.By[0].Name != "akhmetov" || b.By[0].With != "esgate users access" || len(b.Changes) != 1 || b.Changes[0].Person != "petrova" ||
		!strings.Contains(string(b.Changes[0].Now), `"pg-shop"`) || strings.Contains(string(b.Changes[0].Now), "token") {
		t.Errorf("a command: %+v", b)
	}
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 30 * time.Second}
	if code, body := answer(client, cfg.Listen, tokens[0]); code != 200 {
		t.Fatalf("a request meanwhile: %d %s", code, body)
	}
	// Правила написал скрипт: записку о них оставляет esgate changed.
	rules := filepath.Join(dir, "rules.json")
	was, err := os.ReadFile(rules)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rules, []byte(`{"rules": [{"service": "llm", "who": "*", "route": "/llm", "limit": "3/day"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	before := filepath.Join(t.TempDir(), "rules.before")
	if err := os.WriteFile(before, was, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := changedCmd([]string{"-file", rules, "-was", before, "-with", "install-chat.sh"}, &errs); code != 0 {
		t.Fatalf("esgate changed: %d %s", code, &errs)
	}
	if b := wait(4)[3]; b.What != setlog.Rules || b.Hand || len(b.By) != 1 || b.By[0].With != "install-chat.sh" || len(b.Changes) != 1 || b.Changes[0].Rule != 1 || !strings.Contains(string(b.Changes[0].Was), "2/day") {
		t.Errorf("a script: %+v", b)
	}
	// Счёт шлюз ведёт сразу за квитанцией, а не раньше неё: его и ждать.
	for _, line := range []string{`esgate_settings_changes_total{what="people"} 2`, `esgate_settings_changes_total{what="rules"} 2`} {
		for until := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			var page bytes.Buffer
			if err := metrics.Write(&page, g.Metrics()); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(page.String(), line+"\n") {
				break
			}
			if time.Now().After(until) {
				t.Errorf("no %q among the metrics", line)
				break
			}
		}
	}
	stop()
	_, stop = run()
	time.Sleep(10 * settingsEvery)
	stop()
	if got, _ := settings(t, cfg); len(got) != 4 {
		t.Errorf("after a restart: %d receipts", len(got))
	}
}

// Команда записки: без файла или без слов о себе — отказ; файла нет — тоже.
func TestChangedUsage(t *testing.T) {
	var errs bytes.Buffer
	for _, args := range [][]string{nil, {"-file", "x"}, {"-with", "x"}, {"-file", "x", "-with", "y", "z"}, {"-nope"}} {
		if code := changedCmd(args, &errs); code != 2 {
			t.Errorf("%q: %d", args, code)
		}
	}
	errs.Reset()
	if code := changedCmd([]string{"-file", filepath.Join(t.TempDir(), "rules.json"), "-with", "y"}, &errs); code != 1 || !strings.Contains(errs.String(), "error:") {
		t.Errorf("no file: %d %s", code, &errs)
	}
	// Записка с -was говорит, каким файл был до скрипта; без копии или без -was — нет.
	dir := t.TempDir()
	rules, before := filepath.Join(dir, "rules.json"), filepath.Join(dir, "before")
	for path, text := range map[string]string{rules: "new", before: "old"} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if code := changedCmd([]string{"-file", rules, "-was", before + ".gone", "-with", "y"}, &errs); code != 1 {
		t.Errorf("no copy: %d", code)
	}
	if _, err := os.Stat(rules + ".by"); !os.IsNotExist(err) {
		t.Errorf("no copy, and there is a note: %v", err)
	}
	for _, args := range [][]string{{"-file", rules, "-was", before, "-with", "y"}, {"-file", rules, "-with", "y"}} {
		if code := changedCmd(args, &errs); code != 0 {
			t.Errorf("%q: %d %s", args, code, &errs)
		}
	}
	raw, err := os.ReadFile(rules + ".by")
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	const old = `"was":"cba06b5736faf67e54b07b561eae94395e774c517a7d910a54369e1263ccfbd4"` // SHA-256 слова old
	if err != nil || len(lines) != 2 || !strings.Contains(lines[0], old) || strings.Contains(lines[1], `"was"`) {
		t.Errorf("the notes: %s, %v", raw, err)
	}
}

// Записки пишут по одному: пока список людей правит другая команда, эта ждёт.
func TestChangedWaitsForTheOther(t *testing.T) {
	rules := filepath.Join(t.TempDir(), "rules.json")
	if err := os.WriteFile(rules, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	unlock, err := users.Lock(rules, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	go func() { done <- changedCmd([]string{"-file", rules, "-with", "y"}, io.Discard) }()
	select {
	case code := <-done:
		t.Errorf("the other still holds the file: %d", code)
		unlock()
		return
	case <-time.After(300 * time.Millisecond):
	}
	unlock()
	if code := <-done; code != 0 {
		t.Errorf("the other is done: %d", code)
	}
}

// Записка не легла — команда всё равно сделала, что просили, и говорит об этом.
func TestACommandWithoutItsNote(t *testing.T) {
	path, _ := startBench(t)
	file := filepath.Join(filepath.Dir(path), "users.json")
	if err := os.Mkdir(file+".by", 0o700); err != nil {
		t.Fatal(err)
	}
	var errs bytes.Buffer
	if code := usersCmd([]string{"revoke", "-file", file, "-name", "petrova"}, nil, io.Discard, &errs, time.Now); code != 0 || !strings.Contains(errs.String(), "who made this change could not be written down") {
		t.Errorf("%d %s", code, &errs)
	}
	raw, _ := os.ReadFile(file)
	if strings.Contains(string(raw), "petrova") {
		t.Errorf("the list: %s", raw)
	}
	// Ничего не поменяла — и записки нет.
	os.Remove(file + ".by")
	usersCmd([]string{"list", "-file", file}, nil, io.Discard, &errs, time.Now)
	if _, err := os.Stat(file + ".by"); !os.IsNotExist(err) {
		t.Errorf("a note of a command that only reads: %v", err)
	}
}
