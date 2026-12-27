package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/collector"
	"github.com/Nikolay1994Kaz/evidencestore/internal/pki"
)

// Шаг 3.1: один процесс — один журнал; у службы без настройки — рядом с
// файлом настроек, а не в stderr, которого у неё никто не видит.
func TestOneLog(t *testing.T) {
	same := []*collector.Config{{Log: "/var/log/escollect.log"}, {Log: "/var/log/escollect.log"}}
	if got, err := oneLog(same); err != nil || got != "/var/log/escollect.log" {
		t.Fatalf("one log: %q %v", got, err)
	}
	if _, err := oneLog([]*collector.Config{{Log: "a.log"}, {Log: "b.log"}}); err == nil || !strings.Contains(err.Error(), "log differs") {
		t.Fatalf("two logs: %v", err)
	}
	if got, err := oneLog([]*collector.Config{{}}); err != nil || got != "" {
		t.Fatalf("no log: %q %v", got, err)
	}
}

func TestServiceLog(t *testing.T) {
	cfg := filepath.Join("C:", "ProgramData", "escollect", "web1.json")
	if got := serviceLog(true, "", cfg); got != filepath.Join(filepath.Dir(cfg), "escollect.log") {
		t.Errorf("a service without log: %s", got)
	}
	if got := serviceLog(true, "/x/c.log", cfg); got != "/x/c.log" {
		t.Errorf("a service with log: %s", got)
	}
	if got := serviceLog(false, "", cfg); got != "" {
		t.Errorf("by hand without log: %q, want stderr", got)
	}
}

// Журнал в файле: каталог создаётся, строки дописываются, отказ (fail) —
// туда же, строкой как есть.
func TestOpenLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log", "escollect.log")
	log, err := openLog(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { logFile.Close(); fileLog, logFile = nil, nil })
	log.Info("first")
	log.Info("second")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(data); strings.Count(got, "\n") != 2 || !strings.Contains(got, "msg=first") || !strings.Contains(got, "msg=second") {
		t.Fatalf("log: %q", got)
	}
	if fileLog == nil || logFile == nil {
		t.Fatal("fail would not find the log")
	}
	// Перезапуск дописывает, а не пишет поверх.
	logFile.Close()
	log, err = openLog(path)
	if err != nil {
		t.Fatal(err)
	}
	log.Info("third")
	data, _ = os.ReadFile(path)
	if got := string(data); strings.Count(got, "\n") != 3 || !strings.Contains(got, "msg=first") || !strings.Contains(got, "msg=third") {
		t.Fatalf("log after a restart: %q", got)
	}
}

// escollect -restored: каждый источник готовится сам по себе, для каждого —
// команда оператору хранилища с его новой эпохой; тот, у которого не вышло,
// назван, и остальных не держит. С хранилищем из той же копии команд нет.
func TestGoOn(t *testing.T) {
	dir := t.TempDir()
	ca, err := pki.NewCA("ca")
	if err != nil {
		t.Fatal(err)
	}
	if err := pki.WriteCert(filepath.Join(dir, "ca.crt"), ca.Cert); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"esgate", "esapprove"} {
		cl, err := ca.Client(n)
		if err != nil {
			t.Fatal(err)
		}
		cl.Write(dir, n)
	}
	key := strings.Repeat("A", 43)
	conf := fmt.Sprintf(`{"server":"https://127.0.0.1:1","ca":"ca.crt","store_key":%q,"sources":[
		{"cert":"esgate.crt","key":"esgate.key","spool_dir":"spool/esgate","glob":"gate.jsonl*","from_start":true},
		{"cert":"none.crt","key":"none.key","spool_dir":"spool/none","glob":"none.jsonl*","from_start":true},
		{"cert":"esapprove.crt","key":"esapprove.key","spool_dir":"spool/esapprove","glob":"decisions.jsonl*","from_start":true}]}`, key)
	path := filepath.Join(dir, "receipts.json")
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgs, err := collector.LoadConfigs(path)
	if err != nil {
		t.Fatal(err)
	}
	how := collector.Restore{Copied: time.Now().Add(-time.Hour).UTC()}
	var out bytes.Buffer
	if err := goOn(cfgs, how, &out); err == nil || !strings.HasPrefix(err.Error(), "1 of 3 sources") {
		t.Fatalf("источник без сертификата: %v", err)
	}
	want := "the copy: " + how.Copied.Local().Format("2006-01-02 15:04:05 -07:00") + " by the clock of this machine\n"
	for _, n := range []string{"esgate", "none", "esapprove"} {
		if n == "none" {
			i := strings.Index(out.String(), "none: cannot go on: ")
			if i < 0 {
				t.Fatalf("источник, у которого не вышло, не назван:\n%s", out.String())
			}
			line, _, _ := strings.Cut(out.String()[i:], "\n")
			want += line + "\n"
			continue
		}
		var e struct{ Epoch string }
		data, err := os.ReadFile(filepath.Join(dir, "spool", n, "epoch.json"))
		if err == nil {
			err = json.Unmarshal(data, &e)
		}
		if err != nil || len(e.Epoch) != 32 {
			t.Fatalf("%s: эпоха %q, %v", n, e.Epoch, err)
		}
		want += fmt.Sprintf("%s: goes on from the copy, which knows 0 of its records\n  on the store's machine: evidencestore sources bind -source %s -epoch %s\n", n, n, e.Epoch)
	}
	if out.String() != want {
		t.Fatalf("вывод:\n%s\nждали:\n%s", out.String(), want)
	}
	out.Reset()
	how.WithStore = true
	if err := goOn(cfgs[:1], how, &out); err != nil || strings.Contains(out.String(), "sources bind") || !strings.Contains(out.String(), "\nesgate: ") {
		t.Fatalf("хранилище из той же копии: %v\n%s", err, out.String())
	}
}
