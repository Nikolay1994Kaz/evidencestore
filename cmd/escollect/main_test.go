package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/collector"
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
