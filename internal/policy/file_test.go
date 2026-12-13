package policy

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// logBuf — журнал, который читает тест.
type logBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logBuf) count(s string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.buf.String(), s)
}

const (
	v1 = `{"rules": [{"service": "llm", "who": "*", "route": "/local"}]}`
	v2 = `{"groups": [{"name": "pilots", "people": ["nikolay"]}], "rules": [
  {"service": "llm", "who": "pilots", "route": "/cloud", "limit": "50/day", "private": "local"},
  {"service": "llm", "who": "*", "route": "/local"}]}`
)

// ⭐ Замена файла идёт в работу при вопросе к правилам, не раньше Every
// после прошлой сверки; битая версия — нет: в работе прежняя, причина — в
// журнал одной строкой, сколько бы сверок её ни повторили; починили —
// новая версия в работе, и журнал называет её целиком.
func TestFileReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.json")
	if err := os.WriteFile(path, []byte(v1), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	log := &logBuf{}
	f, err := Load(path, Options{Service: "llm", Log: slog.New(slog.NewTextHandler(log, nil)), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	first := f.Rules().Version()
	if log.count("rules loaded") != 1 || log.count(first) != 1 || log.count(`own="[{\"n\":1,\"route\":\"/local\",\"who\":\"*\"}]"`) != 1 {
		t.Errorf("load log:\n%s", log.buf.String())
	}
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	write(v2)
	now = now.Add(Every - time.Second)
	if f.Rules().Version() != first {
		t.Fatal("the file is read again before Every")
	}
	now = now.Add(time.Second)
	if got := f.Rules(); got.Version() == first || len(got.Own()) != 2 {
		t.Fatalf("not reloaded: %s", got.Version())
	}
	second := f.Rules().Version()
	if log.count("rules changed") != 1 || log.count("previous="+first[:12]) != 1 || log.count(second) != 1 {
		t.Errorf("change log:\n%s", log.buf.String())
	}
	// Следующая сверка — снова через Every, не при каждом вопросе.
	write(v1)
	if f.Rules().Version() != second {
		t.Fatal("the file is read again right after a reload")
	}
	write(v2)

	for i := 0; i < 3; i++ {
		write(`{"rules": [{"service": "llm", "who": "nobody", "route": "/cloud"}]}`)
		now = now.Add(Every)
		if f.Rules().Version() != second {
			t.Fatal("a broken version went into use")
		}
	}
	if n := log.count("rules not reloaded: the previous version stays in use"); n != 1 {
		t.Errorf("%d lines of the broken version; want 1:\n%s", n, log.buf.String())
	}
	if log.count(`who \"nobody\": no such group`) != 1 {
		t.Errorf("the reason is not in the log:\n%s", log.buf.String())
	}
	// Другая ошибка — своя строка.
	os.Remove(path)
	now = now.Add(Every)
	if f.Rules().Version() != second || log.count("rules not reloaded") != 2 {
		t.Errorf("a missing file:\n%s", log.buf.String())
	}
	// Вернули ту же версию — правила не менялись, журнал говорит, что
	// файл снова читается.
	write(v2)
	now = now.Add(Every)
	if f.Rules().Version() != second || log.count("rules read again: the version in use did not change") != 1 || log.count("rules changed") != 1 {
		t.Errorf("the same version back:\n%s", log.buf.String())
	}
}

// Проверка службы (у шлюза — маршруты) идёт и при загрузке, и при каждой
// замене: версия, её не прошедшая, в работу не идёт.
func TestFileCheck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	os.WriteFile(path, []byte(v2), 0o600)
	noCloud := func(r *Rules) error {
		for _, x := range r.Own() {
			if x.Route == "/cloud" {
				return errors.New("no route /cloud")
			}
		}
		return nil
	}
	if _, err := Load(path, Options{Service: "llm", Check: noCloud}); err == nil || !strings.Contains(err.Error(), "no route /cloud") || !strings.Contains(err.Error(), path) {
		t.Fatalf("load: %v", err)
	}
	os.WriteFile(path, []byte(v1), 0o600)
	now := time.Now()
	f, err := Load(path, Options{Service: "llm", Check: noCloud, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, []byte(v2), 0o600)
	now = now.Add(Every)
	if len(f.Rules().Own()) != 1 {
		t.Fatal("a version that fails the check went into use")
	}
}

// Файла нет, файл битый — служба не запускается, ошибка называет файл.
func TestLoadFails(t *testing.T) {
	dir := t.TempDir()
	if _, err := Load(filepath.Join(dir, "none.json"), Options{Service: "llm"}); err == nil {
		t.Error("a missing file is taken")
	}
	path := filepath.Join(dir, "rules.json")
	os.WriteFile(path, []byte(`{"rules": [}`), 0o600)
	if _, err := Load(path, Options{Service: "llm"}); err == nil || !strings.Contains(err.Error(), path) {
		t.Errorf("broken: %v", err)
	}
	// Предел размера — и у файла, который растёт после проверки длины.
	os.WriteFile(path, append([]byte(v1), bytes.Repeat([]byte(" "), MaxFile)...), 0o600)
	if _, err := Load(path, Options{Service: "llm"}); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("too large: %v", err)
	}
}

// Вопросы к правилам из многих запросов сразу: сверку ведёт один, прочие
// берут версию в работе (go test -race).
func TestFileConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	os.WriteFile(path, []byte(v1), 0o600)
	var mu sync.Mutex
	now := time.Now()
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	f, err := Load(path, Options{Service: "llm", Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if r := f.Rules(); r == nil || r.Decide(Person{Name: "x"}, "/local").Rule == 0 {
					t.Error("no rule")
					return
				}
			}
		}()
	}
	for j := 0; j < 20; j++ {
		body := v1
		if j%2 == 1 {
			body = v2
		}
		os.WriteFile(path, []byte(body), 0o600)
		mu.Lock()
		now = now.Add(Every)
		mu.Unlock()
	}
	wg.Wait()
}
