package collector

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/collector/progress"
)

// sentNow — что говорит progress (шлюз чистит по нему повёрнутые файлы
// квитанций, шаг 2.4) о файле path по spool_dir сборщика.
func sentNow(t *testing.T, r *rig, path string) bool {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s, err := progress.Read(r.cfg.SpoolDir)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := s.Sent(f)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

// ⭐ Шаг 2.4 (DECISIONS, п. 82): повёрнутый файл под маской progress
// называет отправленным, только когда хранилище подтвердило всё, что в нём
// было, — по состоянию настоящего сборщика, и номер файла у них один. Файл,
// удалённый после этого, сборщик забывает без пропуска номера.
func TestProgressSaysSentOnlyWhenTheStoreHasIt(t *testing.T) {
	r := newRig(t)
	r.cfg.File, r.cfg.Glob = "", filepath.Join(r.logDir, "gate.jsonl*")
	if err := r.cfg.validate(); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(r.logDir, "gate.jsonl")
	appendLines(t, log, "r1\n", "r2\n")
	c := r.collector(t)
	if _, err := c.ReadOnce(); err != nil { // прочитано, не отправлено
		t.Fatal(err)
	}
	rotated := log + ".20261208-090000"
	if err := os.Rename(log, rotated); err != nil {
		t.Fatal(err)
	}
	appendLines(t, log, "r3\n")
	if sentNow(t, r, rotated) {
		t.Fatal("снимка с дочитанным файлом ещё нет, а файл назван отправленным")
	}
	// Сборщик видит новый файл: повёрнутый, дочитанный, закрывается за
	// простоем, и снимок files.json называет его дочитанным. Хранилище не
	// подтвердило ничего.
	if _, err := c.ReadOnce(); err != nil {
		t.Fatal(err)
	}
	if sentNow(t, r, rotated) {
		t.Fatal("файл дочитан, но хранилище не подтвердило его строк, а он назван отправленным")
	}
	if err := c.SendOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !sentNow(t, r, rotated) {
		t.Fatal("хранилище подтвердило всё, а файл не назван отправленным")
	}
	// Файл дописали после снимка (так шлюз не делает): снова не отправлен.
	appendLines(t, rotated, "r2b\n")
	if sentNow(t, r, rotated) {
		t.Fatal("дописанный после снимка файл назван отправленным")
	}
	cycle(t, c)
	cycle(t, c)
	if !sentNow(t, r, rotated) {
		t.Fatal("дописанное отправлено, а файл не назван отправленным")
	}
	// Шлюз удаляет отправленный файл: сборщик забывает его без пропуска.
	if err := os.Remove(rotated); err != nil {
		t.Fatal(err)
	}
	appendLines(t, log, "r4\n")
	cycle(t, c)
	if got := strings.Join(r.bodies(t), ","); got != "r1,r2,r3,r2b,r4" {
		t.Fatalf("принято %q", got)
	}
}

// Без from_start сборщик начинает лежавший до первого запуска файл с его
// конца: того, что было в нём, в хранилище нет, и отправленным он не
// называется, сколько бы его потом ни дочитали.
func TestProgressKeepsAFileSkippedAtTheFirstStart(t *testing.T) {
	r := newRig(t)
	r.cfg.File, r.cfg.Glob, r.cfg.FromStart = "", filepath.Join(r.logDir, "gate.jsonl*"), false
	if err := r.cfg.validate(); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(r.logDir, "gate.jsonl")
	appendLines(t, log, "old1\n", "old2\n")
	c := r.collector(t)
	appendLines(t, log, "new1\n")
	cycle(t, c)
	rotated := log + ".20261208-090000"
	if err := os.Rename(log, rotated); err != nil {
		t.Fatal(err)
	}
	appendLines(t, log, "new2\n")
	cycle(t, c)
	cycle(t, c)
	if got := strings.Join(r.bodies(t), ","); got != "new1,new2" {
		t.Fatalf("принято %q", got)
	}
	if sentNow(t, r, rotated) {
		t.Fatal("начало файла пропущено при первом запуске, а файл назван отправленным")
	}
}
