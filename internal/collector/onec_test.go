package collector

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/onecinput"
)

// Журнал 1С через сборщик: записи журнала стенда доходят до хранилища по
// одной, после перезапуска сборщик продолжает с места — без повторов, а
// дописанное доходит.
func TestOnecInputThroughCollector(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{onecinput.DictFile, "20261123000000.lgp"} {
		data, err := os.ReadFile(filepath.Join("..", "onecinput", "testdata", "stand", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r := newRig(t)
	r.cfg.File, r.cfg.FromStart = "", false
	r.cfg.Onec = &OnecConfig{Dir: dir, Zone: "UTC", FromStart: true}
	if err := r.cfg.validate(); err != nil {
		t.Fatal(err)
	}
	if r.cfg.Onec.StateDir != r.cfg.SpoolDir {
		t.Fatalf("state_dir %q, spool_dir %q", r.cfg.Onec.StateDir, r.cfg.SpoolDir)
	}
	c := r.collector(t)
	cycle(t, c)
	first := r.bodies(t)
	if len(first) != 333 { // запись «старт» и 332 записи журнала
		t.Fatalf("%d records reached the store", len(first))
	}
	if _, err := os.Stat(filepath.Join(r.cfg.SpoolDir, onecinput.StateFile)); err != nil {
		t.Fatalf("the input's state: %v", err)
	}
	c.Close()

	path := filepath.Join(dir, "20261123000000.lgp")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(",\r\n{20261129130000,N,\r\n{0,0},2,1,2,1,8,I,\"after the restart\",0,\r\n{\"U\"},\"\",0,0,0,1,0,\r\n{0}\r\n}")
	f.Close()
	c = r.collector(t)
	cycle(t, c)
	all := r.bodies(t)
	if len(all) != 334 {
		t.Fatalf("%d records after the restart", len(all))
	}
	var e onecinput.Event
	if err := json.Unmarshal([]byte(all[333]), &e); err != nil || e.Comment != "after the restart" || e.Type != onecinput.TypeEvent {
		t.Fatalf("the last record: %v %s", err, all[333])
	}
	seen := map[string]bool{}
	for _, b := range all {
		var e onecinput.Event
		json.Unmarshal([]byte(b), &e)
		key := fmt.Sprintf("%s/%s@%d", e.Type, e.File, e.Offset)
		if seen[key] {
			t.Fatalf("a record came twice: %s", b)
		}
		seen[key] = true
	}
}

func TestOnecConfigNeedsOneInput(t *testing.T) {
	r := newRig(t)
	r.cfg.Onec = &OnecConfig{Dir: t.TempDir()}
	if err := r.cfg.validate(); err == nil || !strings.Contains(err.Error(), "exactly one of file, glob, postgres and onec") {
		t.Fatalf("file and onec together: %v", err)
	}
	r.cfg.File = ""
	r.cfg.Onec = &OnecConfig{}
	if err := r.cfg.validate(); err == nil || !strings.Contains(err.Error(), `"dir"`) {
		t.Fatalf("onec without dir: %v", err)
	}
}

// Два источника «onec» с одним state_dir затирали бы друг другу onec.json:
// настройки не принимаются. Свой state_dir у каждого (или по умолчанию —
// каталог буфера) — принимаются.
func TestOnecSourcesKeepTheirOwnState(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "collector.json")
	load := func(a, b string) error {
		body := `{"server": "https://store:8443", "ca": "ca.crt", "store_key": "` + anyKey + `", "cert": "c.crt", "key": "c.key",
			"sources": [{"spool_dir": "s1", "onec": {"dir": "/log1", "zone": "UTC"` + a + `}},
			            {"spool_dir": "s2", "onec": {"dir": "/log2", "zone": "UTC"` + b + `}}]}`
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadConfigs(p)
		return err
	}
	if err := load(`, "state_dir": "st"`, `, "state_dir": "./st/"`); err == nil || !strings.Contains(err.Error(), "share the onec state_dir") {
		t.Fatalf("one state_dir for two: %v", err)
	}
	if err := load(``, `, "state_dir": "s1"`); err == nil || !strings.Contains(err.Error(), "share the onec state_dir") {
		t.Fatalf("the state_dir of one is the spool_dir of the other: %v", err)
	}
	if err := load(``, ``); err != nil {
		t.Fatal(err)
	}
	if err := load(`, "state_dir": "st1"`, `, "state_dir": "st2"`); err != nil {
		t.Fatal(err)
	}
}

// ⭐ Первый запуск источника 1С без хранилища (P-1132): отсчёт — от запуска. Событие,
// записанное, пока сборщик ждал, приходит, и после перезапуска посреди ожидания, а
// прежние — нет.
func TestOnecFirstStartWithoutTheStore(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{onecinput.DictFile, "20261123000000.lgp"} {
		data, err := os.ReadFile(filepath.Join("..", "onecinput", "testdata", "stand", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write := func(comment string) {
		t.Helper()
		appendLines(t, filepath.Join(dir, "20261123000000.lgp"),
			",\r\n{20261129130000,N,\r\n{0,0},2,1,2,1,8,I,\""+comment+"\",0,\r\n{\"U\"},\"\",0,0,0,1,0,\r\n{0}\r\n}")
	}
	r := newRig(t)
	g := r.gate(t)
	r.cfg.File, r.cfg.FromStart = "", false
	r.cfg.Onec = &OnecConfig{Dir: dir, Zone: "UTC"}
	if err := r.cfg.validate(); err != nil {
		t.Fatal(err)
	}
	c := r.waiting(t)
	write("meanwhile")
	c.Close()
	c = r.waiting(t)
	write("after a restart")
	g.open.Store(true)
	if err := c.Bootstrap(t.Context()); err != nil {
		t.Fatal(err)
	}
	cycle(t, c)
	var got []string
	for _, b := range r.bodies(t) {
		var e onecinput.Event
		if err := json.Unmarshal([]byte(b), &e); err != nil {
			t.Fatal(err)
		}
		got = append(got, e.Type+"/"+e.Comment)
	}
	if strings.Join(got, ",") != "1c-start/,1c-event/meanwhile,1c-event/after a restart" {
		t.Fatalf("у хранилища: %q", got)
	}
}
