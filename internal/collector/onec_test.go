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
