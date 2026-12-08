package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/config"
	"github.com/Nikolay1994Kaz/evidencestore/internal/store"
)

// stdout — что команда напечатала.
func stdout(t *testing.T, run func() error) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stdout
	os.Stdout = w
	runErr := run()
	os.Stdout = saved
	w.Close()
	out, _ := io.ReadAll(r)
	return string(out), runErr
}

// exclude -config без -positions перечисляет записи, которые не те, что под
// листьями, и ничего не исключает; со словом — исключает и называет кто;
// дальше перечень пуст и хранилище стартует без слова.
func TestExcludeCommand(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "try")
	if err := cmdDevSetup([]string{"-dir", dir, "-source", "web-1"}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "store.json")
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := store.Open(cfg, store.Options{Logger: quiet, NoBackground: true})
	if err != nil {
		t.Fatal(err)
	}
	var recs []store.Incoming
	for q := uint64(1); q <= 3; q++ {
		recs = append(recs, store.Incoming{Seq: q, Body: fmt.Appendf(nil, "line %d", q)})
	}
	if _, err := st.Ingest("web-1", recs); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	// Тело второй записи испорчено, CRC кадра — прежняя: сбой диска.
	seg := filepath.Join(cfg.DataDir, "evidence", "seg_00000000000000000001.log")
	data, err := os.ReadFile(seg)
	if err != nil {
		t.Fatal(err)
	}
	second := 16 + 8 + int(binary.BigEndian.Uint32(data[16:]))
	data[second+8+10] ^= 1
	if err := os.WriteFile(seg, data, 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := stdout(t, func() error { return cmdExclude([]string{"-config", path}) })
	if err != nil || !strings.Contains(out, "position 2 (web-1/2,") || !strings.Contains(out, "unreadable, crc mismatch") ||
		!strings.Contains(out, "-positions 2 -by <name>") {
		t.Fatalf("перечень: %v\n%s", err, out)
	}
	if _, err := store.Open(cfg, store.Options{Logger: quiet, NoBackground: true}); err == nil {
		t.Fatal("перечень исключил запись")
	}
	if err := cmdExclude([]string{"-config", path, "-positions", "2"}); err == nil || !strings.Contains(err.Error(), "-by") {
		t.Fatalf("без -by: %v", err)
	}
	if err := cmdExclude([]string{"-config", path, "-positions", "2,x", "-by", "ivanov"}); err == nil || !strings.Contains(err.Error(), "bad position") {
		t.Fatalf("неверная позиция: %v", err)
	}
	out, err = stdout(t, func() error { return cmdExclude([]string{"-config", path, "-positions", "2", "-by", "ivanov"}) })
	if err != nil || !strings.Contains(out, "position 2 (web-1/2,") || !strings.Contains(out, "1 evidence records are excluded") {
		t.Fatalf("исключение: %v\n%s", err, out)
	}
	out, err = stdout(t, func() error { return cmdExclude([]string{"-config", path}) })
	if err != nil || !strings.Contains(out, "nothing to exclude") {
		t.Fatalf("перечень после исключения: %v\n%s", err, out)
	}
	st, err = store.Open(cfg, store.Options{Logger: quiet, NoBackground: true})
	if err != nil {
		t.Fatalf("подъём после исключения: %v", err)
	}
	defer st.Close()
	if ex := st.Excluded(); len(ex) != 1 || ex[0].Seq != 2 {
		t.Fatalf("исключённые: %+v", ex)
	}
}
