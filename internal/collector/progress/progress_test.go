package progress

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// spoolOf пишет spool_dir, как его оставил бы сборщик: state.json с acked и
// снимки реестра (nil — снимка нет).
func spoolOf(t *testing.T, acked uint64, files, start []fileState) string {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, v any) {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("state.json", map[string]uint64{"acked": acked})
	if files != nil {
		write("files.json", files)
	}
	if start != nil {
		write("start-files.json", start)
	}
	return dir
}

// logFile — файл журнала с содержимым body, открытый на чтение, его номер
// и начало, как их запомнил бы сборщик.
func logFile(t *testing.T, body string) (*os.File, uint64, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "gate.jsonl.20261208-090000")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	id, head, err := Identify(f)
	if err != nil {
		t.Fatal(err)
	}
	return f, id, head
}

func sent(t *testing.T, dir string, f *os.File) bool {
	t.Helper()
	s, err := Read(dir)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := s.Sent(f)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

func TestSentOnlyWhenReadToTheEndAndAcknowledged(t *testing.T) {
	body := strings.Repeat("x", 100) + "\nsecond line\n"
	f, id, head := logFile(t, body)
	size := int64(len(body))
	for _, c := range []struct {
		name  string
		acked uint64
		files []fileState
		start []fileState
		want  bool
	}{
		{"прочитан до конца, всё подтверждено", 7, []fileState{{Inode: id, Offset: size, Head: head, Seq: 7}}, nil, true},
		{"подтверждено больше выданного к снимку", 9, []fileState{{Inode: id, Offset: size, Head: head, Seq: 7}}, nil, true},
		{"выданное к снимку ещё не подтверждено", 6, []fileState{{Inode: id, Offset: size, Head: head, Seq: 7}}, nil, false},
		{"прочитан не до конца", 7, []fileState{{Inode: id, Offset: size - 1, Head: head, Seq: 7}}, nil, false},
		{"снимок дальше конца: файл обрезан", 7, []fileState{{Inode: id, Offset: size + 1, Head: head, Seq: 7}}, nil, false},
		{"снимок без номера", 7, []fileState{{Inode: id, Offset: size, Head: head}}, nil, false},
		{"другой файл под тем же номером", 7, []fileState{{Inode: id, Offset: size, Head: "другое начало", Seq: 7}}, nil, false},
		{"другой номер", 7, []fileState{{Inode: id + 1, Offset: size, Head: head, Seq: 7}}, nil, false},
		{"файла в снимке нет", 7, []fileState{}, nil, false},
		{"снимка ещё нет", 7, nil, []fileState{}, false},
		{"при первом запуске начат с конца", 7, []fileState{{Inode: id, Offset: size, Head: head, Seq: 7}}, []fileState{{Inode: id, Offset: 50, Head: head}}, false},
		{"при первом запуске начат с начала", 7, []fileState{{Inode: id, Offset: size, Head: head, Seq: 7}}, []fileState{{Inode: id, Offset: 0, Head: head}}, true},
		{"при первом запуске с конца — другой файл того же номера", 7, []fileState{{Inode: id, Offset: size, Head: head, Seq: 7}}, []fileState{{Inode: id, Offset: 50, Head: "старое начало"}}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := sent(t, spoolOf(t, c.acked, c.files, c.start), f); got != c.want {
				t.Fatalf("отправлен = %v, ждали %v", got, c.want)
			}
		})
	}
}

// Начало — как его помнит сборщик: до перевода строки и не длиннее 64
// байт; байты не из UTF-8 в files.json стали U+FFFD.
func TestHeadIsTheOneTheCollectorKeeps(t *testing.T) {
	for _, c := range []struct{ body, want string }{
		{"короткая\nдальше\n", "короткая"},
		{strings.Repeat("a", 70) + "\n", strings.Repeat("a", 64)},
		{"без перевода строки", ""},
		{strings.Repeat("b", 64), strings.Repeat("b", 64)},
		// 63 байта и первый байт буквы из двух: обрывок — U+FFFD.
		{strings.Repeat("c", 63) + "ж\n", strings.Repeat("c", 63) + "�"},
	} {
		_, _, head := logFile(t, c.body)
		if head != c.want {
			t.Errorf("%q: начало %q, ждали %q", c.body, head, c.want)
		}
	}
	// Такое начало в files.json находится: сборщик положил его туда тем же
	// json.Marshal.
	body := strings.Repeat("c", 63) + "ж\nещё\n"
	f, id, _ := logFile(t, body)
	raw := strings.Repeat("c", 63) + string([]byte("ж")[:1])
	if !sent(t, spoolOf(t, 3, []fileState{{Inode: id, Offset: int64(len(body)), Head: raw, Seq: 3}}, nil), f) {
		t.Fatal("начало с обрывком буквы не узнано")
	}
}

func TestEmptyFileHasNothingToSend(t *testing.T) {
	f, _, _ := logFile(t, "")
	if !sent(t, spoolOf(t, 0, []fileState{}, nil), f) {
		t.Fatal("пустой файл: посылать нечего")
	}
}

func TestReadRefusesWhatIsNotTheSpoolOfAFileCollector(t *testing.T) {
	if _, err := Read(t.TempDir()); !errors.Is(err, ErrNoSpool) {
		t.Fatalf("пустой каталог: %v", err)
	}
	if _, err := Read(filepath.Join(t.TempDir(), "нет")); !errors.Is(err, ErrNoSpool) {
		t.Fatalf("каталога нет: %v", err)
	}
	dir := spoolOf(t, 1, nil, nil)
	os.WriteFile(filepath.Join(dir, "input.json"), []byte(`{"started":true}`), 0o600)
	if _, err := Read(dir); err == nil || !strings.Contains(err.Error(), "input.json") {
		t.Fatalf("сборщик базы: %v", err)
	}
	dir = spoolOf(t, 1, nil, nil)
	os.WriteFile(filepath.Join(dir, "files.json"), []byte(`{"не":"список"}`), 0o600)
	if _, err := Read(dir); err == nil {
		t.Fatal("испорченный files.json принят")
	}
	// Только снимок первого запуска (files.json ещё нет) — состояние есть.
	dir = t.TempDir()
	os.WriteFile(filepath.Join(dir, "start-files.json"), []byte(`[]`), 0o600)
	if _, err := Read(dir); err != nil {
		t.Fatalf("только start-files.json: %v", err)
	}
}
