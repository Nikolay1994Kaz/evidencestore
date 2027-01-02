package approval_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/approval"
	"github.com/Nikolay1994Kaz/evidencestore/internal/approval/approvaltest"
)

// stopNow — кто сейчас остановил агентов; "" — никто.
func stopNow(t *testing.T, w *approval.Stops) string {
	t.Helper()
	s, err := w.Now()
	if err != nil {
		t.Fatal(err)
	}
	if s == nil {
		return ""
	}
	if !s.On || s.Time.IsZero() {
		t.Errorf("a stop that is on: %+v", s)
	}
	return s.By + ": " + s.Comment
}

// ⭐ Остановлены ли агенты, говорит последняя такая запись файла решений: её видит и тот, кто
// файл уже читал, и тот, кто открыл его заново. Решения об одобрениях ничего не меняют.
func TestStops(t *testing.T) {
	desk := approvaltest.New(t)
	src := desk.Source()
	w := src.Stops()
	at := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	is := func(what, want string) {
		t.Helper()
		if got := stopNow(t, w); got != want {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
		if got := stopNow(t, src.Stops()); got != want {
			t.Errorf("%s, a new reader: %q, want %q", what, got, want)
		}
	}
	is("no file yet", "")
	desk.Decide(t, "20270102T100000Z-aabbccddeeff", approval.Decision{Agent: "ivanov", By: "director", Comment: "stop and resume"}, true, at)
	is("a decision", "")
	desk.Stop(t, "director", "цены уехали", true, at.Add(time.Minute))
	is("stopped", "director: цены уехали")
	desk.Decide(t, "20270102T100000Z-aabbccddeeff", approval.Decision{Agent: "ivanov", By: "director", Comment: "no, stop; do not resume"}, false, at.Add(2*time.Minute))
	is("a decision after it", "director: цены уехали")
	desk.Stop(t, "director", "", false, at.Add(3*time.Minute))
	is("they go on", "")
	desk.Stop(t, "petrova", "", true, at.Add(4*time.Minute))
	is("stopped again", "petrova: ")
	if s, err := w.Now(); err != nil || !s.Time.Equal(at.Add(4*time.Minute)) {
		t.Errorf("when: %+v, %v", s, err)
	}
}

// ⭐ Запись, подписанная не этой службой, агентов не останавливает и не пускает: дописать строку
// в файл мало. Недописанная строка ждёт своего конца.
func TestStopsOnlyOfThisDesk(t *testing.T) {
	desk, other := approvaltest.New(t), approvaltest.New(t)
	at := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	src := desk.Source()
	w := src.Stops()
	line := func(d *approvaltest.Desk, by string, on bool) []byte {
		t.Helper()
		was, _ := os.ReadFile(d.Path)
		d.Stop(t, by, "", on, at)
		now, err := os.ReadFile(d.Path)
		if err != nil {
			t.Fatal(err)
		}
		return now[len(was):]
	}
	add := func(raw []byte) {
		t.Helper()
		f, err := os.OpenFile(desk.Path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.Write(raw); err != nil {
			t.Fatal(err)
		}
	}
	add(line(other, "mallory", true))
	if got := stopNow(t, w); got != "" {
		t.Errorf("a stop signed by somebody else: %q", got)
	}
	desk.Stop(t, "director", "", true, at)
	add(line(other, "mallory", false))
	add(bytes.Replace(line(other, "mallory", false), []byte("resume"), []byte("resume "), 1))
	if got := stopNow(t, w); got != "director: " {
		t.Errorf("somebody else lets the agents go on: %q", got)
	}
	// Конец остановки дописан наполовину.
	third := approvaltest.Desk{Key: desk.Key, Path: filepath.Join(t.TempDir(), "d.jsonl")}
	resume := line(&third, "director", false)
	add(resume[:len(resume)/2])
	if got := stopNow(t, w); got != "director: " {
		t.Errorf("half a line: %q", got)
	}
	add(resume[len(resume)/2:])
	if got := stopNow(t, w); got != "" {
		t.Errorf("the line is whole: %q", got)
	}
}

// Файл решений пропал — остановка держится; другой файл на его месте читается заново;
// не прочесть — ошибка, а не «агенты работают».
func TestStopsOfAnotherFile(t *testing.T) {
	desk := approvaltest.New(t)
	at := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	src := desk.Source()
	w := src.Stops()
	desk.Stop(t, "director", "", true, at)
	if got := stopNow(t, w); got != "director: " {
		t.Fatalf("stopped: %q", got)
	}
	moved := desk.Path + ".1"
	if err := os.Rename(desk.Path, moved); err != nil {
		t.Fatal(err)
	}
	if got := stopNow(t, w); got != "director: " {
		t.Errorf("the file is gone: %q", got)
	}
	// Копия, снятая до остановки: другой файл, и в нём её нет.
	if err := os.WriteFile(desk.Path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := stopNow(t, w); got != "" {
		t.Errorf("another file without the stop: %q", got)
	}
	if err := os.Remove(desk.Path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(moved, desk.Path); err != nil {
		t.Fatal(err)
	}
	if got := stopNow(t, w); got != "director: " {
		t.Errorf("the file with the stop is back: %q", got)
	}
	// Тот же файл обрезали: прочитанного места в нём больше нет.
	if err := os.Truncate(desk.Path, 0); err != nil {
		t.Fatal(err)
	}
	if got := stopNow(t, w); got != "" {
		t.Errorf("the file is cut: %q", got)
	}
	if err := os.Remove(desk.Path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(desk.Path, 0o700); err != nil {
		t.Fatal(err)
	}
	if s, err := src.Stops().Now(); err == nil {
		t.Errorf("a directory in its place: %+v without an error", s)
	}
}
