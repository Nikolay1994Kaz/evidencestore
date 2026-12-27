package onecinput

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Вход, который занял место до ответа хранилища (Begin, P-1132): что 1С написала за
// время ожидания, приходит, что было до запуска — нет.

func begin(t *testing.T, s *Source) {
	t.Helper()
	if err := s.Begin(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func comments(t *testing.T, k *sink) string {
	t.Helper()
	var got []string
	for _, e := range k.events(t) {
		got = append(got, e.Comment)
	}
	return strings.Join(got, ",")
}

// startNote — запись «старт»: откуда вход, по его словам, читает.
func startNote(t *testing.T, k *sink) Event {
	t.Helper()
	var found []Event
	for _, b := range k.bodies {
		var e Event
		if err := json.Unmarshal(b, &e); err != nil {
			t.Fatal(err)
		}
		if e.Type == TypeStart {
			found = append(found, e)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d start records, want one", len(found))
	}
	return found[0]
}

// nextPeriod — 1С завела новый файл.
func (j *journal) nextPeriod(name string) {
	j.t.Helper()
	j.file = name
	j.write(name, "\xef\xbb\xbf"+header+"\r\n"+testLog+"\r\n\r\n")
}

func TestBeginHoldsThePlace(t *testing.T) {
	j := newJournal(t)
	state := t.TempDir()
	j.add(rec(1, "N", "0", 6, "old"), rec(2, "U", "f6", 1, "old-begin"))
	place := int64(len(j.read()))
	s, k := newSource(t, j.dir, state, false)
	open(t, s, k, 0)
	begin(t, s)
	j.add(rec(3, "N", "0", 6, "meanwhile"))

	// Перезапуск посреди ожидания места не двигает.
	s, k = newSource(t, j.dir, state, false)
	open(t, s, k, 0)
	begin(t, s)
	j.add(rec(4, "C", "f6", 3, "old-commit"))
	begin(t, s)
	if len(k.bodies) != 0 || len(k.gaps) != 0 {
		t.Fatalf("Begin gave %d records and %d gaps: they have no numbers yet", len(k.bodies), len(k.gaps))
	}
	read(t, s)
	j.add(rec(5, "N", "0", 6, "after"))
	read(t, s)
	// Транзакция, открытая в момент старта, — целиком, как и без ожидания.
	if got := comments(t, k); got != "meanwhile,old-begin,old-commit,after" {
		t.Fatalf("came %q", got)
	}
	if e := startNote(t, k); e.File != j.file || e.Offset != place || e.Log != testLog || !strings.Contains(e.Note, "earlier events of the log were not collected") {
		t.Fatalf("the start record: %+v; the place is %d", e, place)
	}
	if len(k.gaps) != 0 {
		t.Fatalf("gaps %q", k.gaps)
	}

	// Начал — место больше не нужно: следующий запуск идёт с буфера.
	if raw, err := os.ReadFile(filepath.Join(state, StateFile)); err != nil || strings.Contains(string(raw), `"begin"`) {
		t.Fatalf("%v: %s", err, raw)
	}
	was, err := os.ReadFile(filepath.Join(state, StateFile))
	if err != nil {
		t.Fatal(err)
	}
	s, k2 := newSource(t, j.dir, state, false)
	open(t, s, k2, k.last())
	begin(t, s)
	if is, err := os.ReadFile(filepath.Join(state, StateFile)); err != nil || string(is) != string(was) || s.st.Begin != nil {
		t.Fatalf("Begin of a source that has begun changed its state (%v):\n%s\n%s", err, was, is)
	}
	j.add(rec(6, "N", "0", 6, "next"))
	read(t, s)
	if got := comments(t, k2); got != "next" || len(k2.gaps) != 0 {
		t.Fatalf("after a restart came %q, gaps %q", got, k2.gaps)
	}
}

// Новый файл периода, пока сборщик ждал: хвост прежнего и новый целиком.
func TestBeginThenTheNextFile(t *testing.T) {
	j := newJournal(t)
	j.add(rec(1, "N", "0", 6, "old"))
	s, k := newSource(t, j.dir, t.TempDir(), false)
	open(t, s, k, 0)
	begin(t, s)
	j.add(rec(2, "N", "0", 6, "tail"))
	j.nextPeriod("20261207000000.lgp")
	j.add(rec(3, "N", "0", 6, "monday"))
	j.nextPeriod("20261214000000.lgp")
	j.add(rec(4, "N", "0", 6, "the next monday"))
	read(t, s)
	if got := comments(t, k); got != "tail,monday,the next monday" || len(k.gaps) != 0 {
		t.Fatalf("came %q, gaps %q", got, k.gaps)
	}
}

// Файлов при запуске не было: первый, который появится, читается с начала — и после
// перезапуска (раньше перезапуск об этом забывал, и файл проходился молча).
func TestBeginWithNoFiles(t *testing.T) {
	for _, started := range []bool{false, true} { // хранилище ответило до первого файла
		j := newJournal(t)
		os.Remove(filepath.Join(j.dir, j.file))
		state := t.TempDir()
		s, k := newSource(t, j.dir, state, false)
		open(t, s, k, 0)
		begin(t, s)
		if started {
			read(t, s)
		}
		j.nextPeriod(j.file)
		j.add(rec(1, "N", "0", 6, "first"))
		s, k = newSource(t, j.dir, state, false)
		open(t, s, k, 0)
		if !started {
			begin(t, s)
		}
		read(t, s)
		if got := comments(t, k); got != "first" || len(k.gaps) != 0 || !strings.Contains(startNote(t, k).Note, "from its first file") {
			t.Fatalf("the store answered before the first file: %v; came %q, gaps %q", started, got, k.gaps)
		}
	}
}

// Файл, в котором вход занял место, пропал: пропуск — один, сколько бы раз вход ни
// проходил и ни перезапускался, пока нет следующего файла, — и всё, что после него.
func TestBeginFileIsGone(t *testing.T) {
	j := newJournal(t)
	state := t.TempDir()
	j.add(rec(1, "N", "0", 6, "old"))
	j.nextPeriod("20261207000000.lgp")
	j.add(rec(2, "N", "0", 6, "old too"))
	s, k := newSource(t, j.dir, state, false)
	open(t, s, k, 0)
	begin(t, s)
	os.Remove(filepath.Join(j.dir, j.file))
	read(t, s)
	read(t, s)
	s, _ = newSource(t, j.dir, state, false)
	open(t, s, k, 0)
	read(t, s)
	if len(k.gaps) != 1 || !strings.Contains(k.gaps[0], j.file+", where the collector was to begin, is gone") || len(k.bodies) != 0 {
		t.Fatalf("gaps %q, records %s", k.gaps, k.bodies)
	}
	j.nextPeriod("20261214000000.lgp")
	j.add(rec(3, "N", "0", 6, "new"))
	read(t, s)
	if got := comments(t, k); got != "new" || len(k.gaps) != 1 {
		t.Fatalf("came %q, gaps %q", got, k.gaps)
	}
}

// Файл до занятого места переписали или обрезали: пропуск, и файл — с начала.
func TestBeginFileIsRewritten(t *testing.T) {
	fresh := "\xef\xbb\xbf" + header + "\r\n" + testLog + "\r\n\r\n"
	for name, change := range map[string]func(j *journal){
		"cut": func(j *journal) { j.write(j.file, fresh); j.add(rec(5, "N", "0", 6, "x")) },
		"other records of the same length": func(j *journal) {
			j.write(j.file, strings.Replace(j.read(), `"old one"`, `"0ld 0ne"`, 1))
		},
		"other and longer": func(j *journal) {
			j.write(j.file, fresh)
			j.add(rec(5, "N", "0", 6, strings.Repeat("y", 3000)), rec(6, "N", "0", 6, "z"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			j := newJournal(t)
			j.add(rec(1, "N", "0", 6, "old one"), rec(2, "N", "0", 6, "old two"))
			s, k := newSource(t, j.dir, t.TempDir(), false)
			open(t, s, k, 0)
			begin(t, s)
			change(j)
			read(t, s)
			read(t, s)
			if len(k.gaps) != 1 || !strings.Contains(k.gaps[0], "was changed before the place where the collector was to begin") {
				t.Fatalf("gaps %q", k.gaps)
			}
			if e := startNote(t, k); e.Offset != 0 || !strings.Contains(e.Note, "from its start: the file was changed") {
				t.Fatalf("the start record: %+v", e)
			}
			if got, all := len(k.events(t)), strings.Count(j.read(), "{20261202"); got != all {
				t.Fatalf("%d records came, the file holds %d", got, all)
			}
		})
	}
	// Буква статуса правится на месте, когда транзакция кончается: это не правка
	// журнала.
	j := newJournal(t)
	j.add(rec(1, "U", "a1", 1, "b"))
	s, k := newSource(t, j.dir, t.TempDir(), false)
	open(t, s, k, 0)
	begin(t, s)
	j.write(j.file, strings.Replace(j.read(), "{20261202120001,U,", "{20261202120001,C,", 1))
	j.add(rec(2, "C", "a1", 3, "e"))
	read(t, s)
	if got := comments(t, k); got != "b,e" || len(k.gaps) != 0 {
		t.Fatalf("came %q, gaps %q", got, k.gaps)
	}
}

// Другие настройки — другое место: каталог, from_start.
func TestBeginAfterOtherSettings(t *testing.T) {
	for _, c := range []struct {
		name  string
		other bool // другой каталог
		from  bool // from_start
		again bool // место под новыми настройками занято; нет — журнал был недоступен
		want  string
	}{
		{"the same", false, false, true, "a-meanwhile,a-new"},
		{"another log", true, false, true, "b-new"},
		{"another log, and its place is not taken", true, false, false, ""},
		{"from the start", false, true, true, "a-first,a-old,a-meanwhile,a-new"},
		{"another log from the start", true, true, true, "b-first,b-old,b-old-too,b-new"},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, b := newJournal(t), newJournal(t)
			a.add(rec(1, "N", "0", 6, "a-first"))
			a.nextPeriod("20261201000000.lgp")
			b.add(rec(1, "N", "0", 6, "b-first"))
			b.nextPeriod("20261201000000.lgp")
			a.add(rec(1, "N", "0", 6, "a-old"))
			b.add(rec(1, "N", "0", 6, "b-old"), rec(2, "N", "0", 6, "b-old-too"))
			state := t.TempDir()
			s, k := newSource(t, a.dir, state, false)
			open(t, s, k, 0)
			begin(t, s)
			a.add(rec(3, "N", "0", 6, "a-meanwhile"))
			dir := a.dir
			if c.other {
				dir = b.dir
			}
			s, k = newSource(t, dir, state, c.from)
			open(t, s, k, 0)
			if c.again {
				begin(t, s)
			}
			if c.from && s.st.Begin != nil && s.st.Begin.Dir == b.dir {
				t.Errorf("from_start needs no place, and one was taken: %+v", s.st.Begin)
			}
			a.add(rec(4, "N", "0", 6, "a-new"))
			b.add(rec(4, "N", "0", 6, "b-new"))
			read(t, s)
			if got := comments(t, k); got != c.want || len(k.gaps) != 0 {
				t.Errorf("came %q, gaps %q; want %q", got, k.gaps, c.want)
			}
		})
	}
}

// Запись, которую 1С пишет в миг запуска, — новая, где бы её ни застали.
func TestBeginInsideARecord(t *testing.T) {
	check := func(before, now string, records string) {
		t.Helper()
		j := newJournal(t)
		j.write(j.file, before)
		s, k := newSource(t, j.dir, t.TempDir(), false)
		open(t, s, k, 0)
		begin(t, s)
		j.write(j.file, now)
		read(t, s)
		if got := comments(t, k); got != records || len(k.gaps) != 0 {
			t.Fatalf("%d bytes of %d were there: came %q, gaps %q; want %q", len(before), len(now), got, k.gaps, records)
		}
	}
	whole := rec(2, "N", "0", 6, "being written")
	j := newJournal(t)
	// Файл только что заведён, и в нём нет ещё и заголовка.
	first := j.read() + whole
	for cut := range first {
		check(first[:cut], first, "being written")
	}
	j.add(rec(1, "N", "0", 6, "old"))
	had := j.read() + ",\r\n"
	for cut := range whole {
		check(had+whole[:cut], had+whole, "being written")
	}
	check(had+whole, had+whole, "")
}

// Источник недоступен: Begin говорит об этом, и места не занимает; каталог или файл
// вернулся — занимает. И чтение, которому файл не открылся, место не теряет.
func TestBeginWhenTheLogIsOutOfReach(t *testing.T) {
	j := newJournal(t)
	j.add(rec(1, "N", "0", 6, "old"))
	away := filepath.Join(t.TempDir(), "log")
	s, k := newSource(t, away, t.TempDir(), false)
	open(t, s, k, 0)
	if err := s.Begin(t.Context()); err == nil || s.st.Begin != nil {
		t.Fatalf("no directory: %v, the place %+v", err, s.st.Begin)
	}
	if err := os.Rename(j.dir, away); err != nil {
		t.Fatal(err)
	}
	j.dir = away
	shut := errors.New("the share does not answer")
	var refuse error
	s.cfg.Open = func(name string) (*os.File, error) {
		if refuse != nil {
			return nil, refuse
		}
		return os.Open(name)
	}
	refuse = shut
	if err := s.Begin(t.Context()); !errors.Is(err, shut) || s.st.Begin != nil {
		t.Fatalf("the file cannot be opened: %v, the place %+v", err, s.st.Begin)
	}
	refuse = nil
	begin(t, s)
	j.add(rec(2, "N", "0", 6, "meanwhile"))
	refuse = shut
	for range 2 {
		if _, err := s.Read(); !errors.Is(err, shut) || len(k.bodies)+len(k.gaps) != 0 {
			t.Fatalf("the file cannot be opened: %v, records %d, gaps %q", err, len(k.bodies), k.gaps)
		}
	}
	refuse = nil
	read(t, s)
	if got := comments(t, k); got != "meanwhile" || len(k.gaps) != 0 {
		t.Fatalf("came %q, gaps %q", got, k.gaps)
	}
	os.Rename(j.dir, filepath.Join(t.TempDir(), "log")) // под Windows каталог теста не должен быть занят
}

// Без Begin (место занять не вышло) файл, который не открылся при первом чтении, —
// тоже не повод прочесть его потом с начала: вход встаёт в его конец.
func TestFirstReadOfAFileThatCannotBeOpened(t *testing.T) {
	j := newJournal(t)
	j.add(rec(1, "N", "0", 6, "old"))
	s, k := newSource(t, j.dir, t.TempDir(), false)
	open(t, s, k, 0)
	shut := errors.New("the share does not answer")
	s.cfg.Open = func(string) (*os.File, error) { return nil, shut }
	for range 2 {
		if _, err := s.Read(); !errors.Is(err, shut) {
			t.Fatalf("%v, want %v", err, shut)
		}
	}
	s.cfg.Open = os.Open
	read(t, s)
	j.add(rec(2, "N", "0", 6, "new"))
	read(t, s)
	if got := comments(t, k); got != "new" || len(k.gaps) != 0 {
		t.Fatalf("came %q, gaps %q", got, k.gaps)
	}
}

// Файл не в формате журнала: ни Begin, ни первое чтение в него не встают. Исправили
// — вход встаёт в его конец, а не читает с середины или с начала.
func TestBeginInAFileOfAnotherFormat(t *testing.T) {
	for _, waited := range []bool{true, false} {
		j := newJournal(t)
		j.add(rec(1, "N", "0", 6, "old"))
		good := j.read()
		j.write(j.file, strings.Repeat("not a log\r\n", 20))
		s, k := newSource(t, j.dir, t.TempDir(), false)
		open(t, s, k, 0)
		for range 2 {
			var err error
			if waited {
				err = s.Begin(t.Context())
			} else {
				_, err = s.Read()
			}
			if !errors.Is(err, errFormat) || s.st.Begin != nil || s.cur != nil || len(k.bodies)+len(k.gaps) != 0 {
				t.Fatalf("%v, the place %+v, records %d", err, s.st.Begin, len(k.bodies))
			}
		}
		j.write(j.file, good)
		if waited {
			begin(t, s)
		} else {
			read(t, s)
		}
		j.add(rec(2, "N", "0", 6, "new"))
		read(t, s)
		if got := comments(t, k); got != "new" || len(k.gaps) != 0 || startNote(t, k).Offset != int64(len(good)) {
			t.Fatalf("came %q, gaps %q", got, k.gaps)
		}
	}
}

// Метка действия, унесённая транзакцией, которую автомат отпустил по сроку, — в
// onec.json (state.Labels). Проход Begin её там не оставляет: он ничего не решает.
func TestBeginLeavesNothingButThePlace(t *testing.T) {
	j := newJournal(t)
	j.add(agent(rec(1, "U", "c1", 5, `{"action_id":"a-1","phase":"start"}`)))
	// Три часа спустя: транзакция c1 вышла за hold_for.
	j.add(strings.Replace(rec(2, "N", "0", 6, "later"), "{20261202120002", "{20261202150002", 1))
	stateDir := t.TempDir()
	s, k := newSource(t, j.dir, stateDir, false)
	s.cfg.AgentUser = "Агент"
	s.dict.refresh()
	open(t, s, k, 0)
	begin(t, s)
	raw, err := os.ReadFile(filepath.Join(stateDir, StateFile))
	if err != nil {
		t.Fatal(err)
	}
	var st state
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if st.Begin == nil || st.Begin.File != j.file || st.Begin.Off != int64(len(j.read())) || len(st.Labels)+len(st.Unnamed)+len(st.Entries) != 0 {
		t.Fatalf("after Begin the state is %s", raw)
	}
	if s.cur != nil || len(s.txs)+len(s.byKey)+s.nHeld+s.szHeld != 0 || s.lastCode != 0 || !s.firstStart {
		t.Fatalf("after Begin the source stands in a file: %+v", s)
	}
}

// escollect -once на первом запуске: место занято, хранилище ответило — берётся то,
// что появилось между ними, и команда кончается.
func TestBeginThenOnce(t *testing.T) {
	j := newJournal(t)
	j.add(rec(1, "N", "0", 6, "old"))
	s, k := newSource(t, j.dir, t.TempDir(), false)
	open(t, s, k, 0)
	begin(t, s)
	j.add(rec(2, "N", "0", 6, "between"))
	if _, err := s.ReadAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := comments(t, k); got != "between" {
		t.Fatalf("came %q", got)
	}
}

// Свойство: вход, который занял место и ждал хранилище, отдаёт то же и в том же
// порядке, что вход, у которого хранилище было сразу. Журнал пишется кусками, файлы
// периодов сменяются, ждущий перезапускается где придётся.
func TestBeginGivesTheSameAsNoWait(t *testing.T) {
	for seed := uint64(1); seed <= 60; seed++ {
		beginGivesTheSame(t, seed)
	}
}

func beginGivesTheSame(t *testing.T, seed uint64) {
	rng := rand.New(rand.NewPCG(seed, 11))
	j := newJournal(t)
	written := j.read()
	steps := 40 + rng.IntN(40)
	beginAt := rng.IntN(steps / 2)
	answersAt := beginAt + rng.IntN(steps-beginAt)
	state := t.TempDir()
	at, atSink := newSource(t, j.dir, t.TempDir(), false) // хранилище есть сразу
	waits, waitsSink := newSource(t, j.dir, state, false)
	var openTx []string
	files := 0
	both := func(step int) {
		switch {
		case step == beginAt:
			open(t, at, atSink, 0)
			read(t, at)
			open(t, waits, waitsSink, 0)
			begin(t, waits)
		case step > beginAt:
			if rng.IntN(2) == 0 {
				read(t, at)
			}
			if step >= answersAt {
				read(t, waits)
				return
			}
			if rng.IntN(4) == 0 {
				waits, _ = newSource(t, j.dir, state, false)
				open(t, waits, waitsSink, 0)
			}
			begin(t, waits)
		}
	}
	for step := range steps {
		sec := step + 1
		c := fmt.Sprintf("r%d", step)
		var r string
		switch x := rng.IntN(10); {
		case x < 4:
			r = rec(sec, "N", "0", 6, c)
		case x < 6 || len(openTx) == 0:
			id := fmt.Sprintf("%x", 0x200+step)
			openTx = append(openTx, id)
			r = rec(sec, "U", id, 1, c)
		case x < 8:
			r = rec(sec, "U", openTx[rng.IntN(len(openTx))], 2, c)
		default:
			i := rng.IntN(len(openTx))
			r = rec(sec, "C", openTx[i], 3, c)
			openTx = slices.Delete(openTx, i, i+1)
		}
		if !strings.HasSuffix(written, "\r\n\r\n") {
			written += ",\r\n"
		}
		torn := rng.IntN(3) == 0
		if torn { // вход застаёт запись посередине
			j.write(j.file, written+r[:rng.IntN(len(r))])
			both(step)
		}
		written += r
		j.write(j.file, written)
		if !torn {
			both(step)
		}
		if rng.IntN(20) == 0 {
			files++
			j.file = time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC).Add(time.Duration(files)*time.Hour).Format("20060102150405") + ".lgp"
			written = "\xef\xbb\xbf" + header + "\r\n" + testLog + "\r\n\r\n"
			j.write(j.file, written)
		}
	}
	read(t, at)
	read(t, waits)
	line := func(k *sink) []string {
		var out []string
		for _, e := range k.events(t) {
			o := ""
			if e.Transaction != nil {
				o = e.Transaction.Outcome
			}
			out = append(out, fmt.Sprintf("%s@%d %s %s", e.File, e.Offset, e.Comment, o))
		}
		return out
	}
	if len(atSink.gaps)+len(waitsSink.gaps) != 0 {
		t.Fatalf("seed %d: gaps %q and %q", seed, atSink.gaps, waitsSink.gaps)
	}
	if a, w := line(atSink), line(waitsSink); !slices.Equal(a, w) {
		t.Fatalf("seed %d, began at step %d, the store answered at %d:\nat once %q\nwaited  %q", seed, beginAt, answersAt, a, w)
	}
	if a, w := startNote(t, atSink), startNote(t, waitsSink); a != w {
		t.Fatalf("seed %d: the start records differ: %+v and %+v", seed, a, w)
	}
}
