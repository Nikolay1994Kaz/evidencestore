package onecinput

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/config"
)

// sink — буфер сборщика для тестов: тела, место каждой пачки, пропуски.
type sink struct {
	bodies  [][]byte
	cursors []uint64
	gaps    []string
	next    uint64
}

func (k *sink) Next() uint64 { return k.next }

func (k *sink) Emit(bodies [][]byte, cursor uint64) (uint64, error) {
	first := k.next
	for _, b := range bodies {
		k.bodies = append(k.bodies, bytes.Clone(b))
	}
	k.cursors = append(k.cursors, cursor)
	k.next += uint64(len(bodies))
	return first, nil
}

func (k *sink) Gap(why string) error {
	k.gaps = append(k.gaps, why)
	k.next++
	return nil
}

func (k *sink) last() uint64 { return k.cursors[len(k.cursors)-1] }

// events — записи о событиях журнала (без записи «старт»).
func (k *sink) events(t *testing.T) []Event {
	t.Helper()
	var out []Event
	for _, b := range k.bodies {
		var e Event
		if err := json.Unmarshal(b, &e); err != nil {
			t.Fatalf("not JSON: %v\n%s", err, b)
		}
		if e.Type != TypeStart {
			out = append(out, e)
		}
	}
	return out
}

func newSource(t *testing.T, dir, state string, from bool) (*Source, *sink) {
	t.Helper()
	s, err := New(Config{Dir: dir, Zone: "UTC", FromStart: from, StateDir: state, Quiet: time.Nanosecond}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.now = steadyClock(time.Now)
	return s, &sink{}
}

// steadyClock — часы, которые идут при каждом взгляде. Под Windows время
// меняется тиками (до 15,6 мс): в одном вызове Read «файл молчит дольше
// Quiet» (1 нс в тестах) не наступало, и переход к новому файлу ждал
// следующего вызова — тесты, которые ждут его за один Read, падали или
// проходили по удаче тика (TestUnknownEventInAFinishedFile в CI 07.12).
func steadyClock(base func() time.Time) func() time.Time {
	var mu sync.Mutex
	var last time.Time
	return func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		n := base()
		if !n.After(last) {
			n = last.Add(time.Microsecond)
		}
		last = n
		return n
	}
}

func open(t *testing.T, s *Source, k *sink, cursor uint64) {
	t.Helper()
	if err := s.Open(cursor, k); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, s *Source) int {
	t.Helper()
	n, err := s.Read()
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// copyDir — журнал стенда во временный каталог.
func copyDir(t *testing.T, from string) string {
	t.Helper()
	dir := t.TempDir()
	ents, err := os.ReadDir(from)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		data, err := os.ReadFile(filepath.Join(from, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, e.Name()), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// Весь журнал стенда (учебная 8.3.27): каждая запись файла — одна запись
// хранилища, у каждой записи транзакции — исход, имена — из словаря.
func TestStandJournal(t *testing.T) {
	dir := copyDir(t, "testdata/stand")
	s, k := newSource(t, dir, t.TempDir(), true)
	open(t, s, k, 0)
	read(t, s)
	raw, _ := os.ReadFile(filepath.Join(dir, "20261123000000.lgp"))
	want := len(regexp.MustCompile(`(?m)^\{\d{14},`).FindAll(raw, -1))
	evs := k.events(t)
	if len(evs) != want {
		t.Fatalf("%d events, the file has %d records", len(evs), want)
	}
	seen := map[int64]bool{}
	outcomes := map[string]int{}
	for _, e := range evs {
		if seen[e.Offset] {
			t.Fatalf("the record at %d came twice", e.Offset)
		}
		seen[e.Offset] = true
		if e.Type != TypeEvent || strings.HasPrefix(e.Event, "#") || e.Time == "" || e.Raw == "" {
			t.Fatalf("record %+v", e)
		}
		if !strings.Contains(string(raw), e.Raw) {
			t.Fatalf("the raw record is not in the file: %q", e.Raw)
		}
		if e.Transaction != nil {
			outcomes[e.Transaction.Outcome]++
		}
	}
	if outcomes[OutcomeRolledBack] == 0 || outcomes[OutcomeCommitted] == 0 || outcomes[OutcomeUnfinished]+outcomes[OutcomeOpen] != 0 {
		t.Fatalf("outcomes %v", outcomes)
	}
	// Удаление, которое откатили (delrollback): сохранённый объект — в той же
	// транзакции, исход — откат.
	var rolled []Event
	for _, e := range evs {
		if e.Event == "Улики.ПередУдалением" && e.Transaction != nil && e.Transaction.Outcome == OutcomeRolledBack {
			rolled = append(rolled, e)
		}
	}
	if len(rolled) != 1 || rolled[0].User != "Агент" || rolled[0].Metadata != "Справочник.Товары" {
		t.Fatalf("rolled back deletions: %+v", rolled)
	}
	d, ok := rolled[0].Data.(map[string]any)
	if !ok || d["ref"] != "36a42978-ebcc-11f1-85d4-4ec9b9871054" || d["table"] != "53" {
		t.Fatalf("the reference: %#v", rolled[0].Data)
	}
	// Контейнер стенда жил по UTC: время записи и время UTC, которое
	// расширение кладёт в комментарий, совпадают.
	for _, e := range evs {
		if e.Event != "Улики.ПередУдалением" {
			continue
		}
		var c struct{ Time string }
		if err := json.Unmarshal([]byte(e.Comment), &c); err != nil || c.Time != e.Time {
			t.Fatalf("record time %s, the extension's UTC time %s (%v)", e.Time, c.Time, err)
		}
	}
}

// Местное время журнала — в UTC по поясу из настроек.
func TestZone(t *testing.T) {
	j := newJournal(t)
	s, err := New(Config{Dir: j.dir, Zone: "Etc/GMT-5", FromStart: true, StateDir: t.TempDir()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	k := &sink{}
	open(t, s, k, 0)
	j.add(rec(1, "N", "0", 6, ""))
	read(t, s)
	if evs := k.events(t); len(evs) != 1 || evs[0].LocalTime != "2026-12-02T12:00:01" || evs[0].Time != "2026-12-02T07:00:01Z" {
		t.Fatalf("%+v", evs)
	}
	if _, err := New(Config{Dir: j.dir, Zone: "Mars/Olympus", StateDir: t.TempDir()}, nil); err == nil {
		t.Fatal("an unknown zone was taken")
	}
}

// --- журнал, который пишет тест ---

type journal struct {
	t    *testing.T
	dir  string
	file string
}

const testLog = "41a3070a-0356-4d04-a4f1-ddd1573075cb"

func newJournal(t *testing.T) *journal {
	t.Helper()
	j := &journal{t: t, dir: t.TempDir(), file: "20261130000000.lgp"}
	j.write(DictFile, "\xef\xbb\xbf"+header+"\r\n"+testLog+"\r\n\r\n"+strings.Join([]string{
		`{1,75a2608f-b888-4211-8db4-a99a96bb8f1c,"Агент",1}`,
		`{2,"host",1}`,
		`{3,"1CV8",1}`,
		`{3,"HTTPServiceConnection",2}`,
		`{1,0d8c1e2a-1111-4222-8333-944455566677,"Кассир",2}`,
		`{4,"_$Transaction$_.Begin",1}`,
		`{4,"_$Data$_.Update",2}`,
		`{4,"_$Transaction$_.Commit",3}`,
		`{4,"_$Transaction$_.Rollback",4}`,
		`{4,"Улики.Действие",5}`,
		`{4,"_$Session$_.Start",6}`,
		`{5,ed553f8e-94bb-4778-bf20-363d16ce84f8,"Справочник.Товары",1}`,
	}, ",\r\n"))
	j.write(j.file, "\xef\xbb\xbf"+header+"\r\n"+testLog+"\r\n\r\n")
	return j
}

func (j *journal) write(name, s string) {
	j.t.Helper()
	if err := os.WriteFile(filepath.Join(j.dir, name), []byte(s), 0o600); err != nil {
		j.t.Fatal(err)
	}
}

func (j *journal) read() string {
	j.t.Helper()
	b, err := os.ReadFile(filepath.Join(j.dir, j.file))
	if err != nil {
		j.t.Fatal(err)
	}
	return string(b)
}

// add дописывает записи в текущий файл так, как пишет 1С: «,\r\n» перед
// каждой, кроме первой.
func (j *journal) add(recs ...string) {
	j.t.Helper()
	cur := j.read()
	for _, r := range recs {
		if !strings.HasSuffix(cur, "\r\n\r\n") {
			cur += ",\r\n"
		}
		cur += r
	}
	j.write(j.file, cur)
}

// rec — запись: время (секунды после 12:00:00), статус, транзакция («0» —
// вне), событие, комментарий.
func rec(sec int, status, txn string, event int, comment string) string {
	tx := "{0,0}"
	if txn != "0" {
		tx = "{24574d99fe940," + txn + "}"
	}
	return fmt.Sprintf("{20261202%06d,%s,\r\n%s,1,1,1,7,%d,I,\"%s\",1,\r\n{\"R\",53:9605baeebf668edf11f1ebcb67f19f5c},\"Хлеб\",0,0,0,1,0,\r\n{0}\r\n}",
		120000+sec, status, tx, event, strings.ReplaceAll(comment, `"`, `""`))
}

// agent — запись rec от esmcp: приложение — HTTP-сервис (пользователь тот же,
// «Агент»).
func agent(r string) string { return strings.Replace(r, ",1,1,1,7,", ",1,1,2,7,", 1) }

// Транзакция держится до конца и уходит целиком, с исходом; буква статуса
// у начала правится на месте — это не правка журнала: ни для якоря (последняя
// прочитанная запись), ни для отпечатка после перезапуска.
func TestTransactionWholeAndStatusEdit(t *testing.T) {
	j := newJournal(t)
	state := t.TempDir()
	s, k := newSource(t, j.dir, state, true)
	open(t, s, k, 0)
	j.add(rec(1, "N", "0", 6, ""), rec(2, "U", "6f2", 1, ""))
	read(t, s)
	if evs := k.events(t); len(evs) != 1 || evs[0].Event != "_$Session$_.Start" {
		t.Fatalf("before the end of the transaction: %+v", evs)
	}
	// 1С правит букву начала (последней прочитанной записи) на месте.
	text := j.read()
	at := strings.Index(text, "{20261202120002,U,")
	j.write(j.file, text[:at]+"{20261202120002,C,"+text[at+len("{20261202120002,U,"):])
	j.add(rec(3, "U", "6f2", 2, ""))
	read(t, s)
	j.add(rec(4, "N", "0", 6, "after"))
	read(t, s)
	if len(k.gaps) != 0 {
		t.Fatalf("gaps: %v", k.gaps)
	}
	// Перезапуск: отпечаток прочитанного сходится, хотя буква уже другая.
	s2, k2 := newSource(t, j.dir, state, true)
	open(t, s2, k2, k.last())
	j.add(rec(5, "C", "6f2", 3, ""))
	read(t, s2)
	if len(k2.gaps) != 0 {
		t.Fatalf("gaps after the restart: %v", k2.gaps)
	}
	evs := k2.events(t)
	if len(evs) != 3 {
		t.Fatalf("%d events: %+v", len(evs), evs)
	}
	for _, e := range evs {
		if e.Transaction == nil || e.Transaction.Outcome != OutcomeCommitted || e.Transaction.ID != "24574d99fe940:6f2" {
			t.Fatalf("%+v", e)
		}
	}
	if evs[0].Event != "_$Transaction$_.Begin" || evs[2].Event != "_$Transaction$_.Commit" {
		t.Fatalf("order: %s … %s", evs[0].Event, evs[2].Event)
	}
	if !strings.Contains(evs[0].Raw, ",C,") {
		t.Fatalf("raw is not the record as read: %q", evs[0].Raw)
	}
}

// Запись дописывается кусками: недописанная ждёт.
func TestPartialRecordWaits(t *testing.T) {
	j := newJournal(t)
	s, k := newSource(t, j.dir, t.TempDir(), true)
	open(t, s, k, 0)
	full := rec(1, "N", "0", 6, `text with "quotes" and {braces}`)
	for _, cut := range []int{1, 20, len(full) / 2, strings.Index(full, `""quotes`) + 1, len(full) - 1} {
		j2 := newJournal(t)
		s2, k2 := newSource(t, j2.dir, t.TempDir(), true)
		open(t, s2, k2, 0)
		text := j2.read()
		j2.write(j2.file, text+full[:cut])
		read(t, s2)
		if len(k2.events(t)) != 0 {
			t.Fatalf("a record cut at %d was taken: %s", cut, k2.bodies)
		}
		j2.write(j2.file, text+full)
		read(t, s2)
		if evs := k2.events(t); len(evs) != 1 || evs[0].Comment != `text with "quotes" and {braces}` {
			t.Fatalf("cut at %d: %+v", cut, evs)
		}
	}
	j.add(full)
	read(t, s)
	if len(k.events(t)) != 1 {
		t.Fatal(k.bodies)
	}
}

// Перезапуск посреди транзакции: вход проходит файл до места молча,
// отданное второй раз не уходит, открытая транзакция уходит целиком, когда
// кончится.
func TestRestartInsideTransaction(t *testing.T) {
	j := newJournal(t)
	state := t.TempDir()
	s, k := newSource(t, j.dir, state, true)
	open(t, s, k, 0)
	j.add(rec(1, "U", "a1", 1, ""), rec(2, "N", "0", 6, "one"), rec(3, "U", "a1", 2, ""))
	read(t, s)
	j.add(rec(4, "N", "0", 6, "two"))
	read(t, s)
	before := len(k.events(t))
	if before != 2 {
		t.Fatalf("%d events before the restart", before)
	}

	s2, k2 := newSource(t, j.dir, state, true)
	open(t, s2, k2, k.last())
	j.add(rec(5, "U", "a1", 4, ""), rec(6, "N", "0", 6, "three"))
	read(t, s2)
	evs := k2.events(t)
	var got []string
	for _, e := range evs {
		got = append(got, e.Event+"/"+e.Comment)
		if e.Transaction != nil && e.Transaction.Outcome != OutcomeRolledBack {
			t.Fatalf("%+v", e)
		}
	}
	want := "_$Transaction$_.Begin/,_$Data$_.Update/,_$Transaction$_.Rollback/,_$Session$_.Start/three"
	if strings.Join(got, ",") != want || len(k2.gaps) != 0 {
		t.Fatalf("after the restart: %s (gaps %v)", strings.Join(got, ","), k2.gaps)
	}
}

// Журнал переписали, пока сборщик стоял (вырезали запись): пропуск в
// нумерации и чтение файла с начала.
func TestRewrittenWhileDown(t *testing.T) {
	j := newJournal(t)
	state := t.TempDir()
	s, k := newSource(t, j.dir, state, true)
	open(t, s, k, 0)
	j.add(rec(1, "N", "0", 6, "one"), rec(2, "N", "0", 2, "delete"), rec(3, "N", "0", 6, "three"))
	read(t, s)
	// Вырезана средняя запись — как lgp.py cut; длина та же: место
	// остаётся на границе записи.
	text := j.read()
	cut := rec(2, "N", "0", 2, "delete")
	text = strings.Replace(text, cut, strings.Replace(cut, "delete", "DELETE", 1), 1)
	j.write(j.file, text)

	s2, k2 := newSource(t, j.dir, state, true)
	open(t, s2, k2, k.last())
	read(t, s2)
	if len(k2.gaps) != 1 || !strings.Contains(k2.gaps[0], "changed before the position") {
		t.Fatalf("gaps: %v", k2.gaps)
	}
	if evs := k2.events(t); len(evs) != 3 || evs[1].Comment != "DELETE" {
		t.Fatalf("after the gap: %+v", evs)
	}
}

// Файл стал короче, пока сборщик работает: пропуск и чтение с начала.
func TestTruncatedWhileRunning(t *testing.T) {
	j := newJournal(t)
	s, k := newSource(t, j.dir, t.TempDir(), true)
	open(t, s, k, 0)
	j.add(rec(1, "N", "0", 6, "one"), rec(2, "N", "0", 6, "two"))
	read(t, s)
	text := j.read()
	j.write(j.file, text[:strings.Index(text, ",\r\n{20261202120002")])
	read(t, s)
	if len(k.gaps) != 1 || !strings.Contains(k.gaps[0], "shorter") {
		t.Fatalf("gaps: %v", k.gaps)
	}
	// Запись на месте последней прочитанной правится — тоже видно.
	j.add(rec(3, "N", "0", 6, "three"))
	read(t, s)
	text = j.read()
	j.write(j.file, strings.Replace(text, `"three"`, `"THREE"`, 1))
	read(t, s)
	if len(k.gaps) != 2 || !strings.Contains(k.gaps[1], "no longer holds the record") {
		t.Fatalf("gaps: %v", k.gaps)
	}
}

// Запись до места, не последняя, правится той же длиной, пока сборщик
// работает: ни размер, ни якорь этого не видят — видит сверка отпечатка
// прочитанного при переходе к следующему файлу: пропуск и файл ещё раз.
// Буква статуса, исправленная 1С на месте, — не правка.
func TestRewrittenWhileRunningSeenAtTheSwitch(t *testing.T) {
	j := newJournal(t)
	s, k := newSource(t, j.dir, t.TempDir(), true)
	open(t, s, k, 0)
	j.add(rec(1, "U", "a1", 1, ""), rec(2, "U", "a1", 2, "delete"), rec(3, "U", "a1", 3, ""), rec(4, "N", "0", 6, "four"))
	read(t, s)
	text := j.read()
	text = strings.ReplaceAll(text, ",U,\r\n{24574d99fe940,a1}", ",C,\r\n{24574d99fe940,a1}")
	j.write(j.file, text)
	j.add(rec(5, "N", "0", 6, "five"))
	read(t, s)
	if len(k.gaps) != 0 {
		t.Fatalf("a status letter edited in place is not a change: %v", k.gaps)
	}
	// Статус — не правка: переход без пропуска.
	j.file = "20261207000000.lgp"
	j.write(j.file, "\xef\xbb\xbf"+header+"\r\n"+testLog+"\r\n\r\n")
	read(t, s)
	if len(k.gaps) != 0 {
		t.Fatalf("gaps at the switch: %v", k.gaps)
	}
	// Правка той же длины в прочитанном файле — во втором файле.
	j.add(rec(6, "N", "0", 6, "six"), rec(7, "N", "0", 6, "seven"))
	read(t, s)
	text = j.read()
	j.write(j.file, strings.Replace(text, `"six"`, `"SIX"`, 1))
	j.add(rec(8, "N", "0", 6, "eight"))
	read(t, s)
	if len(k.gaps) != 0 {
		t.Fatalf("seen before the switch? %v", k.gaps)
	}
	before := len(k.events(t))
	second := j.file
	j.file = "20261208000000.lgp"
	j.write(j.file, "\xef\xbb\xbf"+header+"\r\n"+testLog+"\r\n\r\n")
	j.add(rec(9, "N", "0", 6, "nine"))
	read(t, s)
	if len(k.gaps) != 1 || !strings.Contains(k.gaps[0], second) || !strings.Contains(k.gaps[0], "while the collector ran") {
		t.Fatalf("gaps: %v", k.gaps)
	}
	var got []string
	for _, e := range k.events(t)[before:] {
		got = append(got, e.Comment)
	}
	if strings.Join(got, ",") != "SIX,seven,eight,nine" {
		t.Fatalf("after the gap: %v", got)
	}
}

// Файл, который правят всё время: при переходе прочитанное не сходится —
// файл читается заново один раз; не сошлось и после — пропуск и следующий
// файл, а не по кругу (по кругу — весь файл в буфер на каждом круге).
func TestFileChangedOverAndOverIsReadAgainOnce(t *testing.T) {
	j := newJournal(t)
	path := filepath.Join(j.dir, j.file)
	changing, cur, flips := false, "c00", 0
	s, err := New(Config{Dir: j.dir, Zone: "UTC", FromStart: true, StateDir: t.TempDir(), Quiet: time.Nanosecond,
		Open: func(p string) (*os.File, error) {
			// Каждое открытие первого файла правит в нём уже прочитанное (та
			// же длина). Не больше 20 раз: без предела круга тест бы не кончился.
			if changing && p == path && flips < 20 {
				b, err := os.ReadFile(p)
				if err != nil {
					return nil, err
				}
				flips++
				next := fmt.Sprintf("c%02d", flips)
				if err := os.WriteFile(p, bytes.Replace(b, []byte(`"`+cur+`"`), []byte(`"`+next+`"`), 1), 0o600); err != nil {
					return nil, err
				}
				cur = next
			}
			return os.Open(p)
		}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Часы — как в newSource (P-617): под Windows время идёт тиками, и в
	// одном Read файл не «молчал» дольше Quiet — переход к новому файлу ждал
	// тика, и второго пропуска не было (P-622).
	s.now = steadyClock(time.Now)
	k := &sink{}
	open(t, s, k, 0)
	j.add(rec(1, "N", "0", 6, "c00"), rec(2, "N", "0", 6, "two"))
	read(t, s)
	changing = true
	j.file = "20261207000000.lgp"
	j.write(j.file, "\xef\xbb\xbf"+header+"\r\n"+testLog+"\r\n\r\n")
	j.add(rec(3, "N", "0", 6, "three"))
	read(t, s)
	if len(k.gaps) != 2 || !strings.Contains(k.gaps[1], "20261130000000.lgp") {
		t.Fatalf("gaps (%d edits): %v", flips, k.gaps)
	}
	ev := k.events(t)
	if last := ev[len(ev)-1].Comment; last != "three" {
		t.Fatalf("the next file was not read: the last event is %q", last)
	}
}

// Новый файл периода: открытые транзакции прежнего уходят с исходом
// unfinished, место — «дочитан»; после перезапуска — следующий файл, без
// повторов.
func TestNextFile(t *testing.T) {
	j := newJournal(t)
	state := t.TempDir()
	s, k := newSource(t, j.dir, state, true)
	open(t, s, k, 0)
	j.add(rec(1, "U", "b2", 1, ""), rec(2, "N", "0", 6, "one"))
	read(t, s)
	j.file = "20261207000000.lgp"
	j.write(j.file, "\xef\xbb\xbf"+header+"\r\n"+testLog+"\r\n\r\n")
	j.add(rec(3, "C", "b2", 3, ""), rec(4, "N", "0", 6, "two"))
	read(t, s)
	var got []string
	for _, e := range k.events(t) {
		o := ""
		if e.Transaction != nil {
			o = e.Transaction.Outcome
		}
		got = append(got, e.File[6:8]+":"+e.Event+":"+o)
	}
	want := "30:_$Session$_.Start:,30:_$Transaction$_.Begin:unfinished,07:_$Transaction$_.Commit:committed,07:_$Session$_.Start:"
	if strings.Join(got, ",") != want {
		t.Fatalf("got  %s\nwant %s", strings.Join(got, ","), want)
	}
	if _, off, done := splitCursor(k.cursors[2]); !done || off == 0 {
		t.Fatalf("the cursor at the switch: %x", k.cursors[2])
	}
	// Перезапуск с места «первый файл дочитан»: читается второй, без повторов.
	s2, k2 := newSource(t, j.dir, state, true)
	open(t, s2, k2, k.cursors[2])
	read(t, s2)
	if evs := k2.events(t); len(evs) != 2 || evs[0].Event != "_$Transaction$_.Commit" {
		t.Fatalf("after the restart: %+v", evs)
	}
}

// Действие агента: все записи его транзакции — с меткой action.
func TestActionLabel(t *testing.T) {
	j := newJournal(t)
	s, k := newSource(t, j.dir, t.TempDir(), true)
	s.cfg.AgentUser = "Агент"
	open(t, s, k, 0)
	j.add(agent(rec(1, "C", "c3", 1, "")),
		agent(rec(2, "U", "c3", 5, `{"action_id":"20261206T230000Z-0a1b2c","phase":"start","agent":"support-bot"}`)),
		agent(rec(3, "U", "c3", 2, "")), agent(rec(4, "C", "c3", 3, "")),
		rec(5, "C", "d4", 1, ""), rec(6, "C", "d4", 3, ""))
	read(t, s)
	evs := k.events(t)
	for i, e := range evs {
		want := ""
		if i < 4 {
			want = "20261206T230000Z-0a1b2c"
		}
		if e.Action != want {
			t.Fatalf("event %d %s: action %q", i, e.Event, e.Action)
		}
	}
}

// Транзакцию действия агента автомат отпускает раньше конца — переход к
// новому файлу, срок hold_for: её записи дальше — для него новая
// транзакция, а метка доходит и до них, в том числе через перезапуск.
func TestActionLabelOutlivesTheSwitchAndTheHold(t *testing.T) {
	const id = "20261206T230000Z-0a1b2c"
	labelled := func(t *testing.T, evs []Event) {
		t.Helper()
		for _, e := range evs {
			want := id
			if e.Comment == "other" {
				want = ""
			}
			if e.Action != want {
				t.Errorf("%s %q: action %q", e.Event, e.Comment, e.Action)
			}
		}
	}
	t.Run("switch", func(t *testing.T) {
		j := newJournal(t)
		state := t.TempDir()
		s, k := newSource(t, j.dir, state, true)
		s.cfg.AgentUser = "Агент"
		open(t, s, k, 0)
		j.add(agent(rec(1, "U", "c3", 1, "begin")), agent(rec(2, "U", "c3", 5, `{"action_id":"`+id+`","phase":"start"}`)))
		read(t, s)
		j.file = "20261207000000.lgp"
		j.write(j.file, "\xef\xbb\xbf"+header+"\r\n"+testLog+"\r\n\r\n")
		j.add(agent(rec(3, "U", "c3", 2, "delete")), rec(4, "N", "0", 6, "other"))
		read(t, s)
		// Перезапуск посреди нового файла: метка — из onec.json.
		s2, k2 := newSource(t, j.dir, state, true)
		s2.cfg.AgentUser = "Агент"
		open(t, s2, k2, k.last())
		j.add(agent(rec(5, "C", "c3", 3, "commit")))
		read(t, s2)
		evs := append(k.events(t), k2.events(t)...)
		if len(evs) != 5 {
			t.Fatalf("%d events", len(evs))
		}
		labelled(t, evs)
		var st struct{ Labels map[string]string }
		if b, err := os.ReadFile(filepath.Join(state, StateFile)); err != nil || json.Unmarshal(b, &st) != nil || len(st.Labels) != 0 {
			t.Fatalf("the label outlived its transaction: %v %s", err, b)
		}
	})
	t.Run("hold", func(t *testing.T) {
		j := newJournal(t)
		s, err := New(Config{Dir: j.dir, Zone: "UTC", FromStart: true, StateDir: t.TempDir(), HoldFor: config.Duration(time.Minute), AgentUser: "Агент"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		k := &sink{}
		open(t, s, k, 0)
		j.add(agent(rec(1, "U", "c3", 1, "begin")), agent(rec(2, "U", "c3", 5, `{"action_id":"`+id+`","phase":"start"}`)),
			rec(200, "N", "0", 6, "other"),
			agent(rec(201, "U", "c3", 2, "late")), agent(rec(202, "C", "c3", 3, "commit")))
		read(t, s)
		evs := k.events(t)
		if len(evs) != 5 || evs[0].Transaction.Outcome != OutcomeUnfinished || evs[4].Transaction.Outcome != OutcomeCommitted {
			t.Fatalf("%+v", evs)
		}
		labelled(t, evs)
	})
}

// Запись длиннее предела тела уходит кусками; из кусков собирается та же
// запись.
func TestLongRecordInParts(t *testing.T) {
	j := newJournal(t)
	s, err := New(Config{Dir: j.dir, Zone: "UTC", FromStart: true, StateDir: t.TempDir(), MaxBody: 4096}, nil)
	if err != nil {
		t.Fatal(err)
	}
	k := &sink{}
	open(t, s, k, 0)
	long := strings.Repeat(`объект "x" \ `, 2000)
	j.add(rec(1, "N", "0", 6, long))
	read(t, s)
	var text strings.Builder
	parts := 0
	var head Event
	for _, b := range k.bodies {
		if len(b) > 4096 {
			t.Fatalf("a body of %d bytes", len(b))
		}
		var p Part
		if json.Unmarshal(b, &p) == nil && p.Type == TypePart {
			parts++
			if p.Part != parts || p.Offset != head.Offset {
				t.Fatalf("part %d of %d at %d", p.Part, p.Parts, p.Offset)
			}
			text.WriteString(p.Text)
		} else if p.Type == TypeEvent {
			json.Unmarshal(b, &head)
		}
	}
	// Запись — без текста, с числом кусков; текст записи — в кусках, как в файле.
	if head.Raw != "" || head.Comment != "" || head.RawParts != parts || parts < 2 || head.Event != "_$Session$_.Start" {
		t.Fatalf("%d parts, the record %+v", parts, head)
	}
	if want := rec(1, "N", "0", 6, long); text.String() != want {
		t.Fatalf("the text in parts is not the record: %d bytes, want %d", text.Len(), len(want))
	}
	// Запись не в UTF-8 (мусор в комментарии): в самой записи — ни raw, ни
	// raw_base64, куски — байты как есть (text_base64), каждое тело — в пределе.
	j2 := newJournal(t)
	s2, err := New(Config{Dir: j2.dir, Zone: "UTC", FromStart: true, StateDir: t.TempDir(), MaxBody: 4096}, nil)
	if err != nil {
		t.Fatal(err)
	}
	k2 := &sink{}
	open(t, s2, k2, 0)
	bad := rec(2, "N", "0", 6, strings.Repeat("я\xff", 3000))
	j2.add(bad)
	read(t, s2)
	var raw []byte
	var head2 Event
	for _, b := range k2.bodies {
		if len(b) > 4096 {
			t.Fatalf("a body of %d bytes", len(b))
		}
		var p Part
		if json.Unmarshal(b, &p) == nil && p.Type == TypePart {
			if p.TextBase64 != "" {
				d, _ := base64.StdEncoding.DecodeString(p.TextBase64)
				raw = append(raw, d...)
			} else {
				raw = append(raw, p.Text...)
			}
		} else if p.Type == TypeEvent {
			json.Unmarshal(b, &head2)
		}
	}
	if head2.Raw != "" || head2.RawBase64 != "" || head2.RawParts < 2 || string(raw) != bad {
		t.Fatalf("not UTF-8: %d bytes of %d, the record %+v", len(raw), len(bad), head2)
	}
}

// Часы переводят назад: 1С пишет местное время без пояса, час повторяется.
// Транзакция, которая идёт через перевод (по честному времени — секунды),
// не выходит за hold_for и уходит целиком со своим исходом; транзакция,
// которая простояла дольше hold_for и по стенным часам, — выходит.
func TestTransactionAcrossClocksGoingBack(t *testing.T) {
	if _, err := time.LoadLocation("Europe/Berlin"); err != nil {
		t.Skip(err)
	}
	at := func(r, ts string) string { return strings.Replace(r, r[1:15], ts, 1) }
	j := newJournal(t)
	s, err := New(Config{Dir: j.dir, Zone: "Europe/Berlin", FromStart: true, StateDir: t.TempDir()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	k := &sink{}
	open(t, s, k, 0)
	// 25.10.2026: в 03:00 летнего времени часы — на 02:00 зимнего.
	j.add(at(rec(1, "U", "x1", 1, "x1"), "20261025015950"),
		at(rec(2, "U", "x1", 2, "x1"), "20261025020000"),
		at(rec(3, "U", "x1", 2, "x1"), "20261025025950"),
		at(rec(4, "C", "x1", 3, "x1"), "20261025020010"),
		at(rec(5, "U", "x2", 1, "x2"), "20261025003000"),
		at(rec(6, "N", "0", 6, ""), "20261025020020"),
		at(rec(7, "C", "x2", 3, "x2"), "20261025020030"))
	read(t, s)
	got := map[string][]string{}
	for _, e := range k.events(t) {
		if e.Transaction != nil {
			got[e.Comment] = append(got[e.Comment], e.Transaction.Outcome)
		}
	}
	if strings.Join(got["x1"], ",") != "committed,committed,committed,committed" || strings.Join(got["x2"], ",") != "unfinished,committed" {
		t.Fatalf("%v", got)
	}
}

// Транзакция без конца дольше hold_for по времени журнала уходит с исходом
// unfinished.
func TestUnfinishedAfterHold(t *testing.T) {
	j := newJournal(t)
	s, err := New(Config{Dir: j.dir, Zone: "UTC", FromStart: true, StateDir: t.TempDir(), HoldFor: config.Duration(time.Minute)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	k := &sink{}
	open(t, s, k, 0)
	j.add(rec(1, "U", "e5", 1, ""), rec(30, "N", "0", 6, ""))
	read(t, s)
	if len(k.events(t)) != 1 {
		t.Fatal("the transaction went before its time")
	}
	j.add(rec(200, "N", "0", 6, ""))
	read(t, s)
	evs := k.events(t)
	if len(evs) != 3 || evs[1].Transaction == nil || evs[1].Transaction.Outcome != OutcomeUnfinished {
		t.Fatalf("%+v", evs)
	}
}

// Без from_start первый запуск встаёт в конец новейшего файла: прежние
// события не уходят, запись «старт» говорит, откуда читается.
func TestFirstStartAtTheEnd(t *testing.T) {
	j := newJournal(t)
	j.add(rec(1, "N", "0", 6, "old"), rec(2, "U", "f6", 1, ""))
	s, k := newSource(t, j.dir, t.TempDir(), false)
	open(t, s, k, 0)
	read(t, s)
	if len(k.bodies) != 1 || !strings.Contains(string(k.bodies[0]), TypeStart) {
		t.Fatalf("%s", k.bodies)
	}
	j.add(rec(3, "N", "0", 6, "new"), rec(4, "C", "f6", 3, ""))
	read(t, s)
	var got []string
	for _, e := range k.events(t) {
		got = append(got, e.Event+"/"+e.Comment)
	}
	// Транзакция, открытая в момент старта, уходит целиком.
	if strings.Join(got, ",") != "_$Session$_.Start/new,_$Transaction$_.Begin/,_$Transaction$_.Commit/" {
		t.Fatalf("%v", got)
	}
}

// Байты не в формате журнала уходят записью «не разобрано», чтение идёт
// дальше.
func TestGarbageIsKept(t *testing.T) {
	j := newJournal(t)
	s, k := newSource(t, j.dir, t.TempDir(), true)
	open(t, s, k, 0)
	j.add(rec(1, "N", "0", 6, "one"))
	// В мусоре — и «{» в начале строки, но не начало записи (без 14 цифр
	// времени): мусор идёт одной записью до настоящей.
	j.write(j.file, j.read()+",\r\nGARBAGE here\r\n{not a record}\r\n{20261202120002,N,\r\n{0,0},1,1,1,7,6,I,\"two\",1,\r\n{\"U\"},\"\",0,0,0,1,0,\r\n{0}\r\n}")
	read(t, s)
	var kinds []string
	for _, b := range k.bodies {
		var e Event
		json.Unmarshal(b, &e)
		kinds = append(kinds, e.Type+"/"+e.Comment)
	}
	if strings.Join(kinds, ",") != "1c-start/,1c-event/one,1c-unparsed/,1c-event/two" {
		t.Fatalf("%v", kinds)
	}
	var e Event
	json.Unmarshal(k.bodies[2], &e)
	if e.Raw != "GARBAGE here\r\n{not a record}" {
		t.Fatalf("unparsed: %q", e.Raw)
	}
}

func TestReadAllNeedsTheDirectory(t *testing.T) {
	s, k := newSource(t, filepath.Join(t.TempDir(), "absent"), t.TempDir(), true)
	open(t, s, k, 0)
	if _, err := s.ReadAll(context.Background()); err == nil {
		t.Fatal("no error for a missing directory")
	}
	if n, err := s.Read(); n != 0 || err != nil {
		t.Fatalf("Read: %d %v", n, err)
	}
}

func TestCursor(t *testing.T) {
	code, ok := fileCode("20261123000000.lgp")
	if !ok {
		t.Fatal("not a log file")
	}
	for _, off := range []int64{0, 1, maxOff} {
		for _, done := range []bool{false, true} {
			c, o, d := splitCursor(makeCursor(code, off, done))
			if c != code || o != off || d != done {
				t.Fatalf("%d %v → %d %d %v", off, done, c, o, d)
			}
		}
	}
	if nameOf(code) != "20261123000000.lgp" {
		t.Fatal(nameOf(code))
	}
	for _, bad := range []string{"1Cv8.lgf", "20261123000000.lgx", "2026112300000.lgp", "19991231000000.lgp"} {
		if _, ok := fileCode(bad); ok {
			t.Fatalf("%s taken as a log file", bad)
		}
	}
}

// То, чего вход не возьмёт или что меняет сам журнал, видно: 1Cv8.lgd
// (формат SQLite) — в журнале сборщика при открытии; события о самом
// журнале (смена настроек, сокращение) — отметка в записи и строка в
// журнале сборщика.
func TestLogItselfIsReported(t *testing.T) {
	j := newJournal(t)
	d, _ := os.ReadFile(filepath.Join(j.dir, DictFile))
	j.write(DictFile, string(d)+",\r\n{4,\"_$InfoBase$_.EventLogReduce\",7}")
	j.write(SQLiteFile, "SQLite format 3\x00")
	s, k := newSource(t, j.dir, t.TempDir(), true)
	var logs bytes.Buffer
	s.SetLogger(slog.New(slog.NewTextHandler(&logs, nil)))
	open(t, s, k, 0)
	if !strings.Contains(logs.String(), SQLiteFile) {
		t.Fatalf("no word of %s: %s", SQLiteFile, logs.String())
	}
	j.add(rec(1, "N", "0", 7, ""), rec(2, "N", "0", 6, ""))
	read(t, s)
	evs := k.events(t)
	if len(evs) != 2 || !strings.Contains(evs[0].Note, "reduced") || evs[1].Note != "" || !strings.Contains(logs.String(), "EventLogReduce") {
		t.Fatalf("%+v\n%s", evs, logs.String())
	}
}

// Файл, который вход читал, стёрли, а 1С пишет уже новый: что было
// дописано в стёртый после последнего прохода, не узнать — пропуск, а не
// строка в журнале сборщика.
func TestCurrentFileGoneWhileANewerOneIsWritten(t *testing.T) {
	j := newJournal(t)
	s, k := newSource(t, j.dir, t.TempDir(), true)
	open(t, s, k, 0)
	j.add(rec(1, "N", "0", 6, "one"))
	read(t, s)
	os.Remove(filepath.Join(j.dir, j.file))
	j.file = "20261207000000.lgp"
	j.write(j.file, "\xef\xbb\xbf"+header+"\r\n"+testLog+"\r\n\r\n")
	j.add(rec(2, "N", "0", 6, "two"))
	read(t, s)
	evs := k.events(t)
	if len(k.gaps) != 1 || !strings.Contains(k.gaps[0], "20261130000000.lgp is gone") || len(evs) != 2 || evs[1].Comment != "two" {
		t.Fatalf("gaps %v, events %+v", k.gaps, evs)
	}
}

// Первый запуск без from_start, а файлов журнала ещё нет: первый
// появившийся файл — только новое, он читается с начала.
func TestFirstFileAfterStart(t *testing.T) {
	j := newJournal(t)
	os.Remove(filepath.Join(j.dir, j.file))
	s, k := newSource(t, j.dir, t.TempDir(), false)
	open(t, s, k, 0)
	read(t, s)
	if len(k.bodies) != 0 {
		t.Fatalf("%s", k.bodies)
	}
	j.write(j.file, "\xef\xbb\xbf"+header+"\r\n"+testLog+"\r\n\r\n")
	j.add(rec(1, "N", "0", 6, "first"))
	read(t, s)
	if evs := k.events(t); len(evs) != 1 || evs[0].Comment != "first" {
		t.Fatalf("%+v", evs)
	}
}

// Свойство: журнал пишется кусками (запись — в несколько приёмов, буква
// начала правится на месте, файлы периодов сменяются), сборщик
// перезапускается где придётся, onec.json иногда отстаёт (упал между
// отдачей и сохранением). Каждая запись уходит ровно один раз — кроме
// записей транзакций, которые так и не кончились в последнем файле: те
// ждут; исход — из записи конца.
func TestRestartAnywhere(t *testing.T) {
	for seed := uint64(1); seed <= 40; seed++ {
		restartAnywhere(t, seed)
	}
}

func restartAnywhere(t *testing.T, seed uint64) {
	rng := rand.New(rand.NewPCG(seed, 7))
	j := newJournal(t)
	state := t.TempDir()
	k := &sink{}
	s, _ := newSource(t, j.dir, state, true)
	open(t, s, k, 0)

	type txState struct {
		id     string
		end    string // "", committed, rolled_back
		file   string
		offs   []string // ключи записей «файл@время-номер»
		begins string   // время записи начала: её букву правят на месте
	}
	var txs []*txState
	want := map[string]string{} // ключ записи → ожидаемый исход ("" — вне транзакции)
	sec := 0
	n := 0
	files := 0
	written := j.read()
	flushText := func() { j.write(j.file, written) }
	addRec := func(r, key, outcome string) {
		want[key] = outcome
		if !strings.HasSuffix(written, "\r\n\r\n") {
			written += ",\r\n"
		}
		// Запись ложится в файл в несколько приёмов, между ними — проходы.
		parts := 1 + rng.IntN(3)
		cut := 0
		for p := 1; p < parts; p++ {
			c := cut + rng.IntN(len(r)-cut)
			j.write(j.file, written+r[:c])
			if rng.IntN(2) == 0 {
				read(t, s)
			}
			cut = c
		}
		written += r
		flushText()
	}
	for step := 0; step < 120; step++ {
		sec++
		n++
		switch x := rng.IntN(10); {
		case x < 3: // вне транзакции
			c := fmt.Sprintf("n%d", n)
			addRec(rec(sec, "N", "0", 6, c), j.file+"@"+c, "")
		case x < 5 || len(txs) == 0: // начало транзакции
			id := fmt.Sprintf("%x", 0x100+n)
			c := fmt.Sprintf("b%d", n)
			tx := &txState{id: id, file: j.file, begins: fmt.Sprintf("{20261202%06d,U,", 120000+sec)}
			txs = append(txs, tx)
			tx.offs = append(tx.offs, j.file+"@"+c)
			addRec(rec(sec, "U", id, 1, c), j.file+"@"+c, "?"+id)
		case x < 8: // запись в транзакции
			tx := txs[rng.IntN(len(txs))]
			if tx.end != "" {
				continue
			}
			c := fmt.Sprintf("u%d", n)
			tx.offs = append(tx.offs, j.file+"@"+c)
			addRec(rec(sec, "U", tx.id, 2, c), j.file+"@"+c, "?"+tx.id)
		default: // конец транзакции: буква начала правится на месте
			tx := txs[rng.IntN(len(txs))]
			if tx.end != "" {
				continue
			}
			end, ev, letter := OutcomeCommitted, 3, "C"
			if rng.IntN(3) == 0 {
				end, ev, letter = OutcomeRolledBack, 4, "R"
			}
			tx.end = end
			if tx.file == j.file {
				written = strings.Replace(written, tx.begins, strings.Replace(tx.begins, ",U,", ","+letter+",", 1), 1)
			}
			c := fmt.Sprintf("e%d", n)
			addRec(rec(sec, letter, tx.id, ev, c), j.file+"@"+c, end)
			for _, o := range tx.offs {
				if want[o] == "?"+tx.id {
					want[o] = end
				}
			}
		}
		if rng.IntN(25) == 0 { // новый файл периода
			for _, tx := range txs {
				if tx.end == "" && tx.file == j.file {
					for _, o := range tx.offs {
						want[o] = OutcomeUnfinished
					}
					tx.offs = nil
					tx.file = "next"
				}
			}
			files++
			j.file = time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC).Add(time.Duration(files)*time.Hour).Format("20060102150405") + ".lgp"
			written = "\xef\xbb\xbf" + header + "\r\n" + testLog + "\r\n\r\n"
			flushText()
			for _, tx := range txs {
				if tx.file == "next" {
					tx.file = j.file
					tx.begins = "-" // начала в этом файле нет
				}
			}
		}
		switch rng.IntN(6) {
		case 0: // перезапуск
			var cur uint64
			if len(k.cursors) > 0 {
				cur = k.last()
			}
			s, _ = newSource(t, j.dir, state, true)
			open(t, s, k, cur)
		case 1: // проход, после которого onec.json не сохранился
			saved, _ := os.ReadFile(filepath.Join(state, StateFile))
			read(t, s)
			if saved != nil {
				os.WriteFile(filepath.Join(state, StateFile), saved, 0o600)
			}
			var cur uint64
			if len(k.cursors) > 0 {
				cur = k.last()
			}
			s, _ = newSource(t, j.dir, state, true)
			open(t, s, k, cur)
		default:
			read(t, s)
		}
	}
	read(t, s)
	if len(k.gaps) != 0 {
		t.Fatalf("seed %d: gaps %v", seed, k.gaps)
	}
	got := map[string]string{}
	for _, e := range k.events(t) {
		if e.Type != TypeEvent {
			t.Logf("seed %d: %s at %s@%d: %q", seed, e.Type, e.File, e.Offset, e.Raw)
		}
		key := e.File + "@" + e.Comment
		if _, dup := got[key]; dup {
			t.Fatalf("seed %d: %s came twice", seed, key)
		}
		o := ""
		if e.Transaction != nil {
			o = e.Transaction.Outcome
		}
		got[key] = o
	}
	for key, o := range want {
		g, ok := got[key]
		switch {
		case strings.HasPrefix(o, "?"):
			// Транзакция не кончилась: в последнем файле её записи ждут.
			if ok {
				t.Fatalf("seed %d: %s of an open transaction came: %s", seed, key, g)
			}
		case !ok:
			t.Fatalf("seed %d: %s did not come (want %q)", seed, key, o)
		case g != o:
			t.Fatalf("seed %d: %s came with %q, want %q", seed, key, g, o)
		}
	}
	if len(got) != len(want)-countOpen(want) {
		for key, o := range got {
			if _, ok := want[key]; !ok {
				t.Logf("seed %d: unexpected %s (%s)", seed, key, o)
			}
		}
		t.Fatalf("seed %d: %d came, %d expected", seed, len(got), len(want)-countOpen(want))
	}
}

func countOpen(want map[string]string) int {
	n := 0
	for _, o := range want {
		if strings.HasPrefix(o, "?") {
			n++
		}
	}
	return n
}

// Номер события, которого ещё нет в словаре: запись ждёт словаря — без имени
// не понять, конец ли это транзакции.
func TestEventWaitsForTheDictionary(t *testing.T) {
	j := newJournal(t)
	s, k := newSource(t, j.dir, t.TempDir(), true)
	open(t, s, k, 0)
	j.add(rec(1, "U", "a7", 1, ""), rec(2, "C", "a7", 9, ""))
	read(t, s)
	if len(k.events(t)) != 0 {
		t.Fatalf("taken before the dictionary had the event: %s", k.bodies)
	}
	d, _ := os.ReadFile(filepath.Join(j.dir, DictFile))
	j.write(DictFile, string(d)+",\r\n{4,\"_$Transaction$_.Commit\",9}")
	read(t, s)
	evs := k.events(t)
	if len(evs) != 2 || evs[1].Event != "_$Transaction$_.Commit" || evs[0].Transaction.Outcome != OutcomeCommitted {
		t.Fatalf("%+v", evs)
	}
}

// Записей открытых транзакций больше предела: они уходят раньше конца с
// исходом open, следующие записи — сразу, конец — со своим исходом.
func TestSpillWhenTooMuchIsHeld(t *testing.T) {
	saved := maxHeldRecords
	maxHeldRecords = 3
	t.Cleanup(func() { maxHeldRecords = saved })
	j := newJournal(t)
	s, k := newSource(t, j.dir, t.TempDir(), true)
	open(t, s, k, 0)
	j.add(rec(1, "U", "a8", 1, "1"), rec(2, "U", "a8", 2, "2"), rec(3, "U", "a8", 2, "3"), rec(4, "U", "a8", 2, "4"))
	read(t, s)
	if evs := k.events(t); len(evs) != 4 || evs[3].Transaction.Outcome != OutcomeOpen {
		t.Fatalf("%+v", evs)
	}
	j.add(rec(5, "U", "a8", 2, "5"), rec(6, "C", "a8", 3, "6"))
	read(t, s)
	evs := k.events(t)
	if len(evs) != 6 || evs[4].Transaction.Outcome != OutcomeOpen || evs[5].Transaction.Outcome != OutcomeCommitted {
		t.Fatalf("%+v", evs)
	}
}

// Файл кончается недописанной записью, а 1С уже пишет новый: пропуск, и
// чтение идёт дальше с нового.
func TestTornTailAtTheSwitch(t *testing.T) {
	j := newJournal(t)
	s, k := newSource(t, j.dir, t.TempDir(), true)
	open(t, s, k, 0)
	j.add(rec(1, "N", "0", 6, "one"))
	j.write(j.file, j.read()+",\r\n{20261202120002,N,\r\n{0,0},1,")
	read(t, s)
	j.file = "20261207000000.lgp"
	j.write(j.file, "\xef\xbb\xbf"+header+"\r\n"+testLog+"\r\n\r\n")
	j.add(rec(3, "N", "0", 6, "two"))
	read(t, s)
	if len(k.gaps) != 1 || !strings.Contains(k.gaps[0], "not a whole record") {
		t.Fatalf("gaps %v", k.gaps)
	}
	if evs := k.events(t); len(evs) != 2 || evs[1].Comment != "two" {
		t.Fatalf("%+v", evs)
	}
}

// Между последним проходом старого файла и переходом к новому 1С успела
// дописать в старый целую запись: она не теряется.
func TestRecordAppendedJustBeforeTheSwitch(t *testing.T) {
	j := newJournal(t)
	s, k := newSource(t, j.dir, t.TempDir(), true)
	open(t, s, k, 0)
	j.add(rec(1, "N", "0", 6, "one"))
	read(t, s)
	old := j.file
	j.file = "20261207000000.lgp"
	j.write(j.file, "\xef\xbb\xbf"+header+"\r\n"+testLog+"\r\n\r\n")
	armed, clock := true, steadyClock(time.Now)
	s.now = func() time.Time {
		if armed {
			armed = false
			j.file = old
			j.add(rec(2, "N", "0", 6, "late"))
			j.file = "20261207000000.lgp"
		}
		return clock()
	}
	read(t, s)
	if evs := k.events(t); len(k.gaps) != 0 || len(evs) != 2 || evs[1].Comment != "late" {
		t.Fatalf("gaps %v, events %+v", k.gaps, evs)
	}
}

// Скорость разбора: журнал из 100 000 записей (треть — транзакции по три
// записи), один проход; и проход до места после перезапуска.
func BenchmarkRead(b *testing.B) {
	t := &testing.T{}
	j := newJournal(t)
	var sb strings.Builder
	sb.WriteString(j.read())
	n := 0
	for i := 0; n < 100_000; i++ {
		recs := []string{rec(i%3600, "N", "0", 6, fmt.Sprintf("event %d", i))}
		if i%3 == 0 {
			id := fmt.Sprintf("%x", 0x1000+i)
			recs = []string{rec(i%3600, "C", id, 1, ""), rec(i%3600, "U", id, 2, "change"), rec(i%3600, "C", id, 3, "")}
		}
		for _, r := range recs {
			if n > 0 {
				sb.WriteString(",\r\n")
			}
			sb.WriteString(r)
			n++
		}
	}
	j.write(j.file, sb.String())
	b.SetBytes(int64(sb.Len()))
	b.ResetTimer()
	for b.Loop() {
		state := b.TempDir()
		s, _ := New(Config{Dir: j.dir, Zone: "UTC", FromStart: true, StateDir: state}, nil)
		k := &sink{}
		s.Open(0, k)
		if _, err := s.Read(); err != nil {
			b.Fatal(err)
		}
		if len(k.bodies) != n+1 {
			b.Fatalf("%d bodies", len(k.bodies))
		}
		s2, _ := New(Config{Dir: j.dir, Zone: "UTC", FromStart: true, StateDir: state}, nil)
		s2.Open(k.last(), &sink{})
		if _, err := s2.Read(); err != nil {
			b.Fatal(err)
		}
	}
}

// Правка, пока сборщик стоял, в последних байтах прочитанного (хвост
// последней записи) и в тексте, похожем на начало записи, но не в начале
// строки: отпечаток её видит.
func TestDigestSeesEveryByte(t *testing.T) {
	for _, c := range []struct{ name, from, to string }{
		{"the tail of the last record", "0,0,0,1,0,\r\n{0}\r\n}", "0,0,0,2,0,\r\n{0}\r\n}"},
		{"a record start inside a comment", "x{20261202120000,U,y", "x{20261202120000,C,y"},
	} {
		j := newJournal(t)
		state := t.TempDir()
		s, k := newSource(t, j.dir, state, true)
		open(t, s, k, 0)
		j.add(rec(1, "N", "0", 6, "x{20261202120000,U,y"), rec(2, "N", "0", 6, "last"))
		read(t, s)
		text := j.read()
		at := strings.LastIndex(text, c.from)
		j.write(j.file, text[:at]+c.to+text[at+len(c.from):])
		s2, k2 := newSource(t, j.dir, state, true)
		open(t, s2, k2, k.last())
		read(t, s2)
		if len(k2.gaps) != 1 {
			t.Fatalf("%s: gaps %v", c.name, k2.gaps)
		}
	}
}

// Открытое вытолкнули (open) из-за записей транзакции, которая потом
// кончилась; перезапуск: проход до места идёт с начала файла, а не с первой
// записи открытых — иначе вытолкнутое ушло бы ещё раз.
func TestRestartAfterSpill(t *testing.T) {
	saved := maxHeldRecords
	maxHeldRecords = 3
	t.Cleanup(func() { maxHeldRecords = saved })
	j := newJournal(t)
	state := t.TempDir()
	s, k := newSource(t, j.dir, state, true)
	open(t, s, k, 0)
	j.add(rec(1, "U", "aa", 1, "A1"), rec(2, "U", "bb", 1, "B1"), rec(3, "U", "aa", 2, "A2"), rec(4, "U", "bb", 2, "B2"),
		rec(5, "C", "aa", 3, "A3"), rec(6, "U", "bb", 2, "B3"))
	read(t, s)
	s2, k2 := newSource(t, j.dir, state, true)
	open(t, s2, k2, k.last())
	j.add(rec(7, "C", "bb", 3, "B4"))
	read(t, s2)
	var got []string
	for _, e := range k2.events(t) {
		got = append(got, e.Comment+":"+e.Transaction.Outcome)
	}
	if strings.Join(got, ",") != "B4:committed" {
		t.Fatalf("after the restart: %v", got)
	}
}

// Журнал стенда с HTTP-сервисом расширения «Улики» (база probe, 06.12):
// вызовы от пользователя esmcp — t1 создание, t2 изменение, t3 отказ по
// пределу строк, t4 и t5 ошибки, t6 забор (fence), t7 удаление. Каждое
// действие — одна транзакция, все её записи — с меткой action и одним
// исходом; повторы (409) — пустые транзакции без метки.
func TestProbeJournalActions(t *testing.T) {
	dir := copyDir(t, "testdata/probe")
	s, k := newSource(t, dir, t.TempDir(), true)
	s.cfg.AgentUser = "esmcp"
	open(t, s, k, 0)
	read(t, s)
	evs := k.events(t)
	outcomes := map[string]map[string]int{}
	byTx := map[string]map[string]bool{} // транзакция → метки её записей
	registerWrites := map[string]int{}
	for _, e := range evs {
		if e.Type != TypeEvent || strings.HasPrefix(e.Event, "#") {
			t.Fatalf("%+v", e)
		}
		if e.Transaction != nil {
			if byTx[e.Transaction.ID] == nil {
				byTx[e.Transaction.ID] = map[string]bool{}
			}
			byTx[e.Transaction.ID][e.Action] = true
		}
		if e.Action == "" {
			continue
		}
		if e.Transaction == nil || e.Application != "HTTPServiceConnection" || e.User != "esmcp" {
			t.Fatalf("an action record outside a transaction or not from the service: %+v", e)
		}
		if outcomes[e.Action] == nil {
			outcomes[e.Action] = map[string]int{}
		}
		outcomes[e.Action][e.Transaction.Outcome]++
		if e.Metadata == "Улики: РегистрСведений.Ули_Действия" {
			registerWrites[e.Action]++
		}
	}
	want := map[string]string{"t1": OutcomeCommitted, "t2": OutcomeCommitted, "t3": OutcomeRolledBack, "t4": OutcomeRolledBack,
		"t5": OutcomeRolledBack, "t6": OutcomeCommitted, "t7": OutcomeCommitted}
	for id, o := range want {
		if len(outcomes[id]) != 1 || outcomes[id][o] == 0 {
			t.Fatalf("%s: outcomes %v, want only %s", id, outcomes[id], o)
		}
	}
	if len(outcomes) != len(want) {
		t.Fatalf("labelled actions %v", outcomes)
	}
	// Метка — на всех записях транзакции: и на записи регистра действий.
	for id, labels := range byTx {
		if len(labels) != 1 {
			t.Fatalf("transaction %s has records with labels %v", id, labels)
		}
	}
	if registerWrites["t1"] == 0 || registerWrites["t7"] == 0 {
		t.Fatalf("writes of the actions register: %v", registerWrites)
	}
}

// Номера события нет в словаре и не будет, а за файлом уже есть новый: файл
// дочитывается без ожидания словаря — запись уходит с «#номер», записи после
// неё тоже, пропуска нет.
func TestUnknownEventInAFinishedFile(t *testing.T) {
	j := newJournal(t)
	s, k := newSource(t, j.dir, t.TempDir(), true)
	open(t, s, k, 0)
	j.add(rec(1, "N", "0", 6, "one"), rec(2, "N", "0", 99, "unknown"), rec(3, "N", "0", 6, "after"))
	j.file = "20261207000000.lgp"
	j.write(j.file, "\xef\xbb\xbf"+header+"\r\n"+testLog+"\r\n\r\n")
	j.add(rec(4, "N", "0", 6, "next file"))
	read(t, s)
	var got []string
	for _, e := range k.events(t) {
		got = append(got, e.Event+":"+e.Comment)
	}
	want := "_$Session$_.Start:one,#99:unknown,_$Session$_.Start:after,_$Session$_.Start:next file"
	if len(k.gaps) != 0 || strings.Join(got, ",") != want {
		t.Fatalf("gaps %v\ngot  %s\nwant %s", k.gaps, strings.Join(got, ","), want)
	}
}

// escollect -once берёт то, что есть в журнале сейчас: запись с номером
// события, которого нет в словаре, не останавливает чтение.
func TestReadAllDoesNotWaitForTheDictionary(t *testing.T) {
	j := newJournal(t)
	s, k := newSource(t, j.dir, t.TempDir(), true)
	open(t, s, k, 0)
	j.add(rec(1, "N", "0", 99, "unknown"), rec(2, "N", "0", 6, "after"))
	if _, err := s.ReadAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	evs := k.events(t)
	if len(k.gaps) != 0 || len(evs) != 2 || evs[0].Event != "#99" || evs[1].Comment != "after" {
		t.Fatalf("gaps %v, events %+v", k.gaps, evs)
	}
}

// Перезапуск без открытых транзакций, и сразу — до новой записи — 1С (или не
// 1С) переписывает последнюю прочитанную запись той же длины: это правка
// прочитанного, пропуск. Проход до места после перезапуска восстанавливает и
// якорь, а не только открытые транзакции.
func TestLastRecordRewrittenRightAfterRestart(t *testing.T) {
	j := newJournal(t)
	state := t.TempDir()
	s, k := newSource(t, j.dir, state, true)
	open(t, s, k, 0)
	j.add(rec(1, "N", "0", 6, "one"), rec(2, "N", "0", 6, "two"))
	read(t, s)
	s2, k2 := newSource(t, j.dir, state, true)
	open(t, s2, k2, k.last())
	read(t, s2)
	text := j.read()
	at := strings.LastIndex(text, `"two"`)
	j.write(j.file, text[:at]+`"owt"`+text[at+len(`"two"`):])
	read(t, s2)
	if len(k2.gaps) != 1 || !strings.Contains(k2.gaps[0], "no longer holds the record the collector read last") {
		t.Fatalf("gaps %v", k2.gaps)
	}
}

// Журнал правили, пока сборщик стоял, а onec.json отстал от буфера (сборщик
// упал после пачки, до onec.json): отпечаток сверяется по более раннему месту,
// автомат идёт с начала файла — правка видна, файл читается заново.
func TestRewrittenWhileDownWithAnOlderDigest(t *testing.T) {
	j := newJournal(t)
	state := t.TempDir()
	s, k := newSource(t, j.dir, state, true)
	open(t, s, k, 0)
	j.add(rec(1, "N", "0", 6, "one"))
	read(t, s)
	old, err := os.ReadFile(filepath.Join(state, StateFile))
	if err != nil {
		t.Fatal(err)
	}
	j.add(rec(2, "N", "0", 6, "two"))
	read(t, s)
	if err := os.WriteFile(filepath.Join(state, StateFile), old, 0o600); err != nil {
		t.Fatal(err)
	}
	text := j.read()
	at := strings.Index(text, `"one"`)
	j.write(j.file, text[:at]+`"eno"`+text[at+len(`"one"`):])
	s2, k2 := newSource(t, j.dir, state, true)
	open(t, s2, k2, k.last())
	read(t, s2)
	if len(k2.gaps) != 1 || !strings.Contains(k2.gaps[0], "was changed before the position") {
		t.Fatalf("gaps %v", k2.gaps)
	}
	if evs := k2.events(t); len(evs) != 2 || evs[0].Comment != "eno" || evs[1].Comment != "two" {
		t.Fatalf("%+v", evs)
	}
}

// Номер транзакции один, соединения разные: это две транзакции, у каждой
// свой исход.
func TestSameTransactionNumberOnTwoConnections(t *testing.T) {
	j := newJournal(t)
	s, k := newSource(t, j.dir, t.TempDir(), true)
	open(t, s, k, 0)
	other := func(r string) string { return strings.Replace(r, ",1,1,1,7,", ",1,1,1,8,", 1) }
	j.add(rec(1, "U", "c1", 1, "a"), other(rec(2, "U", "c1", 1, "b")), rec(3, "C", "c1", 3, "a"), other(rec(4, "R", "c1", 4, "b")))
	read(t, s)
	var got []string
	for _, e := range k.events(t) {
		got = append(got, e.Connection+":"+e.Comment+":"+e.Transaction.Outcome)
	}
	want := "7:a:committed,7:a:committed,8:b:rolled_back,8:b:rolled_back"
	if strings.Join(got, ",") != want {
		t.Fatalf("got  %s\nwant %s", strings.Join(got, ","), want)
	}
}

// Номер действия длиннее 128 байт — не метка.
func TestActionIDTooLongIsNotALabel(t *testing.T) {
	j := newJournal(t)
	s, k := newSource(t, j.dir, t.TempDir(), true)
	s.cfg.AgentUser = "Агент"
	open(t, s, k, 0)
	long := strings.Repeat("a", 129)
	j.add(rec(1, "U", "d1", 1, ""), agent(rec(2, "U", "d1", 5, `{"action_id":"`+long+`","phase":"start"}`)), rec(3, "C", "d1", 3, ""),
		rec(4, "U", "d2", 1, ""), agent(rec(5, "U", "d2", 5, `{"action_id":"`+long[:128]+`","phase":"start"}`)), rec(6, "C", "d2", 3, ""))
	read(t, s)
	evs := k.events(t)
	if len(evs) != 6 {
		t.Fatalf("%d events", len(evs))
	}
	for i, e := range evs {
		if want := map[bool]string{false: "", true: long[:128]}[i >= 3]; e.Action != want {
			t.Fatalf("event %d: action %q", i, e.Action)
		}
	}
}

// Поле «данные»: строка, число (только по грамматике JSON), да/нет, дата
// (31 февраля — не дата), ссылка с переставленными частями UUID, иное —
// деревом как есть.
func TestDataValues(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`{"U"}`, `null`},
		{`{"S","текст ""в кавычках"""}`, `"текст \"в кавычках\""`},
		{`{"N",12.5}`, `12.5`},
		{`{"N",-3}`, `-3`},
		{`{"N",00012}`, `["N","00012"]`},
		{`{"B",1}`, `true`},
		{`{"B",0}`, `false`},
		{`{"D",20261202120001}`, `"2026-12-02T12:00:01"`},
		{`{"D",20260231120000}`, `["D","20260231120000"]`},
		{`{"R",53:9605baeebf668edf11f1ebcb67f19f5c}`, `{"ref":"67f19f5c-ebcb-11f1-9605-baeebf668edf","table":"53"}`},
		{`{"R",53:xyz}`, `{"ref":"53:xyz"}`},
		{`{"X",{1,2}}`, `["X",["1","2"]]`},
	} {
		v, _, ok, err := parseValue([]byte(c.in), 0)
		if err != nil || !ok {
			t.Fatalf("%s: %v %v", c.in, ok, err)
		}
		b, err := marshal(decodeData(v, time.UTC))
		if err != nil || string(b) != c.want {
			t.Fatalf("%s: got %s (%v), want %s", c.in, b, err, c.want)
		}
	}
	if _, ok := localTime("20260231120000", time.UTC); ok {
		t.Fatal("31 February is a time")
	}
}

// Имя нового события легло в словарь уже после того, как проход его прочитал,
// и следом — запись с ним: словарь дочитывается сразу, запись не ждёт
// следующего прохода.
func TestDictionaryReadAgainForANewEvent(t *testing.T) {
	j := newJournal(t)
	s, k := newSource(t, j.dir, t.TempDir(), true)
	open(t, s, k, 0)
	read(t, s)
	armed := true
	s.cfg.Open = func(path string) (*os.File, error) {
		if armed && strings.HasSuffix(path, ".lgp") {
			armed = false
			d, _ := os.ReadFile(filepath.Join(j.dir, DictFile))
			j.write(DictFile, string(d)+",\r\n{4,\"Новое.Событие\",12}")
			j.add(rec(1, "N", "0", 12, "new"))
		}
		return os.Open(path)
	}
	read(t, s)
	if evs := k.events(t); len(evs) != 1 || evs[0].Event != "Новое.Событие" {
		t.Fatalf("%+v", evs)
	}
}

// Словарь: пустое имя объекта метаданных не затирает известное под тем же
// номером; словарь, ставший короче (журнал завели заново), читается с начала.
func TestDictionary(t *testing.T) {
	dir := t.TempDir()
	write := func(log string, lines ...string) {
		t.Helper()
		data := "\xef\xbb\xbf" + header + "\r\n" + log + "\r\n\r\n" + strings.Join(lines, ",\r\n")
		if err := os.WriteFile(filepath.Join(dir, DictFile), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(testLog, `{4,"_$Transaction$_.Commit",3}`, `{5,ed553f8e-94bb-4778-bf20-363d16ce84f8,"Справочник.Товары",1}`,
		`{5,ed553f8e-94bb-4778-bf20-363d16ce84f8,"",1}`, `{1,75a2608f-b888-4211-8db4-a99a96bb8f1c,"Агент",1}`)
	d := newDict(dir, os.Open)
	if err := d.refresh(); err != nil {
		t.Fatal(err)
	}
	if m, _ := d.lookup(kindMeta, "1"); m.name != "Справочник.Товары" || m.id != "ed553f8e-94bb-4778-bf20-363d16ce84f8" {
		t.Fatalf("metadata %+v", m)
	}
	if e, _ := d.lookup(kindEvent, "3"); e.name != "_$Transaction$_.Commit" {
		t.Fatalf("event %+v", e)
	}
	write("0b3d1b1e-0000-4000-8000-000000000001", `{4,"Другое",3}`)
	if err := d.refresh(); err != nil {
		t.Fatal(err)
	}
	if e, _ := d.lookup(kindEvent, "3"); e.name != "Другое" || d.log != "0b3d1b1e-0000-4000-8000-000000000001" {
		t.Fatalf("after the log was started anew: %+v, log %s", e, d.log)
	}
	if _, ok := d.lookup(kindUser, "1"); ok {
		t.Fatal("a user of the old log is still known")
	}
}

// Событие действия может записать любой пользователь 1С
// (ЗаписьЖурналаРегистрации): метку action дают только события esmcp —
// пользователь agent_user, приложение HTTP-сервис, фаза расширения. Чужое
// событие с тем же номером метки не даёт, но видно: claimed_action на всех
// записях его транзакции. Без agent_user меток нет вовсе.
func TestForgedActionIsClaimedNotLabelled(t *testing.T) {
	const id = "20261206T230000Z-0a1b2c3d4e5f"
	cashier := func(r string) string { return strings.Replace(r, ",1,1,1,7,", ",2,1,1,9,", 1) }
	cashierHTTP := func(r string) string { return strings.Replace(r, ",1,1,1,7,", ",2,1,2,9,", 1) }
	write := func(j *journal) {
		j.add(agent(rec(1, "C", "c3", 1, "")), agent(rec(2, "U", "c3", 5, `{"action_id":"`+id+`","phase":"start"}`)),
			agent(rec(3, "U", "c3", 2, "agent")), agent(rec(4, "C", "c3", 3, "")),
			// Кассир из клиента 1С: своя транзакция с событием действия агента.
			cashier(rec(5, "C", "d4", 1, "")), cashier(rec(6, "U", "d4", 5, `{"action_id":"`+id+`","phase":"start"}`)),
			cashier(rec(7, "U", "d4", 2, "cashier")), cashier(rec(8, "C", "d4", 3, "")),
			// Пользователь агента, но из клиента 1С (не HTTP-сервис), и
			// HTTP-сервис без фазы расширения.
			rec(9, "C", "e5", 1, ""), rec(10, "U", "e5", 5, `{"action_id":"`+id+`","phase":"start"}`), rec(11, "C", "e5", 3, ""),
			agent(rec(12, "U", "f6", 5, `{"action_id":"`+id+`"}`)), agent(rec(13, "C", "f6", 3, "")),
			// Кассир через тот же HTTP-сервис.
			cashierHTTP(rec(14, "U", "g7", 5, `{"action_id":"`+id+`","phase":"start"}`)), cashierHTTP(rec(15, "C", "g7", 3, "")))
	}
	j := newJournal(t)
	s, k := newSource(t, j.dir, t.TempDir(), true)
	s.cfg.AgentUser = "Агент"
	open(t, s, k, 0)
	write(j)
	read(t, s)
	var got []string
	for _, e := range k.events(t) {
		got = append(got, e.Transaction.ID[len(e.Transaction.ID)-2:]+":"+e.Action+"/"+e.ClaimedAction)
	}
	want := strings.Repeat("c3:"+id+"/,", 4) + strings.Repeat("d4:/"+id+",", 4) + strings.Repeat("e5:/"+id+",", 3) + strings.Repeat("f6:/"+id+",", 2) + strings.Repeat("g7:/"+id+",", 2)
	if strings.Join(got, ",")+"," != want {
		t.Fatalf("got  %s\nwant %s", strings.Join(got, ","), want)
	}
	// Без agent_user метки нет ни у кого, притязание — у всех.
	j2 := newJournal(t)
	s2, k2 := newSource(t, j2.dir, t.TempDir(), true)
	open(t, s2, k2, 0)
	write(j2)
	read(t, s2)
	for _, e := range k2.events(t) {
		if e.Action != "" || e.ClaimedAction != id {
			t.Fatalf("without agent_user: %+v", e)
		}
	}
	// Агент по UUID пользователя.
	j3 := newJournal(t)
	s3, k3 := newSource(t, j3.dir, t.TempDir(), true)
	s3.cfg.AgentUser = "75A2608F-B888-4211-8DB4-A99A96BB8F1C"
	open(t, s3, k3, 0)
	write(j3)
	read(t, s3)
	if evs := k3.events(t); evs[0].Action != id || evs[4].Action != "" {
		t.Fatalf("agent by UUID: %+v / %+v", evs[0], evs[4])
	}
}

// Событие действия с фазой unknown расширение пишет само, когда транзакцию
// действия закончил чужой код (P-599): оно от esmcp — метка, не притязание.
// То же событие кассира — притязание.
func TestUnknownPhaseIsTheAgents(t *testing.T) {
	const id = "20261207T010000Z-0a1b2c3d4e5f"
	cashier := func(r string) string { return strings.Replace(r, ",1,1,1,7,", ",2,1,1,9,", 1) }
	j := newJournal(t)
	s, k := newSource(t, j.dir, t.TempDir(), true)
	s.cfg.AgentUser = "Агент"
	open(t, s, k, 0)
	j.add(agent(rec(1, "C", "c3", 1, "")), agent(rec(2, "U", "c3", 5, `{"action_id":"`+id+`","phase":"unknown","rows":3,"error":"the configuration's code ended the transaction of the action before its end"}`)),
		agent(rec(3, "U", "c3", 2, "agent")), agent(rec(4, "C", "c3", 3, "")),
		cashier(rec(5, "C", "d4", 1, "")), cashier(rec(6, "U", "d4", 5, `{"action_id":"`+id+`","phase":"unknown"}`)),
		cashier(rec(7, "U", "d4", 2, "cashier")), cashier(rec(8, "C", "d4", 3, "")))
	read(t, s)
	var got []string
	for _, e := range k.events(t) {
		got = append(got, e.Transaction.ID[len(e.Transaction.ID)-2:]+":"+e.Action+"/"+e.ClaimedAction)
	}
	want := strings.Repeat("c3:"+id+"/,", 4) + strings.Repeat("d4:/"+id+",", 4)
	if strings.Join(got, ",")+"," != want {
		t.Fatalf("got  %s\nwant %s", strings.Join(got, ","), want)
	}
}

// Запись оборвана посреди (1С или ОС упали), а 1С пишет дальше в тот же файл:
// оборванное уходит записью «не разобрано», записи после него — своим
// чередом, перезапуск их не повторяет.
func TestTornRecordGoesAsUnparsed(t *testing.T) {
	j := newJournal(t)
	state := t.TempDir()
	s, k := newSource(t, j.dir, state, true)
	open(t, s, k, 0)
	j.add(rec(1, "N", "0", 6, "before"))
	read(t, s)
	full := rec(2, "N", "0", 6, "torn")
	torn := full[:strings.Index(full, ",1,1,1,7,")+len(",1,1")]
	j.write(j.file, j.read()+",\r\n"+torn)
	read(t, s)
	j.add(rec(3, "N", "0", 6, "after"), rec(4, "U", "a1", 1, "begin"), rec(5, "U", "a1", 2, "delete"), rec(6, "C", "a1", 3, "commit"))
	read(t, s)
	var got []string
	for _, e := range k.events(t) {
		o := ""
		if e.Transaction != nil {
			o = ":" + e.Transaction.Outcome
		}
		got = append(got, e.Type+":"+e.Comment+o)
	}
	want := "1c-event:before,1c-unparsed:,1c-event:after,1c-event:begin:committed,1c-event:delete:committed,1c-event:commit:committed"
	if strings.Join(got, ",") != want || len(k.gaps) != 0 {
		t.Fatalf("gaps %v\ngot  %s\nwant %s", k.gaps, strings.Join(got, ","), want)
	}
	if evs := k.events(t); evs[1].Raw != torn {
		t.Fatalf("unparsed %q, want %q", evs[1].Raw, torn)
	}
	s2, k2 := newSource(t, j.dir, state, true)
	open(t, s2, k2, k.last())
	read(t, s2)
	if len(k2.bodies) != 0 || len(k2.gaps) != 0 {
		t.Fatalf("after a restart: %d records, gaps %v", len(k2.bodies), k2.gaps)
	}
}

// Обрыв на каждом месте записи. Вне строк обрыв виден сразу; внутри строки
// начало следующей записи может быть и текстом комментария записи, которую
// ещё пишут, — такая ждёт tornWait. Записи после обрыва уходят ровно один
// раз, перезапуск ничего не повторяет и пропусков нет.
func TestTornRecordAtEveryCut(t *testing.T) {
	full := rec(2, "N", "0", 6, `torn "quoted" text`)
	for cut := 1; cut < len(full); cut++ {
		j := newJournal(t)
		state := t.TempDir()
		s, k := newSource(t, j.dir, state, true)
		base := time.Now()
		now := base
		s.now = func() time.Time { return now }
		open(t, s, k, 0)
		j.add(rec(1, "N", "0", 6, "before"))
		j.write(j.file, j.read()+",\r\n"+full[:cut])
		j.add(rec(3, "N", "0", 6, "after-1"), rec(4, "N", "0", 6, "after-2"))
		read(t, s)
		// Внутри строки обрыв может ждать (значение не кончилось) или уйти
		// сразу (кавычки дальше разошлись — не формат журнала).
		inString := quoted([]byte(full[:cut]+",\r\n{"), 0, cut+3)
		if n := len(k.events(t)); n != 1 && n != 4 || !inString && n != 4 {
			t.Fatalf("cut %d (in a string %v): %d records at once", cut, inString, n)
		}
		now = base.Add(tornWait + time.Second)
		read(t, s)
		var got []string
		for _, e := range k.events(t) {
			got = append(got, e.Type+":"+e.Comment)
		}
		if strings.Join(got, ",") != "1c-event:before,1c-unparsed:,1c-event:after-1,1c-event:after-2" || len(k.gaps) != 0 {
			t.Fatalf("cut %d: %v, gaps %v", cut, got, k.gaps)
		}
		if e := k.events(t)[1]; e.Raw+e.RawBase64 != full[:cut] && e.RawBase64 != base64.StdEncoding.EncodeToString([]byte(full[:cut])) {
			t.Fatalf("cut %d: unparsed %q %q", cut, e.Raw, e.RawBase64)
		}
		s2, k2 := newSource(t, j.dir, state, true)
		open(t, s2, k2, k.last())
		read(t, s2)
		if len(k2.bodies) != 0 || len(k2.gaps) != 0 {
			t.Fatalf("cut %d, after a restart: %d records, gaps %v", cut, len(k2.bodies), k2.gaps)
		}
	}
}

// Запись, которую 1С ещё пишет, а в её комментарии — строка, похожая на
// начало записи. Пока она стоит меньше tornWait — это не обрыв: дописанная,
// она уходит целиком. Обрывом она становится, когда стоит tornWait, когда
// файл не менялся tornWait (сборщик запустили после сбоя) и в последнем
// проходе файла (1С пишет уже новый).
func TestRecordLikeLineInARecordBeingWritten(t *testing.T) {
	const tail = "TAIL"
	full := rec(2, "N", "0", 6, "x\r\n"+rec(9, "N", "0", 2, "FORGED")+",\r\n"+tail)
	partial := full[:strings.Index(full, tail)+len(tail)]
	got := func(k *sink) string {
		var out []string
		for _, e := range k.events(t) {
			out = append(out, e.Type+":"+strings.SplitN(e.Comment, "\r\n", 2)[0])
		}
		return strings.Join(out, ",")
	}
	t.Run("written", func(t *testing.T) {
		j := newJournal(t)
		s, k := newSource(t, j.dir, t.TempDir(), true)
		base := time.Now()
		now := base
		s.now = func() time.Time { return now }
		open(t, s, k, 0)
		j.add(rec(1, "N", "0", 6, "before"))
		j.write(j.file, j.read()+",\r\n"+partial)
		read(t, s)
		now = base.Add(tornWait / 2)
		read(t, s)
		if g := got(k); g != "1c-event:before" {
			t.Fatalf("while the record is written: %s", g)
		}
		j.write(j.file, j.read()+full[len(partial):])
		read(t, s)
		if g := got(k); g != "1c-event:before,1c-event:x" || k.events(t)[1].Comment != "x\r\n"+rec(9, "N", "0", 2, "FORGED")+",\r\n"+tail {
			t.Fatalf("written: %s", g)
		}
	})
	t.Run("stands", func(t *testing.T) {
		j := newJournal(t)
		s, k := newSource(t, j.dir, t.TempDir(), true)
		base := time.Now()
		now := base
		s.now = func() time.Time { return now }
		open(t, s, k, 0)
		j.add(rec(1, "N", "0", 6, "before"))
		j.write(j.file, j.read()+",\r\n"+partial)
		read(t, s)
		now = base.Add(tornWait + time.Second)
		read(t, s)
		if g := got(k); g != "1c-event:before,1c-unparsed:" {
			t.Fatalf("after tornWait: %s", g)
		}
		// Остаток (кавычки в нём удвоены — это текст, не запись) уходит «не
		// разобрано», как только за ним начнётся запись.
		j.add(rec(3, "N", "0", 6, "after"))
		read(t, s)
		if g := got(k); g != "1c-event:before,1c-unparsed:,1c-unparsed:,1c-event:after" || len(k.gaps) != 0 {
			t.Fatalf("after tornWait: %s, gaps %v", g, k.gaps)
		}
	})
	t.Run("old file", func(t *testing.T) {
		j := newJournal(t)
		j.add(rec(1, "N", "0", 6, "before"))
		j.write(j.file, j.read()+",\r\n"+partial)
		old := time.Now().Add(-time.Minute)
		if err := os.Chtimes(filepath.Join(j.dir, j.file), old, old); err != nil {
			t.Fatal(err)
		}
		s, k := newSource(t, j.dir, t.TempDir(), true)
		open(t, s, k, 0)
		read(t, s)
		if g := got(k); g != "1c-event:before,1c-unparsed:" {
			t.Fatalf("a file that stands: %s", g)
		}
	})
	t.Run("switch", func(t *testing.T) {
		// 1С пишет уже новый файл: запись в старом не допишется — обрыв, а
		// хвост после «начала записи» — не целая запись (пропуск).
		j := newJournal(t)
		s, k := newSource(t, j.dir, t.TempDir(), true)
		open(t, s, k, 0)
		j.add(rec(1, "N", "0", 6, "before"))
		j.write(j.file, j.read()+",\r\n"+partial)
		read(t, s)
		if g := got(k); g != "1c-event:before" {
			t.Fatalf("before the switch: %s", g)
		}
		j.file = "20261207000000.lgp"
		j.write(j.file, "\xef\xbb\xbf"+header+"\r\n"+testLog+"\r\n\r\n")
		j.add(rec(4, "N", "0", 6, "next"))
		read(t, s)
		if g := got(k); g != "1c-event:before,1c-unparsed:,1c-event:next" || len(k.gaps) != 1 || !strings.Contains(k.gaps[0], "not a whole record") {
			t.Fatalf("at the switch: %s, gaps %v", g, k.gaps)
		}
		if u := k.events(t)[1]; u.Raw != partial[:strings.Index(partial, "\r\n{20261202120009")] {
			t.Fatalf("unparsed %q", u.Raw)
		}
	})
}

// Значение длиннее maxWindow не разбирается: 1c-skipped с местом, длиной и
// SHA-256, чтение идёт дальше. Конец значения ищется по кавычкам и скобкам:
// текст, похожий на запись, внутри комментария записью не становится.
// Пока значение дописывается — ждать; перезапуск пропуск не повторяет.
func TestOverlongValueIsSkipped(t *testing.T) {
	savedW, savedM := window, maxWindow
	window, maxWindow = 1024, 4096
	t.Cleanup(func() { window, maxWindow = savedW, savedM })
	j := newJournal(t)
	state := t.TempDir()
	s, k := newSource(t, j.dir, state, true)
	open(t, s, k, 0)
	j.add(rec(1, "N", "0", 6, "before"))
	read(t, s)
	fake := "\r\n" + rec(9, "N", "0", 2, "FORGED") + ",\r\n"
	// Скобки в строке — не скобки значения.
	long := "{{" + strings.Repeat("x", 3000) + fake + strings.Repeat("y", 6000)
	big := rec(2, "N", "0", 6, long)
	// Сначала — больше maxWindow, но не вся запись, и начало «записи» в её
	// комментарии уже есть: она дописывается, ждать.
	half := j.read() + ",\r\n" + big[:5500]
	j.write(j.file, half)
	read(t, s)
	if n := len(k.events(t)); n != 1 || len(k.gaps) != 0 {
		t.Fatalf("while the long record is written: %d records, gaps %v", n, k.gaps)
	}
	j.write(j.file, half+big[5500:])
	j.add(rec(3, "N", "0", 2, "AGENT CHANGE"))
	read(t, s)
	evs := k.events(t)
	var got []string
	for _, e := range evs {
		got = append(got, e.Type+":"+e.Comment)
	}
	if strings.Join(got, ",") != "1c-event:before,1c-skipped:,1c-event:AGENT CHANGE" || len(k.gaps) != 0 {
		t.Fatalf("%v, gaps %v", got, k.gaps)
	}
	text := j.read()
	at := strings.Index(text, "{20261202120002,")
	sum := sha256.Sum256([]byte(big))
	if evs[1].Offset != int64(at) || evs[1].Length != int64(len(big)) || evs[1].SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("skipped %+v, want offset %d, length %d", evs[1], at, len(big))
	}
	s2, k2 := newSource(t, j.dir, state, true)
	open(t, s2, k2, k.last())
	j.add(rec(4, "N", "0", 6, "next"))
	read(t, s2)
	if evs := k2.events(t); len(evs) != 1 || evs[0].Comment != "next" || len(k2.gaps) != 0 {
		t.Fatalf("after a restart: %+v, gaps %v", evs, k2.gaps)
	}
	// Мусор длиннее maxWindow (не значение) — до следующей записи.
	j2 := newJournal(t)
	s3, k3 := newSource(t, j2.dir, t.TempDir(), true)
	open(t, s3, k3, 0)
	j2.write(j2.file, j2.read()+strings.Repeat("z", 10000)+"\r\n"+rec(5, "N", "0", 6, "after garbage"))
	read(t, s3)
	if evs := k3.events(t); len(evs) != 2 || evs[0].Type != TypeSkipped || evs[1].Comment != "after garbage" {
		t.Fatalf("%+v", evs)
	}
	// Разделителей перед мусором больше, чем в одном чтении, и мусор — нули.
	j3 := newJournal(t)
	s4, k4 := newSource(t, j3.dir, t.TempDir(), true)
	open(t, s4, k4, 0)
	j3.write(j3.file, j3.read()+strings.Repeat(" ,\r\n", 1500)+strings.Repeat("\x00", 10000)+"\r\n"+rec(6, "N", "0", 6, "after zeros"))
	read(t, s4)
	if evs := k4.events(t); len(evs) != 2 || evs[0].Type != TypeSkipped || evs[1].Comment != "after zeros" {
		t.Fatalf("%+v", evs)
	}
}

// withoutCommit — словарь журнала без события конца транзакции (Commit, 3):
// 1С записала запись раньше, чем вход увидел имя.
func withoutCommit(t *testing.T, j *journal) (restore func()) {
	t.Helper()
	dict, err := os.ReadFile(filepath.Join(j.dir, DictFile))
	if err != nil {
		t.Fatal(err)
	}
	without := strings.Replace(string(dict), "{4,\"_$Transaction$_.Commit\",3},\r\n", "", 1)
	if without == string(dict) {
		t.Fatal("dictionary fixture changed")
	}
	j.write(DictFile, without)
	return func() { j.write(DictFile, string(dict)) }
}

// Поиск начала записи после длинного значения идёт кусками: начало записи
// на стыке кусков находится (иначе запись после стыка ушла бы в пропуск).
func TestNextRecordAtAcrossTheWindow(t *testing.T) {
	saved := window
	window = 64
	t.Cleanup(func() { window = saved })
	start := "\r\n{20261202120001,N,"
	for pad := 30; pad < 100; pad++ {
		data := strings.Repeat("x", pad) + start + strings.Repeat("y", 10)
		p := filepath.Join(t.TempDir(), "f.lgp")
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		fh, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		got, err := nextRecordAt(fh, 0, int64(len(data)))
		fh.Close()
		if err != nil || got != int64(pad+2) {
			t.Fatalf("the record start after %d bytes: found at %d (%v)", pad, got, err)
		}
	}
}

// escollect -once: запись транзакции с событием, которого нет в словаре, не
// берётся — запуск встаёт перед ней; следующий запуск со словарём отдаёт
// транзакцию целиком, с исходом. Ничего не пропадает.
func TestOnceStopsBeforeAnUnnamedTransactionRecord(t *testing.T) {
	j := newJournal(t)
	restore := withoutCommit(t, j)
	state := t.TempDir()
	s, k := newSource(t, j.dir, state, true)
	open(t, s, k, 0)
	j.add(rec(1, "U", "a9", 1, "begin"), rec(2, "U", "a9", 2, "delete"), rec(3, "C", "a9", 3, "commit"), rec(4, "N", "0", 6, "after"))
	if _, err := s.ReadAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(k.events(t)); n != 0 || len(k.gaps) != 0 {
		t.Fatalf("first run: %d records, gaps %v", n, k.gaps)
	}
	restore()
	s2, k2 := newSource(t, j.dir, state, true)
	open(t, s2, k2, k.last())
	if _, err := s2.ReadAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range k2.events(t) {
		o := ""
		if e.Transaction != nil {
			o = ":" + e.Transaction.Outcome
		}
		got = append(got, e.Comment+o)
	}
	if strings.Join(got, ",") != "begin:committed,delete:committed,commit:committed,after" || len(k2.gaps) != 0 {
		t.Fatalf("second run: %v, gaps %v", got, k2.gaps)
	}
	// Словарь так и не догнал, а файл давно не менялся: запуск не встаёт
	// перед записью навсегда — она без имени (транзакция держится), дальше
	// всё своим чередом.
	j3 := newJournal(t)
	withoutCommit(t, j3)
	s3, k3 := newSource(t, j3.dir, t.TempDir(), true)
	open(t, s3, k3, 0)
	j3.add(rec(1, "U", "a9", 1, "begin"), rec(3, "C", "a9", 3, "commit"), rec(4, "N", "0", 6, "after"))
	old := time.Now().Add(-time.Minute)
	if err := os.Chtimes(filepath.Join(j3.dir, j3.file), old, old); err != nil {
		t.Fatal(err)
	}
	if _, err := s3.ReadAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if evs := k3.events(t); len(evs) != 1 || evs[0].Comment != "after" || len(k3.gaps) != 0 {
		t.Fatalf("an old file: %+v, gaps %v", evs, k3.gaps)
	}
}

// Конец транзакции взят без имени (словарь отстал дольше unknownWait):
// транзакция держится, после перезапуска — тоже (решение в onec.json, хотя
// имя уже есть), и уходит по hold_for с исходом по записи конца, когда имя
// стало известно. Каждая запись — один раз.
func TestUnnamedEndSurvivesARestart(t *testing.T) {
	j := newJournal(t)
	restore := withoutCommit(t, j)
	state := t.TempDir()
	s, k := newSource(t, j.dir, state, true)
	now := time.Now()
	s.now = func() time.Time { return now }
	open(t, s, k, 0)
	j.add(rec(1, "U", "a9", 1, "begin"), rec(2, "U", "a9", 2, "delete"), rec(3, "C", "a9", 3, "commit"))
	read(t, s)
	now = now.Add(unknownWait + time.Second)
	read(t, s)
	if n := len(k.events(t)); n != 0 {
		t.Fatalf("%d records before the end of the transaction", n)
	}
	restore()
	s2, k2 := newSource(t, j.dir, state, true)
	open(t, s2, k2, k.last())
	read(t, s2)
	if n := len(k2.events(t)); n != 0 {
		t.Fatalf("the pass up to the place ended the transaction: %d records", n)
	}
	j.add(rec(10100, "N", "0", 6, "an hour later"))
	read(t, s2)
	var got []string
	for _, e := range k2.events(t) {
		o := ""
		if e.Transaction != nil {
			o = ":" + e.Transaction.Outcome
		}
		got = append(got, e.Comment+o)
	}
	if strings.Join(got, ",") != "begin:committed,delete:committed,commit:committed,an hour later" || len(k2.gaps) != 0 {
		t.Fatalf("%v, gaps %v", got, k2.gaps)
	}
}

// Записи с номерами событий, которых нет в словаре, лежавшие в файле вместе,
// ждут словаря вместе — один срок, а не по сроку на каждую; правка номера на
// месте срок не продлевает.
func TestUnknownEventsWaitTogether(t *testing.T) {
	j := newJournal(t)
	s, k := newSource(t, j.dir, t.TempDir(), true)
	now := time.Now()
	s.now = func() time.Time { return now }
	open(t, s, k, 0)
	var recs []string
	for i := 0; i < 30; i++ {
		recs = append(recs, rec(1+i, "N", "0", 1000+i, "junk"))
	}
	j.add(append(recs, rec(100, "N", "0", 2, "AGENT CHANGE"))...)
	read(t, s)
	for step := 0; step < 3; step++ {
		// Номер первой записи правят на месте (той же длины) каждые 4 с.
		text := j.read()
		at := strings.Index(text, ",1,1,1,7,10")
		j.write(j.file, text[:at]+fmt.Sprintf(",1,1,1,7,%d", 1100+step)+text[at+len(",1,1,1,7,1000"):])
		now = now.Add(4 * time.Second)
		read(t, s)
	}
	evs := k.events(t)
	if len(evs) != 31 || evs[30].Comment != "AGENT CHANGE" {
		t.Fatalf("after 12 s: %d records", len(evs))
	}
}

// Мусор в словаре (дописан в 1Cv8.lgf) и строка, оборванная сбоем посреди
// записи, не останавливают словарь: имена после них узнаются; строка,
// которую ещё пишут (за ней ничего), ждёт.
func TestDictionarySkipsGarbageAndTornEntries(t *testing.T) {
	j := newJournal(t)
	dict, _ := os.ReadFile(filepath.Join(j.dir, DictFile))
	j.write(DictFile, string(dict)+",\r\n}}}\x00\"\"\"garbage{},\r\n{1,0d8c1e2a-1111-4222-8333-944455566600,\"Новый\",7},\r\n{2,\"hos"+
		",\r\n{4,\"Улики.Действие\",12},\r\n{4,\"Ещё.Пишется")
	var skipped []int64
	d := newDict(j.dir, os.Open)
	d.skipped = func(off int64, n int) { skipped = append(skipped, off) }
	if err := d.refresh(); err != nil {
		t.Fatal(err)
	}
	if u, _ := d.lookup(kindUser, "7"); u.name != "Новый" {
		t.Fatalf("a user after garbage: %+v", u)
	}
	if e, _ := d.lookup(kindEvent, "12"); e.name != "Улики.Действие" {
		t.Fatalf("an event after a torn entry: %+v", e)
	}
	if len(skipped) != 2 {
		t.Fatalf("skipped at %v", skipped)
	}
	// Последняя строка ещё пишется: дописали — узналась.
	d2, _ := os.ReadFile(filepath.Join(j.dir, DictFile))
	j.write(DictFile, string(d2)+"\",13}")
	if err := d.refresh(); err != nil {
		t.Fatal(err)
	}
	if e, _ := d.lookup(kindEvent, "13"); e.name != "Ещё.Пишется" || len(skipped) != 2 {
		t.Fatalf("the entry being written: %+v, skipped %v", e, skipped)
	}
	// Через вход: записи с событием из-за оборванной строки — с именем и меткой.
	s, k := newSource(t, j.dir, t.TempDir(), true)
	s.cfg.AgentUser = "Агент"
	open(t, s, k, 0)
	j.add(agent(rec(1, "U", "c9", 1, "begin")), agent(rec(2, "U", "c9", 12, `{"action_id":"A9","phase":"start"}`)), agent(rec(3, "C", "c9", 3, "commit")))
	read(t, s)
	for _, e := range k.events(t) {
		if strings.HasPrefix(e.Event, "#") || e.Action != "A9" {
			t.Fatalf("%+v", e)
		}
	}
}

// Строка словаря, оборванная перед «}», — за ней строки словаря разбираются
// как её вложенные значения до конца файла: она оборвана, а не пишется, и
// имена после неё узнаются. Словарь, который переписали, а не дописали
// (строка вставлена в середину), читается с начала.
func TestDictionaryCutEntryAndRewrite(t *testing.T) {
	j := newJournal(t)
	dict, _ := os.ReadFile(filepath.Join(j.dir, DictFile))
	j.write(DictFile, string(dict)+",\r\n{4,\"Улики.ДоИзменения\",7,\r\n{4,\"Улики.После\",12}")
	var skipped []int64
	d := newDict(j.dir, os.Open)
	d.skipped = func(off int64, n int) { skipped = append(skipped, off) }
	if err := d.refresh(); err != nil {
		t.Fatal(err)
	}
	if e, _ := d.lookup(kindEvent, "12"); e.name != "Улики.После" || len(skipped) != 1 {
		t.Fatalf("after an entry cut before its brace: %+v, skipped %v", e, skipped)
	}
	// Переписан: строка — в середине, ещё одна — в конце.
	j2 := newJournal(t)
	d2 := newDict(j2.dir, os.Open)
	if err := d2.refresh(); err != nil {
		t.Fatal(err)
	}
	first := "{1,75a2608f-b888-4211-8db4-a99a96bb8f1c,\"Агент\",1}"
	text := strings.Replace(string(dict), first, first+",\r\n{4,\"Вставлено\",20}", 1) + ",\r\n{4,\"В конце\",21}"
	j2.write(DictFile, text)
	if err := d2.refresh(); err != nil {
		t.Fatal(err)
	}
	if a, _ := d2.lookup(kindEvent, "20"); a.name != "Вставлено" {
		t.Fatalf("the entry inserted in the middle: %+v", a)
	}
	if b, _ := d2.lookup(kindEvent, "21"); b.name != "В конце" {
		t.Fatalf("the entry at the end: %+v", b)
	}
}

// atEmit — буфер, который помнит onec.json на момент каждой отдачи:
// сборщик мог упасть сразу после неё, до сохранения в конце прохода.
type atEmit struct {
	sink
	path  string
	saved []byte
}

func (k *atEmit) Emit(bodies [][]byte, cursor uint64) (uint64, error) {
	k.saved, _ = os.ReadFile(k.path)
	return k.sink.Emit(bodies, cursor)
}

// Решение «запись транзакции — без имени события» ложится в onec.json раньше
// отдачи: сборщик упал сразу после неё, а словарь тем временем догнал —
// проход до места после перезапуска берёт запись так же (без имени), и
// транзакция не кончается в нём молча.
func TestUnnamedDecisionIsSavedBeforeTheRecordsGo(t *testing.T) {
	j := newJournal(t)
	restore := withoutCommit(t, j)
	state := t.TempDir()
	s, err := New(Config{Dir: j.dir, Zone: "UTC", FromStart: true, StateDir: state, Quiet: time.Nanosecond}, nil)
	if err != nil {
		t.Fatal(err)
	}
	k := &atEmit{path: filepath.Join(state, StateFile)}
	now := time.Now()
	s.now = func() time.Time { return now }
	if err := s.Open(0, k); err != nil {
		t.Fatal(err)
	}
	j.add(rec(1, "U", "a9", 1, "begin"), rec(2, "U", "a9", 2, "delete"), rec(3, "C", "a9", 3, "commit"), rec(4, "N", "0", 6, "other"))
	if _, err := s.Read(); err != nil {
		t.Fatal(err)
	}
	now = now.Add(unknownWait + time.Second)
	if _, err := s.Read(); err != nil {
		t.Fatal(err)
	}
	if evs := k.events(t); len(evs) != 1 || evs[0].Comment != "other" {
		t.Fatalf("%+v", evs)
	}
	// Упал сразу после отдачи «other».
	if err := os.WriteFile(k.path, k.saved, 0o600); err != nil {
		t.Fatal(err)
	}
	restore()
	s2, k2 := newSource(t, j.dir, state, true)
	open(t, s2, k2, k.last())
	j.add(rec(10100, "N", "0", 6, "an hour later"))
	read(t, s2)
	var got []string
	for _, e := range k2.events(t) {
		o := ""
		if e.Transaction != nil {
			o = ":" + e.Transaction.Outcome
		}
		got = append(got, e.Comment+o)
	}
	if strings.Join(got, ",") != "begin:committed,delete:committed,commit:committed,an hour later" || len(k2.gaps) != 0 {
		t.Fatalf("%v, gaps %v", got, k2.gaps)
	}
}
