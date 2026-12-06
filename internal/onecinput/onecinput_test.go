package onecinput

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"strings"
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
	return s, &sink{}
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
	open(t, s, k, 0)
	j.add(rec(1, "C", "c3", 1, ""),
		rec(2, "U", "c3", 5, `{"action_id":"20261206T230000Z-0a1b2c","agent":"support-bot"}`),
		rec(3, "U", "c3", 2, ""), rec(4, "C", "c3", 3, ""),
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
	for _, b := range k.bodies {
		if len(b) > 4096 {
			t.Fatalf("a body of %d bytes", len(b))
		}
		var p Part
		if json.Unmarshal(b, &p) == nil && p.Type == TypePart {
			parts++
			if p.Part != parts {
				t.Fatalf("part %d of %d", p.Part, p.Parts)
			}
			text.WriteString(p.Text)
		}
	}
	var e Event
	if err := json.Unmarshal([]byte(text.String()), &e); err != nil || e.Comment != long || parts < 2 {
		t.Fatalf("%d parts: %v", parts, err)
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
	armed := true
	s.now = func() time.Time {
		if armed {
			armed = false
			j.file = old
			j.add(rec(2, "N", "0", 6, "late"))
			j.file = "20261207000000.lgp"
		}
		return time.Now()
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
	open(t, s, k, 0)
	long := strings.Repeat("a", 129)
	j.add(rec(1, "U", "d1", 1, ""), rec(2, "U", "d1", 5, `{"action_id":"`+long+`"}`), rec(3, "C", "d1", 3, ""),
		rec(4, "U", "d2", 1, ""), rec(5, "U", "d2", 5, `{"action_id":"`+long[:128]+`"}`), rec(6, "C", "d2", 3, ""))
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
