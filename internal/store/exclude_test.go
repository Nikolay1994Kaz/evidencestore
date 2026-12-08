package store

// Запуск без записей, которые не те, что под их листьями (DECISIONS, п. 90).

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/auditchain"
	"github.com/Nikolay1994Kaz/evidencestore/internal/config"
	"github.com/Nikolay1994Kaz/evidencestore/internal/evidence"
	"github.com/Nikolay1994Kaz/evidencestore/internal/evlog"
	"github.com/Nikolay1994Kaz/evidencestore/internal/proof"
)

// recordFrame — где на диске кадр записи source/seq: файл сегмента, смещение
// кадра и длина записи.
func recordFrame(t *testing.T, cfg *config.Config, source string, seq uint64) (string, int, int) {
	t.Helper()
	evDir, _, _ := dirs(cfg)
	segs, _ := filepath.Glob(filepath.Join(evDir, "seg_*.log"))
	for _, seg := range segs {
		data, err := os.ReadFile(seg)
		if err != nil {
			t.Fatal(err)
		}
		for off := 16; off+8 <= len(data); {
			n := int(binary.BigEndian.Uint32(data[off:]))
			if sealed, err := evidence.Unmarshal(data[off+8 : off+8+n]); err == nil && sealed.Source == source && sealed.Seq == seq {
				return seg, off, n
			}
			off += 8 + n
		}
	}
	t.Fatalf("записи %s/%d нет в журнале", source, seq)
	return "", 0, 0
}

// breakRecord портит байт тела записи, не трогая CRC кадра: так выглядит сбой
// диска, а не правка.
func breakRecord(t *testing.T, cfg *config.Config, source string, seq uint64) {
	t.Helper()
	path, off, n := recordFrame(t, cfg, source, seq)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data[off+8+n-20] ^= 1
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// exclusions — события 14 в цепи.
func exclusions(t *testing.T, cfg *config.Config) []auditchain.Leaf {
	t.Helper()
	_, chainDir, _ := dirs(cfg)
	var out []auditchain.Leaf
	if err := auditchain.ScanLeaves(chainDir, func(_ uint64, l auditchain.Leaf) error {
		if l.Type == auditchain.EventExcluded {
			out = append(out, l)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func damagedOf(t *testing.T, err error) []DamagedRecord {
	t.Helper()
	var de *DamagedError
	if !errors.As(err, &de) {
		t.Fatalf("ждали перечень испорченных записей: %v", err)
	}
	return de.Records
}

// chainFiles — размеры файлов цепи: что подъём в неё ничего не дописал.
func chainFiles(t *testing.T, cfg *config.Config) map[string]int64 {
	t.Helper()
	_, chainDir, _ := dirs(cfg)
	entries, err := os.ReadDir(chainDir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int64{}
	for _, e := range entries {
		if fi, err := e.Info(); err == nil && fi.Mode().IsRegular() {
			out[e.Name()] = fi.Size()
		}
	}
	return out
}

// ⭐ Две записи не те, что под листами: одна изменена вместе с CRC кадра,
// у другой испорчено тело (CRC не сходится). Подъём называет обе разом — а не
// первую, — и без слова оператора не стартует; проверка без слова в цепь
// ничего не пишет.
func TestDamagedRecordsStopStartTogether(t *testing.T) {
	s, c, cfg := windowStore(t, Options{})
	s.Close()
	patchRecord(t, cfg, "abs-core", 2, func(rec []byte) { rec[len(rec)-20] ^= 1 })
	breakRecord(t, cfg, "abs-core", 5)
	before := chainFiles(t, cfg)

	_, err := reopen(cfg, c)
	if !errors.Is(err, ErrEvidenceChanged) || !errors.Is(err, evlog.ErrCorrupt) {
		t.Fatalf("подъём: %v", err)
	}
	got := damagedOf(t, err)
	if len(got) != 2 || got[0].Source != "abs-core" || got[0].Seq != 2 || got[0].Found != foundChanged ||
		got[1].Seq != 5 || got[1].Found != foundUnreadable || got[1].Detail != "crc mismatch" {
		t.Fatalf("перечень: %+v", got)
	}
	want := "-positions " + strconv.FormatUint(got[0].Position, 10) + "," + strconv.FormatUint(got[1].Position, 10) + " -by"
	if !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "abs-core/2") || !strings.Contains(err.Error(), "abs-core/5") {
		t.Fatalf("отказ не называет записи и слово: %v", err)
	}

	err = CheckEvidence(cfg, Options{Logger: quiet, Now: c.now})
	if again := damagedOf(t, err); len(again) != 2 || again[0].Position != got[0].Position || again[1].Position != got[1].Position {
		t.Fatalf("проверка без слова: %+v", again)
	}
	if after := chainFiles(t, cfg); !mapsEqual(after, before) {
		t.Fatalf("подъём без слова дописал цепь: %v → %v", before, after)
	}
}

func mapsEqual(a, b map[string]int64) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// ⭐ Со словом оператора хранилище стартует без испорченных записей: каждое
// исключение — событие в цепи (кто, что нашлось), пакеты, которым нужна
// улика исключённой записи, — отказ ErrExcluded, остальные выдаются и
// проверяются, приём идёт дальше, а повтор исключённого номера — конфликт.
// Следующему запуску слово не нужно, и события не повторяются.
func TestExcludeWordStartsWithoutRecords(t *testing.T) {
	s, c, cfg := windowStore(t, Options{})
	s.Close()
	patchRecord(t, cfg, "abs-core", 2, func(rec []byte) { rec[len(rec)-20] ^= 1 })
	breakRecord(t, cfg, "abs-core", 5)
	_, err := reopen(cfg, c)
	damaged := damagedOf(t, err)
	positions := []uint64{damaged[0].Position, damaged[1].Position}

	s, err = Open(cfg, Options{Logger: quiet, Now: c.now, NoBackground: true, Exclude: positions, ExcludeBy: "ivanov"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	evs := exclusions(t, cfg)
	if len(evs) != 2 {
		t.Fatalf("событий исключения %d", len(evs))
	}
	for i, l := range evs {
		var ev exclusionEvent
		if err := json.Unmarshal(l.Payload, &ev); err != nil {
			t.Fatal(err)
		}
		d := damaged[i]
		if l.Scope != "abs-core" || l.Subject != strconv.FormatUint(d.Seq, 10) || ev.Position != d.Position || ev.By != "ivanov" ||
			ev.Found != d.Found || ev.ReceivedAt != d.ReceivedAt.UnixNano() || len(ev.LeafDigest) != 64 || (ev.Digest != "") != (d.Found == foundChanged) {
			t.Fatalf("событие %d: %s/%s %+v", i, l.Scope, l.Subject, ev)
		}
	}
	// Исключённые записи — в индексе по листу, по одной: номера заняты.
	if st := s.Status(); len(st.Excluded) != 2 || st.Excluded[0].Seq != 2 || st.Excluded[1].Seq != 5 ||
		len(st.Sources) == 0 || st.Sources[0].Name != "abs-core" || st.Sources[0].Records != 8 || st.Sources[0].MaxSeq != 8 {
		t.Fatalf("status: %+v %+v", st.Excluded, st.Sources)
	}

	for _, seq := range []uint64{2, 5} {
		if _, err := s.Proof("abs-core", seq, false); !errors.Is(err, ErrExcluded) || !strings.Contains(err.Error(), "abs-core/"+strconv.FormatUint(seq, 10)) {
			t.Fatalf("пакет исключённой записи %d: %v", seq, err)
		}
	}
	tr := trustOf(t, s)
	for _, seq := range []uint64{1, 3, 6} {
		b, err := s.Proof("abs-core", seq, false)
		if err != nil {
			t.Fatalf("пакет записи %d: %v", seq, err)
		}
		if r := proof.Verify(b, tr); !r.Valid() {
			t.Fatalf("пакет записи %d: %s", seq, r.Verdict())
		}
	}
	from, to := clockAt(10, 0, 0), clockAt(10, 8, 0)
	w, err := s.ProofWindow(from, to, "", false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if r := proof.VerifyWindow(roundTrip(t, w), tr, from, to); !r.Valid() {
		t.Fatalf("пакет за окно без улик: %s", r.Verdict())
	}
	if _, err := s.ProofWindow(from, to, "abs-core", true, 0); !errors.Is(err, ErrExcluded) {
		t.Fatalf("пакет за окно с уликами источника: %v", err)
	}

	c.add(time.Minute)
	ingest(t, s, "abs-core", 9, 9)
	if _, err := s.Ingest("abs-core", []Incoming{{Seq: 5, Body: []byte("abs-core event 5")}}); !errors.Is(err, ErrSeqConflict) || !strings.Contains(err.Error(), "excluded") {
		t.Fatalf("повтор исключённого номера: %v", err)
	}
	mustStamp(t, s)
	up := c.now()
	c.add(3 * time.Minute)
	ingest(t, s, "abs-core", 10, 10)
	mustStamp(t, s)
	// Пакету по источнику нужна ещё метка после той, что закрыла окно.
	if _, err := s.ProofSource("abs-core", from, to, true, 0); !errors.Is(err, ErrExcluded) {
		t.Fatalf("пакет по источнику с ключами: %v", err)
	}
	sb, err := s.ProofSource("abs-core", from, to, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if r := proof.VerifySource(sourceRoundTrip(t, sb), tr, from, to); !r.Valid() {
		t.Fatalf("пакет по источнику без ключей: %s", r.Verdict())
	}
	// Окно, которое исключённых записей не накрывает, — как прежде.
	if _, err := s.ProofWindow(clockAt(10, 10, 30), clockAt(10, 11, 30), "abs-core", true, 0); err != nil {
		t.Fatalf("окно без исключённых записей: %v", err)
	}
	// Исключения легли в звено после последней метки: пакет за окно вокруг
	// подъёма называет их в сводке источника.
	w, err = s.ProofWindow(clockAt(10, 11, 0), up, "", false, 0)
	if err != nil {
		t.Fatal(err)
	}
	r := proof.VerifyWindow(roundTrip(t, w), tr, clockAt(10, 11, 0), up)
	if !r.Valid() || !strings.Contains(r.Text(), "record 2 excluded by the store") || !strings.Contains(r.Text(), "record 5 excluded by the store") {
		t.Fatalf("сводка пакета за окно подъёма:\n%s", r.Text())
	}
	s.Close()

	s, err = reopen(cfg, c)
	if err != nil {
		t.Fatalf("подъём после исключения без слова: %v", err)
	}
	defer s.Close()
	if n := len(exclusions(t, cfg)); n != 2 {
		t.Fatalf("событий исключения после второго подъёма %d", n)
	}
	if _, err := s.Proof("abs-core", 5, false); !errors.Is(err, ErrExcluded) {
		t.Fatalf("после второго подъёма: %v", err)
	}
	if b, err := s.Proof("abs-core", 9, false); err != nil {
		t.Fatalf("запись после исключения: %v", err)
	} else if b.Inclusion.Leaf.Chain().Subject != "9" {
		t.Fatalf("запись 9: %+v", b.Inclusion.Leaf)
	}
	s.Close()
	// Проверка без слова: исключать нечего, и в цепь она ничего не пишет.
	before := chainFiles(t, cfg)
	if err := CheckEvidence(cfg, Options{Logger: quiet, Now: c.now}); err != nil {
		t.Fatalf("проверка после исключения: %v", err)
	}
	if after := chainFiles(t, cfg); !mapsEqual(after, before) {
		t.Fatalf("проверка дописала цепь: %v → %v", before, after)
	}
}

// Слово должно совпасть с тем, что нашёл подъём: позиция целой записи —
// отказ (опечатка не исключает ничего), а не названная испорченная — по-
// прежнему отказ с ней одной.
func TestExcludeWordMustMatch(t *testing.T) {
	s, c, cfg := windowStore(t, Options{})
	s.Close()
	patchRecord(t, cfg, "abs-core", 2, func(rec []byte) { rec[len(rec)-20] ^= 1 })
	breakRecord(t, cfg, "abs-core", 5)
	_, err := reopen(cfg, c)
	damaged := damagedOf(t, err)
	open := func(pos ...uint64) error {
		s, err := Open(cfg, Options{Logger: quiet, Now: c.now, NoBackground: true, Exclude: pos, ExcludeBy: "ivanov"})
		if err == nil {
			s.Close()
		}
		return err
	}
	if err := open(damaged[0].Position, damaged[1].Position, damaged[1].Position+1); err == nil || !strings.Contains(err.Error(), "match their chain leaves") ||
		!strings.Contains(err.Error(), strconv.FormatUint(damaged[1].Position+1, 10)) {
		t.Fatalf("лишняя позиция: %v", err)
	}
	for _, by := range []string{"", "  ", strings.Repeat("x", 257), "\xff"} {
		s, err := Open(cfg, Options{Logger: quiet, Now: c.now, NoBackground: true, Exclude: []uint64{damaged[0].Position}, ExcludeBy: by})
		if err == nil {
			s.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "names who gives it") {
			t.Fatalf("слово без имени %q: %v", by, err)
		}
	}
	if rest := damagedOf(t, open(damaged[0].Position)); len(rest) != 1 || rest[0].Position != damaged[1].Position {
		t.Fatalf("не названная запись: %+v", rest)
	}
	if n := len(exclusions(t, cfg)); n != 0 {
		t.Fatalf("отказы оставили %d событий исключения", n)
	}
}

// Испорчен кусок журнала с заголовками (сектор в нулях): где кончается место,
// длины не скажут. Подъём находит за ним первую целую запись, узнаёт её по
// листу, и все записи места — не читаются; со словом — старт, записи после
// места на своих позициях.
func TestUnreadableStretchIsFoundByLeaf(t *testing.T) {
	s, c, cfg := windowStore(t, Options{})
	s.Close()
	path, off3, _ := recordFrame(t, cfg, "abs-core", 3)
	_, off6, _ := recordFrame(t, cfg, "abs-core", 6)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	clear(data[off3:off6])
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = reopen(cfg, c)
	damaged := damagedOf(t, err)
	var seqs, pos []uint64
	for _, d := range damaged {
		if d.Found != foundUnreadable {
			t.Fatalf("запись %+v", d)
		}
		seqs = append(seqs, d.Seq)
		pos = append(pos, d.Position)
	}
	if !slices.Equal(seqs, []uint64{3, 4, 5}) || !strings.HasPrefix(damaged[0].Detail, "bad record length") || !strings.Contains(damaged[1].Detail, "damaged stretch") {
		t.Fatalf("перечень: %+v", damaged)
	}
	s, err = Open(cfg, Options{Logger: quiet, Now: c.now, NoBackground: true, Exclude: pos, ExcludeBy: "ivanov"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tr := trustOf(t, s)
	for _, seq := range []uint64{2, 6, 8} {
		b, err := s.Proof("abs-core", seq, false)
		if err != nil {
			t.Fatalf("пакет записи %d: %v", seq, err)
		}
		if r := proof.Verify(b, tr); !r.Valid() {
			t.Fatalf("пакет записи %d: %s", seq, r.Verdict())
		}
	}
	ingest(t, s, "abs-core", 9, 9)
}

// Испорчена последняя запись журнала (тело, длина цела), и она в цепи: это не
// оборванный хвост — его отрезали бы, — а сбой диска. Со словом — старт,
// новая запись ложится после неё, и следующий подъём находит место то же.
func TestDamagedLastRecordIsExcluded(t *testing.T) {
	c := newClock()
	cfg := testConfig(t)
	s := openStore(t, cfg, c)
	ingest(t, s, "abs-core", 1, 3)
	if err := s.flush(); err != nil {
		t.Fatal(err)
	}
	s.Close()
	breakRecord(t, cfg, "abs-core", 3)
	_, err := reopen(cfg, c)
	damaged := damagedOf(t, err)
	if len(damaged) != 1 || damaged[0].Seq != 3 || damaged[0].Found != foundUnreadable {
		t.Fatalf("перечень: %+v", damaged)
	}
	s, err = Open(cfg, Options{Logger: quiet, Now: c.now, NoBackground: true, Exclude: []uint64{damaged[0].Position}, ExcludeBy: "ivanov"})
	if err != nil {
		t.Fatal(err)
	}
	ingest(t, s, "abs-core", 4, 4)
	s.Close()
	s, err = reopen(cfg, c)
	if err != nil {
		t.Fatalf("второй подъём: %v", err)
	}
	defer s.Close()
	if _, err := s.Proof("abs-core", 3, false); !errors.Is(err, ErrExcluded) {
		t.Fatalf("исключённая запись: %v", err)
	}
	if _, err := s.Proof("abs-core", 4, false); err != nil {
		t.Fatalf("запись после неё: %v", err)
	}
}

// Испорчена последняя запись цепи, а за ней — записи, ещё не легшие в цепь
// (падение между журналом и звеном): длина кадра цела, и запись за ним —
// следующая позиция, хотя листа у неё нет. Со словом — старт, догон кладёт
// хвост в цепь, и его записи выдаются.
func TestDamagedRecordBeforeUnchainedTail(t *testing.T) {
	c := newClock()
	cfg := testConfig(t)
	s := openStore(t, cfg, c)
	ingest(t, s, "abs-core", 1, 2)
	if err := s.flush(); err != nil {
		t.Fatal(err)
	}
	snapshot := copyDirs(t, cfg)
	ingest(t, s, "abs-core", 3, 4)
	if err := s.flush(); err != nil {
		t.Fatal(err)
	}
	s.Close()
	// Журнал улик новее цепи: цепь — со снимка, записи 3 и 4 листьев не имеют.
	evDir, _, _ := dirs(cfg)
	snapEv, _, _ := dirs(snapshot)
	if err := os.RemoveAll(snapEv); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(snapEv, os.DirFS(evDir)); err != nil {
		t.Fatal(err)
	}
	breakRecord(t, snapshot, "abs-core", 2)
	_, err := reopen(snapshot, c)
	damaged := damagedOf(t, err)
	if len(damaged) != 1 || damaged[0].Seq != 2 || damaged[0].Found != foundUnreadable {
		t.Fatalf("перечень: %+v", damaged)
	}
	s, err = Open(snapshot, Options{Logger: quiet, Now: c.now, NoBackground: true, Exclude: []uint64{damaged[0].Position}, ExcludeBy: "ivanov"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	mustStamp(t, s)
	tr := trustOf(t, s)
	for _, seq := range []uint64{3, 4} {
		b, err := s.Proof("abs-core", seq, false)
		if err != nil {
			t.Fatalf("запись хвоста %d: %v", seq, err)
		}
		if r := proof.Verify(b, tr); !r.Valid() {
			t.Fatalf("запись хвоста %d: %s", seq, r.Verdict())
		}
	}
	if _, err := s.Proof("abs-core", 2, false); !errors.Is(err, ErrExcluded) {
		t.Fatalf("исключённая запись: %v", err)
	}
}

// Исключённая запись снова цела (data_dir подняли из копии): она сверена с
// листом и выдаётся опять, а событие исключения остаётся в цепи историей.
func TestExcludedRecordRestoredIsServed(t *testing.T) {
	s, c, cfg := windowStore(t, Options{})
	s.Close()
	path, _, _ := recordFrame(t, cfg, "abs-core", 5)
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	breakRecord(t, cfg, "abs-core", 5)
	_, err = reopen(cfg, c)
	damaged := damagedOf(t, err)
	s, err = Open(cfg, Options{Logger: quiet, Now: c.now, NoBackground: true, Exclude: []uint64{damaged[0].Position}, ExcludeBy: "ivanov"})
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	cur, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	copy(cur, good) // запись 5 — с копии; дописанное после неё остаётся
	if err := os.WriteFile(path, cur, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err = reopen(cfg, c)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if len(s.Excluded()) != 0 {
		t.Fatalf("исключённые: %+v", s.Excluded())
	}
	b, err := s.Proof("abs-core", 5, false)
	if err != nil {
		t.Fatal(err)
	}
	if r := proof.Verify(b, trustOf(t, s)); !r.Valid() {
		t.Fatalf("пакет: %s", r.Verdict())
	}
	if n := len(exclusions(t, cfg)); n != 1 {
		t.Fatalf("событий исключения %d", n)
	}
}

// Позиции в слове — как их называет отказ: через запятую и отрезками.
func TestPositionsRoundTrip(t *testing.T) {
	pos := []uint64{42, 17, 100, 101, 102, 7, 17}
	s := FormatPositions(pos)
	if s != "7,17,42,100-102" {
		t.Fatalf("format: %s", s)
	}
	got, err := ParsePositions(s)
	if err != nil || !slices.Equal(got, []uint64{7, 17, 42, 100, 101, 102}) {
		t.Fatalf("parse: %v, %v", got, err)
	}
	for _, bad := range []string{"", "0", "x", "5-3", "1,,2", "1-"} {
		if _, err := ParsePositions(bad); err == nil {
			t.Fatalf("%q принят", bad)
		}
	}
}

// В цепи нет листа на позиции записи — отказ, а не «изменена»: иначе слово
// оператора исключило бы запись, а за ней со своими листами разошлись бы все
// следующие.
func TestRecordWithoutItsLeafIsRefused(t *testing.T) {
	digest := [32]byte{1}
	leaf := proof.EvidenceLeafLinked(evidence.Header{Source: "abs-core", Seq: 5, ReceivedAt: 1}, 5, digest, [32]byte{})
	sent := false
	c := &leafCheck{next: func() (auditchain.Leaf, error, bool) {
		if sent {
			return auditchain.Leaf{}, nil, false
		}
		sent = true
		return leaf, nil, true
	}}
	if _, err := c.record(4, digest); !errors.Is(err, ErrEvidenceChanged) || !strings.Contains(err.Error(), "no chain leaf for position 4") {
		t.Fatalf("запись без своего листа: %v", err)
	}
	if len(c.damaged) != 0 {
		t.Fatalf("в перечне: %+v", c.damaged)
	}
}

// bigBody — тело улики из случайных байтов предельной длины: так выглядит
// квитанция шлюза с длинным запросом или строка сборщика ~1 МБ.
func bigBody(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, evidence.MaxBodyLen)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// setLength портит длину кадра записи source/seq на диске.
func setLength(t *testing.T, cfg *config.Config, source string, seq uint64, length uint32) {
	t.Helper()
	path, off, _ := recordFrame(t, cfg, source, seq)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint32(data[off:], length)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// P-651: за испорченной длиной кадра большой записи — её шифротекст, где через
// каждый килобайт «длина», похожая на настоящую. Поиск следующей записи не
// платит за них CRC (evidence.Plausible): называется одна испорченная запись,
// а не все до конца закрытого сегмента.
func TestBigDamagedRecordIsListedAlone(t *testing.T) {
	c := newClock()
	cfg := testConfig(t)
	s, err := Open(cfg, Options{Logger: quiet, Now: c.now, NoBackground: true, evlogSegment: 12 << 20})
	if err != nil {
		t.Fatal(err)
	}
	ingest(t, s, "abs-core", 1, 1)
	for q := uint64(2); q <= 14; q++ {
		if _, err := s.Ingest("abs-core", []Incoming{{Seq: q, Body: bigBody(t)}}); err != nil {
			t.Fatal(err)
		}
	}
	ingest(t, s, "abs-core", 15, 30)
	s.Close()
	evDir, _, _ := dirs(cfg)
	if segs, _ := filepath.Glob(filepath.Join(evDir, "seg_*.log")); len(segs) < 2 {
		t.Fatalf("сегментов %d", len(segs))
	}
	setLength(t, cfg, "abs-core", 2, 0xffffffff)
	err = CheckEvidence(cfg, Options{Logger: quiet, Now: c.now})
	if got := damagedOf(t, err); len(got) != 1 || got[0].Seq != 2 || got[0].Found != foundUnreadable {
		t.Fatalf("перечень: %+v", got)
	}
}

// P-651: место, которое нашлось сразу после сбоя и исключено словом, находится
// и после того, как сегмент вырос: следующий подъём слова не ждёт.
func TestExcludedPlaceIsFoundAfterGrowth(t *testing.T) {
	c := newClock()
	cfg := testConfig(t)
	s := openStore(t, cfg, c)
	ingest(t, s, "abs-core", 1, 1)
	if _, err := s.Ingest("abs-core", []Incoming{{Seq: 2, Body: bigBody(t)}}); err != nil {
		t.Fatal(err)
	}
	ingest(t, s, "abs-core", 3, 3)
	s.Close()
	setLength(t, cfg, "abs-core", 2, 0xffffffff)
	_, err := reopen(cfg, c)
	damaged := damagedOf(t, err)
	if len(damaged) != 1 || damaged[0].Seq != 2 {
		t.Fatalf("перечень: %+v", damaged)
	}
	s, err = Open(cfg, Options{Logger: quiet, Now: c.now, NoBackground: true, Exclude: []uint64{damaged[0].Position}, ExcludeBy: "ivanov"})
	if err != nil {
		t.Fatal(err)
	}
	for q := uint64(4); q <= 9; q++ {
		if _, err := s.Ingest("abs-core", []Incoming{{Seq: q, Body: bigBody(t)}}); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	s, err = reopen(cfg, c)
	if err != nil {
		t.Fatalf("подъём после роста: %v", err)
	}
	defer s.Close()
	if ex := s.Excluded(); len(ex) != 1 || ex[0].Seq != 2 {
		t.Fatalf("исключённые: %+v", ex)
	}
	if _, err := s.Proof("abs-core", 9, false); err != nil {
		t.Fatalf("запись после места: %v", err)
	}
}

// P-651: испорченное место с записи цепи в последнем сегменте, мимо которого
// подъём не прошёл, — не оборванный хвост: отказ ErrEvidenceLost, а файл как
// был (раньше неудачный подъём отрезал в .torn и записи цепи, и всё за ними).
func TestDamagedChainRecordIsNotCut(t *testing.T) {
	c := newClock()
	cfg := testConfig(t)
	s := openStore(t, cfg, c)
	ingest(t, s, "abs-core", 1, 3)
	s.Close()
	path, off, _ := recordFrame(t, cfg, "abs-core", 2)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	clear(data[off:]) // с записи 2 до конца — нули: целых записей за местом нет
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = reopen(cfg, c)
	var ct *evlog.ConfirmedTailError
	if !errors.Is(err, ErrEvidenceLost) || !errors.As(err, &ct) || ct.Pos != 2 {
		t.Fatalf("подъём: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if torn, _ := filepath.Glob(path + ".torn-*"); len(after) != len(data) || len(torn) > 0 {
		t.Fatalf("сегмент %d → %d байт, отложено %v", len(data), len(after), torn)
	}
}

// P-656: в испорченном месте лежит целый кадр чужой записи (ошибочная запись
// диска положила туда копию другого сектора). Его отпечатка нет среди
// следующих листьев — подъём ищет дальше и находит запись цепи.
func TestStrangerRecordInDamagedPlaceIsPassed(t *testing.T) {
	c := newClock()
	cfg := testConfig(t)
	s := openStore(t, cfg, c)
	ingest(t, s, "abs-core", 1, 8)
	s.Close()
	path, off1, n1 := recordFrame(t, cfg, "abs-core", 1)
	_, off4, _ := recordFrame(t, cfg, "abs-core", 4)
	_, off6, _ := recordFrame(t, cfg, "abs-core", 6)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	stranger := append([]byte(nil), data[off1:off1+8+n1]...)
	clear(data[off4:off6])
	copy(data[off4+5:], stranger) // кадр записи 1 посреди нулей записей 4 и 5
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	err = CheckEvidence(cfg, Options{Logger: quiet, Now: c.now})
	got := damagedOf(t, err)
	var seqs []uint64
	for _, d := range got {
		seqs = append(seqs, d.Seq)
	}
	if !slices.Equal(seqs, []uint64{4, 5}) {
		t.Fatalf("перечень: %v (%v)", seqs, err)
	}
}

// P-655: на каждое испорченное место поиск читает файл, пока не найдёт
// запись, а не весь остаток сегмента: сотня мест в сегменте не стоит сотни
// его копий в памяти.
func TestManyDamagedPlacesCostLittle(t *testing.T) {
	c := newClock()
	cfg := testConfig(t)
	s, err := Open(cfg, Options{Logger: quiet, Now: c.now, NoBackground: true, evlogSegment: 64 << 20})
	if err != nil {
		t.Fatal(err)
	}
	// Мелкие записи, а за ними — 8 МиБ больших: раньше каждое место читало и их.
	ingest(t, s, "abs-core", 1, 393)
	for q := uint64(394); q <= 401; q++ {
		if _, err := s.Ingest("abs-core", []Incoming{{Seq: q, Body: bigBody(t)}}); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	// Сначала все места, потом порча: по испорченной длине кадры дальше не найти.
	var path string
	var offs []int
	for q := uint64(10); q <= 390; q += 4 {
		p, off, _ := recordFrame(t, cfg, "abs-core", q)
		path, offs = p, append(offs, off)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, off := range offs {
		binary.BigEndian.PutUint32(data[off:], 0)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	err = CheckEvidence(cfg, Options{Logger: quiet, Now: c.now})
	runtime.ReadMemStats(&after)
	if got := damagedOf(t, err); len(got) != 96 {
		t.Fatalf("испорченных %d, ждали 96", len(got))
	}
	// Сейчас около 20 МиБ; окно на каждое место — больше 100, остаток
	// сегмента на каждое место (как было) — около 800.
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 64<<20 {
		t.Fatalf("проверка выделила %d МиБ", alloc>>20)
	}
}
