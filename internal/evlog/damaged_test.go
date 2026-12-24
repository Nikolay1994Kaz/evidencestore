package evlog

// Открытие мимо испорченного места (Options.Damaged, DECISIONS п. 90).

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// frameLen — длина кадра записи rec(i).
var frameLen = frameHead + len(rec(1))

// damageLog — журнал из n записей в одном сегменте, у которого change
// портит байты; отдаёт путь сегмента и байты после порчи.
func damageLog(t *testing.T, n int, change func(data []byte)) (dir, path string, data []byte) {
	t.Helper()
	dir = t.TempDir()
	l := openLog(t, dir, Options{}, nil)
	fill(t, l, n)
	l.Close()
	path = segPath(dir, 1)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	change(data)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, path, data
}

// frameOffset — смещение кадра записи k (с 1) в первом сегменте.
func frameOffset(k int) int { return segHeader + (k-1)*frameLen }

// damagedOpen открывает журнал с Damaged, который отвечает answer, и
// собирает, что журнал спросил и какие позиции отдал visit.
type damagedOpen struct {
	asked []Damage
	seen  []uint64
}

func (d *damagedOpen) open(t *testing.T, dir string, answer func(Damage) (uint64, bool)) (*Log, error) {
	t.Helper()
	d.asked, d.seen = nil, nil
	return Open(dir, Options{Damaged: func(dm Damage) (uint64, bool) {
		d.asked = append(d.asked, dm)
		return answer(dm)
	}}, func(pos uint64, data []byte) error {
		if !bytes.Equal(data, rec(int(pos))) {
			return fmt.Errorf("pos %d: %q", pos, data)
		}
		d.seen = append(d.seen, pos)
		return nil
	})
}

func without(n int, skip ...uint64) []uint64 {
	var out []uint64
	for p := uint64(1); p <= uint64(n); p++ {
		if !slices.Contains(skip, p) {
			out = append(out, p)
		}
	}
	return out
}

// Испорчено тело посреди журнала, длина кадра цела: с разрешения Damaged
// журнал открывается мимо. Позиция остаётся за испорченным местом, её Read —
// ErrCorrupt, байты не тронуты, запись после места — на своей позиции, и
// следующее открытие находит то же место.
func TestDamagedBodyIsSkipped(t *testing.T) {
	dir, path, data := damageLog(t, 10, func(d []byte) { d[frameOffset(4)+frameHead+2] ^= 1 })
	var d damagedOpen
	l, err := d.open(t, dir, func(dm Damage) (uint64, bool) { return dm.From + 1, true })
	if err != nil {
		t.Fatal(err)
	}
	if len(d.asked) != 1 || d.asked[0].From != 4 || !bytes.Equal(d.asked[0].Found, rec(5)) || !d.asked[0].Single || d.asked[0].End != 0 ||
		d.asked[0].Why == nil || d.asked[0].Why.Error() != "crc mismatch" {
		t.Fatalf("damage: %+v", d.asked)
	}
	if want := without(10, 4); !slices.Equal(d.seen, want) {
		t.Fatalf("visit: %v, want %v", d.seen, want)
	}
	if _, err := l.Read(4); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("read 4: %v", err)
	}
	for _, pos := range []uint64{3, 5} {
		if got, err := l.Read(pos); err != nil || !bytes.Equal(got, rec(int(pos))) {
			t.Fatalf("read %d: %q, %v", pos, got, err)
		}
	}
	if first, err := l.Append([][]byte{rec(11)}); err != nil || first != 11 {
		t.Fatalf("append: %d, %v", first, err)
	}
	l.Close()
	if after, _ := os.ReadFile(path); !bytes.Equal(after[:len(data)], data) {
		t.Fatal("испорченное место изменено")
	}
	l, err = d.open(t, dir, func(dm Damage) (uint64, bool) { return dm.From + 1, true })
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if len(d.asked) != 1 || d.asked[0].From != 4 || !slices.Equal(d.seen, without(11, 4)) {
		t.Fatalf("второе открытие: %+v, visit %v", d.asked, d.seen)
	}
}

// Испорчены и заголовки (сектор в нулях): где следующая запись, длина не
// скажет. Журнал ищет первую целую запись за местом, а сколько позиций за
// местом, отвечает Damaged (хранилище — по листу найденной записи).
func TestDamagedStretchIsSkipped(t *testing.T) {
	dir, _, _ := damageLog(t, 10, func(d []byte) { clear(d[frameOffset(4):frameOffset(7)]) })
	var d damagedOpen
	l, err := d.open(t, dir, func(dm Damage) (uint64, bool) { return 7, true })
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if len(d.asked) != 1 || d.asked[0].From != 4 || !bytes.Equal(d.asked[0].Found, rec(7)) || d.asked[0].Single {
		t.Fatalf("damage: %+v", d.asked)
	}
	if want := without(10, 4, 5, 6); !slices.Equal(d.seen, want) {
		t.Fatalf("visit: %v, want %v", d.seen, want)
	}
	for _, pos := range []uint64{4, 5, 6} {
		if _, err := l.Read(pos); !errors.Is(err, ErrCorrupt) || !strings.Contains(err.Error(), "damaged stretch") {
			t.Fatalf("read %d: %v", pos, err)
		}
	}
	if got, err := l.Read(7); err != nil || !bytes.Equal(got, rec(7)) {
		t.Fatalf("read 7: %q, %v", got, err)
	}
}

// Два испорченных тела подряд, длины целы: кадр сразу за первым — тоже не
// целый, и найденной записью он не считается; ищется дальше.
func TestDamagedBodiesInARow(t *testing.T) {
	dir, _, _ := damageLog(t, 10, func(d []byte) {
		d[frameOffset(4)+frameHead+2] ^= 1
		d[frameOffset(5)+frameHead+2] ^= 1
	})
	var d damagedOpen
	l, err := d.open(t, dir, func(dm Damage) (uint64, bool) { return 6, true })
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if len(d.asked) != 1 || d.asked[0].From != 4 || !bytes.Equal(d.asked[0].Found, rec(6)) || d.asked[0].Single {
		t.Fatalf("damage: %+v", d.asked)
	}
	if want := without(10, 4, 5); !slices.Equal(d.seen, want) {
		t.Fatalf("visit: %v, want %v", d.seen, want)
	}
}

// Damaged не разрешил — всё как без него: порча середины не режется, файл не
// тронут. Ответ, который не сходится с местом (позиция не дальше испорченной;
// за одним кадром с целой длиной — не одна позиция), — тоже отказ.
func TestDamagedRefusedIsCorrupt(t *testing.T) {
	body := func(d []byte) { d[frameOffset(4)+frameHead+2] ^= 1 }
	stretch := func(d []byte) { clear(d[frameOffset(4):frameOffset(7)]) }
	refuse := func(Damage) (uint64, bool) { return 0, false }
	back := func(dm Damage) (uint64, bool) { return dm.From, true }
	for name, c := range map[string]struct {
		change func([]byte)
		answer func(Damage) (uint64, bool)
	}{
		"тело, отказ":         {body, refuse},
		"тело, позиция назад": {body, back},
		"тело, две позиции за одним кадром": {body, func(dm Damage) (uint64, bool) {
			if dm.Single {
				return dm.From + 2, true
			}
			return 0, false
		}},
		"кусок, отказ":         {stretch, refuse},
		"кусок, позиция назад": {stretch, back},
	} {
		t.Run(name, func(t *testing.T) {
			dir, path, data := damageLog(t, 10, c.change)
			var d damagedOpen
			if _, err := d.open(t, dir, c.answer); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("open: %v", err)
			}
			if after, _ := os.ReadFile(path); !bytes.Equal(after, data) {
				t.Fatal("сегмент изменён")
			}
		})
	}
}

// Испорчена последняя запись журнала, длина цела: за местом ровно одна
// позиция, байты остаются, новая запись ложится после них. Без разрешения —
// как раньше: оборванный хвост.
func TestDamagedLastRecord(t *testing.T) {
	dir, path, data := damageLog(t, 10, func(d []byte) { d[frameOffset(10)+frameHead+2] ^= 1 })
	var d damagedOpen
	l, err := d.open(t, dir, func(dm Damage) (uint64, bool) { return dm.From + 1, true })
	if err != nil {
		t.Fatal(err)
	}
	if len(d.asked) != 1 || d.asked[0].From != 10 || d.asked[0].Found != nil || !d.asked[0].Single || d.asked[0].End != 0 {
		t.Fatalf("damage: %+v", d.asked)
	}
	if first, err := l.Append([][]byte{rec(11)}); err != nil || first != 11 {
		t.Fatalf("append: %d, %v", first, err)
	}
	l.Close()
	if after, _ := os.ReadFile(path); !bytes.Equal(after[:len(data)], data) || len(after) != len(data)+frameLen {
		t.Fatalf("сегмент: %d байт, было %d", len(after), len(data))
	}
	// Теперь за испорченным кадром — целая запись.
	l, err = d.open(t, dir, func(dm Damage) (uint64, bool) { return dm.From + 1, true })
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	if len(d.asked) != 1 || !bytes.Equal(d.asked[0].Found, rec(11)) || !d.asked[0].Single || !slices.Equal(d.seen, without(11, 10)) {
		t.Fatalf("второе открытие: %+v, visit %v", d.asked, d.seen)
	}

	// Последний кадр без продолжения — одна позиция: ответ дальше — отказ, и
	// место — оборванный хвост, как без Damaged.
	dir, path, data = damageLog(t, 10, func(d []byte) { d[frameOffset(10)+frameHead+2] ^= 1 })
	l, err = d.open(t, dir, func(dm Damage) (uint64, bool) { return dm.From + 2, true })
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if r := l.Recovery(); r.TornTailBytes != int64(frameLen) || l.Next() != 10 {
		t.Fatalf("recovery %+v, next %d", r, l.Next())
	}
	if after, _ := os.ReadFile(path); len(after) != len(data)-frameLen {
		t.Fatalf("хвост не отрезан: %d байт", len(after))
	}
	l.Close()

	// Последний кадр оборван (длины не хватает): сколько позиций было за ним,
	// не скажет ничто, и место — оборванный хвост, что бы ни ответил Damaged.
	dir, path, data = damageLog(t, 10, func([]byte) {})
	if err := os.WriteFile(path, data[:len(data)-5], 0o600); err != nil {
		t.Fatal(err)
	}
	l, err = d.open(t, dir, func(dm Damage) (uint64, bool) { return dm.From + 1, true })
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if len(d.asked) != 1 || d.asked[0].Single || d.asked[0].Found != nil || l.Next() != 10 || l.Recovery().TornTailBytes != int64(frameLen-5) {
		t.Fatalf("оборванный кадр: %+v, next %d, recovery %+v", d.asked, l.Next(), l.Recovery())
	}
}

// Испорченное место до конца сегмента, который не последний: позиции за ним
// — до начала следующего сегмента, и ответ должен с ним сойтись.
func TestDamagedToSegmentEnd(t *testing.T) {
	dir := t.TempDir()
	l := openLog(t, dir, Options{SegmentBytes: 64}, nil)
	fill(t, l, 10)
	segs := l.Segments()
	l.Close()
	if len(segs) < 3 || segs[0].Count < 2 {
		t.Fatalf("сегменты: %+v", segs)
	}
	end := segs[1].First
	data, _ := os.ReadFile(segs[0].Path)
	clear(data[frameOffset(2):]) // со второй записи до конца сегмента
	if err := os.WriteFile(segs[0].Path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var d damagedOpen
	if _, err := d.open(t, dir, func(dm Damage) (uint64, bool) { return dm.End + 1, true }); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("ответ не сходится с началом следующего сегмента: %v", err)
	}
	l, err := d.open(t, dir, func(dm Damage) (uint64, bool) { return dm.End, true })
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if len(d.asked) != 1 || d.asked[0].From != 2 || d.asked[0].Found != nil || d.asked[0].End != end {
		t.Fatalf("damage: %+v", d.asked)
	}
	var skip []uint64
	for p := uint64(2); p < end; p++ {
		skip = append(skip, p)
	}
	if want := without(10, skip...); !slices.Equal(d.seen, want) {
		t.Fatalf("visit: %v, want %v", d.seen, want)
	}
	if _, err := l.Read(end - 1); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("read %d: %v", end-1, err)
	}
	if got, err := l.Read(end); err != nil || !bytes.Equal(got, rec(int(end))) {
		t.Fatalf("read %d: %q, %v", end, got, err)
	}
}

// bigRec — запись «record-» и случайные байты (как шифротекст улики).
func bigRec(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return append([]byte("record-"), b...)
}

// recordProbe — Options.Probe для записей этих тестов.
func recordProbe(head []byte) bool { return bytes.HasPrefix(head, []byte("record-")) }

// P-651: за испорченной длиной кадра большой записи — случайные байты, где
// через каждый килобайт «длина», похожая на настоящую. С Probe поиск не
// считает за них CRC и находит запись за местом — и сразу, и после того, как
// сегмент вырос (без Probe он исчерпывал бюджет и место «пропадало»).
func TestDamagedSearchFindsTheSamePlaceAfterGrowth(t *testing.T) {
	dir := t.TempDir()
	l := openLog(t, dir, Options{}, nil)
	if _, err := l.Append([][]byte{rec(1), bigRec(t, 1<<20-64), rec(3)}); err != nil {
		t.Fatal(err)
	}
	l.Close()
	path := segPath(dir, 1)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint32(data[frameOffset(2):], 0xffffffff)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var asked []Damage
	opt := Options{Probe: recordProbe, Damaged: func(d Damage) (uint64, bool) {
		asked = append(asked, d)
		if bytes.Equal(d.Found, rec(3)) {
			return d.From + 1, true
		}
		return 0, false
	}}
	for round := range 2 {
		asked = nil
		l, err := Open(dir, opt, nil)
		if err != nil {
			t.Fatalf("открытие %d: %v (спрошено %d)", round+1, err, len(asked))
		}
		if n := len(asked); n != 1 || !bytes.Equal(asked[0].Found, rec(3)) {
			t.Fatalf("открытие %d: спрошено %d раз", round+1, n)
		}
		// Журнал работает дальше: ещё 5 МиБ больших записей в тот же сегмент.
		for range 5 {
			if _, err := l.Append([][]byte{bigRec(t, 1<<20-64)}); err != nil {
				t.Fatal(err)
			}
		}
		l.Close()
	}
}

// P-656: первая целая запись за местом — не та (копия чужого сектора).
// Damaged её не узнаёт — журнал предлагает следующую, а не сдаётся.
func TestDamagedSearchPassesAStranger(t *testing.T) {
	dir, _, _ := damageLog(t, 10, func(d []byte) {
		stranger := append([]byte(nil), d[frameOffset(1):frameOffset(2)]...)
		clear(d[frameOffset(4):frameOffset(7)])
		copy(d[frameOffset(4)+3:], stranger)
	})
	var d damagedOpen
	l, err := d.open(t, dir, func(dm Damage) (uint64, bool) {
		if bytes.Equal(dm.Found, rec(7)) {
			return 7, true
		}
		return 0, false
	})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if len(d.asked) != 2 || !bytes.Equal(d.asked[0].Found, rec(1)) || !bytes.Equal(d.asked[1].Found, rec(7)) || d.asked[0].Most >= d.asked[1].Most {
		t.Fatalf("спрошено: %+v", d.asked)
	}
	if want := without(10, 4, 5, 6); !slices.Equal(d.seen, want) {
		t.Fatalf("visit: %v, want %v", d.seen, want)
	}
}

// P-651: испорченное место с подтверждённой позиции в последнем сегменте не
// срезается как оборванный хвост: отказ ConfirmedTailError, байты на месте.
// Позиция без подтверждения — по-прежнему хвост.
func TestConfirmedPlaceIsNotCut(t *testing.T) {
	dir, path, data := damageLog(t, 10, func([]byte) {})
	cut := data[:len(data)-5]
	if err := os.WriteFile(path, cut, 0o600); err != nil {
		t.Fatal(err)
	}
	var ct *ConfirmedTailError
	_, err := Open(dir, Options{Confirmed: func(pos uint64) bool { return pos <= 10 }}, nil)
	if !errors.As(err, &ct) || ct.Pos != 10 || !errors.Is(err, ErrCorrupt) {
		t.Fatalf("open: %v", err)
	}
	after, _ := os.ReadFile(path)
	if torn, _ := filepath.Glob(path + ".torn-*"); !bytes.Equal(after, cut) || len(torn) > 0 {
		t.Fatalf("сегмент изменён: %d байт, отложено %v", len(after), torn)
	}
	l, err := Open(dir, Options{Confirmed: func(pos uint64) bool { return pos <= 9 }}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if l.Next() != 10 || l.Recovery().TornTailBytes != int64(frameLen-5) {
		t.Fatalf("next %d, recovery %+v", l.Next(), l.Recovery())
	}
}

// Поиск целой записи за испорченным местом в конце журнала, исчерпав бюджет,
// не отрезает хвост и так и говорит — а не «целая запись на смещении …».
func TestTornTailSearchGaveUpIsSaid(t *testing.T) {
	dir := t.TempDir()
	l := openLog(t, dir, Options{}, nil)
	// Тело — сплошь «длины» в 512 КБ: бюджет кончается всегда. На случайных
	// байтах он раз на тысячу прогонов не кончался, и хвост отрезался (P-1047).
	junk := bytes.Repeat([]byte{0, 8, 0, 0}, 3<<18)
	if _, err := l.Append([][]byte{rec(1), junk}); err != nil {
		t.Fatal(err)
	}
	l.Close()
	path := segPath(dir, 1)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint32(data[frameOffset(2):], 0xffffffff)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, Options{}, nil); !errors.Is(err, ErrCorrupt) || !strings.Contains(err.Error(), "gave up") {
		t.Fatalf("open: %v", err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(after, data) {
		t.Fatal("сегмент изменён")
	}
}

// Без Probe поиск ограничен бюджетом, и, исчерпав его, сдаётся: место
// закрытого сегмента не тянется до его конца (целые записи за ним не
// объявляются испорченными) — журнал не открывается мимо места.
func TestDamagedSearchThatGaveUpRefuses(t *testing.T) {
	dir := t.TempDir()
	l := openLog(t, dir, Options{SegmentBytes: 6 << 20}, nil)
	if _, err := l.Append([][]byte{rec(1)}); err != nil {
		t.Fatal(err)
	}
	for range 7 {
		if _, err := l.Append([][]byte{bigRec(t, 1<<20-64)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := l.Append([][]byte{rec(9)}); err != nil { // в новый сегмент
		t.Fatal(err)
	}
	segs := l.Segments()
	l.Close()
	if len(segs) < 2 || segs[0].Count < 7 {
		t.Fatalf("сегменты: %+v", segs)
	}
	data, err := os.ReadFile(segs[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint32(data[frameOffset(2):], 0xffffffff)
	if err := os.WriteFile(segs[0].Path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var d damagedOpen
	if _, err := d.open(t, dir, func(dm Damage) (uint64, bool) { return dm.End, dm.Found == nil }); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("open: %v, спрошено %+v", err, d.asked)
	}
}

// Тысяча мест в сегменте 16 МиБ (у каждой восьмой записи испорчена длина),
// без Probe: каждое место находит запись сразу за собой, и открытие выделяет
// немногим больше, чем сами записи. Прежде каждое место читало остаток
// сегмента в новый буфер (8 ГиБ выделений), потом — кандидата с телом за
// окном в новый буфер (1,3 ГиБ) (P-655).
func TestManyDamagedLengthsCostLittle(t *testing.T) {
	const n, every = 8192, 8
	dir := t.TempDir()
	l := openLog(t, dir, Options{SegmentBytes: 64 << 20}, nil)
	body := bytes.Repeat([]byte{'a'}, 2048)
	batch := make([][]byte, 512)
	for i := range batch {
		batch[i] = body
	}
	for range n / len(batch) {
		if _, err := l.Append(batch); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	path := segPath(dir, 1)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for k := 0; k < n; k += every {
		data[segHeader+k*(frameHead+len(body))] = 0xff
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	data = nil
	var asked, found int
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	l, err = Open(dir, Options{Damaged: func(d Damage) (uint64, bool) {
		asked++
		if bytes.Equal(d.Found, body) {
			found++
		}
		return d.From + 1, true
	}}, nil)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	if asked != n/every || found != n/every {
		t.Fatalf("мест %d, спрошено %d, с записью за местом %d", n/every, asked, found)
	}
	// Записи — 16 МиБ, окно — до 4 МиБ.
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 64<<20 {
		t.Fatalf("открытие выделило %d МиБ", alloc>>20)
	}
}
