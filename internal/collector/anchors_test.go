package collector

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tailLine — строка журнала для тестов отпечатков: 64 байта с переводом
// строки, так что восьми строк хватает на первый отпечаток (anchorMin).
func tailLine(i int) string { return fmt.Sprintf("line-%04d-%s", i, strings.Repeat("x", 53)) }

// writeTail дописывает в журнал строки from..to и возвращает их.
func writeTail(t *testing.T, path string, from, to int) []string {
	t.Helper()
	var lines []string
	for i := from; i <= to; i++ {
		lines = append(lines, tailLine(i))
		appendLines(t, path, tailLine(i)+"\n")
	}
	return lines
}

// tailLines — те же строки, без записи.
func tailLines(from, to int) (lines []string) {
	for i := from; i <= to; i++ {
		lines = append(lines, tailLine(i))
	}
	return lines
}

// delivered — что лежит в хранилище: строки по порядку номеров и сколько
// номеров пропущено.
func delivered(t *testing.T, r *rig) (lines []string, gaps int) {
	t.Helper()
	for _, b := range r.bodies(t) {
		if strings.HasPrefix(b, "<нет ") {
			gaps++
			continue
		}
		lines = append(lines, b)
	}
	return lines, gaps
}

func sameLines(t *testing.T, got, want []string, what string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("%s: в хранилище %d строк, ждали %d:\n%s", what, len(got), len(want), strings.Join(got, "\n"))
	}
}

// lostTailRig — три пачки строк (1–12, 13–20, 21–30), каждая доставлена:
// отпечатки стоят за 12-й, 20-й и 30-й строкой.
func lostTailRig(t *testing.T) (*rig, *Collector, []string) {
	t.Helper()
	r := newRig(t)
	c := r.collector(t)
	want := writeTail(t, r.cfg.File, 1, 12)
	cycle(t, c)
	want = append(want, writeTail(t, r.cfg.File, 13, 20)...)
	cycle(t, c)
	want = append(want, writeTail(t, r.cfg.File, 21, 30)...)
	cycle(t, c)
	return r, c, want
}

// P-399: система упала, не успев сохранить хвост журнала (приложение пишет
// без сброса на диск): файл короче того места, до которого сборщик дочитал.
// Сборщик не читает его с начала — уцелевшее он уже доставил, — а продолжает
// с последнего места, до которого файл тот же (отпечаток за 20-й строкой), и
// оставляет пропуск. Повторно уходят только строки между этим местом и
// обрывом (21–24), а не весь файл.
func TestLostTailIsNotReadAgain(t *testing.T) {
	r, c, want := lostTailRig(t)
	f := r.cfg.File
	c.Close()
	if err := os.Truncate(f, 24*64); err != nil { // строки 25–30 на диск не легли
		t.Fatal(err)
	}
	c = r.collector(t)
	cycle(t, c)
	want = append(want, want[20:24]...)
	want = append(want, writeTail(t, f, 31, 32)...) // приложение пишет дальше, в конец
	cycle(t, c)
	got, gaps := delivered(t, r)
	sameLines(t, got, want, "после пропавшего хвоста")
	if gaps != 1 {
		t.Fatalf("пропусков в нумерации %d, ждали один", gaps)
	}
	// И после перезапуска место чтения — новое: ничего не читается заново.
	c.Close()
	c = r.collector(t)
	want = append(want, writeTail(t, f, 33, 33)...)
	cycle(t, c)
	got, _ = delivered(t, r)
	sameLines(t, got, want, "после перезапуска")
}

// Обрыв лёг посреди строки, и приложение дописало следующую сразу за
// обрывком: в файле теперь такая строка и есть, и сборщик доставляет её как
// есть. Ничего из уцелевшего не пропущено.
func TestLostTailCutInsideALine(t *testing.T) {
	r, c, want := lostTailRig(t)
	f := r.cfg.File
	c.Close()
	if err := os.Truncate(f, 24*64+10); err != nil {
		t.Fatal(err)
	}
	c = r.collector(t)
	cycle(t, c)
	writeTail(t, f, 31, 32)
	cycle(t, c)
	want = append(want, want[20:24]...)
	want = append(want, tailLine(25)[:10]+tailLine(31), tailLine(32))
	got, gaps := delivered(t, r)
	sameLines(t, got, want, "обрыв посреди строки")
	if gaps != 1 {
		t.Fatalf("пропусков в нумерации %d, ждали один", gaps)
	}
}

// После обрыва приложение успело дописать новые строки раньше, чем сборщик
// поднялся: они лежат перед новым концом файла и должны быть прочитаны.
// (Первая версия правки продолжала с нового конца и их пропускала — это
// нашла симуляция под macOS и Windows.)
func TestLinesWrittenAfterLostTailAreRead(t *testing.T) {
	r, c, want := lostTailRig(t)
	f := r.cfg.File
	c.Close()
	if err := os.Truncate(f, 24*64); err != nil {
		t.Fatal(err)
	}
	fresh := writeTail(t, f, 31, 34) // файл всё ещё короче прочитанного
	c = r.collector(t)
	cycle(t, c)
	want = append(append(want, want[20:24]...), fresh...)
	got, gaps := delivered(t, r)
	sameLines(t, got, want, "строки, дописанные после обрыва")
	if gaps != 1 {
		t.Fatalf("пропусков в нумерации %d, ждали один", gaps)
	}
}

// То же, но приложение дописало больше, чем пропало: файл не короче
// прочитанного, и по размеру ничего не видно. Сборщик сверяет содержимое
// перед местом чтения, когда открывает файл после запуска, и не продолжает
// посреди нового.
func TestLostTailRegrownPastTheReadPlaceIsNoticed(t *testing.T) {
	r, c, want := lostTailRig(t)
	f := r.cfg.File
	c.Close()
	if err := os.Truncate(f, 24*64); err != nil {
		t.Fatal(err)
	}
	fresh := writeTail(t, f, 31, 45) // 39 строк: длиннее прежних 30
	c = r.collector(t)
	cycle(t, c)
	want = append(append(want, want[20:24]...), fresh...)
	got, gaps := delivered(t, r)
	sameLines(t, got, want, "файл дорос заново дальше места чтения")
	if gaps != 1 {
		t.Fatalf("пропусков в нумерации %d, ждали один", gaps)
	}
}

// То же, когда место чтения дальше последнего отпечатка: хранилище было
// недоступно, строки 21–30 прочитаны в буфер, но не доставлены, и снимка с
// отпечатком за ними нет. У места чтения сверяется последняя запись буфера.
func TestLostTailRegrownIsNoticedByTheSpool(t *testing.T) {
	r := newRig(t)
	c := r.collector(t)
	f := r.cfg.File
	want := writeTail(t, f, 1, 12)
	cycle(t, c)
	want = append(want, writeTail(t, f, 13, 20)...)
	cycle(t, c)
	want = append(want, writeTail(t, f, 21, 30)...)
	if _, err := c.ReadOnce(); err != nil { // прочитаны, не доставлены
		t.Fatal(err)
	}
	c.Close()
	if err := os.Truncate(f, 24*64); err != nil {
		t.Fatal(err)
	}
	fresh := writeTail(t, f, 31, 45)
	c = r.collector(t)
	cycle(t, c)
	want = append(append(want, want[20:24]...), fresh...)
	got, gaps := delivered(t, r)
	sameLines(t, got, want, "место чтения дальше последнего отпечатка")
	if gaps != 1 {
		t.Fatalf("пропусков в нумерации %d, ждали один", gaps)
	}
}

// То же под маской. Файл, известный по снимку реестра, сборщик открывает не
// там же, где файл на пути журнала, — при сверке реестра с листингом; сверка
// содержимого перед местом чтения от этого не зависит. (Первая версия сверяла
// только на одном из путей открытия — это нашла симуляция под Windows.)
func TestLostTailRegrownIsNoticedUnderAGlob(t *testing.T) {
	r := globRig(t)
	c := r.collector(t)
	f := filepath.Join(r.logDir, "evidence-a-1.jsonl")
	want := writeTail(t, f, 1, 12)
	cycle(t, c)
	want = append(want, writeTail(t, f, 13, 20)...)
	cycle(t, c)
	want = append(want, writeTail(t, f, 21, 30)...)
	cycle(t, c)
	c.Close()
	if err := os.Truncate(f, 24*64); err != nil {
		t.Fatal(err)
	}
	fresh := writeTail(t, f, 31, 45)
	c = r.collector(t)
	cycle(t, c)
	want = append(append(want, want[20:24]...), fresh...)
	got, gaps := delivered(t, r)
	sameLines(t, got, want, "файл под маской дорос заново дальше места чтения")
	if gaps != 1 {
		t.Fatalf("пропусков в нумерации %d, ждали один", gaps)
	}
}

// То же, когда приложение ещё и ротировало журнал до возвращения сборщика:
// файл из снимка реестра сборщик находит под другим именем и открывает его
// не там, где файл на пути журнала. Сверка содержимого перед местом чтения
// от пути открытия не зависит. (Первая версия сверяла только на одном из
// путей — это нашла симуляция под Windows.)
func TestLostTailRegrownIsNoticedInARotatedFile(t *testing.T) {
	r, c, want := lostTailRig(t)
	f := r.cfg.File
	c.Close()
	if err := os.Truncate(f, 24*64); err != nil {
		t.Fatal(err)
	}
	fresh := writeTail(t, f, 31, 45)
	if err := os.Rename(f, f+".1"); err != nil {
		t.Fatal(err)
	}
	c = r.collector(t)
	cycle(t, c)
	want = append(append(want, want[20:24]...), fresh...)
	got, gaps := delivered(t, r)
	sameLines(t, got, want, "ротированный файл дорос заново дальше места чтения")
	if gaps != 1 {
		t.Fatalf("пропусков в нумерации %d, ждали один", gaps)
	}
}

// Файл стал короче без перезапуска сборщика (хвост пропал у файла на сетевом
// диске, его восстановили из копии): тот же путь, тот же итог.
func TestLostTailWhileRunning(t *testing.T) {
	r := newRig(t)
	c := r.collector(t)
	f := r.cfg.File
	want := writeTail(t, f, 1, 12)
	cycle(t, c)
	want = append(want, writeTail(t, f, 13, 24)...)
	cycle(t, c)
	if err := os.Truncate(f, 16*64); err != nil {
		t.Fatal(err)
	}
	cycle(t, c)
	want = append(want, want[12:16]...) // отпечаток — за 12-й строкой
	want = append(want, writeTail(t, f, 25, 26)...)
	cycle(t, c)
	got, gaps := delivered(t, r)
	sameLines(t, got, want, "хвост пропал при работающем сборщике")
	if gaps != 1 {
		t.Fatalf("пропусков в нумерации %d, ждали один", gaps)
	}
}

// Файл усекли и начали заново, а потом у нового содержимого пропал хвост:
// отпечатки прежнего содержимого забыты при усечении, и пропавший хвост
// распознаётся по новым.
func TestLostTailAfterTruncation(t *testing.T) {
	r := newRig(t)
	c := r.collector(t)
	f := r.cfg.File
	want := writeTail(t, f, 1, 12)
	cycle(t, c)
	want = append(want, writeTail(t, f, 13, 30)...)
	cycle(t, c)
	// Заново, с другим началом: читается с начала.
	if err := os.Truncate(f, 0); err != nil {
		t.Fatal(err)
	}
	want = append(want, writeTail(t, f, 101, 110)...)
	cycle(t, c)
	want = append(want, writeTail(t, f, 111, 124)...)
	cycle(t, c)
	want = append(want, writeTail(t, f, 125, 140)...)
	cycle(t, c)
	c.Close()
	if err := os.Truncate(f, 30*64); err != nil { // пропали строки 131–140, уже доставленные
		t.Fatal(err)
	}
	c = r.collector(t)
	cycle(t, c)
	want = append(want, want[len(want)-16:len(want)-10]...) // строки 125–130: от отпечатка за 124-й до обрыва
	want = append(want, writeTail(t, f, 141, 142)...)
	cycle(t, c)
	got, gaps := delivered(t, r)
	sameLines(t, got, want, "пропавший хвост после усечения")
	if gaps != 2 {
		t.Fatalf("пропусков в нумерации %d, ждали два: усечение и пропавший хвост", gaps)
	}
}

// Файл короче прочитанного, первая строка та же, но перед новым концом уже не
// то, что сборщик читал: это не «тот же файл без хвоста». Его усекли и пишут
// заново — он читается с начала, как раньше.
func TestShrunkFileWithOtherContentIsReadFromStart(t *testing.T) {
	r := newRig(t)
	c := r.collector(t)
	f := r.cfg.File
	appendLines(t, f, "header\n")
	writeTail(t, f, 1, 12)
	cycle(t, c)
	writeTail(t, f, 13, 30)
	cycle(t, c)
	// Заново: тот же заголовок, другие строки, файл длиннее первого отпечатка
	// и короче прочитанного.
	body := "header\n"
	var fresh []string
	for i := 101; i <= 116; i++ {
		fresh = append(fresh, tailLine(i))
		body += tailLine(i) + "\n"
	}
	if err := os.WriteFile(f, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cycle(t, c)
	got, gaps := delivered(t, r)
	if gaps != 1 {
		t.Fatalf("пропусков в нумерации %d, ждали один", gaps)
	}
	tail := got[len(got)-len(fresh)-1:]
	sameLines(t, tail, append([]string{"header"}, fresh...), "усечённый и начатый заново файл")
}

// Совпадение одного заголовка — не «тот же файл»: отпечатки не берутся ближе
// anchorMin к началу. Файл, который приложение завело заново с тем же
// заголовком и который короче этого, читается с начала.
func TestSameHeaderAloneIsNotTheSameFile(t *testing.T) {
	r := newRig(t)
	c := r.collector(t)
	f := r.cfg.File
	appendLines(t, f, "header\n")
	cycle(t, c) // прочитан один заголовок: отпечатка тут быть не должно
	writeTail(t, f, 1, 20)
	cycle(t, c)
	if err := os.WriteFile(f, []byte("header\nfresh-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cycle(t, c)
	got, _ := delivered(t, r)
	if n := len(got); n < 2 || got[n-2] != "header" || got[n-1] != "fresh-1" {
		t.Fatalf("строка заведённого заново файла не прочитана: конец хранилища %q", got[max(0, len(got)-3):])
	}
}

// Снимок реестра прежней версии отпечатков не несёт: файл, ставший короче,
// читается с начала, как раньше, — с повторами, но без потерь.
func TestSnapshotWithoutAnchorsReadsFromStart(t *testing.T) {
	r := newRig(t)
	c := r.collector(t)
	f := r.cfg.File
	want := writeTail(t, f, 1, 20)
	cycle(t, c)
	c.Close()
	var files []fileState
	if ok, err := readJSON(c.filesPath(), &files); err != nil || !ok || len(files) != 1 || len(files[0].Anchors) == 0 {
		t.Fatalf("в снимке реестра ждали один файл с отпечатками: %+v, %v, %v", files, ok, err)
	}
	files[0].Anchors = nil
	data, _ := json.Marshal(files)
	if err := os.WriteFile(c.filesPath(), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(f, 12*64); err != nil {
		t.Fatal(err)
	}
	c = r.collector(t)
	cycle(t, c)
	got, gaps := delivered(t, r)
	sameLines(t, got, append(want, want[:12]...), "без отпечатков")
	if gaps != 1 {
		t.Fatalf("пропусков в нумерации %d, ждали один", gaps)
	}
}

// Отпечатков у файла не больше maxAnchors: первый и последний остаются, а
// между ними — тем реже, чем дальше от конца.
func TestAnchorsAreThinned(t *testing.T) {
	var a []anchor
	for i := 1; i <= 1000; i++ {
		a = thinAnchors(append(a, anchor{Off: int64(i) * 1000, Sum: fmt.Sprint(i)}))
		if len(a) > maxAnchors {
			t.Fatalf("после %d отпечатков хранится %d", i, len(a))
		}
	}
	if a[0].Off != 1000 || a[len(a)-1].Off != 1000_000 {
		t.Fatalf("первый и последний отпечатки: %d и %d", a[0].Off, a[len(a)-1].Off)
	}
	for i := 1; i < len(a); i++ {
		if a[i].Off <= a[i-1].Off {
			t.Fatalf("отпечатки не по возрастанию места: %v", a)
		}
	}
	// У конца — часто, в глубине — редко.
	if near, far := a[len(a)-1].Off-a[len(a)-2].Off, a[1].Off-a[0].Off; near*10 > far {
		t.Fatalf("разрыв у конца %d, в начале %d: в глубине должно быть намного реже", near, far)
	}
	if got := anchorsUpTo(a, 999); got != nil {
		t.Fatalf("отпечатки раньше первого: %v", got)
	}
	if got := anchorsUpTo(a, a[2].Off); len(got) != 3 {
		t.Fatalf("отпечатков не дальше третьего: %d", len(got))
	}
}
