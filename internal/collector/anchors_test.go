package collector

import (
	"encoding/json"
	"fmt"
	"os"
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

// P-399: система упала, не успев сохранить хвост журнала (приложение пишет
// без сброса на диск): файл короче того места, до которого сборщик дочитал.
// Сборщик не читает его с начала — уцелевшее он уже доставил, — а продолжает
// с нового конца и оставляет пропуск: вместе с прочитанным хвостом могло
// пропасть и непрочитанное. Ничего не доставлено дважды.
func TestLostTailIsNotReadAgain(t *testing.T) {
	for name, extra := range map[string]int64{"обрыв по границе строки": 0, "обрыв посреди строки": 10} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			c := r.collector(t)
			f := r.cfg.File
			want := writeTail(t, f, 1, 12)
			cycle(t, c)
			want = append(want, writeTail(t, f, 13, 20)...)
			cycle(t, c)
			want = append(want, writeTail(t, f, 21, 30)...)
			cycle(t, c)
			c.Close()
			// Строки 25–30 на диск не легли; сборщик их уже доставил.
			if err := os.Truncate(f, 24*64+extra); err != nil {
				t.Fatal(err)
			}
			c = r.collector(t)
			cycle(t, c)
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
			if got, _ := delivered(t, r); len(got) != len(want) {
				t.Fatalf("после перезапуска в хранилище %d строк, ждали %d", len(got), len(want))
			}
		})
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
