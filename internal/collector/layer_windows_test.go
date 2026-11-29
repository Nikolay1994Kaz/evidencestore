package collector

// Проверки, которые идут только под Windows: системный слой сборщика
// (os_windows.go) напрямую и случаи, которых на Unix нет, — журнал, который
// приложение держит монопольно, и файл состояния, занятый другим процессом.
// Мутации к ним — scripts/mutations/winlayer.json (гоняются в CI на Windows).

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func putFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func fileText(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// heldExclusively — приложение открыло журнал монопольно: пока дескриптор
// открыт, никому другому его не открыть ни на чтение, ни на запись.
func heldExclusively(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := openShared(path, windows.FILE_APPEND_DATA, 0, windows.OPEN_ALWAYS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

// Журнал, который читает сборщик, приложение может дописывать, переименовать
// и удалить; сборщик дочитывает его через свой дескриптор.
func TestWindowsOpenLogLetsTheAppRotate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "app.log")
	putFile(t, p, "a\n")
	f, err := openLog(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	appendLines(t, p, "b\n") // приложение пишет в журнал, открытый сборщиком
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatalf("журнал, открытый сборщиком, не переименовать: %v", err)
	}
	buf := make([]byte, 16)
	if n, _ := f.ReadAt(buf, 0); string(buf[:n]) != "a\nb\n" {
		t.Fatalf("после переименования через дескриптор прочитано %q", buf[:n])
	}
	if err := os.Remove(p + ".1"); err != nil {
		t.Fatalf("журнал, открытый сборщиком, не удалить: %v", err)
	}
	if n, _ := f.ReadAt(buf, 0); string(buf[:n]) != "a\nb\n" {
		t.Fatalf("после удаления через дескриптор прочитано %q", buf[:n])
	}
}

// Имя удалённого журнала свободно сразу, хотя сборщик ещё держит файл
// открытым: приложение заводит под ним новый журнал, и это другой файл.
func TestWindowsDeletedLogFreesItsName(t *testing.T) {
	p := filepath.Join(t.TempDir(), "app.log")
	putFile(t, p, "old\n")
	old := fileID(p, nil)
	f, err := openLog(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("new\n"), 0o600); err != nil {
		t.Fatalf("под именем удалённого журнала, который ещё открыт сборщиком, новый не завести: %v", err)
	}
	if id := fileID(p, nil); id == 0 || id == old {
		t.Fatalf("новый файл под прежним именем: номер %d, у удалённого был %d", id, old)
	}
	buf := make([]byte, 16)
	if n, _ := f.ReadAt(buf, 0); string(buf[:n]) != "old\n" {
		t.Fatalf("через дескриптор удалённого прочитано %q", buf[:n])
	}
}

// Зачем openLog: файл, открытый обычным os.Open, на Windows не переименовать.
// Если этот тест упал — Go стал открывать файлы с FILE_SHARE_DELETE сам.
func TestWindowsPlainOpenBlocksRotation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "app.log")
	putFile(t, p, "a\n")
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := os.Rename(p, p+".1"); err == nil {
		t.Fatal("файл, открытый обычным os.Open, переименовался")
	}
}

// Номер файла: свой у каждого, тот же после переименования, тот же по пути и
// по дескриптору, 0 — когда файла нет.
func TestWindowsFileID(t *testing.T) {
	dir := t.TempDir()
	a, b, c := filepath.Join(dir, "a.log"), filepath.Join(dir, "b.log"), filepath.Join(dir, "c.log")
	putFile(t, a, "a\n")
	putFile(t, b, "b\n")
	ida, idb := fileID(a, nil), fileID(b, nil)
	if ida == 0 || idb == 0 || ida == idb {
		t.Fatalf("номера двух файлов: %d и %d", ida, idb)
	}
	if err := os.Rename(a, c); err != nil {
		t.Fatal(err)
	}
	if got := fileID(c, nil); got != ida {
		t.Fatalf("после переименования номер %d, был %d", got, ida)
	}
	f, err := openLog(c)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if got := fileIDOf(f, nil); got != ida {
		t.Fatalf("по дескриптору номер %d, по пути %d", got, ida)
	}
	if got := fileID(a, nil); got != 0 {
		t.Fatalf("номер файла, которого нет: %d", got)
	}
}

// Время рождения: одно по пути и по дескриптору; по пути — только если там
// файл с тем же номером.
func TestWindowsBirth(t *testing.T) {
	p := filepath.Join(t.TempDir(), "app.log")
	putFile(t, p, "a\n")
	id := fileID(p, nil)
	birth := birthAt(p, id)
	if birth == 0 {
		t.Fatal("время рождения по пути не узнать")
	}
	f, err := openLog(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if got := birthOf(f); got != birth {
		t.Fatalf("по дескриптору рождение %d, по пути %d", got, birth)
	}
	if got := birthAt(p, id+1); got != 0 {
		t.Fatalf("рождение отдано файлу с другим номером: %d", got)
	}
	if got := birthAt(p+".missing", id); got != 0 {
		t.Fatalf("рождение файла, которого нет: %d", got)
	}
}

// Файл, заведённый под именем только что удалённого, — другой файл: номер у
// него другой, даже когда NTFS отдаёт ему ту же запись таблицы файлов (и то же
// время рождения: Windows «помнит» его за именем несколько секунд).
func TestWindowsRecreatedFileHasAnotherID(t *testing.T) {
	p := filepath.Join(t.TempDir(), "app.log")
	const record = 1<<48 - 1 // младшие 48 бит номера — запись в таблице файлов, старшие 16 — её поколение
	ids, records := map[uint64]bool{}, map[uint64]bool{}
	reused, sameBirth, lastBirth := 0, 0, int64(0)
	for i := range 200 {
		putFile(t, p, "x\n")
		id := fileID(p, nil)
		if id == 0 {
			t.Fatal("номер нового файла не узнать")
		}
		if ids[id] {
			t.Fatalf("проход %d: номер %d уже был у удалённого файла", i, id)
		}
		if records[id&record] {
			reused++
		}
		ids[id], records[id&record] = true, true
		if b := birthAt(p, id); b != 0 && b == lastBirth {
			sameBirth++
		} else {
			lastBirth = b
		}
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("из 200 новых файлов под одним именем: %d получили прежнюю запись таблицы файлов, %d — прежнее время рождения", reused, sameBirth)
}

// Замена файла состояния: новое содержимое встаёт на место старого. Файл,
// занятый другим процессом без разрешения на удаление (антивирус, резервная
// копия), не заменяется — это ошибка, прежнее содержимое цело; освободился —
// замена проходит.
func TestWindowsReplaceFile(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "state.json")
	tmp := dst + ".tmp"
	putFile(t, dst, "old")
	putFile(t, tmp, "new")
	if err := replaceFile(tmp, dst); err != nil {
		t.Fatal(err)
	}
	if got := fileText(t, dst); got != "new" {
		t.Fatalf("после замены в файле %q", got)
	}
	if _, err := os.Stat(tmp); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("временный файл остался: %v", err)
	}
	held, err := os.Open(dst)
	if err != nil {
		t.Fatal(err)
	}
	putFile(t, tmp, "newer")
	if err := replaceFile(tmp, dst); err == nil {
		held.Close()
		t.Fatal("занятый файл заменён")
	}
	if got := fileText(t, dst); got != "new" {
		t.Fatalf("после отказа в замене в файле %q", got)
	}
	held.Close()
	if err := replaceFile(tmp, dst); err != nil {
		t.Fatal(err)
	}
	if got := fileText(t, dst); got != "newer" {
		t.Fatalf("после замены в файле %q", got)
	}
}

// Оборванная дозапись отрезается, и следующая запись ложится на её место.
// Через сам дескриптор дозаписи размер файла на Windows не поменять — затем
// cutAppended и режет по пути.
func TestWindowsCutAppended(t *testing.T) {
	p := filepath.Join(t.TempDir(), "promises.jsonl")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.WriteString("one\n")
	fi, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("tw") // запись оборвалась
	if err := f.Truncate(fi.Size()); err == nil {
		t.Fatal("дескриптор дозаписи сам усёк файл: резать по пути больше незачем")
	}
	if err := cutAppended(f, p, fi.Size()); err != nil {
		t.Fatal(err)
	}
	f.WriteString("two\n")
	if got := fileText(t, p); got != "one\ntwo\n" {
		t.Fatalf("в файле %q", got)
	}
}

// Файл состояния пишется и читается обратно; сброс файла на диск проходит.
func TestWindowsStateFileRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	for _, acked := range []uint64{7, 8} { // второй раз — замена существующего
		if err := writeJSON(p, state{Acked: acked}); err != nil {
			t.Fatal(err)
		}
		var got state
		if ok, err := readJSON(p, &got); err != nil || !ok || got.Acked != acked {
			t.Fatalf("прочитано %+v, %v, %v", got, ok, err)
		}
	}
	if err := syncPath(p); err != nil {
		t.Fatalf("сброс файла на диск: %v", err)
	}
}

// Каталог сбрасывается на диск (для этого он открывается на запись); каталог,
// которого нет, — ошибка, а не молчание.
func TestWindowsSyncDir(t *testing.T) {
	dir := t.TempDir()
	putFile(t, filepath.Join(dir, "new.json"), "{}")
	if err := syncDir(dir); err != nil {
		t.Fatalf("сброс каталога на диск: %v", err)
	}
	if err := syncDir(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("сброс каталога, которого нет, прошёл молча")
	}
}

// Зачем syncDir открывает каталог на запись: открытый обычным os.Open на диск
// не сбрасывается. Если этот тест упал — Go стал открывать каталоги иначе.
func TestWindowsPlainOpenDoesNotFlushADirectory(t *testing.T) {
	d, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := d.Sync(); err == nil {
		t.Fatal("каталог, открытый обычным os.Open, сбросился на диск")
	}
}

// Маска с каталогом: «\» в пути — разделитель, а не подстановочный знак;
// подстановка в самом каталоге по-прежнему не принимается.
func TestWindowsGlobInADirectory(t *testing.T) {
	cfg := Config{Server: "https://x", CA: "ca", Cert: "c", Key: "k", SpoolDir: `C:\s`, StoreKey: anyKey, Glob: `C:\logs\app\*.log`}
	if err := cfg.validate(); err != nil {
		t.Fatalf("маска с каталогом: %v", err)
	}
	cfg.Glob = `C:\logs\*\app.log`
	if err := cfg.validate(); err == nil {
		t.Fatal("подстановка в каталоге маски принята")
	}
}

// Настройки с входом «postgres» под Windows получают отказ, а не молчание.
func TestWindowsPostgresInputIsRefused(t *testing.T) {
	cfg := Config{Server: "https://x", CA: "ca", Cert: "c", Key: "k", SpoolDir: `C:\s`, StoreKey: anyKey, Postgres: &PostgresConfig{}}
	if err := cfg.validate(); err == nil || !strings.Contains(err.Error(), "postgres") {
		t.Fatalf("настройки с входом postgres: %v", err)
	}
}

// Приложение завело новый журнал и держит его монопольно. Сборщик не может
// его открыть, но помнит о нём и читает с начала, как только приложение файл
// отпустит: ничего не потеряно и не прочитано дважды.
func TestWindowsExclusivelyHeldLogIsReadWhenReleased(t *testing.T) {
	r := newRig(t)
	c := r.collector(t)
	f := r.cfg.File
	appendLines(t, f, "a1\n")
	cycle(t, c)
	if err := os.Rename(f, f+".1"); err != nil {
		t.Fatal(err)
	}
	app := heldExclusively(t, f)
	app.WriteString("b1\n")
	pass := func() {
		c.ReadOnce() // новый журнал не открыть — ошибка ожидаема
		if err := c.SendOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	pass()
	app.WriteString("b2\n")
	pass()
	if got := strings.Join(r.bodies(t), "|"); got != "a1" {
		t.Fatalf("пока журнал держат монопольно: %q", got)
	}
	app.Close()
	cycle(t, c)
	appendLines(t, f, "b3\n")
	cycle(t, c)
	if got := strings.Join(r.bodies(t), "|"); got != "a1|b1|b2|b3" {
		t.Fatalf("после того как журнал отпустили: %q", got)
	}
}

// Приложение, которое держит журнал монопольно, ротирует его само: закрывает,
// переименовывает, заводит новый и снова держит. Сборщик дочитывает старый
// файл под новым именем, новый — когда его отпустят.
func TestWindowsAppRotatesItsOwnExclusiveLog(t *testing.T) {
	r := newRig(t)
	c := r.collector(t)
	f := r.cfg.File
	appendLines(t, f, "a1\n")
	cycle(t, c)
	if err := os.Rename(f, f+".1"); err != nil {
		t.Fatal(err)
	}
	app := heldExclusively(t, f)
	app.WriteString("b1\n")
	pass := func() {
		c.ReadOnce() // журнал, который держат монопольно, не открыть — ошибка ожидаема
		if err := c.SendOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	pass()
	// Ротация самим приложением.
	app.Close()
	if err := os.Rename(f+".1", f+".2"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(f, f+".1"); err != nil {
		t.Fatal(err)
	}
	app = heldExclusively(t, f)
	app.WriteString("c1\n")
	pass()
	pass()
	if got := strings.Join(r.bodies(t), "|"); got != "a1|b1" {
		t.Fatalf("после ротации самим приложением: %q", got)
	}
	app.Close()
	cycle(t, c)
	if got := strings.Join(r.bodies(t), "|"); got != "a1|b1|c1" {
		t.Fatalf("после того как новый журнал отпустили: %q", got)
	}
}

// Файлы состояния сборщика занял другой процесс (антивирус, резервная
// копия). Проход чтения отказывает, но строки не теряются и не задваиваются:
// когда файлы отпущены, всё доходит по одному разу.
func TestWindowsBusyStateFilesLoseNothing(t *testing.T) {
	r := newRig(t)
	c := r.collector(t)
	f := r.cfg.File
	appendLines(t, f, "a1\n")
	cycle(t, c)
	allow := denySpool(r.cfg.SpoolDir)
	defer allow()
	appendLines(t, f, "a2\n")
	refused := false
	for range 3 {
		if _, err := c.ReadOnce(); err != nil {
			refused = true
		}
		c.SendOnce(context.Background()) // пока состояние не записать, отказ ожидаем
	}
	appendLines(t, f, "a3\n")
	allow()
	cycle(t, c)
	cycle(t, c)
	if got := strings.Join(r.bodies(t), "|"); got != "a1|a2|a3" {
		t.Fatalf("после того как файлы состояния отпустили: %q (отказы при занятых файлах: %v)", got, refused)
	}
	// И после перезапуска: место чтения записалось, ничего не читается заново.
	c.Close()
	c = r.collector(t)
	appendLines(t, f, "a4\n")
	cycle(t, c)
	if got := strings.Join(r.bodies(t), "|"); got != "a1|a2|a3|a4" {
		t.Fatalf("после перезапуска: %q", got)
	}
}
