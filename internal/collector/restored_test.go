package collector

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// serverCopy — копия spool_dir и каталога журнала на миг, когда её сняли.
type serverCopy struct {
	dirs map[string]string // каталог сервера → его копия
}

// copyNow снимает копию, как программа копии: сборщик в этот миг стоит. Копия — час
// назад, и времена файлов в ней тоже: от поломки до подъёма проходит время, и то, что
// написано на новом сервере, видно по времени файла.
func (r *rig) copyNow(t *testing.T) serverCopy { t.Helper(); return r.copyAgo(t, time.Hour) }

func (r *rig) copyAgo(t *testing.T, ago time.Duration) serverCopy {
	t.Helper()
	s := serverCopy{dirs: map[string]string{r.cfg.SpoolDir: "", r.logDir: ""}}
	for d := range s.dirs {
		s.dirs[d] = t.TempDir()
		copyTree(t, d, s.dirs[d], -ago)
	}
	r.copied = time.Now().Add(-ago)
	return s
}

// put — тот же сервер из копии на другой машине: пути, содержимое и времена
// файлов прежние, номера (inode) — другие. Прежние файлы остаются рядом, под
// другим именем каталога: их номера заняты, и новым файлам не достанутся.
func (s serverCopy) put(t *testing.T) (lost map[string]string) {
	t.Helper()
	lost = map[string]string{}
	for d, from := range s.dirs {
		lost[d] = d + ".lost"
		if err := os.Rename(d, lost[d]); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		copyTree(t, from, d, 0)
	}
	return lost
}

// snapshot — та же машина, возвращённая снимком: и номера файлов журнала прежние.
func (s serverCopy) snapshot(t *testing.T) {
	t.Helper()
	for d, from := range s.dirs {
		es, err := os.ReadDir(d)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range es {
			if e.IsDir() || !has(filepath.Join(from, e.Name())) {
				os.RemoveAll(filepath.Join(d, e.Name()))
			}
		}
		copyTree(t, from, d, 0)
	}
}

func copyTree(t *testing.T, from, to string, shift time.Duration) {
	t.Helper()
	err := filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, path)
		dst := filepath.Join(to, rel)
		if d.IsDir() {
			return os.MkdirAll(dst, 0o700)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := os.WriteFile(dst, data, 0o600); err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		at := fi.ModTime().Add(shift)
		return os.Chtimes(dst, at, at)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// receiptsRig — сборщик квитанций, как его ставит установщик: маска, с начала.
func receiptsRig(t *testing.T) (r *rig, log string) {
	t.Helper()
	r = newRig(t)
	r.cfg.File, r.cfg.Glob = "", filepath.Join(r.logDir, "gate.jsonl*")
	if err := r.cfg.validate(); err != nil {
		t.Fatal(err)
	}
	return r, filepath.Join(r.logDir, "gate.jsonl")
}

// bornLongAgo заводит журнал, рождённый раньше всякой копии. На macOS время изменения
// старше рождения двигает и рождение (P-1141): журнал, возвращённый снимком (тот же
// inode, время — из копии), сборщик принял бы за другой файл. У настоящего снимка
// рождение прежнее.
func bornLongAgo(t *testing.T, log string) {
	t.Helper()
	appendLines(t, log)
	old := time.Now().Add(-72 * time.Hour)
	if err := os.Chtimes(log, old, old); err != nil {
		t.Fatal(err)
	}
}

// how — escollect -restored с временем последней копии; без копии файлы лежат, где
// лежали.
func (r *rig) how() Restore {
	if r.copied.IsZero() {
		return Restore{Copied: time.Now()}
	}
	return Restore{Copied: r.copied}
}

func (r *rig) restored(t *testing.T, withStore bool) RestoredSource {
	t.Helper()
	how := r.how()
	how.WithStore = withStore
	s, err := Restored(r.cfg, how, quiet)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// rest — restored.json; nil — его нет.
func (r *rig) rest(t *testing.T) *restoredState {
	t.Helper()
	var st restoredState
	found, err := readJSON(filepath.Join(r.cfg.SpoolDir, "restored.json"), &st)
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		return nil
	}
	return &st
}

// started — новый сборщик на поднятом сервере; bind — оператор хранилища принял
// его установку.
func (r *rig) started(t *testing.T, bind string) *Collector {
	t.Helper()
	if bind != "" {
		if err := r.st.BindEpoch("abs-core", bind); err != nil {
			t.Fatal(err)
		}
	}
	return r.collector(t)
}

func has(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// ⭐ Сервер подняли из копии, хранилище стояло отдельно и пережило поломку. Что
// прежний сборщик успел отправить, второй раз не шлётся; что он прочитать не
// успел, а в копии оно есть, получает прежний номер; новое идёт после номеров
// хранилища, через пропуск. Прежнюю установку хранилище больше не принимает.
func TestRestoredFromACopy(t *testing.T) {
	r, log := receiptsRig(t)
	c := r.collector(t)
	appendLines(t, log, "r1\n", "r2\n")
	cycle(t, c)
	appendLines(t, log, "r3\n") // до копии сборщик её не прочёл
	c.Close()
	copied := r.copyNow(t)

	c = r.collector(t)
	appendLines(t, log, "r4\n", "r5\n")
	cycle(t, c)
	c.Close()
	appendLines(t, log, "r6\n") // не отправлена: пропала вместе с машиной
	first := c.epoch
	lost := copied.put(t)

	s := r.restored(t, false)
	if s.Source != "abs-core" || s.Issued != 3 || s.Read != 1 || s.Epoch == first || !validEpoch(s.Epoch) {
		t.Fatalf("после подъёма: %+v, прежняя эпоха %s", s, first)
	}
	// Второй раз — то же самое: команда оператору остаётся прежней.
	if again := r.restored(t, false); again.Epoch != s.Epoch || again.Issued != 3 || again.Read != 0 {
		t.Fatalf("второй вызов: %+v, первый: %+v", again, s)
	}

	b, err := New(r.cfg, quiet)
	if err != nil {
		t.Fatal(err)
	}
	err = b.Bootstrap(context.Background())
	if wait := (errWait{}); !errors.As(err, &wait) || !errors.Is(err, ErrEpoch) || !strings.Contains(err.Error(), "sources bind -source abs-core -epoch "+s.Epoch) {
		t.Fatalf("без слова оператора: %v", err)
	}
	b.Close()

	c = r.started(t, s.Epoch)
	if c.Pending() != 0 {
		t.Fatalf("в буфере %d: хранилище это уже приняло", c.Pending())
	}
	appendLines(t, log, "restored\n", "r7\n")
	cycle(t, c)
	got := r.bodies(t)
	if len(got) != 8 || strings.Join(got[:5], ",") != "r1,r2,r3,r4,r5" || !strings.HasPrefix(got[5], "<нет 6") || strings.Join(got[6:], ",") != "restored,r7" {
		t.Fatalf("у хранилища: %q", got)
	}
	if r.rest(t).waits() {
		t.Fatal("с хранилищем сверено, а restored.json этого не говорит: каждый запуск пропускал бы номер")
	}

	// Дальше запуски обычные: ни пропусков, ни повторов. И та же команда третий раз
	// ничего не меняет, хотя журнал уже дописан.
	c.Close()
	appendLines(t, log, "r8\n")
	if again := r.restored(t, false); !again.Done || again.Epoch != s.Epoch || again.Issued != 3 || again.Read != 0 || again.New != 0 {
		t.Fatalf("та же команда после работы: %+v", again)
	}
	c = r.collector(t)
	cycle(t, c)
	if got := r.bodies(t); len(got) != 9 || got[8] != "r8" {
		t.Fatalf("после перезапуска: %q", got)
	}

	// Прежний сервер включили снова.
	old := *r.cfg
	old.SpoolDir, old.Glob = lost[r.cfg.SpoolDir], filepath.Join(lost[r.logDir], "gate.jsonl*")
	o, err := New(&old, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	if err := o.Bootstrap(context.Background()); !errors.Is(err, ErrEpoch) {
		t.Fatalf("прежний сервер: %v", err)
	}
}

// Копия сняла и то, что ждало отправки. Что из этого прежний сборщик отправить не
// успел, уходит под своими номерами; что успел — второй раз не идёт.
func TestRestoredSendsWhatTheLostOneDidNot(t *testing.T) {
	for _, sent := range []bool{false, true} {
		r, log := receiptsRig(t)
		c := r.collector(t)
		appendLines(t, log, "r1\n")
		cycle(t, c)
		appendLines(t, log, "r2\n", "r3\n")
		if _, err := c.ReadOnce(); err != nil {
			t.Fatal(err)
		}
		c.Close()
		copied := r.copyNow(t)
		if sent {
			c = r.collector(t)
			cycle(t, c)
			c.Close()
		}
		copied.put(t)
		s := r.restored(t, false)
		c = r.started(t, s.Epoch)
		if want := map[bool]int{false: 2, true: 0}[sent]; c.Pending() != want {
			t.Fatalf("отправлено прежним %v: в буфере %d, ждали %d", sent, c.Pending(), want)
		}
		appendLines(t, log, "r4\n")
		cycle(t, c)
		got := r.bodies(t)
		if len(got) != 5 || strings.Join(got[:3], ",") != "r1,r2,r3" || !strings.HasPrefix(got[3], "<нет 4") || got[4] != "r4" {
			t.Fatalf("отправлено прежним %v, у хранилища: %q", sent, got)
		}
	}
}

// Между проходом сборщика и копией файл повернули: в реестре он под прежним
// именем, а в копии там уже следующий. Место чтения идёт за содержимым.
func TestRestoredFollowsARotatedFile(t *testing.T) {
	r, log := receiptsRig(t)
	c := r.collector(t)
	want := writeTail(t, log, 1, 20)
	cycle(t, c)
	c.Close()
	rotated, hour := log+".20261227-030000", time.Now().Add(-time.Hour)
	if err := errors.Join(os.Rename(log, rotated), os.Chtimes(rotated, hour, hour)); err != nil {
		t.Fatal(err)
	}
	want = append(want, writeTail(t, log, 21, 40)...)
	r.copyNow(t).put(t)
	s := r.restored(t, false)
	if s.Read != 20 || s.Issued != 40 {
		t.Fatalf("после подъёма: %+v", s)
	}
	c = r.started(t, s.Epoch)
	cycle(t, c)
	got, _ := delivered(t, r)
	sameLines(t, got, want, "после поворота")
}

// Номер файла, поднятого из копии, бывает прежним номером другого файла: места
// чтения не путаются, и после перезапуска тоже.
func TestRestoredWhenInodesChangePlaces(t *testing.T) {
	r, log := receiptsRig(t)
	other := log + ".20261227-020000"
	want := writeTail(t, other, 1, 20)
	hour := time.Now().Add(-time.Hour)
	if err := os.Chtimes(other, hour, hour); err != nil {
		t.Fatal(err)
	}
	want = append(want, writeTail(t, log, 21, 30)...)
	c := r.collector(t)
	cycle(t, c)
	// Реестр, каким он был бы на прежнем сервере: номера двух файлов — наоборот.
	var a, b *tracked
	for _, f := range c.files {
		if f.path == log {
			a = f
		} else {
			b = f
		}
	}
	a.f.Close()
	b.f.Close()
	a.f, b.f = nil, nil
	a.ino, b.ino, a.birth, b.birth = b.ino, a.ino, 1, 2
	c.files = map[uint64]*tracked{a.ino: a, b.ino: b}
	if err := errors.Join(c.mark(a), c.mark(b), c.saveFiles()); err != nil {
		t.Fatal(err)
	}
	c.Close()

	s := r.restored(t, false)
	if s.Read != 0 {
		t.Fatalf("прочитано заново: %+v", s)
	}
	c = r.started(t, s.Epoch)
	want = append(want, writeTail(t, log, 31, 32)...)
	cycle(t, c)
	c.Close()
	c = r.collector(t)
	want = append(want, writeTail(t, log, 33, 34)...)
	cycle(t, c)
	got, _ := delivered(t, r)
	sameLines(t, got, want, "номера файлов поменялись местами")
}

// Файлов журнала ещё не положили, или это не те файлы, или их не открыть: отказ,
// и spool_dir не тронут. Прими их сборщик за новые, весь журнал ушёл бы второй раз.
func TestRestoredNeedsTheLogFiles(t *testing.T) {
	r, log := receiptsRig(t)
	c := r.collector(t)
	writeTail(t, log, 1, 20)
	cycle(t, c)
	epoch := c.epoch
	c.Close()
	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	refused := func(what string) {
		t.Helper()
		_, err := Restored(r.cfg, r.how(), quiet)
		if err == nil || !strings.Contains(err.Error(), "gate.jsonl") {
			t.Fatalf("%s: %v", what, err)
		}
		// Сборщик всё же запустили: источник стоит и говорит почему. Пойди он дальше,
		// он забыл бы файлы, которых нет, и вернувшийся журнал послал бы с начала.
		c, err := New(r.cfg, quiet)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		err = c.Bootstrap(context.Background())
		if wait := (errWait{}); !errors.As(err, &wait) || !strings.Contains(err.Error(), "stands still") || !strings.Contains(err.Error(), "gate.jsonl") {
			t.Fatalf("%s: запуск после отказа: %v", what, err)
		}
	}
	if err := os.Remove(log); err != nil {
		t.Fatal(err)
	}
	refused("файла нет")
	writeTail(t, log, 101, 130)
	refused("другой файл")
	// Начало то же, а перед местом чтения — другое.
	if err := os.WriteFile(log, append(append([]byte{}, data[:len(data)-65]...), []byte(tailLine(99)+"\n"+tailLine(98)+"\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	refused("тот же файл с другим хвостом")
	if err := os.WriteFile(log, data[:len(data)-65], 0o600); err != nil {
		t.Fatal(err)
	}
	refused("файл короче прочитанного")
	if err := os.WriteFile(log, data, 0o600); err != nil {
		t.Fatal(err)
	}
	allow := unreadable(t, log)
	refused("файл не открыть")
	allow()
	if s := r.restored(t, true); s.Read != 0 || s.Issued != 20 || s.New != 0 || s.Epoch != epoch {
		t.Fatalf("файл на месте: %+v", s)
	}
	c = r.collector(t)
	want := append(tailLines(1, 20), writeTail(t, log, 21, 22)...)
	cycle(t, c)
	got, gaps := delivered(t, r)
	sameLines(t, got, want, "журнал вернули")
	if gaps != 1 {
		t.Fatalf("пропусков %d", gaps)
	}
}

// Файл, начатый при первом запуске не с начала, и у поднятого сервера не назван
// отправленным целиком: шлюз по этому слову удаляет повёрнутые файлы.
func TestRestoredKeepsWhatWasSkippedAtTheFirstStart(t *testing.T) {
	r, log := receiptsRig(t)
	r.cfg.FromStart = false
	appendLines(t, log, "old1\n", "old2\n")
	c := r.collector(t)
	appendLines(t, log, "new1\n")
	cycle(t, c)
	c.Close()
	r.copyNow(t).put(t)
	s := r.restored(t, false)
	c = r.started(t, s.Epoch)
	rotated := log + ".20261227-040000"
	if err := os.Rename(log, rotated); err != nil {
		t.Fatal(err)
	}
	appendLines(t, log, "new2\n")
	cycle(t, c)
	cycle(t, c)
	if got, _ := delivered(t, r); strings.Join(got, ",") != "new1,new2" {
		t.Fatalf("принято %q", got)
	}
	if sentNow(t, r, rotated) {
		t.Fatal("начала файла в хранилище нет, а он назван отправленным")
	}
}

// Файлы, прочитанные с начала, после подъёма называются отправленными, как и
// раньше: повёрнутый файл шлюз удалит.
func TestRestoredSaysSentAgain(t *testing.T) {
	r, log := receiptsRig(t)
	c := r.collector(t)
	appendLines(t, log, "r1\n", "r2\n")
	cycle(t, c)
	c.Close()
	r.copyNow(t).put(t)
	s := r.restored(t, false)
	c = r.started(t, s.Epoch)
	rotated := log + ".20261227-040000"
	if err := os.Rename(log, rotated); err != nil {
		t.Fatal(err)
	}
	appendLines(t, log, "r3\n")
	cycle(t, c)
	cycle(t, c)
	if !sentNow(t, r, rotated) {
		t.Fatal("всё отправлено, а файл не назван отправленным")
	}
}

// Хранилище подняли из той же копии: установку оно знает, и принимать её заново
// не надо. Номер всё равно пропускается: что было после копии, пропало у обоих.
func TestRestoredTogetherWithTheStore(t *testing.T) {
	r, log := receiptsRig(t)
	c := r.collector(t)
	appendLines(t, log, "r1\n")
	cycle(t, c)
	epoch := c.epoch
	c.Close()
	r.copyNow(t).put(t)
	if s := r.restored(t, true); s.Epoch != epoch {
		t.Fatalf("эпоха %s, прежняя %s", s.Epoch, epoch)
	}
	c = r.started(t, "")
	appendLines(t, log, "restored\n")
	cycle(t, c)
	if got := r.bodies(t); len(got) != 3 || got[0] != "r1" || !strings.HasPrefix(got[1], "<нет 2") || got[2] != "restored" {
		t.Fatalf("у хранилища: %q", got)
	}
}

// Сборщик в копии ещё ни разу не запускался: переносить нечего, первый запуск —
// обычный, и второй его не повторяет.
func TestRestoredBeforeTheFirstStart(t *testing.T) {
	r, log := receiptsRig(t)
	appendLines(t, log, "r1\n")
	c, err := New(r.cfg, quiet)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	s := r.restored(t, false)
	if s.Issued != 0 || s.Read != 0 {
		t.Fatalf("после подъёма: %+v", s)
	}
	c = r.started(t, "")
	cycle(t, c)
	if got := strings.Join(r.bodies(t), ","); got != "r1" || c.epoch != s.Epoch {
		t.Fatalf("у хранилища: %q", got)
	}
	c.Close()
	c = r.collector(t)
	appendLines(t, log, "r2\n")
	cycle(t, c)
	if got := strings.Join(r.bodies(t), ","); got != "r1,r2" {
		t.Fatalf("первый запуск повторился: %q", got)
	}
}

// Хранилище не отвечает или ещё не приняло поднятый сервер: сборщик ждёт и сам идёт
// дальше, когда оператор скажет своё слово, — без перезапуска на офисном сервере.
func TestRestoredWaitsForTheStore(t *testing.T) {
	saved := restoredPause
	restoredPause = 10 * time.Millisecond
	t.Cleanup(func() { restoredPause = saved })
	r, log := receiptsRig(t)
	c := r.collector(t)
	appendLines(t, log, "r1\n")
	cycle(t, c)
	c.Close()
	r.copyNow(t).put(t)
	s := r.restored(t, false)
	appendLines(t, log, "restored\n")

	good := r.cfg.Server
	down := *r.cfg
	down.Server = "https://127.0.0.1:1"
	for _, cfg := range []*Config{&down, r.cfg} {
		c, err := New(cfg, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		ctx, stop := context.WithTimeout(context.Background(), 300*time.Millisecond)
		if err := c.Run(ctx); err != nil {
			t.Fatalf("%s: сборщик вышел, а не ждал: %v", cfg.Server, err)
		}
		if ctx.Err() == nil {
			t.Fatalf("%s: сборщик вышел раньше, чем его остановили", cfg.Server)
		}
		stop()
		c.Close()
	}
	if got, _ := delivered(t, r); good != r.cfg.Server || strings.Join(got, ",") != "r1" {
		t.Fatalf("без слова оператора принято %q", got)
	}

	c, err := New(r.cfg, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, stop := context.WithTimeout(context.Background(), 20*time.Second)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	time.Sleep(50 * time.Millisecond)
	if err := r.st.BindEpoch("abs-core", s.Epoch); err != nil {
		t.Fatal(err)
	}
	for last := uint64(0); last < 3 && ctx.Err() == nil; time.Sleep(10 * time.Millisecond) {
		last, _ = r.st.LastSeq("abs-core")
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := r.bodies(t); len(got) != 3 || got[2] != "restored" {
		t.Fatalf("у хранилища: %q", got)
	}
}

// Упал посреди сверки с хранилищем — следующий запуск сверяется снова: ни
// повтора, ни занятого номера, и пропуск — один.
func TestRestoredSurvivesACrash(t *testing.T) {
	for _, at := range []string{"spool", "spool+", "restored", "restored+", "files", "files+", "state", "state+"} {
		r, log := receiptsRig(t)
		c := r.collector(t)
		appendLines(t, log, "r1\n")
		cycle(t, c)
		c.Close()
		copied := r.copyNow(t)
		c = r.collector(t)
		appendLines(t, log, "r2\n")
		cycle(t, c)
		c.Close()
		copied.put(t)
		s := r.restored(t, false)
		if err := r.st.BindEpoch("abs-core", s.Epoch); err != nil {
			t.Fatal(err)
		}
		c, err := New(r.cfg, quiet)
		if err != nil {
			t.Fatal(err)
		}
		crash := errors.New("упал")
		c.persistHook = func(what string) error {
			if what == at {
				return crash
			}
			return nil
		}
		if err := c.Bootstrap(context.Background()); !errors.Is(err, crash) {
			t.Fatalf("%s: %v", at, err)
		}
		c.persistHook = nil
		c.Close()
		c = r.collector(t)
		appendLines(t, log, "restored\n")
		cycle(t, c)
		if got, gaps := delivered(t, r); strings.Join(got, ",") != "r1,r2,restored" || gaps != 1 {
			t.Fatalf("%s: принято %q, пропусков %d", at, got, gaps)
		}
	}
}

// Без Restored сборщик на старом spool_dir по-прежнему останавливается, а отказ
// говорит, что делать.
func TestStoreAheadNamesTheWayOut(t *testing.T) {
	r, log := receiptsRig(t)
	c := r.collector(t)
	appendLines(t, log, "r1\n")
	cycle(t, c)
	c.Close()
	copied := r.copyNow(t)
	c = r.collector(t)
	appendLines(t, log, "r2\n")
	cycle(t, c)
	c.Close()
	copied.put(t)
	c, err := New(r.cfg, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Bootstrap(context.Background()); !errors.Is(err, ErrStoreAhead) || !strings.Contains(err.Error(), "-restored -copied") || !strings.Contains(err.Error(), "new numbers") {
		t.Fatalf("%v", err)
	}
}

// restoredInput — вход, который умеет продолжить с каталога из копии.
type restoredInput struct {
	*fakeInput
	copied time.Time
}

func (f *restoredInput) Restored(at time.Time) error { f.copied = at; return nil }

// У входа, который сам знает, докуда дочитал прежний сборщик, лишнего пропуска
// нет: дальше — со следующего номера хранилища. Вход, который продолжить с копии
// не умеет, — отказ.
func TestRestoredInput(t *testing.T) {
	r, src := inputRig(t)
	c, _ := r.again(t, src)
	src.add("a")
	cycle(t, c)
	c.Close()
	r.logDir = t.TempDir()
	copied := r.copyNow(t)
	c, _ = r.again(t, src)
	src.add("b")
	src.add("c")
	cycle(t, c)
	c.Close()
	copied.put(t)

	if _, err := Restored(r.cfg, r.how(), quiet); err == nil || !strings.Contains(err.Error(), "cannot go on from a copy") {
		t.Fatalf("вход, который этого не умеет: %v", err)
	}
	in := &restoredInput{fakeInput: &fakeInput{src: src}}
	r.cfg.in = in
	s := r.restored(t, false)
	if !in.copied.Equal(r.copied.Truncate(time.Second)) || s.Issued != 1 {
		t.Fatalf("после подъёма: %+v, вход: %s", s, in.copied)
	}
	if err := r.st.BindEpoch("abs-core", s.Epoch); err != nil {
		t.Fatal(err)
	}
	// База шлёт дальше со своего места: b и c прежний сборщик у неё уже забрал.
	src.batches[1], src.batches[2] = []string{"d"}, []string{"e"}
	c, last := r.again(t, src)
	if last.opened != 1 {
		t.Fatalf("вход открыт с места %d, ждали 1", last.opened)
	}
	cycle(t, c)
	if got := strings.Join(r.bodies(t), ","); got != "a,b,c,d,e" {
		t.Fatalf("у хранилища: %q", got)
	}
}

// Отпечатков файла и последней его строки в буфере может и не быть. Тогда свой
// файл узнают по длине и началу: ни короче прочитанного, ни с другим началом.
func TestRestoredKnowsItsFileByLengthAndHead(t *testing.T) {
	r, log := receiptsRig(t)
	c := r.collector(t)
	defer c.Close()
	writeTail(t, log, 1, 20)
	files, err := c.globFiles()
	if err != nil || len(files) != 1 {
		t.Fatalf("%v %v", files, err)
	}
	f := files[0]
	was := tracked{off: f.size, head: fileHead(log)}
	if same, err := holds(&was, f); err != nil || !same {
		t.Fatalf("свой файл не узнан: %v %v", same, err)
	}
	longer := was
	longer.off++
	if same, err := holds(&longer, f); err != nil || same {
		t.Fatalf("файл короче прочитанного принят за свой: %v", err)
	}
	other := was
	other.head = tailLine(2)
	if same, err := holds(&other, f); err != nil || same {
		t.Fatalf("файл с другим началом принят за свой: %v", err)
	}
}

// Под адресом хранилища отвечает чужое: оператора ждать незачем, сборщик выходит
// сразу и говорит почему.
func TestRestoredDoesNotWaitForAForeignStore(t *testing.T) {
	r, log := receiptsRig(t)
	c := r.collector(t)
	appendLines(t, log, "r1\n")
	cycle(t, c)
	c.Close()
	r.copyNow(t).put(t)
	rest := r.restored(t, false)
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	r.cfg.StoreKey = base64.StdEncoding.EncodeToString(pub)
	if err := r.st.BindEpoch("abs-core", rest.Epoch); err != nil {
		t.Fatal(err)
	}
	if c, err = New(r.cfg, quiet); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	if err := c.Run(ctx); !errors.Is(err, ErrStoreKey) || ctx.Err() != nil {
		t.Fatalf("чужое хранилище: %v", err)
	}
}

// numbered — что лежит в хранилище, строкой: пропущенный номер — «-».
func (r *rig) numbered(t *testing.T) string {
	t.Helper()
	got := r.bodies(t)
	for i, b := range got {
		if strings.HasPrefix(b, "<нет ") {
			got[i] = "-"
		}
	}
	return strings.Join(got, " ")
}

// lostRig — сборщик, у которого две строки отправлены (r1, r2) до копии и lost строк
// (l1, l2, …) после неё; потом сервера не стало.
func lostRig(t *testing.T, lost int) (r *rig, log string, copied serverCopy) {
	t.Helper()
	r, log = receiptsRig(t)
	c := r.collector(t)
	bornLongAgo(t, log)
	appendLines(t, log, "r1\n", "r2\n")
	cycle(t, c)
	c.Close()
	copied = r.copyAgo(t, 24*time.Hour)
	c = r.collector(t)
	for i := range lost {
		appendLines(t, log, fmt.Sprintf("l%d\n", i+1))
	}
	cycle(t, c)
	c.Close()
	return r, log, copied
}

// storeAway — сборщик поработал, пока хранилища не было: прочёл журнал и роздал
// строкам номера.
func (r *rig) storeAway(t *testing.T) {
	t.Helper()
	down := *r.cfg
	down.Server = "https://127.0.0.1:1"
	c, err := New(&down, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Bootstrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ReadOnce(); err != nil {
		t.Fatal(err)
	}
}

// ⭐ P-1111: машину вернули снимком или папку положили руками, и программа уже
// пишет, а сборщик узнал о копии после этого — так советует его же отказ. Ни одна
// строка, написанная здесь после копии, не считается отправленной, под какими бы
// номерами хранилище ни держало строки прежнего сборщика: ни не прочитанная, ни та,
// которой номер уже выдан. Порядок строк прежний, пропуск — перед ними.
func TestRestoredAfterTheProgramWrote(t *testing.T) {
	for name, tc := range map[string]struct {
		lost     int  // строк прежний сервер отправил после копии
		snapshot bool // номера файлов прежние
		away     bool // сборщик успел поработать без хранилища
		want     string
	}{
		"папку положили, хранилище впереди":        {3, false, false, "r1 r2 l1 l2 l3 - n1 n2 n3 n4"},
		"снимок, хранилище впереди":                {3, true, false, "r1 r2 l1 l2 l3 - n1 n2 n3 n4"},
		"снимок, хранилище впереди на одну строку": {1, true, false, "r1 r2 l1 - n1 n2 n3 n4"},
		"снимок, номера уже розданы":               {3, true, true, "r1 r2 l1 l2 l3 - n1 n2 n3 n4"},
		"снимок, номера розданы дальше хранилища":  {1, true, true, "r1 r2 l1 - n1 n2 n3 n4"},
		"снимок, после копии ничего не ушло":       {0, true, true, "r1 r2 - n1 n2 n3 n4"},
	} {
		t.Run(name, func(t *testing.T) {
			r, log, copied := lostRig(t, tc.lost)
			if tc.snapshot {
				copied.snapshot(t)
			} else {
				copied.put(t)
			}
			appendLines(t, log, "n1\n", "n2\n", "n3\n")
			if tc.away {
				r.storeAway(t)
			}
			// Сборщик видит занятые номера и встаёт: при запуске или на отправке.
			c, err := New(r.cfg, quiet)
			if err != nil {
				t.Fatal(err)
			}
			if err = c.Bootstrap(context.Background()); err == nil && tc.lost > 0 {
				err = c.SendOnce(context.Background())
			}
			if tc.lost > 0 && !errors.Is(err, ErrStoreAhead) && !errors.Is(err, ErrConflict) || tc.lost == 0 && err != nil {
				t.Fatalf("занятые номера: %v", err)
			}
			if tc.lost > 0 && !strings.Contains(err.Error(), "-restored") {
				t.Fatalf("отказ не говорит, что делать: %v", err)
			}
			c.Close()

			s := r.restored(t, false)
			if s.New != 3 || s.Issued != 2 {
				t.Fatalf("после подъёма: %+v", s)
			}
			c = r.started(t, s.Epoch)
			if c.Pending() != 3 {
				t.Fatalf("в буфере %d строк, ждали 3", c.Pending())
			}
			c.Close() // и после перезапуска номера те же
			c = r.collector(t)
			appendLines(t, log, "n4\n")
			cycle(t, c)
			if got := r.numbered(t); got != tc.want {
				t.Fatalf("у хранилища: %s\nждали:       %s", got, tc.want)
			}
			c.Close()
			c = r.collector(t)
			appendLines(t, log, "n5\n")
			cycle(t, c)
			if got := r.numbered(t); got != tc.want+" n5" {
				t.Fatalf("после перезапуска: %s", got)
			}
		})
	}
}

// Строки копии, которых прежний сборщик не отправил, идут под своими номерами, а
// написанные здесь после неё — за пропуском. Не различить (буфер меняли) — новые
// номера получает всё неотправленное: повтор, а не потеря.
func TestRestoredTellsTheCopyFromWhatCameAfter(t *testing.T) {
	r, log := receiptsRig(t)
	c := r.collector(t)
	bornLongAgo(t, log)
	appendLines(t, log, "r1\n")
	cycle(t, c)
	appendLines(t, log, "r2\n")
	if _, err := c.ReadOnce(); err != nil { // прочитана, не отправлена
		t.Fatal(err)
	}
	c.Close()
	copied := r.copyNow(t)
	for _, away := range []bool{false, true} {
		copied.snapshot(t)
		appendLines(t, log, "n1\n")
		want := "r1 r2 - n1"
		if away {
			r.storeAway(t)
			want = "r1 r2 - n1 - r2 n1"
		}
		s := r.restored(t, false)
		c := r.started(t, s.Epoch)
		cycle(t, c)
		if got := r.numbered(t); got != want {
			t.Fatalf("буфер меняли %v, у хранилища: %s, ждали: %s", away, got, want)
		}
		c.Close()
	}
}

// ⭐ P-1112: копия снята, пока поднятый сервер ждал sources bind, и сервер поднят уже
// из неё. Это третий сервер: у него своя эпоха, а строки второго, написанные до этой
// копии, номеров первого не получают.
func TestRestoredFromACopyOfAWaitingServer(t *testing.T) {
	r, log, first := lostRig(t, 3)
	first.put(t)
	second := r.restored(t, false)
	appendLines(t, log, "s1\n", "s2\n") // второй ждёт, программа пишет
	copied := r.copyNow(t)
	appendLines(t, log, "s3\n") // пропала вместе со вторым
	copied.snapshot(t)
	third := r.restored(t, false)
	if third.Epoch == second.Epoch || !validEpoch(third.Epoch) {
		t.Fatalf("эпоха третьего сервера — эпоха второго: %s", third.Epoch)
	}
	if third.Issued != 2 || third.New != 2 {
		t.Fatalf("после второго подъёма: %+v", third)
	}
	c := r.started(t, third.Epoch)
	appendLines(t, log, "t1\n")
	cycle(t, c)
	if got := r.numbered(t); got != "r1 r2 l1 l2 l3 - s1 s2 t1" {
		t.Fatalf("у хранилища: %s", got)
	}
}

// Подъём за подъёмом: сдвинутые номера первого остаются в силе после второго.
func TestRestoredTwiceInARow(t *testing.T) {
	for _, tc := range []struct {
		sent bool // после второй копии прежний сервер успел отправить
		want string
	}{
		{true, "r1 r2 l1 l2 - n1 n2 n3 - m1 m2"},
		{false, "r1 r2 l1 l2 - n1 n2 - m1 m2"},
	} {
		r, log, copied := lostRig(t, 2)
		copied.snapshot(t)
		appendLines(t, log, "n1\n", "n2\n")
		c := r.started(t, r.restored(t, false).Epoch) // сверился, но ничего не отправил
		if c.Pending() != 2 {
			t.Fatalf("в буфере %d", c.Pending())
		}
		c.Close()
		copied = r.copyNow(t)
		if tc.sent {
			c = r.collector(t)
			appendLines(t, log, "n3\n")
			cycle(t, c) // n1, n2 и n3 ушли после второй копии
			c.Close()
		}
		copied.snapshot(t)
		appendLines(t, log, "m1\n")
		s := r.restored(t, false)
		c = r.started(t, s.Epoch)
		c.Close()
		c = r.collector(t)
		appendLines(t, log, "m2\n")
		cycle(t, c)
		if got := r.numbered(t); got != tc.want {
			t.Fatalf("отправлено %v, у хранилища: %s", tc.sent, got)
		}
	}
}

// Копию положили на то же место ещё раз поверх работавшего сервера: restored.json в
// папке остался, а буфер — снова тот, что в копии. Это новый подъём, а не «уже
// сделано».
func TestRestoredWhenTheCopyIsPutBackAgain(t *testing.T) {
	r, log, copied := lostRig(t, 1)
	copied.snapshot(t)
	first := r.restored(t, false)
	c := r.started(t, first.Epoch)
	appendLines(t, log, "n1\n")
	cycle(t, c)
	c.Close()
	kept, err := os.ReadFile(filepath.Join(r.cfg.SpoolDir, "restored.json"))
	if err != nil {
		t.Fatal(err)
	}
	copied.snapshot(t)
	if err := os.WriteFile(filepath.Join(r.cfg.SpoolDir, "restored.json"), kept, 0o600); err != nil {
		t.Fatal(err)
	}
	s := r.restored(t, false)
	if s.Done || s.Epoch == first.Epoch {
		t.Fatalf("второй подъём из той же копии принят за тот же: %+v", s)
	}
	c = r.started(t, s.Epoch)
	appendLines(t, log, "m1\n")
	cycle(t, c)
	if got := r.numbered(t); got != "r1 r2 l1 - n1 - m1" {
		t.Fatalf("у хранилища: %s", got)
	}
}

// Журнал, который читал сборщик, пропал вместе с диском: с -logs-lost источник идёт
// дальше без него, а что ждало отправки в буфере — отправляется.
func TestRestoredWithoutItsLogs(t *testing.T) {
	for _, dir := range []bool{true, false} { // каталог журнала есть, но пуст; нет и каталога
		r, log := receiptsRig(t)
		c := r.collector(t)
		appendLines(t, log, "r1\n")
		cycle(t, c)
		appendLines(t, log, "r2\n")
		if _, err := c.ReadOnce(); err != nil {
			t.Fatal(err)
		}
		c.Close()
		r.copyNow(t).put(t)
		if err := os.RemoveAll(r.logDir); err != nil {
			t.Fatal(err)
		}
		if dir {
			if err := os.Mkdir(r.logDir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		how := r.how()
		if _, err := Restored(r.cfg, how, quiet); err == nil || !strings.Contains(err.Error(), "-logs-lost") {
			t.Fatalf("журнала нет (каталог %v): %v", dir, err)
		}
		how.LogsLost = true
		s, err := Restored(r.cfg, how, quiet)
		if err != nil || s.Issued != 2 {
			t.Fatalf("без журнала: %+v, %v", s, err)
		}
		if err := os.MkdirAll(r.logDir, 0o700); err != nil {
			t.Fatal(err)
		}
		c = r.started(t, s.Epoch)
		appendLines(t, log, "n1\n")
		cycle(t, c)
		if got := r.numbered(t); got != "r1 r2 - n1" {
			t.Fatalf("у хранилища: %s", got)
		}
	}
}

// Источник, которому Restored отказал, стоит, и Run не выходит: остальные источники
// процесса работают.
func TestRestoredRefusalStandsStill(t *testing.T) {
	saved := restoredPause
	restoredPause = 10 * time.Millisecond
	t.Cleanup(func() { restoredPause = saved })
	r, log, copied := lostRig(t, 0)
	copied.put(t)
	if err := os.Remove(log); err != nil {
		t.Fatal(err)
	}
	if _, err := Restored(r.cfg, r.how(), quiet); err == nil {
		t.Fatal("журнала нет, а отказа не было")
	}
	appendLines(t, log, "n1\n")
	var out strings.Builder
	c, err := New(r.cfg, slog.New(slog.NewTextHandler(&out, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, stop := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer stop()
	if err := c.Run(ctx); err != nil || ctx.Err() == nil {
		t.Fatalf("источник не стоит, а вышел: %v", err)
	}
	if got := r.numbered(t); got != "r1 r2" || !strings.Contains(out.String(), "the source stands still") || !strings.Contains(out.String(), "-logs-lost") {
		t.Fatalf("у хранилища: %s, журнал:\n%s", got, out.String())
	}
}

// Время копии позже часов этой машины: спешит одно или другое, и что здесь написано
// после копии, не узнать.
func TestRestoredFromTheFuture(t *testing.T) {
	r, _, copied := lostRig(t, 0)
	copied.put(t)
	if _, err := Restored(r.cfg, Restore{Copied: time.Now().Add(time.Hour)}, quiet); err == nil || !strings.Contains(err.Error(), "the clock of this machine") {
		t.Fatalf("%v", err)
	}
	if r.rest(t) != nil {
		t.Fatal("отказ, а restored.json записан")
	}
}
