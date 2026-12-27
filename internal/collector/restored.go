package collector

// СЕРВЕР, ПОДНЯТЫЙ ИЗ КОПИИ (DECISIONS, п. 149).
//
// spool_dir из копии старше поломки: сборщик, которого больше нет, выдал после
// неё ещё номера, и хранилище их приняло. Идти дальше с номера копии нельзя: эти
// номера заняты (ErrStoreAhead). Начать spool_dir заново — послать весь журнал
// второй раз под новыми номерами. Restored — третий путь: раз, на остановленном
// сборщике, лучше всего до того, как новый сервер напишет в журнал хоть строку.
//
//   - У поднятых файлов другие номера (inode), и каждый выглядел бы новым, ещё не
//     читанным. Место чтения переносится на файл, который лежит здесь под тем же
//     именем и начинается так же (relocate).
//   - Строки, которые в копии есть, а буфер их не видел, читаются сейчас: журнал
//     кончается там же, где у прежнего сборщика, порядок тот же, и номера выходят
//     те же, какие дал им он. Прочитанные позже, вместе с новыми, они разошлись бы.
//   - Строка, написанная здесь уже после копии (вернули снимок машины, и программа
//     успела поработать), номера прежнего сборщика не получает никогда: под ним у
//     хранилища другая строка, и эта пропала бы молча, будто уже отправлена. Узнаётся
//     она по времени: буфер или журнал меняли позже копии. Номер ей — после пропуска
//     (resume, shift). Которые из таких строк были и в копии, не различить, и они могут
//     уйти второй раз: повтор лучше молчаливой потери.
//   - У установки новая эпоха: прежний сервер, если его включат снова, хранилище
//     больше не примет. Принимает её оператор хранилища (sources bind). Поднято из
//     той же копии и хранилище — эпоха прежняя.
//   - restored.json говорит первому запуску (Bootstrap) спросить у хранилища, докуда
//     дошёл прежний сборщик, и идти дальше оттуда (resume). Файл остаётся: та же
//     команда второй раз ничего не делает.
//
// Номер между прежним сборщиком и новым пропускается всегда: сколько строк
// прежний сервер написал и не успел отправить, не знает никто, и сказать об этом
// должна сама нумерация. У базы это видно по её слоту, и пропуск — дело входа
// (internal/pginput).

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"
)

// restoredState — restored.json: сервер поднят из копии, снятой в Copied.
type restoredState struct {
	Copied time.Time `json:"copied"`
	// Epoch — эпоха, под которой он идёт дальше: та же команда второй раз новой не
	// заводит, и принятое оператором хранилища остаётся в силе.
	Epoch string `json:"epoch,omitempty"`
	// Same — до этого номера буфер тот же, что у прежнего сборщика; Issued —
	// последний выданный. Строки между ними написаны здесь уже после копии.
	Same   uint64 `json:"same,omitempty"`
	Issued uint64 `json:"issued,omitempty"`
	// Next — с этого номера сборщик пошёл дальше, сверившись с хранилищем; 0 — ещё
	// не сверялся.
	Next uint64 `json:"next,omitempty"`
	// Shifts — новые номера строк, написанных после копии; и от прежних подъёмов.
	Shifts []shift `json:"shifts,omitempty"`
	// Refused — почему Restored отказал. Пока причина не снята, источник стоит:
	// файлы журнала, которые ещё не вернули, он забыл бы, а возвращённые отправил бы
	// второй раз с начала.
	Refused string `json:"refused,omitempty"`
}

// shift — записи буфера с номерами (After, UpTo] уходят под номерами на By больше.
type shift struct {
	After uint64 `json:"after"`
	UpTo  uint64 `json:"up_to"`
	By    uint64 `json:"by"`
}

// waits — поднят из копии и с хранилищем ещё не сверялся.
func (r *restoredState) waits() bool { return r != nil && r.Epoch != "" && r.Next == 0 }

func (c *Collector) restoredPath() string { return filepath.Join(c.cfg.SpoolDir, "restored.json") }

func (c *Collector) saveRestored(st restoredState) error {
	err := c.persist("restored", func() error { return writeJSON(c.restoredPath(), st) })
	if err == nil {
		c.rest = &st
	}
	return err
}

// record разбирает запись буфера; номер — тот, под которым она уходит (shift).
func (c *Collector) record(data []byte) (spoolRecord, error) {
	r, err := parseRecord(data)
	if err == nil && c.rest != nil {
		for _, s := range c.rest.Shifts {
			if r.seq > s.After && r.seq <= s.UpTo {
				r.seq += s.By
			}
		}
	}
	return r, err
}

// Restore — как поднят сервер.
type Restore struct {
	Copied    time.Time // когда копия снята, до секунды; снималась долго — когда кончили
	WithStore bool      // из той же копии поднято и хранилище: эпоха прежняя
	LogsLost  bool      // журнала, который сборщик читал, нет и не будет
}

// RestoredSource — источник после Restored.
type RestoredSource struct {
	Source string
	Epoch  string
	Issued uint64 // последний номер, выданный прежним сборщиком, какой знает копия
	Read   int    // строк, которых буфер в копии не видел
	New    int    // строк, которые получат новые номера: написаны уже после копии
	Done   bool   // с хранилищем сверено раньше: эта команда ничего не изменила
}

// restorer — вход, который умеет продолжить с каталога, поднятого из копии.
type restorer interface {
	Restored(copied time.Time) error
}

// Restored готовит spool_dir, поднятый из копии, к первому запуску.
func Restored(cfg *Config, how Restore, log *slog.Logger) (s RestoredSource, err error) {
	copied := how.Copied.UTC().Truncate(time.Second)
	if now := time.Now(); copied.After(now) {
		return s, fmt.Errorf("collector: the copy cannot be of %s: the clock of this machine says %s", copied.Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	// До открытия буфера: оно отрезает оборванный хвост, и время файла меняется.
	wrote, err := spoolTouched((&Collector{cfg: cfg}).spoolDir(), copied)
	if err != nil {
		return s, err
	}
	c, err := open(cfg, log)
	if err != nil {
		return s, err
	}
	defer func() { err = errors.Join(err, c.Close()) }()
	var was restoredState
	if c.rest != nil {
		was = *c.rest
	}
	// Та же команда второй раз. Номер меньше Next — на место этого spool_dir ещё раз
	// положили прежний, и restored.json в нём — уже не о нём.
	again := was.Epoch != "" && was.Copied.Equal(copied) && c.nextSeq >= was.Next
	s.Source = c.source
	if again && was.Next != 0 && was.Refused == "" {
		s.Epoch, s.Issued, s.Done = was.Epoch, was.Same, true
		return s, nil
	}
	issued := func() uint64 { return c.nextSeq - min(c.nextSeq, 1) }
	st := restoredState{Copied: copied, Epoch: c.epoch, Same: issued(), Shifts: was.Shifts}
	switch in := c.input.(type) {
	case nil:
		if c.nextSeq == 0 {
			break // первого запуска ещё не было — переносить нечего
		}
		if err := c.relocate(how.LogsLost); err != nil {
			was.Refused = err.Error()
			return s, errors.Join(err, c.saveRestored(was))
		}
		if again {
			break
		}
		if s.Read, err = c.readCopy(); err != nil {
			return s, err
		}
		late, err := c.logsTouched(copied)
		if err != nil {
			return s, err
		}
		if !late {
			st.Same = issued() // прочитано только то, что было в копии
		}
	case restorer:
		if err := in.Restored(copied); err != nil {
			return s, err
		}
	default:
		return s, fmt.Errorf("collector: %s: this kind of source cannot go on from a copy: empty its spool_dir and start it anew", c.source)
	}
	st.Issued = issued()
	switch {
	case again:
		st = was
		st.Refused = ""
	case was.waits() && !copied.Before(was.Copied):
		// Копия снята с сервера, который сам поднят из копии и с хранилищем ещё не
		// сверился: всё, что новее той, первой, — под номерами прежнего сборщика.
		st.Same = min(st.Same, was.Same)
	case wrote:
		st.Same = min(st.Same, c.acked)
	}
	if !again && !how.WithStore {
		if st.Epoch, err = newEpoch(); err != nil {
			return s, err
		}
	}
	if err := c.saveRestored(st); err != nil {
		return s, err
	}
	if err := writeJSON(c.epochPath(), epochFile{st.Epoch}); err != nil {
		return s, err
	}
	s.Epoch, s.Issued = st.Epoch, st.Same
	return s, c.unsent(func(_ uint64, r spoolRecord) {
		if r.kind == kindLine && r.seq > st.Same {
			s.New++
		}
	})
}

// later — время mtime (unix-нс) позже копии, снятой в copied: её время — до
// секунды, и запись той же секунды ещё до неё.
func later(mtime int64, copied time.Time) bool {
	return mtime >= copied.Add(time.Second).UnixNano()
}

// spoolTouched — буфер меняли позже копии.
func spoolTouched(dir string, copied time.Time) (bool, error) {
	es, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	for _, e := range es {
		fi, err := e.Info()
		if err != nil {
			return false, err
		}
		if later(fi.ModTime().UnixNano(), copied) {
			return true, nil
		}
	}
	return false, nil
}

// logsTouched — файл журнала меняли позже копии.
func (c *Collector) logsTouched(copied time.Time) (bool, error) {
	seen, err := c.logs()
	for _, f := range seen {
		if later(f.mtime, copied) {
			return true, err
		}
	}
	return false, err
}

// logs — list, но каталога журнала может и не быть: он бывает вне копии.
func (c *Collector) logs() ([]globFile, error) {
	seen, err := c.list()
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return seen, err
}

// unsent зовёт visit для каждой записи буфера после отправленных.
func (c *Collector) unsent(visit func(p uint64, r spoolRecord)) error {
	for p := c.sentPos + 1; p < c.spool.Next(); p++ {
		data, err := c.spool.Read(p)
		if err != nil {
			return err
		}
		r, err := c.record(data)
		if err != nil {
			return fmt.Errorf("collector spool position %d: %w", p, err)
		}
		visit(p, r)
	}
	return nil
}

// relocate переносит места чтения с файлов прежнего сервера на файлы, поднятые
// из копии: по тому же пути, а у переименованного между проходом сборщика и
// копией — по содержимому. Прежние уходят из реестра записями 'D', новые
// ложатся записями 'P'; сначала все 'D': номер нового файла бывает номером
// другого прежнего. Ни одного из читанных файлов здесь нет — отказ, если только не
// сказано, что их и не будет (lost).
func (c *Collector) relocate(lost bool) error {
	seen, err := c.logs()
	if err != nil {
		return err
	}
	old := c.byAge()
	found := map[uint64]globFile{} // прежний номер → файл здесь
	taken := map[uint64]bool{}
	for _, samePath := range []bool{true, false} {
		for _, t := range old {
			if _, ok := found[t.ino]; ok || !samePath && t.off == 0 {
				continue // непрочитанный и без реестра читается с начала
			}
			for _, f := range seen {
				if taken[f.ino] || (f.path == t.path) != samePath {
					continue
				}
				same, err := holds(t, f)
				if err != nil {
					return fmt.Errorf("collector: %s: %w", f.path, err)
				}
				if same {
					found[t.ino], taken[f.ino] = f, true
					break
				}
			}
		}
	}
	matched, missing := 0, ""
	for _, t := range old {
		if _, ok := found[t.ino]; ok {
			matched++
		} else if t.off > 0 {
			missing = t.path
			c.log.Warn("a log file this collector was reading is not in the copy", "file", t.path, "read_to", t.off)
		}
	}
	if missing != "" && matched == 0 && !lost {
		return fmt.Errorf("collector: %s: none of the log files this collector was reading is here, or they are not the ones it read: put them back, then run this again; if they are lost for good, run it with -logs-lost", missing)
	}

	var gone, here []spoolRecord
	files := make(map[uint64]*tracked, len(old))
	for _, t := range old {
		f, ok := found[t.ino]
		birth := int64(0)
		if ok {
			birth = birthAt(f.path, f.ino)
			if f.ino == t.ino && birth == t.birth {
				files[t.ino] = t // уже перенесён
				continue
			}
		}
		gone = append(gone, spoolRecord{kind: kindDone, seq: c.nextSeq - 1, pos: filePos{t.ino, t.off}})
		if !ok {
			continue
		}
		n := *t
		n.ino, n.path, n.mtime, n.birth, n.size = f.ino, f.path, f.mtime, birth, -1
		files[n.ino] = &n
		here = append(here, spoolRecord{kind: kindPos, seq: c.nextSeq - 1, pos: filePos{n.ino, n.off},
			body: []byte(n.head + "\n" + n.path + "\n" + strconv.FormatInt(n.birth, 10))})
	}
	if len(gone) == 0 {
		return nil
	}
	// Файлы, начатые при первом запуске не с начала (start-files.json): по ним
	// шлюз знает, что повёрнутый файл не отправлен целиком (progress).
	var start, kept []fileState
	if _, err := readJSON(c.startPath(), &start); err != nil {
		return err
	}
	for _, s := range start {
		if f, ok := found[s.Inode]; ok && s.Head == c.files[s.Inode].head {
			s.Inode, s.Path = f.ino, f.path
			kept = append(kept, s)
		}
	}
	if start != nil {
		if err := c.persist("start", func() error { return writeJSON(c.startPath(), append([]fileState{}, kept...)) }); err != nil {
			return err
		}
	}
	if err := c.appendSpool(append(gone, here...)); err != nil {
		return err
	}
	c.files = files
	return c.savePositions()
}

// holds — файл f на этом диске — тот, что в реестре записан как t: не короче
// прочитанного, начинается так же, и перед местом чтения в нём то же самое.
// Файл, который не открыть, — ошибка, а не «другой»: принятый за новый, он
// ушёл бы в хранилище второй раз целиком.
func holds(t *tracked, f globFile) (bool, error) {
	if f.size < t.off {
		return false, nil
	}
	fd, err := openInode(f.path, f.ino)
	if err != nil || fd == nil {
		return false, err
	}
	defer fd.Close()
	if t.off > 0 && t.head != "" && !headMatches(fd, t.head) {
		return false, nil
	}
	probe := *t
	probe.f = fd
	return probe.sameBefore(), nil
}

// readCopy читает то, что в копии есть, а буфер ещё не видел.
func (c *Collector) readCopy() (total int, err error) {
	for {
		n, err := c.ReadOnce()
		total += n
		switch {
		case err != nil && !errors.Is(err, os.ErrNotExist): // каталога журнала нет — читать нечего
			return total, err
		case n == 0:
			return total, c.savePositions()
		}
	}
}

// errWait — сервер поднят из копии, и дальше без чужого слова нельзя: хранилище не
// ответило или ещё не приняло новую установку, или Restored отказал. Выходить
// незачем: вышедший остановил бы и другие источники, а systemd бросил бы его
// поднимать (boot ждёт).
type errWait struct {
	what string
	err  error
}

func (e errWait) Error() string {
	return "the server was restored from a copy, and this " + e.what + ": " + e.err.Error()
}
func (e errWait) Unwrap() error { return e.err }

const (
	waitsForStore = "collector goes on when the store says what the lost server had sent"
	standsStill   = "source stands still until escollect -restored goes through, run with the collector stopped"
)

// restoredPause — самая долгая пауза между вопросами хранилищу, пока оно не
// приняло поднятый сервер. Переменная — для тестов.
var restoredPause = time.Minute

// resume — первый запуск после подъёма из копии: last — последний номер, который
// хранилище держит от этого источника. Что из копии оно уже приняло от прежнего
// сборщика, второй раз не шлётся; строки, написанные здесь после копии, идут за
// пропуском, что бы хранилище под их прежними номерами ни держало.
func (c *Collector) resume(last uint64) error {
	st := *c.rest
	base := max(st.Same, last)
	if c.input == nil {
		base++ // пропуск
	}
	st.Next = base + st.Issued - st.Same + 1
	if st.Issued > st.Same {
		st.Shifts = append(slices.Clone(st.Shifts), shift{st.Same, st.Issued, base - st.Same})
	} else if st.Next > c.nextSeq {
		rec := spoolRecord{kind: kindPos, seq: base}
		if c.input != nil {
			rec.pos.Offset = int64(c.cursor)
		}
		if err := c.appendSpool([]spoolRecord{rec}); err != nil {
			return err
		}
	}
	// С этой записи нумерация новая. Раньше неё подтверждённый номер на диск не
	// ложится: он закрыл бы собой и строки, которым номера ещё не сдвинуты.
	if err := c.saveRestored(st); err != nil {
		return err
	}
	c.nextSeq = st.Next
	if last < c.acked {
		c.log.Error("store remembers fewer records than it acknowledged; its signed promises in the spool prove the loss",
			"store_last_seq", last, "acked", c.acked)
	}
	c.acked, c.pending = max(c.acked, last), 0
	if err := c.unsent(func(p uint64, r spoolRecord) {
		if r.seq <= c.acked {
			c.sentPos = p
		} else if r.kind == kindLine {
			c.pending++
		}
	}); err != nil {
		return err
	}
	c.log.Warn("the server was restored from a copy: records written after the copy and not sent before the failure are lost, and the numbering goes on past those the store has",
		"copied", st.Copied, "copy_last_seq", st.Same, "store_last_seq", last, "next_seq", c.nextSeq, "pending", c.pending)
	return errors.Join(c.savePositions(), c.saveState())
}
