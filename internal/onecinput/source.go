// Package onecinput — вход сборщика «onec»: журнал регистрации 1С в
// текстовом формате «1CV8LOG(ver 2.0)» — словарь 1Cv8.lgf и записи *.lgp в
// каталоге 1Cv8Log (DECISIONS, п. 74).
//
// Одна запись журнала — одна запись хранилища (record.go). Записи
// транзакции вход держит у себя, пока не прочтёт её конец
// (_$Transaction$_.Commit или Rollback), и отдаёт их вместе, с исходом:
// буква статуса у записи начала правится 1С на месте и об исходе не
// говорит. Транзакция, в которой расширение «Улики» записало событие
// действия агента (action_event) с номером действия, отдаёт все свои записи
// с меткой action — тем же номером, что у квитанций шлюза.
//
// МЕСТО (cursor). Файл .lgp зовётся по началу своего периода
// (ГГГГММДДЧЧММСС.lgp); место — минуты с 2000 года по имени файла, признак
// «файл дочитан» и смещение конца последней разобранной записи:
//
//	[26 бит: минуты] [1 бит: дочитан] [37 бит: смещение]
//
// Записи файла вход всегда разбирает с начала файла, одним и тем же
// автоматом: что отдать и что держать, решает только содержимое файла до
// места. Поэтому после перезапуска он проходит файл от начала до места
// молча — так восстанавливаются открытые транзакции, а отданное второй раз
// не уходит, — и продолжает с места. Транзакции, начатые до перехода в
// новый файл, отдаются при переходе с исходом unfinished (место — с
// признаком «дочитан»): новый файл автомат начинает пустым.
//
// ОТПЕЧАТОК. Вход помнит отпечаток прочитанного (SHA-256 заголовка и
// записей без буквы статуса) — в onec.json рядом с буфером — и после
// перезапуска сверяет его: журнал переписали, пока сборщик стоял (вырезали
// записи, сократили журнал), — пропуск в нумерации и чтение файла с начала.
// Пока сборщик работает, ту же правку видно по последней прочитанной записи
// (якорь) и по размеру файла.
package onecinput

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	_ "time/tzdata" // пояс по имени и там, где своей базы поясов нет (Windows)

	"github.com/Nikolay1994Kaz/evidencestore/internal/config"
	"github.com/Nikolay1994Kaz/evidencestore/internal/evidence"
	"github.com/Nikolay1994Kaz/evidencestore/internal/input"
)

// Config — настройки входа «onec».
type Config struct {
	// Dir — каталог журнала регистрации (1Cv8Log): 1Cv8.lgf и *.lgp.
	Dir string `json:"dir"`
	// Zone — пояс, в котором 1С пишет время журнала (IANA: "Asia/Almaty").
	// Пусто — пояс машины сборщика.
	Zone string `json:"zone"`
	// FromStart — первый запуск отдаёт весь журнал, все файлы с начала;
	// иначе — только события после запуска (и транзакции, открытые в этот
	// момент, целиком).
	FromStart bool `json:"from_start"`
	// ActionEvent — событие, которым расширение «Улики» открывает действие
	// агента: комментарий — JSON с "action_id". Пусто — "Улики.Действие".
	ActionEvent string `json:"action_event"`
	// HoldFor — транзакция без своих записей дольше этого (по времени
	// журнала) уходит с исходом unfinished: сеанс 1С упал, конца не будет.
	// 0 — час.
	HoldFor config.Duration `json:"hold_for"`
	// StateDir — где лежит onec.json; пусто — каталог буфера сборщика.
	StateDir string `json:"state_dir"`

	// WriteJSON пишет файл состояния атомарно и сбрасывает на диск (сборщик
	// даёт свою, с write-through под Windows); nil — простая запись.
	WriteJSON func(path string, v any) error `json:"-"`
	// Open открывает файл журнала на чтение (сборщик даёт свою: под Windows —
	// с FILE_SHARE_DELETE, чтобы 1С могла сократить журнал, пока его
	// читают); nil — os.Open.
	Open func(path string) (*os.File, error) `json:"-"`
	// Quiet — сколько файл должен молчать, чтобы при более новом файле счесть
	// его дочитанным. 0 — 10 с.
	Quiet time.Duration `json:"-"`
	// MaxBody — предел тела записи; 0 — evidence.MaxBodyLen (тесты — меньше).
	MaxBody int `json:"-"`
}

// DefaultActionEvent — событие действия агента в расширении «Улики».
const DefaultActionEvent = "Улики.Действие"

// StateFile — файл состояния входа в StateDir.
const StateFile = "onec.json"

// stateVersion — версия onec.json: 2 — отпечаток по байтам (digest.go) и
// откуда начинать проход до места.
const stateVersion = 2

// Validate проверяет настройки.
func (c *Config) Validate() error {
	var errs []error
	if c.Dir == "" {
		errs = append(errs, errors.New(`onec: "dir" (the 1Cv8Log directory of the infobase) is required`))
	}
	if c.Zone != "" {
		if _, err := time.LoadLocation(c.Zone); err != nil {
			errs = append(errs, fmt.Errorf("onec: zone %q: %w", c.Zone, err))
		}
	}
	if c.HoldFor < 0 {
		errs = append(errs, fmt.Errorf("onec: hold_for %v must not be negative", c.HoldFor.D()))
	}
	if c.StateDir == "" {
		errs = append(errs, errors.New("onec: state_dir is not set"))
	}
	return errors.Join(errs...)
}

// Пределы того, что вход держит в памяти: больше записей открытых
// транзакций — они уходят раньше конца, с исходом open.
var (
	maxHeldRecords = 20_000
	maxHeldBytes   = 64 << 20
)

const (
	offBits   = 37
	doneBit   = uint64(1) << offBits
	codeShift = offBits + 1
	maxOff    = int64(1)<<offBits - 1
	codeBits  = 64 - codeShift
	emitBatch = 256       // записей в одном Emit
	window    = 8 << 20   // байт файла за одно чтение
	maxWindow = 256 << 20 // запись длиннее — не журнал
	// unknownWait — сколько ждать, пока в словаре появится номер события:
	// без имени события не понять, конец ли это транзакции.
	unknownWait = 10 * time.Second
	keepStates  = 16 // отпечатков в onec.json
)

var epoch = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

// fileCode — минуты с 2000 года по имени файла .lgp; ok == false — не файл
// журнала.
func fileCode(name string) (uint64, bool) {
	base, ok := strings.CutSuffix(name, ".lgp")
	if !ok || len(base) != 14 {
		return 0, false
	}
	t, err := time.Parse("20060102150405", base)
	if err != nil || !t.After(epoch) {
		return 0, false
	}
	m := uint64(t.Sub(epoch) / time.Minute)
	if m == 0 || m >= 1<<codeBits {
		return 0, false
	}
	return m, true
}

func makeCursor(code uint64, off int64, done bool) uint64 {
	c := code<<codeShift | uint64(off)
	if done {
		c |= doneBit
	}
	return c
}

func splitCursor(c uint64) (code uint64, off int64, done bool) {
	return c >> codeShift, int64(c & uint64(maxOff)), c&doneBit != 0
}

// held — запись открытой транзакции.
type held struct {
	off int64
	raw []byte
	v   value
}

// tx — открытая транзакция.
type tx struct {
	key, id string
	first   int64     // место первой записи в файле
	last    time.Time // время журнала её последней записи
	recs    []held
	size    int
	spilled bool   // записи ушли раньше конца (open): следующие — сразу
	action  string // номер действия агента из события действия
}

// file — файл .lgp, который читается.
type file struct {
	name   string
	code   uint64
	off    int64 // конец последней разобранной записи (или заголовка)
	head   bool  // заголовок разобран
	log    string
	sum    *masker  // отпечаток [0, off) (digest.go)
	anchor int64    // начало последней разобранной записи; -1 — записей нет
	asum   [32]byte // её отпечаток
	size   int64
	grown  time.Time // когда файл рос последний раз (по наблюдению)
	mtime  time.Time
}

// stateEntry — отпечаток прочитанного до места cursor и откуда автомату
// начинать проход до этого места после перезапуска.
type stateEntry struct {
	Cursor uint64 `json:"cursor"`
	Digest string `json:"digest"`
	// From — первая запись транзакций, открытых на месте, но не позже
	// последней записи до места (по ней — якорь): записи до From на
	// состояние автомата на месте не влияют. -1 — в файле до места
	// выталкивали открытое (open): автомат — с начала файла.
	From int64 `json:"from"`
}

type state struct {
	Version int          `json:"version"`
	Entries []stateEntry `json:"entries"`
}

// Source — вход «onec».
type Source struct {
	cfg  Config
	log  *slog.Logger
	loc  *time.Location
	hold time.Duration
	sink input.Sink
	dict *dict
	cur  *file
	// replay — проход файла до места после перезапуска: отданное не уходит
	// второй раз; noHash — байты прохода уже в отпечатке.
	replay, noHash bool
	// noWait — запись с номером события, которого нет в словаре, не ждёт:
	// файл дочитывается перед переходом к новому (раз 1С пишет новый, имя в
	// словаре уже не появится) или escollect -once берёт то, что есть сейчас.
	noWait bool
	// spilledFile — в текущем файле открытое выталкивали (open).
	spilledFile bool
	txs         []*tx // открытые транзакции по порядку первой записи
	byKey       map[string]*tx
	nHeld       int
	szHeld      int
	out         [][]byte // готовое к отдаче
	emitted     int      // записей отдано в этом проходе
	// unknown — номер события, которого нет в словаре, и с какого времени
	// его ждут.
	unknown      string
	unknownSince time.Time
	warned       map[string]bool
	st           state
	stateDirty   bool
	firstStart   bool   // место 0: старт ещё не отмечен
	lastCode     uint64 // последний файл, который читался: следующий — новее
	// emptyAtStart — при первом запуске файлов журнала ещё не было: первый
	// появившийся читается с начала — в нём только новое.
	emptyAtStart bool
	pending      uint64 // место из буфера, на которое ещё не встали
	now          func() time.Time
}

// New заводит вход по настройкам.
func New(cfg Config, log *slog.Logger) (*Source, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	loc := time.Local
	if cfg.Zone != "" {
		var err error
		if loc, err = time.LoadLocation(cfg.Zone); err != nil {
			return nil, err
		}
	}
	if cfg.ActionEvent == "" {
		cfg.ActionEvent = DefaultActionEvent
	}
	if cfg.Quiet == 0 {
		cfg.Quiet = 10 * time.Second
	}
	if cfg.MaxBody == 0 {
		cfg.MaxBody = evidence.MaxBodyLen
	}
	if cfg.Open == nil {
		cfg.Open = os.Open
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	hold := cfg.HoldFor.D()
	if hold == 0 {
		hold = time.Hour
	}
	return &Source{cfg: cfg, log: log, loc: loc, hold: hold, dict: newDict(cfg.Dir, cfg.Open),
		byKey: map[string]*tx{}, warned: map[string]bool{}, now: time.Now}, nil
}

// SetLogger меняет журнал входа (сборщик с несколькими источниками).
func (s *Source) SetLogger(log *slog.Logger) { s.log = log }

// Close — вход ничего не держит открытым между проходами.
func (s *Source) Close() error { return nil }

// Wait ждёт d: журнал 1С не подаёт знака, что дописан.
func (s *Source) Wait(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// Open — место из буфера сборщика: с него вход продолжает. Каталог журнала
// может быть ещё недоступен: место разбирается в первом проходе.
func (s *Source) Open(cursor uint64, sink input.Sink) error {
	s.sink = sink
	if err := s.loadState(); err != nil {
		return err
	}
	s.pending, s.firstStart = cursor, cursor == 0
	return nil
}

// resolve встаёт на место pending: файл по минутам из места; пропал —
// пропуск и следующий файл; дочитан — следующий файл; иначе — проход файла
// до места молча.
func (s *Source) resolve(files []file) error {
	code, off, done := splitCursor(s.pending)
	i := slices.IndexFunc(files, func(f file) bool { return f.code == code })
	if i < 0 {
		s.lastCode = code
		why := fmt.Sprintf("the 1C event log file the collector was reading (%s) is gone", nameOf(code))
		s.log.Error(why + "; going on with the next file")
		if err := s.sink.Gap(why); err != nil {
			return err
		}
		if next := slices.IndexFunc(files, func(f file) bool { return f.code > code }); next >= 0 {
			s.start(files[next])
		}
		return nil
	}
	if done && i+1 < len(files) {
		s.start(files[i+1])
		return nil
	}
	s.start(files[i])
	if err := s.resume(off); err != nil {
		return err
	}
	if done {
		// Дочитан, а нового файла нет (пропал): открытые транзакции этого
		// файла уже ушли при переходе — второй раз не уходят.
		s.dropAll()
	}
	return nil
}

// resume встаёт на место off текущего файла: сверяет отпечаток прочитанного
// с onec.json и восстанавливает открытые транзакции — проходом автомата
// молча. Есть запись onec.json ровно для этого места — отпечаток считается
// одним проходом по байтам, а автомат идёт только с первой записи открытых
// транзакций (stateEntry.From); нет — автомат идёт с начала файла.
func (s *Source) resume(off int64) error {
	if e := s.entryFor(s.pending); e != nil && e.From >= 0 && e.From <= off && off > 0 {
		return s.resumeFrom(off, *e)
	}
	want, at := s.digestAt(s.cur.code, off)
	s.replay = true
	defer func() { s.replay = false }()
	var got string
	check := func(f *file) {
		if at >= 0 && f.off == at && got == "" {
			got = hex.EncodeToString(f.sum.Sum())
		}
	}
	if at == 0 {
		check(s.cur)
	}
	if _, err := s.advance(off, check); err != nil {
		return err
	}
	switch {
	case s.cur.off != off:
		return s.rewritten(fmt.Sprintf("the 1C event log file %s no longer has a record ending where the collector stopped (%d; it reads up to %d)", s.cur.name, off, s.cur.off))
	case at < 0:
		s.log.Warn("no digest of the 1C event log up to the collector's position: whether it was changed while the collector was down cannot be checked", "file", s.cur.name, "offset", off)
	case got != want:
		return s.rewritten(fmt.Sprintf("the 1C event log file %s was changed before the position the collector had read up to (%d) while the collector was down", s.cur.name, at))
	}
	return nil
}

// resumeFrom — resume по записи onec.json для этого места.
func (s *Source) resumeFrom(off int64, e stateEntry) error {
	f := s.cur
	fh, err := s.cfg.Open(filepath.Join(s.cfg.Dir, f.name))
	if err != nil {
		return err // проход повторится
	}
	defer fh.Close()
	fi, err := fh.Stat()
	if err != nil {
		return err
	}
	if fi.Size() < off {
		return s.rewritten(fmt.Sprintf("the 1C event log file %s is shorter (%d bytes) than what the collector had read (%d) when it stopped: it was cut or rewritten", f.name, fi.Size(), off))
	}
	m := newMasker()
	log := ""
	start := 0
	buf := make([]byte, min(int64(window), off))
	for pos := int64(0); pos < off; {
		n := min(int64(len(buf)), off-pos)
		if _, err := fh.ReadAt(buf[:n], pos); err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if pos == 0 {
			var ok bool
			if log, start, ok, err = parseHeader(buf[:n]); err != nil || !ok {
				return s.rewritten(fmt.Sprintf("the 1C event log file %s no longer begins with the header the collector read", f.name))
			}
		}
		m.Write(buf[:n])
		pos += n
	}
	if hex.EncodeToString(m.Sum()) != e.Digest {
		return s.rewritten(fmt.Sprintf("the 1C event log file %s was changed before the position the collector had read up to (%d) while the collector was down", f.name, off))
	}
	f.sum, f.log, f.head = m, log, true
	f.off = max(e.From, int64(start))
	s.replay, s.noHash = true, true
	defer func() { s.replay, s.noHash = false, false }()
	if _, err := s.advance(off, nil); err != nil {
		return err
	}
	if s.cur == f && f.off != off {
		return s.rewritten(fmt.Sprintf("the 1C event log file %s no longer has a record ending where the collector stopped (%d; it reads up to %d)", f.name, off, f.off))
	}
	return nil
}

// rewritten — прочитанное в текущем файле уже не то: пропуск в нумерации и
// чтение файла с начала. Отданное раньше придёт ещё раз — под новыми
// номерами, после пропуска: правка видна, а не тиха.
func (s *Source) rewritten(why string) error {
	s.log.Error(why + "; reading the file again from its start")
	if err := s.sink.Gap(why); err != nil {
		return err
	}
	f := *s.cur
	s.dropAll()
	s.start(f)
	return nil
}

// start делает f текущим файлом: с начала, автомат пустой.
func (s *Source) start(f file) {
	f.off, f.head, f.anchor, f.sum = 0, false, -1, newMasker()
	f.grown = s.now()
	s.cur, s.lastCode, s.spilledFile = &f, f.code, false
}

func nameOf(code uint64) string {
	return epoch.Add(time.Duration(code)*time.Minute).Format("20060102150405") + ".lgp"
}

// list — файлы журнала по порядку периодов.
func (s *Source) list() ([]file, error) {
	ents, err := os.ReadDir(s.cfg.Dir)
	if err != nil {
		return nil, err
	}
	var out []file
	for _, e := range ents {
		code, ok := fileCode(e.Name())
		if !ok || !e.Type().IsRegular() {
			continue
		}
		var mtime time.Time
		if fi, err := e.Info(); err == nil {
			mtime = fi.ModTime()
		}
		out = append(out, file{name: e.Name(), code: code, mtime: mtime})
	}
	slices.SortFunc(out, func(a, b file) int { return strings.Compare(a.name, b.name) })
	return out, nil
}

// Read — один проход: всё новое в журнале — в буфер.
func (s *Source) Read() (int, error) { return s.read(false) }

// ReadAll — для escollect -once: всё, что есть в журнале сейчас; файлы
// дочитываются без ожидания тишины. Открытые транзакции остаются у входа:
// следующий запуск пройдёт файл до места и отдаст их, когда они кончатся.
func (s *Source) ReadAll(ctx context.Context) (int, error) {
	if _, err := os.Stat(s.cfg.Dir); err != nil {
		return 0, fmt.Errorf("onec: the 1C event log directory: %w", err)
	}
	return s.read(true)
}

func (s *Source) read(all bool) (int, error) {
	s.emitted = 0
	s.noWait = all
	defer func() { s.noWait = false }()
	if err := s.dict.refresh(); err != nil && !errors.Is(err, fs.ErrNotExist) {
		s.warn("dict", "the dictionary of the 1C event log cannot be read", "file", s.dict.path, "err", err)
	}
	if s.pending != 0 {
		files, err := s.list()
		if err != nil {
			s.warn("dir", "the 1C event log directory cannot be read", "dir", s.cfg.Dir, "err", err)
			return 0, nil
		}
		if err := s.resolve(files); err != nil {
			return 0, err
		}
		s.pending = 0
	}
	for {
		if s.cur == nil {
			files, err := s.list()
			if err != nil {
				s.warn("dir", "the 1C event log directory cannot be read", "dir", s.cfg.Dir, "err", err)
				return s.emitted, nil
			}
			i := slices.IndexFunc(files, func(f file) bool { return f.code > s.lastCode })
			if i < 0 {
				if s.firstStart {
					s.emptyAtStart = true
				}
				return s.emitted, s.saveState()
			}
			f := files[i]
			if s.firstStart && !s.cfg.FromStart && !s.emptyAtStart {
				f = files[len(files)-1]
			}
			s.start(f)
			if s.firstStart {
				if err := s.markStart(!s.cfg.FromStart && !s.emptyAtStart); err != nil {
					return s.emitted, err
				}
			}
		}
		progress, err := s.advance(-1, nil)
		if err != nil {
			return s.emitted, err
		}
		if err := s.flush(s.cursor(false)); err != nil {
			return s.emitted, err
		}
		next, err := s.finished(all)
		if err != nil {
			return s.emitted, err
		}
		if next == nil {
			if !progress {
				break
			}
			continue
		}
		if err := s.switchTo(*next); err != nil {
			return s.emitted, err
		}
	}
	return s.emitted, s.saveState()
}

// markStart — первый запуск: запись «старт» с местом, откуда вход читает.
// Без from_start вход проходит новейший файл до конца молча (открытые
// транзакции он отдаст целиком, когда они кончатся) и встаёт в его конец.
func (s *Source) markStart(skip bool) error {
	s.firstStart = false
	note := "the collector reads this 1C event log from its first file"
	if skip {
		s.replay = true
		_, err := s.advance(-1, nil)
		s.replay = false
		if err != nil {
			return err
		}
		note = "the collector starts reading this 1C event log here: earlier events of the log were not collected"
	}
	b, err := marshal(Event{Type: TypeStart, Log: s.cur.log, File: s.cur.name, Offset: s.cur.off, Note: note})
	if err != nil {
		return err
	}
	s.out = append(s.out, b)
	return s.flush(s.cursor(false))
}

// cursor — место после разобранного в текущем файле.
func (s *Source) cursor(done bool) uint64 { return makeCursor(s.cur.code, s.cur.off, done) }

// finished — текущий файл дочитан и есть новее: следующий файл; nil —
// читать дальше этот. all — не ждать тишины (escollect -once).
func (s *Source) finished(all bool) (*file, error) {
	files, err := s.list()
	if err != nil {
		return nil, nil
	}
	i := slices.IndexFunc(files, func(f file) bool { return f.code > s.cur.code })
	if i < 0 {
		if !slices.ContainsFunc(files, func(f file) bool { return f.code == s.cur.code }) && s.cur.off > 0 {
			// Текущий файл пропал, а нового нет: журнал сократили или стёрли.
			why := fmt.Sprintf("the 1C event log file %s is gone", s.cur.name)
			s.log.Error(why + "; waiting for a new file")
			s.dropAll()
			s.cur = nil
			return nil, s.sink.Gap(why)
		}
		return nil, nil
	}
	if !slices.ContainsFunc(files, func(f file) bool { return f.code == s.cur.code }) {
		// Старый файл периода стёрли (сокращение журнала): что в нём было
		// после последнего прохода, не узнать.
		s.log.Warn("the 1C event log file the collector was reading is gone; going on with the next one", "file", s.cur.name, "next", files[i].name)
		return &files[i], nil
	}
	if !all {
		quiet := s.now().Sub(s.cur.grown) >= s.cfg.Quiet || s.now().Sub(s.cur.mtime) >= s.cfg.Quiet
		if !quiet {
			return nil, nil
		}
	}
	return &files[i], nil
}

// switchTo — переход к следующему файлу: открытые транзакции уходят с
// исходом unfinished, место — с признаком «дочитан».
func (s *Source) switchTo(next file) error {
	// Последний проход: целые записи, дописанные до перехода, — не потеря.
	// Словаря запись здесь не ждёт: иначе она и всё после неё ушли бы
	// пропуском «не целая запись».
	wait := s.noWait
	s.noWait = true
	_, err := s.advance(-1, nil)
	s.noWait = wait
	if err != nil {
		return err
	}
	if fi, err := os.Stat(filepath.Join(s.cfg.Dir, s.cur.name)); err == nil && fi.Size() > s.cur.off {
		why := fmt.Sprintf("the 1C event log file %s ends with %d bytes that are not a whole record", s.cur.name, fi.Size()-s.cur.off)
		s.log.Error(why + "; going on with the next file")
		if err := s.flush(s.cursor(false)); err != nil {
			return err
		}
		if err := s.sink.Gap(why); err != nil {
			return err
		}
	}
	for _, x := range s.txs {
		s.release(x, OutcomeUnfinished)
	}
	s.dropAll()
	if err := s.flush(s.cursor(true)); err != nil {
		return err
	}
	s.log.Info("1C event log file done", "file", s.cur.name, "next", next.name)
	s.start(next)
	return nil
}

func (s *Source) dropAll() {
	s.txs, s.byKey, s.nHeld, s.szHeld = nil, map[string]*tx{}, 0, 0
}

// advance разбирает текущий файл с места до конца (или до stop, когда stop
// >= 0). at зовётся после каждой разобранной записи (сверка отпечатка).
// progress — разобрана хоть одна запись.
func (s *Source) advance(stop int64, at func(*file)) (progress bool, err error) {
	f := s.cur
	path := filepath.Join(s.cfg.Dir, f.name)
	fh, err := s.cfg.Open(path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			s.warn("open", "a 1C event log file cannot be opened", "file", path, "err", err)
		}
		return false, nil
	}
	defer fh.Close()
	fi, err := fh.Stat()
	if err != nil {
		return false, err
	}
	if fi.Size() != f.size {
		f.size, f.grown = fi.Size(), s.now()
	}
	f.mtime = fi.ModTime()
	if !s.replay {
		if ok, why := s.intact(fh, fi.Size()); !ok {
			if err := s.rewritten(why); err != nil {
				return false, err
			}
			f = s.cur
		}
	}
	limit := fi.Size()
	win := int64(window)
	for f.off < limit && (stop < 0 || f.off < stop) {
		n := min(limit-f.off, win)
		buf := make([]byte, n)
		if _, err := fh.ReadAt(buf, f.off); err != nil && !errors.Is(err, io.EOF) {
			return progress, err
		}
		used, err := s.records(buf, stop, at)
		if err != nil {
			return progress, err
		}
		if used > 0 {
			progress = true
			continue
		}
		if s.unknown != "" {
			break // ждать словаря
		}
		if f.off+n >= limit {
			break // запись ещё пишется
		}
		if win >= maxWindow {
			return progress, fmt.Errorf("onec: %s at %d: a record longer than %d bytes: not the 1C event log", path, f.off, maxWindow)
		}
		win *= 2
	}
	return progress, nil
}

// intact — прочитанное в текущем файле на месте: файл не короче места, и
// последняя разобранная запись та же (кроме буквы статуса).
func (s *Source) intact(fh *os.File, size int64) (bool, string) {
	f := s.cur
	if size < f.off {
		return false, fmt.Sprintf("the 1C event log file %s is shorter (%d bytes) than what the collector has read (%d): it was cut or rewritten", f.name, size, f.off)
	}
	if f.anchor < 0 {
		return true, ""
	}
	buf := make([]byte, f.off-f.anchor)
	if _, err := fh.ReadAt(buf, f.anchor); err != nil {
		return false, fmt.Sprintf("the last record read from the 1C event log file %s cannot be read again: %v", f.name, err)
	}
	if sha256.Sum256(normalize(buf)) != f.asum {
		return false, fmt.Sprintf("the 1C event log file %s no longer holds the record the collector read last (at %d): it was rewritten", f.name, f.anchor)
	}
	return true, ""
}

// records разбирает записи буфера buf (он начинается с места файла) и
// отдаёт их автомату. used — сколько байт буфера разобрано.
func (s *Source) records(buf []byte, stop int64, at func(*file)) (used int, err error) {
	f := s.cur
	i := 0
	// Якорь — последняя разобранная запись: место — с каждой записью (его
	// берёт from), отпечаток — один раз, когда разбор буфера кончился (и на
	// ошибке тоже).
	last, lastEnd := -1, -1
	defer func() {
		if last >= 0 && s.cur == f {
			f.asum = sha256.Sum256(normalize(buf[last:lastEnd]))
		}
	}()
	if !f.head {
		log, start, ok, err := parseHeader(buf)
		if err != nil {
			return 0, fmt.Errorf("onec: %s: %w", f.name, err)
		}
		if !ok {
			return 0, nil
		}
		f.log, f.head = log, true
		if !s.noHash {
			f.sum.Write(buf[:start])
		}
		f.off += int64(start)
		i = start
		if at != nil {
			at(f)
		}
		if f.log != s.dict.log && s.dict.log != "" {
			// Журнал завели заново: словарь — тоже с начала.
			s.dict.reset()
			s.dict.refresh()
		}
		if f.log != s.dict.log && s.dict.log != "" {
			s.warn("log:"+f.log, "the 1C event log file belongs to another log than the dictionary: names may be wrong", "file", f.name, "file_log", f.log, "dictionary_log", s.dict.log)
		}
	}
	base := f.off - int64(i)
	for {
		j, err := nextValue(buf, i)
		if err == nil && j >= len(buf) {
			break
		}
		var v value
		var next int
		ok := false
		if err == nil {
			v, next, ok, err = parseValue(buf, j)
		}
		if err == nil && !ok {
			break
		}
		if stop >= 0 && base+int64(j) >= stop {
			break
		}
		if err != nil {
			// Не формат журнала: байты до начала следующей записи уходят
			// записью «не разобрано» — ничего не пропадает молча.
			k := resync(buf, j)
			if k < 0 {
				s.warn("format:"+f.name, "the 1C event log file has bytes that are not a record; waiting for the next record", "file", f.name, "offset", base+int64(j), "err", err)
				break
			}
			v, next = value{s: "unparsed"}, k
			for next > j && (buf[next-1] == '\n' || buf[next-1] == '\r' || buf[next-1] == ',') {
				next--
			}
		}
		raw := buf[j:next]
		if v.isList {
			if wait, err := s.knownEvent(v); err != nil {
				return i, err
			} else if wait {
				break
			}
		}
		off := base + int64(j)
		if err := s.take(off, raw, v); err != nil {
			return i, err
		}
		if !s.noHash {
			f.sum.Write(buf[i:next])
		}
		last, lastEnd = j, next
		f.anchor, f.off = off, base+int64(next)
		i = next
		if at != nil {
			at(f)
		}
		if f.off > maxOff {
			return i, fmt.Errorf("onec: %s is larger than %d bytes: the onec input does not read files that large", f.name, maxOff)
		}
		if len(s.out) >= emitBatch {
			if err := s.flush(s.cursor(false)); err != nil {
				return i, err
			}
		}
	}
	return i, nil
}

// knownEvent — имя события записи есть в словаре; нет — словарь
// дочитывается, а пока имени нет, запись ждёт (wait), но не дольше
// unknownWait: без имени не понять, кончает ли она транзакцию.
func (s *Source) knownEvent(v value) (wait bool, err error) {
	n := v.field(fEvent).str()
	if _, ok := s.dict.lookup(kindEvent, n); ok || n == "" {
		s.unknown = ""
		return false, nil
	}
	if err := s.dict.refresh(); err != nil && !errors.Is(err, fs.ErrNotExist) {
		s.warn("dict", "the dictionary of the 1C event log cannot be read", "file", s.dict.path, "err", err)
	}
	if _, ok := s.dict.lookup(kindEvent, n); ok {
		s.unknown = ""
		return false, nil
	}
	if s.replay {
		return false, nil
	}
	if !s.noWait {
		if s.unknown != n {
			s.unknown, s.unknownSince = n, s.now()
		}
		if s.now().Sub(s.unknownSince) < unknownWait {
			return true, nil
		}
	}
	s.log.Warn("an event of the 1C event log is not in its dictionary; going on without its name", "event", n, "file", s.cur.name)
	s.unknown = ""
	return false, nil
}

// take — автомат: запись вне транзакции — сразу к отдаче; запись
// транзакции — держится до её конца.
func (s *Source) take(off int64, raw []byte, v value) error {
	t, _ := localTime(v.field(fTime).str(), s.loc)
	s.expire(t)
	h := held{off: off, raw: raw, v: v}
	if !v.isList || !isTx(v.field(fTx)) {
		return s.ready(h, nil, s.actionOf(v))
	}
	key := txID(v.field(fTx)) + "/" + v.field(fConnection).str()
	event := s.eventName(v)
	end := ""
	switch event {
	case eventCommit:
		end = OutcomeCommitted
	case eventRollback:
		end = OutcomeRolledBack
	}
	x := s.byKey[key]
	if x == nil {
		if end != "" {
			// Конец транзакции, начало которой вход не видел (до старта или в
			// прошлом файле).
			return s.ready(h, &Tx{ID: txID(v.field(fTx)), Outcome: end}, s.actionOf(v))
		}
		x = &tx{key: key, id: txID(v.field(fTx)), first: off}
		s.byKey[key] = x
		s.txs = append(s.txs, x)
	}
	if a := s.actionOf(v); a != "" && x.action == "" {
		x.action = a
	}
	if !t.IsZero() {
		x.last = t
	}
	if end != "" {
		s.release(x, end)
		if err := s.ready(h, &Tx{ID: x.id, Outcome: end}, x.action); err != nil {
			return err
		}
		s.drop(x)
		return nil
	}
	if x.spilled {
		return s.ready(h, &Tx{ID: x.id, Outcome: OutcomeOpen}, x.action)
	}
	h.raw = append([]byte(nil), raw...) // буфер чтения переиспользуется
	x.recs = append(x.recs, h)
	x.size += len(raw)
	s.nHeld++
	s.szHeld += len(raw)
	if s.nHeld > maxHeldRecords || s.szHeld > maxHeldBytes {
		// Держать дальше нельзя: всё открытое уходит сейчас, с исходом open;
		// записи конца придут со своим исходом.
		for _, o := range s.txs {
			s.release(o, OutcomeOpen)
			o.spilled = true
		}
		s.spilledFile = true
	}
	return nil
}

// expire — транзакции, у которых не было записей дольше hold по времени
// журнала, уходят с исходом unfinished.
func (s *Source) expire(t time.Time) {
	if t.IsZero() || len(s.txs) == 0 {
		return
	}
	var keep []*tx
	for _, x := range s.txs {
		if !x.last.IsZero() && t.Sub(x.last) > s.hold {
			s.release(x, OutcomeUnfinished)
			delete(s.byKey, x.key)
			continue
		}
		keep = append(keep, x)
	}
	s.txs = keep
}

// release — записи транзакции x уходят к отдаче с исходом outcome.
func (s *Source) release(x *tx, outcome string) {
	for _, h := range x.recs {
		s.ready(h, &Tx{ID: x.id, Outcome: outcome}, x.action)
	}
	s.nHeld -= len(x.recs)
	s.szHeld -= x.size
	x.recs, x.size = nil, 0
}

func (s *Source) drop(x *tx) {
	delete(s.byKey, x.key)
	s.txs = slices.DeleteFunc(s.txs, func(o *tx) bool { return o == x })
}

// eventName — имя события записи; нет в словаре — «#номер».
func (s *Source) eventName(v value) string {
	n := v.field(fEvent).str()
	if e, ok := s.dict.lookup(kindEvent, n); ok {
		return e.name
	}
	return "#" + n
}

// actionOf — номер действия агента, если запись — событие действия
// (action_event) с JSON-комментарием {"action_id": …}.
func (s *Source) actionOf(v value) string {
	if !v.isList || s.eventName(v) != s.cfg.ActionEvent {
		return ""
	}
	var c struct {
		ActionID string `json:"action_id"`
	}
	if json.Unmarshal([]byte(v.field(fComment).str()), &c) != nil || len(c.ActionID) > 128 {
		return ""
	}
	return c.ActionID
}

// ready — запись к отдаче. При проходе до места после перезапуска она уже
// отдана: не уходит.
func (s *Source) ready(h held, t *Tx, action string) error {
	if s.replay {
		return nil
	}
	e := s.event(h, t, action)
	b, err := marshal(e)
	if err != nil {
		return err
	}
	if len(b) <= s.cfg.MaxBody {
		s.out = append(s.out, b)
		return nil
	}
	parts, err := split(b, e.File, e.Offset, action, s.cfg.MaxBody)
	if err != nil {
		return err
	}
	s.out = append(s.out, parts...)
	return nil
}

// event — запись хранилища о записи журнала.
func (s *Source) event(h held, t *Tx, action string) Event {
	e := Event{Type: TypeEvent, Log: s.cur.log, File: s.cur.name, Offset: h.off, Transaction: t, Action: action, Raw: string(h.raw)}
	v := h.v
	if !v.isList {
		e.Type = TypeUnparsed
		return e
	}
	ts := v.field(fTime).str()
	if lt, ok := localTime(ts, s.loc); ok {
		e.Time, e.LocalTime = lt.UTC().Format(time.RFC3339), lt.Format("2006-01-02T15:04:05")
	}
	e.Event = s.eventName(v)
	e.Level = level(v.field(fLevel).str())
	if u, ok := s.name(kindUser, v.field(fUser).str()); ok {
		e.User, e.UserID = u.name, u.id
	}
	e.Computer = s.plain(kindComputer, v.field(fComputer).str())
	e.Application = s.plain(kindApp, v.field(fApp).str())
	e.Connection = v.field(fConnection).str()
	e.Session = v.field(fSession).str()
	e.Server = s.plain(kindServer, v.field(fServer).str())
	e.Comment = v.field(fComment).str()
	if m, ok := s.name(kindMeta, v.field(fMeta).str()); ok {
		e.Metadata, e.MetadataID = m.name, m.id
	}
	e.Data = decodeData(v.field(fData), s.loc)
	e.DataPresentation = v.field(fPresent).str()
	return e
}

// name — имя номера n из словаря («0» — пусто); нет — словарь дочитывается
// один раз, не помогло — «#n».
func (s *Source) name(kind, n string) (named, bool) {
	if n == "" || n == "0" {
		return named{}, false
	}
	if e, ok := s.dict.lookup(kind, n); ok {
		return e, true
	}
	if s.dict.refresh() == nil {
		if e, ok := s.dict.lookup(kind, n); ok {
			return e, true
		}
	}
	return named{name: "#" + n}, true
}

func (s *Source) plain(kind, n string) string {
	e, _ := s.name(kind, n)
	return e.name
}

// flush отдаёт готовое в буфер сборщика одной пачкой с местом cursor:
// пачка ложится на диск одним fsync.
func (s *Source) flush(cursor uint64) error {
	if len(s.out) == 0 {
		return nil
	}
	s.remember(cursor, hex.EncodeToString(s.cur.sum.Sum()), s.from())
	if _, err := s.sink.Emit(s.out, cursor); err != nil {
		return err
	}
	s.emitted += len(s.out)
	s.out = nil
	return nil
}

// remember — отпечаток прочитанного до места cursor (в onec.json при
// сохранении).
func (s *Source) remember(cursor uint64, digest string, from int64) {
	e := stateEntry{Cursor: cursor, Digest: digest, From: from}
	if n := len(s.st.Entries); n > 0 && s.st.Entries[n-1].Cursor == cursor {
		s.st.Entries[n-1] = e
	} else {
		s.st.Entries = append(s.st.Entries, e)
	}
	if len(s.st.Entries) > keepStates {
		s.st.Entries = s.st.Entries[len(s.st.Entries)-keepStates:]
	}
	s.stateDirty = true
}

// digestAt — отпечаток до самого дальнего места в файле code, не дальше
// off; at == -1 — такого нет.
func (s *Source) digestAt(code uint64, off int64) (digest string, at int64) {
	at = -1
	for _, e := range s.st.Entries {
		c, o, done := splitCursor(e.Cursor)
		if c == code && !done && o <= off && o > at {
			digest, at = e.Digest, o
		}
	}
	return digest, at
}

// from — откуда автомату начинать проход до текущего места (stateEntry.From):
// с первой записи открытых транзакций, но не позже последней разобранной —
// проход восстанавливает и якорь.
func (s *Source) from() int64 {
	if s.spilledFile {
		return -1
	}
	from := s.cur.off
	if s.cur.anchor >= 0 {
		from = s.cur.anchor
	}
	for _, x := range s.txs {
		from = min(from, x.first)
	}
	return from
}

// entryFor — запись onec.json ровно для места cursor; nil — нет.
func (s *Source) entryFor(cursor uint64) *stateEntry {
	for i := range s.st.Entries {
		if s.st.Entries[i].Cursor == cursor {
			return &s.st.Entries[i]
		}
	}
	return nil
}

func (s *Source) statePath() string { return filepath.Join(s.cfg.StateDir, StateFile) }

func (s *Source) loadState() error {
	data, err := os.ReadFile(s.statePath())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, &s.st); err != nil {
		return fmt.Errorf("onec: %s: %w", s.statePath(), err)
	}
	if s.st.Version != stateVersion {
		s.st = state{}
	}
	return nil
}

func (s *Source) saveState() error {
	if !s.stateDirty {
		return nil
	}
	s.st.Version = stateVersion
	write := s.cfg.WriteJSON
	if write == nil {
		write = func(path string, v any) error {
			data, err := json.Marshal(v)
			if err != nil {
				return err
			}
			tmp := path + ".tmp"
			if err := os.WriteFile(tmp, data, 0o600); err != nil {
				return err
			}
			return os.Rename(tmp, path)
		}
	}
	if err := write(s.statePath(), s.st); err != nil {
		return fmt.Errorf("onec: %s: %w", s.statePath(), err)
	}
	s.stateDirty = false
	return nil
}

// warn — предупреждение один раз на причину key, пока она не уйдёт.
func (s *Source) warn(key, msg string, args ...any) {
	if s.warned[key] {
		return
	}
	s.warned[key] = true
	s.log.Warn(msg, args...)
}
