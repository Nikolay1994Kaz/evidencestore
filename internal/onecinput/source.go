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
	"encoding/base64"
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
	"unicode/utf8"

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
	// AgentUser — пользователь 1С, под которым работает esmcp (имя или
	// UUID): метку action дают только его события действия из HTTP-сервиса.
	// Пусто — меток нет (событие действия любого — claimed_action).
	AgentUser string `json:"agent_user"`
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

// agentApplication — приложение журнала, от которого идут вызовы HTTP-сервиса
// расширения: метку действия дают только события из него.
const agentApplication = "HTTPServiceConnection"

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
	// window — байт файла за одно чтение; maxWindow — значение длиннее не
	// разбирается: 1c-skipped (у 1С записей такой длины не бывает).
	window    = 8 << 20
	maxWindow = 64 << 20
)

const (
	offBits   = 37
	doneBit   = uint64(1) << offBits
	codeShift = offBits + 1
	maxOff    = int64(1)<<offBits - 1
	codeBits  = 64 - codeShift
	emitBatch = 256 // записей в одном Emit
	// tornWait — сколько недописанная запись, за которой в файле уже есть
	// следующая, ждёт, прежде чем счесть её оборванной (1С или ОС упали
	// посреди записи, а 1С пишет дальше).
	tornWait = 10 * time.Second
	// unknownWait — сколько ждать, пока в словаре появится номер события:
	// без имени события не понять, конец ли это транзакции.
	unknownWait = 10 * time.Second
	keepStates  = 16 // отпечатков в onec.json
	// logEventPrefix — события 1С о самом журнале: смена его настроек
	// (EventLogSettingsUpdate), сокращение (EventLogReduce).
	logEventPrefix = "_$InfoBase$_.EventLog"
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
	// unnamed — события записи не было в словаре, и автомат взял её без
	// имени (не конец транзакции).
	unnamed bool
}

// tx — открытая транзакция.
type tx struct {
	key, id string
	first   int64     // место первой записи в файле
	last    time.Time // время журнала её последней записи
	recs    []held
	size    int
	spilled bool  // записи ушли раньше конца (open): следующие — сразу
	label   label // номер действия агента (или чужое притязание на него)
}

// label — метка записей транзакции: action — номер действия агента из его
// события действия; claimed — номер из события действия, записанного не
// агентом (не его пользователь, не HTTP-сервис): метки он не даёт, но виден.
type label struct{ action, claimed string }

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
	reread bool // при переходе прочитанное не сошлось, файл прочитан заново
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
	// Unnamed — «файл/номер события» → до какого места записи транзакции с
	// этим событием автомат брал без имени (его не было в словаре): проход до
	// места после перезапуска берёт их так же.
	Unnamed map[string]int64 `json:"unnamed,omitempty"`
	// Labels — транзакция → номер действия агента: транзакцию автомат
	// отпустил раньше конца (переход к новому файлу, срок hold_for), и её
	// следующие записи для него — новая транзакция; метка — отсюда.
	Labels map[string]string `json:"labels,omitempty"`
	// Begin — где вход начнёт (Source.Begin): источник ещё не начинал.
	Begin *beginning `json:"begin,omitempty"`
}

// beginning — место, занятое до того, как хранилище ответило.
type beginning struct {
	Dir    string `json:"dir"`              // чей это журнал: каталог в настройках сменили — место не в счёт
	File   string `json:"file,omitempty"`   // новейший файл; пусто — файлов ещё не было
	Off    int64  `json:"off,omitempty"`    // конец последней целой записи в нём; -1 — файл пропал, новое — после него
	Digest string `json:"digest,omitempty"` // отпечаток файла до этого места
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
	// once — проход escollect -once: берётся то, что есть сейчас, без
	// ожидания; final — последний проход файла перед переходом к новому: 1С
	// пишет уже новый, ждать в старом нечего.
	once, final bool
	// tornAt — место (файл и смещение) недописанной записи, за которой уже
	// начинается следующая, и с какого времени она такая (оборванная запись
	// ждёт tornWait: вдруг её ещё дописывают).
	tornFile  uint64
	tornAt    int64
	tornSince time.Time
	// spilledFile — в текущем файле открытое выталкивали (open).
	spilledFile bool
	txs         []*tx // открытые транзакции по порядку первой записи
	byKey       map[string]*tx
	oldest      time.Time // нижняя граница last открытых (expire)
	nHeld       int
	szHeld      int
	out         [][]byte // готовое к отдаче
	emitted     int      // записей отдано в этом проходе
	// waitUntil — до какого времени запись с номером события, которого нет
	// в словаре, ждёт его; срок один на всё, что было в файле waitFile, когда
	// ожидание началось (waitSize): записи, лежавшие там вместе, ждут вместе,
	// а правка номера на месте срока не продлевает.
	waitFile  uint64
	waitSize  int64
	waitUntil time.Time
	// mustSave — в onec.json новое, без чего проход до места после
	// перезапуска разобрал бы иначе (решение «без имени», метка, унесённая
	// транзакцией): сохранить до Emit.
	mustSave   bool
	warned     map[string]bool
	st         state
	stateDirty bool
	firstStart bool   // место 0: старт ещё не отмечен
	lastCode   uint64 // последний файл, который читался: следующий — новее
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
	if cfg.AgentUser == "" {
		log.Warn(`onec: "agent_user" is not set: no record gets the action label; action events go with "claimed_action"`)
	}
	if cfg.Zone == "" {
		log.Warn("onec: \"zone\" is not set: the log's local time is read in the collector's own zone", "zone", time.Local.String())
	}
	hold := cfg.HoldFor.D()
	if hold == 0 {
		hold = time.Hour
	}
	s := &Source{cfg: cfg, log: log, loc: loc, hold: hold, dict: newDict(cfg.Dir, cfg.Open),
		byKey: map[string]*tx{}, warned: map[string]bool{}, now: time.Now}
	s.dict.skipped = func(off int64, n int) {
		s.warn(fmt.Sprintf("dict-skip:%d", off), "the dictionary of the 1C event log has bytes that are not an entry (garbage, or an entry cut off by a crash); skipped",
			"file", s.dict.path, "offset", off, "bytes", n)
	}
	return s, nil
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
	if _, err := os.Stat(filepath.Join(s.cfg.Dir, SQLiteFile)); err == nil {
		s.log.Warn("onec: the directory has "+SQLiteFile+", the 1C event log in the SQLite format, which this input does not read: it reads the text format only ("+DictFile+" and *.lgp); events 1C writes there do not reach the store",
			"dir", s.cfg.Dir)
	}
	return nil
}

var _ input.Beginner = (*Source)(nil)

// Begin — input.Beginner: без from_start отсчёт идёт от этого мига, а не от ответа
// хранилища (P-1132). Файл проходится до конца последней целой записи: та, которую
// 1С пишет сейчас, — уже новая.
func (s *Source) Begin(context.Context) error {
	if !s.firstStart || s.cfg.FromStart || s.st.Begin != nil && s.st.Begin.Dir == s.cfg.Dir {
		return nil
	}
	files, err := s.list()
	if err != nil {
		return err
	}
	b := &beginning{Dir: s.cfg.Dir}
	if n := len(files); n > 0 {
		if err := s.pass(files[n-1], -1, nil); err != nil {
			return err
		}
		b.File, b.Off, b.Digest = s.cur.name, s.cur.off, hex.EncodeToString(s.cur.sum.Sum())
		s.leave()
	}
	s.st, s.stateDirty = state{Begin: b}, true // от прохода остаётся одно место
	return s.saveState()
}

// GiveUp — input.Beginner: место в файле ничего не стоит, и следующий запуск начнёт с
// него же.
func (s *Source) GiveUp(context.Context) error { return nil }

// pass проходит файл f с начала молча: до stop, а stop < 0 — до конца последней
// целой записи. Не вышло — вход остаётся там, где был.
func (s *Source) pass(f file, stop int64, at func(*file)) error {
	fh, err := s.cfg.Open(filepath.Join(s.cfg.Dir, f.name))
	if err != nil {
		return err // advance о таком файле только предупреждает
	}
	fh.Close()
	s.start(f)
	s.replay = true
	_, err = s.advance(stop, at)
	s.replay = false
	if err != nil {
		s.leave()
	}
	return err
}

// leave — вход снова ни в каком файле.
func (s *Source) leave() {
	s.dropAll()
	s.cur, s.lastCode = nil, 0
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

// digestFile — отпечаток [0, off) файла name по его байтам сейчас.
func (s *Source) digestFile(name string, off int64) (string, error) {
	fh, err := s.cfg.Open(filepath.Join(s.cfg.Dir, name))
	if err != nil {
		return "", err
	}
	defer fh.Close()
	m := newMasker()
	buf := make([]byte, min(int64(window), off))
	for pos := int64(0); pos < off; {
		n := min(int64(len(buf)), off-pos)
		if _, err := fh.ReadAt(buf[:n], pos); err != nil {
			return "", err
		}
		m.Write(buf[:n])
		pos += n
	}
	return hex.EncodeToString(m.Sum()), nil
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
	for key := range s.st.Unnamed {
		if !strings.HasPrefix(key, f.name+"/") {
			delete(s.st.Unnamed, key)
			s.stateDirty = true
		}
	}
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
	s.once = all
	defer func() { s.once = false }()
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
			var from *beginning
			if s.firstStart && !s.cfg.FromStart {
				if from, err = s.goBack(files); err != nil {
					return s.emitted, err
				}
			}
			i := slices.IndexFunc(files, func(f file) bool { return f.code > s.lastCode })
			if i < 0 {
				if s.firstStart {
					s.emptyAtStart = true
				}
				return s.emitted, s.saveState()
			}
			if s.firstStart {
				err = s.markStart(files[i:], from)
			} else {
				s.start(files[i])
			}
			if err != nil {
				return s.emitted, err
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

// goBack возвращает первый запуск на место from, занятое до ответа хранилища
// (Begin): его файл — следующий в списке files. Файлов тогда не было — всё, что в
// списке, новое. Файл с тех пор пропал — пропуск, и новое — всё, что после него.
func (s *Source) goBack(files []file) (from *beginning, err error) {
	b := s.st.Begin
	if b == nil || b.Dir != s.cfg.Dir {
		return nil, nil
	}
	code, was := fileCode(b.File)
	if was && b.Off >= 0 {
		if slices.ContainsFunc(files, func(f file) bool { return f.code == code }) {
			s.lastCode = code - 1
			return b, nil
		}
		why := fmt.Sprintf("the 1C event log file %s, where the collector was to begin, is gone: the collector was waiting for the store", b.File)
		s.log.Error(why + "; going on with the next file")
		if err := s.sink.Gap(why); err != nil {
			return nil, err
		}
		// Сказано один раз: следующего файла может ещё не быть.
		s.st.Begin, s.stateDirty = &beginning{Dir: b.Dir, File: b.File, Off: -1}, true
	}
	s.lastCode, s.emptyAtStart = code, true
	return nil, nil
}

// markStart — первый запуск: вход встаёт в файл и отдаёт запись «старт» с местом,
// откуда читает. С from_start, и когда файлов при запуске не было, — с начала
// первого из files. Иначе прежнее проходится молча — до места from, а его нет — до
// конца новейшего файла; открытые транзакции вход отдаст целиком, когда они
// кончатся.
func (s *Source) markStart(files []file, from *beginning) error {
	note := "the collector reads this 1C event log from its first file"
	switch {
	case s.cfg.FromStart || s.emptyAtStart:
		s.start(files[0])
	case from == nil:
		if err := s.pass(files[len(files)-1], -1, nil); err != nil {
			return err
		}
		note = "the collector starts reading this 1C event log here: earlier events of the log were not collected"
	default:
		digest := ""
		check := func(f *file) {
			if f.off == from.Off {
				digest = hex.EncodeToString(f.sum.Sum())
			}
		}
		if err := s.pass(files[0], from.Off, check); err != nil {
			return err
		}
		note = "the collector starts reading this 1C event log here: earlier events of the log were not collected"
		if from.Off > 0 && digest != from.Digest {
			if err := s.rewritten(fmt.Sprintf("the 1C event log file %s was changed before the place where the collector was to begin (%d), while the collector waited for the store", from.File, from.Off)); err != nil {
				return err
			}
			note = "the collector reads this file of the 1C event log from its start: the file was changed while the collector waited for the store"
		}
	}
	s.firstStart = false
	if s.st.Begin != nil {
		s.st.Begin, s.stateDirty = nil, true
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
		// Файл, который читался, стёрли (сокращение журнала), а 1С пишет
		// уже новый: что она дописала в него после последнего прохода, не
		// узнать — пропуск.
		why := fmt.Sprintf("the 1C event log file %s is gone: what was written to it after the collector's last pass (at %d) is not known", s.cur.name, s.cur.off)
		s.log.Error(why+"; going on with the next file", "next", files[i].name)
		if err := s.sink.Gap(why); err != nil {
			return nil, err
		}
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
	s.final = true
	_, err := s.advance(-1, nil)
	s.final = false
	if err != nil {
		return err
	}
	// Прочитанное — на месте целиком: отпечаток [0, off) по байтам файла
	// сейчас. Пока сборщик работает, правку той же длины до места видно
	// только так (якорь — последняя запись, размер — обрезка).
	if s.cur.off > 0 {
		if d, err := s.digestFile(s.cur.name, s.cur.off); err == nil && d != hex.EncodeToString(s.cur.sum.Sum()) {
			if err := s.flush(s.cursor(false)); err != nil {
				return err
			}
			why := fmt.Sprintf("the 1C event log file %s was changed before the position the collector had read up to (%d) while the collector ran", s.cur.name, s.cur.off)
			if !s.cur.reread {
				s.cur.reread = true
				return s.rewritten(why)
			}
			// Прочитан заново — и опять не то: файл меняют всё время. Третий
			// раз не читать (иначе — по кругу, и каждый раз весь файл в
			// буфер): пропуск, и дальше.
			s.log.Error(why + "; going on with the next file")
			if err := s.sink.Gap(why); err != nil {
				return err
			}
		}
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
	// Метки прошлых файлов — свои транзакции там кончились или не
	// продолжились; открытые сейчас уносят свою в новый файл.
	if len(s.st.Labels) > 0 {
		s.st.Labels, s.stateDirty = nil, true
	}
	for _, x := range s.txs {
		s.release(x, OutcomeUnfinished)
		s.carry(x)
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
	s.txs, s.byKey, s.nHeld, s.szHeld, s.oldest = nil, map[string]*tx{}, 0, 0, time.Time{}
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
		// whole — буфер до конца файла (или до места прохода после
		// перезапуска): недописанное в нём значение длиннее не станет.
		whole := f.off+n >= limit || (stop >= 0 && f.off+n >= stop)
		used, wait, err := s.records(buf, whole, stop, at)
		if err != nil {
			return progress, err
		}
		if used > 0 {
			progress = true
			continue
		}
		if wait || whole {
			break // ждать словаря, дописывания или обрыва
		}
		if win >= int64(maxWindow) {
			// Значение длиннее maxWindow: не разбирается, а пропускается
			// потоком (1c-skipped с длиной и SHA-256).
			done, err := s.skipLong(fh, limit, stop, at)
			if err != nil {
				return progress, err
			}
			if !done {
				break
			}
			progress = true
			continue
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
func (s *Source) records(buf []byte, whole bool, stop int64, at func(*file)) (used int, wait bool, err error) {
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
			return 0, false, fmt.Errorf("onec: %s: %w", f.name, err)
		}
		if !ok {
			return 0, false, nil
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
		if stop >= 0 && base+int64(j) >= stop {
			break
		}
		if err == nil && !ok {
			// Значение не кончилось. Дальше в файле уже начинается запись —
			// эта оборвана (1С или ОС упали посреди неё, а 1С пишет дальше):
			// до следующей — «не разобрано». Нет — она ещё пишется. Начало
			// записи вне строк недописанного значения — только после обрыва:
			// внутри записи вне строк такого не бывает. Внутри строки оно
			// может быть и текстом комментария записи, которую ещё пишут, —
			// тогда обрыв признаётся, когда запись так и стоит tornWait.
			if !whole {
				break
			}
			k := resync(buf, j+1)
			if k < 0 {
				break
			}
			if quoted(buf, j, k) && !s.torn(base+int64(j)) {
				wait = true
				break
			}
			s.log.Error("a record of the 1C event log file was cut off in the middle and the log goes on after it; it goes as unparsed",
				"file", f.name, "offset", base+int64(j))
			err = errTorn
		}
		if err != nil {
			// Не формат журнала: байты до начала следующей записи уходят
			// записью «не разобрано» — ничего не пропадает молча.
			k := resync(buf, j)
			if k < 0 {
				s.warn("format:"+f.name, "the 1C event log file has bytes that are not a record; waiting for the next record", "file", f.name, "offset", base+int64(j), "err", err)
				break
			}
			// До разделителя следующей записи («,» и перевод строки); байты
			// оборванной записи — все, и её последняя запятая тоже.
			v, next = value{s: "unparsed"}, k
			for next > j && (buf[next-1] == '\n' || buf[next-1] == '\r') {
				next--
			}
			if next > j && buf[next-1] == ',' {
				next--
			}
			if next == j {
				next = k // лишняя запятая: она и есть «не разобрано»
			}
		}
		raw := buf[j:next]
		off := base + int64(j)
		unnamed := false
		if v.isList {
			var w bool
			if w, unnamed = s.knownEvent(v, off, base+int64(next)); w {
				wait = true
				break
			}
		}
		if err := s.take(off, raw, v, unnamed); err != nil {
			return i, false, err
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
			return i, false, fmt.Errorf("onec: %s is larger than %d bytes: the onec input does not read files that large", f.name, maxOff)
		}
		if len(s.out) >= emitBatch {
			if err := s.flush(s.cursor(false)); err != nil {
				return i, false, err
			}
		}
	}
	return i, wait, nil
}

// skipLong — значение с места длиннее maxWindow (у 1С таких не бывает:
// запись раздута или файл испорчен) не разбирается, а пропускается потоком:
// его конец ищется по кавычкам и скобкам (текст, похожий на начало записи,
// внутри строки — не начало), байты идут в отпечаток, а в хранилище — запись
// 1c-skipped с местом, длиной и SHA-256. Кончилось не значение, а файл: за
// ним уже начинается запись — значение оборвано (как в records), нет — оно
// ещё пишется (done == false).
func (s *Source) skipLong(fh *os.File, limit, stop int64, at func(*file)) (done bool, err error) {
	f := s.cur
	// Начало значения — после разделителей (их тоже может быть сколько
	// угодно).
	start, first, found := f.off, byte(0), false
	head := make([]byte, 4096)
	for !found {
		n := min(int64(len(head)), limit-start)
		if n <= 0 {
			return false, nil
		}
		if _, err := fh.ReadAt(head[:n], start); err != nil && !errors.Is(err, io.EOF) {
			return false, err
		}
		k := 0
		for k < int(n) && (head[k] == ' ' || head[k] == '\t' || head[k] == '\r' || head[k] == '\n' || head[k] == ',') {
			k++
		}
		start += int64(k)
		if k < int(n) {
			first, found = head[k], true
		}
	}
	if stop >= 0 && start >= stop {
		return false, nil
	}
	end := int64(-1)
	if first == '{' {
		if end, err = valueEnd(fh, start, limit); err != nil {
			return false, err
		}
	}
	if end < 0 {
		next, err := nextRecordAt(fh, start+1, limit)
		if err != nil || next < 0 {
			return false, err
		}
		if first == '{' && !s.torn(start) {
			return false, nil
		}
		end = next
	}
	h := sha256.New()
	buf := make([]byte, window)
	for pos := f.off; pos < end; {
		n := min(int64(len(buf)), end-pos)
		if _, err := fh.ReadAt(buf[:n], pos); err != nil && !errors.Is(err, io.EOF) {
			return false, err
		}
		if !s.noHash {
			f.sum.Write(buf[:n])
		}
		h.Write(buf[min(max(start-pos, 0), n):n]) // SHA-256 — с начала значения
		pos += n
	}
	if !s.replay {
		s.log.Error("a value of the 1C event log longer than the onec input parses is skipped; its length and SHA-256 go to the store",
			"file", f.name, "offset", start, "length", end-start, "limit", maxWindow)
		b, err := marshal(Event{Type: TypeSkipped, Log: f.log, File: f.name, Offset: start, Length: end - start,
			SHA256: hex.EncodeToString(h.Sum(nil)),
			Note:   fmt.Sprintf("a value longer than %d bytes (a 1C log record is never that long): not parsed and not stored", maxWindow)})
		if err != nil {
			return false, err
		}
		s.out = append(s.out, b)
	}
	f.off, f.anchor = end, -1
	if at != nil {
		at(f)
	}
	if f.off > maxOff {
		return false, fmt.Errorf("onec: %s is larger than %d bytes: the onec input does not read files that large", f.name, maxOff)
	}
	return true, nil
}

// valueEnd — конец значения «{…}» с места from: по скобкам вне строк в
// кавычках (кавычка в строке удвоена); -1 — до limit не кончилось.
func valueEnd(fh *os.File, from, limit int64) (int64, error) {
	buf := make([]byte, window)
	depth, inStr, quote := 0, false, false
	for pos := from; pos < limit; {
		n := min(int64(len(buf)), limit-pos)
		if _, err := fh.ReadAt(buf[:n], pos); err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		for i, c := range buf[:n] {
			if inStr {
				if !quote {
					quote = c == '"'
					continue
				}
				quote = false
				if c == '"' {
					continue // удвоенная
				}
				inStr = false // строка кончилась на прошлой кавычке
			}
			switch c {
			case '"':
				inStr = true
			case '{':
				depth++
			case '}':
				if depth--; depth == 0 {
					return pos + int64(i) + 1, nil
				}
			}
		}
		pos += n
	}
	return -1, nil
}

// nextRecordAt — первое начало записи (перевод строки, «{», 14 цифр
// времени, запятая) после from; -1 — до limit нет.
func nextRecordAt(fh *os.File, from, limit int64) (int64, error) {
	const over = 17 // начало записи на стыке кусков найдётся в следующем
	buf := make([]byte, window+over)
	for pos := from; pos < limit; {
		n := min(int64(len(buf)), limit-pos)
		if _, err := fh.ReadAt(buf[:n], pos); err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		if k := resync(buf[:n], 0); k >= 0 {
			return pos + int64(k), nil
		}
		if pos+n >= limit {
			break
		}
		pos += n - over
	}
	return -1, nil
}

// errTorn — недописанная запись, за которой уже начинается следующая.
var errTorn = errors.New("a record cut off in the middle")

// torn — недописанная запись на месте pos, за которой в файле уже начинается
// следующая, оборвана: 1С её не допишет. Так считается при проходе до места
// (решение уже принято), в последнем проходе файла, когда файл не менялся
// tornWait, или когда вход стоит на ней tornWait.
func (s *Source) torn(pos int64) bool {
	if s.replay || s.final {
		return true
	}
	now := s.now()
	if !s.cur.mtime.IsZero() && now.Sub(s.cur.mtime) >= tornWait {
		return true
	}
	if s.tornFile != s.cur.code || s.tornAt != pos {
		s.tornFile, s.tornAt, s.tornSince = s.cur.code, pos, now
		return false
	}
	return now.Sub(s.tornSince) >= tornWait
}

// knownEvent — есть ли в словаре имя события записи (с места off, кончается
// в end). Нет — словарь дочитывается; так и нет — запись ждёт (wait): без
// имени не понять, кончает ли она транзакцию. Ждёт не дольше unknownWait,
// и срок — общий для всего, что было в файле, когда ожидание началось.
// Потом — или в последнем проходе файла — она берётся без имени (unnamed:
// не конец транзакции), а для записи транзакции это решение ложится в
// onec.json: проход до места после перезапуска берёт её так же, даже если
// имя уже есть, — иначе он закончил бы транзакцию, записи которой ещё не
// ушли, и они пропали бы молча. escollect -once запись транзакции без имени
// не берёт: следующий запуск.
func (s *Source) knownEvent(v value, off, end int64) (wait, unnamed bool) {
	n := v.field(fEvent).str()
	tx := isTx(v.field(fTx))
	if tx && s.unnamedAt(n, off) {
		return false, true
	}
	if _, ok := s.dict.lookup(kindEvent, n); ok || n == "" {
		return false, false
	}
	if err := s.dict.refresh(); err != nil && !errors.Is(err, fs.ErrNotExist) {
		s.warn("dict", "the dictionary of the 1C event log cannot be read", "file", s.dict.path, "err", err)
	}
	if _, ok := s.dict.lookup(kindEvent, n); ok {
		return false, false
	}
	switch {
	case s.replay:
		return false, true
	case s.final:
	case s.once:
		// escollect -once не ждёт: встаёт перед записью транзакции (её
		// возьмёт следующий запуск) — пока файл свежий. Файл не менялся
		// unknownWait — словарю было когда догнать: запись без имени, иначе
		// каждый запуск вставал бы перед ней навсегда.
		if tx && s.now().Sub(s.cur.mtime) < unknownWait {
			s.warn("once-unnamed:"+n, "a record of a transaction has an event not in the dictionary of the 1C event log; escollect -once stops before it", "event", n, "file", s.cur.name, "offset", off)
			return true, false
		}
	default:
		now := s.now()
		if s.waitFile != s.cur.code || end > s.waitSize {
			s.waitFile, s.waitSize, s.waitUntil = s.cur.code, s.cur.size, now.Add(unknownWait)
		}
		if now.Before(s.waitUntil) {
			return true, false
		}
	}
	s.log.Warn("an event of the 1C event log is not in its dictionary; the record goes without its name", "event", n, "file", s.cur.name, "offset", off)
	if tx {
		s.markUnnamed(n, off)
	}
	return false, true
}

// unnamedAt — запись транзакции с событием n на месте off автомат уже брал
// без имени (onec.json).
func (s *Source) unnamedAt(n string, off int64) bool {
	until, ok := s.st.Unnamed[unnamedKey(s.cur.code, n)]
	return ok && off <= until
}

func (s *Source) markUnnamed(n string, off int64) {
	key := unnamedKey(s.cur.code, n)
	if until, ok := s.st.Unnamed[key]; ok && until >= off {
		return
	}
	if s.st.Unnamed == nil {
		s.st.Unnamed = map[string]int64{}
	}
	s.st.Unnamed[key] = off
	s.mustSave, s.stateDirty = true, true
}

func unnamedKey(code uint64, n string) string { return nameOf(code) + "/" + n }

// take — автомат: запись вне транзакции — сразу к отдаче; запись
// транзакции — держится до её конца.
func (s *Source) take(off int64, raw []byte, v value, unnamed bool) error {
	t, _ := localTime(v.field(fTime).str(), s.loc)
	s.expire(t)
	h := held{off: off, raw: raw, v: v, unnamed: unnamed}
	if !v.isList || !isTx(v.field(fTx)) {
		return s.ready(h, nil, s.labelOf(v))
	}
	key := txID(v.field(fTx)) + "/" + v.field(fConnection).str()
	event, l := "#"+v.field(fEvent).str(), label{}
	if !unnamed {
		event, l = s.eventName(v), s.labelOf(v)
	}
	end := ""
	switch event {
	case eventCommit:
		end = OutcomeCommitted
	case eventRollback:
		end = OutcomeRolledBack
	}
	x := s.byKey[key]
	if x == nil {
		if a := s.carried(key, end != ""); a != "" && l.action == "" {
			l.action = a
		}
		if end != "" {
			// Конец транзакции, начало которой вход не видел (до старта или в
			// прошлом файле).
			return s.ready(h, &Tx{ID: txID(v.field(fTx)), Outcome: end}, l)
		}
		x = &tx{key: key, id: txID(v.field(fTx)), first: off}
		s.byKey[key] = x
		s.txs = append(s.txs, x)
	}
	if l.action != "" && x.label.action == "" {
		x.label.action = l.action
	} else if l.claimed != "" && x.label.claimed == "" {
		x.label.claimed = l.claimed
	}
	if !t.IsZero() {
		x.last = t
		if s.oldest.IsZero() || t.Before(s.oldest) {
			s.oldest = t
		}
	}
	if end != "" {
		s.carried(key, true)
		s.release(x, end)
		if err := s.ready(h, &Tx{ID: x.id, Outcome: end}, x.label); err != nil {
			return err
		}
		s.drop(x)
		return nil
	}
	if x.spilled {
		return s.ready(h, &Tx{ID: x.id, Outcome: OutcomeOpen}, x.label)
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
//
// Список проходится, только когда срок мог выйти: oldest — нижняя граница
// last открытых транзакций (после прохода — точная). Иначе проход на
// каждой записи — квадрат по числу открытых.
func (s *Source) expire(t time.Time) {
	if t.IsZero() || len(s.txs) == 0 || s.oldest.IsZero() || t.Sub(s.oldest) <= s.hold {
		return
	}
	var keep []*tx
	oldest := time.Time{}
	for _, x := range s.txs {
		if !x.last.IsZero() && s.since(x.last, t) > s.hold {
			s.release(x, OutcomeUnfinished)
			s.carry(x)
			delete(s.byKey, x.key)
			continue
		}
		keep = append(keep, x)
		if !x.last.IsZero() && (oldest.IsZero() || x.last.Before(oldest)) {
			oldest = x.last
		}
	}
	s.txs, s.oldest = keep, oldest
}

// since — сколько прошло от a до b по времени журнала. 1С пишет местное
// время без пояса: когда часы переводят назад, час повторяется, и у
// записей повторного часа время по поясу — позднее из двух возможных (на
// час вперёд). Здесь из прошедшего вычитается такой перевод: транзакция,
// которая идёт через него, не выходит за hold_for (по честному времени
// между её записями — секунды). Перевод вперёд — без поправки: время по
// поясу там непрерывно.
func (s *Source) since(a, b time.Time) time.Duration {
	_, oa := a.In(s.loc).Zone()
	_, ob := b.In(s.loc).Zone()
	return b.Sub(a) + min(0, time.Duration(ob-oa)*time.Second)
}

// carry — транзакцию x автомат отпустил раньше конца (переход к новому
// файлу, срок hold_for): её следующие записи будут для него новой
// транзакцией, и метка действия агента должна дойти до них — она в
// onec.json (state.Labels) до конца транзакции.
func (s *Source) carry(x *tx) {
	if x.label.action == "" {
		return
	}
	if s.st.Labels == nil {
		s.st.Labels = map[string]string{}
	}
	if _, ok := s.st.Labels[x.key]; !ok && len(s.st.Labels) >= maxHeldRecords {
		s.warn("labels", "too many transactions of agent actions were let go before their end: the next records of this one go without the action label", "action", x.label.action)
		return
	}
	s.st.Labels[x.key] = x.label.action
	s.mustSave, s.stateDirty = true, true
}

// carried — метка, которую транзакция с ключом key унесла из прошлого
// файла (или из-за срока hold_for); end — запись конца: метке больше не
// для чего храниться.
func (s *Source) carried(key string, end bool) string {
	a, ok := s.st.Labels[key]
	if ok && end {
		delete(s.st.Labels, key)
		s.stateDirty = true
	}
	return a
}

// release — записи транзакции x уходят к отдаче с исходом outcome. Для
// unfinished: последнюю запись автомат взял без имени события, а теперь в
// словаре это конец транзакции — исход по нему.
func (s *Source) release(x *tx, outcome string) {
	if outcome == OutcomeUnfinished && len(x.recs) > 0 && x.recs[len(x.recs)-1].unnamed {
		switch s.eventName(x.recs[len(x.recs)-1].v) {
		case eventCommit:
			outcome = OutcomeCommitted
		case eventRollback:
			outcome = OutcomeRolledBack
		}
	}
	for _, h := range x.recs {
		s.ready(h, &Tx{ID: x.id, Outcome: outcome}, x.label)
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

// labelOf — метка записи — события действия (action_event) с
// JSON-комментарием {"action_id": …, "phase": …}. Номер даёт метку action,
// только если событие записал esmcp: пользователь agent_user, приложение —
// HTTP-сервис, фаза — из тех, что пишет расширение (start, end, fenced;
// unknown — транзакцию действия закончил чужой код, P-599).
// Иначе номер — claimed: такое событие может записать любой пользователь 1С
// (ЗаписьЖурналаРегистрации), и метка агента на его транзакции была бы
// подделкой; притязание видно в записях и в журнале сборщика.
func (s *Source) labelOf(v value) label {
	if !v.isList || s.eventName(v) != s.cfg.ActionEvent {
		return label{}
	}
	var c struct {
		ActionID string `json:"action_id"`
		Phase    string `json:"phase"`
	}
	if json.Unmarshal([]byte(v.field(fComment).str()), &c) != nil || c.ActionID == "" || len(c.ActionID) > 128 {
		return label{}
	}
	switch c.Phase {
	case "start", "end", "fenced", "unknown":
		if s.fromAgent(v) {
			return label{action: c.ActionID}
		}
	}
	if !s.replay {
		s.warn("claimed:"+c.ActionID, "a 1C event log record claims an agent action but was not written by the agent's service: no action label",
			"action_id", c.ActionID, "user", s.plain(kindUser, v.field(fUser).str()), "application", s.plain(kindApp, v.field(fApp).str()),
			"phase", c.Phase, "file", s.cur.name)
	}
	return label{claimed: c.ActionID}
}

// fromAgent — запись сделал esmcp: пользователь agent_user (по имени или
// UUID) из HTTP-сервиса.
func (s *Source) fromAgent(v value) bool {
	if s.cfg.AgentUser == "" {
		return false
	}
	u, ok := s.name(kindUser, v.field(fUser).str())
	if !ok || (u.name != s.cfg.AgentUser && !strings.EqualFold(u.id, s.cfg.AgentUser)) {
		return false
	}
	return s.plain(kindApp, v.field(fApp).str()) == agentApplication
}

// ready — запись к отдаче. При проходе до места после перезапуска она уже
// отдана: не уходит.
func (s *Source) ready(h held, t *Tx, l label) error {
	if s.replay {
		return nil
	}
	if len(h.raw) <= s.cfg.MaxBody/2 {
		b, err := marshal(s.event(h, t, l, false))
		if err != nil {
			return err
		}
		if len(b) <= s.cfg.MaxBody {
			s.out = append(s.out, b)
			return nil
		}
	}
	// Запись больше, чем берёт хранилище: её текст (raw) — в кусках 1c-part,
	// а сама она — без raw, комментария и данных (они в тексте). JSON записи
	// целиком не строится: и комментарий, и raw в нём были бы — дважды.
	parts, err := rawParts(h.raw, s.cur.name, h.off, l, s.cfg.MaxBody)
	if err != nil {
		return err
	}
	e := s.event(h, t, l, true)
	e.RawParts = len(parts)
	e.Note = "the record is longer than the store takes: its text (raw, with the comment and the data) is in the 1c-part records that follow"
	b, err := marshal(e)
	if err != nil {
		return err
	}
	s.out = append(s.out, b)
	s.out = append(s.out, parts...)
	return nil
}

// event — запись хранилища о записи журнала; slim — без текста записи,
// комментария и данных (крупная запись: текст — в кусках 1c-part).
func (s *Source) event(h held, t *Tx, l label, slim bool) Event {
	e := Event{Type: TypeEvent, Log: s.cur.log, File: s.cur.name, Offset: h.off, Transaction: t, Action: l.action, ClaimedAction: l.claimed}
	switch {
	case slim:
	case utf8.Valid(h.raw):
		e.Raw = string(h.raw)
	default:
		e.RawBase64 = base64.StdEncoding.EncodeToString(h.raw)
	}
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
	if strings.HasPrefix(e.Event, logEventPrefix) {
		// Настройки журнала поменяли или журнал сократили: что 1С пишет в
		// журнал дальше (или что в нём осталось) — уже не то, что было.
		e.Note = "an event about the 1C event log itself: its settings were changed or it was reduced (older records deleted); what 1C logs from here on, or keeps, may differ"
		s.log.Warn("the 1C event log reports a change of the log itself", "event", e.Event, "file", s.cur.name, "offset", h.off)
	}
	e.Level = level(v.field(fLevel).str())
	if u, ok := s.name(kindUser, v.field(fUser).str()); ok {
		e.User, e.UserID = u.name, u.id
	}
	e.Computer = s.plain(kindComputer, v.field(fComputer).str())
	e.Application = s.plain(kindApp, v.field(fApp).str())
	e.Connection = v.field(fConnection).str()
	e.Session = v.field(fSession).str()
	e.Server = s.plain(kindServer, v.field(fServer).str())
	if m, ok := s.name(kindMeta, v.field(fMeta).str()); ok {
		e.Metadata, e.MetadataID = m.name, m.id
	}
	if slim {
		return e
	}
	e.Comment = v.field(fComment).str()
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
	if s.mustSave {
		// Решение «без имени», унесённая метка — на диск раньше записей,
		// которые по ним ушли.
		if err := s.saveState(); err != nil {
			return err
		}
		s.mustSave = false
	}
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
