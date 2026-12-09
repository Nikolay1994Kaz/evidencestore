// Package evlog — журнал улик. Каждая принятая улика ложится сюда, и только
// после fsync приём отвечает «принято».
//
// УСТРОЙСТВО. Файлы seg_<первая позиция>.log только дописываются. После
// ротации сегмент не меняется никогда: он же и есть неизменяемый сегмент
// хранения, копия которого уходит в S3. Компакции нет и не будет: файлы с
// уликами не переписываются.
//
//	сегмент: "EVLOG01\n" | u64 первая позиция | { запись }…
//	запись:  u32 длина | u32 CRC-32C(данные) | данные
//
// Позиция — сквозной номер записи с единицы, по всем сегментам. Данные —
// байты улики (evidence.Sealed.Marshal); журнал их не разбирает.
//
// ГРУППОВОЙ КОММИТ. Писатели кладут записи в очередь и ждут. Один поток
// забирает всё, что накопилось, пишет одной операцией, делает fsync и только
// потом будит всех писателей этой пачки. Пока идёт fsync, следующая пачка
// копится сама: чем медленнее диск, тем крупнее пачки. Отсюда главное
// свойство: Append вернулся без ошибки — запись на диске.
//
// FAIL-STOP. Первая ошибка записи или fsync защёлкивается: дальше журнал
// отказывает всем (Failed). После неудачного fsync нельзя знать, что на
// диске, а отвечать «принято» про то, что, может быть, не записано, нельзя.
//
// ОСВОБОЖДЕНИЕ. Хранилище из журнала улик не удаляет ничего. Release нужен
// буферу сборщика: там запись больше не нужна, когда её приняло хранилище.
// Удаляются только целые закрытые сегменты. Сначала на диск ложится нижняя
// граница (файл floor), потом удаляются файлы. Прерванное удаление Open
// доводит до конца, а сегмент ниже границы не считается пропавшим. Всё это —
// только у журнала, открытого с AllowRelease. Журнал улик обязан начинаться
// с позиции 1, а файл floor в нём — порча: иначе подложенный floor удалял бы
// улики при старте.
//
// ОБОРВАННЫЙ ХВОСТ — только в конце последнего сегмента и только если за
// плохой записью нет ни одной целой: целая запись дальше значит порчу
// середины, а за ней подтверждённые улики. Отрезанные байты не
// уничтожаются, а откладываются в файл рядом (seg_….log.torn-<смещение>).
package evlog

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	segMagic  = "EVLOG01\n"
	segHeader = len(segMagic) + 8
	frameHead = 8 // u32 длина + u32 CRC

	// MaxRecord — предел одной записи: улика с телом до 1 МиБ плюс заголовок
	// и конверт с запасом. Длина сверх предела при чтении — порча.
	MaxRecord = 4 << 20
	// DefaultSegmentBytes — порог ротации сегмента.
	DefaultSegmentBytes = 64 << 20

	queueLen = 1024

	// floorFile — первая позиция, оставшаяся после Release.
	floorFile = "floor"
)

var (
	ErrClosed = errors.New("evlog: closed")
	// ErrNoRelease — Release у журнала, открытого без AllowRelease.
	ErrNoRelease = errors.New("evlog: this log never releases records")
	ErrCorrupt   = errors.New("evlog: corrupt")
	ErrTooBig    = errors.New("evlog: record too big")
	ErrNoPos     = errors.New("evlog: no such position")
)

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// Options — настройки журнала.
type Options struct {
	// SegmentBytes — порог ротации; 0 — DefaultSegmentBytes.
	SegmentBytes int64
	// OnCommit зовётся потоком записи после fsync каждой пачки, по порядку
	// позиций и до того, как писатели получат ответ. Сюда движок вешает
	// листья цепи: порядок листьев совпадает с порядком журнала.
	OnCommit func(first uint64, records [][]byte)
	// SyncFile (только тесты) — подмена fsync активного сегмента: отказ
	// fsync после записи байтов. nil — (*os.File).Sync.
	SyncFile func(*os.File) error
	// AllowRelease — журнал может удалять доставленные сегменты (Release) и
	// начинаться не с 1 (файл floor). Только для буфера сборщика.
	AllowRelease bool
	// Damaged решает, открывать ли журнал мимо испорченного места (Damage):
	// next — позиция записи Found, а без Found — первая позиция за
	// испорченным местом. Позиции [From, next) остаются за испорченным
	// местом: visit их не получает, Read отдаёт по ним ErrCorrupt, а байты
	// лежат как лежали — при следующем открытии место найдётся то же.
	// Журнал спрашивает о каждой целой записи за местом по порядку, пока
	// Damaged не узнает одну из них, а когда целые записи в сегменте
	// кончились, — без Found. ok=false на всё (или Damaged нет) — как без
	// него: ErrCorrupt, а в последнем сегменте — оборванный хвост (кроме
	// Confirmed). Ответ журнал проверяет: next > From; у Single next =
	// From+1; без Found у сегмента не последнего next = End (сегменты встык),
	// а у последнего — только Single: позиций за концом файла нет, и
	// следующая запись при новом открытии заняла бы их номера.
	Damaged func(Damage) (next uint64, ok bool)
	// Probe — дешёвая проверка начала тела записи (до probeLen байт) при
	// поиске за испорченным местом: кадр, чьё начало она не принимает, не
	// берётся, и CRC за него не считается. Мусор, похожий на длину кадра,
	// почти никогда не похож и на начало записи, и поиск доходит до
	// следующей настоящей записи, а не до конца бюджета (P-651). nil — CRC
	// считается у каждого кандидата, и поиск ограничен бюджетом.
	Probe func(head []byte) bool
	// Confirmed — позиция подтверждена: её запись знает тот, кто открывает
	// журнал (у хранилища — лист в цепи). Испорченное место с такой позиции в
	// последнем сегменте — не оборванный хвост, и журнал его не режет:
	// отказ *ConfirmedTailError, байты остаются на месте.
	Confirmed func(pos uint64) bool
}

// ConfirmedTailError — в последнем сегменте испорченное место с
// подтверждённой позиции (Options.Confirmed), и мимо него журнал не открыт.
// Как оборванный хвост оно не отрезается: подтверждённое не срезается.
type ConfirmedTailError struct {
	Path   string
	Offset int64
	Pos    uint64
	Why    error
}

func (e *ConfirmedTailError) Error() string {
	return fmt.Sprintf("evlog: %s at offset %d: %v: the record at position %d is confirmed, so this is not a torn tail, and the log is not cut", e.Path, e.Offset, e.Why, e.Pos)
}

func (e *ConfirmedTailError) Unwrap() error { return ErrCorrupt }

// Damage — испорченное место посреди журнала: кадр позиции From не
// читается (тело не сходится с CRC, длина вне пределов, кадр оборван).
type Damage struct {
	From uint64
	Why  error
	// Found — целая запись (длина в пределах, начало принимает Probe, CRC
	// сходится) за испорченным местом в том же сегменте: сначала первая, а
	// если Damaged её не узнал — следующая; nil — дальше целых нет.
	Found []byte
	// Most — больше позиций перед Found (без Found — до конца сегмента)
	// испорченное место не вмещает: кадр записи не короче frameHead+1 байт.
	Most uint64
	// Single — испорчено одно тело: длина кадра цела, и за ним сразу Found
	// или конец сегмента. За испорченным местом тогда ровно одна позиция.
	Single bool
	// End — первая позиция следующего сегмента; 0 — сегмент последний.
	End uint64
}

// Recovery — что журнал нашёл при открытии.
type Recovery struct {
	Records       uint64 // записей в журнале
	Segments      int
	TornTailBytes int64  // отброшенный оборванный хвост последнего сегмента
	TornTailFile  string // куда отложен отрезанный хвост
}

type segment struct {
	first   uint64
	path    string
	offsets []uint32 // смещение каждой записи в файле
	size    int64
	damaged []span // позиции за испорченными местами (Options.Damaged)
}

// span — позиции [from, to).
type span struct{ from, to uint64 }

func (s *segment) end() uint64 { return s.first + uint64(len(s.offsets)) }

// isDamaged — позиция за испорченным местом: записи на ней не прочесть.
func (s *segment) isDamaged(pos uint64) bool {
	for _, d := range s.damaged {
		if pos >= d.from && pos < d.to {
			return true
		}
	}
	return false
}

type request struct {
	records [][]byte
	done    chan result
}

type result struct {
	first uint64
	err   error
}

// Log — журнал улик.
type Log struct {
	dir      string
	segBytes int64
	onCommit func(uint64, [][]byte)
	release  bool
	recovery Recovery

	mu       sync.RWMutex // segs и failed; запись — только поток журнала
	segs     []*segment
	failed   error
	active   *os.File
	reqs     chan *request
	closing  sync.Once
	stopped  chan struct{}
	sendMu   sync.RWMutex // Append держит RLock, Close — Lock: после Close в канал не пишут
	isClosed bool

	// syncFile — fsync активного сегмента. Поле, а не прямой вызов, чтобы
	// тест мог устроить отказ fsync: иначе правило «ответ только после
	// успешного fsync» нечем проверить.
	syncFile func(*os.File) error

	// Для показателей: пачки, записанные с fsync, и время записи с fsync.
	commits     atomic.Uint64
	commitNanos atomic.Uint64
}

// Stats — сколько пачек записано с fsync и сколько это заняло всего.
type Stats struct {
	Commits     uint64
	CommitNanos uint64
}

// Stats — показатели журнала с открытия.
func (l *Log) Stats() Stats {
	return Stats{Commits: l.commits.Load(), CommitNanos: l.commitNanos.Load()}
}

// Open открывает журнал в каталоге, создавая его при первом запуске. visit,
// если задан, получает каждую запись по порядку: так движок за один проход
// поднимает индекс принятых и досчитывает цепь.
//
// Оборванный хвост последнего сегмента (отказ посреди записи пачки)
// отрезается и откладывается рядом: эти байты никогда не подтверждались.
// Порча в любом другом месте — ErrCorrupt: молча терять подтверждённые улики
// нельзя.
func Open(dir string, opt Options, visit func(pos uint64, data []byte) error) (*Log, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("evlog: %w", err)
	}
	l := &Log{
		dir:      dir,
		segBytes: opt.SegmentBytes,
		onCommit: opt.OnCommit,
		release:  opt.AllowRelease,
		reqs:     make(chan *request, queueLen),
		stopped:  make(chan struct{}),
		syncFile: (*os.File).Sync,
	}
	if l.segBytes <= 0 {
		l.segBytes = DefaultSegmentBytes
	}
	if opt.SyncFile != nil {
		l.syncFile = opt.SyncFile
	}
	if err := l.recover(visit, damagePolicy{opt.Damaged, opt.Probe, opt.Confirmed}); err != nil {
		return nil, err
	}
	go l.run()
	return l, nil
}

// damagePolicy — что журнал делает с испорченным местом (Options.Damaged,
// Probe, Confirmed).
type damagePolicy struct {
	damaged   func(Damage) (uint64, bool)
	probe     func([]byte) bool
	confirmed func(uint64) bool
}

func (l *Log) recover(visit func(uint64, []byte) error, dp damagePolicy) error {
	firsts, err := listSegments(l.dir)
	if err != nil {
		return err
	}
	floor, err := l.readFloor()
	if err != nil {
		return err
	}
	// Сегменты ниже границы — остаток прерванного Release. Граница обязана
	// быть началом сегмента, который есть, — иначе файл floor не наш, и по
	// нему ничего не удаляется.
	if floor > 1 && len(firsts) > 0 {
		if !slices.Contains(firsts, floor) {
			return fmt.Errorf("%w: %s says the log starts at %d, no segment starts there", ErrCorrupt, floorFile, floor)
		}
		for firsts[0] < floor {
			if err := os.Remove(segPath(l.dir, firsts[0])); err != nil {
				return fmt.Errorf("evlog: %w", err)
			}
			firsts = firsts[1:]
		}
	}
	// Последний сегмент без заголовка — сбой посреди создания сегмента
	// прежней версией (без переименования): записей в нём нет.
	if n := len(firsts); n > 0 {
		p := segPath(l.dir, firsts[n-1])
		if fi, err := os.Stat(p); err == nil && fi.Size() < int64(segHeader) {
			if err := os.Remove(p); err != nil {
				return fmt.Errorf("evlog: %w", err)
			}
			firsts = firsts[:n-1]
		}
	}
	next := floor
	for i, first := range firsts {
		if first != next {
			return fmt.Errorf("%w: segment starts at %d, expected %d", ErrCorrupt, first, next)
		}
		last := i == len(firsts)-1
		var end uint64
		if !last {
			end = firsts[i+1]
		}
		seg, torn, aside, err := scanSegment(l.dir, first, end, visit, dp)
		if err != nil {
			return err
		}
		l.recovery.TornTailBytes += torn
		if aside != "" {
			l.recovery.TornTailFile = aside
		}
		l.segs = append(l.segs, seg)
		next = seg.end()
	}
	if len(l.segs) == 0 {
		if err := l.newSegment(floor); err != nil {
			return err
		}
	} else {
		seg := l.segs[len(l.segs)-1]
		f, err := os.OpenFile(seg.path, os.O_WRONLY, 0)
		if err != nil {
			return fmt.Errorf("evlog: %w", err)
		}
		if _, err := f.Seek(seg.size, io.SeekStart); err != nil {
			f.Close()
			return fmt.Errorf("evlog: %w", err)
		}
		l.active = f
	}
	l.recovery.Segments = len(l.segs)
	l.recovery.Records = l.segs[len(l.segs)-1].end() - floor
	return nil
}

// readFloor — первая позиция журнала: из файла floor, без него — 1. Журнал
// без AllowRelease начинается с 1 всегда, а floor в нём — порча.
func (l *Log) readFloor() (uint64, error) {
	data, err := os.ReadFile(filepath.Join(l.dir, floorFile))
	switch {
	case errors.Is(err, os.ErrNotExist):
		return 1, nil
	case err != nil:
		return 0, fmt.Errorf("evlog: %w", err)
	case !l.release:
		return 0, fmt.Errorf("%w: %s file in a log that never releases records", ErrCorrupt, floorFile)
	}
	floor, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if err != nil || floor == 0 {
		return 0, fmt.Errorf("%w: bad %s file", ErrCorrupt, floorFile)
	}
	return floor, nil
}

// scanSegment читает сегмент целиком. У последнего сегмента (end = 0)
// оборванный хвост отрезается (и откладывается в файл aside), у остальных
// любая неисправность — порча; испорченное место, которое разрешит damaged,
// остаётся позади (skipDamage).
func scanSegment(dir string, first, end uint64, visit func(uint64, []byte) error, dp damagePolicy) (_ *segment, torn int64, aside string, _ error) {
	last := end == 0
	path := segPath(dir, first)
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, 0, "", fmt.Errorf("evlog: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, 0, "", fmt.Errorf("evlog: %w", err)
	}
	r := bufio.NewReaderSize(f, 1<<20)
	var hdr [segHeader]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil || string(hdr[:len(segMagic)]) != segMagic ||
		binary.BigEndian.Uint64(hdr[len(segMagic):]) != first {
		return nil, 0, "", fmt.Errorf("%w: %s: bad header", ErrCorrupt, path)
	}
	seg := &segment{first: first, path: path, size: int64(segHeader)}
	var window searchBuf // окно поиска за испорченными местами сегмента — одно на все
	for {
		data, n, err := readFrame(r)
		if err == io.EOF {
			break
		}
		if err != nil && dp.damaged != nil {
			from := seg.end()
			next, resume, ok, serr := skipDamage(f, seg.size, n, err, from, st.Size(), end, dp, &window)
			if serr != nil {
				return nil, 0, "", serr
			}
			if ok {
				for range next - from {
					seg.offsets = append(seg.offsets, uint32(seg.size))
				}
				seg.damaged = append(seg.damaged, span{from, next})
				if resume == st.Size() {
					seg.size = resume
					break
				}
				if _, err := f.Seek(resume, io.SeekStart); err != nil {
					return nil, 0, "", fmt.Errorf("evlog: %w", err)
				}
				r.Reset(f)
				seg.size = resume
				continue
			}
		}
		if err != nil {
			if !last {
				return nil, 0, "", fmt.Errorf("%w: %s at offset %d: %v", ErrCorrupt, path, seg.size, err)
			}
			// Подтверждённое не срезается: место с такой позиции — порча, а не
			// обрыв пачки (P-651).
			if dp.confirmed != nil && dp.confirmed(seg.end()) {
				return nil, 0, "", &ConfirmedTailError{Path: path, Offset: seg.size, Pos: seg.end(), Why: err}
			}
			// Обрыв пачки бывает только в самом конце: целая запись дальше —
			// порча середины, за которой подтверждённые улики.
			at, found, gaveUp, ferr := findFrame(f, seg.size+1, st.Size())
			if ferr != nil {
				return nil, 0, "", fmt.Errorf("evlog: %w", ferr)
			}
			switch {
			case gaveUp:
				return nil, 0, "", fmt.Errorf("%w: %s at offset %d: %v, and the search for a whole record after it gave up at offset %d: not cut as a torn tail", ErrCorrupt, path, seg.size, err, at)
			case found:
				return nil, 0, "", fmt.Errorf("%w: %s at offset %d: %v, and a whole record follows at offset %d: not a torn tail", ErrCorrupt, path, seg.size, err, at)
			}
			if aside, err = setAside(f, path, seg.size, st.Size()); err != nil {
				return nil, 0, "", err
			}
			if err := f.Truncate(seg.size); err != nil {
				return nil, 0, "", fmt.Errorf("evlog: truncate torn tail: %w", err)
			}
			if err := f.Sync(); err != nil {
				return nil, 0, "", fmt.Errorf("evlog: %w", err)
			}
			return seg, st.Size() - seg.size, aside, nil
		}
		pos := seg.end()
		seg.offsets = append(seg.offsets, uint32(seg.size))
		seg.size += int64(n)
		if visit != nil {
			if err := visit(pos, data); err != nil {
				return nil, 0, "", err
			}
		}
	}
	return seg, 0, "", nil
}

// skipDamage — испорченное место с кадра на смещении at (позиция from, why —
// почему кадр не читается, n — его длина при целой длине): что за ним и
// разрешит ли dp.damaged его обойти. Целые записи за местом предлагаются по
// порядку, пока одну не узнают; resume — откуда читать дальше: смещение
// узнанной записи, без неё — конец сегмента size.
func skipDamage(f *os.File, at int64, n int, why error, from uint64, size int64, end uint64, dp damagePolicy, window *searchBuf) (next uint64, resume int64, ok bool, _ error) {
	ask := func(d Damage) (uint64, bool) {
		next, ok := dp.damaged(d)
		switch {
		case !ok, next <= from, d.Single && next != from+1:
			return 0, false
		case d.Found == nil && end == 0 && !d.Single:
			return 0, false
		}
		// Без Found у сегмента не последнего ответ — начало следующего: иначе
		// сегменты не сойдутся встык, и recover откажет (ErrCorrupt).
		return next, true
	}
	most := func(to int64) uint64 { return uint64(to-at)/(frameHead+1) + 1 }
	search := at + 1
	if errors.Is(why, errCRC) {
		// Длина цела: кадр кончается на at+n, и дальше — конец сегмента или,
		// если повезёт, сразу целая запись: тогда за местом ровно одна
		// позиция. Не узнали записи сразу за кадром — поиск идёт за неё.
		tail := at + int64(n)
		if tail == size {
			next, ok := ask(Damage{From: from, Why: why, End: end, Single: true, Most: 1})
			return next, size, ok, nil
		}
		data, err := frameAt(f, tail, size, dp.probe)
		if err != nil {
			return 0, 0, false, err
		}
		if data != nil {
			if next, ok := ask(Damage{From: from, Why: why, End: end, Single: true, Found: data, Most: 1}); ok {
				return next, tail, true, nil
			}
			search = tail + 1
		}
	}
	for {
		foundAt, data, gaveUp, err := nextFrame(f, search, size, dp.probe, window)
		switch {
		case err != nil:
			return 0, 0, false, err
		case gaveUp:
			return 0, 0, false, nil
		case data == nil:
			next, ok := ask(Damage{From: from, Why: why, End: end, Most: most(size)})
			return next, size, ok, nil
		}
		if next, ok := ask(Damage{From: from, Why: why, End: end, Found: data, Most: most(foundAt)}); ok {
			return next, foundAt, true, nil
		}
		// Запись не из этого места (копия чужого сектора, хвост без листа):
		// ищется следующая (P-656).
		search = foundAt + 1
	}
}

// probeLen — столько байтов начала тела видит Options.Probe.
const probeLen = 64

// frameAt — целая запись, которая начинается ровно на смещении at, или nil.
func frameAt(f *os.File, at, size int64, probe func([]byte) bool) ([]byte, error) {
	var h [frameHead]byte
	if size-at < frameHead {
		return nil, nil
	}
	if _, err := f.ReadAt(h[:], at); err != nil {
		return nil, fmt.Errorf("evlog: %w", err)
	}
	n := int64(binary.BigEndian.Uint32(h[:4]))
	if n == 0 || n > MaxRecord || at+frameHead+n > size {
		return nil, nil
	}
	data := make([]byte, n)
	if _, err := f.ReadAt(data, at+frameHead); err != nil {
		return nil, fmt.Errorf("evlog: %w", err)
	}
	if probe != nil && !probe(data[:min(n, probeLen)]) {
		return nil, nil
	}
	if crc32.Checksum(data, castagnoli) != binary.BigEndian.Uint32(h[4:]) {
		return nil, nil
	}
	return data, nil
}

// searchWindow — поиск за испорченным местом читает файл окнами такой длины:
// он стоит столько, сколько байтов до найденной записи, а не весь остаток
// сегмента на каждое место (P-655).
const searchWindow = 1 << 20

// searchBudget — столько байтов CRC поиск посчитает у кандидатов, прежде чем
// сдаться. С Probe до предела не доходит: CRC считается у мусора, только если
// тот похож и на начало записи.
const searchBudget = 1 << 30

// searchBuf — окно поиска, одно на сегмент: в buf — байты файла [base,
// base+have). Поиски сегмента идут вперёд, и следующий берёт байты, уже
// прочитанные прежним: места рядом не читают файл каждое заново.
type searchBuf struct {
	buf        []byte
	base, have int64
}

// fill читает в окно байты с at.
func (w *searchBuf) fill(f *os.File, at, size int64) error {
	n := min(int64(len(w.buf)), size-at)
	if _, err := f.ReadAt(w.buf[:n], at); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("evlog: %w", err)
	}
	w.base, w.have = at, n
	return nil
}

// nextFrame — первая целая запись в [from, size): длина в пределах, начало
// тела принимает probe (nil — любое), CRC сходится. Отдаёт смещение и тело;
// data = nil — целых записей до конца нет, gaveUp — бюджет кончился раньше.
// w — окно, общее для поисков в сегменте.
func nextFrame(f *os.File, from, size int64, probe func([]byte) bool, w *searchBuf) (_ int64, data []byte, gaveUp bool, _ error) {
	if w.buf == nil {
		w.buf = make([]byte, searchWindow)
	}
	var head [frameHead + probeLen]byte
	budget := searchBudget
	for at := from; at+frameHead <= size; at++ {
		if at < w.base || at+frameHead > w.base+w.have {
			if err := w.fill(f, at, size); err != nil {
				return 0, nil, false, err
			}
		}
		i := at - w.base
		n := int64(binary.BigEndian.Uint32(w.buf[i:]))
		if n == 0 || n > MaxRecord || at+frameHead+n > size {
			continue
		}
		k := min(n, probeLen)
		start := w.buf[min(i+frameHead, w.have):min(i+frameHead+k, w.have)]
		if int64(len(start)) < k {
			if _, err := f.ReadAt(head[:frameHead+k], at); err != nil {
				return 0, nil, false, fmt.Errorf("evlog: %w", err)
			}
			start = head[frameHead : frameHead+k]
		}
		if probe != nil && !probe(start) {
			continue
		}
		if budget -= int(n); budget < 0 {
			return 0, nil, true, nil
		}
		if i+frameHead+n > w.have {
			// Тело не в окне: окно встаёт на кадр, а для тела длиннее окна
			// растёт — один раз на сегмент, а не буфер на каждого кандидата.
			if int64(len(w.buf)) < frameHead+n {
				w.buf = make([]byte, frameHead+MaxRecord)
			}
			if err := w.fill(f, at, size); err != nil {
				return 0, nil, false, err
			}
			i = 0
		}
		body := w.buf[i+frameHead : i+frameHead+n]
		if crc32.Checksum(body, castagnoli) == binary.BigEndian.Uint32(w.buf[i+4:]) {
			return at, bytes.Clone(body), false, nil
		}
	}
	return 0, nil, false, nil
}

// findFrame ищет целую запись (длина в пределах, CRC сходится), которая
// начинается в [from, from+frameHead+MaxRecord): если середина испорчена,
// следующая настоящая запись начинается не дальше. На случай мусора,
// похожего на длины, проверка ограничена объёмом: исчерпав его, findFrame
// отвечает «сдалась» (gaveUp, со смещением, где остановилась) — отказ
// стартовать безопаснее, чем срезать подтверждённое.
func findFrame(f *os.File, from, size int64) (_ int64, found, gaveUp bool, _ error) {
	end := min(size, from+2*(frameHead+MaxRecord))
	if end-from < frameHead {
		return 0, false, false, nil
	}
	buf := make([]byte, end-from)
	if _, err := f.ReadAt(buf, from); err != nil && !errors.Is(err, io.EOF) {
		return 0, false, false, err
	}
	budget := searchBudget
	for i := 0; i+frameHead <= len(buf) && i < frameHead+MaxRecord; i++ {
		n := int(binary.BigEndian.Uint32(buf[i:]))
		if n == 0 || n > MaxRecord || i+frameHead+n > len(buf) {
			continue
		}
		if budget -= n; budget < 0 {
			return from + int64(i), false, true, nil
		}
		if crc32.Checksum(buf[i+frameHead:i+frameHead+n], castagnoli) == binary.BigEndian.Uint32(buf[i+4:]) {
			return from + int64(i), true, false, nil
		}
	}
	return 0, false, false, nil
}

// setAside откладывает отрезаемый хвост [from, size) в файл рядом с
// сегментом: отрезанное не уничтожается, его можно разобрать.
func setAside(f *os.File, path string, from, size int64) (string, error) {
	buf := make([]byte, size-from)
	if _, err := f.ReadAt(buf, from); err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("evlog: read torn tail: %w", err)
	}
	aside := fmt.Sprintf("%s.torn-%d", path, from)
	if err := writeSynced(aside, buf); err != nil {
		return "", fmt.Errorf("evlog: set torn tail aside: %w", err)
	}
	return aside, syncDir(filepath.Dir(path))
}

// errCRC — тело записи прочитано целиком, но не сходится со своей CRC.
var errCRC = errors.New("crc mismatch")

// readFrame читает одну запись. io.EOF — ровно на границе записи; при errCRC
// n — длина кадра.
func readFrame(r io.Reader) ([]byte, int, error) {
	var h [frameHead]byte
	n, err := io.ReadFull(r, h[:])
	if err == io.EOF && n == 0 {
		return nil, 0, io.EOF
	}
	if err != nil {
		return nil, 0, errors.New("torn frame header")
	}
	size := binary.BigEndian.Uint32(h[:4])
	if size == 0 || size > MaxRecord {
		return nil, 0, fmt.Errorf("bad record length %d", size)
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(r, data); err != nil {
		return nil, 0, errors.New("torn record")
	}
	if crc32.Checksum(data, castagnoli) != binary.BigEndian.Uint32(h[4:]) {
		return nil, frameHead + int(size), errCRC
	}
	return data, frameHead + int(size), nil
}

// Recovery — что нашлось при открытии.
func (l *Log) Recovery() Recovery { return l.recovery }

// Resync переписывает записи с позиции from до конца журнала теми же
// байтами и делает fsync. После отказа fsync Linux помечает страницы
// чистыми, не записав их: новый процесс читает пачку из кэша страниц, а
// следующий fsync её уже не пишет (fsyncgate); после падения процесса между
// записью и fsync страницы грязные, и до обратной записи их тоже нет на
// диске. Хранилище зовёт Resync на подъёме, до первого Append, для записей,
// которых нет в цепи, прежде чем положить их в цепь и выдать на них
// обещание (Q-81). Только последний сегмент: прежние закрыты после
// успешного fsync — ротация бывает только между пачками.
func (l *Log) Resync(from uint64) error {
	if err := l.Failed(); err != nil {
		return err
	}
	l.mu.RLock()
	seg := l.segs[len(l.segs)-1]
	from = max(from, seg.first)
	end, size, path := seg.end(), seg.size, seg.path
	var off int64
	if from < end {
		off = int64(seg.offsets[from-seg.first])
	}
	l.mu.RUnlock()
	if from >= end {
		return nil
	}
	buf := make([]byte, size-off)
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("evlog: resync: %w", err)
	}
	_, err = f.ReadAt(buf, off)
	f.Close()
	if err != nil {
		return fmt.Errorf("evlog: resync: %w", err)
	}
	if _, err := l.active.WriteAt(buf, off); err != nil {
		l.fail(fmt.Errorf("evlog: resync write: %w", err))
		return l.Failed()
	}
	if err := l.syncFile(l.active); err != nil {
		l.fail(fmt.Errorf("evlog: resync fsync: %w", err))
		return l.Failed()
	}
	return nil
}

// Append записывает пачку записей и ждёт fsync. Отдаёт позицию первой:
// записи пачки лежат подряд. Вернулся без ошибки — записи на диске.
func (l *Log) Append(records [][]byte) (first uint64, err error) {
	if len(records) == 0 {
		return 0, errors.New("evlog: empty append")
	}
	for _, rec := range records {
		if len(rec) == 0 || len(rec) > MaxRecord {
			return 0, fmt.Errorf("%w: %d bytes", ErrTooBig, len(rec))
		}
	}
	if err := l.Failed(); err != nil {
		return 0, err
	}
	req := &request{records: records, done: make(chan result, 1)}
	l.sendMu.RLock()
	if l.isClosed {
		l.sendMu.RUnlock()
		return 0, ErrClosed
	}
	l.reqs <- req
	l.sendMu.RUnlock()
	res := <-req.done
	return res.first, res.err
}

// run — поток журнала: забирает всё накопившееся и коммитит одной пачкой.
func (l *Log) run() {
	defer close(l.stopped)
	for req := range l.reqs {
		batch := []*request{req}
	drain:
		for {
			select {
			case r, ok := <-l.reqs:
				if !ok {
					break drain
				}
				batch = append(batch, r)
			default:
				break drain
			}
		}
		l.commit(batch)
	}
}

func (l *Log) commit(batch []*request) {
	reply := func(first uint64, err error) {
		for _, r := range batch {
			r.done <- result{first: first, err: err}
			first += uint64(len(r.records))
		}
	}
	if err := l.Failed(); err != nil {
		reply(0, err)
		return
	}
	l.mu.RLock()
	seg := l.segs[len(l.segs)-1]
	l.mu.RUnlock()
	if seg.size >= l.segBytes {
		if err := l.rotate(seg.end()); err != nil {
			l.fail(err)
			reply(0, err)
			return
		}
		l.mu.RLock()
		seg = l.segs[len(l.segs)-1]
		l.mu.RUnlock()
	}

	var all [][]byte
	size := 0
	for _, r := range batch {
		for _, rec := range r.records {
			all = append(all, rec)
			size += frameHead + len(rec)
		}
	}
	buf := make([]byte, 0, size)
	offsets := make([]uint32, 0, len(all))
	off := seg.size
	for _, rec := range all {
		offsets = append(offsets, uint32(off))
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(rec)))
		buf = binary.BigEndian.AppendUint32(buf, crc32.Checksum(rec, castagnoli))
		buf = append(buf, rec...)
		off += int64(frameHead + len(rec))
	}
	start := time.Now()
	if _, err := l.active.Write(buf); err != nil {
		l.fail(fmt.Errorf("evlog: write: %w", err))
		reply(0, l.Failed())
		return
	}
	if err := l.syncFile(l.active); err != nil {
		l.fail(fmt.Errorf("evlog: fsync: %w", err))
		reply(0, l.Failed())
		return
	}
	l.commitNanos.Add(uint64(time.Since(start)))
	l.commits.Add(1)
	first := seg.end()
	l.mu.Lock()
	seg.offsets = append(seg.offsets, offsets...)
	seg.size = off
	l.mu.Unlock()
	if l.onCommit != nil {
		l.onCommit(first, all)
	}
	reply(first, nil)
}

// rotate закрывает текущий сегмент и открывает следующий. Текущий уже
// синхронизирован: ротация бывает только между пачками.
func (l *Log) rotate(first uint64) error {
	if err := l.active.Close(); err != nil {
		return fmt.Errorf("evlog: close segment: %w", err)
	}
	l.active = nil
	return l.newSegment(first)
}

// newSegment заводит сегмент: заголовок пишется во временный файл и только
// потом получает имя сегмента — сбой посреди создания не оставляет сегмента
// без заголовка.
func (l *Log) newSegment(first uint64) error {
	path := segPath(l.dir, first)
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("evlog: new segment %s: exists or unreadable: %v", path, err)
	}
	hdr := append([]byte(segMagic), make([]byte, 8)...)
	binary.BigEndian.PutUint64(hdr[len(segMagic):], first)
	tmp := path + ".tmp"
	if err := writeSynced(tmp, hdr); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("evlog: new segment: %w", err)
	}
	if err := rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("evlog: new segment: %w", err)
	}
	if err := syncDir(l.dir); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("evlog: new segment: %w", err)
	}
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		f.Close()
		return fmt.Errorf("evlog: new segment: %w", err)
	}
	l.mu.Lock()
	l.segs = append(l.segs, &segment{first: first, path: path, size: int64(segHeader)})
	l.mu.Unlock()
	l.active = f
	return nil
}

func (l *Log) fail(err error) {
	l.mu.Lock()
	if l.failed == nil {
		l.failed = err
	}
	l.mu.Unlock()
}

// Failed — защёлкнутая ошибка записи. Не nil — журнал больше не пишет, и
// приём обязан отвечать отказом.
func (l *Log) Failed() error {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.failed
}

// First — первая позиция, которая ещё есть в журнале (после Release — выше 1).
func (l *Log) First() uint64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.segs[0].first
}

// Next — позиция, которую получит следующая запись.
func (l *Log) Next() uint64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.segs[len(l.segs)-1].end()
}

// Read читает запись по позиции и сверяет её CRC.
func (l *Log) Read(pos uint64) ([]byte, error) {
	l.mu.RLock()
	i := sort.Search(len(l.segs), func(i int) bool { return l.segs[i].end() > pos })
	if pos == 0 || i == len(l.segs) || pos < l.segs[i].first {
		l.mu.RUnlock()
		return nil, fmt.Errorf("%w: %d", ErrNoPos, pos)
	}
	seg := l.segs[i]
	off := int64(seg.offsets[pos-seg.first])
	damaged := seg.isDamaged(pos)
	l.mu.RUnlock()
	if damaged {
		return nil, fmt.Errorf("%w: position %d lies in a damaged stretch of the log", ErrCorrupt, pos)
	}

	f, err := os.Open(seg.path)
	if err != nil {
		return nil, fmt.Errorf("evlog: %w", err)
	}
	defer f.Close()
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return nil, fmt.Errorf("evlog: %w", err)
	}
	data, _, err := readFrame(bufio.NewReader(f))
	if err != nil {
		return nil, fmt.Errorf("%w: position %d: %v", ErrCorrupt, pos, err)
	}
	return data, nil
}

// SegmentInfo — сегмент для копирования наружу.
type SegmentInfo struct {
	Path   string
	First  uint64
	Count  uint64
	Size   int64
	Sealed bool // ротирован и больше не меняется
}

// Segments — все сегменты по порядку; последний ещё дописывается.
func (l *Log) Segments() []SegmentInfo {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make([]SegmentInfo, len(l.segs))
	for i, s := range l.segs {
		out[i] = SegmentInfo{
			Path: s.path, First: s.first, Count: uint64(len(s.offsets)),
			Size: s.size, Sealed: i < len(l.segs)-1,
		}
	}
	return out
}

// Release удаляет закрытые сегменты, все записи которых лежат на позициях не
// дальше upTo. Сегмент с последней записью остаётся всегда: по ней буфер
// продолжает после рестарта. Журнал на время записи границы заперт: на
// буфере сборщика это ничего не стоит, а хранилище Release не зовёт.
func (l *Log) Release(upTo uint64) error {
	if !l.release {
		return ErrNoRelease
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	last := l.segs[len(l.segs)-1].end() - 1
	n := 0
	for n < len(l.segs)-1 && l.segs[n].end()-1 <= upTo && l.segs[n].end()-1 < last {
		n++
	}
	if n == 0 {
		return nil
	}
	if err := writeFloor(l.dir, l.segs[n].first); err != nil {
		return err
	}
	// Граница на диске: сегменты ниже неё освобождены, даже если удаление
	// файла сорвётся (его доудалит Open).
	gone := l.segs[:n]
	l.segs = append([]*segment(nil), l.segs[n:]...)
	var errs []error
	for _, s := range gone {
		if err := os.Remove(s.path); err != nil {
			errs = append(errs, fmt.Errorf("evlog: %w", err))
		}
	}
	return errors.Join(errs...)
}

// writeFloor записывает нижнюю границу: временный файл, fsync, переименование,
// fsync каталога.
func writeFloor(dir string, floor uint64) error {
	tmp := filepath.Join(dir, floorFile+".tmp")
	err := writeSynced(tmp, []byte(strconv.FormatUint(floor, 10)+"\n"))
	if err == nil {
		err = rename(tmp, filepath.Join(dir, floorFile))
	}
	if err != nil {
		return fmt.Errorf("evlog: floor: %w", err)
	}
	return syncDir(dir)
}

// writeSynced создаёт файл с содержимым и сбрасывает его на диск.
func writeSynced(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	return errors.Join(werr, f.Sync(), f.Close())
}

// Close дожидается записи всех принятых в очередь пачек и закрывает файл.
func (l *Log) Close() error {
	l.closing.Do(func() {
		l.sendMu.Lock()
		l.isClosed = true
		close(l.reqs)
		l.sendMu.Unlock()
	})
	<-l.stopped
	if l.active != nil {
		err := l.active.Close()
		l.active = nil
		return err
	}
	return nil
}

func segPath(dir string, first uint64) string {
	return filepath.Join(dir, fmt.Sprintf("seg_%020d.log", first))
}

func listSegments(dir string) ([]uint64, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("evlog: %w", err)
	}
	var out []uint64
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "seg_") || !strings.HasSuffix(name, ".log") {
			continue
		}
		n, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(name, "seg_"), ".log"), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%w: unexpected file %s", ErrCorrupt, name)
		}
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}
