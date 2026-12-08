package mcpcore

// Учёт расхода агента и замок его действий: пределы, которые не зависят от
// прав агента в системе, — сколько действий в минуту и сколько строк за окно.
//
// ПОЧЕМУ СЧЁТ — ПО ФАЙЛУ КВИТАНЦИЙ. Ядро живёт один сеанс агента. Счёт в
// памяти обнулялся бы с каждым новым сеансом, а файл квитанций у всех
// сеансов агента общий: в нём каждое действие, его время и число строк. Под
// замком действий агента (ActionLock) сеансы проверяют пределы по очереди.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Nikolay1994Kaz/evidencestore/internal/alert"
	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// Причины отказа и срыва действия (gateway.Action.Cause, в квитанции исхода).
// Свои причины системы — у адаптера (у PostgreSQL — escaped).
const (
	CauseRowLimit   = "row-limit"   // действие меняет больше строк, чем можно одному
	CauseWindowRows = "window-rows" // с ним агент превысил бы предел строк за окно
	CauseRate       = "rate"        // слишком много действий за минуту
	CauseTimeout    = "timeout"     // запрос шёл дольше предела и отменён
	CauseUnknown    = "unknown"     // связь с системой оборвалась на фиксации: действие могло зафиксироваться
	CauseCancelled  = "cancelled"   // клиент отказался от вызова до фиксации: откачено, тревоги нет
	CauseRole       = "role"        // учётная запись сервера в системе не своя: вызов не пошёл, и не пойдёт ни один, пока лишнее не уберут
)

// spent — одно действие из файла квитанций: когда, сколько строк изменило
// (если зафиксировано).
type spent struct {
	at   time.Time
	rows int
	// action и pending — намерение без исхода: действие было, а чем
	// кончилось, квитанции нет (сервер убит между COMMIT и исходом, T-8).
	// Оно в счёте с худшим случаем строк, пока исход его не заменит.
	action  string
	pending bool
	// hash — квитанции, по которой оно в счёте, intent — его намерения:
	// копия той же строки, дописанная без ключа, второй раз не считается.
	hash, intent string
	// more — ещё намерения того же действия: откат, повторённый в порядке
	// внешних ключей, пишет намерение на каждую попытку, а действие одно
	// (R1-1 захода 08.12). Их копии тоже не считаются.
	more []string
}

// ledger — расход агента за последнее время по файлу квитанций. Файл читается
// с того места, где остановились в прошлый раз: в него пишут и другие сеансы.
type ledger struct {
	path, agent string
	// tools — инструменты-действия адаптера (Info.ActionTools): в счёт идут
	// только их квитанции.
	tools []string
	// own — квитанция этого шлюза с его подписью (Core.Own): в счёт идут
	// только квитанции исхода — по одной на действие.
	own     func(line []byte) (Entry, bool)
	keep    time.Duration // сколько помнить: самое длинное окно
	worst   int           // строк у намерения без исхода: предел действия, без него — предел окна
	primed  bool
	off     int64
	ino     uint64 // inode файла, который читался: другой по пути — ротация
	tail    []byte // байты перед off: другие — файл переписан (copytruncate и дорос)
	items   []spent
	alerted map[string]time.Time // по причине (rate, role): последний отказ, о котором людям ушла тревога
}

// refresh дочитывает файл и забывает то, что старше keep.
func (l *ledger) refresh(now time.Time) error {
	f, err := gateway.OpenReceipts(l.path, os.O_RDONLY, 0)
	if errors.Is(err, os.ErrNotExist) {
		if !l.primed {
			// Файла по пути ещё нет — только что повернули: счёт окна — по
			// повёрнутым рядом (R2-4 третьего захода).
			l.primeSiblings(now)
			l.primed = true
		}
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	ino := inodeOf(fi)
	if !l.primed {
		_, covered, _, err := l.prime(f, fi.Size(), now)
		if err != nil {
			return err
		}
		if !covered {
			// Окно начинается раньше этого файла: его начало может лежать в
			// повёрнутом файле рядом. Новый сеанс (процесс esmcp) после
			// ротации иначе не видел действий, сделанных до неё (R2-4
			// третьего захода). Сначала они, потом этот файл — копии строк
			// между ними (copytruncate) в счёт один раз, по хэшу.
			l.primeSiblings(now)
		}
		items, _, end, err := l.prime(f, fi.Size(), now)
		if err != nil {
			return err
		}
		l.items, l.off, l.primed, l.ino = append(l.items, items...), end, true, ino
	} else {
		// Ротация (logrotate, mv; copytruncate) — не повод забыть счёт: в
		// окне остаются действия, сделанные до неё (R2-9, T-4 второго
		// захода). Прежний файл, если он лежит рядом под другим именем,
		// дочитывается до конца; новый — весь новый.
		switch {
		case ino != l.ino:
			if old := l.rotated(); old != nil {
				if ofi, err := old.Stat(); err == nil {
					items, _, _, err := l.read(old, l.off, ofi.Size(), now, false)
					if err == nil {
						l.items = append(l.items, items...)
					}
				}
				old.Close()
			}
			l.off, l.ino = 0, ino
		case fi.Size() < l.off || !l.sameTail(f):
			// Тот же файл обрезан (copytruncate) — и, может быть, уже дорос за
			// прежнее место (R2-4 третьего захода): читать с начала; что уже в
			// счёте, второй раз не считается (по хэшу).
			l.off = 0
		}
		fromStart := l.off == 0
		items, covered, end, err := l.read(f, l.off, fi.Size(), now, false)
		if err != nil {
			return err
		}
		l.items, l.off = append(l.items, items...), end
		if fromStart && !covered {
			// Файл с начала, и он не покрывает окна: начало окна — в
			// повёрнутых рядом (их копия при copytruncate), в том числе то,
			// что сеанс не успел прочесть до ротации.
			l.primeSiblings(now)
		}
	}
	l.keepTail(f)
	fresh := l.items[:0]
	for _, it := range l.items {
		if now.Sub(it.at) <= l.keep {
			fresh = append(fresh, it)
		}
	}
	l.items = fresh
	return nil
}

// prime читает хвост файла f (size байт), покрывающий окно: хвост берётся с
// запасом и растёт, пока не покроет окно или весь файл.
func (l *ledger) prime(f *os.File, size int64, now time.Time) (items []spent, covered bool, end int64, err error) {
	for tail := int64(256 << 10); ; tail *= 16 {
		start := max(size-tail, 0)
		items, covered, end, err = l.read(f, start, size, now, start > 0)
		if err != nil || covered || start == 0 {
			return items, covered, end, err
		}
	}
}

// primeSiblings — в счёт окна то, что лежит в повёрнутых файлах рядом.
func (l *ledger) primeSiblings(now time.Time) {
	for _, old := range l.siblings(now) {
		if ofi, err := old.Stat(); err == nil {
			if items, _, _, err := l.prime(old, ofi.Size(), now); err == nil {
				l.items = append(l.items, items...)
			}
		}
		old.Close()
	}
}

// siblings — повёрнутые файлы квитанций рядом (имя файла с точкой или дефисом
// после, не сжатые), менявшиеся в пределах окна, — от старых к новым.
func (l *ledger) siblings(now time.Time) []*os.File {
	dir, base := filepath.Dir(l.path), filepath.Base(l.path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	type file struct {
		f   *os.File
		mod time.Time
	}
	var out []file
	for _, e := range entries {
		name := e.Name()
		if name == base || !strings.HasPrefix(name, base+".") && !strings.HasPrefix(name, base+"-") {
			continue
		}
		switch filepath.Ext(name) {
		case ".gz", ".bz2", ".xz", ".zst", ".lz4", ".lock", ".head", ".tmp":
			continue
		}
		f, err := gateway.OpenReceipts(filepath.Join(dir, name), os.O_RDONLY, 0)
		if err != nil {
			continue
		}
		fi, err := f.Stat()
		if err != nil || now.Sub(fi.ModTime()) > l.keep {
			f.Close()
			continue
		}
		out = append(out, file{f, fi.ModTime()})
	}
	slices.SortFunc(out, func(a, b file) int { return a.mod.Compare(b.mod) })
	files := make([]*os.File, len(out))
	for i, x := range out {
		files[i] = x.f
	}
	return files
}

// keepTail запоминает байты файла перед местом чтения.
func (l *ledger) keepTail(f *os.File) {
	n := min(l.off, 64)
	l.tail = make([]byte, n)
	if got, _ := f.ReadAt(l.tail, l.off-n); int64(got) != n {
		l.tail = nil
	}
}

// sameTail — байты перед местом чтения те же, что были.
func (l *ledger) sameTail(f *os.File) bool {
	if len(l.tail) == 0 {
		return true
	}
	got := make([]byte, len(l.tail))
	n, _ := f.ReadAt(got, l.off-int64(len(l.tail)))
	return n == len(got) && bytes.Equal(got, l.tail)
}

// rotated — прежний файл (inode l.ino), если он лежит в каталоге файла
// квитанций под другим именем.
func (l *ledger) rotated() *os.File {
	if l.ino == 0 {
		return nil
	}
	entries, err := os.ReadDir(filepath.Dir(l.path))
	if err != nil {
		return nil
	}
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		fi, err := e.Info()
		if err != nil || inodeOf(fi) != l.ino {
			continue
		}
		f, err := os.Open(filepath.Join(filepath.Dir(l.path), e.Name()))
		if err != nil {
			return nil
		}
		if ofi, err := f.Stat(); err != nil || inodeOf(ofi) != l.ino {
			f.Close()
			return nil
		}
		return f
	}
	return nil
}

// inodeOf — номер inode файла (0 — не узнать).
func inodeOf(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Ino
	}
	return 0
}

// read разбирает квитанции файла от start до end. midline — start взят
// наугад (хвост файла) и может стоять посреди строки. covered — среди
// прочитанных есть квитанция, записанная раньше keep: хвост покрыл окно.
// Время — записи квитанции, а не действия: оно растёт вниз по файлу, а у
// исхода, выясненного позже (Settle), время действия — его намерения, и
// чтение хвоста кончалось бы на нём, теряя действия окна перед ним (P-627).
// Квитанция, записанная раньше уже прочитанной, — не по порядку файла
// (копия прежней строки): окна она не покрывает. done — докуда
// прочитаны целые строки: обрывок в конце ещё дописывается другим сеансом, и
// следующее чтение начнётся с его начала. Раньше чтение продолжалось с конца
// файла, и квитанция, застигнутая недописанной, пропадала из счёта насовсем
// (P-244).
func (l *ledger) read(f *os.File, start, end int64, now time.Time, midline bool) (items []spent, covered bool, done int64, err error) {
	// Строки — кусками, строка длиннее любой квитанции пропускается: файл
	// квитанций дописывает и тот, у кого ключа нет, и продлённый нулями файл
	// иначе ронял сервер на нехватке памяти (P-351 у сервера).
	first := midline
	var newest time.Time
	done, err = gateway.ReadLines(f, start, end, func(line []byte, _ int64, long bool) {
		if first {
			first = false // остаток строки, посреди которой началось чтение, — не квитанция
			return
		}
		if long {
			return
		}
		var written time.Time
		items, written = l.take(line, now, items)
		if !written.IsZero() && !written.Before(newest) {
			newest = written
			covered = covered || now.Sub(written) > l.keep
		}
	})
	if err != nil {
		return nil, false, start, err
	}
	return items, covered, done, nil
}

// take — квитанция line в счёт (в items); written — когда она записана
// (ноль — не своя квитанция действия или копия уже учтённой).
func (l *ledger) take(line []byte, now time.Time, items []spent) (_ []spent, written time.Time) {
	e, ok := l.own(line)
	rc, step := e.Action, e.Step
	if !ok || (step != alert.StepOutcome && step != alert.StepIntent && step != alert.StepUndo) {
		return items, time.Time{}
	}
	sum := sha256.Sum256(bytes.TrimRight(line, "\r\n"))
	hash := hex.EncodeToString(sum[:])
	if l.known(items, hash) {
		return items, time.Time{} // копия прежней строки: писатель файла копиями держал бы агента под отказом
	}
	at, perr := time.Parse(time.RFC3339Nano, rc.Time)
	if perr != nil || now.Sub(at) > l.keep {
		return items, e.Written
	}
	if step != alert.StepOutcome {
		// Намерение: действие пошло в базу. Исхода может не быть никогда —
		// тогда оно в счёте с худшим случаем (T-8, R2-4). Ещё одно намерение
		// того же действия без исхода (откат повторён в порядке внешних
		// ключей) — то же действие: в счёте одно, а не первая попытка
		// худшим случаем до конца окна (R1-1 захода 08.12).
		if rc.Agent == l.agent && slices.Contains(l.tools, rc.Tool) && !l.again(items, rc.ActionID, hash) && !l.again(l.items, rc.ActionID, hash) {
			items = append(items, spent{at: at, rows: l.worst, action: rc.ActionID, pending: true, hash: hash})
		}
		return items, e.Written
	}
	l.note(rc, at)
	if it, ok := l.count(rc, at); ok {
		it.action, it.hash = rc.ActionID, hash
		if !l.settle(items, it) && !l.settle(l.items, it) {
			items = append(items, it)
		}
	} else {
		// Не в счёт (отказ за частоту и подобное): и намерение его — нет.
		l.settle(items, spent{at: at, action: rc.ActionID})
		l.settle(l.items, spent{at: at, action: rc.ActionID})
	}
	return items, e.Written
}

// add — своя квитанция сеанса, только что записанная, — в счёт сразу, а не
// когда её прочтут из файла: файл могли повернуть раньше (copytruncate со
// сжатием, olddir), и своё действие сеанс не увидел бы никогда (R2-4
// третьего захода). Из файла она второй раз не считается — по хэшу.
func (l *ledger) add(line []byte, now time.Time) {
	if len(line) > 0 {
		l.items, _ = l.take(line, now, l.items)
	}
}

// known — квитанция hash уже в счёте (в items или в l.items).
func (l *ledger) known(items []spent, hash string) bool {
	has := func(list []spent) bool {
		return slices.ContainsFunc(list, func(it spent) bool { return it.hash == hash || it.intent == hash || slices.Contains(it.more, hash) })
	}
	return has(items) || has(l.items)
}

// settle — исход it заменяет намерение того же действия в items, если оно
// там есть.
func (l *ledger) settle(items []spent, it spent) bool {
	for i := len(items) - 1; i >= 0; i-- {
		if items[i].pending && items[i].action == it.action {
			it.intent, it.more = items[i].hash, items[i].more
			items[i] = it
			return true
		}
	}
	return false
}

// again — намерение hash действия action, у которого в items уже есть
// намерение без исхода: хэш — к тому, нового в счёте нет.
func (l *ledger) again(items []spent, action, hash string) bool {
	for i := len(items) - 1; i >= 0; i-- {
		if items[i].pending && items[i].action == action {
			items[i].more = append(items[i].more, hash)
			return true
		}
	}
	return false
}

// count — идёт ли квитанция в счёт. Считаются действия этого агента —
// инструментов-действий адаптера (у PostgreSQL — execute и откаты
// undo_apply: откат меняет те же строки обратно, P-249), — кроме отказанных
// за частоту и по роли (P-522): те в систему не ходили, и считать их —
// значит держать агента под отказом, пока он пробует. Строки — у
// зафиксированных и у тех, чья фиксация оборвалась (unknown): они могли
// зафиксироваться, и раньше так обходилось окно — агент своей ролью обрывал
// сеанс сервера, пока COMMIT ждёт синхронную реплику, а база уже
// зафиксировала у себя (P-258).
func (l *ledger) count(rc gateway.Action, at time.Time) (spent, bool) {
	if rc.Agent != l.agent || !slices.Contains(l.tools, rc.Tool) || rc.Cause == CauseRate || rc.Cause == CauseRole {
		return spent{}, false
	}
	it := spent{at: at}
	if rc.Outcome == "committed" || rc.Outcome == "unknown" {
		it.rows = rc.Rows
		if rc.RowsUnknown {
			// Счёт строк потерян вместе с сервером (Settle): худший случай,
			// как у намерения без исхода.
			it.rows = max(rc.Rows, l.worst)
		}
	}
	return it, true
}

// note запоминает, когда об отказе за частоту или по роли последний раз ушла
// тревога.
func (l *ledger) note(rc gateway.Action, at time.Time) {
	if rc.Agent != l.agent || !rc.Alerted || (rc.Cause != CauseRate && rc.Cause != CauseRole) || !at.After(l.alerted[rc.Cause]) {
		return
	}
	if l.alerted == nil {
		l.alerted = map[string]time.Time{}
	}
	l.alerted[rc.Cause] = at
}

// Usage — сколько действий агент сделал за последнюю минуту, сколько строк
// изменил за окно и когда об отказе за частоту и по роли (по причине)
// последний раз ушла тревога.
//
// self — действие, которое сейчас идёт: его намерение уже в файле, а строки
// считает тот, кто спрашивает; пусто — действие ещё не начато.
func (c *Core) Usage(now time.Time, self string) (actions, rows int, alerted map[string]time.Time, err error) {
	st := c.adapter.Settings()
	var items []spent
	if st.Receipts.Path != "" {
		if c.ledger == nil {
			worst := st.Limits.RowLimit
			if worst == 0 {
				worst = st.Limits.WindowRows
			}
			c.ledger = &ledger{path: st.Receipts.Path, agent: st.Agent, tools: c.adapter.Info().ActionTools, own: c.Own,
				keep: max(time.Minute, st.Limits.Window), worst: worst}
		}
		if err := c.ledger.refresh(now); err != nil {
			return 0, 0, alerted, err
		}
		items, alerted = c.ledger.items, maps.Clone(c.ledger.alerted)
	} else {
		// Файла на чтение нет (тесты): счёт по памяти этого сеанса.
		l := ledger{agent: st.Agent, tools: c.adapter.Info().ActionTools}
		for _, e := range c.recent {
			if at, err := time.Parse(time.RFC3339Nano, e.Time); err == nil {
				l.note(e.Action, at)
				if it, ok := l.count(e.Action, at); ok {
					items = append(items, it)
				}
			}
		}
		alerted = l.alerted
	}
	for _, it := range items {
		if it.pending && self != "" && it.action == self {
			continue
		}
		age := now.Sub(it.at)
		if age <= time.Minute {
			actions++
		}
		if age <= st.Limits.Window {
			rows += it.rows
		}
	}
	return actions, rows, alerted, nil
}

// MarkRefused кладёт подробности отказа в квитанцию исхода действия b
// (Common().Info): по ней сборщик поднимает тревогу для людей (pginput,
// receipts.go). В журнал системы ничего не пишется: «что случилось» говорит
// подписанная квитанция шлюза (DECISIONS, п. 42). true — тревога будет: файл
// квитанций есть.
func (c *Core) MarkRefused(b Body, info map[string]any) bool {
	rc := b.Common()
	if rc.Info == nil {
		rc.Info = map[string]any{}
	}
	for k, v := range info {
		rc.Info[k] = v
	}
	return c.adapter.Settings().Receipts.Path != ""
}

// ActionLock — замок на действие агента для всех его сеансов: flock на
// файле рядом с квитанциями, свой у каждого агента. Проверка частоты и окна,
// действие и квитанция идут под ним: без замка одновременные сеансы
// проходили проверку разом, и при пределе 4 действия в минуту из 30
// одновременных проходило до 30 (P-252). Ждёт не дольше, чем может идти одно
// действие (Limits.ActionTime) и ещё lockWait: дольше — другое действие
// агента зависло, и агенту честнее так и сказать. Клиент отказался от вызова
// ctx, пока ждали, — Stopped. Без файла квитанций на чтение (тесты) замка
// нет.
func (c *Core) ActionLock(ctx context.Context) (func(), error) {
	return c.lockFor(ctx, lockWait+c.adapter.Settings().Limits.ActionTime)
}

// lockFor — ActionLock, который ждёт замок не дольше wait.
func (c *Core) lockFor(ctx context.Context, wait time.Duration) (func(), error) {
	st := c.adapter.Settings()
	if st.Receipts.Path == "" {
		return func() {}, nil
	}
	sum := sha256.Sum256([]byte(st.Agent))
	path := st.Receipts.Path + "." + hex.EncodeToString(sum[:8]) + ".lock"
	deadline := time.Now().Add(wait)
	for {
		// Файл замка лежит в каталоге квитанций, а его пишет и тот, у кого
		// ключа нет: подмени он файл другим (или ссылкой), сеансы держали бы
		// замки разных файлов и шли бы разом — мимо счёта пределов (P-252).
		// Замок взят — путь обязан вести к тому же файлу, иначе — заново.
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0o600)
		if err != nil {
			return nil, fmt.Errorf("the lock of the agent's actions could not be opened, so the limits cannot be checked: %w", err)
		}
		for {
			err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
			if err == nil || !errors.Is(err, unix.EWOULDBLOCK) || time.Now().After(deadline) {
				break
			}
			if serr := Stopped(ctx); serr != nil {
				// Клиент отказался, пока вызов ждал замка: действия не будет.
				f.Close()
				return nil, serr
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err != nil {
			f.Close()
			if errors.Is(err, unix.EWOULDBLOCK) {
				return nil, fmt.Errorf("another action of this agent has been running for more than %s: wait for it and do not retry in a loop", wait)
			}
			return nil, fmt.Errorf("the lock of the agent's actions failed, so the limits cannot be checked: %w", err)
		}
		held, herr := f.Stat()
		now, nerr := os.Lstat(path)
		if herr == nil && nerr == nil && held.Mode().IsRegular() && os.SameFile(held, now) {
			return func() { unix.Flock(int(f.Fd()), unix.LOCK_UN); f.Close() }, nil
		}
		f.Close()
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("the lock file of the agent's actions %s keeps being replaced, so the limits cannot be checked", path)
		}
	}
}

// lockWait — сколько ждать замок сверх времени одного действия (в тестах — меньше).
var lockWait = 10 * time.Second
