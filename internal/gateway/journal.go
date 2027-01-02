//go:build unix || windows || js

// Файл квитанций пишется под замком писателей и открывается без перехода по
// ссылке на месте пути. Как это сделать, у каждой системы своё:
// journal_unix.go (flock, O_NOFOLLOW) и journal_windows.go (шлюз esgate
// работает и под Windows, DECISIONS, п. 54). Здесь — общее.

package gateway

// Файл квитанций шлюза. Пишут его шлюзы (esmcp, esundo, esreceipt sign),
// иногда несколько процессов и несколько шлюзов сразу: каждая квитанция
// дописывается под flock и ложится на диск (fsync) до того, как Append
// вернётся. Где цепочка шлюза, Append знает по голове (Head) — состоянию
// шлюза, которое лежит там же, где его ключ, а не рядом с файлом квитанций.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Nikolay1994Kaz/evidencestore/internal/winacl"
)

// Appended — что сделал Append: строка квитанции и что Append встретил в
// файле после прежней квитанции шлюза: Skipped — строк, которые не его
// квитанции; из них Claimed — от его имени с чужой подписью, Stale — его же
// квитанции не новее последней (копии прежних строк или вторая ветвь
// цепочки); Torn — последняя строка была порвана и осталась поломанной;
// TornOwn — порванная последняя строка была своей целой квитанцией, которой
// не хватило перевода строки: она закрыта и осталась звеном; Glued —
// квитанцию склеили с байтами, дописанными без flock, и она записана ещё
// раз; KeyChanged — голову цепочки вёл прежний ключ шлюза, и квитанция —
// первая под новым.
//
// Что Append нашёл в голове (Chain, запись до квитанции): Rewritten —
// квитанция, которую прежний Append положил в голову до строки, а в файле
// её не оказалось (шлюз упал между ними): у шлюза с состоянием она дописана
// перед этой; MaybeCopy — файл с тех пор повернули, и она могла лечь в
// прежний: тогда в новом — её копия. Dropped — seq такой квитанции, которая
// не легла и не дописывается (шлюз без состояния, или цепочку мимо неё
// продолжил писатель без замка цепочки): его берёт следующая. Unsure — seq
// такой квитанции шлюза без состояния, когда файл с тех пор повернули:
// цепочка идёт от неё, и не легла она и в прежний — хранилище покажет
// разрыв. Rebuilt — состояния шлюза не было или оно отстало от цепочки:
// собрано заново по своим квитанциям текущего файла. Unconfirmed —
// квитанция легла, а голову после неё записать не вышло (голова до строки
// уже называет её).
type Appended struct {
	Line       []byte
	Receipt    Receipt
	Skipped    int
	Claimed    int
	Stale      int
	Torn       bool
	TornOwn    bool
	Glued      bool
	KeyChanged bool

	Rewritten   *Receipt
	MaybeCopy   bool
	Dropped     uint64
	Unsure      uint64
	Rebuilt     bool
	Unconfirmed bool
}

// Head — голова цепочки шлюза: его последняя квитанция в файле квитанций,
// квитанция, которая сейчас ложится (Next), и состояние шлюза (State, у
// esmcp — mcpcore). Это состояние шлюза, как его ключ, и лежать оно должно
// там, куда пишет только он (DefaultHead — рядом с ключом). Метку рядом с
// файлом квитанций подкладывал тот, кто пишет в его каталог без ключа:
// раздваивал цепочку, останавливал шлюз (seq у предела), затирал через
// ссылку его файлы (R1-1, R1-2, R1-3 второго захода). Порядок записи — в
// chain.go.
type Head struct {
	Receipts string `json:"receipts"` // файл квитанций, абсолютный путь
	Gateway  string `json:"gateway"`
	Key      string `json:"key"` // открытый ключ шлюза, hex
	Seq      uint64 `json:"seq"`
	Hash     string `json:"hash"`
	End      int64  `json:"end"` // подсказка: место сразу за строкой квитанции в файле
	Next     *Next  `json:"next,omitempty"`
	// StateBase — состояние велико для головы (states.go): основа — в файле
	// рядом (StateFile), по квитанцию с этим хэшем. StatePart — часть поверх
	// неё, по квитанцию с хэшем PartOf: она — последняя по голове. StateSum —
	// сколько байт частей записано после основы.
	StateBase string          `json:"state_base,omitempty"`
	StateSum  int             `json:"state_sum,omitempty"`
	PartOf    string          `json:"part_of,omitempty"`
	StatePart json.RawMessage `json:"state_part,omitempty"`
	// State — состояние шлюза (Chain.Fold), собранное по квитанцию с хэшем
	// StateOf включительно: она — последняя по голове (Next или Hash), иначе
	// состояние отстало (голову писала версия без состояния).
	State   json.RawMessage `json:"state,omitempty"`
	StateOf string          `json:"state_of,omitempty"`
	// now — состояние из основы и части, каким его уже собрал процесс.
	now known
}

// DefaultHead — файл головы цепочки шлюза name в файле квитанций receipts:
// рядом с ключом keyPath, свой у каждой пары «файл, шлюз».
func DefaultHead(keyPath, receipts, name string) string {
	abs, err := filepath.Abs(receipts)
	if err != nil {
		abs = receipts
	}
	sum := sha256.Sum256([]byte(abs + "\x00" + name))
	return keyPath + ".head-" + hex.EncodeToString(sum[:8])
}

// Append — AppendHead без головы: цепочка — по файлу (fallbackHead) при
// каждой квитанции. Для тестов и шлюзов, у которых своего каталога нет;
// шлюзы продукта ведут голову.
func Append(path string, key ed25519.PrivateKey, name string, d Draft) (Appended, error) {
	return AppendHead(path, "", key, name, d)
}

// tornTail — файл не пуст и кончается не переводом строки.
func tornTail(f *os.File) (bool, error) {
	st, err := f.Stat()
	if err != nil || st.Size() == 0 {
		return false, err
	}
	one := make([]byte, 1)
	if _, err := f.ReadAt(one, st.Size()-1); err != nil {
		return false, err
	}
	return one[0] != '\n', nil
}

// maxHead — больше файл головы быть не может: квитанция, которая ложится
// (Next.Line, до MaxReceiptLen), и состояние шлюза. Версии до 08.12 читали
// не больше 4 КиБ и голову с состоянием побольше называют чужой: отказ, а не
// раздвоенная цепочка.
const maxHead = 8 << 20

// readHead читает голову цепочки; ok == false — головы нет (raw — её байты,
// когда файл есть). Не обычный файл (ссылка, FIFO) или файл больше головы —
// ошибка: голову пишет только шлюз.
func readHead(path string) (h Head, raw []byte, ok bool, err error) {
	f, err := openFile(path, os.O_RDONLY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return h, nil, false, nil
	}
	if err != nil {
		return h, nil, false, fmt.Errorf("gateway: the head of the chain %s: %w", path, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return h, nil, false, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxHead {
		return h, nil, false, fmt.Errorf("gateway: the head of the chain %s is not a file of the gateway (%s, %d bytes)", path, fi.Mode().Type(), fi.Size())
	}
	// Место — сразу под весь файл: io.ReadAll растил бы его по частям.
	buf := bytes.NewBuffer(make([]byte, 0, fi.Size()+bytes.MinRead))
	if _, err := buf.ReadFrom(io.LimitReader(f, maxHead+1)); err != nil {
		return h, nil, false, err
	}
	data := buf.Bytes()
	if h, ok := seenHeads.Find(path, data); ok {
		return h, data, true, nil
	}
	if parsedHead != nil {
		parsedHead()
	}
	if err := json.Unmarshal(data, &h); err != nil {
		return Head{}, data, false, nil // недописанная голова после падения: цепочка — по файлу
	}
	noteHead(path, data, h)
	return h, data, true, nil
}

// OpenReceipts открывает файл квитанций шлюза: только сам файл, а не ссылку
// на месте его пути, и только обычный файл. Каталог квитанций пишет и тот, у
// кого ключа нет: ссылка на месте файла уводила квитанции шлюза в чужой файл
// (в голову цепочки, в /tmp контейнера), а Append говорил «записано», и SQL
// агента шёл без намерения, которое увидит сборщик (R1-4 третьего захода).
// Читатели файла (счёт пределов, сборщик) открывают его так же.
func OpenReceipts(path string, flag int, perm os.FileMode) (*os.File, error) {
	f, err := openFile(path, flag, perm)
	if isLink(err) {
		return nil, fmt.Errorf("the receipts file %s is a symbolic link: give the path of the file itself", path)
	}
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = fmt.Errorf("the receipts file %s is not a regular file (%s)", path, fi.Mode().Type())
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// CheckHead — голову цепочки по пути head шлюз сможет вести, и она не в
// каталоге файла квитанций receipts: она обычный файл (или её ещё нет), а в
// её каталоге он может создать и заменить файл. Шлюзы проверяют это при
// запуске: голова по умолчанию — рядом с ключом, а каталог ключа часто только
// для чтения, и иначе шлюз узнал бы это на первом действии и отказывал бы на
// каждом. Каталог квитанций пишет и тот, у кого ключа нет: голову там он
// подменял — шлюз останавливался на «the chain has reached seq …» или
// раздваивал цепочку (T-5 третьего захода: ключ и квитанции в одном каталоге).
func CheckHead(head, receipts string) error {
	if sameDir(head, receipts) {
		return fmt.Errorf("the head of the gateway's chain %s lies in the directory of the receipts file %s: whoever writes receipts there without the key can rewrite it; "+
			"keep the head (\"head\", by default next to the key) where only the gateway writes", head, receipts)
	}
	if _, _, _, err := readHead(head); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(head), "."+filepath.Base(head)+".check-*")
	if err != nil {
		return fmt.Errorf("the head of the gateway's chain %s cannot be written: %w; the gateway keeps it next to its key unless \"head\" says where — "+
			"give it a file that only the gateway writes, not in the receipts directory", head, err)
	}
	f.Close()
	return os.Remove(f.Name())
}

// sameDir — файлы a и b в одном каталоге (по настоящему пути каталога).
func sameDir(a, b string) bool {
	dir := func(p string) string {
		d, err := filepath.Abs(filepath.Dir(p))
		if err != nil {
			return filepath.Dir(p)
		}
		if r, err := filepath.EvalSymlinks(d); err == nil {
			return r
		}
		return d
	}
	return dir(a) == dir(b)
}

// writeHead заменяет голову целиком: временный файл (свой, O_EXCL),
// fsync, переименование; durable — и fsync каталога: переименование на
// диске до того, как writeHead вернётся.
func writeHead(path string, h Head, durable bool) error {
	data, err := h.bytes()
	if err != nil {
		return err
	}
	if err := writeRaw(path, data, durable); err != nil {
		return err
	}
	noteHead(path, data, h)
	return nil
}

// writeRaw — writeHead готовыми байтами.
func writeRaw(path string, data []byte, durable bool) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = replace(tmp.Name(), path)
	}
	if err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if durable {
		return syncDir(filepath.Dir(path))
	}
	return nil
}

// swept — головы, у которых этот процесс уже прибрал (sweep).
var swept sync.Map

// sweep убирает временные файлы writeRaw, которые оставил убитый процесс: kill
// -9 посреди записи головы или состояния бросал копию рядом с ключом навсегда,
// до нескольких мегабайт каждую (P-1041). Зовётся под замком цепочки, а пишут
// их только под ним: файла живого писателя среди них нет. Пробный файл
// CheckHead (.check-…) пишется без замка, и его не трогает; раз за процесс на
// голову.
func sweep(head string) {
	if _, done := swept.LoadOrStore(head, true); done {
		return
	}
	dir, base := filepath.Dir(head), "."+filepath.Base(head)+"."
	entries, err := os.ReadDir(dir)
	if err != nil {
		return // список каталога ключа бывает закрыт
	}
	for _, e := range entries {
		n, ok := strings.CutPrefix(e.Name(), base)
		n = strings.TrimPrefix(n, "state.")
		if ok && n != "" && strings.Trim(n, "0123456789") == "" && e.Type().IsRegular() {
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// chainScan ищет последнюю квитанцию шлюза name, подписанную ключом pub.
type chainScan struct {
	name   string
	pub    ed25519.PublicKey
	needle []byte       // "gateway":"<имя>": без него строка не его — и не разбирается
	cur    *receiptLink // последняя своя квитанция; nil — своих нет
	last   Receipt      // она же целиком, когда её нашли fallbackHead или tornOwn
	// counting — строки после головы считаются в Skipped, Claimed, Stale;
	// без места головы в файле (файл обрезан или заменён) прежние свои
	// строки — история, а не копии.
	counting bool
	// end — место сразу за строкой cur, когда его знает чтение вперёд (0 —
	// не знает): подсказка головы (Head.End).
	end int64

	skipped, claimed, stale int
}

func newChainScan(name string, pub ed25519.PublicKey) chainScan {
	return chainScan{name: name, pub: pub, needle: []byte(`"gateway":"` + name + `"`)}
}

// endsAt — строка, которая кончается в h.End, — квитанция шлюза с её seq и
// хэшем: читать вперёд можно от этого места.
func (c *chainScan) endsAt(f *os.File, h Head, size int64) bool {
	if h.End <= 0 || h.End > size {
		return false
	}
	one := make([]byte, 1)
	if _, err := f.ReadAt(one, h.End-1); err != nil || one[0] != '\n' {
		return false
	}
	lines := backLines{f: f, pos: h.End - 1}
	line, ok, err := lines.next()
	if err != nil || !ok || lines.long {
		return false
	}
	r, own, _ := c.own(line)
	return own && r.Seq == h.Seq && r.Hash == h.Hash
}

// scan идёт по строкам файла от from до size вперёд и двигает цепочку только
// по сцепке: своя квитанция с seq на один больше и prev — хэш последней, или
// метка о сервере, поднятом из копии (её номер не следующий): голова за ней могла
// и не записаться (Restart).
func (c *chainScan) scan(f *os.File, from, size int64) error {
	_, err := ReadLines(f, from, size, func(line []byte, end int64, long bool) {
		if long {
			c.count(true, false, false)
			return
		}
		r, own, claimed := c.own(line)
		switch {
		case !own:
			c.count(len(bytes.TrimSpace(line)) > 0, claimed, false)
		case c.cur == nil || r.Prev == c.cur.hash && (r.Seq == c.cur.seq+1 || isMark(r)):
			c.take(r)
			c.end = end
		default:
			c.count(true, false, true)
		}
	})
	return err
}

func (c *chainScan) count(skipped, claimed, stale bool) {
	if !c.counting {
		return
	}
	if skipped {
		c.skipped++
	}
	if claimed {
		c.claimed++
	}
	if stale {
		c.stale++
	}
}

// fallbackHead — головы нет: последняя квитанция шлюза с большим seq среди
// своих строк от конца файла до первой своей и ещё на fallbackSpan байт
// раньше неё. Копия прежней строки в конце так не становится последней: её
// настоящая преемница — раньше, в пределах окна.
func (c *chainScan) fallbackHead(f *os.File, size int64) error {
	if size == 0 {
		return nil
	}
	c.counting = true
	lines := backLines{f: f, pos: size}
	if torn, err := tornTail(f); err != nil {
		return err
	} else if !torn {
		lines.pos = size - 1
	} else if _, _, err := lines.next(); err != nil { // обрывок — не строка
		return err
	}
	var bestAt int64
	for {
		line, ok, err := lines.next()
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}
		r, own, claimed := Receipt{}, false, false
		if !lines.long {
			r, own, claimed = c.own(line)
		}
		switch {
		case !own && c.cur == nil:
			// Строки после последней своей — в счёт, как у Append.
			c.count(lines.long || len(bytes.TrimSpace(line)) > 0, claimed, false)
		case !own:
		case c.cur == nil:
			c.cur, c.last, bestAt, c.end = &receiptLink{hash: r.Hash, seq: r.Seq}, r, lines.pos, 0
		case r.Seq > c.cur.seq:
			// Своя квитанция новее найденной в конце: та — копия прежней.
			c.cur, c.last = &receiptLink{hash: r.Hash, seq: r.Seq}, r
			c.stale++
		}
		if c.cur != nil && bestAt-lines.pos > fallbackSpan {
			return nil
		}
	}
}

// fallbackSpan — сколько байт раньше последней своей строки fallbackHead
// ищет квитанцию новее неё.
const fallbackSpan = 4 << 20

// own — строка — квитанция шлюза c.name с подписью его ключа; claimed —
// строка от его имени с другой подписью (или без неё).
func (c *chainScan) own(line []byte) (r Receipt, own, claimed bool) {
	if !bytes.Contains(line, c.needle) {
		return Receipt{}, false, false // не его: чужой шлюз или мусор, разбирать незачем (R1-6)
	}
	r, _ = ParseReceipt(line)
	switch {
	case r.Gateway != c.name:
		return r, false, false
	case r.Seq == 0 || r.Prev == "" || r.Verify(c.pub) != nil:
		return r, false, true
	}
	return r, true, false
}

// take — своя квитанция r стала последней; счёт строк после неё — заново.
// tornOwn — порванная последняя строка файла размера size — своя целая
// квитанция, сцепленная с цепочкой: тогда цепочка идёт от неё.
func (c *chainScan) tornOwn(f *os.File, size int64) (bool, error) {
	from := max(0, size-int64(MaxReceiptLen)-1)
	tail := make([]byte, size-from)
	if _, err := f.ReadAt(tail, from); err != nil {
		return false, err
	}
	i := bytes.LastIndexByte(tail, '\n')
	if i < 0 && from > 0 {
		return false, nil // длиннее любой квитанции
	}
	r, own, _ := c.own(tail[i+1:])
	if !own || c.cur != nil && (r.Seq != c.cur.seq+1 || r.Prev != c.cur.hash) {
		return false, nil
	}
	c.take(r)
	c.last, c.end = r, 0
	return true, nil
}

func (c *chainScan) take(r Receipt) {
	c.cur = &receiptLink{hash: r.Hash, seq: r.Seq}
	c.skipped, c.claimed, c.stale = 0, 0, 0
}

// ReadLines отдаёт строки файла f от from до size кусками: строка длиннее
// любой квитанции отдаётся один раз как long, без байтов, — память не растёт
// с тем, что дописали в файл. end — место сразу за строкой. Обрывок без
// перевода строки в конце не отдаётся: его дописывают или он порван; done —
// место сразу за последней отданной строкой.
func ReadLines(f *os.File, from, size int64, each func(line []byte, end int64, long bool)) (done int64, err error) {
	done = from
	if from >= size {
		return done, nil // после головы дописывать некому: так почти всегда
	}
	buf := make([]byte, min(1<<20, size-from))
	var partial []byte
	long := false
	for off := from; off < size; {
		// Дыра разреженного файла (truncate -s +1T места не занимает) — нули:
		// ни перевода строки, ни квитанции, продолжение длинной строки. Читать
		// её — минуты на каждый Append под flock и в потоке сборщика (R1-5
		// третьего захода): она перешагивается.
		if data, ok := NextData(f, off, size); ok && data > off {
			off, partial, long = data, nil, true
			continue
		} else if !ok {
			break // до конца файла — дыра
		}
		n := int64(len(buf))
		if size-off < n {
			n = size - off
		}
		got, err := f.ReadAt(buf[:n], off)
		if err != nil && !errors.Is(err, io.EOF) {
			return done, err
		}
		if got == 0 {
			break
		}
		off += int64(got)
		data := buf[:got]
		for len(data) > 0 {
			i := bytes.IndexByte(data, '\n')
			if i < 0 {
				if !long {
					partial = append(partial, data...)
					if len(partial) > 2*MaxReceiptLen {
						partial, long = nil, true
					}
				}
				break
			}
			end := off - int64(len(data)) + int64(i) + 1
			if long {
				each(nil, end, true)
				long = false
			} else {
				each(append(partial, data[:i]...), end, false)
			}
			partial, done = partial[:0], end
			data = data[i+1:]
		}
	}
	return done, nil
}

// beforeWrite — для тестов: зовётся между проверкой хвоста и записью, там,
// где писатель без flock вклинивается (T-5).
var beforeWrite func(path string)

// syncFile — сброс файла квитанций на диск, writeFile — запись в него,
// truncateFile — обрезка; тесты подменяют их отказами.
var (
	syncFile     = (*os.File).Sync
	writeFile    = (*os.File).Write
	truncateFile = truncateTo
)

// undoWrite отрезает n байт, которые запись дописала к файлу размера size, —
// если после неё в файл никто не писал.
func undoWrite(f *os.File, path string, size, n int64) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.Size() != size+n {
		return fmt.Errorf("gateway: %s holds %d bytes, not %d: someone else wrote to it", path, st.Size(), size+n)
	}
	return truncateFile(f, path, size)
}

// gluedBefore — перед только что дописанными n байтами (запись кончается на
// writeEnd) стоит не перевод строки: строка склеилась с чужими байтами.
func gluedBefore(f *os.File, n int64) (bool, error) {
	end, err := writeEnd(f)
	if err != nil {
		return false, err
	}
	start := end - n
	if start <= 0 {
		return false, nil
	}
	one := make([]byte, 1)
	if _, err := f.ReadAt(one, start-1); err != nil {
		return false, err
	}
	return one[0] != '\n', nil
}

// backLines читает строки файла с конца. pos — где кончаются ещё не
// прочитанные байты; buf — прочитанные, но не отданные; long — отданная
// строка длиннее любой квитанции, её байты не отданы.
type backLines struct {
	f    *os.File
	pos  int64
	buf  []byte
	done bool
	long bool
}

func (b *backLines) next() ([]byte, bool, error) {
	b.long = false
	skipping := false
	for {
		if i := bytes.LastIndexByte(b.buf, '\n'); i >= 0 {
			line := b.buf[i+1:]
			b.buf = b.buf[:i]
			if skipping {
				b.long = true
				return nil, true, nil
			}
			return line, true, nil
		}
		if b.pos == 0 {
			if b.done {
				return nil, false, nil
			}
			b.done = true
			if skipping {
				b.long = true
				return nil, true, nil
			}
			return b.buf, true, nil
		}
		n := min(int64(64<<10), b.pos)
		chunk := make([]byte, n, int(n)+len(b.buf))
		if _, err := b.f.ReadAt(chunk, b.pos-n); err != nil {
			return nil, false, err
		}
		b.pos -= n
		if skipping {
			b.buf = chunk
		} else {
			b.buf = append(chunk, b.buf...)
		}
		if !skipping && len(b.buf) > 2*MaxReceiptLen && bytes.LastIndexByte(b.buf, '\n') < 0 {
			// Строка длиннее любой квитанции (R2-7): её байты не копятся,
			// строка отдаётся как long, и чтение идёт дальше.
			skipping, b.buf = true, nil
		}
	}
}

// ErrKeyExposed — ключ шлюза открыт кому угодно на машине (P-425;
// проверяется под Windows, internal/winacl).
var ErrKeyExposed = winacl.ErrOpen

// GenerateKey пишет новый ключ шлюза в path (PKCS#8 PEM; права 0600, под
// Windows — свой список доступа: создатель, SYSTEM, администраторы) и
// отдаёт открытый. Файл, который уже есть, не трогается: чужой ключ,
// перезаписанный по ошибке, — потерянная цепочка.
func GenerateKey(path string) (ed25519.PublicKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	f, err := winacl.CreateExcl(path)
	if err != nil {
		return nil, err
	}
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return nil, err
	}
	return pub, f.Close()
}

// LoadKey читает ключ шлюза (PKCS#8 PEM, Ed25519). Под Windows ключ,
// открытый всем пользователям машины или домена, не читается: ошибка
// ErrKeyExposed (P-425).
func LoadKey(path string) (ed25519.PrivateKey, error) {
	if err := winacl.Check(path, "whoever reads it signs receipts as this gateway"); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%s: not a PKCS#8 PEM private key (esreceipt keygen writes one)", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	key, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an Ed25519 key", path)
	}
	return key, nil
}

// ValidName — годится ли s в имя шлюза (поле gateway квитанции).
func ValidName(s string) bool { return validName(s, MaxGatewayName) }
