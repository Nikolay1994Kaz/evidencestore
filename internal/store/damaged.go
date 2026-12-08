package store

// Записи журнала улик, которые не те, что под их листьями (DECISIONS, п. 90):
// запись изменена (кадр цел, отпечаток другой) или не читается (кадр
// испорчен, а за испорченным местом журнал нашёл запись, которую знает
// цепь). Подъём находит такие записи все разом и без слова оператора не
// стартует. Со словом (evidencestore exclude) — стартует без них: каждое
// исключение ложится в цепь событием 14, дальше запуск слова не ждёт, а
// пакет, которому нужна такая запись, — отказ ErrExcluded.

import (
	"cmp"
	"errors"
	"fmt"
	"iter"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Nikolay1994Kaz/evidencestore/internal/auditchain"
	"github.com/Nikolay1994Kaz/evidencestore/internal/config"
	"github.com/Nikolay1994Kaz/evidencestore/internal/evidence"
	"github.com/Nikolay1994Kaz/evidencestore/internal/evlog"
	"github.com/Nikolay1994Kaz/evidencestore/internal/proof"
)

// ErrExcluded — запись исключена по слову оператора: на диске она не та, что
// под её листом. Пакет, которому нужна её улика, не собрать.
var ErrExcluded = errors.New("store: the evidence record is excluded: on disk it is not the one its chain leaf holds")

// Что нашлось на месте записи (DamagedRecord.Found).
const (
	foundChanged    = "changed"    // кадр цел, отпечаток не тот, что в листе
	foundUnreadable = "unreadable" // кадр не читается
)

// DamagedRecord — запись журнала улик, которая не та, что под её листом.
// Источник, номер и время приёма — из листа: заголовку на диске верить
// нельзя.
type DamagedRecord struct {
	Position   uint64    `json:"position"`
	Source     string    `json:"source"`
	Seq        uint64    `json:"seq"`
	ReceivedAt time.Time `json:"received_at"`
	Found      string    `json:"found"`            // changed | unreadable
	Detail     string    `json:"detail,omitempty"` // отпечаток на диске или почему кадр не читается
	leaf       [32]byte  // отпечаток в листе
	digest     [32]byte  // отпечаток записи на диске (changed)
}

func (d DamagedRecord) String() string {
	return fmt.Sprintf("position %d (%s/%d, received %s): %s, %s", d.Position, d.Source, d.Seq, d.ReceivedAt.UTC().Format(time.RFC3339Nano), d.Found, d.Detail)
}

// DamagedError — отказ запуска: записи, которые не те, что под их листьями,
// и о которых нет слова оператора.
type DamagedError struct {
	Records []DamagedRecord
}

// listedDamaged — столько записей отказ называет поимённо; все перечисляет
// evidencestore exclude без -positions.
const listedDamaged = 20

func (e *DamagedError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%v: ", ErrEvidenceChanged)
	for i, d := range e.Records {
		if i == listedDamaged {
			fmt.Fprintf(&b, "; and %d more (`evidencestore exclude -config <file>` lists every one)", len(e.Records)-i)
			break
		}
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString(d.String())
	}
	pos := make([]uint64, len(e.Records))
	for i, d := range e.Records {
		pos[i] = d.Position
	}
	fmt.Fprintf(&b, ". Restore data_dir from a copy taken before the damage, if there is one, and keep this one for the investigation. Without a copy, `evidencestore exclude -config <file> -positions %s -by <name>` starts the store without these records: the chain records each exclusion, proofs that need these records are refused, and the rest is served as before", FormatPositions(pos))
	return b.String()
}

// Unwrap: изменённая запись — ErrEvidenceChanged; нечитаемая — ещё и
// evlog.ErrCorrupt, как отказ журнала до п. 90.
func (e *DamagedError) Unwrap() []error {
	out := []error{ErrEvidenceChanged}
	for _, d := range e.Records {
		if d.Found == foundUnreadable {
			return append(out, evlog.ErrCorrupt)
		}
	}
	return out
}

// FormatPositions — позиции через запятую, подряд идущие — отрезком «a-b»
// (так их принимает evidencestore exclude -positions).
func FormatPositions(pos []uint64) string {
	pos = slices.Clone(pos)
	slices.Sort(pos)
	pos = slices.Compact(pos)
	var parts []string
	for i := 0; i < len(pos); {
		j := i
		for j+1 < len(pos) && pos[j+1] == pos[j]+1 {
			j++
		}
		if j > i {
			parts = append(parts, fmt.Sprintf("%d-%d", pos[i], pos[j]))
		} else {
			parts = append(parts, strconv.FormatUint(pos[i], 10))
		}
		i = j + 1
	}
	return strings.Join(parts, ",")
}

// ParsePositions разбирает список позиций FormatPositions.
func ParsePositions(s string) ([]uint64, error) {
	var out []uint64
	for part := range strings.SplitSeq(s, ",") {
		part = strings.TrimSpace(part)
		lo, hi, isRange := strings.Cut(part, "-")
		from, err := strconv.ParseUint(lo, 10, 64)
		if err != nil || from == 0 {
			return nil, fmt.Errorf("bad position %q", part)
		}
		to := from
		if isRange {
			if to, err = strconv.ParseUint(hi, 10, 64); err != nil || to < from {
				return nil, fmt.Errorf("bad range %q", part)
			}
		}
		if to-from >= maxLost {
			return nil, fmt.Errorf("range %q is longer than %d positions", part, maxLost)
		}
		for p := from; p <= to; p++ {
			out = append(out, p)
		}
	}
	return out, nil
}

// exclusionEvent — событие 14 в цепи: запись исключена по слову оператора.
// Scope листа — источник, Subject — номер.
type exclusionEvent struct {
	Position   uint64 `json:"position"`
	ReceivedAt int64  `json:"received_at"`            // время приёма в листе, UnixNano
	LeafDigest string `json:"leaf_digest"`            // отпечаток в листе, hex
	Found      string `json:"found"`                  // changed | unreadable
	Digest     string `json:"found_digest,omitempty"` // отпечаток записи на диске (changed), hex
	Detail     string `json:"detail,omitempty"`
	By         string `json:"by"` // кто дал слово
}

// maxLost — больше записей за одним испорченным местом подъём не ищет: дальше
// нашлась бы, скорее всего, запись не из цепи (или случайный кадр), а перечень
// растёт с каждой. Столько же — самый длинный отрезок в -positions.
const maxLost = 1 << 20

// leafCheck — сверка журнала улик с листьями цепи при подъёме (P-47): записи
// журнала приходят по порядку, листья улик лежат в том же порядке (onCommit,
// догон при подъёме), и сверке хватает одного прохода рядом с разбором
// журнала: в памяти — только листья, взятые вперёд у испорченного места.
// Листья под звеньями уже сверены с корнями в scanChain. Запись, изменённую
// на диске вместе с CRC кадра, иначе показал бы только esverify, да и то если
// кто-то проверит пакет именно этой записи.
type leafCheck struct {
	next    func() (auditchain.Leaf, error, bool)
	stop    func()
	scanErr error
	queue   []evLeaf // листья, взятые вперёд: позиции подряд с первой ещё не сверенной
	ended   bool     // листья улик кончились
	err     error    // отказ внутри skip: журнал о нём не знает
	damaged []DamagedRecord
}

// evLeaf — что подъёму нужно от листа улики.
type evLeaf struct {
	pos    uint64
	digest [32]byte
	source string
	seq    string
	at     int64
}

func (s *Store) leafCheck() *leafCheck {
	c := &leafCheck{}
	leaves := func(yield func(auditchain.Leaf, error) bool) {
		errStop := errors.New("stop")
		err := auditchain.ScanLeaves(s.chainDir, func(_ uint64, l auditchain.Leaf) error {
			if l.Type == auditchain.EventEvidence && !yield(l, nil) {
				return errStop
			}
			return nil
		})
		if err != nil && !errors.Is(err, errStop) {
			c.scanErr = err
		}
	}
	c.next, c.stop = iter.Pull2(leaves)
	return c
}

// peek — i-й лист от первого ещё не сверенного; false — листьев столько нет.
func (c *leafCheck) peek(i int) (evLeaf, bool, error) {
	for len(c.queue) <= i && !c.ended {
		l, _, ok := c.next()
		if !ok {
			c.ended = true
			if c.scanErr != nil {
				return evLeaf{}, false, c.scanErr
			}
			break
		}
		pos, digest, err := proof.ParseEvidenceLeaf(l)
		if err != nil {
			return evLeaf{}, false, err
		}
		c.queue = append(c.queue, evLeaf{pos: pos, digest: digest, source: l.Scope, seq: l.Subject, at: l.UnixNano})
	}
	if i < len(c.queue) {
		return c.queue[i], true, nil
	}
	return evLeaf{}, false, nil
}

// take — первые n листьев очереди: они сверены.
func (c *leafCheck) take(n int) []evLeaf {
	out := c.queue[:n:n]
	c.queue = c.queue[n:]
	return out
}

// record сверяет запись журнала на позиции pos с её листом. false — запись не
// та (изменена): она в damaged, в индекс её кладёт settleDamaged по листу.
func (c *leafCheck) record(pos uint64, digest [32]byte) (bool, error) {
	l, ok, err := c.peek(0)
	switch {
	case err != nil:
		return false, err
	case !ok || l.pos != pos:
		return false, fmt.Errorf("%w: no chain leaf for position %d", ErrEvidenceChanged, pos)
	}
	c.take(1)
	if l.digest != digest {
		c.damaged = append(c.damaged, damagedAt(l, foundChanged, fmt.Sprintf("the record on disk has digest %x", digest), digest))
		return false, nil
	}
	return true, nil
}

// skip — испорченное место журнала (evlog.Options.Damaged): какие листья лежат
// на его позициях. Для записи Found ищется лист с её отпечатком не дальше Most
// позиций, листья перед ним — записи испорченного места; не нашёлся — не та
// запись (журнал предложит следующую), листья остаются в очереди. Без Found
// место кончается перед End. Кадр с целой длиной (Single) — ровно одна
// позиция: запись за ним — следующая, и если его лист в цепи последний, она —
// из хвоста, ещё не легшего в цепь (так и в конце последнего сегмента). Не
// сходится — false.
func (c *leafCheck) skip(d evlog.Damage) (uint64, bool) {
	first, ok, err := c.peek(0)
	if err != nil {
		c.err = err
		return 0, false
	}
	if !ok || first.pos != d.From {
		return 0, false
	}
	most := int(min(d.Most, maxLost))
	// lastLeaf — лист места последний в цепи: за ним листьев нет.
	lastLeaf := func() (bool, bool) {
		_, more, err := c.peek(1)
		if err != nil {
			c.err = err
			return false, false
		}
		return !more, true
	}
	k := 0 // позиций за местом
	switch {
	case d.Found != nil:
		want := evidence.Digest(d.Found)
		for i := 1; i <= most; i++ {
			l, ok, err := c.peek(i)
			if err != nil {
				c.err = err
				return 0, false
			}
			if !ok || l.pos != d.From+uint64(i) {
				break
			}
			if l.digest == want {
				k = i
				break
			}
		}
		if k == 0 && d.Single {
			last, ok := lastLeaf()
			if !ok || !last {
				return 0, false
			}
			k = 1
		}
	case d.End != 0:
		if d.End-d.From > uint64(most) {
			return 0, false
		}
		k = int(d.End - d.From)
		if l, ok, err := c.peek(k - 1); err != nil || !ok || l.pos != d.End-1 {
			if err != nil {
				c.err = err
			}
			return 0, false
		}
	case d.Single:
		last, ok := lastLeaf()
		if !ok || !last {
			return 0, false
		}
		k = 1
	}
	if k == 0 {
		return 0, false
	}
	for i, l := range c.take(k) {
		detail := d.Why.Error()
		if i > 0 {
			detail = fmt.Sprintf("in the damaged stretch of the log that starts at position %d (%v)", d.From, d.Why)
		}
		c.damaged = append(c.damaged, damagedAt(l, foundUnreadable, detail, [32]byte{}))
	}
	return d.From + uint64(k), true
}

func damagedAt(l evLeaf, found, detail string, digest [32]byte) DamagedRecord {
	seq, _ := strconv.ParseUint(l.seq, 10, 64)
	return DamagedRecord{
		Position: l.pos, Source: l.source, Seq: seq, ReceivedAt: time.Unix(0, l.at).UTC(),
		Found: found, Detail: detail, leaf: l.digest, digest: digest,
	}
}

// settleDamaged решает о записях, которые не те, что под их листьями: прежде
// исключённые (событие 14 в цепи) остаются исключёнными; названные словом
// оператора (Options.Exclude) исключаются теперь; о прочих — отказ запуска
// (*DamagedError). Позиция из слова, которой среди них нет, — тоже отказ:
// опечатка не исключает ничего. Исключённые ложатся в индекс по листу, и их
// номера остаются занятыми. Отдаёт исключаемые теперь.
func (s *Store) settleDamaged(found []DamagedRecord, prior map[uint64]bool) ([]DamagedRecord, error) {
	word := map[uint64]bool{}
	for _, p := range s.exclude {
		word[p] = true
	}
	var fresh, open []DamagedRecord
	seen := map[uint64]bool{}
	for _, d := range found {
		switch {
		case prior[d.Position]:
		case word[d.Position]:
			fresh = append(fresh, d)
		default:
			open = append(open, d)
		}
		seen[d.Position] = true
		delete(word, d.Position)
	}
	if len(word) > 0 {
		stray := make([]uint64, 0, len(word))
		for p := range word {
			stray = append(stray, p)
		}
		return nil, fmt.Errorf("store: positions %s are named for exclusion, but their records match their chain leaves or lie past the chain: nothing is excluded; name only positions the start lists", FormatPositions(stray))
	}
	if len(open) > 0 {
		return nil, &DamagedError{Records: open}
	}
	var back []uint64
	for p := range prior {
		if !seen[p] {
			back = append(back, p)
		}
	}
	if len(back) > 0 {
		// Запись, исключённая прежде, снова цела (data_dir подняли из копии):
		// она сверена с листом и выдаётся, а событие в цепи остаётся историей.
		s.log.Warn("evidence records excluded earlier read intact again (data_dir restored from a copy?): they are served again", "positions", FormatPositions(back))
	}
	s.excluded = make(map[uint64]DamagedRecord, len(found))
	for _, d := range found {
		s.excluded[d.Position] = d
		s.indexRecord(evidence.Header{Source: d.Source, Seq: d.Seq, ReceivedAt: d.ReceivedAt.UnixNano()}, d.Position)
	}
	return fresh, nil
}

// appendExclusions кладёт в цепь события исключения записей, названных
// словом оператора при этом запуске.
func (s *Store) appendExclusions(fresh []DamagedRecord) {
	for _, d := range fresh {
		ev := exclusionEvent{
			Position: d.Position, ReceivedAt: d.ReceivedAt.UnixNano(), LeafDigest: fmt.Sprintf("%x", d.leaf),
			Found: d.Found, Detail: d.Detail, By: s.excludeBy,
		}
		if d.Found == foundChanged {
			ev.Digest = fmt.Sprintf("%x", d.digest)
		}
		s.appendJSONEvent(auditchain.EventExcluded, d.Source, strconv.FormatUint(d.Seq, 10), ev)
		s.log.Warn("evidence record excluded by the operator's word", "position", d.Position, "source", d.Source, "seq", d.Seq, "found", d.Found, "by", s.excludeBy)
	}
	if n := len(s.excluded); n > 0 {
		s.log.Warn("evidence records are excluded (on disk they are not the ones their chain leaves hold): proofs that need them are refused", "records", n)
	}
}

// excludedErr — отказ выдать запись на позиции pos, если она исключена.
// s.excluded пишется только при подъёме, дальше только читается.
func (s *Store) excludedErr(pos uint64) error {
	d, ok := s.excluded[pos]
	if !ok {
		return nil
	}
	return fmt.Errorf("%w: %s/%d (position %d, received %s) is %s; its leaf and the exclusion event stay in the chain: a bundle that needs no evidence of it (a window bundle without -source, a source bundle without -dek) proves the chain over it, and windows that do not cover its receive time are not affected",
		ErrExcluded, d.Source, d.Seq, d.Position, d.ReceivedAt.Format(time.RFC3339Nano), d.Found)
}

// Excluded — записи, исключённые по слову оператора, по порядку позиций.
func (s *Store) Excluded() []DamagedRecord {
	out := make([]DamagedRecord, 0, len(s.excluded))
	for _, d := range s.excluded {
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b DamagedRecord) int { return cmp.Compare(a.Position, b.Position) })
	return out
}

// checkWord — у слова оператора есть кто его дал: имя ложится в цепь с каждым
// исключением.
func checkWord(opt Options) error {
	if len(opt.Exclude) == 0 {
		return nil
	}
	if by := strings.TrimSpace(opt.ExcludeBy); by == "" || len(by) > 256 || !utf8.ValidString(by) {
		return errors.New("store: the word to exclude records names who gives it: 1 to 256 bytes of UTF-8")
	}
	return nil
}

// errChecked — подъём для CheckEvidence дошёл до решения о записях и дальше
// не идёт: в цепь ничего не пишется.
var errChecked = errors.New("store: evidence check done")

// CheckEvidence сверяет журнал улик с цепью, как подъём, и ничего не пишет в
// цепь (evidencestore exclude без -positions): *DamagedError — записи, которые
// не те, что под их листьями, и ещё не исключены; nil — таких нет.
func CheckEvidence(cfg *config.Config, opt Options) error {
	opt.NoBackground = true
	opt.checkOnly = true
	opt.Exclude, opt.ExcludeBy = nil, ""
	s, err := Open(cfg, opt)
	if errors.Is(err, errChecked) {
		return nil
	}
	if err == nil {
		return s.Close()
	}
	return err
}
