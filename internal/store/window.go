package store

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/Nikolay1994Kaz/evidencestore/internal/auditchain"
	"github.com/Nikolay1994Kaz/evidencestore/internal/evidence"
	"github.com/Nikolay1994Kaz/evidencestore/internal/keyring"
	"github.com/Nikolay1994Kaz/evidencestore/internal/proof"
)

// ErrWindow — пакет за окно не собрать: окно задано неверно, верхней метки
// ещё нет или листьев больше предела. Админка отвечает 400.
var ErrWindow = errors.New("store: window")

// ErrReissue — ключ месяца, отданного уликами, закрыли, пока пакет собирался:
// пакет не выдан, и повторный запрос отдаст этот месяц листом (P-86). Админка
// отвечает 409.
var ErrReissue = errors.New("store: a month key was closed while the bundle was being issued")

// maxWindowLeaves — предел листьев в пакете за окно: пакет собирается и
// отдаётся целиком в памяти. Больше — окно просят разбить. Переменная —
// чтобы тест проверил отказ без четверти миллиона записей.
var maxWindowLeaves uint64 = 250_000

// ProofWindow собирает пакет за окно (DECISIONS, п. 27): все листья цепи
// между двумя метками TSA. Нижняя — последняя, время которой раньше начала
// окна больше чем на секунду; верхняя — первая, время которой позже конца
// окна больше чем на proof.WindowEdge: по правилам времени приёма
// (proof.ReceiveSlack, WindowEdge) запись с временем в окне лежит между ними,
// в звеньях, которые метки заверили. Меток пакет не ставит, как и пакет
// одной улики.
//
// source — приложить улики этого источника с участка вместе с ключами
// записей (withDEK обязателен: без ключей они ничего не добавят). toHead —
// довести звенья не меньше чем до этой головы (свидетель).
//
// Под замком цепи — только индексы меток и звеньев; звенья и листья
// читаются с диска без него, каждый файл листьев — один раз (Z-11): они
// дописываются, но не меняются.
func (s *Store) ProofWindow(from, to time.Time, source string, withDEK bool, toHead uint64) (proof.WindowBundle, error) {
	switch {
	case from.IsZero() || to.IsZero():
		return proof.WindowBundle{}, fmt.Errorf("%w: both ends of the window are required", ErrWindow)
	case to.Before(from):
		return proof.WindowBundle{}, fmt.Errorf("%w: the window ends before it starts", ErrWindow)
	case withDEK && source == "":
		return proof.WindowBundle{}, fmt.Errorf("%w: record keys go with one source's records: name it with -source", ErrWindow)
	case source != "" && !withDEK:
		return proof.WindowBundle{}, fmt.Errorf("%w: -source attaches that source's records with their record keys: add -dek", ErrWindow)
	case s.tsaURL == "" && s.tsaLocal == nil:
		return proof.WindowBundle{}, fmt.Errorf("%w: the store has no TSA, and a window is bounded by time-stamps", ErrWindow)
	}
	if source != "" {
		s.mu.Lock()
		_, ok := s.sources[source]
		s.mu.Unlock()
		if !ok {
			return proof.WindowBundle{}, fmt.Errorf("%w: source %s", ErrNotFound, source)
		}
	}

	s.chainMu.Lock()
	if err := s.flushLocked(); err != nil {
		s.chainMu.Unlock()
		return proof.WindowBundle{}, err
	}
	upper := -1
	for i, t := range s.tokens {
		if t.gen.After(to.Add(proof.WindowEdge)) {
			upper = i
			break
		}
	}
	if upper < 0 {
		latest := "there is none yet"
		if n := len(s.tokens); n > 0 {
			latest = "the latest is " + s.tokens[n-1].gen.UTC().Format(time.RFC3339)
		}
		s.chainMu.Unlock()
		return proof.WindowBundle{}, fmt.Errorf("%w: no time-stamp after %s, %s past the window (%s): the store takes one every tsa.every while records arrive and at least once an hour; from that time on, evidencestore stamp takes one at once",
			ErrWindow, to.Add(proof.WindowEdge).UTC().Format(time.RFC3339), proof.WindowEdge, latest)
	}
	var lowerHead uint64
	for i := upper - 1; i >= 0; i-- {
		if s.tokens[i].gen.Before(from.Add(-proof.ReceiveSlack)) {
			lowerHead = s.tokens[i].head
			break
		}
	}
	end, ok := s.linkOfLocked(s.tokens[upper].leaf)
	// certEnd — конец звена, которое заверила верхняя метка: улики после него
	// легли, пока шёл запрос к TSA, метка их не заверяет — к пакету их не
	// прикладываем (esverify их и не примет).
	var certEnd uint64
	if i := sort.Search(len(s.links), func(i int) bool { return s.links[i].seq >= s.tokens[upper].head }); i < len(s.links) && s.links[i].seq == s.tokens[upper].head {
		certEnd = s.links[i].first + s.links[i].count
	} else {
		ok = false
	}
	var first uint64
	if lowerHead > 0 {
		i := sort.Search(len(s.links), func(i int) bool { return s.links[i].seq >= lowerHead })
		if i == len(s.links) || s.links[i].seq != lowerHead {
			ok = false
		} else {
			first = s.links[i].first + s.links[i].count
		}
	}
	head := s.chain.Head().Seq
	s.chainMu.Unlock()
	if !ok {
		return proof.WindowBundle{}, errors.New("store: the time-stamps of the window are not linked")
	}
	if n := end.first + end.count - first; n > maxWindowLeaves {
		return proof.WindowBundle{}, fmt.Errorf("%w: the window holds %d leaves, more than %d in one bundle: ask for shorter windows", ErrWindow, n, maxWindowLeaves)
	}
	last := end.seq
	if toHead > last {
		if toHead > head {
			return proof.WindowBundle{}, fmt.Errorf("store: head %d is not in the chain yet: the head is %d", toHead, head)
		}
		last = toHead
	}

	links, err := auditchain.ReadLinks(s.chainDir, max(lowerHead, 1), last)
	if err != nil {
		return proof.WindowBundle{}, err
	}
	leaves, err := auditchain.ReadLeafRange(s.chainDir, first, end.first+end.count)
	if err != nil {
		return proof.WindowBundle{}, err
	}
	b := proof.WindowBundle{
		Version: proof.WindowVersion, Kind: proof.WindowKind,
		From: from.UTC(), To: to.UTC(), LowerHead: lowerHead, StretchEnd: end.seq,
		Links: make([]proof.Link, len(links)), Leaves: make([]proof.Leaf, len(leaves)),
	}
	for i, l := range links {
		b.Links[i] = proof.FromLink(l)
	}
	for i, l := range leaves {
		b.Leaves[i] = proof.FromLeaf(l)
	}
	// Голова — последнее звено пакета, подписана при выдаче.
	if b.Frontier, b.Checkpoint, err = s.bundleHead(links); err != nil {
		return proof.WindowBundle{}, err
	}
	// Подписи свидетелей C2SP: голова не раньше конца участка.
	if b.Cosignatures, err = s.cosignaturesFor(links[0].Seq, links[len(links)-1].Seq, b.StretchEnd); err != nil {
		return proof.WindowBundle{}, err
	}
	// Метки второй службы над головами не раньше меток участка.
	if b.Archive, err = s.archiveForStretch(lowerHead, b.StretchEnd, links[len(links)-1].Seq); err != nil {
		return proof.WindowBundle{}, err
	}
	b.Seal = s.bundleSeal()
	if source != "" {
		b.KeysFor = source
		// Листья и звенья от ключей не зависят: заново — только улики (P-86).
		if b.Records, err = reissue(func() ([]proof.WindowRecord, error) {
			return s.windowRecords(leaves[:certEnd-first], source, from, to)
		}); err != nil {
			return proof.WindowBundle{}, err
		}
	}
	return b, nil
}

// windowRecords — улики источника с участка, полученные в окне, и ключи их
// записей: записи участка вне окна остаются листьями (P-46). Ключ месяца
// уничтожен или ждёт уничтожения — записи месяца остаются листьями тоже: их
// улики показали бы заголовки с метками, а тел нет (P-80). Решение одно на
// месяц: месяц не расходится на улики и листья.
func (s *Store) windowRecords(leaves []auditchain.Leaf, source string, from, to time.Time) ([]proof.WindowRecord, error) {
	var out []proof.WindowRecord
	open := map[string]bool{}
	for _, l := range leaves {
		if l.Type != auditchain.EventEvidence || l.Scope != source || !proof.InWindow(time.Unix(0, l.UnixNano), from, to) {
			continue
		}
		scope := evidence.ScopeOf(source, l.UnixNano)
		ok, seen := open[scope]
		if !seen {
			closed, err := s.monthClosed(scope)
			if err != nil {
				return nil, err
			}
			ok = !closed
			open[scope] = ok
		}
		if !ok {
			continue
		}
		pos, _, err := proof.ParseEvidenceLeaf(l)
		if err != nil {
			return nil, err
		}
		if err := s.excludedErr(pos); err != nil {
			return nil, err
		}
		data, err := s.evlog.Read(pos)
		if err != nil {
			return nil, err
		}
		sealed, err := evidence.Unmarshal(data)
		if err != nil {
			return nil, err
		}
		rec := proof.WindowRecord{Evidence: data}
		dek, err := s.keys.UnwrapDEK(sealed.Envelope)
		switch {
		case err == nil:
			rec.DEK = dek
		case errors.Is(err, keyring.ErrKeyDestroyed), errors.Is(err, keyring.ErrKeyPending):
		default:
			return nil, err
		}
		out = append(out, rec)
	}
	// Месяцы, отданные уликами, — открыты и сейчас (P-86).
	var opened []string
	for scope, ok := range open {
		if ok {
			opened = append(opened, scope)
		}
	}
	if err := s.recheckOpen(opened); err != nil {
		return nil, err
	}
	return out, nil
}
