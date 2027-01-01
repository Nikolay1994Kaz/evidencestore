//go:build unix || windows || js

package gateway

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Restart продолжает цепочку на сервере, поднятом из копии, снятой в copied:
// пишет в файл квитанций метку (restored.go) и ставит на неё голову. Зовётся
// один раз, до запуска шлюза.
//
// Прежняя голова из копии цепочку не ведёт: она снята в свой миг, файл — в
// свой, и названную в ней квитанцию до строки (Next) прежний сервер мог и
// записать, и отправить. Где копия кончается, говорит файл: своя квитанция с
// большим номером у его конца (fallbackHead). Голова новее неё — файл в копии
// только что повёрнут или ключ сменён — и тогда говорит она.
//
// Состояние шлюза (Fold) остаётся в голове каким было: по файлу его не собрать —
// незаконченное действие и расход агента могут быть в прежнем, повёрнутом (P-1118).
// Метку к нему сложит сам шлюз, при первом обращении (opened.rebuild): она снимает
// то, что после отката назад опасно (у esmcp — одобрения).
//
// Второй раз о той же копии метка не пишется (done), сколько бы шлюз ни написал
// после неё: прерванное восстановление повторяют целиком.
func (c *Chain) Restart(copied time.Time) (a Appended, done bool, err error) {
	if c.Head == "" {
		return a, false, errors.New("gateway: a chain is restarted by its head")
	}
	if copied.IsZero() {
		return a, false, errors.New("gateway: the time of the copy is required")
	}
	copied = copied.UTC().Truncate(time.Second)
	now := time.Now()
	if c.Now != nil {
		now = c.Now()
	}
	if now.Before(copied) {
		// Номер метки — от часов: отстают они — и он не больше тех, что уже были.
		return a, false, fmt.Errorf("gateway: the copy was taken at %s, and the clock of this machine says %s: set the clock first, the numbers of the receipts go on from it",
			copied.Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	s, err := NewSigner(c.Key, c.Name, nil)
	if err != nil {
		return a, false, err
	}
	o := &opened{c: c, unlock: func() {}, pub: c.Key.Public().(ed25519.PublicKey)}
	defer func() { o.close() }()
	if o.abs, err = filepath.Abs(c.Path); err != nil {
		return a, false, err
	}
	if o.unlock, err = lockChain(c.Head); err != nil {
		o.unlock = func() {}
		return a, false, err
	}
	sweep(c.Head)
	if o.f, err = OpenReceipts(c.Path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o640); err != nil {
		return a, false, err
	}
	if err := lockFile(o.f); err != nil {
		return a, false, fmt.Errorf("gateway: lock %s: %w", c.Path, err)
	}
	last, err := c.lastOf(o)
	if err != nil {
		return a, false, err
	}
	if mark, ok, err := o.markOf(copied); err != nil {
		return a, false, err
	} else if ok {
		a.Receipt = mark
		if o.trusted && o.h.Seq >= mark.Seq {
			return a, true, nil
		}
		return a, true, c.headAt(o, last, mark.Prev, 0) // упали между меткой и головой
	}
	if last.Seq > 0 {
		if err := s.After(last.Seq, last.Hash); err != nil {
			return a, false, err
		}
	}
	if s.next, err = restartSeq(last.Seq, now); err != nil {
		return a, false, err
	}
	body, err := json.Marshal(restoredBody{&Restored{Copied: copied, LastSeq: last.Seq}})
	if err != nil {
		return a, false, err
	}
	line, err := s.Sign(Draft{Time: now, Action: RestoredAction, Step: StepRestored, Body: body})
	if err != nil {
		return a, false, err
	}
	out := append(bytes.Clone(line), '\n')
	if o.torn {
		out = append([]byte{'\n'}, out...)
	}
	end, err := o.write(out)
	if err != nil {
		return a, false, fmt.Errorf("gateway: the receipt could not be written to %s: %w", c.Path, err)
	}
	a.Line, a.Torn = line, o.torn
	a.Receipt, _ = ParseReceipt(line)
	return a, false, c.headAt(o, a.Receipt, a.Receipt.Prev, end)
}

// lastOf — последняя квитанция шлюза в копии: в файле квитанций или, новее,
// по голове (у такой известны только номер и хэш).
func (c *Chain) lastOf(o *opened) (last Receipt, err error) {
	fi, err := o.f.Stat()
	if err != nil {
		return last, err
	}
	o.size = fi.Size()
	if o.torn, err = tornTail(o.f); err != nil {
		return last, err
	}
	o.cs = newChainScan(c.Name, o.pub)
	if err := o.cs.fallbackHead(o.f, o.size); err != nil {
		return last, err
	}
	if o.torn {
		if _, err := o.cs.tornOwn(o.f, o.size); err != nil {
			return last, err
		}
	}
	last = o.cs.last
	h, _, ok, err := readHead(c.Head)
	if err != nil {
		return last, err
	}
	if o.h, o.trusted = h, ok && h.ours(o.abs, c.Name); o.trusted && h.Seq > last.Seq {
		last = Receipt{Gateway: c.Name, Seq: h.Seq, Hash: h.Hash}
	}
	return last, nil
}

// markOf — метка о копии, снятой в copied, уже есть в файле, хотя бы и не
// последней.
func (o *opened) markOf(copied time.Time) (mark Receipt, found bool, err error) {
	step := []byte(`"step":"` + StepRestored + `"`)
	_, err = ReadLines(o.f, 0, o.size, func(line []byte, _ int64, long bool) {
		if long || found || !bytes.Contains(line, step) {
			return
		}
		if r, own, _ := o.cs.own(line); own {
			if rest, ok := RestoredOf(r); ok && rest.Copied.Equal(copied) {
				mark, found = r, true
			}
		}
	})
	return mark, found, err
}

// headAt ставит голову на квитанцию r, с состоянием прежней; after — хэш
// квитанции, за которой идёт метка, end — место за строкой r (0 — не известно).
func (c *Chain) headAt(o *opened, r Receipt, after string, end int64) error {
	h := Head{Receipts: o.abs, Gateway: c.Name, Key: hex.EncodeToString(o.pub), Seq: r.Seq, Hash: r.Hash, End: end}
	if o.trusted {
		h.sameState(o.h)
		// Состояние уже учло квитанцию, которой в копии нет (Next): прежний сервер
		// её написал. Дальше оно — по ту, за которой метка: к нему сложат метку.
		if at := o.h.Hash; o.h.stateAt() == o.h.last() && (at == after || at == "" && after == Genesis) {
			h.stateIs(after)
		}
	}
	if err := writeHead(c.Head, h, true); err != nil {
		return fmt.Errorf("gateway: the head of the chain %s could not be saved: %w", c.Head, err)
	}
	return nil
}

// stateAt — по какую квитанцию (её хэш) состояние головы; пусто — никакого.
func (h Head) stateAt() string {
	if h.StateBase != "" {
		return h.PartOf
	}
	return h.StateOf
}

// stateIs — состояние головы — по квитанцию с хэшем of.
func (h *Head) stateIs(of string) {
	if h.StateBase != "" {
		h.PartOf = of
	} else {
		h.StateOf = of
	}
	h.now = known{}
}

// heldState — состояние, которое несёт голова h, по какую бы квитанцию оно ни
// было (stateAt).
func (c *Chain) heldState(h Head) (state json.RawMessage, ok bool, err error) {
	h.Hash, h.Next = h.stateAt(), nil
	return c.stateOf(h, nil)
}
