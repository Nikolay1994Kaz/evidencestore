//go:build unix || windows || js

package gateway

// БОЛЬШОЕ СОСТОЯНИЕ — РЯДОМ С ГОЛОВОЙ (DECISIONS, п. 142; P-1018).
//
// Состояние шлюза растёт с числом агентов и окном их правил: у двадцати
// агентов с окном в сутки — 75 КБ, у двухсот — 750. Голова пишется на
// квитанцию дважды, вызов агента — две-три квитанции: с состоянием целиком в
// голове каждое действие стоило бы диску трёх-четырёх мегабайт, и чем дольше
// работал шлюз, тем дольше ждал агент.
//
// Малое состояние (Layout.Inline) лежит в голове, как лежало всегда. Большое —
// основой в файле рядом (head + ".state"), и пишется она изредка, а в голове —
// часть поверх неё (StatePart): то, чего коснулись квитанции после основы, в
// готовом виде. Делит состояние тот, чьё оно (Chain.Cut, Chain.Join): цепочка не
// знает, что внутри. Часть — готовые записи, а не строки квитанций, чтобы
// сложить их заново: пределы у каждого агента свои, и чужое ядро могло бы
// посчитать его расход меньше, чем он есть.
//
// ПОРЯДОК ЗАПИСИ. Основа ложится на диск до головы, и в ней — состояние по
// квитанцию, на которой голова стоит сейчас, а не по ту, что ложится: та ещё
// может не лечь. Упал шлюз между ними — голова прежняя, основа — состояние по её
// последнюю квитанцию, и часть головы поверх неё ничего не меняет. Поэтому
// основа годится и та, которую голова назвала, и такая. Новую часть кладут только
// поверх основы, которую голова назвала: другая она или пропала — пишется новая.
//
// Основы нет, она чужая или не читается — состояние собирается заново по файлу
// квитанций (rebuild), как и при потерянной голове. Версии до 24.12 основы не
// знают и делают то же самое.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

// Layout — где лежит состояние: нули — по умолчанию, другое ставят только
// тесты.
type Layout struct {
	// Inline — состояние не больше стольких байт лежит в голове (32 КБ).
	Inline int
	// Parts — частей после основы записано столько байт — пора писать новую. По
	// умолчанию — сколько занимает само состояние и ещё 256 КБ: лишний сброс на
	// диск стоит примерно столько же, сколько их записать.
	Parts int
}

const (
	inlineState = 32 << 10
	flushCost   = 256 << 10
)

func (c *Chain) inline(state json.RawMessage) bool {
	if c.Cut == nil {
		return true
	}
	if c.Layout.Inline == 0 {
		return len(state) <= inlineState
	}
	return len(state) <= c.Layout.Inline
}

// maxState — больше основа быть не может.
const maxState = 64 << 20

// known — состояние по квитанцию of, как его помнит процесс.
type known struct {
	of    string
	state json.RawMessage
}

// StateFile — файл основы состояния у головы head.
func StateFile(head string) string { return head + ".state" }

// stateFile — основа: состояние по квитанцию с хэшем Of включительно.
type stateFile struct {
	Of    string          `json:"of"`
	State json.RawMessage `json:"state"`
}

// readState — основа у головы head. Нет её или она не дописана — пусто; ссылка,
// каталог или файл больше любого состояния — ошибка, как у головы.
func readState(head string) (stateFile, error) {
	path := StateFile(head)
	f, err := openFile(path, os.O_RDONLY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return stateFile{}, nil
	}
	if err != nil {
		return stateFile{}, fmt.Errorf("gateway: the state of the gateway %s: %w", path, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return stateFile{}, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxState {
		return stateFile{}, fmt.Errorf("gateway: the state of the gateway %s is not a file of the gateway (%s, %d bytes)", path, fi.Mode().Type(), fi.Size())
	}
	buf := bytes.NewBuffer(make([]byte, 0, fi.Size()+bytes.MinRead))
	if _, err := buf.ReadFrom(io.LimitReader(f, maxState+1)); err != nil {
		return stateFile{}, err
	}
	var s stateFile
	if json.Unmarshal(buf.Bytes(), &s) != nil {
		return stateFile{}, nil
	}
	return s, nil
}

// writeState кладёт на диск основу: state по квитанцию of.
func (c *Chain) writeState(of string, state json.RawMessage) error {
	if len(state) == 0 {
		state = json.RawMessage("null")
	}
	start := baseStart(of)
	data := append(make([]byte, 0, len(start)+len(state)+1), start...)
	data = append(append(data, state...), '}')
	if err := writeRaw(StateFile(c.Head), data, true); err != nil {
		return fmt.Errorf("gateway: the state of the gateway %s could not be saved: %w", StateFile(c.Head), err)
	}
	return nil
}

// hasBase — основа на диске — по квитанцию of. Читается только её начало: файл
// заменяется целиком, переименованием.
func (c *Chain) hasBase(of string) bool {
	f, err := openFile(StateFile(c.Head), os.O_RDONLY, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	want := baseStart(of)
	got := make([]byte, len(want))
	_, err = io.ReadFull(f, got)
	return err == nil && bytes.Equal(got, want)
}

// baseStart — начало файла основы, до состояния.
func baseStart(of string) []byte { return []byte(`{"of":"` + of + `","state":`) }

// stateOf — состояние головы h (её байты — raw) по её последнюю квитанцию
// (last). ok == false — его не собрать: состояние отстало от цепочки, или
// основа — не этой головы.
func (c *Chain) stateOf(h Head, raw []byte) (state json.RawMessage, ok bool, err error) {
	last := h.last()
	if h.StateBase == "" {
		return h.State, h.StateOf == last, nil
	}
	if h.PartOf != last || c.Join == nil {
		return nil, false, nil
	}
	if h.now.of == last {
		return h.now.state, true, nil
	}
	base, err := readState(c.Head)
	if err != nil {
		return nil, false, err
	}
	if base.Of != h.StateBase && base.Of != last {
		return nil, false, nil
	}
	if state = base.State; len(h.StatePart) > 0 {
		if state, err = c.Join(base.State, h.StatePart); err != nil {
			return nil, false, fmt.Errorf("gateway: the state of the gateway: %w", err)
		}
	}
	if h.now = (known{last, state}); raw != nil {
		noteHead(c.Head, raw, h)
	}
	return state, true, nil
}

// hold кладёт в голову h состояние now, которое учло и квитанцию с хэшем next —
// ту, что сейчас ляжет. was — каким оно было по h.Hash, from — голова, чьё это
// было состояние (Head{} — ничьё: его собрали заново).
func (c *Chain) hold(h *Head, from Head, was, now json.RawMessage, next string) error {
	h.forgetState()
	// У цепочки без квитанций основе не на чем стоять.
	if h.Hash == "" || c.inline(now) {
		h.State, h.StateOf = now, next
		return nil
	}
	most := c.Layout.Parts
	if most == 0 {
		most = len(now) + flushCost
	}
	h.now, h.PartOf = known{next, now}, next
	h.StateBase, h.StatePart, h.StateSum = from.StateBase, from.StatePart, from.StateSum
	for fresh := h.StateBase == "" || !c.hasBase(h.StateBase); ; fresh = true {
		if fresh {
			if err := c.writeState(h.Hash, was); err != nil {
				return err
			}
			if c.Crash != nil {
				c.Crash(CrashState)
			}
			h.StateBase, h.StatePart, h.StateSum = h.Hash, nil, 0
		}
		part, err := c.Cut(h.StatePart, was, now)
		if err != nil {
			return fmt.Errorf("gateway: the state of the gateway: %w", err)
		}
		// Дважды: до строки квитанции и после неё.
		if sum := h.StateSum + 2*len(part); fresh || sum < most {
			h.StatePart, h.StateSum = part, sum
			return nil
		}
	}
}

// sameState — состояние головы from — и состояние головы h.
func (h *Head) sameState(from Head) {
	h.State, h.StateOf, h.now = from.State, from.StateOf, from.now
	h.StateBase, h.StateSum, h.PartOf, h.StatePart = from.StateBase, from.StateSum, from.PartOf, from.StatePart
}

// forgetState — голова без состояния: его соберут заново.
func (h *Head) forgetState() { h.sameState(Head{}) }
