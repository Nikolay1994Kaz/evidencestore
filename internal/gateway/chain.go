//go:build unix || windows || js

package gateway

// Цепочка шлюза с головой и состоянием (DECISIONS, п. 91; P-671, P-672).
//
// Голова цепочки и состояние шлюза (у esmcp — незаконченные действия агентов
// и их расход, mcpcore) — один файл там, куда пишет только шлюз (рядом с
// ключом). Каждая квитанция идёт так:
//
//  1. замок цепочки — файл рядом с головой (lockChain): его не поворачивают и
//     не подменяют. Файл квитанций открывается уже под ним, и писатель,
//     ждавший замка, не пишет в файл, который тем временем повернули (P-672);
//  2. голова с квитанцией, которая сейчас ляжет (Next: её номер, хэш, какой
//     файл и с какого места; у шлюза с состоянием — и строка целиком), и с
//     состоянием, которое её уже учло, — на диск до строки (запись до
//     квитанции);
//  3. строка в файл квитанций, fsync;
//  4. голова на этой квитанции, Next снят (подтверждение).
//
// Упал шлюз между 2 и 4 — следующий Append (или State) находит Next в голове
// и ищет её строку в файле (settleNext): есть — голова переходит на неё; нет
// в том же файле — у шлюза с состоянием она дописывается (состояние её уже
// учло), без состояния её номер берёт следующая. Файл с тех пор повернули —
// не узнать, легла ли она в прежний: шлюз с состоянием дописывает её (тогда в
// новом файле, может быть, её копия: хранилище и esverify покажут повтор),
// без состояния цепочка идёт от неё (не легла — хранилище покажет разрыв).
// Раньше голова писалась после строки, и после падения между ними и поворота
// файла цепочка повторяла номер (P-671), а действие могло получить второй
// исход.
//
// Подтверждение (4) нужно и без падений: без него следующий Append после
// обычного поворота файла не нашёл бы прежнюю квитанцию в новом и дописывал
// бы её копию.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Chain — цепочка квитанций шлюза Name в файле квитанций Path.
type Chain struct {
	Path string
	// Head — файл головы и состояния шлюза (Head): там, куда пишет только
	// шлюз (DefaultHead — рядом с ключом). Пусто — без головы: цепочка — по
	// файлу (fallbackHead) при каждой квитанции, без замка цепочки, без
	// записи до квитанции и без состояния (тесты).
	Head string
	Key  ed25519.PrivateKey
	Name string
	// Fold — что квитанция r меняет в состоянии шлюза state (Head.State).
	// Зовётся под замком цепочки до записи квитанции, и ошибка — отказ, а не
	// квитанция. Состояния нет или оно отстало от цепочки (голову писала
	// версия без состояния, файл головы потерян) — состояние собирается
	// заново: Fold по своим квитанциям текущего файла по порядку
	// (Appended.Rebuilt). nil — шлюз состояния не ведёт (esgate, esundo,
	// esreceipt): чьё оно есть в голове, остаётся как было.
	Fold func(state json.RawMessage, r Receipt) (json.RawMessage, error)
	// Cut и Join делят большое состояние на основу и часть поверх неё
	// (states.go); nil — оно всегда целиком в голове. Cut — часть, с которой из
	// той же основы получается состояние now: было was и часть part (пусто — was
	// и есть основа). Join — состояние целиком; часть поверх основы, которая её
	// уже учла, ничего не меняет.
	Cut  func(part, was, now json.RawMessage) (json.RawMessage, error)
	Join func(base, part json.RawMessage) (json.RawMessage, error)
	// Crash — для симуляций обрывов (тесты mcpcore): зовётся там, где шлюз
	// может умереть посреди записи квитанции, а паника в нём и есть смерть
	// (замки отпускаются, как их отпустила бы система). Точки: CrashAhead —
	// голова с квитанцией на диске, строки нет; CrashLine — строка записана,
	// голова её не подтвердила; CrashRewritten — строка из головы дописана
	// (settleNext), голова ещё прежняя; CrashState — новая основа состояния на
	// диске, голова прежняя (states.go). nil — нигде.
	Crash func(point string)
	// Layout — где лежит состояние (states.go).
	Layout Layout
	// Now — часы Restart: от них номер метки. nil — time.Now.
	Now func() time.Time
}

// Точки обрыва записи квитанции (Chain.Crash).
const (
	CrashAhead     = "ahead"
	CrashLine      = "line"
	CrashRewritten = "rewritten"
	CrashState     = "state"
)

// Next — квитанция, которую Append кладёт в голову до строки (запись до
// квитанции) и снимает после неё.
type Next struct {
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
	Len  int    `json:"len"` // длина строки без перевода строки
	// Line — строка целиком, когда шлюз ведёт состояние (Chain.Fold):
	// состояние её уже учло, и не легла — она дописывается. Без состояния
	// строки нет (у шлюза моделей тела длинные, и голова писала бы каждое
	// второй раз): не легла — её номер берёт следующая.
	Line string `json:"line,omitempty"`
	// File — какой файл квитанций (fileKey), At — его размер перед записью,
	// Before — SHA-256 последних байтов перед At (до 64): тот же файл, и до
	// этого места он не переписан (copytruncate оставляет файл тем же).
	File   string `json:"file"`
	At     int64  `json:"at"`
	Before string `json:"before"`
}

// last — хэш последней квитанции цепочки по голове: той, что ляжет (Next),
// или той, на которой голова.
func (h Head) last() string {
	if h.Next != nil {
		return h.Next.Hash
	}
	return h.Hash
}

// ours — голова h ведёт цепочку шлюза name в файле квитанций abs. Seq 0 —
// своих квитанций ещё нет.
func (h Head) ours(abs, name string) bool {
	if h.Receipts != abs || h.Gateway != name || !isHash(h.Key) {
		return false
	}
	if h.Next != nil && (h.Next.Seq != h.Seq+1 || !isHash(h.Next.Hash)) {
		return false
	}
	if h.Seq == 0 {
		return h.Hash == ""
	}
	return isHash(h.Hash)
}

// AppendHead — Chain.Append без состояния шлюза: esgate, esundo, esreceipt.
func AppendHead(path, head string, key ed25519.PrivateKey, name string, d Draft) (Appended, error) {
	return (&Chain{Path: path, Head: head, Key: key, Name: name}).Append(d)
}

// Append подписывает шаг d квитанцией шлюза и дописывает её в файл
// квитанций; голова и состояние — до строки и после неё (в начале файла).
//
// С головой цепочка идёт от неё и ниже не опускается: обрезанный, заменённый
// или повёрнутый файл квитанций её не сбивает (квитанции до обрезки уже у
// сборщика и в хранилище). Файл читается только вперёд от головы — своя
// квитанция, сцепленная с ней, двигает её (её дописал другой писатель —
// версия без замка цепочки). Без головы — своя квитанция с большим seq у
// конца файла (fallbackHead), и голова заводится.
//
// Кто пишет в файл квитанций без ключа, шлюз не останавливает и цепочку не
// раздваивает: строки от имени шлюза с чужой подписью, строки длиннее любой
// квитанции и копии его прежних квитанций Append пропускает и называет в
// Appended. Своих квитанций нет, а строки от его имени есть — новая цепочка,
// а не отказ (отказ превращал одну подложенную строку в остановку шлюза); не
// тот ключ покажут хранилище и сборщик.
//
// Шлюз сменил ключ — цепочка та же: голова названа другим ключом, но лежит
// она там, куда пишет только шлюз, и квитанция под новым ключом идёт от неё
// (seq на один больше, prev — хэш прежней). Иначе смена ключа выглядела бы у
// хранилища новой цепочкой после принятых, то есть поломкой, а квитанция с
// поломкой в пакете не открывается (DECISIONS, п. 47). Ключ на новом месте —
// голова по умолчанию тоже на новом (DefaultHead): прежнюю называют в Head.
//
// Порванная последняя строка (писавший умер посреди строки — все шлюзы
// пишут под flock) закрывается переводом строки и остаётся в файле
// поломанной строкой. Квитанция ложится на диск до того, как Append
// вернётся. Голова до строки не записалась — отказ, и строки нет; голова
// после строки не записалась — квитанция записана (Unconfirmed): голова до
// строки уже называет её. При ошибке Appended.Line не пуст, если строка
// могла лечь в файл или ляжет при следующем Append (запись оборвалась, а
// голова называет её).
func (c *Chain) Append(d Draft) (Appended, error) {
	s, err := NewSigner(c.Key, c.Name, nil)
	if err != nil {
		return Appended{}, err
	}
	o, err := c.begin()
	if err != nil {
		return Appended{}, err
	}
	defer o.close()
	if afterBegin != nil {
		afterBegin(c.Path)
	}
	a := o.a
	// Порванная последняя строка — своя целая квитанция, сцепленная с
	// цепочкой (прошлой записи не хватило перевода строки, а отрезать её не
	// вышло): она — звено, и эта квитанция идёт после неё, а не повторяет
	// её seq.
	tornOwn := false
	if o.torn {
		if tornOwn, err = o.cs.tornOwn(o.f, o.size); err != nil {
			return a, err
		}
	}
	if cur := o.cs.cur; cur != nil {
		if cur.seq >= MaxSeq {
			return a, fmt.Errorf("gateway: the chain has reached seq %d", cur.seq)
		}
		s.next, s.prev = cur.seq+1, cur.hash
	}
	line, err := s.Sign(d)
	if err != nil {
		return a, err
	}
	r, _ := ParseReceipt(line)
	out := append(bytes.Clone(line), '\n')
	if o.torn {
		out = append([]byte{'\n'}, out...)
	}
	if c.Head != "" {
		if err := o.ahead(r, line); err != nil {
			return a, err
		}
		a.Rebuilt = o.a.Rebuilt
	}
	if beforeWrite != nil {
		beforeWrite(c.Path)
	}
	if c.Crash != nil && c.Head != "" {
		c.Crash(CrashAhead)
	}
	if n, err := writeFile(o.f, out); err != nil {
		// Запись оборвалась: диск полон, предел размера файла, отказ диска.
		// Дописанное отрезается — под замком писателей больше никто не
		// писал, и файл становится тем, каким был. Иначе обрывок оставался
		// поломанной строкой, а строка, которой не хватило одного перевода
		// строки, — целой квитанцией, которой Append не видел: следующая
		// повторяла её seq, и цепочка раздваивалась (проверка ветки, третий
		// заход 30.11).
		if n == 0 || undoWrite(o.f, c.Path, o.size, int64(n)) == nil {
			// Строки нет — и голова снова прежняя: иначе следующий Append
			// дописал бы её, а звавший считает её незаписанной (шлюз моделей
			// держит квитанцию ответа у себя и пишет её сам).
			if c.Head != "" {
				if rerr := restoreHead(c.Head, o.prev); rerr != nil && c.Fold != nil {
					a.Line, a.Receipt = line, r
					return a, fmt.Errorf("gateway: the receipt could not be written to %s (%v), and the head of the chain could not be put back (%v): the next receipt writes it first", c.Path, err, rerr)
				}
			}
			return a, err
		}
		if n < len(out)-1 {
			if c.Head != "" && c.Fold != nil {
				// Голова называет её со строкой: следующий Append закроет
				// обрывок и допишет её целиком (settleNext).
				a.Line, a.Receipt = line, r
				return a, fmt.Errorf("gateway: the receipt was cut short in %s, and the start of it could not be cut off: the next receipt writes it whole first: %w", c.Path, err)
			}
			return a, fmt.Errorf("gateway: the receipt was cut short in %s, and the start of it could not be cut off: %w", c.Path, err)
		}
		// Отрезать не вышло, а строка легла вся, кроме перевода строки: она
		// могла лечь, и следующий Append примет её звеном (settleNext, tornOwn).
		a.Line, a.Receipt, a.Torn = line, r, o.torn
		return a, fmt.Errorf("gateway: the receipt was written to %s without its newline, and could not be cut off: %w", c.Path, err)
	}
	// Строка в файле: читатели её уже видят (кэш страниц), следующая
	// квитанция сцепится с ней. Что бы ни отказало дальше — проверка
	// склейки, сброс на диск, — Appended несёт строку вместе с ошибкой:
	// вызывающий должен знать, что она могла лечь. Отказ fsync давал пустой
	// Appended, и шлюз моделей оставлял отказанному запросу квитанцию без
	// исхода, а в журнале — «не записана» (проверка ветки, второй заход
	// 30.11).
	//
	// Первая квитанция под новым ключом — та, что сцеплена с головой
	// прежнего: после падения между квитанцией и головой следующая — уже
	// вторая.
	if c.Crash != nil {
		c.Crash(CrashLine)
	}
	a.Line, a.Receipt = line, r
	a.Skipped, a.Claimed, a.Stale = o.cs.skipped, o.cs.claimed, o.cs.stale
	a.Torn, a.TornOwn = o.torn && !tornOwn, tornOwn || o.a.TornOwn
	a.KeyChanged = o.trusted && o.h.Key != hex.EncodeToString(o.pub) && r.Seq == o.h.Seq+1
	if !o.torn {
		// flock рекомендательный: кто пишет без него, мог дописать байты без
		// перевода строки между проверкой хвоста и записью — и квитанция
		// склеилась с ними, а намерение пропало (T-5). Тогда та же строка
		// ещё раз, с переводом строки впереди: одну запись с O_APPEND уже не
		// разорвать.
		if a.Glued, err = gluedBefore(o.f, int64(len(out))); err != nil {
			return a, fmt.Errorf("gateway: the receipt was written to %s, but whether it was glued to bytes written there without the lock is unknown: %w", c.Path, err)
		}
		if a.Glued {
			if _, err := o.f.Write(append([]byte{'\n'}, out...)); err != nil {
				return a, fmt.Errorf("gateway: the receipt was glued to bytes written into %s without the lock, and could not be written again: %w", c.Path, err)
			}
		}
	}
	if err := syncFile(o.f); err != nil {
		return a, fmt.Errorf("gateway: the receipt was written to %s, but could not be flushed to disk: %w", c.Path, err)
	}
	if c.Head != "" {
		// Подтверждение: голова — на этой квитанции. Не записалась — голова
		// до строки уже называет её, и следующий Append найдёт её в файле;
		// копия возможна, только если файл до того повернут.
		h := o.next
		h.Seq, h.Hash, h.Next = r.Seq, r.Hash, nil
		end, err := writeEnd(o.f)
		if h.End = end; err == nil {
			err = writeHead(c.Head, h, false)
		}
		a.Unconfirmed = err != nil
	}
	return a, nil
}

// State — состояние шлюза (Fold) по голове. Голова на своей квитанции и
// состояние в ладу с ней (собрано по этой квитанции) — голова читается без
// замка: она заменяется целиком переименованием. Иначе — под замком цепочки:
// квитанция, которую голова называет до строки (Next), ищется в файле и
// дописывается (settleNext) — состояние её уже учло, и читающий его не
// должен опережать файл, — состояние собирается заново по своим квитанциям
// текущего файла, если отстало, и голова пишется; rebuilt — так и было, и
// состояние было (или в файле были свои квитанции).
func (c *Chain) State() (state json.RawMessage, rebuilt bool, err error) {
	if c.Head == "" || c.Fold == nil {
		return nil, false, errors.New("gateway: this chain keeps no state")
	}
	abs, err := filepath.Abs(c.Path)
	if err != nil {
		return nil, false, err
	}
	if h, raw, ok, err := readHead(c.Head); err != nil {
		return nil, false, err
	} else if ok && h.ours(abs, c.Name) && h.Next == nil {
		if state, ok, err := c.stateOf(h, raw); err != nil || ok {
			return state, false, err
		}
	}
	o, err := c.begin()
	if err != nil {
		return nil, false, err
	}
	defer o.close()
	h := Head{Receipts: o.abs, Gateway: c.Name, Key: hex.EncodeToString(o.pub)}
	if cur := o.cs.cur; cur != nil {
		h.Seq, h.Hash, h.End = cur.seq, cur.hash, o.cs.end
	}
	state, ok, err := o.state(h.Hash)
	switch {
	case err != nil:
		return nil, false, err
	case ok:
		h.sameState(o.h)
	default:
		if state, rebuilt, err = o.rebuild(); err != nil {
			return nil, false, err
		}
		if h.Hash == "" || c.inline(state) {
			h.State, h.StateOf = state, h.Hash
		} else if err := c.writeState(h.Hash, state); err != nil {
			return nil, false, err
		} else {
			h.StateBase, h.PartOf, h.now = h.Hash, h.Hash, known{h.Hash, state}
		}
	}
	if err := writeHead(c.Head, h, true); err != nil {
		return nil, false, fmt.Errorf("gateway: the head of the chain %s could not be saved: %w", c.Head, err)
	}
	return state, rebuilt || o.a.Rebuilt, nil
}

// opened — файл квитанций и голова под замками, место цепочки найдено
// (begin): общее у Append и State.
type opened struct {
	c      *Chain
	f      *os.File
	unlock func()
	abs    string
	pub    ed25519.PublicKey
	// h — голова (после settleNext — на квитанции из неё); trusted — она
	// ведёт эту цепочку; prev — какой её вернуть, если строка не легла
	// (байты; nil — головы не было).
	h       Head
	trusted bool
	prev    []byte
	// next — голова, записанная до строки (ahead).
	next Head
	cs   chainScan
	size int64
	torn bool
	a    Appended
}

// begin берёт замок цепочки (с головой), открывает файл квитанций и берёт
// его замок, читает голову, находит в файле квитанцию из неё (settleNext) и
// место цепочки.
func (c *Chain) begin() (_ *opened, err error) {
	o := &opened{c: c, unlock: func() {}, pub: c.Key.Public().(ed25519.PublicKey)}
	// Не дошли до конца — ошибка или паника — замки отпускаются: паника
	// посреди begin оставляла замок цепочки взятым, и следующая квитанция
	// того же процесса ждала его вечно (у esgate обработчик запроса
	// перехватывает панику, и шлюз встал бы на всех квитанциях; нашла
	// симуляция mcpcore).
	done := false
	defer func() {
		if !done {
			o.close()
		}
	}()
	if o.abs, err = filepath.Abs(c.Path); err != nil {
		return nil, err
	}
	if c.Head != "" {
		unlock, err := lockChain(c.Head)
		if err != nil {
			return nil, err
		}
		o.unlock = unlock
		sweep(c.Head)
	}
	if o.f, err = OpenReceipts(c.Path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o640); err != nil {
		return nil, err
	}
	// Замок самого файла — для писателей версий без замка цепочки.
	if err := lockFile(o.f); err != nil {
		return nil, fmt.Errorf("gateway: lock %s: %w", c.Path, err)
	}
	if c.Head != "" {
		var ok bool
		if o.h, o.prev, ok, err = readHead(c.Head); err != nil {
			return nil, err
		}
		o.trusted = ok && o.h.ours(o.abs, c.Name)
		if o.trusted && o.h.Next != nil {
			if err := o.settleNext(); err != nil {
				return nil, err
			}
		}
	}
	st, err := o.f.Stat()
	if err != nil {
		return nil, err
	}
	o.size = st.Size()
	if o.torn, err = tornTail(o.f); err != nil {
		return nil, err
	}
	o.cs = newChainScan(c.Name, o.pub)
	if o.trusted && o.h.Seq > 0 {
		o.cs.cur = &receiptLink{hash: o.h.Hash, seq: o.h.Seq}
		from := int64(0)
		if o.cs.endsAt(o.f, o.h, o.size) {
			from, o.cs.counting, o.cs.end = o.h.End, true, o.h.End
		}
		if err := o.cs.scan(o.f, from, o.size); err != nil {
			return nil, err
		}
	} else if err := o.cs.fallbackHead(o.f, o.size); err != nil {
		return nil, err
	}
	done = true
	return o, nil
}

func (o *opened) close() {
	if o.f != nil {
		o.f.Close()
	}
	o.unlock()
}

// state — состояние шлюза по квитанцию hash, на которой цепочка сейчас; ok ==
// false — в голове его нет, или оно отстало.
func (o *opened) state(hash string) (state json.RawMessage, ok bool, err error) {
	if !o.trusted || o.h.Hash != hash {
		return nil, false, nil
	}
	return o.c.stateOf(o.h, nil)
}

// ahead пишет голову до строки: цепочка — где она сейчас, следующая —
// квитанция r (line), состояние её уже учло. Ложится на диск вместе с
// переименованием (fsync каталога): иначе после отключения питания строка
// могла оказаться в файле, а голова — прежней.
func (o *opened) ahead(r Receipt, line []byte) error {
	c := o.c
	h := Head{Receipts: o.abs, Gateway: c.Name, Key: hex.EncodeToString(o.pub)}
	if cur := o.cs.cur; cur != nil {
		h.Seq, h.Hash, h.End = cur.seq, cur.hash, o.cs.end
	}
	next := &Next{Seq: r.Seq, Hash: r.Hash, Len: len(line), File: fileKey(o.f), At: o.size}
	var err error
	if next.Before, err = tailSum(o.f, o.size); err != nil {
		return err
	}
	switch {
	case c.Fold != nil:
		was, ok, err := o.state(h.Hash)
		if err != nil {
			return err
		}
		from := o.h
		if !ok {
			// Состояние не по этой цепочке или отстало от неё: заново по
			// своим квитанциям файла.
			if was, o.a.Rebuilt, err = o.rebuild(); err != nil {
				return err
			}
			from = Head{}
		}
		now, err := c.Fold(was, r)
		if err != nil {
			return fmt.Errorf("gateway: the state of the gateway: %w", err)
		}
		next.Line = string(line)
		if err := c.hold(&h, from, was, now, r.Hash); err != nil {
			return fmt.Errorf("%w; so the receipt is not written", err)
		}
	case o.trusted:
		h.sameState(o.h)
	}
	h.Next = next
	if err := writeHead(c.Head, h, true); err != nil {
		return fmt.Errorf("gateway: the head of the chain %s could not be saved, so the receipt is not written: %w", c.Head, err)
	}
	o.next = h
	return nil
}

// settleNext — квитанция o.h.Next, которую прежний Append положил в голову
// до строки и не снял (упал между ними, или голова после строки не
// записалась): легла ли она в файл. Голова переходит на неё — или остаётся,
// где была (Dropped). Голова здесь не пишется: её пишет Append до своей
// строки (или State); а квитанция, дописанная здесь, при новом падении
// найдётся в файле снова.
func (o *opened) settleNext() error {
	n := o.h.Next
	var line []byte
	if n.Line != "" {
		line = []byte(n.Line)
		key, kerr := hex.DecodeString(o.h.Key)
		r, err := ParseReceipt(line)
		if kerr != nil || err != nil || r.Seq != n.Seq || r.Hash != n.Hash || len(line) != n.Len || r.Gateway != o.c.Name ||
			o.h.Seq > 0 && r.Prev != o.h.Hash || r.Verify(ed25519.PublicKey(key)) != nil {
			// Голову пишет только шлюз: такой она быть не может. Квитанция из
			// неё — не в счёт, состояние — заново по файлу.
			o.h.Next = nil
			o.h.forgetState()
			return nil
		}
	}
	fi, err := o.f.Stat()
	if err != nil {
		return err
	}
	size := fi.Size()
	same := n.File != "" && n.File == fileKey(o.f) && n.At <= size
	if same {
		sum, err := tailSum(o.f, n.At)
		if err != nil {
			return err
		}
		same = sum == n.Before
	}
	from := n.At
	if !same {
		// Файл повёрнут или переписан: строка могла попасть и в новый
		// (скопирован целиком) — у его конца.
		from = max(0, size-fallbackSpan)
	}
	end, found, torn, err := findLine(o.f, from, size, n.Hash, n.Len)
	if err != nil {
		return err
	}
	if found && torn {
		// Строке не хватило перевода строки: он дописывается (TornOwn).
		if end, err = o.write([]byte{'\n'}); err != nil {
			return err
		}
		o.a.TornOwn = true
	}
	at := func(end int64) {
		o.h.Seq, o.h.Hash, o.h.End, o.h.Next = n.Seq, n.Hash, end, nil
	}
	switch {
	case found:
		at(end)
		return o.keep()
	case same && o.h.Seq > 0:
		// Другой писатель (версия без замка цепочки) продолжил цепочку от
		// головы мимо неё — она не дописывается.
		cs := newChainScan(o.c.Name, o.pub)
		cs.cur = &receiptLink{hash: o.h.Hash, seq: o.h.Seq}
		if cs.endsAt(o.f, o.h, size) {
			if err := cs.scan(o.f, o.h.End, size); err != nil {
				return err
			}
			if cs.cur.seq > o.h.Seq {
				o.a.Dropped = n.Seq
				o.h.Next = nil
				o.h.forgetState()
				return o.keep()
			}
		}
	}
	if line == nil {
		// Без состояния. В том же файле её нет — не легла: её номер берёт
		// следующая. Файл повёрнут — цепочка идёт от неё: не легла и в
		// прежний — хранилище покажет разрыв.
		if same {
			o.a.Dropped = n.Seq
			o.h.Next = nil
		} else {
			o.a.Unsure = n.Seq
			at(0)
		}
		return o.keep()
	}
	// Состояние её уже учло: она дописывается.
	out := append(bytes.Clone(line), '\n')
	if torn, err := tornTail(o.f); err != nil {
		return err
	} else if torn {
		out = append([]byte{'\n'}, out...)
	}
	end, err = o.write(out)
	if err != nil {
		return fmt.Errorf("gateway: the receipt seq %d that the head names could not be written to %s: %w", n.Seq, o.c.Path, err)
	}
	if o.c.Crash != nil {
		o.c.Crash(CrashRewritten)
	}
	r, _ := ParseReceipt(line)
	o.a.Rewritten, o.a.MaybeCopy = &r, !same
	at(end)
	return o.keep()
}

// keep — голова, какой её вернуть, если строка этого Append не ляжет: на
// квитанции, которую нашёл или дописал settleNext.
func (o *opened) keep() error {
	data, err := o.h.bytes()
	o.prev = data
	return err
}

// write дописывает out в файл квитанций и сбрасывает на диск; отдаёт место
// сразу за записью. Запись оборвалась — дописанное отрезается.
func (o *opened) write(out []byte) (int64, error) {
	fi, err := o.f.Stat()
	if err != nil {
		return 0, err
	}
	if n, err := writeFile(o.f, out); err != nil {
		if n > 0 {
			if uerr := undoWrite(o.f, o.c.Path, fi.Size(), int64(n)); uerr != nil {
				return 0, fmt.Errorf("%w; the start of it could not be cut off: %v", err, uerr)
			}
		}
		return 0, err
	}
	if err := syncFile(o.f); err != nil {
		return 0, err
	}
	return writeEnd(o.f)
}

// rebuild — состояние шлюза заново: Fold по своим квитанциям текущего файла
// по порядку, каждая с seq больше прежней (копии прежних строк и вторая
// ветвь цепочки — нет). lost — так и было, и что-то было до этого: чего в файле уже
// нет, того нет и в состоянии.
//
// Отстало оно только на метку о подъёме из копии (Restart) — она складывается к
// тому, что несёт голова (heldState): по файлу его не собрать, если его повернули.
func (o *opened) rebuild() (state json.RawMessage, lost bool, err error) {
	held, ok := json.RawMessage(nil), false
	if o.trusted {
		if held, ok, err = o.c.heldState(o.h); err != nil {
			return nil, false, err
		}
	}
	scan := newChainScan(o.c.Name, o.pub)
	var last uint64
	var ferr error
	n, kept := 0, false
	_, err = ReadLines(o.f, 0, o.size, func(line []byte, _ int64, long bool) {
		if long || ferr != nil {
			return
		}
		r, own, _ := scan.own(line)
		if !own || r.Seq <= last {
			return
		}
		last = r.Seq
		if ok && !kept && r.Prev == o.h.stateAt() && isMark(r) {
			state, kept = held, true
		}
		state, ferr = o.c.Fold(state, r)
		n++
	})
	if err == nil && ferr != nil {
		err = fmt.Errorf("gateway: the state of the gateway: %w", ferr)
	}
	return state, !kept && (o.prev != nil || n > 0), err
}

// findLine — строка с хэшем hash и длиной n в файле f между from и size:
// место сразу за ней. from может стоять посреди строки — её конец не в
// счёт. torn — это последняя строка файла, и ей не хватает перевода строки.
func findLine(f *os.File, from, size int64, hash string, n int) (end int64, found, torn bool, err error) {
	skip := false
	if from > 0 {
		one := make([]byte, 1)
		if _, err := f.ReadAt(one, from-1); err != nil {
			return 0, false, false, err
		}
		skip = one[0] != '\n'
	}
	match := func(line []byte) bool {
		if len(line) != n {
			return false
		}
		sum := sha256.Sum256(line)
		return hex.EncodeToString(sum[:]) == hash
	}
	done, err := ReadLines(f, from, size, func(line []byte, e int64, long bool) {
		if skip {
			skip = false
			return
		}
		if !found && !long && match(line) {
			end, found = e, true
		}
	})
	if err != nil || found {
		return end, found, false, err
	}
	if !skip && size-done == int64(n) {
		tail := make([]byte, n)
		if _, err := f.ReadAt(tail, done); err != nil {
			return 0, false, false, err
		}
		if match(tail) {
			return size, true, true, nil
		}
	}
	return 0, false, false, nil
}

// tailSum — SHA-256 последних байтов файла перед at (до 64), hex.
func tailSum(f *os.File, at int64) (string, error) {
	n := min(at, 64)
	buf := make([]byte, n)
	if _, err := f.ReadAt(buf, at-n); err != nil {
		return "", err
	}
	sum := sha256.Sum256(buf)
	return hex.EncodeToString(sum[:]), nil
}

// lockChain берёт замок цепочки — файл рядом с головой (head + ".lock"): его
// не поворачивают и не подменяют, как файл квитанций, и писатели одной
// цепочки ждут друг друга, сколько бы раз файл квитанций ни повернули. Замок
// на самом файле квитанций этого не давал: писатель, ждавший его на прежнем
// файле, и писатель, открывший новый, писали оба — одним seq (P-672).
func lockChain(head string) (func(), error) {
	path := head + ".lock"
	f, err := openFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if isLink(err) {
		return nil, fmt.Errorf("gateway: the lock of the chain %s is a symbolic link", path)
	}
	if err != nil {
		return nil, fmt.Errorf("gateway: the lock of the chain: %w", err)
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = fmt.Errorf("gateway: the lock of the chain %s is not a regular file (%s)", path, fi.Mode().Type())
	}
	if err == nil {
		if err = lockFile(f); err != nil {
			err = fmt.Errorf("gateway: lock %s: %w", path, err)
		}
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

// afterBegin — для тестов: зовётся, когда место цепочки найдено, до головы
// перед строкой. Там другой писатель без замка цепочки прочёл бы ту же
// голову и подписал тот же seq (P-672).
var afterBegin func(path string)

// restoreHead возвращает голову, какой она была (prev — её байты; nil —
// её не было).
func restoreHead(path string, prev []byte) error {
	if prev == nil {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return writeRaw(path, prev, false)
}
