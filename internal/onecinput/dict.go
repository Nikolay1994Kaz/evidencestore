package onecinput

// Словарь журнала — файл 1Cv8.lgf. Записи .lgp называют пользователя,
// компьютер, приложение, событие и объект метаданных номерами, а имена — в
// словаре. 1С дописывает его, пока работает: новое имя ложится в словарь
// раньше записи, которая на него ссылается, но вход мог прочитать словарь
// раньше, чем оно легло, — поэтому неизвестный номер — повод дочитать
// словарь, а не ошибка.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// DictFile — имя словаря в каталоге журнала.
const DictFile = "1Cv8.lgf"

// SQLiteFile — журнал 1С в формате SQLite: вход его не читает.
const SQLiteFile = "1Cv8.lgd"

// Виды строк словаря (первое поле).
const (
	kindUser     = "1" // {1, uuid, "имя", n}
	kindComputer = "2" // {2, "имя", n}
	kindApp      = "3"
	kindEvent    = "4"
	kindMeta     = "5" // {5, uuid, "имя", n}: сначала пишется без имени
	kindServer   = "6"
	kindMainPort = "7"
	kindAddPort  = "8"
)

// named — имя из словаря и, у пользователя и объекта метаданных, его UUID.
type named struct{ name, id string }

type dict struct {
	path string
	open func(string) (*os.File, error)
	log  string // номер журнала из заголовка
	off  int64  // прочитано до (конец последней целой строки)
	size int64
	m    map[string]map[string]named // вид → номер → имя
	// skipped — словарь пропустил байты не в его формате (мусор или строку,
	// оборванную сбоем посреди записи): с какого места и сколько.
	skipped func(off int64, n int)
	// tail — последние байты прочитанного (до off): другие на месте — словарь
	// переписали не дописыванием, он читается с начала.
	tail []byte
}

func newDict(dir string, open func(string) (*os.File, error)) *dict {
	return &dict{path: filepath.Join(dir, DictFile), open: open, m: map[string]map[string]named{}}
}

// refresh дочитывает словарь. Файл стал короче или у него другой номер
// журнала — журнал завели заново: словарь читается с начала.
func (d *dict) refresh() error {
	f, err := d.open(d.path)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if fi.Size() < d.off {
		d.reset()
	}
	if fi.Size() == d.size && d.off > 0 {
		return nil
	}
	if len(d.tail) > 0 {
		was := make([]byte, len(d.tail))
		if _, err := f.ReadAt(was, d.off-int64(len(was))); err != nil || !bytes.Equal(was, d.tail) {
			d.reset()
		}
	}
	d.size = fi.Size()
	data := make([]byte, fi.Size()-d.off)
	if _, err := f.ReadAt(data, d.off); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	i := 0
	if d.off == 0 {
		log, start, ok, err := parseHeader(data)
		if err != nil {
			return fmt.Errorf("%s: %w", d.path, err)
		}
		if !ok {
			return nil
		}
		d.log, i = log, start
	}
	for {
		j, err := nextValue(data, i)
		if err == nil && j >= len(data) {
			break
		}
		var v value
		next, ok := 0, false
		if err == nil {
			v, next, ok, err = parseValue(data, j)
		}
		if err == nil && !ok {
			// Строка не кончилась. За ней уже есть строка словаря — эта
			// оборвана (1С упала посреди записи); нет — ещё пишется.
			if dictResync(data, j+1) < 0 {
				break
			}
			err = errTorn
		}
		if err != nil {
			// Не формат словаря: до следующей строки словаря — пропустить,
			// иначе имена после этого места не узнались бы никогда.
			k := dictResync(data, j+1)
			if k < 0 {
				break // ждать: дальше, может быть, допишут
			}
			if d.skipped != nil {
				d.skipped(d.off+int64(j), k-j)
			}
			i = k
			continue
		}
		d.add(v)
		i = next
	}
	d.off += int64(i)
	d.tail = append(d.tail, data[:i]...)
	d.tail = bytes.Clone(d.tail[max(0, len(d.tail)-64):])
	return nil
}

// dictResync — начало следующей строки словаря с места i: перевод строки,
// «{», номер вида (одна-две цифры) и запятая; -1 — в буфере его нет.
func dictResync(b []byte, i int) int {
	for i < len(b) {
		k := bytes.Index(b[i:], []byte("\n{"))
		if k < 0 {
			return -1
		}
		i += k + 1
		d := i + 1
		for d < len(b) && d < i+3 && b[d] >= '0' && b[d] <= '9' {
			d++
		}
		if d >= len(b) {
			return -1
		}
		if d > i+1 && b[d] == ',' {
			return i
		}
	}
	return -1
}

func (d *dict) reset() {
	d.off, d.size, d.log, d.tail = 0, 0, "", nil
	d.m = map[string]map[string]named{}
}

func (d *dict) add(v value) {
	kind := v.field(0).str()
	var n string
	var e named
	switch kind {
	case kindUser, kindMeta:
		e, n = named{id: v.field(1).str(), name: v.field(2).str()}, v.field(3).str()
	case kindComputer, kindApp, kindEvent, kindServer, kindMainPort, kindAddPort:
		e, n = named{name: v.field(1).str()}, v.field(2).str()
	default:
		return
	}
	if n == "" {
		return
	}
	m := d.m[kind]
	if m == nil {
		m = map[string]named{}
		d.m[kind] = m
	}
	// Объект метаданных сначала пишется без имени, потом — с ним, под тем же
	// номером: пустое имя не затирает известное.
	if old, ok := m[n]; ok && e.name == "" && old.name != "" {
		return
	}
	m[n] = e
}

// lookup — имя номера n вида kind; found == false — в словаре его нет.
func (d *dict) lookup(kind, n string) (named, bool) {
	e, ok := d.m[kind][n]
	return e, ok
}
