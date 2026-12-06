package onecinput

// Отпечаток прочитанного: SHA-256 байт файла журнала от начала до места, в
// которых буква статуса транзакции каждой записи заменена на «?» — 1С правит
// её на месте, и это не правка журнала. Запись здесь узнаётся по байтам, без
// разбора: «{» в начале строки, 14 цифр, запятая, буква N, U, C или R,
// запятая. Так отпечаток до места после перезапуска считается одним проходом
// по файлу со скоростью SHA-256, без разбора записей, и совпадает с тем, что
// считался по ходу чтения: это одна и та же функция одних и тех же байт.

import (
	"bytes"
	"crypto/sha256"
	"encoding"
	"hash"
)

// patLen — начало записи с буквой статуса: «{», 14 цифр, «,», буква, «,».
const patLen = 18

// masker — отпечаток потока байт файла журнала.
type masker struct {
	h     hash.Hash
	carry []byte // хвост, в котором ещё может начинаться запись
	prev  byte   // байт перед carry
	n     int64  // принято байт
}

func newMasker() *masker { return &masker{h: sha256.New()} }

// Write принимает следующие байты файла.
func (m *masker) Write(p []byte) {
	m.n += int64(len(p))
	buf := append(m.carry, p...)
	end := len(buf) - (patLen - 1)
	if end <= 0 {
		m.carry = buf
		return
	}
	for i := 0; i < end; {
		k := bytes.IndexByte(buf[i:end], '{')
		if k < 0 {
			break
		}
		i += k
		prev := m.prev
		if i > 0 {
			prev = buf[i-1]
		}
		if prev == '\n' && recordStart(buf, i) && buf[i+17] == ',' {
			switch buf[i+16] {
			case 'N', 'U', 'C', 'R':
				buf[i+16] = '?'
			}
		}
		i++
	}
	m.h.Write(buf[:end])
	m.prev = buf[end-1]
	m.carry = append([]byte(nil), buf[end:]...)
}

// Sum — отпечаток принятого. Хвост, где запись начаться уже не может
// (место — конец записи), входит как есть; поток после Sum продолжается.
func (m *masker) Sum() []byte {
	st, err := m.h.(encoding.BinaryMarshaler).MarshalBinary()
	if err != nil {
		panic(err) // sha256 состояние отдаёт всегда
	}
	c := sha256.New()
	if err := c.(encoding.BinaryUnmarshaler).UnmarshalBinary(st); err != nil {
		panic(err)
	}
	c.Write(m.carry)
	return c.Sum(nil)
}
