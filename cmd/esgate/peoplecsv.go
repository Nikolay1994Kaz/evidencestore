package main

// CSV людей для esgate users issue, как его сохраняют в офисе (P-691): Excel
// на русской Windows пишет «CSV (разделители — запятые)» с точкой с запятой
// между столбцами и в Windows-1251, «Текст Юникод» — в UTF-16 с табуляцией,
// «CSV UTF-8» — с меткой порядка байтов. До 09.12 команда брала только
// запятую и UTF-8 и отвечала на файл из Excel ошибкой о столбце
// «name;access;department».

import (
	"bytes"
	"encoding/binary"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// peopleMax — файл людей больше не читается: в нём строка на человека.
const peopleMax = 16 << 20

// people — разобранный CSV: строки, номер строки файла у каждой (для
// сообщений), разделитель столбцов (им же пишется ответ с токенами: его
// откроют той же программой) и кодировка.
type people struct {
	rows  [][]string
	lines []int
	comma rune
	codec string // "UTF-8", "UTF-16", "Windows-1251"
}

// readPeople разбирает CSV людей: кодировку и разделитель столбцов узнаёт
// сам. Разделитель — тот из «;», табуляции и «,», что есть в первой строке
// (в ней имена столбцов, а в них этих знаков нет); в этом порядке: в файле с
// «;» запятая стоит внутри ячейки («llm,view»), а не между столбцами.
func readPeople(raw []byte) (people, error) {
	if len(raw) > peopleMax {
		return people{}, fmt.Errorf("the file is larger than %d MiB", peopleMax>>20)
	}
	text, codec, err := csvText(raw)
	if err != nil {
		return people{}, err
	}
	head, _, _ := strings.Cut(text, "\n")
	comma := ','
	switch {
	case strings.Contains(head, ";"):
		comma = ';'
	case strings.Contains(head, "\t"):
		comma = '\t'
	}
	r := csv.NewReader(strings.NewReader(text))
	r.Comma = comma
	r.FieldsPerRecord = -1
	r.TrimLeadingSpace = true
	out := people{comma: comma, codec: codec}
	for {
		row, err := r.Read()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return people{}, err
		}
		// Excel оставляет строки из одних разделителей на месте стёртых:
		// это не люди.
		if strings.TrimSpace(strings.Join(row, "")) == "" {
			continue
		}
		line, _ := r.FieldPos(0)
		out.rows, out.lines = append(out.rows, row), append(out.lines, line)
	}
}

// csvText — текст файла в UTF-8 и имя его кодировки. С меткой порядка
// байтов — по метке; без неё — UTF-8, если файл в ней складывается, иначе
// Windows-1251: другой однобайтной кодировки у Excel на русской Windows нет.
func csvText(raw []byte) (text, codec string, err error) {
	switch {
	case bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}):
		raw = raw[3:]
	case bytes.HasPrefix(raw, []byte{0xFF, 0xFE}):
		return utf16Text(raw[2:], binary.LittleEndian)
	case bytes.HasPrefix(raw, []byte{0xFE, 0xFF}):
		return utf16Text(raw[2:], binary.BigEndian)
	}
	if bytes.IndexByte(raw, 0) >= 0 {
		return "", "", errors.New("the file is not text (it has zero bytes): save the sheet as «CSV UTF-8»")
	}
	if utf8.Valid(raw) {
		return string(raw), "UTF-8", nil
	}
	var sb strings.Builder
	sb.Grow(len(raw) * 2)
	for _, c := range raw {
		switch {
		case c < 0x80:
			sb.WriteByte(c)
		case c < 0xC0:
			sb.WriteRune(cp1251High[c-0x80])
		default:
			sb.WriteRune(0x0410 + rune(c-0xC0)) // А–я идут подряд
		}
	}
	return sb.String(), "Windows-1251", nil
}

func utf16Text(raw []byte, order binary.ByteOrder) (string, string, error) {
	if len(raw)%2 != 0 {
		return "", "", errors.New("the file is UTF-16 with an odd number of bytes: it is cut short")
	}
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = order.Uint16(raw[2*i:])
	}
	return string(utf16.Decode(units)), "UTF-16", nil
}

// cp1251High — знаки Windows-1251 для байтов 0x80–0xBF (0xC0–0xFF — буквы
// А–я подряд); свободный байт 0x98 — знак замены.
var cp1251High = [64]rune{
	0x0402, 0x0403, 0x201A, 0x0453, 0x201E, 0x2026, 0x2020, 0x2021,
	0x20AC, 0x2030, 0x0409, 0x2039, 0x040A, 0x040C, 0x040B, 0x040F,
	0x0452, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
	0xFFFD, 0x2122, 0x0459, 0x203A, 0x045A, 0x045C, 0x045B, 0x045F,
	0x00A0, 0x040E, 0x045E, 0x0408, 0x00A4, 0x0490, 0x00A6, 0x00A7,
	0x0401, 0x00A9, 0x0404, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x0407,
	0x00B0, 0x00B1, 0x0406, 0x0456, 0x0491, 0x00B5, 0x00B6, 0x00B7,
	0x0451, 0x2116, 0x0454, 0x00BB, 0x0458, 0x0405, 0x0455, 0x0457,
}

// peopleColumn — имя столбца по заголовку: английское, как в справке, или
// русское, как его назовут в таблице офиса.
func peopleColumn(h string) (string, bool) {
	h = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(h, "\uFEFF")))
	switch h {
	case "name", "access", "department", "sees", "expires", "email", "owner":
		return h, true
	case "e-mail", "почта", "эл. почта", "электронная почта":
		return "email", true
	case "имя", "логин":
		return "name", true
	case "доступ":
		return "access", true
	case "отдел":
		return "department", true
	case "видит":
		return "sees", true
	case "срок":
		return "expires", true
	case "ответственный", "отвечает":
		return "owner", true
	}
	return h, false
}
