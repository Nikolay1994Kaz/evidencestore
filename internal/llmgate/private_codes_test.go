package llmgate

// Текст в base64 не только в UTF-8 (P-482): Windows-1251, UTF-16, UTF-8 с
// битым байтом. Раньше такой файл не читался вовсе, и ИИН из него уходил в
// облако.

import (
	"bytes"
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"unicode/utf16"
)

// toCP1251 — текст в Windows-1251 (знаки вне неё не нужны тестам).
func toCP1251(t *testing.T, s string) []byte {
	t.Helper()
	var b []byte
	for _, r := range s {
		if r < 0x80 {
			b = append(b, byte(r))
			continue
		}
		c, ok := fromCP1251[r]
		if !ok {
			t.Fatalf("%q is not in Windows-1251", r)
		}
		b = append(b, c)
	}
	return b
}

// toUTF16 — текст в UTF-16 без метки порядка байтов.
func toUTF16(s string, be bool) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		if be {
			b = append(b, byte(u>>8), byte(u))
		} else {
			b = append(b, byte(u), byte(u>>8))
		}
	}
	return b
}

func TestPrivateBase64TextCodes(t *testing.T) {
	doc := "Клиент;ИИН;Карта\nТОО Ромашка;" + testIIN + ";4111 1111 1111 1111\nКонфиденциально\n"
	long := strings.Repeat("Обычная строка таблицы;1;2\n", 300) + doc // длиннее начала, которое смотрится первым
	p := Private{Terms: []string{"Ромашка"}}
	want := map[string]int{FindIIN: 1, FindCard: 1, FindMarker: 1, FindTerm: 1}
	none := map[string]int{}

	// PDF: начало — текст, дальше сжатый поток; ИИН — в его тексте.
	rnd := rand.New(rand.NewSource(5))
	stream := make([]byte, 8192)
	rnd.Read(stream)
	pdf := append([]byte("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"+strings.Repeat("1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n", 80)+
		"(ИИН "+testIIN+")\nstream\n"), stream...)
	// Случайные байты без нулей: не текст, хоть нулевого байта в них и нет.
	noZeros := make([]byte, 8192)
	for i := range noZeros {
		noZeros[i] = byte(rnd.Intn(255) + 1)
	}
	copy(noZeros[100:], " ИИН "+testIIN+" ")

	for _, c := range []struct {
		name string
		data []byte
		want map[string]int
	}{
		{"UTF-8", []byte(doc), want},
		{"Windows-1251", toCP1251(t, doc), want},
		{"Windows-1251, longer than the sniffed start", toCP1251(t, long), want},
		{"UTF-8 at the start, Windows-1251 past it", append([]byte(strings.Repeat("plain line of a log\n", 300)), toCP1251(t, doc)...), want},
		{"UTF-8 with a stray byte", []byte(doc + "\xff"), want},
		{"UTF-8 with a stray byte past the start", []byte(long + "\xff"), want},
		{"UTF-16LE with a byte order mark", append([]byte{0xFF, 0xFE}, toUTF16(doc, false)...), want},
		{"UTF-16LE without the mark", toUTF16(doc, false), want},
		{"UTF-16LE, longer than the sniffed start", append([]byte{0xFF, 0xFE}, toUTF16(long, false)...), want},
		{"UTF-16BE with a byte order mark", append([]byte{0xFE, 0xFF}, toUTF16(doc, true)...), want},
		{"UTF-16BE without the mark", toUTF16(doc, true), want},
		// Только буквы: нулей нет, UTF-16 узнаётся по одной метке.
		{"UTF-16LE with a mark, letters only", append([]byte{0xFF, 0xFE}, toUTF16("КОНФИДЕНЦИАЛЬНО", false)...), map[string]int{FindMarker: 1}},
		{"UTF-16BE with a mark, letters only", append([]byte{0xFE, 0xFF}, toUTF16("КОНФИДЕНЦИАЛЬНО", true)...), map[string]int{FindMarker: 1}},
		// UTF-8, где управляющих знаков много, а буква разрезана концом начала:
		// текст, как и до P-482.
		{"UTF-8 with control bytes, a letter cut at the sniffed start", []byte("x" + strings.Repeat("\x07я", 1100) + " ИИН " + testIIN + " "), map[string]int{FindIIN: 1}},
		// Не текст — как раньше: картинка, архив, PDF, шум.
		{"a picture", append(bytes.Clone(pngHead), bytes.Repeat([]byte{0xfe, 0x01}, 4000)...), none},
		{"a zip", append([]byte("PK\x03\x04\x14\x00"), bytes.Repeat([]byte("Ромашка "), 600)...), none},
		{"a PDF", pdf, none},
		{"random bytes without zeros", noZeros, none},
	} {
		for _, body := range []string{
			`{"messages":[{"role":"user","content":[{"type":"document","source":{"type":"base64","media_type":"text/plain","data":"` + b64(c.data) + `"}}]}]}`,
			`{"input":[{"type":"input_file","file_data":"data:text/csv;base64,` + b64(c.data) + `"}]}`,
		} {
			got, ok := scanOf(t, p, body)
			if !ok || !reflect.DeepEqual(got, c.want) {
				t.Errorf("%s: found %v (ok %v), want %v", c.name, got, ok, c.want)
			}
		}
	}
}

// Кодировку текстов в base64 решает начало; UTF-16 без метки — по нулям через
// байт, и только когда они почти все на одной чётности.
func TestPrivateTextCode(t *testing.T) {
	for _, c := range []struct {
		name string
		b    []byte
		want int
	}{
		{"empty", nil, codeNone},
		{"ASCII", []byte("hello, 123"), code8},
		{"UTF-8", []byte("привет"), code8},
		{"Windows-1251", []byte("\xef\xf0\xe8\xe2\xe5\xf2, 123"), code8},
		{"UTF-8 with escape sequences", []byte("\x1b[31mошибка\x1b[0m\n"), code8},
		{"UTF-16LE mark", []byte{0xFF, 0xFE, 'a', 0}, code16LE},
		{"UTF-16BE mark", []byte{0xFE, 0xFF, 0, 'a'}, code16BE},
		{"UTF-16LE, Cyrillic and digits", toUTF16("ИИН 900101300017", false), code16LE},
		{"UTF-16BE, Cyrillic and digits", toUTF16("ИИН 900101300017", true), code16BE},
		{"zeros on both sides", []byte{'a', 0, 0, 'b', 'c', 0, 0, 'd'}, codeNone},
		{"a lone zero", []byte("abc\x00def"), codeNone},
		{"control bytes", bytes.Repeat([]byte{0x01, 0x02, 0xff, 'a', 0x05}, 100), codeNone},
	} {
		if got := textCode(c.b, false); got != c.want {
			t.Errorf("%s: code %d, want %d", c.name, got, c.want)
		}
	}
	// Разрезанный на конце начала знак UTF-8 — не повод считать текст чужим.
	if got := textCode([]byte("Конфиденциально")[:5], true); got != code8 {
		t.Errorf("a cut start: code %d", got)
	}
}
