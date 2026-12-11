// Package utf8file — файл настроек, который правят руками, как текст UTF-8.
//
// Под Windows файл легко сохранить не так: Windows PowerShell 5.1
// (Set-Content -Encoding UTF8) и старый Блокнот ставят в начало метку BOM,
// «>» и Out-File пишут UTF-16, редактор с кодировкой по умолчанию —
// Windows-1251. Разбор JSON на метке падает со словами «invalid character
// 'ï'», а байты не из UTF-8 в строках молча заменяет на U+FFFD: русское имя
// отдела или слово из private.terms после такого сохранения ни с чем не
// совпадает, и служба об этом не говорит (P-728).
package utf8file

import (
	"bytes"
	"errors"
	"fmt"
	"unicode/utf8"
)

// ErrEncoding — файл не в UTF-8.
var ErrEncoding = errors.New("the file is not UTF-8")

// Text отдаёт содержимое файла настроек без метки BOM. UTF-16 и байты не из
// UTF-8 — ошибка со словами, как сохранить файл.
func Text(data []byte) ([]byte, error) {
	switch {
	case bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}):
		data = data[3:]
	case bytes.HasPrefix(data, []byte{0xFF, 0xFE}), bytes.HasPrefix(data, []byte{0xFE, 0xFF}):
		return nil, fmt.Errorf("%w: it is UTF-16 (Windows PowerShell writes it with `>` and Out-File). Save it as UTF-8: in Notepad, Save as, Encoding UTF-8; in PowerShell, [IO.File]::WriteAllText(path, text)", ErrEncoding)
	}
	if !utf8.Valid(data) {
		line, at := 1, 0
		for at < len(data) {
			r, n := utf8.DecodeRune(data[at:])
			if r == utf8.RuneError && n == 1 {
				break
			}
			if r == '\n' {
				line++
			}
			at += n
		}
		return nil, fmt.Errorf("%w: line %d has bytes of another encoding (Windows-1251, if an editor saved Russian text its own way). Save it as UTF-8: in Notepad, Save as, Encoding UTF-8", ErrEncoding, line)
	}
	return data, nil
}
