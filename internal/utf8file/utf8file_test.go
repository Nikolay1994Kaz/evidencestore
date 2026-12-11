package utf8file

import (
	"errors"
	"strings"
	"testing"
)

// P-728: файл настроек, сохранённый под Windows с меткой BOM, читается; в
// UTF-16 и в Windows-1251 — отказ со словами, что с файлом и в какой строке,
// а не разбор, который молча портит русские строки.
func TestText(t *testing.T) {
	plain := "{\n \"name\": \"Отдел продаж\"\n}\n"
	if got, err := Text([]byte(plain)); err != nil || string(got) != plain {
		t.Errorf("UTF-8: %q %v", got, err)
	}
	if got, err := Text([]byte("\xEF\xBB\xBF" + plain)); err != nil || string(got) != plain {
		t.Errorf("UTF-8 with a BOM: %q %v", got, err)
	}
	if got, err := Text(nil); err != nil || len(got) != 0 {
		t.Errorf("an empty file: %q %v", got, err)
	}
	for name, data := range map[string]string{
		"UTF-16 LE": "\xFF\xFE{\x00}\x00",
		"UTF-16 BE": "\xFE\xFF\x00{\x00}",
	} {
		if _, err := Text([]byte(data)); !errors.Is(err, ErrEncoding) || !strings.Contains(err.Error(), "UTF-16") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// «Отдел» в Windows-1251 — в третьей строке.
	cp1251 := "{\n \"listen\": \":8443\",\n \"name\": \"\xCE\xF2\xE4\xE5\xEB\"\n}\n"
	if _, err := Text([]byte(cp1251)); !errors.Is(err, ErrEncoding) || !strings.Contains(err.Error(), "line 3 ") || !strings.Contains(err.Error(), "Windows-1251") {
		t.Errorf("Windows-1251: %v", err)
	}
	// Метка не в начале — не метка: это уже содержимое, и разбор JSON скажет своё.
	if got, err := Text([]byte("{}\xEF\xBB\xBF")); err != nil || len(got) != 5 {
		t.Errorf("a BOM that is not first: %q %v", got, err)
	}
}
