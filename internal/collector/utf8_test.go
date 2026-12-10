package collector

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Nikolay1994Kaz/evidencestore/internal/utf8file"
)

// P-728: настройки, сохранённые под Windows. С меткой BOM (Windows PowerShell
// 5.1, старый Блокнот) файл читается, как без неё; в Windows-1251 — отказ со
// словами о кодировке, а не служба, у которой русские строки молча испорчены.
func TestConfigFileSavedByWindows(t *testing.T) {
	dir := t.TempDir()
	bom, cp := filepath.Join(dir, "bom.json"), filepath.Join(dir, "cp1251.json")
	if err := os.WriteFile(bom, []byte("\xEF\xBB\xBF{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cp, []byte("{\"server\": \"\xCE\xF2\xE4\xE5\xEB\"}"), 0o600); err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(dir, "plain.json")
	if err := os.WriteFile(plain, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, want := LoadConfig(plain)
	_, err := LoadConfig(bom)
	// Чего в настройках не хватает, validate перечисляет в порядке обхода
	// карты: строки ошибки сравниваются без порядка.
	lines := func(err error) string {
		if err == nil {
			return ""
		}
		l := strings.Split(strings.ReplaceAll(err.Error(), "bom.json", "plain.json"), "\n")
		for i := range l {
			l[i] = strings.TrimSpace(l[i])
		}
		slices.Sort(l)
		return strings.Join(l, "\n")
	}
	if want == nil || lines(err) != lines(want) || strings.Contains(lines(err), "invalid character") {
		t.Errorf("with a BOM: %v; without it: %v", err, want)
	}
	_, err = LoadConfig(cp)
	if !errors.Is(err, utf8file.ErrEncoding) || !strings.Contains(err.Error(), "cp1251.json") {
		t.Errorf("Windows-1251: %v", err)
	}
}
