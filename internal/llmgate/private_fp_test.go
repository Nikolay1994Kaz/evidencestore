package llmgate

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// Ложные срабатывания проверки личного на чужом коде: исходники Go, с
// которыми собран тест, — десять тысяч файлов кода, тестов и их данных, где
// личного нет (ключи в testdata — настоящие находки).
//
// Замер 09.12.2026 на Go 1.24.7, 9959 файлов: до правки срабатывали 113
// (1,1%) — 99 «карт» (метки времени и числа через пробел, каждое десятое
// сходится по Луну), 8 «грифов» (confidential внутри confidentiality), 6
// секретов; после — 22 (0,22%): 16 карт (числа из таблиц math и rand, которые
// по началу, длине и Луну не отличить от номера), 6 секретов (ключи PEM и
// пароли в адресах из testdata), грифов нет. Один такой файл в разговоре —
// и сеанс разработчика сутки идёт к локальной модели, поэтому доля держится
// тестом: правило, которое её поднимет, сюда придёт раньше, чем к людям.
func TestFalsePositivesOnGoSource(t *testing.T) {
	if testing.Short() {
		t.Skip("reads ten thousand files")
	}
	root := filepath.Join(runtime.GOROOT(), "src")
	if _, err := os.Stat(filepath.Join(root, "strings", "strings.go")); err != nil {
		t.Skipf("no Go sources at %s", root)
	}
	sc, err := newScanner(Private{})
	if err != nil {
		t.Fatal(err)
	}
	files := 0
	byKind := map[string][]string{} // вид → файлы, где он нашёлся
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if info, err := d.Info(); err != nil || info.Size() == 0 || info.Size() > 2<<20 {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil || strings.IndexByte(string(b), 0) >= 0 { // не текст
			return nil
		}
		files++
		seen := map[string]bool{}
		for _, x := range sc.spans(string(b)) {
			if !seen[x.kind] {
				seen[x.kind] = true
				rel, _ := filepath.Rel(root, path)
				byKind[x.kind] = append(byKind[x.kind], filepath.ToSlash(rel))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 3000 {
		t.Skipf("only %d files at %s: the measure proves little", files, root)
	}
	var kinds []string
	for k := range byKind {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		t.Logf("%s: %d of %d files", k, len(byKind[k]), files)
	}
	// Пределы — с запасом к замеру: версии Go разнятся десятком файлов.
	for _, c := range []struct {
		kind  string
		share float64 // не больше такой доли файлов
	}{
		{FindCard, 0.004}, {FindSecret, 0.002}, {FindIIN, 0.001}, {FindPhone, 0.001}, {FindIBAN, 0.0005}, {FindDoc, 0.001},
	} {
		if n := len(byKind[c.kind]); float64(n) > c.share*float64(files) {
			t.Errorf("%s in %d of %d files, more than %.2f%%: %s", c.kind, n, files, 100*c.share, strings.Join(byKind[c.kind], ", "))
		}
	}
	// Грифов в чужом коде нет вовсе: слово текста — не пометка документа.
	if m := byKind[FindMarker]; len(m) > 0 {
		t.Errorf("a document marker in %d files of source code: %s", len(m), strings.Join(m, ", "))
	}
}
