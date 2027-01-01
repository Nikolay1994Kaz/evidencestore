package gateway

// Системный слой файла квитанций для страницы в браузере (витрина, DECISIONS, п. 168): файлы
// лежат в памяти одной страницы, пишет и читает их одна программа. Ни другого писателя, ни
// ссылок, ни дыр, ни диска под ними нет.

import (
	"os"
)

func lockFile(*os.File) error { return nil }

func openFile(path string, flag int, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(path, flag, perm)
}

func replace(tmp, path string) error { return os.Rename(tmp, path) }

func isLink(error) bool { return false }

// writeEnd — писатель один: конец его записи — конец файла.
func writeEnd(f *os.File) (int64, error) {
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return st.Size(), nil
}

// NextData — данные начинаются там, где спросили: дыр в памяти нет.
func NextData(_ *os.File, off, _ int64) (int64, bool) { return off, true }

func syncDir(string) error { return nil }

func truncateTo(f *os.File, _ string, size int64) error { return f.Truncate(size) }

func fileKey(f *os.File) string { return f.Name() }
