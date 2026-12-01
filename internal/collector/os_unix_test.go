//go:build unix

package collector

// Что тесты и симуляция делают с файлами от имени «приложения», которое пишет
// журнал, и «администратора», который отнимает доступ; у Windows —
// os_windows_test.go. На Unix доступ отнимают права (chmod).

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// dirDenies — права на каталог отнимают листинг и запись в него.
const dirDenies = true

// needChmod пропускает тест там, где доступ правами Unix не отнять.
func needChmod(*testing.T) {}

// openAppend — как приложение открывает свой журнал на дозапись.
func openAppend(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
}

// createLog — logrotate create: новый пустой журнал. locked — с правами, при
// которых приложению писать можно, а сборщику не прочитать; unlock их
// исправляет (через дескриптор — где бы файл к тому времени ни лежал).
func createLog(path string, locked bool) (f *os.File, unlock func(), err error) {
	mode := os.FileMode(0o600)
	if locked {
		mode = 0o200
	}
	f, err = os.OpenFile(path, os.O_CREATE|os.O_WRONLY, mode)
	return f, func() { f.Chmod(0o600) }, err
}

// denyRead отнимает доступ на чтение у тех, кто откроет файл после этого:
// открытые дескрипторы читают и дальше, писать, переименовать и удалить файл
// можно. allow возвращает доступ и зовётся сколько угодно раз; ok — доступ
// отнят.
func denyRead(path string) (allow func(), ok bool) {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return nil, false
	}
	if err := f.Chmod(0o200); err != nil {
		f.Close()
		return nil, false
	}
	var once sync.Once
	return func() { once.Do(func() { f.Chmod(0o600); f.Close() }) }, true
}

// denySpool — в spool_dir не создать и не удалить файл (права, место): буфер
// не открывает новый сегмент, файлы состояния не пишутся.
func denySpool(spoolDir string) (allow func()) {
	dirs := []string{spoolDir, filepath.Join(spoolDir, "spool")}
	for _, d := range dirs {
		os.Chmod(d, 0o500)
	}
	return func() {
		for _, d := range dirs {
			os.Chmod(d, 0o700)
		}
	}
}
