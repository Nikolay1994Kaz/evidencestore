//go:build unix

package collector

// Что тесты и симуляция спрашивают у системы от имени «приложения», которое
// пишет журнал; у Windows — os_windows_test.go.

import (
	"os"
	"testing"
)

// chmodDenies — chmod отнимает доступ к файлу и каталогу.
const chmodDenies = true

// needChmod пропускает тест там, где доступ правами Unix не отнять.
func needChmod(*testing.T) {}

// openAppend — как приложение открывает свой журнал на дозапись.
func openAppend(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
}

// createLog — logrotate create: новый пустой журнал с заданными правами.
func createLog(path string, mode os.FileMode) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY, mode)
}
