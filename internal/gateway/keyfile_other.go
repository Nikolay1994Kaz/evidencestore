//go:build !windows

package gateway

import "os"

// createKeyFile создаёт файл ключа, которого ещё нет: права 0600, их режет
// только umask, но не расширяет.
func createKeyFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

// checkKeyAccess под Unix ничего не проверяет: ключ создаётся с 0600, и
// прежние установки с другими правами отказом не ломаются (P-425 — про
// Windows, где режим файла ничего не закрывает).
func checkKeyAccess(string) error { return nil }
