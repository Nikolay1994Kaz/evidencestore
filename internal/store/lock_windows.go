package store

// Хранилище работает и поддерживается только на Linux. Под Windows оно
// собирается ради тестов сборщика: они поднимают настоящее хранилище в том же
// процессе, а сборщик под Windows есть (internal/collector/os_windows.go).

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// tryLock берёт исключительный замок на открытом файле, не дожидаясь; busy —
// замок держит другой процесс.
func tryLock(f *os.File) (busy bool, err error) {
	var ol windows.Overlapped
	err = windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ol)
	return errors.Is(err, windows.ERROR_LOCK_VIOLATION), err
}
