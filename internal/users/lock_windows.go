//go:build windows

package users

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// tryLock берёт замок файла, не дожидаясь: false без ошибки — его держит другая
// команда. Отпускает его закрытие файла. Замок здесь обязательный, но лежит он на
// файле рядом со списком, а тот читают все.
func tryLock(f *os.File) (bool, error) {
	err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, new(windows.Overlapped))
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return false, nil
	}
	return err == nil, err
}
