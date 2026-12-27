//go:build unix

package users

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// tryLock берёт замок файла, не дожидаясь: false без ошибки — его держит другая
// команда. Отпускает его закрытие файла.
func tryLock(f *os.File) (bool, error) {
	err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EINTR) {
		return false, nil
	}
	return err == nil, err
}
