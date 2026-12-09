//go:build unix

package mcpcore

// Системный слой замка действий агента для Unix: замок — flock, открытие
// файла замка без перехода по ссылке — O_NOFOLLOW.

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// openLock открывает файл замка действий агента, создавая его: сам файл, а
// не ссылку на месте пути.
func openLock(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0o600)
}

// tryLock берёт замок файла, не дожидаясь: false без ошибки — замок держит
// другой сеанс.
func tryLock(f *os.File) (bool, error) {
	err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return false, nil
	}
	return err == nil, err
}

// unlock отпускает замок.
func unlock(f *os.File) { unix.Flock(int(f.Fd()), unix.LOCK_UN) }
