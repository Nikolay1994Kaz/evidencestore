//go:build unix

package mcpcore

// Системный слой замка действий и счёта пределов для Unix: замок — flock,
// открытие файла замка без перехода по ссылке — O_NOFOLLOW, файл квитанций
// узнаётся по inode. Тела перенесены из ledger.go без изменений.

import (
	"errors"
	"os"
	"syscall"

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

// fileID — номер открытого файла в системе (inode; 0 — не узнать).
func fileID(f *os.File) uint64 {
	fi, err := f.Stat()
	if err != nil {
		return 0
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Ino
	}
	return 0
}
