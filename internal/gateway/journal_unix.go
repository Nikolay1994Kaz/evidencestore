//go:build unix

package gateway

// Системный слой файла квитанций для Unix: замок писателей — flock, открытие
// без перехода по ссылке — O_NOFOLLOW, дыры разреженного файла — SEEK_DATA.
// Тела функций перенесены из journal.go без изменений.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// lockFile берёт замок писателей файла квитанций и ждёт, пока его отпустят.
// flock рекомендательный: читателям (сборщику) он не мешает. Отпускает его
// Close.
func lockFile(f *os.File) error {
	return again(func() error { return unix.Flock(int(f.Fd()), unix.LOCK_EX) })
}

// again повторяет системный вызов, пока его прерывает сигнал (EINTR).
// Обработчики Go стоят с SA_RESTART, и на своём диске ядро повторяет flock
// само; на сетевой файловой системе и на FUSE (каталог, проброшенный в
// контейнер Docker Desktop) прерванное ожидание замка возвращается ошибкой, и
// квитанция не записалась бы (P-468). Так же делает замок файла в самом Go
// (cmd/go/internal/lockedfile).
func again(call func() error) error {
	for {
		if err := call(); err != unix.EINTR {
			return err
		}
	}
}

// openFile открывает сам файл по пути, а не ссылку на его месте (O_NOFOLLOW:
// ссылка — ошибка, её узнаёт isLink). O_NONBLOCK — чтобы FIFO на месте файла
// не повесил открытие; что открылся обычный файл, проверяет звавший.
func openFile(path string, flag int, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(path, flag|unix.O_NOFOLLOW|unix.O_NONBLOCK, perm)
}

// replace ставит tmp на место path: читатель, у которого path открыт, дочитывает
// прежний файл.
func replace(tmp, path string) error { return os.Rename(tmp, path) }

// isLink — openFile отказал потому, что на месте пути ссылка.
func isLink(err error) bool { return errors.Is(err, unix.ELOOP) }

// writeEnd — место сразу за последней записью в f: с O_APPEND запись легла в
// конец файла, каким он был в тот миг, и указатель файла стоит за ней.
func writeEnd(f *os.File) (int64, error) { return f.Seek(0, io.SeekCurrent) }

// NextData — первое место с данными в f не раньше off (lseek SEEK_DATA); ok
// = false — дальше до size одна дыра. Файловая система без SEEK_DATA дыр не
// называет: тогда — off.
func NextData(f *os.File, off, size int64) (int64, bool) {
	at, err := unix.Seek(int(f.Fd()), off, unix.SEEK_DATA)
	switch {
	case errors.Is(err, unix.ENXIO):
		return size, false
	case err != nil || at < off:
		return off, true
	case at >= size:
		return size, false
	}
	return at, true
}

// syncDir — fsync каталога: переименование в нём ложится на диск.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// truncateTo обрезает файл квитанций до size: дескриптор открыт на чтение и
// запись, O_APPEND обрезке не мешает.
func truncateTo(f *os.File, _ string, size int64) error { return f.Truncate(size) }

// fileKey — какой это файл в системе: устройство и inode ("" — не узнать).
// Голова цепочки помнит его у квитанции, которая ложится (Next.File).
func fileKey(f *os.File) string {
	fi, err := f.Stat()
	if err != nil {
		return ""
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%d:%d", st.Dev, st.Ino)
}
