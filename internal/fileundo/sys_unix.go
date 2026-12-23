//go:build unix

package fileundo

import (
	"errors"
	"io/fs"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// statOf — номер файла, время его последнего изменения (и прав, и имени: правка
// с возвращённым временем файла его не обманет) и номер диска.
func statOf(fi fs.FileInfo) (ino uint64, ctime int64, dev uint64) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, 0
	}
	return uint64(st.Ino), ctimeOf(st), uint64(st.Dev)
}

// openRead открывает файл на чтение; канал на его месте не подвешивает.
func openRead(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

func flock(f *os.File, alone bool) error {
	how := unix.LOCK_SH
	if alone {
		how = unix.LOCK_EX
	}
	for {
		if err := unix.Flock(int(f.Fd()), how); err != unix.EINTR {
			return err
		}
	}
}

// isNotDir — на пути к файлу вместо папки — файл: самого файла, значит, нет.
func isNotDir(err error) bool { return errors.Is(err, syscall.ENOTDIR) }

// links — сколько имён у файла: больше одного — копия и файл репозитория — одно
// и то же место на диске.
func links(fi fs.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Nlink)
	}
	return 1
}
