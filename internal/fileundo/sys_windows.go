package fileundo

import (
	"errors"
	"io/fs"
	"os"

	"golang.org/x/sys/windows"
)

// statOf — Windows ни номера файла, ни времени изменения прав в сведениях о нём
// не даёт: неизменность судится по размеру и времени файла.
func statOf(fs.FileInfo) (ino uint64, ctime int64, dev uint64) { return 0, 0, 0 }

func openRead(path string) (*os.File, error) { return os.Open(path) }

func flock(f *os.File, alone bool) error {
	var how uint32
	if alone {
		how = windows.LOCKFILE_EXCLUSIVE_LOCK
	}
	var ol windows.Overlapped
	return windows.LockFileEx(windows.Handle(f.Fd()), how, 0, 1, 0, &ol)
}

// isNotDir — на пути к файлу вместо папки — файл: самого файла, значит, нет.
func isNotDir(err error) bool { return errors.Is(err, windows.ERROR_PATH_NOT_FOUND) }

// links — Windows числа имён файла в сведениях о нём не даёт: копия считается
// занимающей своё место.
func links(fs.FileInfo) uint64 { return 1 }
