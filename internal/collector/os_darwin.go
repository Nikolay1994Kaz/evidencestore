package collector

import (
	"os"
	"syscall"
)

// На macOS statx нет; время рождения файла лежит в обычном stat
// (Birthtimespec), APFS и HFS+ его знают.

// birthOf — время рождения открытого файла, unix-нс; 0 — не узнать.
func birthOf(f *os.File) int64 {
	fi, err := f.Stat()
	if err != nil {
		return 0
	}
	return birthFrom(fi)
}

// birthAt — время рождения файла по пути, если там файл с этим inode; 0 —
// не знаем. Файл не открывается: прав на чтение не нужно.
func birthAt(path string, ino uint64) int64 {
	fi, err := os.Stat(path)
	if err != nil || inode(fi) != ino {
		return 0
	}
	return birthFrom(fi)
}

func birthFrom(fi os.FileInfo) int64 {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0
	}
	return st.Birthtimespec.Sec*1e9 + st.Birthtimespec.Nsec
}
