package collector

import (
	"os"

	"golang.org/x/sys/unix"
)

// birthOf — время рождения открытого файла (statx btime), unix-нс; 0 —
// файловая система не знает.
func birthOf(f *os.File) int64 {
	var st unix.Statx_t
	if err := unix.Statx(int(f.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_BTIME, &st); err != nil || st.Mask&unix.STATX_BTIME == 0 {
		return 0
	}
	return st.Btime.Sec*1e9 + int64(st.Btime.Nsec)
}

// birthAt — время рождения файла по пути, если там файл с этим inode; 0 —
// не знаем. Файл не открывается: прав на чтение не нужно.
func birthAt(path string, ino uint64) int64 {
	var st unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, path, 0, unix.STATX_BTIME|unix.STATX_INO, &st); err != nil ||
		st.Ino != ino || st.Mask&unix.STATX_BTIME == 0 {
		return 0
	}
	return st.Btime.Sec*1e9 + int64(st.Btime.Nsec)
}
