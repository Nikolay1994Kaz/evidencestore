//go:build unix

package progress

import (
	"errors"
	"os"
	"syscall"
)

// fileID — номер файла, по которому его узнаёт сборщик (collector.inode):
// inode.
func fileID(_ *os.File, fi os.FileInfo) (uint64, error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("the system gives no inode for the file")
	}
	return uint64(st.Ino), nil
}
