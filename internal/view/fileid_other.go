//go:build !windows

package view

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// fileID — номер файла в системе: устройство и inode. Переименование его не
// меняет.
func fileID(_ *os.File, st os.FileInfo) (string, error) {
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return "", errors.New("the system gives no inode for the file")
	}
	// uint64: на darwin Dev — int32.
	return fmt.Sprintf("u%x-%x", uint64(s.Dev), uint64(s.Ino)), nil
}
