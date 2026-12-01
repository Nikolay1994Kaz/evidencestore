//go:build windows

package view

import (
	"fmt"
	"os"
	"syscall"
)

// fileID — номер файла в системе: серийный номер тома и номер файла NTFS
// (то же сравнивает os.SameFile). Переименование его не меняет.
func fileID(f *os.File, _ os.FileInfo) (string, error) {
	var d syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &d); err != nil {
		return "", err
	}
	return fmt.Sprintf("w%x-%x%08x", d.VolumeSerialNumber, d.FileIndexHigh, d.FileIndexLow), nil
}
