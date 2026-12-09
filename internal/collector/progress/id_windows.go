package progress

import (
	"os"
	"syscall"
)

// fileID — номер файла, по которому его узнаёт сборщик (collector.stat):
// индекс файла NTFS по открытому дескриптору.
func fileID(f *os.File, _ os.FileInfo) (uint64, error) {
	var d syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &d); err != nil {
		return 0, err
	}
	return uint64(d.FileIndexHigh)<<32 | uint64(d.FileIndexLow), nil
}
