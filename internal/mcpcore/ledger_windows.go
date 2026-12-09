//go:build windows

package mcpcore

// Системный слой замка действий и счёта пределов для Windows: esmcp стоит и
// на Windows-сервере 1С или PostgreSQL. Тот же набор функций, что в
// ledger_unix.go.
//
// Чем Windows отличается:
//   - flock нет. Замок — LockFileEx на первом байте файла замка: файл пуст и
//     никем не читается, а обязательность замка ничему не мешает. Закрытие
//     дескриптора замок отпускает и при падении процесса;
//   - O_NOFOLLOW нет. Файл замка открывается, как файл квитанций
//     (gateway.OpenReceipts): точка повторной обработки на месте пути —
//     отказ, только обычный файл, и с FILE_SHARE_DELETE;
//   - inode нет: файл узнаётся по номеру NTFS открытого дескриптора
//     (GetFileInformationByHandle). Номер уникален на томе, а прежний и новый
//     файлы квитанций — в одном каталоге.

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"

	"github.com/Nikolay1994Kaz/evidencestore/internal/gateway"
)

// openLock открывает файл замка действий агента, создавая его: сам файл, а
// не точку повторной обработки на месте пути.
func openLock(path string) (*os.File, error) {
	return gateway.OpenReceipts(path, os.O_CREATE|os.O_RDWR, 0o600)
}

// tryLock берёт замок файла, не дожидаясь: false без ошибки — замок держит
// другой сеанс.
func tryLock(f *os.File) (bool, error) {
	var ol windows.Overlapped
	err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ol)
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return false, nil
	}
	return err == nil, err
}

// unlock отпускает замок.
func unlock(f *os.File) {
	var ol windows.Overlapped
	windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &ol)
}

// fileID — номер открытого файла в системе (номер NTFS; 0 — не узнать).
func fileID(f *os.File) uint64 {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info); err != nil {
		return 0
	}
	return uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow)
}
