package evlog

// Что буфер спрашивает у файловой системы по-разному на разных системах.
// Под Windows буфер — это буфер сборщика: хранилище работает только на Linux.

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// rename ставит tmp на место path со сквозной записью: MoveFileEx не
// возвращается, пока переименование не легло на диск. Без этого новый сегмент
// буфера мог бы после отключения питания остаться под временным именем — а
// место чтения журнала в файлах состояния сборщика уже сдвинуто.
func rename(tmp, path string) error {
	from, err := windows.UTF16PtrFromString(tmp)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: tmp, New: path, Err: err}
	}
	to, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: tmp, New: path, Err: err}
	}
	if err := windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return &os.LinkError{Op: "rename", Old: tmp, New: path, Err: err}
	}
	return nil
}

// syncDir сбрасывает каталог на диск: запись о новом, переименованном или
// удалённом файле. Каталог для этого открывается на запись: открытый на чтение
// FlushFileBuffers не сбрасывает (отказ в доступе). Файловая система, которая
// каталоги не сбрасывает, — не ошибка: переименование и без того идёт со
// сквозной записью.
func syncDir(dir string) error {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return fmt.Errorf("evlog: %w", err)
	}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return fmt.Errorf("evlog: %w", err)
	}
	defer windows.CloseHandle(h)
	err = windows.FlushFileBuffers(h)
	if errors.Is(err, windows.ERROR_INVALID_FUNCTION) || errors.Is(err, windows.ERROR_NOT_SUPPORTED) {
		return nil // файловая система каталоги не сбрасывает
	}
	if err != nil {
		return fmt.Errorf("evlog: dir fsync: %w", err)
	}
	return nil
}
