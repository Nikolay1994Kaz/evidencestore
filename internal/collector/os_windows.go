package collector

// Системный слой сборщика для Windows: тот же набор функций, что в
// os_unix.go.
//
// Чем Windows отличается для сборщика:
//   - номера файла в os.FileInfo нет: его даёт только открытый дескриптор
//     (индекс файла NTFS; у каталога журнала один том, серийный номер тома в
//     номер не входит). На ReFS индекс в 64 бита не помещается — не проверено;
//   - файл, открытый обычным os.Open, приложение не может ни переименовать,
//     ни удалить: ротация журнала встала бы. Поэтому журнал открывается с
//     разрешением на удаление (FILE_SHARE_DELETE);
//   - каталог на диск сбрасывается, только если открыть его на запись (os.Open
//     открывает на чтение, и Sync на таком — отказ в доступе). Переименование
//     вдобавок делается со сквозной записью (MOVEFILE_WRITE_THROUGH);
//   - FlushFileBuffers требует дескриптор, открытый на запись;
//   - дескриптор дозаписи (O_APPEND) открыт без права менять размер файла:
//     отрезать оборванную запись через него нельзя, только по пути.

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// stat — номер и время рождения файла по дескриптору.
func stat(h windows.Handle) (id uint64, birth int64, ok bool) {
	var d windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &d); err != nil {
		return 0, 0, false
	}
	return uint64(d.FileIndexHigh)<<32 | uint64(d.FileIndexLow), d.CreationTime.Nanoseconds(), true
}

// statAt — то же по пути. Файл открывается без прав на чтение и без запретов
// другим: так его видно, даже когда приложение держит его у себя.
func statAt(path string) (id uint64, birth int64, ok bool) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, 0, false
	}
	h, err := windows.CreateFile(p, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return 0, 0, false
	}
	defer windows.CloseHandle(h)
	return stat(h)
}

// fileID — номер файла по пути; 0 — номер не узнать (файл исчез).
func fileID(path string, _ os.FileInfo) uint64 {
	id, _, _ := statAt(path)
	return id
}

// fileIDOf — номер открытого файла.
func fileIDOf(f *os.File, _ os.FileInfo) uint64 {
	id, _, _ := stat(windows.Handle(f.Fd()))
	return id
}

// birthOf — время рождения открытого файла, unix-нс; 0 — не узнать.
func birthOf(f *os.File) int64 {
	_, birth, _ := stat(windows.Handle(f.Fd()))
	return birth
}

// birthAt — время рождения файла по пути, если там файл с этим номером; 0 —
// не знаем.
func birthAt(path string, ino uint64) int64 {
	id, birth, ok := statAt(path)
	if !ok || id != ino {
		return 0
	}
	return birth
}

// openLog открывает журнал на чтение так, чтобы приложение могло его
// переименовать и удалить, пока сборщик его читает.
func openLog(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

// cutAppended возвращает файлу, открытому на дозапись, прежний размер.
// Через сам дескриптор нельзя: Go открывает O_APPEND с правом FILE_APPEND_DATA
// без FILE_WRITE_DATA, а без него SetEndOfFile — отказ в доступе. Второй
// дескриптор по пути открывается: первый делит файл на запись.
func cutAppended(_ interface{ Truncate(int64) error }, path string, size int64) error {
	return os.Truncate(path, size)
}

// syncPath — сброс файла на диск по пути.
func syncPath(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

// replaceFile ставит tmp на место path со сквозной записью: MoveFileEx не
// возвращается, пока переименование не легло на диск.
func replaceFile(tmp, path string) error {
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
// удалённом файле. Каталог для этого открывается на запись. Файловая система,
// которая каталоги не сбрасывает, — не ошибка: переименование и без того идёт
// со сквозной записью (replaceFile).
func syncDir(dir string) error {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return &os.PathError{Op: "open", Path: dir, Err: err}
	}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: dir, Err: err}
	}
	defer windows.CloseHandle(h)
	err = windows.FlushFileBuffers(h)
	if errors.Is(err, windows.ERROR_INVALID_FUNCTION) || errors.Is(err, windows.ERROR_NOT_SUPPORTED) {
		return nil // файловая система каталоги не сбрасывает
	}
	if err != nil {
		return &os.PathError{Op: "sync", Path: dir, Err: err}
	}
	return nil
}
