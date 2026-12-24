//go:build windows

package gateway

// Системный слой файла квитанций для Windows: шлюз esgate стоит и на
// серверах с Windows (DECISIONS, п. 54). Тот же набор функций, что в
// journal_unix.go.
//
// Чем Windows отличается:
//   - flock нет, а замки LockFileEx обязательные: замок на байтах файла не
//     дал бы их читать никому, и сборщик получал бы отказ посреди чтения.
//     Поэтому писатели запирают один байт далеко за концом любого файла
//     квитанций (lockOffset): друг друга они ждут, а данные замок не
//     закрывает. Писатель без замка, как и на Unix, не остановлен — для него
//     в AppendHead проверка склейки;
//   - O_NOFOLLOW нет. Файл открывается с FILE_FLAG_OPEN_REPARSE_POINT: если на
//     месте пути точка повторной обработки (символическая ссылка, соединение),
//     открывается она сама, а не то, куда она ведёт, — и это отказ, как ELOOP
//     на Unix. Отказ и для прочих точек (дедупликация, файлы облака): файл
//     квитанций и голову шлюз пишет сам, такими они не бывают;
//   - os.OpenFile открывает без FILE_SHARE_DELETE: пока файл открыт, его не
//     переименовать. Здесь — с ним: ротация переименованием работает, как на
//     Unix, и сборщик открывает журналы так же (collector, openLog);
//   - os.Rename (MoveFileEx) не ставит файл на место открытого, даже если его
//     открыли с FILE_SHARE_DELETE, а голову сеансы читают без замка. Здесь —
//     переименование с семантикой POSIX (replace);
//   - где легла запись дескриптора «только в конец» (FILE_APPEND_DATA),
//     Windows не говорит: указатель файла стоять за ней не обязан. Конец
//     записи — конец файла под замком писателей (writeEnd);
//   - SEEK_DATA нет: дыры разреженного файла называет
//     FSCTL_QUERY_ALLOCATED_RANGES.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// lockOffset — байт замка писателей: 4 ЭиБ, дальше конца любого файла.
const lockOffset = 1 << 62

// lockFile берёт замок писателей файла квитанций и ждёт, пока его отпустят.
// Отпускает его Close.
func lockFile(f *os.File) error {
	ol := windows.Overlapped{Offset: uint32(lockOffset & 0xffffffff), OffsetHigh: uint32(lockOffset >> 32)}
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ol)
}

// syncDir под Windows ничего не делает: каталог на диск сбрасывается, только
// если открыть его на запись; переименование ложится на диск с журналом NTFS.
func syncDir(string) error { return nil }

// errReparse — на месте пути точка повторной обработки, а не файл.
var errReparse = errors.New("a symbolic link or another reparse point stands at the path")

// openFile открывает сам файл по пути, а не то, на что ведёт точка повторной
// обработки на его месте (её узнаёт isLink). Права и способ открытия — как у
// os.OpenFile, и ещё FILE_SHARE_DELETE. perm на Windows не значит ничего:
// доступ к файлу — права каталога.
func openFile(path string, flag int, _ os.FileMode) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	var access uint32
	switch flag & (os.O_RDONLY | os.O_WRONLY | os.O_RDWR) {
	case os.O_RDONLY:
		access = windows.GENERIC_READ
	case os.O_WRONLY:
		access = windows.GENERIC_WRITE
	case os.O_RDWR:
		access = windows.GENERIC_READ | windows.GENERIC_WRITE
	}
	if flag&os.O_CREATE != 0 {
		access |= windows.GENERIC_WRITE
	}
	if flag&os.O_APPEND != 0 {
		// Только дозапись: каждая запись ложится в конец файла, каким он был
		// в этот миг, — то же, что O_APPEND.
		access &^= windows.GENERIC_WRITE
		access |= windows.FILE_APPEND_DATA
	}
	var create uint32
	switch {
	case flag&(os.O_CREATE|os.O_EXCL) == os.O_CREATE|os.O_EXCL:
		create = windows.CREATE_NEW
	case flag&(os.O_CREATE|os.O_TRUNC) == os.O_CREATE|os.O_TRUNC:
		create = windows.CREATE_ALWAYS
	case flag&os.O_CREATE != 0:
		create = windows.OPEN_ALWAYS
	case flag&os.O_TRUNC != 0:
		create = windows.TRUNCATE_EXISTING
	default:
		create = windows.OPEN_EXISTING
	}
	h, err := windows.CreateFile(p, access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, create,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		windows.CloseHandle(h)
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		windows.CloseHandle(h)
		return nil, &os.PathError{Op: "open", Path: path, Err: errReparse}
	}
	return os.NewFile(uintptr(h), path), nil
}

// replaceWait — сколько самое большее replace ждёт, пока чужая программа
// отпустит файл. Переменная — для тестов.
var replaceWait = 2 * time.Second

// replace ставит tmp на место path, хотя path кто-то читает: читатель дочитывает
// прежний файл, как на Unix (P-1045). os.Root.Rename просит у NTFS именно это
// (FILE_RENAME_POSIX_SEMANTICS), а где так не умеют (FAT, сетевой диск, Windows
// до 2016 года), заменяет по-старому и отказывает, пока файл открыт. Отказ
// бывает и на NTFS: антивирус или копирование держат файл без
// FILE_SHARE_DELETE. То и другое — доли секунды, поэтому — ещё раз.
func replace(tmp, path string) error {
	dir, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	until := time.Now().Add(replaceWait)
	for wait := time.Millisecond; ; wait = min(2*wait, 100*time.Millisecond) {
		err := dir.Rename(filepath.Base(tmp), filepath.Base(path))
		if err == nil || !errors.Is(err, windows.ERROR_ACCESS_DENIED) && !errors.Is(err, windows.ERROR_SHARING_VIOLATION) || time.Now().After(until) {
			return err
		}
		time.Sleep(wait)
	}
}

// isLink — openFile отказал потому, что на месте пути точка повторной
// обработки.
func isLink(err error) bool { return errors.Is(err, errReparse) }

// writeEnd — место сразу за последней записью в f: конец файла. Писатели с
// замком ждут друг друга, и конец файла — конец этой записи, если только кто-то
// без замка не дописал после неё. Тогда голова укажет дальше квитанции, а
// AppendHead увидит это (endsAt) и найдёт цепочку чтением файла.
func writeEnd(f *os.File) (int64, error) {
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return fi.Size(), nil
}

// allocatedRange — FILE_ALLOCATED_RANGE_BUFFER.
type allocatedRange struct {
	offset, length int64
}

// NextData — первое место с данными в f не раньше off; ok = false — дальше до
// size одна дыра. Файл не разреженный — весь он «с данными», и это off;
// файловая система, которая дыр не называет (FAT), — тоже off.
func NextData(f *os.File, off, size int64) (int64, bool) {
	if off >= size {
		return size, false
	}
	in := allocatedRange{offset: off, length: size - off}
	var out allocatedRange
	var n uint32
	err := windows.DeviceIoControl(windows.Handle(f.Fd()), windows.FSCTL_QUERY_ALLOCATED_RANGES,
		(*byte)(unsafe.Pointer(&in)), uint32(unsafe.Sizeof(in)),
		(*byte)(unsafe.Pointer(&out)), uint32(unsafe.Sizeof(out)), &n, nil)
	switch {
	case err != nil && !errors.Is(err, windows.ERROR_MORE_DATA):
		return off, true
	case n < uint32(unsafe.Sizeof(out)):
		return size, false // ни одного отрезка с данными
	}
	at := max(out.offset, off)
	if at >= size {
		return size, false
	}
	return at, true
}

// truncateTo обрезает файл квитанций до size. У дескриптора писателя право
// только дописывать (FILE_APPEND_DATA, без FILE_WRITE_DATA), поэтому —
// вторым дескриптором с правом записи; замок писателей лежит на байте далеко
// за концом файла (lockOffset), и обрезка его не касается.
func truncateTo(_ *os.File, path string, size int64) error {
	w, err := openFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer w.Close()
	return w.Truncate(size)
}

// fileKey — какой это файл в системе: серийный номер тома и номер файла
// NTFS открытого дескриптора ("" — не узнать). Голова цепочки помнит его у
// квитанции, которая ложится (Next.File).
func fileKey(f *os.File) string {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info); err != nil {
		return ""
	}
	return fmt.Sprintf("%x:%x:%x", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow)
}
