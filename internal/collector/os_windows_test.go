package collector

// Что тесты и симуляция спрашивают у системы от имени «приложения», которое
// пишет журнал. На Windows:
//   - chmod доступа не отнимает (только «только для чтения»), поэтому тесты
//     и помехи на правах Unix здесь пропускаются. Здешний случай «файл не
//     открыть» — приложение держит его монопольно — тестами не покрыт;
//   - журнал, открытый обычным os.OpenFile, не переименовать и не удалить,
//     пока он открыт. Приложение, чей журнал ротируют, открывает его с
//     FILE_SHARE_DELETE — так его открывает и симуляция.

import (
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

// chmodDenies — chmod отнимает доступ к файлу и каталогу.
const chmodDenies = false

// needChmod пропускает тест там, где доступ правами Unix не отнять.
func needChmod(t *testing.T) {
	t.Helper()
	t.Skip("тест отнимает доступ правами Unix (chmod); на Windows chmod доступа не отнимает")
}

func openShared(path string, access uint32) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := windows.CreateFile(p, access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

// openAppend — как приложение открывает свой журнал на дозапись: с одним
// правом FILE_APPEND_DATA каждая запись ложится в конец файла.
func openAppend(path string) (*os.File, error) { return openShared(path, windows.FILE_APPEND_DATA) }

// createLog — новый пустой журнал; прав Unix здесь нет.
func createLog(path string, _ os.FileMode) (*os.File, error) {
	return openShared(path, windows.GENERIC_WRITE)
}
