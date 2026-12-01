package collector

// Что тесты и симуляция делают с файлами от имени «приложения», которое пишет
// журнал, и того, кто отнимает доступ. На Windows:
//   - chmod доступа не отнимает (только «только для чтения»). Доступ на
//     чтение отнимает тот, кто держит файл открытым и не разрешает другим
//     читать: приложение, открывшее свой журнал без FILE_SHARE_READ. Отнять
//     его у того, кто файл уже читает, нельзя — такое открытие не пройдёт;
//   - листинг каталога так не отнять: тесты и помеха perm-dir здесь
//     пропускаются (needChmod, dirDenies);
//   - файл состояния не заменить, пока его держит открытым процесс, не
//     разрешивший удаление: антивирус, резервная копия. Это здешний вид
//     помехи perm-spool;
//   - журнал, открытый обычным os.OpenFile, не переименовать и не удалить,
//     пока он открыт. Приложение, чей журнал ротируют, открывает его с
//     FILE_SHARE_DELETE — так его открывает и симуляция.

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"golang.org/x/sys/windows"
)

// dirDenies — права на каталог отнимают листинг и запись в него.
const dirDenies = false

// needChmod пропускает тест там, где доступ правами Unix не отнять.
func needChmod(t *testing.T) {
	t.Helper()
	t.Skip("тест отнимает доступ правами Unix (chmod на каталог или на уже читаемый файл); на Windows так доступ не отнять")
}

const (
	shareAll    = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	shareNoRead = windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
)

func openShared(path string, access, share, how uint32) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := windows.CreateFile(p, access, share, nil, how, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

// openAppend — как приложение открывает свой журнал на дозапись: с одним
// правом FILE_APPEND_DATA каждая запись ложится в конец файла.
func openAppend(path string) (*os.File, error) {
	return openShared(path, windows.FILE_APPEND_DATA, shareAll, windows.OPEN_ALWAYS)
}

// createLog — новый пустой журнал. locked — заведён так, что другим его не
// прочитать, пока дескриптор открыт; «исправить» — закрыть его, это делает
// вызывающий, unlock здесь пуст.
func createLog(path string, locked bool) (f *os.File, unlock func(), err error) {
	share := uint32(shareAll)
	if locked {
		share = shareNoRead
	}
	f, err = openShared(path, windows.GENERIC_WRITE, share, windows.OPEN_ALWAYS)
	return f, func() {}, err
}

// denyRead отнимает доступ на чтение у тех, кто откроет файл после этого:
// держит его открытым без разрешения читать. Писать, переименовать и удалить
// файл можно. ok ложно, когда файл уже кто-то читает (сборщик): на Windows у
// него доступ не отнять.
func denyRead(path string) (allow func(), ok bool) {
	f, err := openShared(path, windows.GENERIC_WRITE, shareNoRead, windows.OPEN_EXISTING)
	if err != nil {
		return nil, false
	}
	var once sync.Once
	return func() { once.Do(func() { f.Close() }) }, true
}

// denySpool — файлы состояния в spool_dir заняты другим процессом (антивирус,
// резервная копия): открыты на чтение без разрешения на удаление, и заменить
// их нельзя. Сегменты буфера при этом пишутся.
func denySpool(spoolDir string) (allow func()) {
	var held []*os.File
	names, _ := filepath.Glob(filepath.Join(spoolDir, "*.json"))
	for _, n := range names {
		if f, err := os.Open(n); err == nil {
			held = append(held, f)
		}
	}
	return func() {
		for _, f := range held {
			f.Close()
		}
	}
}
