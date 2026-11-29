package evlog

import (
	"os"

	"golang.org/x/sys/windows"
)

// rename ставит tmp на место path со сквозной записью: MoveFileEx не
// возвращается, пока переименование не легло на диск. Это замена сброса
// каталога, которого на Windows нет (syncDir там пуст). Без неё новый сегмент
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
