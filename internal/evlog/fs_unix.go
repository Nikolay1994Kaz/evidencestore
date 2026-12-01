//go:build !windows

package evlog

// Что буфер спрашивает у файловой системы по-разному на разных системах;
// у Windows — fs_windows.go.

import (
	"fmt"
	"os"
)

// rename ставит tmp на место path. Чтобы переименование пережило отключение
// питания, после него нужен syncDir.
func rename(tmp, path string) error { return os.Rename(tmp, path) }

// syncDir сбрасывает каталог на диск: запись о новом, переименованном или
// удалённом файле.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("evlog: %w", err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("evlog: dir fsync: %w", err)
	}
	return nil
}
