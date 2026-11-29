//go:build !windows

package evlog

import "os"

// rename ставит tmp на место path. Чтобы переименование пережило отключение
// питания, после него нужен syncDir.
func rename(tmp, path string) error { return os.Rename(tmp, path) }
