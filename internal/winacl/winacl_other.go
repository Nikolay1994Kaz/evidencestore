//go:build !windows

package winacl

import "os"

// CreateExcl создаёт файл, которого ещё нет, только для владельца: 0600 (его
// режет umask, но не расширяет).
func CreateExcl(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

// MkdirAll — os.MkdirAll(path, perm).
func MkdirAll(path string, perm os.FileMode) error { return os.MkdirAll(path, perm) }

// Check под Unix ничего не проверяет (см. описание пакета).
func Check(path, why string) error { return nil }

// CheckOwner под Unix ничего не проверяет, как и Check.
func CheckOwner(path, why string) error { return nil }
