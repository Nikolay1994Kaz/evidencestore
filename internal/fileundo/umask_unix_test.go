//go:build unix

package fileundo

import "syscall"

// Права новых файлов и папок зависят от umask того, кто запустил тесты: на
// Ubuntu это 0002, в CI — 0022, и папка, заведённая заново, выходила «другой».
// Проверки сравнивают и права, поэтому umask у всех один.
func init() { syscall.Umask(0o022) }
