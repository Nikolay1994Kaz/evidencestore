//go:build unix

package collector

// Системный слой сборщика для Unix (Linux, macOS и прочие): всё, что сборщик
// спрашивает у файловой системы напрямую. Логика сборщика (collector.go) про
// систему не знает и зовёт только эти функции; у каждой системы свой файл с
// тем же набором:
//
//	fileID, fileIDOf  — номер файла, по которому сборщик узнаёт его под любым именем
//	birthOf, birthAt  — время рождения файла (os_linux.go, os_darwin.go, …)
//	openLog           — открыть журнал на чтение, не мешая приложению его ротировать
//	syncPath, replaceFile, syncDir — замена файла состояния, которая переживает
//	                    отключение питания
//	cutAppended       — отрезать оборванную дозапись
//
// Новая система — новый файл os_<система>.go, а не правка логики.

import (
	"errors"
	"os"
	"syscall"
)

// fileID — номер файла по пути; fi — os.Stat этого пути. На Unix это inode,
// он уже лежит в fi. 0 — номер не узнать.
func fileID(_ string, fi os.FileInfo) uint64 { return inode(fi) }

// fileIDOf — номер открытого файла; fi — его Stat.
func fileIDOf(_ *os.File, fi os.FileInfo) uint64 { return inode(fi) }

func inode(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Ino
	}
	return 0
}

// openLog открывает журнал на чтение. На Unix открытый файл не мешает его
// переименовать или удалить.
func openLog(path string) (*os.File, error) { return os.Open(path) }

// cutAppended возвращает файлу, открытому на дозапись, прежний размер:
// запись оборвалась посередине, и к обрывку приклеилась бы следующая строка.
// На Unix размер меняется через тот же дескриптор.
func cutAppended(f interface{ Truncate(int64) error }, _ string, size int64) error {
	return f.Truncate(size)
}

// syncPath — fsync файла по пути.
func syncPath(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

// replaceFile ставит tmp на место path одним переименованием; чтобы замена
// пережила отключение питания, после неё нужен syncDir.
func replaceFile(tmp, path string) error { return os.Rename(tmp, path) }

// syncDir — fsync каталога: без него переименование может откатиться при
// отключении питания.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
