//go:build unix && !linux && !darwin

package collector

import "os"

// Прочие Unix: как спросить время рождения файла, у каждой системы своё, и
// ни под одну из них сборщик не проверялся. 0 — «не знаем»: логика сборщика
// тогда узнаёт файл по первой строке, как на файловой системе без времени
// рождения.

func birthOf(*os.File) int64 { return 0 }

func birthAt(string, uint64) int64 { return 0 }
