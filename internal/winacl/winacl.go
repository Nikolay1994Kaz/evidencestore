// Package winacl закрывает от других пользователей машины то, что под Unix
// закрывают режимы 0600/0700: ключи и каталоги с уликами (DECISIONS п. 57).
//
// Под Windows режим файла ничего не значит: новый файл или каталог получает
// права каталога над ним, а в C:\ProgramData и в каталогах в корне C:\ их
// наследуют все пользователи машины (BUILTIN\Users: читать, а в каталогах —
// и создавать файлы). Поэтому под Windows ключ и каталог создаются со своим
// защищённым списком доступа (создатель, SYSTEM, администраторы), а то, что
// уже лежит, проверяется: открытое широким группам — отказ с командами,
// которые его закрывают.
//
// Под Unix CreateExcl и MkdirAll — прежние O_EXCL/0600 и os.MkdirAll(perm),
// а Check ничего не проверяет: права там дают umask и юнит systemd, и
// прежние установки отказом не ломаются.
package winacl

import (
	"errors"
	"path/filepath"
)

// ErrOpen — файл или каталог открыт тем, в кого входит кто угодно на машине
// или в домене.
var ErrOpen = errors.New("open to other users of this machine")

// CheckConfig проверяет файл настроек и каталог, где он лежит (P-430): кто
// может их менять или класть файлы рядом, тот решает, что делает программа,
// а файл, созданный им заранее (журнал по умолчанию рядом с настройками),
// остаётся его. Под Unix ничего не проверяет, как Check.
func CheckConfig(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if err := Check(abs, "whoever can change it decides what this program does"); err != nil {
		return err
	}
	return Check(filepath.Dir(abs), "whoever can add or replace files there feeds this program its settings and owns the files it creates there")
}
