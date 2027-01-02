package users

import "os"

// tryLock в браузере (витрина, DECISIONS, п. 168) занят не бывает: файлы лежат в памяти одной
// страницы, и правит их одна программа.
func tryLock(*os.File) (bool, error) { return true, nil }
