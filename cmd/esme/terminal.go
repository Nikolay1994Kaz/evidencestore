package main

import "os"

// isTerminal — f — окно, у которого есть кого спросить, а не файл или канал.
func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0 && fi.Mode()&os.ModeDevice != 0 && f.Name() != os.DevNull && !isNull(fi)
}

// isNull — это /dev/null: тоже устройство, но спрашивать там некого.
func isNull(fi os.FileInfo) bool {
	null, err := os.Stat(os.DevNull)
	return err == nil && os.SameFile(null, fi)
}
