//go:build unix

package setlog

import (
	"os"
	"syscall"
)

// like — у файла at те же владелец и права, что у path; path ещё нет — права остаются
// закрытыми: записку о файле, которого нет, читать некому.
func like(at, path string) error {
	fi, err := os.Stat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		// Не root чужой группы не даёт, и у своего файла это не беда.
		if err := os.Chown(at, int(st.Uid), int(st.Gid)); err != nil && os.Geteuid() == 0 {
			return err
		}
	}
	return os.Chmod(at, fi.Mode().Perm())
}
