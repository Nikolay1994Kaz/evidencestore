//go:build linux || darwin || freebsd

package diskfree

import "golang.org/x/sys/unix"

// Of — свободно (без запаса, который ФС держит для root) и всего, байт, на
// диске с path.
func Of(path string) (free, size uint64, err error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, 0, err
	}
	block := uint64(st.Bsize)
	return uint64(max(st.Bavail, 0)) * block, uint64(st.Blocks) * block, nil
}
