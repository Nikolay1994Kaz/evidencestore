//go:build !linux && !darwin && !freebsd && !windows

package diskfree

// Of — здесь не спросить.
func Of(string) (free, size uint64, err error) { return 0, 0, ErrUnsupported }
