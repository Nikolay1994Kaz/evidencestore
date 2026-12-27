package diskfree

import "golang.org/x/sys/windows"

// Of — свободно (этому пользователю, с его квотой) и всего, байт, на диске с
// path; path — каталог.
func Of(path string) (free, size uint64, err error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, 0, err
	}
	err = windows.GetDiskFreeSpaceEx(p, &free, &size, nil)
	return free, size, err
}
