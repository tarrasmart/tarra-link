//go:build windows

package linkxfer

import "golang.org/x/sys/windows"

// FreeSpace is the bytes the user may still write in dir's volume; -1 when unknown.
func FreeSpace(dir string) int64 {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return -1
	}
	var free, total, all uint64
	if err := windows.GetDiskFreeSpaceEx(p, &free, &total, &all); err != nil {
		return -1
	}
	return int64(free)
}
