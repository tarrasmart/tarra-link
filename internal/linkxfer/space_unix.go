//go:build !windows

package linkxfer

import "golang.org/x/sys/unix"

// FreeSpace is the bytes an unprivileged user may still write in dir's file system; -1 when unknown.
func FreeSpace(dir string) int64 {
	var s unix.Statfs_t
	if err := unix.Statfs(dir, &s); err != nil {
		return -1
	}
	return int64(s.Bavail) * int64(s.Bsize)
}
