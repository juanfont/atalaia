//go:build linux

package tree

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// VerifyTmpfs returns an error unless dir is on tmpfs.
func VerifyTmpfs(dir string) error {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return fmt.Errorf("statfs: %w", err)
	}
	if int64(st.Type) != unix.TMPFS_MAGIC {
		return fmt.Errorf("not on tmpfs (filesystem magic 0x%x); tree scan refuses persistent filesystems", uint64(st.Type))
	}
	return nil
}

func openFileExclusiveNoFollow(path string, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, perm)
}

func isDirConflict(err error) bool {
	return errors.Is(err, unix.EISDIR) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.EEXIST)
}
