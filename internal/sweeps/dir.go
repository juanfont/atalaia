package sweeps

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// PrepareDir checks that dir exists, belongs to this process's user and
// is mode 0700, then removes everything inside it: no job survives a
// restart, so anything there is a crash's leftover repository data.
func PrepareDir(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("server.sweeps.dir: %w", err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("server.sweeps.dir %s is not a directory", dir)
	}
	if fi.Mode().Perm() != 0o700 {
		return fmt.Errorf("server.sweeps.dir %s has mode %04o, want 0700", dir, fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("server.sweeps.dir %s is owned by uid %d, want %d", dir, st.Uid, os.Getuid())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// FreeBytes is the space available to this user on dir's filesystem.
func FreeBytes(dir string) (int64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}
