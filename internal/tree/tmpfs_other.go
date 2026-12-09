//go:build !linux

package tree

import (
	"errors"
	"os"
)

func VerifyTmpfs(_ string) error {
	return errors.New("not on tmpfs: tree scan mode requires Linux tmpfs")
}

func openFileExclusiveNoFollow(path string, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
}

func isDirConflict(err error) bool {
	return os.IsExist(err)
}
