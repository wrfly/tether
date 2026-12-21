//go:build unix

package tools

import (
	"errors"
	"os"
	"syscall"
)

// openFileReadOnlyNoFollow opens path read-only with O_NONBLOCK|O_NOFOLLOW to
// close same-host FIFO/symlink TOCTOU windows between Lstat and Open.
func openFileReadOnlyNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
}

func isNoFollowError(err error) bool {
	return errors.Is(err, syscall.ELOOP)
}
