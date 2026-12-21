//go:build !unix

package tools

import "os"

func openFileReadOnlyNoFollow(path string) (*os.File, error) {
	return os.Open(path)
}

func isNoFollowError(_ error) bool {
	return false
}
