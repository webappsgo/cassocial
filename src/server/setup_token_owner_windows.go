//go:build windows

package server

import "os"

func setupTokenFileOwner(os.FileInfo) (int, int, bool) {
	return 0, 0, false
}

func setupTokenOwnershipAlreadyCurrent(int, int) bool {
	return true
}
