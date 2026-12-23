//go:build !windows

package server

import (
	"os"
	"syscall"
)

func setupTokenFileOwner(info os.FileInfo) (int, int, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(stat.Uid), int(stat.Gid), true
}

func setupTokenOwnershipAlreadyCurrent(uid, gid int) bool {
	return os.Geteuid() == uid && os.Getegid() == gid
}
