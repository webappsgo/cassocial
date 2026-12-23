//go:build linux || darwin || freebsd

package service

import (
	"fmt"
	"syscall"
)

func diskTotalBytes(path string) (int64, error) {
	var stats syscall.Statfs_t
	if err := syscall.Statfs(path, &stats); err != nil {
		return 0, fmt.Errorf("stat backup volume: %w", err)
	}
	blocks, blockSize := uint64(stats.Blocks), uint64(stats.Bsize)
	if blockSize != 0 && blocks > uint64(1<<63-1)/blockSize {
		return 1<<63 - 1, nil
	}
	return int64(blocks * blockSize), nil
}
