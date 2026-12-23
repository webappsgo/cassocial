//go:build linux || darwin || freebsd

package server

import (
	"fmt"
	"syscall"
)

func diskAvailableBytes(path string) (int64, error) {
	var stats syscall.Statfs_t
	if err := syscall.Statfs(path, &stats); err != nil {
		return 0, fmt.Errorf("read data volume free space: %w", err)
	}
	available, blockSize := uint64(stats.Bavail), uint64(stats.Bsize)
	if blockSize != 0 && available > uint64(1<<63-1)/blockSize {
		return 1<<63 - 1, nil
	}
	return int64(available * blockSize), nil
}

func diskUsageBytes(path string) (used, total uint64, err error) {
	var stats syscall.Statfs_t
	if err := syscall.Statfs(path, &stats); err != nil {
		return 0, 0, fmt.Errorf("read data volume usage: %w", err)
	}
	blockSize := uint64(stats.Bsize)
	totalBlocks := uint64(stats.Blocks)
	freeBlocks := uint64(stats.Bfree)
	if blockSize != 0 && totalBlocks > ^uint64(0)/blockSize {
		return 0, 0, fmt.Errorf("data volume size overflows supported range")
	}
	total = totalBlocks * blockSize
	if blockSize != 0 && freeBlocks > ^uint64(0)/blockSize {
		return 0, 0, fmt.Errorf("data volume free space overflows supported range")
	}
	free := freeBlocks * blockSize
	if free > total {
		return 0, 0, fmt.Errorf("data volume free space exceeds total size")
	}
	return total - free, total, nil
}
