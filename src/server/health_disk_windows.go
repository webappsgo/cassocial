//go:build windows

package server

import (
	"fmt"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func diskAvailableBytes(path string) (int64, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return 0, err
	}
	volume := filepath.VolumeName(absolute)
	if volume == "" {
		return 0, fmt.Errorf("data directory has no volume")
	}
	root, err := windows.UTF16PtrFromString(volume + `\`)
	if err != nil {
		return 0, err
	}
	var available, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(root, &available, &total, &free); err != nil {
		return 0, fmt.Errorf("read data volume free space: %w", err)
	}
	if available > uint64(1<<63-1) {
		return 1<<63 - 1, nil
	}
	return int64(available), nil
}

func diskUsageBytes(path string) (used, total uint64, err error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return 0, 0, err
	}
	volume := filepath.VolumeName(absolute)
	if volume == "" {
		return 0, 0, fmt.Errorf("data directory has no volume")
	}
	root, err := windows.UTF16PtrFromString(volume + `\`)
	if err != nil {
		return 0, 0, err
	}
	var available, totalBytes, free uint64
	if err := windows.GetDiskFreeSpaceEx(root, &available, &totalBytes, &free); err != nil {
		return 0, 0, fmt.Errorf("read data volume usage: %w", err)
	}
	if free > totalBytes {
		return 0, 0, fmt.Errorf("data volume free space exceeds total size")
	}
	return totalBytes - free, totalBytes, nil
}
