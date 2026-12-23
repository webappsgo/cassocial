package service

import (
	"fmt"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func diskTotalBytes(path string) (int64, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return 0, err
	}
	volume := filepath.VolumeName(absolute)
	if volume == "" {
		return 0, fmt.Errorf("backup path has no volume")
	}
	root := volume + `\`
	rootPointer, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return 0, err
	}
	var available, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(rootPointer, &available, &total, &free); err != nil {
		return 0, fmt.Errorf("stat backup volume: %w", err)
	}
	if total > uint64(1<<63-1) {
		return 1<<63 - 1, nil
	}
	return int64(total), nil
}
