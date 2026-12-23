package service

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

func availableBackupPath(directory, base, extension string) (string, string, error) {
	for suffix := 0; ; suffix++ {
		name := base
		if suffix > 0 {
			if timestamped, ok := incrementTimestampedBackupName(base, suffix); ok {
				name = timestamped
			} else {
				name += "-" + strconv.Itoa(suffix)
			}
		}
		name += "." + extension
		path := filepath.Join(directory, name)
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			return name, path, nil
		} else if err != nil {
			return "", "", fmt.Errorf("check backup filename availability: %w", err)
		}
	}
}

func incrementTimestampedBackupName(base string, seconds int) (string, bool) {
	const timestampLayout = "2006-01-02_150405"
	const timestampLength = len(timestampLayout)
	if seconds < 1 || len(base) <= timestampLength {
		return "", false
	}
	separator := len(base) - timestampLength
	if base[separator-1] != '_' {
		return "", false
	}
	timestamp, err := time.Parse(timestampLayout, base[separator:])
	if err != nil {
		return "", false
	}
	return base[:separator] + timestamp.Add(time.Duration(seconds)*time.Second).Format(timestampLayout), true
}

func writeBackupAtomically(directory, destination string, data []byte) error {
	file, err := os.CreateTemp(directory, ".cassocial-backup-*")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer func() { _ = os.Remove(temporary) }()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if _, err := os.Lstat(destination); err == nil {
		return fmt.Errorf("backup already exists: %s", filepath.Base(destination))
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.Link(temporary, destination); err != nil {
		return fmt.Errorf("publish complete backup without replacing an existing file: %w", err)
	}
	return nil
}
