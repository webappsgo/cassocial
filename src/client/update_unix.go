//go:build !windows

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

func replaceBinary(currentPath, newBinaryPath string) error {
	info, err := os.Stat(currentPath)
	if err != nil {
		return fmt.Errorf("stat current CLI binary: %w", err)
	}
	staged, err := os.CreateTemp(filepath.Dir(currentPath), ".cassocial-cli-update-*")
	if err != nil {
		return err
	}
	stagedPath := staged.Name()
	defer func() { _ = os.Remove(stagedPath) }()
	if err := staged.Chmod(info.Mode().Perm()); err != nil {
		_ = staged.Close()
		return err
	}
	source, err := os.Open(newBinaryPath)
	if err != nil {
		_ = staged.Close()
		return err
	}
	_, copyErr := io.Copy(staged, source)
	closeSourceErr := source.Close()
	syncErr := staged.Sync()
	closeErr := staged.Close()
	if err := errors.Join(copyErr, closeSourceErr, syncErr, closeErr); err != nil {
		return err
	}
	if err := os.Rename(stagedPath, currentPath); err != nil {
		return fmt.Errorf("replace CLI binary: %w", err)
	}
	return nil
}

func restartUpdatedBinary(args []string) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	return syscall.Exec(executable, append([]string{executable}, args...), os.Environ())
}
