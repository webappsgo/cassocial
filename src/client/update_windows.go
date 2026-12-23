//go:build windows

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func replaceBinary(currentPath, newBinaryPath string) error {
	staged, err := os.CreateTemp(filepath.Dir(currentPath), ".cassocial-cli-update-*.exe")
	if err != nil {
		return err
	}
	stagedPath := staged.Name()
	defer os.Remove(stagedPath)
	if err := staged.Chmod(0700); err != nil {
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
	oldPath := currentPath + ".old"
	if _, err := os.Lstat(oldPath); err == nil {
		return fmt.Errorf("previous update backup already exists at %s", oldPath)
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.Rename(currentPath, oldPath); err != nil {
		return fmt.Errorf("rename current CLI binary: %w", err)
	}
	if err := os.Rename(stagedPath, currentPath); err != nil {
		rollbackErr := os.Rename(oldPath, currentPath)
		return errors.Join(fmt.Errorf("install updated CLI binary: %w", err), rollbackErr)
	}
	oldPathPtr, err := windows.UTF16PtrFromString(oldPath)
	if err != nil {
		return err
	}
	_ = windows.MoveFileEx(oldPathPtr, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
	return nil
}

func restartUpdatedBinary(args []string) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	command := exec.Command(executable, args...)
	command.Stdin = os.Stdin
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	if err := command.Start(); err != nil {
		return fmt.Errorf("start updated CLI: %w", err)
	}
	os.Exit(0)
	return nil
}
