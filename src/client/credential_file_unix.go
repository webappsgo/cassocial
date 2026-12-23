//go:build !windows

package main

import (
	"fmt"
	"os"
)

func validateCredentialFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("refusing credential file %s with loose permissions; run 'chmod 0600 %s'", path, path)
	}
	return nil
}

func secureCredentialFile(path string) error {
	return os.Chmod(path, 0600)
}
