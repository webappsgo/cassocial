//go:build !linux && !darwin && !freebsd

package main

import (
	"errors"

	"github.com/webappsgo/cassocial/src/config"
)

func ensureServiceAccount(*config.Config, string) error {
	return errors.New("automatic system account setup is not implemented on this platform")
}

func removeManagedServiceAccount(string) error { return nil }

func dropServicePrivileges(string) error { return nil }

func checkBackupDirectory(string) error { return nil }

func logBackupDirectoryFailure(string, error) {}
