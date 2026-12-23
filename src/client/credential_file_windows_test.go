//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestSecureCredentialFileRestrictsAccessToCurrentUser(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(path, []byte("auth:\n  token: usr_test\n"), 0600); err != nil {
		t.Fatalf("create credential file: %v", err)
	}
	if err := secureCredentialFile(path); err != nil {
		t.Fatalf("secureCredentialFile: %v", err)
	}
	if err := validateCredentialFile(path); err != nil {
		t.Fatalf("validateCredentialFile after securing: %v", err)
	}
}

func TestValidateCredentialFileRejectsOtherAccountAccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("usr_test\n"), 0600); err != nil {
		t.Fatalf("create credential file: %v", err)
	}
	if err := secureCredentialFile(path); err != nil {
		t.Fatalf("secureCredentialFile: %v", err)
	}
	command := exec.Command("icacls.exe", path, "/grant", "*S-1-1-0:R")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("grant test access to Everyone: %v: %s", err, output)
	}
	if err := validateCredentialFile(path); err == nil {
		t.Fatal("validateCredentialFile accepted an ACL granting another account access")
	}
}
