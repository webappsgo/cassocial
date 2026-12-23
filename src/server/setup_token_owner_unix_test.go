//go:build !windows

package server

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSetupTokenRotationPreservesOwnerForPrivilegedOperator(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("ownership preservation requires a privileged test process")
	}
	configDir := t.TempDir()
	store, _, err := EnsureSetupToken(configDir)
	if err != nil {
		t.Fatalf("EnsureSetupToken: %v", err)
	}
	path := filepath.Join(configDir, setupTokenFilename)
	if err := os.Chown(path, 65534, 65534); err != nil {
		t.Fatalf("set service-owned setup token fixture: %v", err)
	}
	replacement, err := store.Rotate()
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat rotated token file: %v", err)
	}
	uid, gid, ok := setupTokenFileOwner(info)
	if !ok || uid != 65534 || gid != 65534 {
		t.Fatalf("rotated token owner = (%d, %d, %t), want (65534, 65534, true)", uid, gid, ok)
	}
	if !store.Validate(replacement) {
		t.Fatal("rotated token did not validate after preserving its owner")
	}
}
