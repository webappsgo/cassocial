package config

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestBackupEncryptionPasswordSecretIsEncryptedAndProtected(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{0x5a}, 32)
	password := "backup-password-that-must-not-appear"
	if err := SaveBackupEncryptionPassword(dir, key, password); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "secrets.yml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(password)) {
		t.Fatal("secrets.yml contains the plaintext backup password")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml permissions = %04o, want 0600", info.Mode().Perm())
	}
	got, err := LoadBackupEncryptionPassword(dir, key)
	if err != nil || got != password {
		t.Fatalf("LoadBackupEncryptionPassword() = %q, %v; want configured password", got, err)
	}
	if _, err := LoadBackupEncryptionPassword(dir, bytes.Repeat([]byte{0x33}, 32)); err == nil {
		t.Fatal("wrong encryption key unexpectedly decrypted backup password")
	}
	if err := SaveBackupEncryptionPassword(dir, key, ""); err != nil {
		t.Fatal(err)
	}
	got, err = LoadBackupEncryptionPassword(dir, key)
	if err != nil || got != "" {
		t.Fatalf("cleared backup password = %q, %v; want empty", got, err)
	}
}
