package service

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestEncryptedUserPrivacyExportRoundTripAndConfinesPath(t *testing.T) {
	dataDir := t.TempDir()
	key := bytes.Repeat([]byte{0x4a}, 32)
	requestID := "a1234567-b123-c123-d123-e123456789ab"
	plaintext := []byte(`{"format":1,"account":{"username":"private-user"}}`)
	path, size, err := WriteEncryptedUserPrivacyExport(dataDir, key, requestID, plaintext)
	if err != nil {
		t.Fatalf("WriteEncryptedUserPrivacyExport: %v", err)
	}
	if size != int64(len(plaintext)) || path != filepath.Join(dataDir, "privacy", "exports", requestID+".enc") {
		t.Fatalf("path=%q size=%d", path, size)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("export permissions=%#o, want 0600", info.Mode().Perm())
	}
	ciphertext, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if bytes.Contains(ciphertext, plaintext) {
		t.Fatal("export file contains plaintext data")
	}
	decrypted, err := ReadEncryptedUserPrivacyExport(dataDir, key, requestID, path)
	if err != nil || !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("ReadEncryptedUserPrivacyExport=%q err=%v", decrypted, err)
	}
	if _, err := ReadEncryptedUserPrivacyExport(dataDir, key, requestID, filepath.Join(dataDir, "other.enc")); err == nil {
		t.Fatal("accepted a file outside the managed export path")
	}
	if _, _, err := WriteEncryptedUserPrivacyExport(dataDir, key, "../../outside", plaintext); err == nil {
		t.Fatal("accepted a non-UUID request ID")
	}
}
