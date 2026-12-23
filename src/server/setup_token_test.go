package server

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSetupTokenStorePersistsOnlyHashAndInvalidates(t *testing.T) {
	configDir := t.TempDir()
	store, token, err := EnsureSetupToken(configDir)
	if err != nil {
		t.Fatalf("EnsureSetupToken: %v", err)
	}
	if len(token) != 32 || !store.Validate(token) {
		t.Fatalf("generated setup token length=%d valid=%v", len(token), store.Validate(token))
	}
	path := filepath.Join(configDir, setupTokenFilename)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat token file: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("token file mode=%#o, want 0600", info.Mode().Perm())
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read token file: %v", err)
	}
	if string(contents) == token || store.Validate(string(contents)) {
		t.Fatal("setup token file exposed or accepted plaintext token")
	}

	reopened, repeatedToken, err := EnsureSetupToken(configDir)
	if err != nil || repeatedToken != "" || !reopened.Validate(token) {
		t.Fatalf("reopen token store token=%q valid=%v err=%v", repeatedToken, reopened != nil && reopened.Validate(token), err)
	}
	if err := reopened.Invalidate(); err != nil {
		t.Fatalf("invalidate token: %v", err)
	}
	if reopened.Validate(token) {
		t.Fatal("invalidated setup token remained valid")
	}
}

func TestOpenSetupTokenStoreRejectsLoosePermissionsAndMalformedHash(t *testing.T) {
	configDir := t.TempDir()
	path := filepath.Join(configDir, setupTokenFilename)
	if err := os.WriteFile(path, make([]byte, 64), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSetupTokenStore(configDir); err == nil {
		t.Fatal("accepted setup token file with loose permissions")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSetupTokenStore(configDir); err == nil {
		t.Fatal("accepted malformed setup token hash")
	}
}

func TestSetupTokenStoreRotateAtomicallyReplacesPendingToken(t *testing.T) {
	configDir := t.TempDir()
	store, original, err := EnsureSetupToken(configDir)
	if err != nil {
		t.Fatalf("EnsureSetupToken: %v", err)
	}
	replacement, err := store.Rotate()
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if replacement == original || len(replacement) != 32 {
		t.Fatalf("replacement token length=%d equal_to_original=%v", len(replacement), replacement == original)
	}
	if store.Validate(original) || !store.Validate(replacement) {
		t.Fatal("rotation did not invalidate the old token and validate the replacement")
	}
	contents, err := os.ReadFile(filepath.Join(configDir, setupTokenFilename))
	if err != nil {
		t.Fatalf("read rotated token hash: %v", err)
	}
	if string(contents) == replacement || store.Validate(string(contents)) {
		t.Fatal("rotated token file exposed plaintext or stored a plaintext token")
	}
	if err := store.Invalidate(); err != nil {
		t.Fatalf("Invalidate: %v", err)
	}
	if _, err := store.Rotate(); err == nil {
		t.Fatal("rotation succeeded after setup token invalidation")
	}
}
