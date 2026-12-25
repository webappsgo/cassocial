package server

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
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

func TestSetupTokenStoreRotatePreservesRecoveryState(t *testing.T) {
	for _, test := range []struct {
		name         string
		marker       string
		wantScope    string
		wantReplaces bool
	}{
		{name: "restore", marker: "recovery:restore:", wantScope: "restore"},
		{name: "legacy restore", marker: "recovery:", wantScope: "restore"},
		{name: "credentials", marker: "recovery:credentials:", wantScope: "credentials"},
		{name: "credentials replaces restore", marker: "recovery:credentials:", wantScope: "credentials", wantReplaces: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			configDir := t.TempDir()
			store, token, err := EnsureSetupToken(configDir)
			if err != nil {
				t.Fatalf("EnsureSetupToken: %v", err)
			}
			path := filepath.Join(configDir, setupTokenFilename)
			originalHash := sha256.Sum256([]byte(token))
			contents := test.marker + hex.EncodeToString(originalHash[:])
			if test.wantReplaces {
				contents += "\nreplaces:restore"
			}
			if err := os.WriteFile(path, []byte(contents+"\n"), 0600); err != nil {
				t.Fatalf("write recovery marker: %v", err)
			}
			if err := store.validateFile(); err != nil {
				t.Fatalf("validate recovery marker: %v", err)
			}
			if !store.Validate(token) {
				t.Fatal("recovery marker rejected its token")
			}
			scope, replaces, ref, ok := store.RecoveryState()
			if !ok || scope != test.wantScope || replaces != test.wantReplaces || ref != hex.EncodeToString(originalHash[:])[:12] {
				t.Fatalf("RecoveryState() = %q, %t, %q, %t", scope, replaces, ref, ok)
			}
			replacement, err := store.Rotate()
			if err != nil {
				t.Fatalf("Rotate: %v", err)
			}
			if !store.Validate(replacement) || store.Validate(token) {
				t.Fatal("rotated token validation did not replace the old token")
			}
			rotated, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read rotated marker: %v", err)
			}
			if !strings.HasPrefix(string(rotated), "recovery:"+test.wantScope+":") || test.wantReplaces != strings.Contains(string(rotated), "replaces:restore") {
				t.Fatalf("rotation lost recovery state: %q", rotated)
			}
		})
	}
}

func TestSetupTokenStoreRejectsMalformedRecoveryMarkers(t *testing.T) {
	for _, contents := range []string{
		"recovery:unknown:" + strings.Repeat("a", 64) + "\n",
		"recovery:restore:" + strings.Repeat("a", 64) + "\nreplaces:restore\n",
		"recovery:credentials:" + strings.Repeat("a", 64) + "\nreplaces:restore\nextra\n",
		"recovery:credentials:" + strings.Repeat("A", 64) + "\n",
	} {
		t.Run(contents, func(t *testing.T) {
			configDir := t.TempDir()
			path := filepath.Join(configDir, setupTokenFilename)
			if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := OpenSetupTokenStore(configDir); err == nil {
				t.Fatalf("accepted malformed marker %q", contents)
			}
		})
	}
}

func TestSetupTokenStoreBeginsCredentialRecoveryAndRemembersRestore(t *testing.T) {
	configDir := t.TempDir()
	store, initial, err := EnsureSetupToken(configDir)
	if err != nil {
		t.Fatalf("EnsureSetupToken: %v", err)
	}
	restoreToken, err := store.BeginRecovery("restore")
	if err != nil {
		t.Fatalf("BeginRecovery(restore): %v", err)
	}
	if store.Validate(initial) || !store.Validate(restoreToken) {
		t.Fatal("restore recovery did not replace the initial setup token")
	}
	credentialToken, err := store.BeginRecovery("credentials")
	if err != nil {
		t.Fatalf("BeginRecovery(credentials): %v", err)
	}
	if store.Validate(restoreToken) || !store.Validate(credentialToken) {
		t.Fatal("credential recovery did not replace the restore token")
	}
	scope, replacesRestore, _, ok := store.RecoveryState()
	if !ok || scope != "credentials" || !replacesRestore {
		t.Fatalf("RecoveryState() = %q, %t, %t; want credentials, true, true", scope, replacesRestore, ok)
	}
	if _, err := store.BeginRecovery("mfa"); err == nil {
		t.Fatal("BeginRecovery accepted MFA, which has no token-backed recovery marker")
	}
}
