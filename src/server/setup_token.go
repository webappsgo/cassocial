package server

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const setupTokenFilename = "setup_token.txt"

// SetupTokenStore persists only the hash of the one-time first-run token.
type SetupTokenStore struct {
	path string
}

// EnsureSetupToken creates a token file when one does not already exist.
// The plaintext token is returned only to the process that created the file.
func EnsureSetupToken(configDir string) (*SetupTokenStore, string, error) {
	if strings.TrimSpace(configDir) == "" {
		return nil, "", fmt.Errorf("configuration directory is required for setup token storage")
	}
	if err := os.MkdirAll(configDir, 0700); err != nil {
		return nil, "", fmt.Errorf("create setup token directory: %w", err)
	}
	store := &SetupTokenStore{path: filepath.Join(configDir, setupTokenFilename)}
	if _, err := os.Stat(store.path); err == nil {
		if err := store.validateFile(); err != nil {
			return nil, "", err
		}
		return store, "", nil
	} else if !os.IsNotExist(err) {
		return nil, "", fmt.Errorf("inspect setup token file: %w", err)
	}

	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		return nil, "", fmt.Errorf("generate setup token: %w", err)
	}
	token := hex.EncodeToString(secret)
	hash := sha256.Sum256([]byte(token))
	file, err := os.OpenFile(store.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		if os.IsExist(err) {
			if validationErr := store.validateFile(); validationErr != nil {
				return nil, "", validationErr
			}
			return store, "", nil
		}
		return nil, "", fmt.Errorf("create setup token file: %w", err)
	}
	if _, err := file.WriteString(hex.EncodeToString(hash[:]) + "\n"); err != nil {
		_ = file.Close()
		_ = os.Remove(store.path)
		return nil, "", fmt.Errorf("write setup token hash: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(store.path)
		return nil, "", fmt.Errorf("sync setup token hash: %w", err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(store.path)
		return nil, "", fmt.Errorf("close setup token file: %w", err)
	}
	return store, token, nil
}

// OpenSetupTokenStore opens an existing setup token file without creating one.
func OpenSetupTokenStore(configDir string) (*SetupTokenStore, error) {
	if strings.TrimSpace(configDir) == "" {
		return nil, fmt.Errorf("configuration directory is required for setup token storage")
	}
	store := &SetupTokenStore{path: filepath.Join(configDir, setupTokenFilename)}
	if err := store.validateFile(); err != nil {
		return nil, err
	}
	return store, nil
}

// Rotate replaces the pending setup-token hash and returns the new plaintext token.
func (store *SetupTokenStore) Rotate() (string, error) {
	if store == nil {
		return "", fmt.Errorf("setup token store is unavailable")
	}
	if err := store.validateFile(); err != nil {
		return "", fmt.Errorf("no pending setup token: %w", err)
	}
	info, err := os.Stat(store.path)
	if err != nil {
		return "", fmt.Errorf("inspect pending setup token ownership: %w", err)
	}
	ownerUID, ownerGID, hasOwner := setupTokenFileOwner(info)
	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		return "", fmt.Errorf("generate setup token: %w", err)
	}
	token := hex.EncodeToString(secret)
	hash := sha256.Sum256([]byte(token))
	file, err := os.CreateTemp(filepath.Dir(store.path), ".setup-token-*")
	if err != nil {
		return "", fmt.Errorf("create replacement setup token file: %w", err)
	}
	temporaryPath := file.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return "", fmt.Errorf("secure replacement setup token file: %w", err)
	}
	if _, err := file.WriteString(hex.EncodeToString(hash[:]) + "\n"); err != nil {
		_ = file.Close()
		return "", fmt.Errorf("write replacement setup token hash: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return "", fmt.Errorf("sync replacement setup token hash: %w", err)
	}
	if err := file.Close(); err != nil {
		return "", fmt.Errorf("close replacement setup token file: %w", err)
	}
	if hasOwner && !setupTokenOwnershipAlreadyCurrent(ownerUID, ownerGID) {
		if err := os.Chown(temporaryPath, ownerUID, ownerGID); err != nil {
			return "", fmt.Errorf("preserve setup token ownership: %w", err)
		}
	}
	if err := os.Rename(temporaryPath, store.path); err != nil {
		return "", fmt.Errorf("replace setup token hash: %w", err)
	}
	directory, err := os.Open(filepath.Dir(store.path))
	if err != nil {
		return "", fmt.Errorf("open setup token directory: %w", err)
	}
	if err := directory.Sync(); err != nil {
		_ = directory.Close()
		return "", fmt.Errorf("sync setup token directory: %w", err)
	}
	if err := directory.Close(); err != nil {
		return "", fmt.Errorf("close setup token directory: %w", err)
	}
	return token, nil
}

// Validate compares a submitted token against the private SHA-256 digest.
func (store *SetupTokenStore) Validate(token string) bool {
	if store == nil || token == "" {
		return false
	}
	data, err := os.ReadFile(store.path)
	if err != nil {
		return false
	}
	want, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(want) != sha256.Size {
		return false
	}
	got := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(got[:], want) == 1
}

// Invalidate removes the token after setup completes.
func (store *SetupTokenStore) Invalidate() error {
	if store == nil {
		return nil
	}
	if err := os.Remove(store.path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove setup token file: %w", err)
	}
	return nil
}

func (store *SetupTokenStore) validateFile() error {
	info, err := os.Stat(store.path)
	if err != nil {
		return fmt.Errorf("inspect setup token file: %w", err)
	}
	if info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("setup token file permissions must be 0600")
	}
	data, err := os.ReadFile(store.path)
	if err != nil {
		return fmt.Errorf("read setup token hash: %w", err)
	}
	hash, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(hash) != sha256.Size {
		return fmt.Errorf("setup token file contains an invalid hash")
	}
	return nil
}
