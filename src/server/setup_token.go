package server

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const setupTokenFilename = "setup_token.txt"

var setupTokenHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

type setupTokenState struct {
	hash            []byte
	scope           string
	replacesRestore bool
}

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
	if _, err := file.WriteString(encodeSetupTokenState(setupTokenState{hash: hash[:]})); err != nil {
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
	state, err := store.readState()
	if err != nil {
		return "", fmt.Errorf("read pending setup token state: %w", err)
	}
	return store.replaceState(state)
}

// BeginRecovery creates a new token for the selected primary-admin recovery.
func (store *SetupTokenStore) BeginRecovery(scope string) (string, error) {
	if store == nil || (scope != "restore" && scope != "credentials") {
		return "", fmt.Errorf("setup recovery scope is invalid")
	}
	state := setupTokenState{scope: scope}
	if existing, err := store.readState(); err == nil {
		state.replacesRestore = scope == "credentials" && (existing.scope == "restore" || existing.replacesRestore)
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("read pending setup token state: %w", err)
	}
	return store.replaceState(state)
}

func (store *SetupTokenStore) replaceState(state setupTokenState) (string, error) {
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
	state.hash = hash[:]
	if _, err := file.WriteString(encodeSetupTokenState(state)); err != nil {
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
	state, err := parseSetupTokenState(data)
	if err != nil {
		return false
	}
	got := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(got[:], state.hash) == 1
}

// RecoveryState returns the active recovery scope and its stable audit reference.
func (store *SetupTokenStore) RecoveryState() (scope string, replacesRestore bool, recoveryRef string, ok bool) {
	if store == nil {
		return "", false, "", false
	}
	state, err := store.readState()
	if err != nil || state.scope == "" {
		return "", false, "", false
	}
	return state.scope, state.replacesRestore, hex.EncodeToString(state.hash)[:12], true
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
	_, err = store.readState()
	return err
}

func (store *SetupTokenStore) readState() (setupTokenState, error) {
	data, err := os.ReadFile(store.path)
	if err != nil {
		return setupTokenState{}, fmt.Errorf("read setup token state: %w", err)
	}
	state, err := parseSetupTokenState(data)
	if err != nil {
		return setupTokenState{}, fmt.Errorf("setup token file contains an invalid state: %w", err)
	}
	return state, nil
}

func parseSetupTokenState(data []byte) (setupTokenState, error) {
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) == 0 || len(lines) > 2 {
		return setupTokenState{}, fmt.Errorf("unexpected setup token state lines")
	}
	first := lines[0]
	state := setupTokenState{}
	hashText := first
	if strings.HasPrefix(first, "recovery:") {
		parts := strings.SplitN(first, ":", 3)
		if len(parts) == 2 {
			state.scope = "restore"
			hashText = parts[1]
		} else if len(parts) == 3 && (parts[1] == "restore" || parts[1] == "credentials") {
			state.scope = parts[1]
			hashText = parts[2]
		} else {
			return setupTokenState{}, fmt.Errorf("invalid recovery marker")
		}
	}
	if !setupTokenHashPattern.MatchString(hashText) {
		return setupTokenState{}, fmt.Errorf("invalid setup token hash")
	}
	hash, err := hex.DecodeString(hashText)
	if err != nil || len(hash) != sha256.Size {
		return setupTokenState{}, fmt.Errorf("invalid setup token hash")
	}
	state.hash = hash
	if len(lines) == 2 {
		if state.scope != "credentials" || lines[1] != "replaces:restore" {
			return setupTokenState{}, fmt.Errorf("invalid recovery replacement marker")
		}
		state.replacesRestore = true
	}
	return state, nil
}

func encodeSetupTokenState(state setupTokenState) string {
	hash := hex.EncodeToString(state.hash)
	if state.scope != "" {
		hash = "recovery:" + state.scope + ":" + hash
	}
	if state.replacesRestore {
		hash += "\nreplaces:restore"
	}
	return hash + "\n"
}
