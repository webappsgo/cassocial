package service

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

var errInvalidPrivacyExport = errors.New("invalid privacy export")

var privacyExportMagic = []byte("CSX1")

// WriteEncryptedUserPrivacyExport atomically stores a format-1 export using the installation key.
func WriteEncryptedUserPrivacyExport(dataDir string, key []byte, requestID string, plaintext []byte) (string, int64, error) {
	path, err := userPrivacyExportPath(dataDir, requestID)
	if err != nil || len(key) != 32 {
		return "", 0, errInvalidPrivacyExport
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", 0, errInvalidPrivacyExport
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", 0, errInvalidPrivacyExport
	}
	exportDir := filepath.Dir(path)
	if err := os.MkdirAll(exportDir, 0700); err != nil {
		return "", 0, fmt.Errorf("create privacy export directory: %w", err)
	}
	if err := os.Chmod(exportDir, 0700); err != nil {
		return "", 0, fmt.Errorf("secure privacy export directory: %w", err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", 0, fmt.Errorf("create privacy export nonce: %w", err)
	}
	ciphertext := aead.Seal(nil, nonce, plaintext, privacyExportAAD(requestID))
	payload := make([]byte, 0, len(privacyExportMagic)+len(nonce)+len(ciphertext))
	payload = append(payload, privacyExportMagic...)
	payload = append(payload, nonce...)
	payload = append(payload, ciphertext...)
	temporary, err := os.CreateTemp(exportDir, ".privacy-export-*.tmp")
	if err != nil {
		return "", 0, fmt.Errorf("create privacy export staging file: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return "", 0, fmt.Errorf("secure privacy export staging file: %w", err)
	}
	if _, err := io.Copy(temporary, bytes.NewReader(payload)); err != nil {
		_ = temporary.Close()
		return "", 0, fmt.Errorf("write privacy export staging file: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return "", 0, fmt.Errorf("sync privacy export staging file: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return "", 0, fmt.Errorf("close privacy export staging file: %w", err)
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return "", 0, errInvalidPrivacyExport
		}
		if err := os.Remove(path); err != nil {
			return "", 0, fmt.Errorf("replace privacy export file: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return "", 0, fmt.Errorf("inspect existing privacy export file: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return "", 0, fmt.Errorf("install privacy export file: %w", err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		_ = os.Remove(path)
		return "", 0, fmt.Errorf("secure privacy export file: %w", err)
	}
	return path, int64(len(plaintext)), nil
}

// ReadEncryptedUserPrivacyExport decrypts only the request's managed export file.
func ReadEncryptedUserPrivacyExport(dataDir string, key []byte, requestID, storedPath string) ([]byte, error) {
	path, err := userPrivacyExportPath(dataDir, requestID)
	if err != nil || len(key) != 32 || filepath.Clean(storedPath) != path {
		return nil, errInvalidPrivacyExport
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errInvalidPrivacyExport
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errInvalidPrivacyExport
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errInvalidPrivacyExport
	}
	minimum := len(privacyExportMagic) + aead.NonceSize() + aead.Overhead()
	if len(payload) < minimum || string(payload[:len(privacyExportMagic)]) != string(privacyExportMagic) {
		return nil, errInvalidPrivacyExport
	}
	start := len(privacyExportMagic)
	nonce := payload[start : start+aead.NonceSize()]
	plaintext, err := aead.Open(nil, nonce, payload[start+aead.NonceSize():], privacyExportAAD(requestID))
	if err != nil {
		return nil, errInvalidPrivacyExport
	}
	return plaintext, nil
}

func userPrivacyExportPath(dataDir, requestID string) (string, error) {
	if dataDir == "" || len(requestID) != 36 || requestID[8] != '-' || requestID[13] != '-' || requestID[18] != '-' || requestID[23] != '-' {
		return "", errInvalidPrivacyExport
	}
	if _, err := hex.DecodeString(strings.ReplaceAll(requestID, "-", "")); err != nil {
		return "", errInvalidPrivacyExport
	}
	root, err := filepath.Abs(dataDir)
	if err != nil {
		return "", errInvalidPrivacyExport
	}
	exportDir := filepath.Join(root, "privacy", "exports")
	path := filepath.Join(exportDir, requestID+".enc")
	confined, err := filepath.Rel(exportDir, path)
	if err != nil || confined != requestID+".enc" {
		return "", errInvalidPrivacyExport
	}
	return path, nil
}

func privacyExportAAD(requestID string) []byte {
	return []byte("cassocial:privacy-export:v1:" + requestID)
}
