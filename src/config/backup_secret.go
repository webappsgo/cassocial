package config

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"gopkg.in/yaml.v3"
)

const backupPasswordSecretKey = "server.backup.encryption_password"

// SaveBackupEncryptionPassword stores backup key material encrypted with the
// installation encryption key in the protected secrets file.
func SaveBackupEncryptionPassword(configDir string, key []byte, password string) error {
	if len(key) != 32 {
		return fmt.Errorf("server.security.encryption_key must contain exactly 32 bytes")
	}
	path := filepath.Join(configDir, "secrets.yml")
	values := make(map[string]interface{})
	if info, err := os.Stat(path); err == nil {
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("refusing secrets file %s with loose permissions", path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read secrets file: %w", err)
		}
		if err := yaml.Unmarshal(data, &values); err != nil {
			return fmt.Errorf("parse secrets file: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect secrets file: %w", err)
	}
	serverValues := ensureNestedMap(values, "server")
	backupValues := ensureNestedMap(serverValues, "backup")
	if password == "" {
		delete(backupValues, "encryption_password")
	} else {
		block, err := aes.NewCipher(key)
		if err != nil {
			return fmt.Errorf("initialize backup password encryption: %w", err)
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return fmt.Errorf("initialize backup password encryption: %w", err)
		}
		nonce := make([]byte, aead.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			return fmt.Errorf("generate backup password nonce: %w", err)
		}
		sealed := aead.Seal(nonce, nonce, []byte(password), []byte(backupPasswordSecretKey))
		backupValues["encryption_password"] = "v1:" + base64.StdEncoding.EncodeToString(sealed)
	}
	return writeSecretsValues(configDir, path, values)
}

// LoadBackupEncryptionPassword decrypts the configured backup password.
func LoadBackupEncryptionPassword(configDir string, key []byte) (string, error) {
	path := filepath.Join(configDir, "secrets.yml")
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("inspect secrets file: %w", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("refusing secrets file %s with loose permissions", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read secrets file: %w", err)
	}
	values := make(map[string]interface{})
	if err := yaml.Unmarshal(data, &values); err != nil {
		return "", fmt.Errorf("parse secrets file: %w", err)
	}
	serverValues := nestedMap(values, "server")
	backupValues := nestedMap(serverValues, "backup")
	encoded, _ := backupValues["encryption_password"].(string)
	if encoded == "" {
		return "", nil
	}
	if len(key) != 32 || len(encoded) < 4 || encoded[:3] != "v1:" {
		return "", fmt.Errorf("invalid encrypted backup password secret")
	}
	sealed, err := base64.StdEncoding.DecodeString(encoded[3:])
	if err != nil {
		return "", fmt.Errorf("decode encrypted backup password: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("initialize backup password decryption: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("initialize backup password decryption: %w", err)
	}
	if len(sealed) < aead.NonceSize()+aead.Overhead() {
		return "", fmt.Errorf("invalid encrypted backup password secret")
	}
	nonce, ciphertext := sealed[:aead.NonceSize()], sealed[aead.NonceSize():]
	plaintext, err := aead.Open(nil, nonce, ciphertext, []byte(backupPasswordSecretKey))
	if err != nil {
		return "", fmt.Errorf("decrypt backup password secret: %w", err)
	}
	return string(plaintext), nil
}
