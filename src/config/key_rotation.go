package config

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"gopkg.in/yaml.v3"
)

// StageEncryptionKey writes the candidate key to secrets.yml.new without
// changing the active secrets file.
func StageEncryptionKey(configDir string, oldKey, newKey []byte, version int) error {
	if len(oldKey) != 32 || len(newKey) != 32 || version < 1 {
		return fmt.Errorf("invalid encryption key or version")
	}
	values, _, err := readSecretsValues(configDir)
	if err != nil {
		return err
	}
	security := ensureNestedMap(ensureNestedMap(values, "server"), "security")
	serverValues := nestedMap(values, "server")
	sslValues := nestedMap(serverValues, "ssl")
	letsencryptValues := nestedMap(sslValues, "letsencrypt")
	credentials, err := decryptDNSCredentialMap(oldKey, letsencryptValues)
	if err != nil {
		return fmt.Errorf("decrypt DNS credentials before rotation: %w", err)
	}
	if len(credentials) > 0 {
		stored := make(map[string]interface{}, len(credentials))
		for name, value := range credentials {
			sealed, err := encryptDNSCredential(newKey, name, value)
			if err != nil {
				return err
			}
			stored[name] = sealed
		}
		letsencryptValues["dns_credentials"] = stored
	}
	authValues := nestedMap(nestedMap(serverValues, "auth"), "saml")
	providers, _ := authValues["providers"].([]interface{})
	for _, entry := range providers {
		provider, ok := entry.(map[string]interface{})
		if !ok {
			continue
		}
		name, _ := provider["name"].(string)
		if name == "" {
			continue
		}
		for _, field := range []string{"sp_private_key_pem", "sp_private_key_pem_next"} {
			value, _ := provider[field].(string)
			if value == "" {
				continue
			}
			plain, err := decryptSAMLPrivateKeyField(oldKey, name, field, value)
			if err != nil {
				return fmt.Errorf("decrypt SAML private key for provider %s before rotation: %w", name, err)
			}
			rotated, err := encryptSAMLPrivateKeyField(newKey, name, field, plain)
			if err != nil {
				return fmt.Errorf("encrypt SAML private key for provider %s during rotation: %w", name, err)
			}
			provider[field] = rotated
		}
	}
	security["encryption_key"] = base64.StdEncoding.EncodeToString(newKey)
	security["encryption_key_version"] = version
	return writeSecretsValues(configDir, filepath.Join(configDir, "secrets.yml.new"), values)
}

// StagedEncryptionKey reads the candidate key and version from secrets.yml.new.
func StagedEncryptionKey(configDir string) ([]byte, int, error) {
	path := filepath.Join(configDir, "secrets.yml.new")
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, err
	}
	var values map[string]interface{}
	if err := yaml.Unmarshal(data, &values); err != nil {
		return nil, 0, fmt.Errorf("parse staged secrets file: %w", err)
	}
	security := nestedMap(nestedMap(values, "server"), "security")
	encoded, _ := security["encryption_key"].(string)
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(key) != 32 {
		return nil, 0, fmt.Errorf("staged encryption key is invalid")
	}
	version, ok := security["encryption_key_version"].(int)
	if !ok || version < 1 {
		return nil, 0, fmt.Errorf("staged encryption key version is invalid")
	}
	return key, version, nil
}

// ActivateStagedEncryptionKey atomically replaces secrets.yml with the staged
// file and syncs the containing directory.
func ActivateStagedEncryptionKey(configDir string) error {
	directory := filepath.Clean(configDir)
	stagedPath, err := resolvePathForWrite(filepath.Join(directory, "secrets.yml.new"))
	if err != nil {
		return fmt.Errorf("resolve staged secrets file: %w", err)
	}
	activePath, err := resolvePathForWrite(filepath.Join(directory, "secrets.yml"))
	if err != nil {
		return fmt.Errorf("resolve active secrets file: %w", err)
	}
	if err := os.Rename(stagedPath, activePath); err != nil {
		return fmt.Errorf("activate staged secrets file: %w", err)
	}
	if err := enforcePrivatePath(activePath, false); err != nil {
		return fmt.Errorf("protect activated secrets file: %w", err)
	}
	dir, err := os.Open(filepath.Dir(activePath))
	if err != nil {
		return fmt.Errorf("open secrets directory for sync: %w", err)
	}
	if err := dir.Sync(); err != nil && err != syscall.EINVAL {
		_ = dir.Close()
		return fmt.Errorf("sync secrets directory: %w", err)
	}
	if err := dir.Close(); err != nil {
		return fmt.Errorf("close secrets directory: %w", err)
	}
	return nil
}
