package config

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const dnsCredentialsPath = "server.ssl.letsencrypt.dns_credentials"

var dnsCredentialNamePattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

// SaveDNSCredentials merges DNS provider values into the encrypted secrets file.
// A nil value deletes a single variable; clear removes the complete credential map.
func SaveDNSCredentials(configDir string, key []byte, updates map[string]*string, clear bool) ([]string, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("server.security.encryption_key must contain exactly 32 bytes")
	}
	values, _, err := readSecretsValues(configDir)
	if err != nil {
		return nil, err
	}
	serverValues := nestedMap(values, "server")
	sslValues := nestedMap(serverValues, "ssl")
	letsencryptValues := nestedMap(sslValues, "letsencrypt")
	credentials, err := decryptDNSCredentialMap(key, letsencryptValues)
	if err != nil {
		return nil, err
	}
	changed := make(map[string]struct{})
	if clear {
		for name := range credentials {
			changed[name] = struct{}{}
		}
		credentials = make(map[string]string)
	}
	for name, value := range updates {
		if !dnsCredentialNamePattern.MatchString(name) {
			return nil, fmt.Errorf("invalid DNS credential variable name")
		}
		if value == nil {
			if _, exists := credentials[name]; exists {
				delete(credentials, name)
				changed[name] = struct{}{}
			}
			continue
		}
		if len(*value) > 4096 {
			return nil, fmt.Errorf("DNS credential value exceeds 4096 characters")
		}
		if current, exists := credentials[name]; !exists || current != *value {
			credentials[name] = *value
			changed[name] = struct{}{}
		}
	}
	if len(changed) == 0 {
		return dnsCredentialMapNames(credentials), nil
	}
	if letsencryptValues == nil {
		letsencryptValues = ensureNestedMap(ensureNestedMap(ensureNestedMap(values, "server"), "ssl"), "letsencrypt")
	}
	stored := make(map[string]interface{}, len(credentials))
	for name, value := range credentials {
		sealed, err := encryptDNSCredential(key, name, value)
		if err != nil {
			return nil, err
		}
		stored[name] = sealed
	}
	if len(stored) == 0 {
		delete(letsencryptValues, "dns_credentials")
	} else {
		letsencryptValues["dns_credentials"] = stored
	}
	if err := writeSecretsValues(configDir, secretsPath(configDir), values); err != nil {
		return nil, err
	}
	return dnsCredentialMapNames(credentials), nil
}

// LoadDNSCredentials decrypts DNS provider values in memory only.
func LoadDNSCredentials(configDir string, key []byte) (map[string]string, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("server.security.encryption_key must contain exactly 32 bytes")
	}
	values, exists, err := readSecretsValues(configDir)
	if err != nil || !exists {
		return map[string]string{}, err
	}
	serverValues := nestedMap(values, "server")
	sslValues := nestedMap(serverValues, "ssl")
	letsencryptValues := nestedMap(sslValues, "letsencrypt")
	return decryptDNSCredentialMap(key, letsencryptValues)
}

// DNSCredentialNames returns configured variable names without decrypting their values.
func DNSCredentialNames(configDir string) ([]string, error) {
	values, exists, err := readSecretsValues(configDir)
	if err != nil || !exists {
		return nil, err
	}
	serverValues := nestedMap(values, "server")
	sslValues := nestedMap(serverValues, "ssl")
	letsencryptValues := nestedMap(sslValues, "letsencrypt")
	credentials := nestedMap(letsencryptValues, "dns_credentials")
	names := make([]string, 0, len(credentials))
	for name := range credentials {
		if !dnsCredentialNamePattern.MatchString(name) {
			return nil, fmt.Errorf("invalid DNS credential variable name in secrets file")
		}
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}

// ReencryptDNSCredentials rotates the encrypted credential map to a new key.
func ReencryptDNSCredentials(configDir string, oldKey, newKey []byte) error {
	if len(oldKey) != 32 || len(newKey) != 32 {
		return fmt.Errorf("server.security.encryption_key must contain exactly 32 bytes")
	}
	values, exists, err := readSecretsValues(configDir)
	if err != nil || !exists {
		return err
	}
	serverValues := nestedMap(values, "server")
	sslValues := nestedMap(serverValues, "ssl")
	letsencryptValues := nestedMap(sslValues, "letsencrypt")
	if _, err := decryptDNSCredentialMap(newKey, letsencryptValues); err == nil {
		return nil
	}
	credentials, err := decryptDNSCredentialMap(oldKey, letsencryptValues)
	if err != nil {
		return err
	}
	if len(credentials) == 0 {
		return nil
	}
	stored := make(map[string]interface{}, len(credentials))
	for name, value := range credentials {
		sealed, err := encryptDNSCredential(newKey, name, value)
		if err != nil {
			return err
		}
		stored[name] = sealed
	}
	letsencryptValues["dns_credentials"] = stored
	return writeSecretsValues(configDir, secretsPath(configDir), values)
}

func decryptDNSCredentialMap(key []byte, letsencrypt map[string]interface{}) (map[string]string, error) {
	stored := nestedMap(letsencrypt, "dns_credentials")
	credentials := make(map[string]string, len(stored))
	for name, raw := range stored {
		if !dnsCredentialNamePattern.MatchString(name) {
			return nil, fmt.Errorf("invalid DNS credential variable name in secrets file")
		}
		value, ok := raw.(string)
		if !ok || !strings.HasPrefix(value, "enc:v1:") {
			return nil, fmt.Errorf("DNS credential %s is not encrypted", name)
		}
		plaintext, err := decryptDNSCredential(key, name, value)
		if err != nil {
			return nil, fmt.Errorf("decrypt DNS credential %s: %w", name, err)
		}
		credentials[name] = plaintext
	}
	return credentials, nil
}

func encryptDNSCredential(key []byte, name, value string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	aad := []byte(dnsCredentialsPath + "." + name)
	sealed := aead.Seal(nonce, nonce, []byte(value), aad)
	return "enc:v1:" + base64.StdEncoding.EncodeToString(sealed), nil
}

func decryptDNSCredential(key []byte, name, value string) (string, error) {
	encoded := strings.TrimPrefix(value, "enc:v1:")
	sealed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(sealed) < aead.NonceSize()+aead.Overhead() {
		return "", fmt.Errorf("encrypted value is truncated")
	}
	plaintext, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], []byte(dnsCredentialsPath+"."+name))
	if err != nil {
		return "", err
	}
	return string(plaintext), nil
}

func dnsCredentialMapNames(credentials map[string]string) []string {
	names := make([]string, 0, len(credentials))
	for name := range credentials {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func secretsPath(configDir string) string {
	return filepath.Join(configDir, "secrets.yml")
}
