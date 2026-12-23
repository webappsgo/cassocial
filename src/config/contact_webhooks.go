package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var contactWebhookRoles = []string{"admin", "security", "abuse", "general"}

func (cfg *Config) loadContactWebhookSecrets() error {
	values, _, err := readSecretsValues(cfg.ConfigDir)
	if err != nil {
		return err
	}
	changed := false
	generatedKeys := make([]string, 0)
	for _, name := range contactWebhookRoles {
		role := contactRoleByName(&cfg.Server.Contact, name)
		role.Secrets = make(map[string]string)
		roleValues := ensureNestedMap(ensureNestedMap(ensureNestedMap(values, "server"), "contact"), name)
		webhookValues := ensureNestedMap(roleValues, "webhooks")
		for transport, endpoint := range role.Webhooks {
			if strings.TrimSpace(endpoint) == "" {
				continue
			}
			secretKey := transport + "_secret"
			secret, _ := webhookValues[secretKey].(string)
			if secret == "" {
				secretBytes := make([]byte, 32)
				if _, err := rand.Read(secretBytes); err != nil {
					return fmt.Errorf("generate server.contact.%s.webhooks.%s_secret: %w", name, transport, err)
				}
				secret = hex.EncodeToString(secretBytes)
				wipeConfigSecret(secretBytes)
				webhookValues[secretKey] = secret
				changed = true
				generatedKeys = append(generatedKeys, "server.contact."+name+".webhooks."+secretKey)
			}
			role.Secrets[transport] = secret
		}
	}
	if changed {
		if err := writeSecretsValues(cfg.ConfigDir, filepath.Join(cfg.ConfigDir, "secrets.yml"), values); err != nil {
			return fmt.Errorf("persist contact webhook signing secrets: %w", err)
		}
		for _, key := range generatedKeys {
			cfg.auditGeneratedSecret(key)
		}
	}
	return nil
}

func contactRoleByName(contact *ContactConfig, name string) *ContactRoleConfig {
	switch name {
	case "admin":
		return &contact.Admin
	case "security":
		return &contact.Security
	case "abuse":
		return &contact.Abuse
	default:
		return &contact.General
	}
}

func (cfg *Config) auditGeneratedSecret(key string) {
	if cfg.LogDir == "" {
		return
	}
	file, err := os.OpenFile(filepath.Join(cfg.LogDir, "audit.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	defer func() { _ = file.Close() }()
	entry, err := json.Marshal(map[string]string{"event": "config.secret_generated", "key": key})
	if err != nil {
		return
	}
	_, _ = file.Write(append(entry, '\n'))
}

func wipeConfigSecret(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
