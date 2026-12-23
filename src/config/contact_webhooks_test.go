package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadContactWebhookSecretsGeneratesAndPersistsSigningSecret(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{ConfigDir: dir}
	cfg.Server.Contact.Security.Webhooks = map[string]string{"generic": "https://hooks.example.invalid/security"}
	if err := cfg.loadContactWebhookSecrets(); err != nil {
		t.Fatalf("load contact webhook secrets: %v", err)
	}
	secret := cfg.Server.Contact.Security.Secrets["generic"]
	if len(secret) != 64 {
		t.Fatalf("generated secret length = %d, want 64 hex characters", len(secret))
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets.yml")); err != nil {
		t.Fatalf("stat secrets.yml: %v", err)
	}
	values, _, err := readSecretsValues(dir)
	if err != nil {
		t.Fatalf("read generated secrets: %v", err)
	}
	stored, _ := nestedMap(nestedMap(nestedMap(nestedMap(values, "server"), "contact"), "security"), "webhooks")["generic_secret"].(string)
	if stored != secret {
		t.Fatal("generated webhook secret was not persisted")
	}
	encoded, err := cfg.MarshalCommented()
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if strings.Contains(string(encoded), secret) || strings.Contains(string(encoded), "generic_secret") {
		t.Fatal("webhook signing secret was exposed in server configuration")
	}
}

func TestLoadContactWebhookSecretsReusesConfiguredSecret(t *testing.T) {
	dir := t.TempDir()
	values := map[string]interface{}{
		"server": map[string]interface{}{
			"contact": map[string]interface{}{
				"admin": map[string]interface{}{
					"webhooks": map[string]interface{}{"generic_secret": "existing-signing-secret"},
				},
			},
		},
	}
	if err := writeSecretsValues(dir, filepath.Join(dir, "secrets.yml"), values); err != nil {
		t.Fatalf("write existing secret: %v", err)
	}
	cfg := &Config{ConfigDir: dir}
	cfg.Server.Contact.Admin.Webhooks = map[string]string{"generic": "https://hooks.example.invalid/admin"}
	if err := cfg.loadContactWebhookSecrets(); err != nil {
		t.Fatalf("load contact webhook secrets: %v", err)
	}
	if got := cfg.Server.Contact.Admin.Secrets["generic"]; got != "existing-signing-secret" {
		t.Fatalf("loaded webhook secret = %q, want existing value", got)
	}
}
