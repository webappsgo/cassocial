package config

import "testing"

func TestLoadFromEnvAppliesModeBeforeDomainValidation(t *testing.T) {
	t.Setenv("MODE", "development")
	t.Setenv("DOMAIN", "cassocial")
	t.Setenv("PORT", "")
	t.Setenv("LISTEN", "")
	t.Setenv("DEBUG", "")

	cfg := &Config{Server: ServerConfig{Mode: "production"}}
	cfg.loadFromEnv()

	if cfg.Server.Mode != "development" {
		t.Fatalf("server mode = %q, want development", cfg.Server.Mode)
	}
	if cfg.Server.FQDN != "cassocial" {
		t.Fatalf("server FQDN = %q, want the development DOMAIN", cfg.Server.FQDN)
	}
}
