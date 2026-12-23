package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadPreservesInvalidOperatorTokenAndFailsClosed(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatalf("create config directory: %v", err)
	}
	const invalidToken = "operator-token-must-not-be-replaced"
	serverYAML := "server:\n  token: " + invalidToken + "\n"
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(serverYAML), 0600); err != nil {
		t.Fatalf("write server.yml: %v", err)
	}
	for _, name := range []string{"CONFIG_DIR", "DATA_DIR", "CACHE_DIR", "LOG_DIR", "BACKUP_DIR"} {
		t.Setenv(name, "")
	}

	cfg, err := Load(configDir, filepath.Join(root, "data"), filepath.Join(root, "logs"))
	if err != nil {
		t.Fatalf("Load returned an error for an invalid operator token: %v", err)
	}
	if cfg.Server.OperatorToken != invalidToken || !cfg.Server.OperatorTokenInvalid {
		t.Fatalf("operator token = %q, invalid = %t; want preserved invalid token", cfg.Server.OperatorToken, cfg.Server.OperatorTokenInvalid)
	}
	secrets, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatalf("read secrets.yml: %v", err)
	}
	if !strings.Contains(string(secrets), invalidToken) {
		t.Fatal("the invalid operator token was not preserved in secrets.yml")
	}
	serverBytes, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatalf("read server.yml: %v", err)
	}
	if strings.Contains(string(serverBytes), invalidToken) {
		t.Fatal("the migrated operator token remains in server.yml")
	}
}

func TestLoadWithUnreadableSecretsStartsFailClosedWithoutReplacingFile(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatalf("create config directory: %v", err)
	}
	secretsPath := filepath.Join(configDir, "secrets.yml")
	secrets := []byte("server:\n  token: adm_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n  broken: [\n")
	if err := os.WriteFile(secretsPath, secrets, 0600); err != nil {
		t.Fatalf("write malformed secrets.yml: %v", err)
	}
	serverConfig := []byte("database:\n  password: database-password\n  url: " + testPostgresURL("user", "database-password", "db.example.com:5432", "cassocial") + "\nserver:\n  notifications:\n    email:\n      smtp:\n        password: smtp-password\n  auth:\n    oidc:\n      providers:\n        - name: example\n          client_secret: oidc-secret\n")
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), serverConfig, 0600); err != nil {
		t.Fatalf("write server.yml: %v", err)
	}
	for _, name := range []string{"CONFIG_DIR", "DATA_DIR", "CACHE_DIR", "LOG_DIR", "BACKUP_DIR"} {
		t.Setenv(name, "")
	}

	cfg, err := Load(configDir, filepath.Join(root, "data"), filepath.Join(root, "logs"))
	if err != nil {
		t.Fatalf("Load returned an error for unparseable secrets: %v", err)
	}
	if !cfg.SecretsUnreadable || !cfg.Server.OperatorTokenInvalid || cfg.Server.OperatorToken != "" {
		t.Fatalf("unreadable secrets state = %t, invalid token = %t, token present = %t", cfg.SecretsUnreadable, cfg.Server.OperatorTokenInvalid, cfg.Server.OperatorToken != "")
	}
	if cfg.Database.Password != "" || cfg.Database.URL != "" || cfg.Database.SecretURL != "" || cfg.Server.Notifications.Email.SMTP.Password != "" || cfg.Server.Auth.OIDC.Providers[0].ClientSecret != "" {
		t.Fatal("unavailable credentials were retained from server.yml")
	}
	got, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatalf("read secrets.yml after startup: %v", err)
	}
	if string(got) != string(secrets) {
		t.Fatalf("startup modified unreadable secrets.yml: %q", got)
	}
}

func TestFirstRunSkipsCredentialEnvironmentWritesWhenSecretsAreUnreadable(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatalf("create config directory: %v", err)
	}
	secretsPath := filepath.Join(configDir, "secrets.yml")
	secrets := []byte("server:\n  broken: [\n")
	if err := os.WriteFile(secretsPath, secrets, 0600); err != nil {
		t.Fatalf("write malformed secrets.yml: %v", err)
	}
	for _, name := range []string{"CONFIG_DIR", "DATA_DIR", "CACHE_DIR", "LOG_DIR", "BACKUP_DIR"} {
		t.Setenv(name, "")
	}
	t.Setenv("DATABASE_URL", testPostgresURL("user", "super-secret-database-password", "db.example.com:5432", "cassocial"))
	t.Setenv("SMTP_PASSWORD", "super-secret-smtp-password")

	cfg, err := Load(configDir, filepath.Join(root, "data"), filepath.Join(root, "logs"))
	if err != nil {
		t.Fatalf("first-run Load returned an error for unparseable secrets: %v", err)
	}
	if !cfg.SecretsUnreadable || cfg.Database.Driver != "pgx" || cfg.Database.URL != "" || cfg.Database.SecretURL != "" || cfg.Server.Notifications.Email.SMTP.Password != "" {
		t.Fatalf("first-run unreadable secrets config = unreadable:%t driver:%q url:%q secret_url_set:%t smtp_password_set:%t", cfg.SecretsUnreadable, cfg.Database.Driver, cfg.Database.URL, cfg.Database.SecretURL != "", cfg.Server.Notifications.Email.SMTP.Password != "")
	}
	for path, forbidden := range map[string]string{
		secretsPath: "super-secret",
		filepath.Join(configDir, "server.yml"): "super-secret",
	} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if strings.Contains(string(data), forbidden) {
			t.Fatalf("credential environment value was written to %s", path)
		}
	}
	got, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatalf("read secrets.yml after startup: %v", err)
	}
	if string(got) != string(secrets) {
		t.Fatalf("first-run startup modified unreadable secrets.yml: %q", got)
	}
}
