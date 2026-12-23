package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadAndProtectDatabasePassword(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  database:\n    driver: postgres\n    password: database-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{ConfigDir: configDir}
	cfg.Database.Password = "database-secret"
	cfg.Server.Database.Password = "database-secret"
	if err := cfg.loadAndProtectDatabaseURL(); err != nil {
		t.Fatalf("loadAndProtectDatabaseURL() error = %v", err)
	}
	if cfg.Database.Password != "database-secret" || cfg.Server.Database.Password != "database-secret" {
		t.Fatal("database password was not retained in the effective config")
	}
	secrets, _, err := readSecretsValues(configDir)
	if err != nil {
		t.Fatal(err)
	}
	database := nestedMap(nestedMap(secrets, "server"), "database")
	if database["password"] != "database-secret" {
		t.Fatal("database password was not written to secrets.yml")
	}
	contents, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(contents), "database-secret") {
		t.Fatal("database password remains in server.yml")
	}
}

func TestLoadAndProtectLibSQLURLToken(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  database:\n    driver: libsql\n    url: 'libsql://db.example.test?authToken=from-url&mode=secure'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{ConfigDir: configDir}
	cfg.Database.Driver = "libsql"
	cfg.Database.URL = "libsql://db.example.test?authToken=from-url&mode=secure"
	cfg.Server.Database = cfg.Database
	if err := cfg.loadAndProtectDatabaseURL(); err != nil {
		t.Fatalf("loadAndProtectDatabaseURL() error = %v", err)
	}
	if cfg.Database.Token != "from-url" || cfg.Database.URL != "libsql://db.example.test" {
		t.Fatalf("normalized database config = %+v", cfg.Database)
	}
	secrets, _, err := readSecretsValues(configDir)
	if err != nil {
		t.Fatal(err)
	}
	database := nestedMap(nestedMap(secrets, "server"), "database")
	if database["token"] != "from-url" {
		t.Fatal("URL token was not moved to secrets.yml")
	}
	contents, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(contents), "from-url") || strings.Contains(string(contents), "mode=secure") {
		t.Fatal("server.yml did not retain only the sanitized libSQL URL")
	}
}

func TestLoadAndProtectLibSQLURLTokenKeepsExistingSecret(t *testing.T) {
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte("server:\n  database:\n    token: existing-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{ConfigDir: configDir, Database: DatabaseConfig{Driver: "libsql", URL: "https://db.example.test?jwt=url-secret"}}
	if err := cfg.loadAndProtectDatabaseURL(); err != nil {
		t.Fatalf("loadAndProtectDatabaseURL() error = %v", err)
	}
	if cfg.Database.Token != "existing-secret" || cfg.Database.URL != "https://db.example.test" {
		t.Fatalf("normalized database config = %+v", cfg.Database)
	}
	secrets, _, err := readSecretsValues(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if got := nestedMap(nestedMap(secrets, "server"), "database")["token"]; got != "existing-secret" {
		t.Fatalf("stored database token = %v, want existing secret", got)
	}
}

func TestSeedLibSQLTokenEnvironmentIntoSecrets(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("DATABASE_URL", "")
	t.Setenv("DB_TYPE", "libsql")
	t.Setenv("DB_HOST", "db.example.test")
	t.Setenv("DB_PORT", "443")
	t.Setenv("DB_TOKEN", "environment-token")
	cfg := &Config{ConfigDir: configDir}
	if err := cfg.seedInitOnlyEnvironment(); err != nil {
		t.Fatalf("seedInitOnlyEnvironment() error = %v", err)
	}
	if cfg.Database.Driver != "libsql" || cfg.Database.Token != "environment-token" || cfg.Database.URL != "libsql://db.example.test:443" {
		t.Fatalf("seeded database config = %+v", cfg.Database)
	}
	secrets, _, err := readSecretsValues(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if got := nestedMap(nestedMap(secrets, "server"), "database")["token"]; got != "environment-token" {
		t.Fatal("DB_TOKEN was not written to secrets.yml")
	}
}

func TestSeedCredentialBearingHTTPSDatabaseURL(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("DATABASE_URL", "https://db.example.test?auth_token=environment-token&mode=secure")
	t.Setenv("DB_TYPE", "")
	t.Setenv("DB_TOKEN", "")
	cfg := &Config{ConfigDir: configDir}
	if err := cfg.seedInitOnlyEnvironment(); err != nil {
		t.Fatalf("seedInitOnlyEnvironment() error = %v", err)
	}
	if cfg.Database.Driver != "libsql" {
		t.Fatalf("Database.Driver = %q, want libsql", cfg.Database.Driver)
	}
	if err := cfg.loadAndProtectDatabaseURL(); err != nil {
		t.Fatalf("loadAndProtectDatabaseURL() error = %v", err)
	}
	if cfg.Database.Token != "environment-token" || cfg.Database.ConnectionString() != "https://db.example.test" {
		t.Fatalf("normalized database config = %+v", cfg.Database)
	}
	secrets, _, err := readSecretsValues(configDir)
	if err != nil {
		t.Fatal(err)
	}
	database := nestedMap(nestedMap(secrets, "server"), "database")
	if database["token"] != "environment-token" || database["url"] != "https://db.example.test" {
		t.Fatal("HTTPS DATABASE_URL token was not separated from the saved URL")
	}
}

func TestValidateLibSQLDatabaseURL(t *testing.T) {
	tests := []struct {
		name string
		url  string
		want bool
	}{
		{name: "libsql TLS", url: "libsql://db.example.test", want: true},
		{name: "https", url: "https://db.example.test", want: true},
		{name: "private HTTP", url: "http://192.168.1.12:8080", want: true},
		{name: "loopback HTTP", url: "http://[::1]:8080", want: true},
		{name: "public HTTP", url: "http://8.8.8.8:8080", want: false},
		{name: "query", url: "libsql://db.example.test?tls=1", want: false},
		{name: "unsupported scheme", url: "postgres://db.example.test", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateLibSQLDatabaseURL(test.url)
			if (err == nil) != test.want {
				t.Fatalf("validateLibSQLDatabaseURL(%q) error = %v", test.url, err)
			}
		})
	}
}

func TestConfigValidationDefersInvalidLibSQLURLToConnectionStartup(t *testing.T) {
	cfg := &Config{Database: DatabaseConfig{Driver: "libsql", URL: "postgres://wrong-scheme.example.test"}}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() rejected the database URL before the connection boundary: %v", err)
	}
}

func TestLoadPreservesRejectedLibSQLURLForStartupMaintenance(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  database:\n    driver: libsql\n    url: postgres://wrong-scheme.example.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"CONFIG_DIR", "DATA_DIR", "LOG_DIR", "LISTEN", "PORT", "MODE", "DATABASE_DRIVER", "DATABASE_URL", "DB_TYPE", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_TOKEN"} {
		t.Setenv(name, "")
	}
	cfg, err := Load(configDir, filepath.Join(root, "data"), filepath.Join(root, "logs"))
	if err != nil {
		t.Fatalf("Load() rejected the database URL before startup maintenance: %v", err)
	}
	if cfg.Database.Driver != "libsql" || cfg.Database.ConnectionString() != "postgres://wrong-scheme.example.test" {
		t.Fatalf("Load() replaced the rejected database connection: driver=%q url=%q", cfg.Database.Driver, cfg.Database.ConnectionString())
	}
}

func TestLoadAndProtectDatabasePasswordFromSecrets(t *testing.T) {
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte("server:\n  database:\n    password: secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{ConfigDir: configDir}
	if err := cfg.loadAndProtectDatabaseURL(); err != nil {
		t.Fatalf("loadAndProtectDatabaseURL() error = %v", err)
	}
	if cfg.Database.Password != "secret-value" || cfg.Server.Database.Password != "secret-value" {
		t.Fatal("database password was not loaded from secrets.yml")
	}
}

func TestLoadAndProtectDatabasePasswordSecretsLayerWins(t *testing.T) {
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  database:\n    password: lower-layer\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte("server:\n  database:\n    password: higher-layer\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{ConfigDir: configDir}
	cfg.Database.Password = "lower-layer"
	cfg.Server.Database.Password = "lower-layer"
	if err := cfg.loadAndProtectDatabaseURL(); err != nil {
		t.Fatalf("loadAndProtectDatabaseURL() error = %v", err)
	}
	if cfg.Database.Password != "higher-layer" || cfg.Server.Database.Password != "higher-layer" {
		t.Fatal("secrets.yml did not override the lower configuration layer")
	}
	secrets, _, err := readSecretsValues(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if got := nestedMap(nestedMap(secrets, "server"), "database")["password"]; got != "higher-layer" {
		t.Fatal("lower-layer database password replaced the secrets.yml value")
	}
}

func TestLoadReloadCandidateLoadsDatabasePasswordFromSecrets(t *testing.T) {
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  database:\n    driver: postgres\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte("server:\n  database:\n    password: secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	candidate, err := LoadReloadCandidate(&Config{ConfigDir: configDir})
	if err != nil {
		t.Fatalf("LoadReloadCandidate() error = %v", err)
	}
	if candidate.Database.Password != "secret-value" || candidate.Server.Database.Password != "secret-value" {
		t.Fatal("reload candidate did not load the database password secret")
	}
}
