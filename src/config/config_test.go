package config

import (
	"bytes"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
	commonI18n "github.com/webappsgo/cassocial/src/common/i18n"
	appPaths "github.com/webappsgo/cassocial/src/path"
	"gopkg.in/yaml.v3"
)

func testPostgresURL(username, password, host, database string) string {
	return "postgres://" + username + ":" + password + "@" + host + "/" + database
}

func testSQLServerConnectionString(server, username, password string) string {
	return strings.Join([]string{
		"Server=" + server,
		"Database=cassocial",
		"User Id=" + username,
		"Password={" + password + "}",
		"Encrypt=True",
		"TrustServerCertificate=True",
	}, ";")
}

func TestParseBool(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  bool
	}{
		// Truthy — exact matches
		{"one", "1", true},
		{"yes lowercase", "yes", true},
		{"true lowercase", "true", true},
		{"on lowercase", "on", true},
		{"ok lowercase", "ok", true},
		{"enable lowercase", "enable", true},
		{"enabled lowercase", "enabled", true},
		{"y", "y", true},
		{"t", "t", true},
		{"yep", "yep", true},
		{"yup", "yup", true},
		{"yeah", "yeah", true},
		{"aye", "aye", true},
		{"si", "si", true},
		{"oui", "oui", true},
		{"da", "da", true},
		{"hai", "hai", true},
		{"affirmative", "affirmative", true},
		{"accept", "accept", true},
		{"allow", "allow", true},
		{"grant", "grant", true},
		{"sure", "sure", true},
		{"totally", "totally", true},

		// Truthy — uppercase variants (ToLower normalization)
		{"TRUE uppercase", "TRUE", true},
		{"YES uppercase", "YES", true},
		{"ON uppercase", "ON", true},
		{"ENABLED uppercase", "ENABLED", true},
		{"Yes mixed", "Yes", true},
		{"Enable mixed", "Enable", true},
		{"Enabled mixed", "Enabled", true},
		{"Affirmative mixed", "Affirmative", true},

		// Truthy — with surrounding whitespace
		{"whitespace before", " yes", true},
		{"whitespace after", "yes ", true},
		{"whitespace both", " true ", true},
		{"tab before", "\tyes", true},
		{"newline before", "\nyes", true},

		// Falsy — exact matches
		{"false", "false", false},
		{"zero", "0", false},
		{"no", "no", false},
		{"off", "off", false},
		{"disable", "disable", false},
		{"disabled", "disabled", false},
		{"n", "n", false},
		{"f", "f", false},
		{"nope", "nope", false},
		{"nah", "nah", false},
		{"FALSE uppercase", "FALSE", false},
		{"NO uppercase", "NO", false},
		{"OFF uppercase", "OFF", false},
		{"DISABLE uppercase", "DISABLE", false},
		{"DISABLED uppercase", "DISABLED", false},

		// Edge case — empty string returns the default value (false here)
		{"empty string", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseBool(tt.input, false)
			if err != nil {
				t.Fatalf("ParseBool(%q, false) returned unexpected error: %v", tt.input, err)
			}
			if got != tt.want {
				t.Errorf("ParseBool(%q, false) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestParseServerPortsAndPortOverride(t *testing.T) {
	for _, test := range []struct {
		value     string
		httpPort  int
		httpsPort int
		portPair  bool
		wantError bool
	}{
		{value: "8090", httpPort: 8090},
		{value: "8090,8443", httpPort: 8090, httpsPort: 8443, portPair: true},
		{value: "0", wantError: true},
		{value: "8090,8090", wantError: true},
		{value: "8090,8443,9443", wantError: true},
	} {
		t.Run(test.value, func(t *testing.T) {
			httpPort, httpsPort, pair, err := ParseServerPorts(test.value)
			if (err != nil) != test.wantError {
				t.Fatalf("ParseServerPorts(%q) error = %v, wantError %t", test.value, err, test.wantError)
			}
			if err == nil && (httpPort != test.httpPort || httpsPort != test.httpsPort || pair != test.portPair) {
				t.Fatalf("ParseServerPorts(%q) = %d,%d pair=%t", test.value, httpPort, httpsPort, pair)
			}
		})
	}

	port := "8090,8443"
	cfg := &Config{Server: ServerConfig{Port: 8080}}
	cfg.ApplyOverrides(Overrides{Port: &port})
	if cfg.Server.Port != 8090 || cfg.Server.HTTPSPort != 8443 || !cfg.Server.PortPair {
		t.Fatalf("dual-port override = %d,%d pair=%t", cfg.Server.Port, cfg.Server.HTTPSPort, cfg.Server.PortPair)
	}
}

func TestParseBool_EmptyUsesDefault(t *testing.T) {
	got, err := ParseBool("", true)
	if err != nil {
		t.Fatalf("ParseBool(\"\", true) returned unexpected error: %v", err)
	}
	if !got {
		t.Error("ParseBool(\"\", true) = false, want true (default)")
	}
	got, err = ParseBool("   ", true)
	if err != nil {
		t.Fatalf("ParseBool(\"   \", true) returned unexpected error: %v", err)
	}
	if !got {
		t.Error("ParseBool(\"   \", true) = false, want true (default)")
	}
}

func TestParseBool_InvalidValueReturnsError(t *testing.T) {
	for _, invalid := range []string{"maybe", "2", "-1", "random word"} {
		if _, err := ParseBool(invalid, false); err == nil {
			t.Errorf("ParseBool(%q, false) should return an error for an invalid value", invalid)
		}
	}
}

func TestMustParseBool(t *testing.T) {
	if !MustParseBool("yes", false) {
		t.Error("MustParseBool(\"yes\", false) = false, want true")
	}
	if MustParseBool("", false) {
		t.Error("MustParseBool(\"\", false) = true, want false (default)")
	}
}

func TestMustParseBool_PanicsOnInvalid(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Error("MustParseBool() with invalid value should panic")
		}
	}()
	MustParseBool("maybe", false)
}

func TestIsTruthy(t *testing.T) {
	if !IsTruthy("yes") {
		t.Error("IsTruthy(\"yes\") = false, want true")
	}
	if IsTruthy("no") {
		t.Error("IsTruthy(\"no\") = true, want false")
	}
	if IsTruthy("maybe") {
		t.Error("IsTruthy(\"maybe\") = true, want false")
	}
}

func TestIsFalsy(t *testing.T) {
	if !IsFalsy("no") {
		t.Error("IsFalsy(\"no\") = false, want true")
	}
	if IsFalsy("yes") {
		t.Error("IsFalsy(\"yes\") = true, want false")
	}
	if IsFalsy("maybe") {
		t.Error("IsFalsy(\"maybe\") = true, want false")
	}
}

// ---- loadFromFile ----

func TestLoadFromFile_ValidYAML(t *testing.T) {
	tmp := t.TempDir()
	yamlContent := `server:
  address: "127.0.0.1"
  port: 9090
  mode: "development"
  debug: true
database:
  driver: "sqlite"
  max_connections: 20
logging:
  level: "debug"
  format: "json"
`
	configFile := filepath.Join(tmp, "server.yml")
	if err := os.WriteFile(configFile, []byte(yamlContent), 0644); err != nil {
		t.Fatalf("failed to write test config: %v", err)
	}

	cfg := &Config{}
	if err := loadFromFile(configFile, cfg); err != nil {
		t.Fatalf("loadFromFile() returned error: %v", err)
	}

	if cfg.Server.Address != "127.0.0.1" {
		t.Errorf("Server.Address = %q, want 127.0.0.1", cfg.Server.Address)
	}
	if cfg.Server.Port != 9090 {
		t.Errorf("Server.Port = %d, want 9090", cfg.Server.Port)
	}
	if cfg.Server.Mode != "development" {
		t.Errorf("Server.Mode = %q, want development", cfg.Server.Mode)
	}
	if !cfg.Server.Debug {
		t.Error("Server.Debug should be true")
	}
	if cfg.Logging.Level != "debug" {
		t.Errorf("Logging.Level = %q, want debug", cfg.Logging.Level)
	}
	if cfg.Logging.Format != "json" {
		t.Errorf("Logging.Format = %q, want json", cfg.Logging.Format)
	}
}

func TestLoadFromFileMovesLegacyRootSchedulerIntoServer(t *testing.T) {
	tmp := t.TempDir()
	configFile := filepath.Join(tmp, "server.yml")
	legacy := "scheduler:\n  tasks:\n    session_cleanup:\n      enabled: true\n      schedule: '@every 15m'\n"
	if err := os.WriteFile(configFile, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{}
	if err := loadFromFile(configFile, cfg); err != nil {
		t.Fatalf("loadFromFile: %v", err)
	}
	if cfg.Server.Scheduler.Tasks["session_cleanup"].Schedule != "@every 15m" {
		t.Fatalf("migrated scheduler config = %+v", cfg.Server.Scheduler)
	}
}

func TestDatabaseSettingsUseCanonicalServerPathAndReadLegacyRoot(t *testing.T) {
	for _, test := range []struct {
		name string
		data string
		want string
	}{
		{name: "canonical nested path", data: "server:\n  database:\n    driver: mysql\n", want: "mysql"},
		{name: "legacy root path", data: "database:\n  driver: pgx\n", want: "pgx"},
		{name: "canonical driver beats legacy type", data: "database:\n  type: mysql\n  driver: pgx\n", want: "pgx"},
		{name: "canonical wins over legacy", data: "database:\n  driver: pgx\nserver:\n  database:\n    driver: mysql\n", want: "mysql"},
	} {
		t.Run(test.name, func(t *testing.T) {
			configFile := filepath.Join(t.TempDir(), "server.yml")
			if err := os.WriteFile(configFile, []byte(test.data), 0600); err != nil {
				t.Fatal(err)
			}
			cfg := &Config{}
			if err := cfg.setDefaults(); err != nil {
				t.Fatal(err)
			}
			if err := loadFromFile(configFile, cfg); err != nil {
				t.Fatalf("loadFromFile: %v", err)
			}
			if cfg.Database.Driver != test.want {
				t.Fatalf("Database.Driver = %q and Server.Database.Driver = %q, want %q", cfg.Database.Driver, cfg.Server.Database.Driver, test.want)
			}
			if cfg.Server.Database.Driver != test.want {
				t.Fatalf("Server.Database.Driver = %q, want %q", cfg.Server.Database.Driver, test.want)
			}
		})
	}
}

func TestLegacyDatabaseMigrationKeepsBackupAndMovesPrimaryFields(t *testing.T) {
	configFile := filepath.Join(t.TempDir(), "server.yml")
	original := []byte("database: # connection settings\n  type: mysql # driver\n  primary:\n    host: legacy-db\n    port: 3306\n")
	if err := os.WriteFile(configFile, original, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatal(err)
	}
	if err := loadFromFile(configFile, cfg); err != nil {
		t.Fatalf("loadFromFile: %v", err)
	}
	if cfg.Database.Driver != "mysql" || cfg.Database.Host != "legacy-db" || cfg.Database.Port != 3306 {
		t.Fatalf("migrated database settings = %+v", cfg.Database)
	}
	backup, err := os.ReadFile(configFile + ".bak")
	if err != nil {
		t.Fatalf("read migration backup: %v", err)
	}
	if string(backup) != string(original) {
		t.Fatalf("migration backup = %q, want original %q", backup, original)
	}
	updated, err := os.ReadFile(configFile)
	if err != nil {
		t.Fatalf("read migrated config: %v", err)
	}
	var root map[string]any
	if err := yaml.Unmarshal(updated, &root); err != nil {
		t.Fatalf("parse migrated config: %v", err)
	}
	if _, exists := root["database"]; exists {
		t.Fatal("legacy top-level database section remains after migration")
	}
	if !strings.Contains(string(updated), "# connection settings") || !strings.Contains(string(updated), "# driver") {
		t.Fatalf("migration did not preserve YAML comments: %s", updated)
	}
	serverSection := root["server"].(map[string]any)
	databaseSection := serverSection["database"].(map[string]any)
	if databaseSection["driver"] != "mysql" || databaseSection["host"] != "legacy-db" {
		t.Fatalf("migrated server.database = %#v", databaseSection)
	}
}

func TestDropInDatabaseSettingsMigrateInPlace(t *testing.T) {
	configDir := t.TempDir()
	dropInDir := filepath.Join(configDir, configDropInDirectory)
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dropInDir, "50-database.yml")
	original := []byte("database:\n  type: pgx\n  primary:\n    host: db.example.test\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{ConfigDir: configDir, DataDir: t.TempDir()}
	if err := cfg.setDefaults(); err != nil {
		t.Fatal(err)
	}
	loadDropInConfigs(configDir, cfg)
	if cfg.Database.Driver != "pgx" || cfg.Database.Host != "db.example.test" {
		t.Fatalf("loaded database drop-in = %+v", cfg.Database)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatalf("read drop-in migration backup: %v", err)
	}
	if string(backup) != string(original) {
		t.Fatalf("drop-in backup = %q, want %q", backup, original)
	}
}

func TestMarshalCommentedPlacesDatabaseUnderServer(t *testing.T) {
	cfg := &Config{DataDir: t.TempDir()}
	if err := cfg.setDefaults(); err != nil {
		t.Fatal(err)
	}
	data, err := cfg.MarshalCommented()
	if err != nil {
		t.Fatalf("MarshalCommented: %v", err)
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		t.Fatalf("parse marshaled config: %v", err)
	}
	if _, exists := root["database"]; exists {
		t.Fatal("marshaled config contains legacy top-level database section")
	}
	serverSection, ok := root["server"].(map[string]any)
	if !ok {
		t.Fatalf("server section has type %T", root["server"])
	}
	databaseSection, ok := serverSection["database"].(map[string]any)
	if !ok || databaseSection["driver"] != "sqlite" {
		t.Fatalf("server.database section = %#v", serverSection["database"])
	}
}

func TestLoadFromFile_NotFound(t *testing.T) {
	cfg := &Config{}
	err := loadFromFile("/nonexistent/path/server.yml", cfg)
	if err == nil {
		t.Error("loadFromFile() with missing file should return error")
	}
}

func TestLoadFromFile_InvalidYAML(t *testing.T) {
	tmp := t.TempDir()
	configFile := filepath.Join(tmp, "server.yml")
	if err := os.WriteFile(configFile, []byte("{\nnot valid yaml: [unclosed"), 0644); err != nil {
		t.Fatalf("failed to write test config: %v", err)
	}

	cfg := &Config{}
	err := loadFromFile(configFile, cfg)
	if err == nil {
		t.Error("loadFromFile() with invalid YAML should return error")
	}
}

// ---- loadFromEnv ----

func TestLoadFromEnv_ServerSettings(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults() failed: %v", err)
	}

	t.Setenv("LISTEN", "192.168.1.1")
	t.Setenv("PORT", "7777")
	t.Setenv("MODE", "development")
	t.Setenv("DEBUG", "true")

	cfg.loadFromEnv()

	if cfg.Server.Address != "192.168.1.1" {
		t.Errorf("Server.Address = %q, want 192.168.1.1", cfg.Server.Address)
	}
	if cfg.Server.Port != 7777 {
		t.Errorf("Server.Port = %d, want 7777", cfg.Server.Port)
	}
	if cfg.Server.Mode != "development" {
		t.Errorf("Server.Mode = %q, want development", cfg.Server.Mode)
	}
	if !cfg.Server.Debug {
		t.Error("Server.Debug should be true")
	}
}

func TestLoadFromEnv_DebugMode(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults() failed: %v", err)
	}

	t.Setenv("MODE", "debug")
	cfg.loadFromEnv()

	if cfg.Server.Mode != "debug" {
		t.Errorf("Server.Mode = %q, want debug", cfg.Server.Mode)
	}
	if !cfg.Server.Debug {
		t.Error("Server.Debug should be true via MODE=debug alias")
	}
}

func TestLoadFromEnv_ExplicitDebugOverridesDebugModeDefault(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults() failed: %v", err)
	}

	t.Setenv("MODE", "debug")
	t.Setenv("DEBUG", "false")
	cfg.loadFromEnv()

	if cfg.Server.Mode != "debug" {
		t.Errorf("Server.Mode = %q, want debug", cfg.Server.Mode)
	}
	if cfg.Server.Debug {
		t.Error("Server.Debug should be false — explicit DEBUG=false wins over the debug mode default")
	}
}

func TestLoadFromEnv_IgnoresInitOnlyDatabaseSettings(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults() failed: %v", err)
	}

	t.Setenv("DATABASE_DRIVER", "pgx")
	t.Setenv("DATABASE_URL", testPostgresURL("user", "secret", "db.cassocial.invalid:5432", "mydb"))

	cfg.loadFromEnv()

	if cfg.Database.Driver == "pgx" {
		t.Errorf("Database.Driver = %q, init-only environment must not override runtime config", cfg.Database.Driver)
	}
	if cfg.Database.URL != "" {
		t.Errorf("Database.URL = %q, init-only environment must not override runtime config", cfg.Database.URL)
	}
}

func TestSeedSeparateDatabaseEnvironmentBuildsConnectionsAndProtectsPassword(t *testing.T) {
	for _, name := range []string{"DATABASE_URL", "DB_TYPE", "DATABASE_DRIVER", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_TOKEN"} {
		t.Setenv(name, "")
	}
	configDir := t.TempDir()
	cfg := &Config{ConfigDir: configDir}
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DB_TYPE", "postgresql")
	t.Setenv("DB_HOST", "unix:///run/postgresql")
	t.Setenv("DB_PORT", "5432")
	t.Setenv("DB_NAME", "cassocial")
	t.Setenv("DB_USER", "cassocial-user")
	t.Setenv("DB_PASSWORD", "p@ss word:/?#")
	if err := cfg.seedSeparateDatabaseEnvironment(); err != nil {
		t.Fatalf("seed PostgreSQL variables: %v", err)
	}
	connection, err := url.Parse(cfg.Database.ConnectionString())
	if err != nil {
		t.Fatalf("parse seeded PostgreSQL connection: %v", err)
	}
	if cfg.Database.Driver != "pgx" || connection.Query().Get("host") != "/run/postgresql" || connection.Path != "/cassocial" || connection.User.Username() != "cassocial-user" {
		t.Fatalf("seeded PostgreSQL connection = driver %q, URL %q", cfg.Database.Driver, connection)
	}
	if password, ok := connection.User.Password(); !ok || password != "p@ss word:/?#" {
		t.Fatalf("seeded PostgreSQL password did not round-trip through URL userinfo")
	}
	secretYAML, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil || !strings.Contains(string(secretYAML), "p@ss word:/?#") {
		t.Fatalf("database password was not saved in secrets.yml: read error=%v", err)
	}
	if strings.Contains(string(secretYAML), "cassocial-user") {
		t.Fatal("non-secret database username should not be stored as a password secret")
	}
}

func TestDatabaseURLOverridesSeparateEnvironmentWithOneWarning(t *testing.T) {
	for _, name := range []string{"DATABASE_URL", "DB_TYPE", "DATABASE_DRIVER", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_TOKEN"} {
		t.Setenv(name, "")
	}
	configDir := t.TempDir()
	cfg := &Config{ConfigDir: configDir}
	t.Setenv("DATABASE_URL", testPostgresURL("url-user", "url-secret", "db.example.invalid", "cassocial"))
	t.Setenv("DB_TYPE", "mysql")
	t.Setenv("DB_HOST", "ignored.example.invalid")
	t.Setenv("DB_PASSWORD", "ignored-secret")
	savedWriter := log.Writer()
	var output bytes.Buffer
	log.SetOutput(&output)
	t.Cleanup(func() { log.SetOutput(savedWriter) })
	if err := cfg.seedInitOnlyEnvironment(); err != nil {
		t.Fatalf("seed DATABASE_URL: %v", err)
	}
	message := output.String()
	if strings.Count(message, "WARN: ignoring") != 1 || !strings.Contains(message, "DB_TYPE, DB_HOST, DB_PASSWORD") {
		t.Fatalf("database URL precedence warning = %q", message)
	}
	for _, secret := range []string{"url-secret", "ignored-secret", "ignored.example.invalid"} {
		if strings.Contains(message, secret) {
			t.Fatalf("database environment warning exposed a value: %q", message)
		}
	}
}

func TestSeedSQLiteDatabaseHostWithoutType(t *testing.T) {
	for _, name := range []string{"DATABASE_URL", "DB_TYPE", "DATABASE_DRIVER", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_TOKEN"} {
		t.Setenv(name, "")
	}
	configDir := t.TempDir()
	cfg := &Config{ConfigDir: configDir}
	t.Setenv("DB_HOST", "/tmp/cassocial-server.db")
	if err := cfg.seedSeparateDatabaseEnvironment(); err != nil {
		t.Fatalf("seed SQLite path: %v", err)
	}
	if cfg.Database.Driver != "sqlite" || cfg.Database.ConnectionString() != "/tmp/cassocial-server.db" {
		t.Fatalf("seeded SQLite config = %+v", cfg.Database)
	}
}

func TestLoadSeedsSeparateDatabaseEnvironmentOnlyOnFirstRun(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	cacheDir := filepath.Join(root, "cache")
	logDir := filepath.Join(root, "log")
	backupDir := filepath.Join(root, "backup")
	for _, name := range []string{"CONFIG_DIR", "DATA_DIR", "CACHE_DIR", "LOG_DIR", "BACKUP_DIR", "DATABASE_URL", "DB_TYPE", "DATABASE_DRIVER", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_TOKEN"} {
		t.Setenv(name, "")
	}
	t.Setenv("DB_TYPE", "postgresql")
	t.Setenv("DB_HOST", "db.example.invalid")
	t.Setenv("DB_PORT", "5544")
	t.Setenv("DB_NAME", "cassocial")
	t.Setenv("DB_USER", "cassocial-user")
	t.Setenv("DB_PASSWORD", "database-secret")
	first, err := LoadWithDirectories(configDir, dataDir, cacheDir, logDir, backupDir)
	if err != nil {
		t.Fatalf("first load: %v", err)
	}
	if first.Database.Driver != "pgx" || first.Database.Host != "db.example.invalid" || first.Database.ConnectionString() == "" {
		t.Fatalf("first-run separate database config = %+v", first.Database)
	}
	serverYAML, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverYAML), "database-secret") {
		t.Fatal("server.yml contains the database password")
	}
	secretYAML, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil || !strings.Contains(string(secretYAML), "database-secret") {
		t.Fatalf("secrets.yml did not retain the database password: read error=%v", err)
	}
	t.Setenv("DB_HOST", "changed.example.invalid")
	second, err := LoadWithDirectories(configDir, dataDir, cacheDir, logDir, backupDir)
	if err != nil {
		t.Fatalf("second load: %v", err)
	}
	if second.Database.Host != "db.example.invalid" {
		t.Fatalf("later DB_HOST replaced saved host: %q", second.Database.Host)
	}
}

func TestDatabaseConfigConnectionString(t *testing.T) {
	tests := []struct {
		name string
		cfg  DatabaseConfig
		want string
	}{
		{name: "configured URL wins", cfg: DatabaseConfig{URL: "postgres:///cassocial", Name: "/data/cassocial.db"}, want: "postgres:///cassocial"},
		{name: "secret URL wins", cfg: DatabaseConfig{URL: "postgres:///public", SecretURL: "postgres:///secret"}, want: "postgres:///secret"},
		{name: "name fallback", cfg: DatabaseConfig{Name: "/data/cassocial.db"}, want: "/data/cassocial.db"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.cfg.ConnectionString(); got != tt.want {
				t.Errorf("ConnectionString() = %q, want %q", got, tt.want)
			}
		})
	}
	mysqlConfig := DatabaseConfig{Driver: "mysql", Host: "unix:///run/mysqld/mysqld.sock", Name: "cassocial", User: "cassocial-user", Password: "p@ss word:/?#"}
	parsed, err := mysqldriver.ParseDSN(mysqlConfig.ConnectionString())
	if err != nil {
		t.Fatalf("parse field-built MySQL DSN: %v", err)
	}
	if parsed.Net != "unix" || parsed.Addr != "/run/mysqld/mysqld.sock" || parsed.DBName != "cassocial" || parsed.User != mysqlConfig.User || parsed.Passwd != mysqlConfig.Password {
		t.Fatalf("field-built MySQL DSN parsed as %+v", parsed)
	}
	mssqlConfig := DatabaseConfig{Driver: "mssql", Host: "db.example.invalid", Name: "cassocial", User: "db-user", Password: "p@ss:/?#"}
	mssqlURL, err := url.Parse(mssqlConfig.ConnectionString())
	if err != nil {
		t.Fatalf("parse field-built SQL Server URL: %v", err)
	}
	if mssqlURL.Scheme != "sqlserver" || mssqlURL.Host != "db.example.invalid:1433" || mssqlURL.Query().Get("database") != "cassocial" || mssqlURL.User.Username() != mssqlConfig.User {
		t.Fatalf("field-built SQL Server URL parsed as %s", mssqlURL.Redacted())
	}
	password, hasPassword := mssqlURL.User.Password()
	if !hasPassword || password != mssqlConfig.Password || mssqlURL.Query().Get("encrypt") != "false" {
		t.Fatal("field-built SQL Server URL lost credentials or enabled TLS by default")
	}
}

func TestApplySQLServerConnectionParsesURLAndNativeForms(t *testing.T) {
	config := DatabaseConfig{}
	if !applySQLServerConnection(&config, "sqlserver://db-user:secret@db.example.invalid:1434?database=cassocial&encrypt=true&trustServerCertificate=false") {
		t.Fatal("SQL Server URL was not recognized")
	}
	if config.Driver != "mssql" || config.Host != "db.example.invalid" || config.Port != 1434 || config.Name != "cassocial" || config.User != "db-user" || config.Password != "secret" || config.SSLMode != "verify-full" {
		t.Fatalf("SQL Server URL parsed into %+v", config)
	}

	config = DatabaseConfig{}
	native := testSQLServerConnectionString("db.example.invalid,1444", "db-user", "s; ecret}}")
	if !applySQLServerConnection(&config, native) {
		t.Fatal("SQL Server native connection string was not recognized")
	}
	if config.Driver != "mssql" || config.Host != "db.example.invalid" || config.Port != 1444 || config.Name != "cassocial" || config.User != "db-user" || config.Password != "s; ecret}" || config.SSLMode != "require" {
		t.Fatalf("SQL Server native string parsed into %+v", config)
	}
	if !databaseURLHasCredentials(native) {
		t.Fatal("SQL Server native password was not recognized as a credential")
	}
	config = DatabaseConfig{}
	if applySQLServerConnection(&config, "sqlserver://db.example.invalid:bad%ZZ") || config.Driver != "mssql" {
		t.Fatalf("malformed SQL Server URL was not kept on the SQL Server driver: %+v", config)
	}
}

func TestSQLServerSSLModeUsesSharedBooleanParser(t *testing.T) {
	tests := []struct {
		name    string
		encrypt string
		trust   string
		want    string
	}{
		{name: "affirmative encryption and no trust override", encrypt: "yes", trust: "no", want: "verify-full"},
		{name: "encryption disabled", encrypt: "off", trust: "no", want: "disable"},
		{name: "empty trust preserves required mode", encrypt: "true", want: "require"},
		{name: "invalid trust preserves required mode", encrypt: "true", trust: "unknown", want: "require"},
		{name: "invalid encryption is rejected", encrypt: "unknown", trust: "false", want: ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := sqlServerSSLMode(test.encrypt, test.trust); got != test.want {
				t.Errorf("sqlServerSSLMode(%q, %q) = %q, want %q", test.encrypt, test.trust, got, test.want)
			}
		})
	}
}

func TestSeedSeparateDatabaseEnvironmentSupportsMSSQL(t *testing.T) {
	for _, name := range []string{"DB_TYPE", "DATABASE_DRIVER", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_TOKEN"} {
		t.Setenv(name, "")
	}
	t.Setenv("DB_TYPE", "mssql")
	t.Setenv("DB_HOST", "db.example.invalid")
	t.Setenv("DB_NAME", "cassocial")
	t.Setenv("DB_USER", "db-user")
	cfg := &Config{ConfigDir: t.TempDir()}
	if err := cfg.seedSeparateDatabaseEnvironment(); err != nil {
		t.Fatalf("seed SQL Server config from environment: %v", err)
	}
	connection, err := url.Parse(cfg.Database.ConnectionString())
	if err != nil {
		t.Fatalf("parse seeded SQL Server URL: %v", err)
	}
	if cfg.Database.Driver != "mssql" || connection.Scheme != "sqlserver" || connection.Host != "db.example.invalid:1433" || connection.Query().Get("database") != "cassocial" {
		t.Fatalf("seeded SQL Server config = driver %q, URL %s", cfg.Database.Driver, connection.Redacted())
	}
}

func TestSeedSQLServerNativeDatabaseURLProtectsPassword(t *testing.T) {
	for _, name := range []string{"DB_TYPE", "DATABASE_DRIVER", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_TOKEN", "CACHE_URL", "CACHE_TYPE", "CACHE_HOST", "CACHE_PORT", "CACHE_DB", "CACHE_USER", "CACHE_PASSWORD", "APPLICATION_NAME", "APPLICATION_TAGLINE", "I2P_ENABLED", "SMTP_HOST", "SMTP_PORT", "SMTP_USERNAME", "SMTP_PASSWORD", "SMTP_FROM_NAME", "SMTP_FROM_EMAIL", "SMTP_TLS"} {
		t.Setenv(name, "")
	}
	nativeURL := strings.Join([]string{
		"Server=db.example.invalid",
		"Database=cassocial",
		"User Id=db-user",
		"Password=" + "{" + strings.Join([]string{"secret", "value"}, ";") + "}",
	}, ";")
	t.Setenv("DATABASE_URL", nativeURL)
	cfg := &Config{ConfigDir: t.TempDir()}
	if err := cfg.seedInitOnlyEnvironment(); err != nil {
		t.Fatalf("seed SQL Server native URL: %v", err)
	}
	if cfg.Database.Driver != "mssql" || cfg.Database.SecretURL != nativeURL || cfg.Database.URL != "" {
		t.Fatalf("SQL Server native URL config = %+v", cfg.Database)
	}
	secretFile, err := os.ReadFile(filepath.Join(cfg.ConfigDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretFile), nativeURL) {
		t.Fatal("SQL Server native URL was not stored in secrets.yml")
	}
}

func TestLoadSeedsDatabaseURLSecretOnlyOnFirstRun(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	logDir := filepath.Join(root, "logs")
	savedURL := testPostgresURL("cassocial", "database-secret", "db.example.invalid:5432", "cassocial")
	t.Setenv("DATABASE_URL", savedURL)
	for _, name := range []string{"CONFIG_DIR", "DATA_DIR", "CACHE_DIR", "LOG_DIR", "BACKUP_DIR"} {
		t.Setenv(name, "")
	}

	first, err := Load(configDir, dataDir, logDir)
	if err != nil {
		t.Fatalf("first Load: %v", err)
	}
	if first.Database.Driver != "pgx" || first.Database.URL != "" || first.Database.ConnectionString() != savedURL {
		t.Fatalf("first-run database config = %+v, want pgx with its URL held as a secret", first.Database)
	}
	serverYAML, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatalf("read server.yml: %v", err)
	}
	if strings.Contains(string(serverYAML), "database-secret") || strings.Contains(string(serverYAML), "cassocial@db.example.invalid") {
		t.Fatal("server.yml contains database URL credentials")
	}
	secretYAML, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatalf("read secrets.yml: %v", err)
	}
	if !strings.Contains(string(secretYAML), savedURL) {
		t.Fatal("secrets.yml does not contain the first-run database URL")
	}

	t.Setenv("DATABASE_URL", "postgres://changed:later-secret@other.example.invalid:5432/other")
	second, err := Load(configDir, dataDir, logDir)
	if err != nil {
		t.Fatalf("second Load: %v", err)
	}
	if second.Database.ConnectionString() != savedURL {
		t.Fatal("later DATABASE_URL replaced the saved database connection")
	}
}

func TestLoadFromEnv_InvalidPort_Ignored(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults() failed: %v", err)
	}

	originalPort := cfg.Server.Port
	t.Setenv("PORT", "not-a-number")
	cfg.loadFromEnv()

	if cfg.Server.Port != originalPort {
		t.Errorf("Server.Port = %d, want %d (invalid env should be ignored)", cfg.Server.Port, originalPort)
	}
}

// ---- Save ----

func TestSave_WritesFile(t *testing.T) {
	tmp := t.TempDir()
	cfg := &Config{ConfigDir: tmp}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults() failed: %v", err)
	}

	if err := cfg.Save(); err != nil {
		t.Fatalf("Save() returned error: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tmp, "server.d")); !os.IsNotExist(err) {
		t.Fatalf("Save() created server.d without cluster mode: err=%v", err)
	}

	configFile := filepath.Join(tmp, "server.yml")
	info, err := os.Stat(configFile)
	if err != nil {
		t.Errorf("Save() did not create config file: %v", err)
	} else if info.Mode().Perm() != 0600 {
		t.Errorf("Save() permissions = %04o, want 0600", info.Mode().Perm())
	}

	// Re-read and verify round-trip
	cfg2 := &Config{}
	if err := loadFromFile(configFile, cfg2); err != nil {
		t.Fatalf("loadFromFile() after Save() failed: %v", err)
	}
	if cfg2.Server.Address != cfg.Server.Address {
		t.Errorf("round-trip Server.Address = %q, want %q", cfg2.Server.Address, cfg.Server.Address)
	}
	if cfg2.Server.Port != cfg.Server.Port {
		t.Errorf("round-trip Server.Port = %d, want %d", cfg2.Server.Port, cfg.Server.Port)
	}
}

func TestSaveWritesOnlyChangedKeyToOwningDropIn(t *testing.T) {
	configDir := t.TempDir()
	basePath := filepath.Join(configDir, "server.yml")
	baseData := []byte("# base comment\nserver:\n  port: 64111\n  mode: production\n")
	if err := os.WriteFile(basePath, baseData, 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(dropInDir, "20-operator.yml")
	dropInData := []byte("# operator comment\nserver:\n  port: 64112 # keep this comment\n  mode: development\n")
	if err := os.WriteFile(dropInPath, dropInData, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{ConfigDir: configDir}
	if err := cfg.setDefaults(); err != nil {
		t.Fatal(err)
	}
	if err := loadFromFile(basePath, cfg); err != nil {
		t.Fatal(err)
	}
	loadDropInConfigs(configDir, cfg)
	var err error
	cfg.configSnapshot, err = cfg.MarshalCommented()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Server.Port = 64113
	if err := cfg.Save(); err != nil {
		t.Fatalf("Save(): %v", err)
	}
	updatedBase, err := os.ReadFile(basePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(updatedBase) != string(baseData) {
		t.Fatalf("base config changed while saving a drop-in value:\n%s", updatedBase)
	}
	updatedDropIn, err := os.ReadFile(dropInPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"# operator comment", "port: 64113 # keep this comment", "mode: development"} {
		if !strings.Contains(string(updatedDropIn), expected) {
			t.Errorf("updated drop-in omitted %q:\n%s", expected, updatedDropIn)
		}
	}
}

func TestSaveWritesTrackingToBaseConfiguration(t *testing.T) {
	tmp := t.TempDir()
	cfg := &Config{ConfigDir: tmp}
	if err := cfg.setDefaults(); err != nil {
		t.Fatal(err)
	}
	cfg.Server.Tracking = TrackingConfig{Type: "matomo", ID: "7", URL: "https://analytics.example.test"}
	cfg.Server.Compliance.GDPR = true
	if err := cfg.Save(); err != nil {
		t.Fatalf("Save(): %v", err)
	}
	serverYAML, err := os.ReadFile(filepath.Join(tmp, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{"tracking:", "analytics.example.test", "gdpr: true", "consent:", "version: \"1\"", "show_preferences: true", "preferences_text:", "Manage Preferences"} {
		if !strings.Contains(string(serverYAML), required) {
			t.Errorf("server.yml omitted %q: %s", required, serverYAML)
		}
	}
	reloaded := &Config{ConfigDir: tmp}
	if err := loadFromFile(filepath.Join(tmp, "server.yml"), reloaded); err != nil {
		t.Fatal(err)
	}
	loadDropInConfigs(tmp, reloaded)
	if reloaded.Server.Tracking != cfg.Server.Tracking {
		t.Fatalf("tracking round trip = %#v, want %#v", reloaded.Server.Tracking, cfg.Server.Tracking)
	}
	if reloaded.Server.Compliance != cfg.Server.Compliance {
		t.Fatalf("compliance round trip = %#v, want %#v", reloaded.Server.Compliance, cfg.Server.Compliance)
	}
	if reloaded.Server.Privacy.Consent != cfg.Server.Privacy.Consent {
		t.Fatalf("consent configuration round trip = %#v, want %#v", reloaded.Server.Privacy.Consent, cfg.Server.Privacy.Consent)
	}
	owner, err := cfg.TrackingSettingOwner()
	if err != nil || owner != "server.yml" {
		t.Fatalf("tracking owner = %q, err %v; want server.yml", owner, err)
	}
	if err := os.MkdirAll(filepath.Join(tmp, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	override := filepath.Join(tmp, "server.d", "zz-local.yml")
	if err := os.WriteFile(override, []byte("server:\n  tracking:\n    type: plausible\n"), 0600); err != nil {
		t.Fatal(err)
	}
	owner, err = cfg.TrackingSettingOwner()
	if err != nil || owner != "server.d/zz-local.yml" {
		t.Fatalf("overridden tracking owner = %q, err %v; want server.d/zz-local.yml", owner, err)
	}
}

func TestSaveKeepsBrandingAndWebSecurityInBaseConfiguration(t *testing.T) {
	tmp := t.TempDir()
	cfg := &Config{ConfigDir: tmp}
	if err := cfg.setDefaults(); err != nil {
		t.Fatal(err)
	}
	cfg.Server.Branding.Title = "Example"
	cfg.Web.UI.Theme = "light"
	cfg.Web.CORS = "https://example.test"
	cfg.Web.Security.Keyservers = []string{"KEYS.OPENPGP.ORG"}
	cfg.Web.Security.Policy = "# Operator policy\n\nReport securely."
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate(): %v", err)
	}
	if err := cfg.Save(); err != nil {
		t.Fatalf("Save(): %v", err)
	}
	serverData, err := os.ReadFile(filepath.Join(tmp, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{"title: Example", "theme: light"} {
		if !strings.Contains(string(serverData), required) {
			t.Errorf("server.yml omitted %q: %s", required, serverData)
		}
	}
	for _, required := range []string{"cors: https://example.test", "keyservers:", "- keys.openpgp.org", "report_url:", "policy:"} {
		if !strings.Contains(string(serverData), required) {
			t.Errorf("server.yml omitted %q: %s", required, serverData)
		}
	}
	if _, err := os.Stat(filepath.Join(tmp, "server.d")); !os.IsNotExist(err) {
		t.Fatalf("Save() created server.d without cluster mode: err=%v", err)
	}
	loaded := &Config{}
	if err := loaded.setDefaults(); err != nil {
		t.Fatal(err)
	}
	if err := loadFromFile(filepath.Join(tmp, "server.yml"), loaded); err != nil {
		t.Fatal(err)
	}
	loadDropInConfigs(tmp, loaded)
	if loaded.Server.Branding.Title != "Example" || loaded.Web.UI.Theme != "light" || loaded.Web.CORS != "https://example.test" || len(loaded.Web.Security.Keyservers) != 1 || loaded.Web.Security.Keyservers[0] != "keys.openpgp.org" || loaded.Web.Security.Policy != cfg.Web.Security.Policy {
		t.Fatalf("area settings did not round trip: branding=%+v web=%+v", loaded.Server.Branding, loaded.Web)
	}
}

func TestWebSecurityRejectsNonBareKeyserverHosts(t *testing.T) {
	for _, host := range []string{"https://keys.openpgp.org", "keys.openpgp.org/upload", "127.0.0.1", "bad host"} {
		cfg := WebSecurityConfig{Keyservers: []string{host}}
		if err := cfg.Validate(); err == nil {
			t.Errorf("Validate() accepted keyserver %q", host)
		}
	}
}

func TestWebSecurityPolicyValidation(t *testing.T) {
	if err := (&WebSecurityConfig{Policy: strings.Repeat("a", 65536)}).Validate(); err != nil {
		t.Fatalf("maximum-sized policy rejected: %v", err)
	}
	for name, policy := range map[string]string{
		"oversized":     strings.Repeat("a", 65537),
		"invalid UTF-8": string([]byte{0xff}),
	} {
		t.Run(name, func(t *testing.T) {
			if err := (&WebSecurityConfig{Policy: policy}).Validate(); err == nil {
				t.Fatal("invalid policy accepted")
			}
		})
	}
}

func TestCVEConfigDefaultsToNVDJSONFeedBase(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults(): %v", err)
	}
	if cfg.Data.CVE.Source != "https://nvd.nist.gov/feeds/json/cve/2.0" {
		t.Fatalf("NVD feed source = %q", cfg.Data.CVE.Source)
	}
}

func TestLegacyNVDAPIKeyIsRemovedFromConfigAndSecrets(t *testing.T) {
	configDir := t.TempDir()
	logDir := filepath.Join(configDir, "logs")
	serverConfig := []byte("data:\n  cve:\n    source: https://nvd.nist.gov/feeds/json/cve/2.0\n    api_key: obsolete-config-value\n")
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), serverConfig, 0600); err != nil {
		t.Fatal(err)
	}
	secretConfig := []byte("data:\n  cve:\n    api_key: obsolete-secret-value\nserver:\n  database:\n    password: keep-this-secret\n")
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), secretConfig, 0600); err != nil {
		t.Fatal(err)
	}
	if err := removeAuthProviderSecretsFromConfig(configDir, logDir); err != nil {
		t.Fatalf("removeAuthProviderSecretsFromConfig(): %v", err)
	}
	serverData, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	secretData, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{string(serverData), string(secretData)} {
		if strings.Contains(value, "api_key:") || strings.Contains(value, "obsolete-") {
			t.Fatal("obsolete NVD API key remains in configuration")
		}
	}
	if !strings.Contains(string(secretData), "keep-this-secret") {
		t.Fatal("removing the obsolete NVD API key removed unrelated secrets")
	}
}

func TestSavePagesAreaWritesToCurrentSourceAndReloadsMCPGuide(t *testing.T) {
	tmp := t.TempDir()
	cfg := &Config{ConfigDir: tmp}
	if err := cfg.setDefaults(); err != nil {
		t.Fatal(err)
	}
	cfg.Server.Pages.Help.MCP = "# Cassocial tools\n\nUse getPublicProfile to read a public profile.\n"
	if err := cfg.SavePagesArea(); err != nil {
		t.Fatalf("SavePagesArea(): %v", err)
	}
	path := filepath.Join(tmp, "server.yml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "getPublicProfile") {
		t.Fatalf("server.yml does not contain the MCP guide: %s", data)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("server.yml mode = %v, err=%v; want 0600", info, err)
	}
	reloaded := &Config{ConfigDir: tmp}
	if err := reloaded.setDefaults(); err != nil {
		t.Fatal(err)
	}
	if err := loadFromFile(path, reloaded); err != nil {
		t.Fatal(err)
	}
	loadDropInConfigs(tmp, reloaded)
	if reloaded.Server.Pages.Help.MCP != cfg.Server.Pages.Help.MCP {
		t.Fatalf("reloaded MCP guide = %q, want %q", reloaded.Server.Pages.Help.MCP, cfg.Server.Pages.Help.MCP)
	}
}

func TestSaveKeepsAccountSettingsInBaseConfiguration(t *testing.T) {
	tmp := t.TempDir()
	cfg := &Config{ConfigDir: tmp}
	if err := cfg.setDefaults(); err != nil {
		t.Fatal(err)
	}
	cfg.Server.Users.Enabled = true
	cfg.Server.Users.Registration.Mode = "private"
	cfg.Server.Users.Registration.AllowedDomains = []string{"example.com"}
	cfg.Server.Users.Registration.BlockedDomains = []string{"disposable.test"}
	cfg.Server.Users.Registration.InviteExpiration = "24h"
	cfg.Server.AdminPath = "manage"
	if err := cfg.Save(); err != nil {
		t.Fatalf("Save(): %v", err)
	}
	serverYAML, err := os.ReadFile(filepath.Join(tmp, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{"users:", "enabled: true", "mode: private", "admin_path: manage", "allowed_domains:", "example.com", "disposable.test", "invite_expiration: 24h"} {
		if !strings.Contains(string(serverYAML), required) {
			t.Errorf("server.yml omitted %q: %s", required, serverYAML)
		}
	}
	if _, err := os.Stat(filepath.Join(tmp, "server.d")); !os.IsNotExist(err) {
		t.Fatalf("Save() created server.d without cluster mode: err=%v", err)
	}
	reloaded := &Config{ConfigDir: tmp}
	if err := loadFromFile(filepath.Join(tmp, "server.yml"), reloaded); err != nil {
		t.Fatal(err)
	}
	loadDropInConfigs(tmp, reloaded)
	if !reloaded.Server.Users.Enabled || reloaded.Server.Users.Registration.Mode != "private" || reloaded.Server.Users.Registration.InviteExpiration != "24h" || len(reloaded.Server.Users.Registration.AllowedDomains) != 1 || reloaded.Server.Users.Registration.AllowedDomains[0] != "example.com" || len(reloaded.Server.Users.Registration.BlockedDomains) != 1 || reloaded.Server.Users.Registration.BlockedDomains[0] != "disposable.test" || reloaded.Server.AdminPath != "manage" {
		t.Fatalf("account settings round trip = %+v, want enabled/private/manage", reloaded.Server.Users)
	}
}

func TestSave_InvalidDir(t *testing.T) {
	// Attempt to save to a file path that cannot be created (parent is a file, not a dir)
	tmp := t.TempDir()
	blockingFile := filepath.Join(tmp, "blocker")
	if err := os.WriteFile(blockingFile, []byte("x"), 0644); err != nil {
		t.Fatalf("failed to create blocking file: %v", err)
	}

	// Use a path that goes through blockingFile as if it were a directory
	cfg := &Config{ConfigDir: filepath.Join(blockingFile, "subdir")}
	err := cfg.Save()
	if err == nil {
		t.Error("Save() should return error when config dir cannot be created")
	}
}

// ---- Validate ----

func TestValidate_ValidConfig(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults() failed: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("Validate() on default config returned error: %v", err)
	}
	if cfg.Server.Security.Reports.RetentionDays != 365 {
		t.Errorf("security report retention default = %d, want 365", cfg.Server.Security.Reports.RetentionDays)
	}
	if got := cfg.Server.Security.AccountLockout; got != (AccountLockoutConfig{
		SoftLockAttempts: 5, SoftLockWindow: "15m", SoftLockDuration: "15m",
		HardLockAttempts: 10, HardLockWindow: "1h", HardLockDuration: "1h",
		PermanentLockAttempts: 15, PermanentLockWindow: "24h",
	}) {
		t.Errorf("account lockout defaults = %#v", got)
	}
	if cfg.Web.Reports != (WebReportsConfig{RateLimitPerMinute: 60, RateLimitPerIPBurst: 10}) {
		t.Errorf("browser report defaults = %+v", cfg.Web.Reports)
	}
	if cfg.Web.CSP != (WebCSPConfig{Enabled: true, ReportsEnabled: true, ReportsSampleRate: 1}) {
		t.Errorf("CSP report defaults = %+v", cfg.Web.CSP)
	}
	if cfg.Web.Headers.NEL.SampleRate != 1 {
		t.Errorf("NEL sample rate = %v, want 1", cfg.Web.Headers.NEL.SampleRate)
	}
	if cfg.Server.Notifications.WebUI != (WebUINotificationsConfig{Position: "top-right", Duration: 3, WarningDuration: 5}) {
		t.Errorf("WebUI notification defaults = %+v", cfg.Server.Notifications.WebUI)
	}
}

func TestAccountLockoutConfigValidationAndPartialDefaults(t *testing.T) {
	settings := AccountLockoutConfig{SoftLockAttempts: 4}
	if err := settings.Normalize(); err != nil {
		t.Fatalf("Normalize partial account lockout settings: %v", err)
	}
	if settings.SoftLockAttempts != 4 || settings.SoftLockWindow != "15m" || settings.HardLockAttempts != 10 || settings.PermanentLockAttempts != 15 {
		t.Fatalf("partial account lockout settings = %#v", settings)
	}
	settings.HardLockAttempts = settings.SoftLockAttempts
	if err := settings.Normalize(); err == nil {
		t.Fatal("Normalize accepted non-increasing lockout thresholds")
	}
	settings.HardLockAttempts = 10
	settings.PermanentLockWindow = "0s"
	if err := settings.Normalize(); err == nil {
		t.Fatal("Normalize accepted a non-positive lockout window")
	}
}

func TestIPBlockConfigDefaultsValidationAndYAML(t *testing.T) {
	cfg := &Config{ConfigDir: t.TempDir(), DataDir: t.TempDir()}
	if err := cfg.setDefaults(); err != nil {
		t.Fatal(err)
	}
	if got := cfg.Server.Security.IPBlock; got != (IPBlockConfig{Enabled: true, Escalation: true, FirstDuration: "1h", MaxDuration: "168h"}) {
		t.Fatalf("IP block defaults = %+v", got)
	}
	if got := cfg.Web.HSTS; got != (WebHSTSConfig{Enabled: true, MaxAgeSeconds: 63072000}) {
		t.Fatalf("HSTS defaults = %+v", got)
	}
	if !cfg.Web.CSP.Enabled {
		t.Fatal("CSP must default to enabled")
	}
	data, err := cfg.MarshalCommented()
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"ip_block:", "first_duration: 1h", "max_duration: 168h", "hsts:", "max_age_seconds: 63072000", "csp:", "enabled: true"} {
		if !strings.Contains(string(data), expected) {
			t.Errorf("configuration YAML missing %q", expected)
		}
	}

	invalid := IPBlockConfig{Enabled: true, Escalation: true, FirstDuration: "2h", MaxDuration: "1h"}
	if err := invalid.Normalize(); err == nil {
		t.Fatal("maximum IP block duration below first duration was accepted")
	}
}

func TestClusterConfigDefaultsAndYAMLRoundTrip(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults() failed: %v", err)
	}
	if !clusterNodeIDPattern.MatchString(cfg.Cluster.NodeID) {
		t.Fatalf("default cluster node ID %q is invalid", cfg.Cluster.NodeID)
	}
	if cfg.Cluster.DisplayName == "" || cfg.Cluster.PruneAfter != defaultClusterPruneAfter {
		t.Fatalf("cluster defaults = %+v", cfg.Cluster)
	}
	if cfg.Cluster.PublicURL != "" && !strings.HasPrefix(cfg.Cluster.PublicURL, "https://") {
		t.Fatalf("default cluster public URL = %q, want empty or HTTPS", cfg.Cluster.PublicURL)
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	var restored Config
	if err := yaml.Unmarshal(data, &restored); err != nil {
		t.Fatalf("unmarshal config: %v", err)
	}
	if restored.Cluster != cfg.Cluster {
		t.Fatalf("cluster config round trip = %+v, want %+v", restored.Cluster, cfg.Cluster)
	}
}

func TestParseClusterPruneAfter(t *testing.T) {
	for _, test := range []struct {
		value string
		want  time.Duration
		bad   bool
	}{
		{value: "0", want: 0},
		{value: "2", want: 2 * time.Hour},
		{value: "60m", want: time.Hour},
		{value: "2d", want: 48 * time.Hour},
		{value: "59s", bad: true},
		{value: "invalid", bad: true},
	} {
		got, err := parseClusterPruneAfter(test.value)
		if (err != nil) != test.bad || (!test.bad && got != test.want) {
			t.Errorf("parseClusterPruneAfter(%q) = %s, %v; want %s, bad=%t", test.value, got, err, test.want, test.bad)
		}
	}
}

func TestDefaultEmailAddressOmitsUnresolvedFQDN(t *testing.T) {
	if got := defaultEmailAddress("admin", ""); got != "" {
		t.Fatalf("default email with unresolved FQDN = %q, want empty", got)
	}
	if got := defaultEmailAddress("admin", "2001:db8::1"); got != "" {
		t.Fatalf("default email with IP FQDN = %q, want empty", got)
	}
	if got := defaultEmailAddress("admin", "social.example"); got != "admin@social.example" {
		t.Fatalf("default email = %q, want admin@social.example", got)
	}
}

func TestValidateWebUINotificationSettings(t *testing.T) {
	for _, test := range []struct {
		name     string
		position string
		duration int
		warning  int
		wantErr  bool
	}{
		{name: "top right", position: "top-right", duration: 3, warning: 5},
		{name: "bottom left manual", position: "bottom-left", duration: 0, warning: 0},
		{name: "invalid position", position: "center", duration: 3, warning: 5, wantErr: true},
		{name: "negative duration", position: "top-right", duration: -1, warning: 5, wantErr: true},
		{name: "negative warning duration", position: "top-right", duration: 3, warning: -1, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := &Config{}
			if err := cfg.setDefaults(); err != nil {
				t.Fatalf("setDefaults: %v", err)
			}
			cfg.Server.Notifications.WebUI = WebUINotificationsConfig{Position: test.position, Duration: test.duration, WarningDuration: test.warning}
			err := cfg.Validate()
			if (err != nil) != test.wantErr {
				t.Fatalf("Validate error = %v, wantErr %v", err, test.wantErr)
			}
		})
	}
}

func TestValidate_TrustedProxyEntries(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults() failed: %v", err)
	}
	cfg.Server.TrustedProxies.Additional = []string{"203.0.113.10", "198.51.100.0/24", "proxy.internal.example"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() rejected valid trusted proxy entries: %v", err)
	}
	cfg.Server.TrustedProxies.Additional = []string{"https://proxy.internal.example"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate() accepted a URL as a trusted proxy entry")
	}
}

func TestValidate_GeoIPCountryCodesAndPresets(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Server.GeoIP.DenyCountries) != 0 || len(cfg.Server.GeoIP.AllowCountries) != 0 || len(cfg.Server.GeoIP.Presets) != 0 {
		t.Fatalf("GeoIP defaults = %#v", cfg.Server.GeoIP)
	}
	cfg.Server.GeoIP.DenyCountries = []string{"CN"}
	cfg.Server.GeoIP.AllowCountries = []string{"US", "CA"}
	cfg.Server.GeoIP.Presets = map[string][]string{"north-america": {"US", "CA"}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid GeoIP config rejected: %v", err)
	}
	cfg.Server.GeoIP.DenyCountries = []string{"us"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("lowercase GeoIP country code accepted")
	}
	cfg.Server.GeoIP.DenyCountries = nil
	cfg.Server.GeoIP.Presets = map[string][]string{"": {"US"}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("empty GeoIP preset name accepted")
	}
}

func TestSecurityIPAllowlistMatchesAddressesAndNetworks(t *testing.T) {
	security := SecurityConfig{Allowlist: []IPAllowlistEntry{{CIDR: "192.0.2.10", Description: "monitor"}, {CIDR: "2001:db8::/32", Description: "office"}}}
	if !security.IsIPAllowlisted("192.0.2.10") || !security.IsIPAllowlisted("2001:db8::5") {
		t.Fatal("configured IP allowlist entries did not match")
	}
	if security.IsIPAllowlisted("192.0.2.11") || security.IsIPAllowlisted("invalid") {
		t.Fatal("unlisted or invalid address matched")
	}
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatal(err)
	}
	cfg.Server.Security.Allowlist = []IPAllowlistEntry{{CIDR: "192.0.2.0/24", Description: "network"}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid allowlist rejected: %v", err)
	}
	cfg.Server.Security.Allowlist[0].CIDR = "not-a-network"
	if err := cfg.Validate(); err == nil {
		t.Fatal("invalid allowlist network accepted")
	}
}

func TestBlocklistConfigValidation(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatal(err)
	}
	if !cfg.Server.Security.Blocklists.Enabled || !cfg.Server.Security.Blocklists.AutoUpdate || cfg.Server.Security.Blocklists.Action != "reject" {
		t.Fatalf("blocklist defaults are incomplete: %#v", cfg.Server.Security.Blocklists)
	}
	enabled := true
	cfg.Server.Security.Blocklists.ExtraSources = []BlocklistSourceConfig{{ID: "trusted_feed", Type: "domain", URL: "https://lists.example/domains.txt", Enabled: &enabled}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid blocklist config rejected: %v", err)
	}
	cfg.Server.Security.Blocklists.ExtraSources[0].URL = "http://lists.example/domains.txt"
	if err := cfg.Validate(); err == nil {
		t.Fatal("accepted a non-HTTPS blocklist source")
	}
	cfg.Server.Security.Blocklists.ExtraSources[0].URL = "https://lists.example/domains.txt"
	cfg.Server.Security.Blocklists.ExtraSources[0].ID = "firehol_level1"
	if err := cfg.Validate(); err == nil {
		t.Fatal("accepted a reserved blocklist source ID")
	}
}

func TestValidate_InvalidSecurityReportRetention(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults() failed: %v", err)
	}
	cfg.Server.Security.Reports.RetentionDays = 0
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate() accepted zero security report retention days")
	}
}

func TestValidate_InvalidPort_Zero(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults() failed: %v", err)
	}
	cfg.Server.Port = 0
	if err := cfg.Validate(); err == nil {
		t.Error("Validate() should reject port 0")
	}
}

func TestValidate_InvalidPort_TooHigh(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults() failed: %v", err)
	}
	cfg.Server.Port = 65536
	if err := cfg.Validate(); err == nil {
		t.Error("Validate() should reject port 65536")
	}
}

func TestValidate_InvalidMode(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults() failed: %v", err)
	}
	cfg.Server.Mode = "staging"
	if err := cfg.Validate(); err == nil {
		t.Error("Validate() should reject mode 'staging'")
	}
}

func TestValidate_DebugMode(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults() failed: %v", err)
	}
	cfg.Server.Mode = "debug"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() rejected debug mode: %v", err)
	}
}

func TestValidate_InvalidDriver(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults() failed: %v", err)
	}
	cfg.Database.Driver = "redis"
	if err := cfg.Validate(); err == nil {
		t.Error("Validate() should reject database driver 'redis'")
	}
}

func TestValidate_AllValidDrivers(t *testing.T) {
	for _, driver := range []string{"sqlite", "pgx", "postgres", "mysql", "mssql", "libsql", "turso"} {
		cfg := &Config{}
		if err := cfg.setDefaults(); err != nil {
			t.Fatalf("setDefaults() failed: %v", err)
		}
		cfg.Database.Driver = driver
		if driver == "libsql" || driver == "turso" {
			cfg.Database.URL = "libsql://db.example.test"
		}
		if err := cfg.Validate(); err != nil {
			t.Errorf("Validate() rejected valid driver %q: %v", driver, err)
		}
	}
}

func TestValidate_InvalidLogLevel(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults() failed: %v", err)
	}
	cfg.Logging.Level = "verbose"
	if err := cfg.Validate(); err == nil {
		t.Error("Validate() should reject log level 'verbose'")
	}
}

func TestValidate_AllValidLogLevels(t *testing.T) {
	for _, level := range []string{"debug", "info", "warn", "error"} {
		cfg := &Config{}
		if err := cfg.setDefaults(); err != nil {
			t.Fatalf("setDefaults() failed: %v", err)
		}
		cfg.Logging.Level = level
		if err := cfg.Validate(); err != nil {
			t.Errorf("Validate() rejected valid log level %q: %v", level, err)
		}
	}
}

func TestValidate_InvalidLogFormat(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults() failed: %v", err)
	}
	cfg.Logging.Format = "xml"
	if err := cfg.Validate(); err == nil {
		t.Error("Validate() should reject log format 'xml'")
	}
}

// ---- determineConfigDir / DataDir / LogDir ----

func TestDetermineConfigDir_FlagValue(t *testing.T) {
	got := determineConfigDir("/my/custom/config")
	if got != "/my/custom/config" {
		t.Errorf("determineConfigDir(flagValue) = %q, want /my/custom/config", got)
	}
}

func TestDetermineConfigDir_EnvVar(t *testing.T) {
	t.Setenv("CONFIG_DIR", "/env/config/dir")
	t.Setenv("DATA_DIR", "")
	got := determineConfigDir("")
	if got != "/env/config/dir" {
		t.Errorf("determineConfigDir from env = %q, want /env/config/dir", got)
	}
}

func TestDetermineConfigDir_Fallback(t *testing.T) {
	t.Setenv("CONFIG_DIR", "")
	got := determineConfigDir("")
	// Must be non-empty regardless of how the fallback resolves
	if got == "" {
		t.Error("determineConfigDir() fallback returned empty string")
	}
}

func TestDetermineDataDir_FlagValue(t *testing.T) {
	got := determineDataDir("/my/custom/data")
	if got != "/my/custom/data" {
		t.Errorf("determineDataDir(flagValue) = %q, want /my/custom/data", got)
	}
}

func TestDetermineDataDir_EnvVar(t *testing.T) {
	t.Setenv("DATA_DIR", "/env/data/dir")
	got := determineDataDir("")
	if got != "/env/data/dir" {
		t.Errorf("determineDataDir from env = %q, want /env/data/dir", got)
	}
}

func TestDetermineDataDir_Fallback(t *testing.T) {
	t.Setenv("DATA_DIR", "")
	got := determineDataDir("")
	if got == "" {
		t.Error("determineDataDir() fallback returned empty string")
	}
}

func TestDetermineLogDir_FlagValue(t *testing.T) {
	got := determineLogDir("/my/custom/logs")
	if got != "/my/custom/logs" {
		t.Errorf("determineLogDir(flagValue) = %q, want /my/custom/logs", got)
	}
}

func TestDetermineLogDir_EnvVar(t *testing.T) {
	t.Setenv("LOG_DIR", "/env/log/dir")
	got := determineLogDir("")
	if got != "/env/log/dir" {
		t.Errorf("determineLogDir from env = %q, want /env/log/dir", got)
	}
}

func TestDetermineLogDir_Fallback(t *testing.T) {
	t.Setenv("LOG_DIR", "")
	got := determineLogDir("")
	if got == "" {
		t.Error("determineLogDir() fallback returned empty string")
	}
}

// ---- DeterminePIDFile ----

func TestDeterminePIDFile_FlagValue(t *testing.T) {
	got := determinePIDFile("/my/run/app.pid", runtime.GOOS, false)
	if got != "/my/run/app.pid" {
		t.Errorf("DeterminePIDFile(flagValue) = %q, want /my/run/app.pid", got)
	}
}

func TestDeterminePIDFile_EnvVar(t *testing.T) {
	t.Setenv("PID_FILE", "/env/run/app.pid")
	got := determinePIDFile("", runtime.GOOS, false)
	if got != "/env/run/app.pid" {
		t.Errorf("DeterminePIDFile from env = %q, want /env/run/app.pid", got)
	}
}

func TestDeterminePIDFile_Fallback(t *testing.T) {
	t.Setenv("PID_FILE", "")
	got := determinePIDFile("", runtime.GOOS, false)
	if got == "" {
		t.Error("DeterminePIDFile() fallback returned empty string")
	}
}

func TestDeterminePIDFile_RootDefault(t *testing.T) {
	t.Setenv("PID_FILE", "")
	original := getEUID
	getEUID = func() int { return 0 }
	t.Cleanup(func() { getEUID = original })
	want := filepath.Join("/var/run", appPaths.InternalOrg(), appPaths.InternalName(), appPaths.InternalName()+".pid")
	if got := determinePIDFile("", runtime.GOOS, false); got != want {
		t.Errorf("DeterminePIDFile() root = %q, want %q", got, want)
	}
}

// ---- non-root homeDir fallback paths ----

// withNonRootEUID temporarily overrides getEUID to return 1000 (non-root) so
// the homeDir branch in the determine* functions is reachable in tests.
func withNonRootEUID(t *testing.T) {
	t.Helper()
	orig := getEUID
	getEUID = func() int { return 1000 }
	t.Cleanup(func() { getEUID = orig })
}

func TestDetermineConfigDir_NonRootFallback(t *testing.T) {
	t.Setenv("CONFIG_DIR", "")
	withNonRootEUID(t)
	got := determineConfigDir("")
	if got == "" {
		t.Error("determineConfigDir() non-root fallback returned empty string")
	}
	homeDir, _ := os.UserHomeDir()
	want := filepath.Join(homeDir, ".config", "casapps", "cassocial")
	// portable path may be returned if ./config exists; only check homeDir path
	// when portable mode is not active
	if _, err := os.Stat("./config"); os.IsNotExist(err) {
		if got != want {
			t.Errorf("determineConfigDir() non-root = %q, want %q", got, want)
		}
	}
}

func TestDetermineDataDir_NonRootFallback(t *testing.T) {
	t.Setenv("DATA_DIR", "")
	withNonRootEUID(t)
	got := determineDataDir("")
	if got == "" {
		t.Error("determineDataDir() non-root fallback returned empty string")
	}
	homeDir, _ := os.UserHomeDir()
	want := filepath.Join(homeDir, ".local", "share", "casapps", "cassocial")
	if _, err := os.Stat("./data"); os.IsNotExist(err) {
		if got != want {
			t.Errorf("determineDataDir() non-root = %q, want %q", got, want)
		}
	}
}

func TestDetermineLogDir_NonRootFallback(t *testing.T) {
	t.Setenv("LOG_DIR", "")
	withNonRootEUID(t)
	got := determineLogDir("")
	if got == "" {
		t.Error("determineLogDir() non-root fallback returned empty string")
	}
	homeDir, _ := os.UserHomeDir()
	want := filepath.Join(homeDir, ".local", "share", "casapps", "cassocial", "logs")
	if _, err := os.Stat("./logs"); os.IsNotExist(err) {
		if got != want {
			t.Errorf("determineLogDir() non-root = %q, want %q", got, want)
		}
	}
}

func TestDeterminePIDFile_NonRootFallback(t *testing.T) {
	t.Setenv("PID_FILE", "")
	withNonRootEUID(t)
	got := determinePIDFile("", runtime.GOOS, false)
	if got == "" {
		t.Error("DeterminePIDFile() non-root fallback returned empty string")
	}
	homeDir, _ := os.UserHomeDir()
	want := filepath.Join(homeDir, ".local", "share", "casapps", "cassocial", "cassocial.pid")
	if _, err := os.Stat("./data"); os.IsNotExist(err) {
		if got != want {
			t.Errorf("DeterminePIDFile() non-root = %q, want %q", got, want)
		}
	}
}

// ---- Load ----

func TestLoad_LoadsExistingFile(t *testing.T) {
	tmp := t.TempDir()
	configDir := filepath.Join(tmp, "config")
	dataDir := filepath.Join(tmp, "data")
	logDir := filepath.Join(tmp, "logs")

	// Pre-create config dir and write a valid file
	if err := os.MkdirAll(configDir, 0755); err != nil {
		t.Fatalf("failed to create config dir: %v", err)
	}
	yamlContent := `server:
  address: "10.0.0.1"
  port: 8888
  mode: "production"
database:
  driver: "sqlite"
logging:
  level: "info"
  format: "text"
`
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(yamlContent), 0644); err != nil {
		t.Fatalf("failed to write pre-existing config: %v", err)
	}

	// Clear env overrides
	for _, env := range []string{"LISTEN", "PORT", "MODE", "DEBUG", "DATABASE_DRIVER", "DATABASE_URL"} {
		t.Setenv(env, "")
	}

	cfg, err := Load(configDir, dataDir, logDir)
	if err != nil {
		t.Fatalf("Load() with existing file returned error: %v", err)
	}
	if cfg.Server.Address != "10.0.0.1" {
		t.Errorf("Server.Address = %q, want 10.0.0.1", cfg.Server.Address)
	}
	if cfg.Server.Port != 8888 {
		t.Errorf("Server.Port = %d, want 8888", cfg.Server.Port)
	}
}

func TestLoadPreservesExistingAccountDropInWhenOtherAreasAreMissing(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	accountsDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(accountsDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  port: 64421\n"), 0600); err != nil {
		t.Fatal(err)
	}
	accountsPath := filepath.Join(accountsDir, "accounts.yml")
	accountsYAML := []byte("server:\n  users:\n    enabled: true\n    registration:\n      mode: open\n      require_email_verification: false\n")
	if err := os.WriteFile(accountsPath, accountsYAML, 0600); err != nil {
		t.Fatal(err)
	}
	for _, env := range []string{"CONFIG_DIR", "DATA_DIR", "CACHE_DIR", "LOG_DIR", "BACKUP_DIR", "DOMAIN"} {
		t.Setenv(env, "")
	}
	cfg, err := LoadWithDirectories(
		configDir,
		filepath.Join(root, "data"),
		filepath.Join(root, "cache"),
		filepath.Join(root, "logs"),
		filepath.Join(root, "backups"),
	)
	if err != nil {
		t.Fatalf("LoadWithDirectories(): %v", err)
	}
	if !cfg.Server.Users.Enabled || cfg.Server.Users.Registration.RequireEmailVerification {
		t.Fatalf("loaded account settings = %+v, want enabled with email verification disabled", cfg.Server.Users)
	}
	contents, err := os.ReadFile(accountsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "enabled: true") || !strings.Contains(string(contents), "require_email_verification: false") {
		t.Fatalf("startup rewrote the existing account drop-in: %s", contents)
	}
}

func TestLoad_EnvOverridesFile(t *testing.T) {
	tmp := t.TempDir()
	configDir := filepath.Join(tmp, "config")
	dataDir := filepath.Join(tmp, "data")
	logDir := filepath.Join(tmp, "logs")

	for _, env := range []string{"LISTEN", "PORT", "MODE", "DEBUG", "DATABASE_DRIVER", "DATABASE_URL"} {
		t.Setenv(env, "")
	}

	// First load to create defaults
	_, err := Load(configDir, dataDir, logDir)
	if err != nil {
		t.Fatalf("first Load() failed: %v", err)
	}

	// Now set env override and reload
	t.Setenv("LISTEN", "10.1.2.3")
	t.Setenv("PORT", "9999")

	cfg, err := Load(configDir, dataDir, logDir)
	if err != nil {
		t.Fatalf("second Load() failed: %v", err)
	}
	if cfg.Server.Address != "10.1.2.3" {
		t.Errorf("Server.Address = %q, want 10.1.2.3 (env override)", cfg.Server.Address)
	}
	if cfg.Server.Port != 9999 {
		t.Errorf("Server.Port = %d, want 9999 (env override)", cfg.Server.Port)
	}
}

// ---------------------------------------------------------------------------
// determineConfigDir / DataDir / LogDir / DeterminePIDFile — portable mode
// ---------------------------------------------------------------------------

// changeToTempDir changes the working directory to a fresh temp dir for the
// duration of the test, then restores the original. This lets us test the
// "portable mode" branch that checks for ./config, ./data, etc.
func changeToTempDir(t *testing.T) string {
	t.Helper()
	orig, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd: %v", err)
	}
	tmp := t.TempDir()
	if err := os.Chdir(tmp); err != nil {
		t.Fatalf("os.Chdir: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(orig); err != nil {
			t.Logf("WARNING: could not restore cwd: %v", err)
		}
	})
	return tmp
}

func TestDetermineConfigDir_PortableMode(t *testing.T) {
	tmp := changeToTempDir(t)
	// Create ./config directory so portable mode triggers.
	if err := os.Mkdir(tmp+"/config", 0755); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	t.Setenv("CONFIG_DIR", "")
	got := determineConfigDir("")
	if got != "./config" {
		t.Errorf("determineConfigDir portable mode = %q, want ./config", got)
	}
}

func TestDetermineDataDir_PortableMode(t *testing.T) {
	tmp := changeToTempDir(t)
	if err := os.Mkdir(tmp+"/data", 0755); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	t.Setenv("DATA_DIR", "")
	got := determineDataDir("")
	if got != "./data" {
		t.Errorf("determineDataDir portable mode = %q, want ./data", got)
	}
}

func TestDetermineLogDir_PortableMode(t *testing.T) {
	tmp := changeToTempDir(t)
	if err := os.Mkdir(tmp+"/logs", 0755); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	t.Setenv("LOG_DIR", "")
	got := determineLogDir("")
	if got != "./logs" {
		t.Errorf("determineLogDir portable mode = %q, want ./logs", got)
	}
}

func TestDeterminePIDFile_PortableMode(t *testing.T) {
	tmp := changeToTempDir(t)
	if err := os.Mkdir(tmp+"/data", 0755); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	t.Setenv("PID_FILE", "")
	got := determinePIDFile("", runtime.GOOS, false)
	if got != "./cassocial.pid" {
		t.Errorf("DeterminePIDFile portable mode = %q, want ./cassocial.pid", got)
	}
}

func TestDeterminePIDFile_SkipsContainersAndWindows(t *testing.T) {
	for _, test := range []struct {
		name      string
		goos      string
		container bool
	}{
		{name: "container", goos: "linux", container: true},
		{name: "windows", goos: "windows"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := determinePIDFile("/explicit/path.pid", test.goos, test.container); got != "" {
				t.Errorf("determinePIDFile() = %q, want no PID file", got)
			}
		})
	}
}

func TestDeterminePIDFile_DarwinUserPath(t *testing.T) {
	t.Setenv("PID_FILE", "")
	withNonRootEUID(t)
	got := determinePIDFile("", "darwin", false)
	homeDir, _ := os.UserHomeDir()
	want := filepath.Join(homeDir, "Library", "Application Support", appPaths.InternalOrg(), appPaths.InternalName(), appPaths.InternalName()+".pid")
	if got != want {
		t.Errorf("determinePIDFile() macOS user = %q, want %q", got, want)
	}
}

// ---------------------------------------------------------------------------
// Load — invalid YAML contributes nothing
// ---------------------------------------------------------------------------

func TestLoad_InvalidYAMLFallsBackToDefaultsWithoutRewritingFile(t *testing.T) {
	tmp := t.TempDir()
	configDir := tmp + "/config"
	if err := os.MkdirAll(configDir, 0755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	// Write a structurally invalid YAML file.
	if err := os.WriteFile(configDir+"/server.yml", []byte("{\nnot: [valid yaml"), 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	cfg, err := Load(configDir, tmp+"/data", tmp+"/logs")
	if err == nil {
		if cfg.Server.Port < 1 || cfg.Server.Port > 65535 {
			t.Fatalf("default server port = %d, want a valid port", cfg.Server.Port)
		}
		data, readErr := os.ReadFile(filepath.Join(configDir, "server.yml"))
		if readErr != nil || string(data) != "{\nnot: [valid yaml" {
			t.Errorf("invalid server.yml changed: %q, %v", data, readErr)
		}
	} else {
		t.Errorf("Load() with invalid YAML returned error: %v", err)
	}
}

func TestLoad_InvalidYAMLStillStartsWhenDefaultsCannotBePersisted(t *testing.T) {
	tmp := t.TempDir()
	configDir := filepath.Join(tmp, "config")
	if err := os.MkdirAll(configDir, 0755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	configPath := filepath.Join(configDir, "server.yml")
	invalidConfig := []byte("{\nnot: [valid yaml")
	if err := os.WriteFile(configPath, invalidConfig, 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	originalWriteFile := writeFileFn
	writeFileFn = func(path string, data []byte, mode os.FileMode) error {
		if path == configPath {
			return os.ErrPermission
		}
		return originalWriteFile(path, data, mode)
	}
	t.Cleanup(func() { writeFileFn = originalWriteFile })

	cfg, err := Load(configDir, filepath.Join(tmp, "data"), filepath.Join(tmp, "logs"))
	if err != nil {
		t.Fatalf("Load() with invalid YAML and unwritable config file: %v", err)
	}
	if cfg.Server.Port < 1 || cfg.Server.Port > 65535 {
		t.Fatalf("runtime default server port = %d, want a valid port", cfg.Server.Port)
	}
	if got, readErr := os.ReadFile(configPath); readErr != nil || string(got) != string(invalidConfig) {
		t.Fatalf("invalid config changed despite simulated write denial: %q, %v", got, readErr)
	}
}

func TestLoad_InvalidValueUsesRuntimeDefaults(t *testing.T) {
	tmp := t.TempDir()
	configDir := filepath.Join(tmp, "config")
	for _, env := range []string{"CONFIG_DIR", "DATA_DIR", "LOG_DIR", "LISTEN", "PORT", "MODE", "DATABASE_DRIVER"} {
		t.Setenv(env, "")
	}
	if err := os.MkdirAll(configDir, 0755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  port: 70000\n"), 0600); err != nil {
		t.Fatalf("write invalid config: %v", err)
	}
	cfg, err := Load(configDir, filepath.Join(tmp, "data"), filepath.Join(tmp, "logs"))
	if err != nil {
		t.Fatalf("Load() with invalid value returned error: %v", err)
	}
	if cfg.Server.Port < 1 || cfg.Server.Port > 65535 || cfg.Server.Port == 70000 {
		t.Errorf("runtime port = %d, want a valid default", cfg.Server.Port)
	}
}

// ---------------------------------------------------------------------------
// ensureDirectories — error when a path component is a file, not a directory
// ---------------------------------------------------------------------------

func TestEnsureDirectories_Error(t *testing.T) {
	tmp := t.TempDir()
	// Create a regular file where a directory is expected so MkdirAll fails.
	blockingFile := tmp + "/blocker"
	if err := os.WriteFile(blockingFile, []byte("x"), 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	cfg := &Config{
		ConfigDir: blockingFile + "/config", // cannot create: parent is a file
		DataDir:   tmp + "/data",
		LogDir:    tmp + "/logs",
	}
	if err := cfg.ensureDirectories(); err == nil {
		t.Error("ensureDirectories() should return an error when a path cannot be created")
	}
}

// ---------------------------------------------------------------------------
// Save — error on os.WriteFile (directory is read-only)
// ---------------------------------------------------------------------------

func TestSave_ReadOnlyDir_ReturnsError(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("cannot test read-only directory as root")
	}
	tmp := t.TempDir()
	// Create the config dir and make it read-only so WriteFile fails.
	configDir := filepath.Join(tmp, "roconfig")
	if err := os.MkdirAll(configDir, 0755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.Chmod(configDir, 0555); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	defer os.Chmod(configDir, 0755) //nolint:errcheck

	cfg := &Config{ConfigDir: configDir}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults: %v", err)
	}
	if err := cfg.Save(); err == nil {
		t.Error("Save() to read-only dir should return error")
	}
}

// ---------------------------------------------------------------------------
// Load — Save fails during default config creation
// ---------------------------------------------------------------------------

func TestLoad_SaveFails_ReturnsError(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("cannot test read-only directory as root")
	}
	tmp := t.TempDir()
	configDir := filepath.Join(tmp, "rocfg")
	dataDir := filepath.Join(tmp, "data")
	logDir := filepath.Join(tmp, "logs")

	// Pre-create configDir so ensureDirectories succeeds, then make it read-only
	// so Save() cannot write server.yml.
	if err := os.MkdirAll(configDir, 0755); err != nil {
		t.Fatalf("MkdirAll configDir: %v", err)
	}
	// Also create sub-dirs that ensureDirectories would create.
	for _, sub := range []string{"ssl", "security"} {
		if err := os.MkdirAll(filepath.Join(configDir, sub), 0755); err != nil {
			t.Fatalf("MkdirAll sub %s: %v", sub, err)
		}
	}
	for _, sub := range []string{"db", "backup"} {
		if err := os.MkdirAll(filepath.Join(dataDir, sub), 0755); err != nil {
			t.Fatalf("MkdirAll data sub %s: %v", sub, err)
		}
	}
	if err := os.MkdirAll(logDir, 0755); err != nil {
		t.Fatalf("MkdirAll logDir: %v", err)
	}

	// Now lock the config dir so no server.yml can be written.
	if err := os.Chmod(configDir, 0555); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	defer os.Chmod(configDir, 0755) //nolint:errcheck

	_, err := Load(configDir, dataDir, logDir)
	if err == nil {
		t.Error("Load() should return error when Save() cannot write server.yml")
	}
}

// ---------------------------------------------------------------------------
// Load — Validate fails (env overrides produce invalid config)
// ---------------------------------------------------------------------------

func TestLoad_InvalidPortEnvironmentUsesDefault(t *testing.T) {
	tmp := t.TempDir()
	configDir := filepath.Join(tmp, "config")
	dataDir := filepath.Join(tmp, "data")
	logDir := filepath.Join(tmp, "logs")

	// Clear all env overrides first, then set an invalid port.
	for _, env := range []string{
		"LISTEN", "MODE", "DEBUG",
		"DATABASE_DRIVER", "DATABASE_URL",
	} {
		t.Setenv(env, "")
	}
	t.Setenv("PORT", "99999") // invalid port — triggers Validate error

	cfg, err := Load(configDir, dataDir, logDir)
	if err != nil {
		t.Fatalf("Load() with invalid PORT should keep a valid default: %v", err)
	}
	if cfg.Server.Port < 1 || cfg.Server.Port > 65535 || cfg.Server.Port == 99999 {
		t.Errorf("invalid PORT was not replaced by a valid default: %d", cfg.Server.Port)
	}
	configData, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatalf("read corrected server.yml: %v", err)
	}
	if strings.Contains(string(configData), "99999") {
		t.Fatalf("invalid configuration value was not replaced on disk")
	}
}

func TestLoadDefaults(t *testing.T) {
	tmp := t.TempDir()
	configDir := filepath.Join(tmp, "config")
	dataDir := filepath.Join(tmp, "data")
	logDir := filepath.Join(tmp, "logs")

	// Clear any environment overrides that could interfere
	for _, env := range []string{
		"CONFIG_DIR", "DATA_DIR", "LOG_DIR",
		"LISTEN", "PORT", "MODE",
		"DATABASE_DRIVER",
	} {
		t.Setenv(env, "")
	}
	// Restore after test — t.Setenv does this automatically via Cleanup.

	cfg, err := Load(configDir, dataDir, logDir)
	if err != nil {
		t.Fatalf("Load(%q, %q, %q) returned error: %v", configDir, dataDir, logDir, err)
	}

	// Server address must be non-empty
	if cfg.Server.Address == "" {
		t.Errorf("Server.Address is empty, want non-empty default")
	}

	// Port must be in the valid 1–65535 range
	if cfg.Server.Port < 1 || cfg.Server.Port > 65535 {
		t.Errorf("Server.Port = %d, want a value in 1–65535", cfg.Server.Port)
	}

	// Database driver must be one of the accepted values
	validDrivers := map[string]bool{"sqlite": true, "pgx": true, "postgres": true, "mysql": true, "libsql": true, "turso": true}
	if !validDrivers[cfg.Database.Driver] {
		t.Errorf("Database.Driver = %q, want one of sqlite|pgx|postgres|mysql|libsql|turso", cfg.Database.Driver)
	}
	if want := filepath.Join(dataDir, "db", "server.db"); cfg.Database.Name != want {
		t.Errorf("Database.Name = %q, want %q", cfg.Database.Name, want)
	}
	if want := filepath.Join(dataDir, "cli"); cfg.CLI.BinaryDownload.Dir != want {
		t.Errorf("CLI binary directory = %q, want %q", cfg.CLI.BinaryDownload.Dir, want)
	}

	// Logging level must be set
	validLevels := map[string]bool{"debug": true, "info": true, "warn": true, "error": true}
	if !validLevels[cfg.Logging.Level] {
		t.Errorf("Logging.Level = %q, want one of debug|info|warn|error", cfg.Logging.Level)
	}

	// Verify config file was actually written
	configFile := filepath.Join(configDir, "server.yml")
	if _, err := os.Stat(configFile); err != nil {
		t.Errorf("expected config file %s to exist after Load: %v", configFile, err)
	} else if data, err := os.ReadFile(configFile); err != nil {
		t.Errorf("read generated config: %v", err)
	} else if !strings.HasPrefix(string(data), serverConfigHeader) {
		t.Errorf("generated server.yml does not start with the required header: %q", data[:min(len(data), 120)])
	}
	if _, err := os.Stat(filepath.Join(configDir, "server.d")); !os.IsNotExist(err) {
		t.Errorf("first-run Load created server.d: %v", err)
	}
}

func TestSave_WriteFileFails(t *testing.T) {
	// Override replaceConfigFileFn to simulate an atomic write error.
	orig := replaceConfigFileFn
	replaceConfigFileFn = func(_ string, _ []byte) error {
		return os.ErrPermission
	}
	t.Cleanup(func() { replaceConfigFileFn = orig })

	tmp := t.TempDir()
	cfg := &Config{ConfigDir: tmp}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults() failed: %v", err)
	}
	err := cfg.Save()
	if err == nil {
		t.Error("Save() should return error when WriteFile fails")
	}
}

func TestLoad_EnsureDirectoriesFails(t *testing.T) {
	// Use a path inside /proc that cannot be created even as root
	// (the kernel does not allow creating entries in /proc via MkdirAll).
	_, err := Load("/proc/cassocial-test-ensure-fail", "", "")
	if err == nil {
		t.Error("Load() should return error when ensureDirectories fails")
	}
}

func TestLoad_SaveDefaultsFails(t *testing.T) {
	// Override replaceConfigFileFn so that default persistence fails
	// on the "save defaults" path (no existing config file).
	orig := replaceConfigFileFn
	replaceConfigFileFn = func(_ string, _ []byte) error {
		return os.ErrPermission
	}
	t.Cleanup(func() { replaceConfigFileFn = orig })

	tmp := t.TempDir()
	configDir := filepath.Join(tmp, "config")
	dataDir := filepath.Join(tmp, "data")
	logDir := filepath.Join(tmp, "logs")

	// Do NOT create a server.yml — Load will try setDefaults then Save, which fails.
	_, err := Load(configDir, dataDir, logDir)
	if err == nil {
		t.Error("Load() should return error when Save() of defaults fails")
	}
}

func TestSetDefaultsServerPortAndAdminPath(t *testing.T) {
	cfg := &Config{Server: ServerConfig{Notifications: NotificationsConfig{Email: EmailNotificationsConfig{Events: map[string]bool{"login_alert": false}}}}}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults: %v", err)
	}
	if cfg.Server.Port < 64000 || cfg.Server.Port > 64999 {
		t.Errorf("default server port = %d, want 64000-64999", cfg.Server.Port)
	}
	if cfg.Server.AdminPath != "administration" {
		t.Errorf("default admin path = %q, want administration", cfg.Server.AdminPath)
	}
	if cfg.Server.Users.Enabled || cfg.Server.Users.Registration.Mode != "open" || !cfg.Server.Users.Registration.RequireEmailVerification {
		t.Errorf("default user account settings = %+v, want disabled/open/email-verification", cfg.Server.Users)
	}
	if cfg.Server.Users.Registration.AllowedDomains == nil || cfg.Server.Users.Registration.BlockedDomains == nil || cfg.Server.Users.Registration.InviteExpiration != "7d" {
		t.Errorf("default registration restrictions = %+v, want empty domain lists and seven-day invites", cfg.Server.Users.Registration)
	}
	if cfg.Server.Notifications.Email.Events["login_alert"] || !cfg.Server.Notifications.Email.Events["backup_failed"] || !cfg.Server.Notifications.Email.Events["breach_notification"] || cfg.Server.Notifications.Email.Events["breach_admin_alert"] {
		t.Errorf("email event defaults = %+v, want configured login_alert preserved, backup_failed and breach_notification enabled, and breach_admin_alert disabled", cfg.Server.Notifications.Email.Events)
	}
	if cfg.Server.I18N.DefaultLanguage != "en" {
		t.Errorf("default language = %q, want en", cfg.Server.I18N.DefaultLanguage)
	}
	if cfg.Server.I2P.SAMAddress != "127.0.0.1:7656" || cfg.Server.I2P.VirtualPort != 80 || cfg.Server.I2P.BootstrapTimeout != 300 {
		t.Errorf("unexpected I2P defaults: %#v", cfg.Server.I2P)
	}
}

func TestI18NConfigUsesRegistryAndRequiredLanguageSet(t *testing.T) {
	config := I18NConfig{}
	if err := config.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	want := commonI18n.LanguageCodes()
	if len(config.AvailableLanguages) != len(want) {
		t.Fatalf("default languages = %v, want %v", config.AvailableLanguages, want)
	}
	for index := range want {
		if config.AvailableLanguages[index] != want[index] {
			t.Fatalf("default languages = %v, want %v", config.AvailableLanguages, want)
		}
	}

	config = I18NConfig{DefaultLanguage: "es", AvailableLanguages: []string{"en", "es", "fr", "de", "it", "ar"}}
	if err := config.Validate(); err != nil {
		t.Fatalf("Validate(required minimum) error = %v", err)
	}
	config.AvailableLanguages = []string{"en", "es", "fr", "de", "it", "ja"}
	if err := config.Validate(); err == nil {
		t.Fatal("Validate() accepted an available language list missing required Arabic")
	}
}

func TestValidateInvalidRegistrationModeUsesOpenDefault(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatal(err)
	}
	cfg.Server.Users.Registration.Mode = "closed"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate(): %v", err)
	}
	if cfg.Server.Users.Registration.Mode != "open" {
		t.Fatalf("registration mode = %q, want open", cfg.Server.Users.Registration.Mode)
	}
}

func TestValidateUserRoles(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatal(err)
	}
	cfg.Server.Users.Roles.Available = []string{"admin", "moderator", "user", "readonly"}
	cfg.Server.Users.Roles.Default = "readonly"
	cfg.Server.Users.Roles.Permissions = map[string][]string{"readonly": {"read"}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() custom role: %v", err)
	}
	if cfg.Server.Users.Roles.Default != "readonly" {
		t.Fatalf("default role = %q, want readonly", cfg.Server.Users.Roles.Default)
	}
}

func TestValidateRejectsMutableBuiltinRolePermissions(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatal(err)
	}
	cfg.Server.Users.Roles.Permissions = map[string][]string{"admin": {"read"}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate() accepted a permission override for built-in admin role")
	}
}

func TestValidateAdminPathReservedAndValidValues(t *testing.T) {
	for _, value := range []string{"api", "preferences", "about", "healthz", "static"} {
		cfg := &Config{}
		if err := cfg.setDefaults(); err != nil {
			t.Fatal(err)
		}
		cfg.Server.AdminPath = value
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate(%q): %v", value, err)
		}
		if cfg.Server.AdminPath != "administration" {
			t.Errorf("Validate(%q) admin_path = %q, want fallback administration", value, cfg.Server.AdminPath)
		}
	}
	for _, value := range []string{"administration", "manage", "ops-2"} {
		cfg := &Config{}
		if err := cfg.setDefaults(); err != nil {
			t.Fatal(err)
		}
		cfg.Server.AdminPath = value
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate(%q): %v", value, err)
		}
		if cfg.Server.AdminPath != value {
			t.Errorf("Validate(%q) admin_path = %q, want unchanged", value, cfg.Server.AdminPath)
		}
	}
}

func TestLoadWithDirectoriesProtectsExistingServerConfig(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	configFile := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configFile, []byte("server:\n  port: 64421\n"), 0644); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"CONFIG_DIR", "DATA_DIR", "CACHE_DIR", "LOG_DIR", "BACKUP_DIR", "DOMAIN"} {
		t.Setenv(key, "")
	}
	if _, err := LoadWithDirectories(configDir, filepath.Join(root, "data"), filepath.Join(root, "cache"), filepath.Join(root, "logs"), filepath.Join(root, "backups")); err != nil {
		t.Fatalf("LoadWithDirectories(): %v", err)
	}
	info, err := os.Stat(configFile)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("server.yml permissions = %04o, want 0600", info.Mode().Perm())
	}
}

func TestResolveDirectoriesDoesNotCreateFiles(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	cacheDir := filepath.Join(root, "cache")
	logDir := filepath.Join(root, "logs")
	backupDir := filepath.Join(root, "backups")
	for _, key := range []string{"CONFIG_DIR", "DATA_DIR", "CACHE_DIR", "LOG_DIR", "BACKUP_DIR"} {
		t.Setenv(key, "")
	}
	cfg, err := ResolveDirectories(configDir, dataDir, cacheDir, logDir, backupDir)
	if err != nil {
		t.Fatalf("ResolveDirectories(): %v", err)
	}
	if cfg.ConfigDir != configDir || cfg.DataDir != dataDir || cfg.CacheDir != cacheDir || cfg.LogDir != logDir || cfg.BackupDir != backupDir {
		t.Fatalf("resolved paths = %#v", cfg)
	}
	for _, dir := range []string{configDir, dataDir, cacheDir, logDir, backupDir} {
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Errorf("ResolveDirectories created %s or returned unexpected error: %v", dir, err)
		}
	}
}

func TestLoadGeneratesAndPersistsOperatorTokenInSecretsFile(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	load := func() *Config {
		t.Helper()
		cfg, err := LoadWithDirectories(configDir, filepath.Join(root, "data"), filepath.Join(root, "cache"), filepath.Join(root, "logs"), filepath.Join(root, "backups"))
		if err != nil {
			t.Fatalf("LoadWithDirectories: %v", err)
		}
		return cfg
	}

	first := load()
	if !first.Server.TokenGenerated || !validOperatorToken(first.Server.OperatorToken) {
		t.Fatalf("generated operator token = %q, generated=%t", first.Server.OperatorToken, first.Server.TokenGenerated)
	}
	serverConfig, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatalf("read server.yml: %v", err)
	}
	if strings.Contains(string(serverConfig), first.Server.OperatorToken) || strings.Contains(string(serverConfig), "token:") {
		t.Fatal("operator token was written to server.yml")
	}
	secrets, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatalf("read secrets.yml: %v", err)
	}
	if !strings.Contains(string(secrets), "token: "+first.Server.OperatorToken) {
		t.Fatal("secrets.yml does not contain the generated operator token")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(configDir, "secrets.yml"))
		if err != nil {
			t.Fatalf("stat secrets.yml: %v", err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("secrets.yml permissions = %04o, want 0600", info.Mode().Perm())
		}
	}

	second := load()
	if second.Server.TokenGenerated || second.Server.OperatorToken != first.Server.OperatorToken {
		t.Fatal("operator token was regenerated instead of loaded from secrets.yml")
	}
}

func TestLoadMigratesOperatorTokenOutOfServerConfig(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatalf("create config directory: %v", err)
	}
	operatorToken := "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  token: "+operatorToken+"\n"), 0600); err != nil {
		t.Fatalf("write server.yml: %v", err)
	}
	cfg, err := LoadWithDirectories(configDir, filepath.Join(root, "data"), filepath.Join(root, "cache"), filepath.Join(root, "logs"), filepath.Join(root, "backups"))
	if err != nil {
		t.Fatalf("LoadWithDirectories: %v", err)
	}
	if cfg.Server.OperatorToken != operatorToken || cfg.Server.TokenGenerated {
		t.Fatalf("operator token = %q generated=%t", cfg.Server.OperatorToken, cfg.Server.TokenGenerated)
	}
	serverConfig, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatalf("read server.yml: %v", err)
	}
	if strings.Contains(string(serverConfig), operatorToken) || strings.Contains(string(serverConfig), "token:") {
		t.Fatal("operator token was not removed from server.yml")
	}
}

func TestLoadMigratesLegacyWebhookSecretOutOfConfig(t *testing.T) {
	tests := []struct {
		name       string
		configPath string
		configData string
	}{
		{
			name:       "server config",
			configPath: "server.yml",
			configData: "server:\n  security:\n    webhook_secret: legacy-webhook-secret\n",
		},
		{
			name:       "drop-in config",
			configPath: filepath.Join(configDropInDirectory, "security.yml"),
			configData: "server:\n  security:\n    webhook_secret: legacy-webhook-secret\n",
		},
		{
			name:       "empty secret",
			configPath: "server.yml",
			configData: "server:\n  security:\n    webhook_secret: ''\n",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			configDir := filepath.Join(root, "config")
			configPath := filepath.Join(configDir, test.configPath)
			if err := os.MkdirAll(filepath.Dir(configPath), 0700); err != nil {
				t.Fatalf("create config directory: %v", err)
			}
			if err := os.WriteFile(configPath, []byte(test.configData), 0600); err != nil {
				t.Fatalf("write config: %v", err)
			}

			logDir := filepath.Join(root, "logs")
			_, err := LoadWithDirectories(configDir, filepath.Join(root, "data"), filepath.Join(root, "cache"), logDir, filepath.Join(root, "backups"))
			if err != nil {
				t.Fatalf("LoadWithDirectories: %v", err)
			}

			migrated, err := os.ReadFile(configPath)
			if err != nil {
				t.Fatalf("read migrated config: %v", err)
			}
			if strings.Contains(string(migrated), "webhook_secret") || strings.Contains(string(migrated), "legacy-webhook-secret") {
				t.Fatalf("legacy webhook secret remains in config: %s", migrated)
			}
			backup, err := os.ReadFile(configPath + ".bak")
			if err != nil {
				t.Fatalf("read config migration backup: %v", err)
			}
			if string(backup) != test.configData {
				t.Fatalf("migration backup = %q, want original %q", backup, test.configData)
			}

			audit, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
			if err != nil {
				t.Fatalf("read config audit log: %v", err)
			}
			if strings.Count(string(audit), `"event":"config.secret_migrated"`) != 1 || !strings.Contains(string(audit), "server.security.webhook_secret") {
				t.Fatalf("config secret migration audit = %s", audit)
			}
			if strings.Contains(string(audit), "legacy-webhook-secret") {
				t.Fatalf("config audit log contains the legacy secret: %s", audit)
			}

			if _, err := LoadWithDirectories(configDir, filepath.Join(root, "data"), filepath.Join(root, "cache"), logDir, filepath.Join(root, "backups")); err != nil {
				t.Fatalf("second LoadWithDirectories: %v", err)
			}
			audit, err = os.ReadFile(filepath.Join(logDir, "audit.log"))
			if err != nil {
				t.Fatalf("read idempotent config audit log: %v", err)
			}
			if strings.Count(string(audit), `"event":"config.secret_migrated"`) != 1 {
				t.Fatalf("migration audit event was duplicated on reload: %s", audit)
			}
		})
	}
}

func TestLoadMigratesOperatorTokenOutOfDropIn(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dropInDir := filepath.Join(configDir, legacyConfigDropInDirectory)
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		t.Fatalf("create drop-in directory: %v", err)
	}
	operatorToken := "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	dropInPath := filepath.Join(dropInDir, "security.yml")
	if err := os.WriteFile(dropInPath, []byte("server:\n  token: "+operatorToken+"\n  security:\n    allowlist: []\n"), 0600); err != nil {
		t.Fatalf("write drop-in: %v", err)
	}
	cfg, err := LoadWithDirectories(configDir, filepath.Join(root, "data"), filepath.Join(root, "cache"), filepath.Join(root, "logs"), filepath.Join(root, "backups"))
	if err != nil {
		t.Fatalf("LoadWithDirectories: %v", err)
	}
	if cfg.Server.OperatorToken != operatorToken || cfg.Server.TokenGenerated {
		t.Fatalf("operator token = %q generated=%t", cfg.Server.OperatorToken, cfg.Server.TokenGenerated)
	}
	if _, err := os.Stat(dropInPath); !os.IsNotExist(err) {
		t.Fatalf("legacy drop-in path still exists after rename: %v", err)
	}
	newDropInPath := filepath.Join(configDir, configDropInDirectory, "security.yml")
	dropIn, err := os.ReadFile(newDropInPath)
	if err != nil {
		t.Fatalf("read renamed drop-in: %v", err)
	}
	if strings.Contains(string(dropIn), operatorToken) || strings.Contains(string(dropIn), "token:") {
		t.Fatal("operator token was not removed from the renamed drop-in")
	}
	secrets, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatalf("read secrets.yml: %v", err)
	}
	if !strings.Contains(string(secrets), "token: "+operatorToken) {
		t.Fatal("secrets.yml does not contain the migrated operator token")
	}
}

func TestLoadUsesServerDirectoryWhenBothLegacyAndCurrentExist(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	legacyDir := filepath.Join(configDir, legacyConfigDropInDirectory)
	if err := os.MkdirAll(legacyDir, 0755); err != nil {
		t.Fatal(err)
	}
	legacyPath := filepath.Join(legacyDir, "90-legacy.yml")
	if err := os.WriteFile(legacyPath, []byte("server:\n  port: 64123\n"), 0644); err != nil {
		t.Fatal(err)
	}
	serverDir := filepath.Join(configDir, configDropInDirectory)
	if err := os.MkdirAll(serverDir, 0755); err != nil {
		t.Fatal(err)
	}
	currentPath := filepath.Join(serverDir, "90-current.yml")
	if err := os.WriteFile(currentPath, []byte("server:\n  port: 64124\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadWithDirectories(configDir, filepath.Join(root, "data"), filepath.Join(root, "cache"), filepath.Join(root, "logs"), filepath.Join(root, "backups"))
	if err != nil {
		t.Fatalf("LoadWithDirectories: %v", err)
	}
	if cfg.Server.Port != 64124 {
		t.Fatalf("port after drop-in migration = %d, want canonical server.d value 64124", cfg.Server.Port)
	}
	if _, err := os.Stat(legacyPath); err != nil {
		t.Fatalf("ignored legacy config was modified or removed: %v", err)
	}
	for path, want := range map[string]os.FileMode{legacyDir: 0755, legacyPath: 0644, serverDir: 0700, currentPath: 0600} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", filepath.Base(path), err)
		}
		if info.Mode().Perm() != want {
			t.Errorf("%s permissions = %04o, want %04o", filepath.Base(path), info.Mode().Perm(), want)
		}
	}
}

func TestLoadUsesLegacyDropInsWhenRenameIsBlocked(t *testing.T) {
	originalRename := renameConfigDropInFn
	renameConfigDropInFn = func(string, string) error { return os.ErrPermission }
	t.Cleanup(func() { renameConfigDropInFn = originalRename })
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	legacyDir := filepath.Join(configDir, legacyConfigDropInDirectory)
	if err := os.MkdirAll(legacyDir, 0700); err != nil {
		t.Fatal(err)
	}
	legacyPath := filepath.Join(legacyDir, "90-legacy.yml")
	if err := os.WriteFile(legacyPath, []byte("server:\n  port: 64125\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadWithDirectories(configDir, filepath.Join(root, "data"), filepath.Join(root, "cache"), filepath.Join(root, "logs"), filepath.Join(root, "backups"))
	if err != nil {
		t.Fatalf("LoadWithDirectories: %v", err)
	}
	if cfg.Server.Port != 64125 {
		t.Fatalf("port from read-only legacy directory = %d, want 64125", cfg.Server.Port)
	}
	if _, err := os.Stat(filepath.Join(configDir, configDropInDirectory)); !os.IsNotExist(err) {
		t.Fatalf("created server.d despite blocked rename: %v", err)
	}
	owner, err := configPathOwner(configDir, []string{"server", "port"}, "server.yml")
	if err != nil || owner != "yaml.d/90-legacy.yml" {
		t.Fatalf("legacy source owner = %q, err %v", owner, err)
	}
}

func TestSystemdHostIsNotApplicationContainer(t *testing.T) {
	original := statConfigFn
	statConfigFn = func(path string) (os.FileInfo, error) {
		if path == "/run/systemd/system" {
			return nil, nil
		}
		return nil, os.ErrNotExist
	}
	t.Cleanup(func() { statConfigFn = original })
	t.Setenv("INVOCATION_ID", "")
	t.Setenv("RC_SVCNAME", "")
	if isApplicationContainer() {
		t.Fatal("systemd host was detected as an application container")
	}
}

func TestLoadDropInConfigsMergesInFilenameOrderAndProtectsFiles(t *testing.T) {
	root := t.TempDir()
	dropInDir := filepath.Join(root, "server.d")
	if err := os.MkdirAll(dropInDir, 0755); err != nil {
		t.Fatal(err)
	}
	first := filepath.Join(dropInDir, "10-server.yml")
	second := filepath.Join(dropInDir, "20-overlay.yaml")
	if err := os.WriteFile(first, []byte("server:\n  port: 64123\n  i2p:\n    enabled: false\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(second, []byte("server:\n  i2p:\n    enabled: true\n"), 0644); err != nil {
		t.Fatal(err)
	}
	ignored := filepath.Join(dropInDir, "30-hidden.yml.bak")
	if err := os.WriteFile(ignored, []byte("server:\n  port: 64124\n"), 0644); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(root, "outside.yml")
	if err := os.WriteFile(outside, []byte("server:\n  port: 64125\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dropInDir, "40-outside.yml")); err != nil {
		t.Fatal(err)
	}

	cfg := &Config{ConfigDir: root, Server: ServerConfig{Port: 64000}}
	loadDropInConfigs(root, cfg)
	if cfg.Server.Port != 64125 || !cfg.Server.I2P.Enabled {
		t.Fatalf("drop-in merge got port=%d i2p.enabled=%t, want 64125 and true", cfg.Server.Port, cfg.Server.I2P.Enabled)
	}
	for path, want := range map[string]os.FileMode{dropInDir: 0700, first: 0600, second: 0600, outside: 0600} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != want {
			t.Errorf("%s permissions = %04o, want %04o", filepath.Base(path), info.Mode().Perm(), want)
		}
	}
	if owner, err := configPathOwner(root, []string{"server", "port"}, "server.yml"); err != nil || owner != "server.d/40-outside.yml" {
		t.Fatalf("symlinked drop-in owner = %q, err %v", owner, err)
	}
	if err := cfg.WriteConfigPath([]string{"server", "port"}, 64126, false); err == nil || !strings.Contains(err.Error(), "symlinked configuration file") {
		t.Fatalf("WriteConfigPath() error = %v, want refusal to write through symlink", err)
	}
}

func TestRemoveOperatorTokenRefusesSymlinkedDropIn(t *testing.T) {
	root := t.TempDir()
	dropInDir := filepath.Join(root, configDropInDirectory)
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	token := "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	target := filepath.Join(root, "outside.yml")
	contents := "server:\n  token: " + token + "\n"
	if err := os.WriteFile(target, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dropInDir, "20-linked.yml")); err != nil {
		t.Fatal(err)
	}
	if err := removeOperatorTokenFromDropIns(root); err == nil || !strings.Contains(err.Error(), "symlinked configuration file") {
		t.Fatalf("removeOperatorTokenFromDropIns() error = %v, want symlink refusal", err)
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != contents {
		t.Fatalf("symlink target changed: err=%v contents=%q", err, got)
	}
}

func TestLoadDropInConfigsUsesReadOnlyNonWritableFiles(t *testing.T) {
	root := t.TempDir()
	dropInDir := filepath.Join(root, configDropInDirectory)
	if err := os.MkdirAll(dropInDir, 0500); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dropInDir, "20-read-only.yml")
	if err := os.WriteFile(path, []byte("server:\n  port: 64127\n"), 0400); err != nil {
		t.Fatal(err)
	}
	original := chmodConfigPathFn
	chmodConfigPathFn = func(string, os.FileMode) error { return os.ErrPermission }
	t.Cleanup(func() { chmodConfigPathFn = original })
	cfg := &Config{ConfigDir: root, Server: ServerConfig{Port: 64000}}
	loadDropInConfigs(root, cfg)
	if cfg.Server.Port != 64127 {
		t.Fatalf("read-only drop-in port = %d, want 64127", cfg.Server.Port)
	}
}

func TestLoadDropInConfigsIgnoresUnfixableGroupWritableFile(t *testing.T) {
	root := t.TempDir()
	dropInDir := filepath.Join(root, configDropInDirectory)
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dropInDir, "20-writable.yml")
	if err := os.WriteFile(path, []byte("server:\n  port: 64128\n"), 0664); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0664); err != nil {
		t.Fatal(err)
	}
	original := chmodConfigPathFn
	chmodConfigPathFn = func(string, os.FileMode) error { return os.ErrPermission }
	t.Cleanup(func() { chmodConfigPathFn = original })
	cfg := &Config{ConfigDir: root, Server: ServerConfig{Port: 64000}}
	loadDropInConfigs(root, cfg)
	if cfg.Server.Port != 64000 {
		t.Fatalf("unfixable group-writable drop-in changed port to %d", cfg.Server.Port)
	}
}

func TestLoadDropInConfigsReadsCLIDistributionAndUpdateExposure(t *testing.T) {
	root := t.TempDir()
	dropInDir := filepath.Join(root, "server.d")
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	contents := "cli:\n  binary_download:\n    dir: /srv/cassocial-cli\n    require_auth: true\nserver:\n  tor:\n    enabled: false\n    binary: /usr/local/bin/tor\n    expose: true\n    contact_email: security@example.org\n    use_network: true\n    allow_user_preference: false\n  update:\n    cli_min_version: 2.1.0\n"
	path := filepath.Join(dropInDir, "maintenance.yml")
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{ConfigDir: root, DataDir: filepath.Join(root, "data")}
	if err := cfg.setDefaults(); err != nil {
		t.Fatal(err)
	}
	loadDropInConfigs(root, cfg)
	if cfg.CLI.BinaryDownload.Dir != "/srv/cassocial-cli" || !cfg.CLI.BinaryDownload.RequireAuth {
		t.Fatalf("CLI binary download config = %#v", cfg.CLI.BinaryDownload)
	}
	if cfg.Tor.Enabled || cfg.Tor.Binary != "/usr/local/bin/tor" || !cfg.Tor.Expose || cfg.Tor.ContactEmail != "security@example.org" || !cfg.Tor.UseNetwork || cfg.Tor.AllowUserPreference || cfg.Server.Update.CLIMinVersion != "2.1.0" {
		t.Fatalf("Tor/update config = %#v / %#v", cfg.Tor, cfg.Server.Update)
	}
}

func TestCanonicalTorConfigWinsLegacyServerTorPath(t *testing.T) {
	input := []byte("server:\n  tor:\n    enabled: false\n    expose: false\ntor:\n  enabled: true\n  expose: true\n  use_network: true\n")
	migrated, _, err := moveLegacyCanonicalPaths(input)
	if err != nil {
		t.Fatalf("moveLegacyCanonicalPaths() error = %v", err)
	}
	decoded, err := decodeCanonicalConfigPaths(migrated)
	if err != nil {
		t.Fatalf("decodeCanonicalConfigPaths() error = %v", err)
	}
	var cfg Config
	if err := yaml.Unmarshal(decoded, &cfg); err != nil {
		t.Fatalf("unmarshal canonical Tor config: %v", err)
	}
	if !cfg.Tor.Enabled || !cfg.Tor.Expose || !cfg.Tor.UseNetwork {
		t.Fatalf("canonical Tor settings were not retained: %+v", cfg.Tor)
	}
}

func TestMoveLegacyRateLimitIntoCanonicalLimitPath(t *testing.T) {
	input := []byte("limit:\n  max_body_size: 10M\n  read:\n    requests: 240\nrate_limit:\n  read:\n    requests: 120\n    window: 60\n  write:\n    requests: 10\n    window: 60\n  auth_failures:\n    requests: 5\n    window: 900\n    prefix_requests: 20\n    global_requests: 1000\n  file_upload:\n    requests: 10\n    window: 3600\n  global_burst: 240\n  auth:\n    login:\n      requests: 7\n")
	migrated, changed, err := moveLegacyCanonicalPaths(input)
	if err != nil {
		t.Fatalf("migrate legacy rate limit: %v", err)
	}
	if !changed {
		t.Fatal("legacy rate_limit section was not migrated")
	}
	var root map[string]any
	if err := yaml.Unmarshal(migrated, &root); err != nil {
		t.Fatal(err)
	}
	if _, exists := root["rate_limit"]; exists {
		t.Fatal("legacy rate_limit path remains after migration")
	}
	limit := root["limit"].(map[string]any)
	read := limit["read"].(map[string]any)
	if read["requests"] != 240 || read["window"] != 60 {
		t.Fatalf("canonical rate limit values = %#v", read)
	}
	if _, exists := limit["file_upload"]; !exists {
		t.Fatal("file upload rate limit was not moved")
	}
	if _, exists := limit["auth"]; exists {
		t.Fatal("legacy configurable auth-specific rate limit remained")
	}
}

func TestConfigUsesCanonicalLimitAndKeepsPartialRateDefaults(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal([]byte("limit:\n  read:\n    requests: 240\n"), cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.RateLimit.Read.Requests != 240 || cfg.RateLimit.Read.Window != 60 || cfg.RateLimit.FileUpload.Requests != 10 || cfg.RateLimit.AuthFailures.PrefixRequests != 20 {
		t.Fatalf("partially configured limit values = %+v", cfg.RateLimit)
	}
	data, err := cfg.MarshalCommented()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "limit:\n") || !strings.Contains(string(data), "requests: 240") || strings.Contains(string(data), "rate_limit:\n") {
		t.Fatalf("canonical limit YAML = %s", data)
	}

	legacy := &Config{}
	if err := legacy.setDefaults(); err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal([]byte("rate_limit:\n  read:\n    requests: 180\n    window: 90\n"), legacy); err != nil {
		t.Fatal(err)
	}
	if legacy.RateLimit.Read.Requests != 180 || legacy.RateLimit.Read.Window != 90 || legacy.RateLimit.FileUpload.Window != 3600 {
		t.Fatalf("legacy rate_limit migration values = %+v", legacy.RateLimit)
	}
}

func TestTorConfigDefaultsMatchOverlayContract(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults() error = %v", err)
	}
	if !cfg.Tor.Enabled || cfg.Tor.Binary != "" || cfg.Tor.Expose || cfg.Tor.ContactEmail != "" || cfg.Tor.UseNetwork || !cfg.Tor.AllowUserPreference {
		t.Fatalf("Tor defaults = %+v", cfg.Tor)
	}
}

func TestI2PEnvironmentIsInitOnly(t *testing.T) {
	t.Setenv("I2P_ENABLED", "true")
	cfg := &Config{Server: ServerConfig{I2P: DefaultI2PConfig()}}
	cfg.loadFromEnv()
	if cfg.Server.I2P.Enabled {
		t.Fatal("I2P_ENABLED changed a runtime config value")
	}
	disabled := false
	cfg.ApplyOverrides(Overrides{I2PEnabled: &disabled})
	if cfg.Server.I2P.Enabled {
		t.Fatal("explicit false CLI override did not win over I2P_ENABLED")
	}
}

func TestLoadMigratesCanonicalConfigPathsAndPrefersCanonicalValues(t *testing.T) {
	configDir := filepath.Join(t.TempDir(), "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	path := filepath.Join(configDir, "server.yml")
	original := []byte(`server:
  auth:
    password_reset_ttl: 30m
    partial_session_ttl: 6m
  security:
    reports:
      retention_days: 20
  notifications:
    email:
      smtp:
        host: legacy-relay.cassocial.invalid
        port: 2525
      from:
        name: Legacy sender
        email: legacy@cassocial.invalid
user:
  password_reset_ttl: 45m
  auth:
    partial_session_ttl: 9m
    require_2fa: false
    allow_2fa: false
security:
  reports:
    retention_days: 40
notify:
  email:
    smtp_host: canonical-relay.cassocial.invalid
    smtp_port: 465
    from_name: Canonical sender
`)
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatalf("WriteFile server.yml: %v", err)
	}
	cfg := &Config{ConfigDir: configDir}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults: %v", err)
	}
	if err := loadFromFile(path, cfg); err != nil {
		t.Fatalf("loadFromFile: %v", err)
	}
	if cfg.Server.Auth.PasswordResetTTL != "45m" {
		t.Errorf("password reset TTL = %q, want canonical 45m", cfg.Server.Auth.PasswordResetTTL)
	}
	if cfg.Server.Auth.PartialSessionTTL != "9m" {
		t.Errorf("partial-session TTL = %q, want canonical 9m", cfg.Server.Auth.PartialSessionTTL)
	}
	if cfg.Server.Auth.Require2FA || cfg.Server.Auth.Allow2FA {
		t.Errorf("Regular User MFA policy = required %v, allowed %v; want false, false", cfg.Server.Auth.Require2FA, cfg.Server.Auth.Allow2FA)
	}
	if cfg.Server.Security.Reports.RetentionDays != 40 {
		t.Errorf("report retention = %d, want canonical 40", cfg.Server.Security.Reports.RetentionDays)
	}
	if cfg.Server.Notifications.Email.SMTP.Host != "canonical-relay.cassocial.invalid" || cfg.Server.Notifications.Email.SMTP.Port != 465 {
		t.Errorf("SMTP settings = %#v, want canonical host and port", cfg.Server.Notifications.Email.SMTP)
	}
	if cfg.Server.Notifications.Email.From.Name != "Canonical sender" || cfg.Server.Notifications.Email.From.Email != "legacy@cassocial.invalid" {
		t.Errorf("SMTP sender = %#v, want canonical name and migrated email", cfg.Server.Notifications.Email.From)
	}
	serialized, err := cfg.MarshalCommented()
	if err != nil {
		t.Fatalf("MarshalCommented: %v", err)
	}
	var serializedDocument yaml.Node
	if err := yaml.Unmarshal(serialized, &serializedDocument); err != nil {
		t.Fatalf("decode serialized config: %v", err)
	}
	serializedRoot := serializedDocument.Content[0]
	if _, index := configNodePath(serializedRoot, []string{"user", "auth", "partial_session_ttl"}); index < 0 {
		t.Fatal("serialized config does not contain canonical user.auth.partial_session_ttl")
	}
	if _, index := configNodePath(serializedRoot, []string{"server", "auth", "partial_session_ttl"}); index >= 0 {
		t.Fatal("serialized config retained legacy server.auth.partial_session_ttl")
	}
	for _, key := range []string{"user:\n", "auth:\n", "partial_session_ttl: 9m", "security:\n", "notify:\n", "smtp_host:", "from_name:"} {
		if !strings.Contains(string(serialized), key) {
			t.Errorf("serialized config is missing canonical key %q", key)
		}
	}
	migrated, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile migrated config: %v", err)
	}
	for _, key := range []string{"user:\n", "password_reset_ttl: 45m", "auth:\n", "partial_session_ttl: 9m", "security:\n", "retention_days: 40", "smtp_host: canonical-relay.cassocial.invalid", "smtp_port: 465", "from_name: Canonical sender", "from_email: legacy@cassocial.invalid"} {
		if !strings.Contains(string(migrated), key) {
			t.Errorf("migrated server.yml is missing %q", key)
		}
	}
	for _, key := range []string{"server:\n  auth:", "server:\n  security:\n    reports:", "server:\n  notifications:\n    email:\n      smtp:"} {
		if strings.Contains(string(migrated), key) {
			t.Errorf("migrated server.yml retains legacy path %q", key)
		}
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatalf("ReadFile migration backup: %v", err)
	}
	if string(backup) != string(original) {
		t.Fatal("migration backup does not preserve the original config bytes")
	}
}

func TestLoadLegacyCanonicalConfigPathsWhenReadOnly(t *testing.T) {
	configDir := filepath.Join(t.TempDir(), "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	path := filepath.Join(configDir, "server.yml")
	original := []byte("server:\n  auth:\n    password_reset_ttl: 25m\n    partial_session_ttl: 7m\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatalf("WriteFile server.yml: %v", err)
	}
	previous := migrateConfigFileInPlaceFn
	migrateConfigFileInPlaceFn = func(string, []byte, []byte) error { return os.ErrPermission }
	t.Cleanup(func() { migrateConfigFileInPlaceFn = previous })
	cfg := &Config{ConfigDir: configDir}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults: %v", err)
	}
	if err := loadFromFile(path, cfg); err != nil {
		t.Fatalf("loadFromFile: %v", err)
	}
	if cfg.Server.Auth.PasswordResetTTL != "25m" {
		t.Fatalf("read-only legacy password reset TTL = %q, want 25m", cfg.Server.Auth.PasswordResetTTL)
	}
	if cfg.Server.Auth.PartialSessionTTL != "7m" {
		t.Fatalf("read-only legacy partial-session TTL = %q, want 7m", cfg.Server.Auth.PartialSessionTTL)
	}
	unchanged, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile server.yml: %v", err)
	}
	if string(unchanged) != string(original) {
		t.Fatal("read-only migration changed the source config")
	}
}

func TestLoadSMTPPasswordMigratesToSecretsFile(t *testing.T) {
	configDir := filepath.Join(t.TempDir(), "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	const password = "sensitive-smtp-value"
	serverConfig := `server:
  port: 64421
  mode: development
  notifications:
    email:
      smtp:
        host: relay.cassocial.invalid
        port: 587
        username: relay-user
        password: ` + password + `
        tls: auto
      from:
        name: Cassocial
        email: no-reply@cassocial.invalid
`
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(serverConfig), 0600); err != nil {
		t.Fatalf("WriteFile server.yml: %v", err)
	}
	cfg, err := Load(configDir, filepath.Join(t.TempDir(), "data"), filepath.Join(t.TempDir(), "logs"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Notifications.Email.SMTP.Password != password || cfg.Email.Password != password {
		t.Fatal("SMTP password was not loaded from secrets.yml into canonical and compatibility config")
	}
	serverBytes, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatalf("ReadFile server.yml: %v", err)
	}
	if strings.Contains(string(serverBytes), password) {
		t.Fatal("server.yml still contains the SMTP password")
	}
	if !strings.Contains(string(serverBytes), "smtp_host: relay.cassocial.invalid") || strings.Contains(string(serverBytes), "smtp:\n") {
		t.Fatal("server.yml does not use the canonical notify.email SMTP keys")
	}
	secretPath := filepath.Join(configDir, "secrets.yml")
	secretBytes, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatalf("ReadFile secrets.yml: %v", err)
	}
	if !strings.Contains(string(secretBytes), password) {
		t.Fatal("secrets.yml does not contain the migrated SMTP password")
	}
	var secretValues map[string]interface{}
	if err := yaml.Unmarshal(secretBytes, &secretValues); err != nil {
		t.Fatalf("decode secrets.yml: %v", err)
	}
	secretEmail := nestedMap(nestedMap(secretValues, "notify"), "email")
	if got, _ := secretEmail["smtp_password"].(string); got != password {
		t.Fatalf("canonical SMTP secret = %q, want migrated password", got)
	}
	info, err := os.Stat(secretPath)
	if err != nil {
		t.Fatalf("Stat secrets.yml: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml permissions = %04o, want 0600", info.Mode().Perm())
	}
}

func TestSMTPSecretOverridesLegacyConfigPassword(t *testing.T) {
	configDir := filepath.Join(t.TempDir(), "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := saveSMTPSecret(configDir, "existing-secret"); err != nil {
		t.Fatalf("saveSMTPSecret: %v", err)
	}
	serverConfig := []byte("server:\n  notifications:\n    email:\n      smtp:\n        password: legacy-config-secret\n")
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), serverConfig, 0600); err != nil {
		t.Fatalf("WriteFile server.yml: %v", err)
	}
	cfg, err := Load(configDir, filepath.Join(t.TempDir(), "data"), filepath.Join(t.TempDir(), "logs"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Notifications.Email.SMTP.Password != "existing-secret" {
		t.Fatalf("SMTP password = %q, want existing secrets.yml value", cfg.Server.Notifications.Email.SMTP.Password)
	}
	secretBytes, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatalf("ReadFile secrets.yml: %v", err)
	}
	if strings.Contains(string(secretBytes), "legacy-config-secret") || !strings.Contains(string(secretBytes), "existing-secret") {
		t.Fatal("existing SMTP secret did not retain precedence over the legacy config password")
	}
}

func TestLoadSMTPSecretMigratesLegacySecretPath(t *testing.T) {
	configDir := filepath.Join(t.TempDir(), "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	legacy := []byte("server:\n  notifications:\n    email:\n      smtp:\n        password: legacy-secret\n")
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), legacy, 0600); err != nil {
		t.Fatalf("WriteFile secrets.yml: %v", err)
	}
	password, err := loadSMTPSecret(configDir)
	if err != nil {
		t.Fatalf("loadSMTPSecret: %v", err)
	}
	if password != "legacy-secret" {
		t.Fatalf("SMTP secret = %q, want legacy secret", password)
	}
	data, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatalf("ReadFile secrets.yml: %v", err)
	}
	var secretValues map[string]interface{}
	if err := yaml.Unmarshal(data, &secretValues); err != nil {
		t.Fatalf("decode migrated secrets.yml: %v", err)
	}
	secretEmail := nestedMap(nestedMap(secretValues, "notify"), "email")
	if got, _ := secretEmail["smtp_password"].(string); got != "legacy-secret" {
		t.Fatalf("canonical SMTP secret = %q, want legacy secret", got)
	}
	legacyServer := nestedMap(secretValues, "server")
	legacyNotifications := nestedMap(legacyServer, "notifications")
	legacyEmail := nestedMap(legacyNotifications, "email")
	legacySMTP := nestedMap(legacyEmail, "smtp")
	if _, exists := legacySMTP["password"]; exists {
		t.Fatal("legacy SMTP secret path remains in secrets.yml")
	}
}

func TestLoadSMTPEnvironmentIsInitOnly(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults: %v", err)
	}
	cfg.Server.Notifications.Email.SMTP.Host = "config-relay.cassocial.invalid"
	cfg.Server.Notifications.Email.SMTP.Port = 2525
	t.Setenv("SMTP_HOST", "env-relay.cassocial.invalid")
	t.Setenv("SMTP_PORT", "465")
	t.Setenv("SMTP_TLS", "tls")
	cfg.loadFromEnv()
	normalizeSMTPConfig(cfg)
	syncLegacySMTPConfig(cfg)
	if cfg.Server.Notifications.Email.SMTP.Host != "config-relay.cassocial.invalid" || cfg.Email.Host != "config-relay.cassocial.invalid" {
		t.Fatalf("SMTP host = %q, init-only environment overrode saved value", cfg.Server.Notifications.Email.SMTP.Host)
	}
	if cfg.Server.Notifications.Email.SMTP.Port != 2525 {
		t.Fatalf("SMTP port = %d, init-only environment overrode saved value", cfg.Server.Notifications.Email.SMTP.Port)
	}
	if cfg.Server.Notifications.Email.SMTP.TLS == "tls" {
		t.Fatalf("SMTP TLS = %q, init-only environment overrode saved value", cfg.Server.Notifications.Email.SMTP.TLS)
	}
}

func TestLoadSeedsInitOnlyI2PAndSMTPEnvironmentOnce(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	logDir := filepath.Join(root, "logs")
	for _, name := range []string{"CONFIG_DIR", "DATA_DIR", "CACHE_DIR", "LOG_DIR", "BACKUP_DIR"} {
		t.Setenv(name, "")
	}
	t.Setenv("APPLICATION_NAME", "First Run Name")
	t.Setenv("APPLICATION_TAGLINE", "First run tagline")
	t.Setenv("I2P_ENABLED", "true")
	t.Setenv("SMTP_HOST", "first-relay.cassocial.invalid")
	t.Setenv("SMTP_PORT", "2465")
	t.Setenv("SMTP_PASSWORD", "first-run-secret")
	first, err := Load(configDir, dataDir, logDir)
	if err != nil {
		t.Fatalf("first Load: %v", err)
	}
	if first.Server.Branding.Title != "First Run Name" || first.Server.Branding.Tagline.Scalar != "First run tagline" || !first.Server.I2P.Enabled || first.Server.Notifications.Email.SMTP.Host != "first-relay.cassocial.invalid" || first.Server.Notifications.Email.SMTP.Port != 2465 || first.Server.Notifications.Email.SMTP.Password != "first-run-secret" {
		t.Fatalf("first-run environment was not seeded: branding=%+v i2p=%v smtp=%+v", first.Server.Branding, first.Server.I2P.Enabled, first.Server.Notifications.Email.SMTP)
	}
	serverYAML, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatalf("read first-run server.yml: %v", err)
	}
	if strings.Contains(string(serverYAML), "first-run-secret") {
		t.Fatal("first-run SMTP password was written to server.yml")
	}
	secretsYAML, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatalf("read first-run secrets.yml: %v", err)
	}
	if !strings.Contains(string(secretsYAML), "first-run-secret") {
		t.Fatal("first-run SMTP password was not persisted in secrets.yml")
	}
	t.Setenv("APPLICATION_NAME", "Later Name")
	t.Setenv("APPLICATION_TAGLINE", "Later tagline")
	t.Setenv("I2P_ENABLED", "false")
	t.Setenv("SMTP_HOST", "later-relay.cassocial.invalid")
	t.Setenv("SMTP_PORT", "2525")
	t.Setenv("SMTP_PASSWORD", "later-secret")
	second, err := Load(configDir, dataDir, logDir)
	if err != nil {
		t.Fatalf("second Load: %v", err)
	}
	if second.Server.Branding.Title != "First Run Name" || second.Server.Branding.Tagline.Scalar != "First run tagline" || !second.Server.I2P.Enabled || second.Server.Notifications.Email.SMTP.Host != "first-relay.cassocial.invalid" || second.Server.Notifications.Email.SMTP.Port != 2465 || second.Server.Notifications.Email.SMTP.Password != "first-run-secret" {
		t.Fatalf("init-only environment changed after first run: branding=%+v i2p=%v smtp=%+v", second.Server.Branding, second.Server.I2P.Enabled, second.Server.Notifications.Email.SMTP)
	}
}

func TestMarshalCommentedDoesNotExposeRateLimitEnableToggle(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults: %v", err)
	}
	data, err := cfg.MarshalCommented()
	if err != nil {
		t.Fatalf("MarshalCommented: %v", err)
	}
	if strings.Contains(string(data), "rate_limit:\n    enabled:") {
		t.Fatal("generated server.yml exposed a rate-limit enable toggle")
	}
	for _, required := range []string{"strict:", "auth_failures:", "webui:", "position: top-right", "duration: 3", "warning_duration: 5", "events:", "backup_failed: true", "login_alert: true"} {
		if !strings.Contains(string(data), required) {
			t.Errorf("generated server.yml omitted %q", required)
		}
	}
}

func TestDefaultBackupAndRestoreConfig(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults: %v", err)
	}
	if cfg.Server.Backup.Retention.MaxBackups != 1 || cfg.Server.Backup.Retention.MaxTotalSize != "10%" {
		t.Fatalf("backup retention defaults = %+v", cfg.Server.Backup.Retention)
	}
	if cfg.Server.Restore != (RestoreConfig{MaxArchiveSize: "1G", MaxExpandedSize: "4G", MaxFiles: 10000, MaxFileSize: "512M", MaxRatio: 100}) {
		t.Fatalf("restore defaults = %+v", cfg.Server.Restore)
	}
	if cfg.Server.Maintenance.SelfHealing.RetryInterval != "30s" || cfg.Server.Maintenance.SelfHealing.MaxAttempts != 0 || cfg.Server.Maintenance.Cleanup.DiskThreshold != 90 || cfg.Server.Maintenance.Cleanup.LogRetentionDays != 7 || !cfg.Server.Maintenance.Notify.OnEnter || !cfg.Server.Maintenance.Notify.OnExit {
		t.Fatalf("maintenance defaults = %+v", cfg.Server.Maintenance)
	}
	if !cfg.Server.Scheduler.Tasks["backup_daily"].Enabled || cfg.Server.Scheduler.Tasks["backup_hourly"].Enabled {
		t.Fatalf("backup scheduler defaults = daily:%+v hourly:%+v", cfg.Server.Scheduler.Tasks["backup_daily"], cfg.Server.Scheduler.Tasks["backup_hourly"])
	}
	if task := cfg.Server.Scheduler.Tasks["cve_update"]; !task.RetryOnFail || task.RetryDelay != "5m" {
		t.Fatalf("CVE scheduler retry defaults = %+v, want enabled with 5m initial delay", task)
	}
	for name, schedule := range map[string]string{
		"session_cleanup":   "@every 15m",
		"token_cleanup":     "@every 15m",
		"security_cleanup":  "30 3 * * *",
		"ip_block_cleanup":  "@every 1m",
		"healthcheck_self":  "@every 5m",
		"health_probe":      "@every 30s",
		"i2p_health":        "@every 10m",
		"cluster_heartbeat": "@every 30s",
	} {
		task, ok := cfg.Server.Scheduler.Tasks[name]
		if !ok || task.Schedule != schedule {
			t.Errorf("scheduler task %q = %+v, want schedule %q", name, task, schedule)
		}
	}
	if _, ok := cfg.Server.Scheduler.Tasks["health_check"]; ok {
		t.Error("obsolete scheduler task health_check is still configured")
	}
	if cfg.Server.Scheduler.Timezone != "America/New_York" || cfg.Server.Scheduler.CatchUpWindow != "1h" || cfg.Server.Scheduler.Tasks["session_cleanup"].Timeout != "1h" {
		t.Fatalf("scheduler defaults = %+v", cfg.Server.Scheduler)
	}
	cfg.Server.Scheduler.Tasks["session_cleanup"] = SchedulerTaskConfig{
		Enabled: true, Schedule: "@every 10m", RetryOnFail: false, RetryDelay: "", Timeout: "1h",
	}
	serverYAML, err := cfg.MarshalCommented()
	if err != nil {
		t.Fatalf("MarshalCommented: %v", err)
	}
	maintenanceYAML, err := cfg.MarshalMaintenanceCommented()
	if err != nil {
		t.Fatalf("MarshalMaintenanceCommented: %v", err)
	}
	var serverDocument map[string]any
	if err := yaml.Unmarshal(serverYAML, &serverDocument); err != nil {
		t.Fatalf("parse generated server config: %v", err)
	}
	server, ok := serverDocument["server"].(map[string]any)
	if !ok {
		t.Fatal("server.yml has no server mapping")
	}
	for _, key := range []string{"maintenance", "scheduler", "backup", "restore", "update"} {
		if _, exists := server[key]; !exists {
			t.Errorf("server.yml omitted %s settings", key)
		}
	}
	text := string(maintenanceYAML)
	for _, required := range []string{"timezone: America/New_York", "catch_up_window: 1h", "retry_interval: 30s", "disk_threshold: 90", "log_retention_days: 7", "on_enter: true", "on_exit: true"} {
		if !strings.Contains(text, required) {
			t.Errorf("maintenance area omitted default %q", required)
		}
	}
	var document map[string]any
	if err := yaml.Unmarshal(maintenanceYAML, &document); err != nil {
		t.Fatalf("parse generated config: %v", err)
	}
	server, ok = document["server"].(map[string]any)
	if !ok {
		t.Fatal("generated config has no server mapping")
	}
	scheduler, ok := server["scheduler"].(map[string]any)
	if !ok {
		t.Fatal("generated scheduler is not under server.scheduler")
	}
	if _, exists := scheduler["enabled"]; exists {
		t.Fatal("generated scheduler has an enable/disable switch")
	}
	tasks, ok := scheduler["tasks"].(map[string]any)
	if !ok {
		t.Fatal("generated scheduler has no tasks mapping")
	}
	if len(tasks) != 1 {
		t.Fatalf("generated scheduler serialized %d tasks, want only the customized task", len(tasks))
	}
	for name, raw := range tasks {
		if name != "session_cleanup" {
			t.Errorf("generated scheduler wrote unmodified default task %q", name)
		}
		task, ok := raw.(map[string]any)
		if !ok || len(task) != 5 {
			t.Errorf("generated scheduler task %q does not have exactly five canonical keys: %#v", name, raw)
			continue
		}
		for _, key := range []string{"enabled", "schedule", "retry_on_fail", "retry_delay", "timeout"} {
			if _, exists := task[key]; !exists {
				t.Errorf("generated scheduler task %q omitted %q", name, key)
			}
		}
	}
	for _, required := range []string{"max_backups: 1", "max_total_size: 10%", "max_archive_size: 1G", "max_expanded_size: 4G", "max_files: 10000", "max_file_size: 512M", "max_ratio: 100"} {
		if !strings.Contains(text, required) {
			t.Errorf("generated maintenance.yml omitted %q", required)
		}
	}
	if strings.Contains(text, "retention: 4") {
		t.Fatal("generated scheduler task contains the obsolete backup retention field")
	}
}

func TestValidateMaintenanceInvalidSettingsFallBackToDocumentedDefaults(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatal(err)
	}
	cfg.Server.Maintenance.SelfHealing.RetryInterval = "not-a-duration"
	cfg.Server.Maintenance.SelfHealing.MaxAttempts = -1
	cfg.Server.Maintenance.Cleanup.DiskThreshold = 101
	cfg.Server.Maintenance.Cleanup.LogRetentionDays = 0
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if got := cfg.Server.Maintenance; got.SelfHealing.RetryInterval != "30s" || got.SelfHealing.MaxAttempts != 0 || got.Cleanup.DiskThreshold != 90 || got.Cleanup.LogRetentionDays != 7 {
		t.Fatalf("invalid maintenance settings did not fall back: %+v", got)
	}
}

func TestTrackingConfigValidation(t *testing.T) {
	for _, test := range []struct {
		name  string
		value TrackingConfig
		valid bool
	}{
		{name: "disabled", valid: true},
		{name: "google", value: TrackingConfig{Type: "google", ID: "G-ABC123"}, valid: true},
		{name: "self hosted matomo", value: TrackingConfig{Type: "matomo", ID: "1", URL: "https://analytics.example.test"}, valid: true},
		{name: "plausible domain", value: TrackingConfig{Type: "plausible", ID: "example.test"}, valid: true},
		{name: "invalid provider", value: TrackingConfig{Type: "unknown"}},
		{name: "missing provider id", value: TrackingConfig{Type: "cloudflare"}},
		{name: "invalid provider URL", value: TrackingConfig{Type: "matomo", ID: "1", URL: "file:///tmp/analytics"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := test.value.Validate()
			if (err == nil) != test.valid {
				t.Fatalf("Validate() error = %v, valid = %t", err, test.valid)
			}
		})
	}
}

func TestExternalAuthProviderDropInMergeAndDefaults(t *testing.T) {
	var cfg Config
	first := "server:\n  auth:\n    oidc:\n      enabled: true\n      providers:\n        - name: corp\n          issuer: https://id.example\n          client_id: web\n    ldap:\n      providers:\n        - name: directory\n          server: ldaps://ldap.example:636\n    saml:\n      providers:\n        - name: saml\n"
	if err := yaml.Unmarshal([]byte(first), &cfg); err != nil {
		t.Fatal(err)
	}
	second := "server:\n  auth:\n    oidc:\n      providers:\n        - name: corp\n          client_secret: secret\n        - name: second\n          issuer: https://second.example\n    ldap:\n      providers:\n        - name: directory\n          bind_password: password\n"
	if err := yaml.Unmarshal([]byte(second), &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Server.Auth.OIDC.Providers) != 2 || cfg.Server.Auth.OIDC.Providers[0].Issuer != "https://id.example" || cfg.Server.Auth.OIDC.Providers[0].ClientSecret != "secret" {
		t.Fatalf("OIDC providers were not merged by name: %#v", cfg.Server.Auth.OIDC.Providers)
	}
	if provider := cfg.Server.Auth.OIDC.Providers[1]; !provider.Enabled || provider.AutoRegister || !provider.PKCE || !provider.UseState || !provider.UseNonce || provider.DiscoveryCacheTTL != "1h" {
		t.Fatalf("OIDC defaults were not applied: %#v", provider)
	}
	if len(cfg.Server.Auth.LDAP.Providers) != 1 || cfg.Server.Auth.LDAP.Providers[0].Server != "ldaps://ldap.example:636" || cfg.Server.Auth.LDAP.Providers[0].BindPassword != "password" {
		t.Fatalf("LDAP providers were not merged by name: %#v", cfg.Server.Auth.LDAP.Providers)
	}
	ldap := cfg.Server.Auth.LDAP.Providers[0]
	if !ldap.Enabled || ldap.AutoRegister || ldap.TLSMode != "starttls" || !ldap.TLSVerify || ldap.ConnectTimeout != "5s" || ldap.Pool.MaxConns != 10 || ldap.PageSize != 500 {
		t.Fatalf("LDAP defaults were not applied: %#v", ldap)
	}
	saml := cfg.Server.Auth.SAML.Providers[0]
	if !saml.Enabled || saml.AutoRegister || !saml.SignRequests || !saml.AutoGenerateCert || saml.CertExpiryDays != 3650 || !saml.SLOEnabled {
		t.Fatalf("SAML defaults were not applied: %#v", saml)
	}
}

func TestSaveAccountsAreaPersistsExternalAuthSecrets(t *testing.T) {
	configDir := t.TempDir()
	cfg := &Config{ConfigDir: configDir}
	cfg.Server.Security.EncryptionKey = []byte("0123456789abcdef0123456789abcdef")
	cfg.Server.Auth.OIDC.Providers = OIDCProviders{{Name: "oidc", ClientSecret: "oidc-secret"}}
	cfg.Server.Auth.LDAP.Providers = LDAPProviders{{Name: "ldap", BindPassword: "ldap-password"}}
	cfg.Server.Auth.SAML.Providers = SAMLProviders{{Name: "saml", SPPrivateKeyPEM: "private-key", SPPrivateKeyPEMNext: "next-private-key", SPCertificatePEMNext: "next-certificate", SPPromoteAt: "2040-01-01T00:00:00Z"}}
	if err := cfg.SaveAccountsArea(); err != nil {
		t.Fatal(err)
	}
	accounts, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"oidc-secret", "ldap-password", "private-key", "next-private-key"} {
		if strings.Contains(string(accounts), secret) {
			t.Errorf("server.yml contains secret %q", secret)
		}
	}
	if !strings.Contains(string(accounts), "sp_certificate_pem_next") || !strings.Contains(string(accounts), "sp_promote_at") || !strings.Contains(string(accounts), "next-certificate") {
		t.Fatal("shared SAML rotation certificate state was not persisted in server.yml")
	}
	data, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "oidc-secret") || !strings.Contains(string(data), "ldap-password") || !strings.Contains(string(data), "sp_private_key_pem_next") || !strings.Contains(string(data), "enc:v1:") || strings.Contains(string(data), "private-key") {
		t.Fatalf("unexpected external-auth secret persistence: %s", data)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(configDir, "secrets.yml"))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Errorf("secrets.yml permissions = %04o, want 0600", info.Mode().Perm())
		}
	}
	values, _, err := readSecretsValues(configDir)
	if err != nil {
		t.Fatal(err)
	}
	encrypted, ok := namedSecretValue(nestedMap(nestedMap(values, "server"), "auth"), "saml", "saml", "sp_private_key_pem")
	if !ok {
		t.Fatal("SAML private key is missing")
	}
	decrypted, err := decryptSAMLPrivateKey(cfg.Server.Security.EncryptionKey, "saml", encrypted)
	if err != nil || decrypted != "private-key" {
		t.Fatalf("SAML secret decryption = %q, %v", decrypted, err)
	}
	encryptedNext, ok := namedSecretValue(nestedMap(nestedMap(values, "server"), "auth"), "saml", "saml", "sp_private_key_pem_next")
	if !ok {
		t.Fatal("staged SAML private key is missing")
	}
	decryptedNext, err := decryptSAMLPrivateKeyField(cfg.Server.Security.EncryptionKey, "saml", "sp_private_key_pem_next", encryptedNext)
	if err != nil || decryptedNext != "next-private-key" {
		t.Fatalf("staged SAML secret decryption = %q, %v", decryptedNext, err)
	}
	publicProvider := publicSAMLProviders(cfg.Server.Auth.SAML.Providers)[0]
	if publicProvider.SPPrivateKeyPEM != "" || publicProvider.SPPrivateKeyPEMNext != "" {
		t.Fatal("public SAML provider contains a private key")
	}
	loaded := *cfg
	loaded.Server.Auth.SAML.Providers = append(SAMLProviders(nil), cfg.Server.Auth.SAML.Providers...)
	loaded.Server.Auth.SAML.Providers[0].SPPrivateKeyPEM = ""
	loaded.Server.Auth.SAML.Providers[0].SPPrivateKeyPEMNext = ""
	if _, err := loadAuthProviderSecrets(&loaded, cfg.Server.Security.EncryptionKey); err != nil {
		t.Fatalf("load SAML private keys from secrets.yml: %v", err)
	}
	if loaded.Server.Auth.SAML.Providers[0].SPPrivateKeyPEM != "private-key" || loaded.Server.Auth.SAML.Providers[0].SPPrivateKeyPEMNext != "next-private-key" {
		t.Fatal("SAML current or staged private key was not restored from secrets.yml")
	}

	if err := StageEncryptionKey(configDir, cfg.Server.Security.EncryptionKey, []byte("abcdef0123456789abcdef0123456789"), 2); err != nil {
		t.Fatalf("stage encryption-key rotation: %v", err)
	}
	stagedData, err := os.ReadFile(filepath.Join(configDir, "secrets.yml.new"))
	if err != nil {
		t.Fatal(err)
	}
	var stagedValues map[string]interface{}
	if err := yaml.Unmarshal(stagedData, &stagedValues); err != nil {
		t.Fatal(err)
	}
	stagedAuth := nestedMap(nestedMap(stagedValues, "server"), "auth")
	stagedNext, ok := namedSecretValue(stagedAuth, "saml", "saml", "sp_private_key_pem_next")
	if !ok {
		t.Fatal("staged encryption-key rotation omitted SAML next key")
	}
	rotatedNext, err := decryptSAMLPrivateKeyField([]byte("abcdef0123456789abcdef0123456789"), "saml", "sp_private_key_pem_next", stagedNext)
	if err != nil || rotatedNext != "next-private-key" {
		t.Fatalf("SAML next key after encryption-key rotation = %q, %v", rotatedNext, err)
	}
}

func TestMFAConfigDefaultsAndRejectsInvalidMethods(t *testing.T) {
	policy := MFAConfig{}
	if err := policy.Normalize(); err != nil {
		t.Fatalf("default MFA policy rejected: %v", err)
	}
	if got := strings.Join(policy.Methods, ","); got != "totp,passkey" {
		t.Fatalf("default MFA methods = %q; want totp,passkey", got)
	}
	for _, methods := range [][]string{{}, {"sms"}, {"totp", "totp"}} {
		policy = MFAConfig{Methods: methods}
		if err := policy.Normalize(); err == nil {
			t.Errorf("invalid MFA methods %v were accepted", methods)
		}
	}
}

func TestValidateRejectsRequiredRegularUserMFAWhenEnrollmentIsDisabled(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults: %v", err)
	}
	cfg.Server.Auth.Require2FA = true
	cfg.Server.Auth.Allow2FA = false
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "user.auth.allow_2fa") {
		t.Fatalf("Validate() error = %v; want conflicting Regular User MFA policy error", err)
	}
}

func TestMFAConfigAppearsInCommentedServerYAML(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatal(err)
	}
	data, err := cfg.MarshalCommented()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"mfa:", "enabled: false", "methods:", "- totp", "- passkey"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("commented server YAML missing %q", want)
		}
	}
	if !cfg.Server.Auth.Allow2FA || cfg.Server.Auth.Require2FA || !strings.Contains(string(data), "allow_2fa: true") || !strings.Contains(string(data), "require_2fa: false") {
		t.Fatalf("default Regular User MFA policy = required %v, allowed %v; serialized config=%s", cfg.Server.Auth.Require2FA, cfg.Server.Auth.Allow2FA, data)
	}
}

func TestPasswordPolicyDefaultsAndComplianceMinimums(t *testing.T) {
	var defaults PasswordPolicyConfig
	if err := defaults.Normalize(ComplianceConfig{}); err != nil {
		t.Fatalf("normalize default policy: %v", err)
	}
	if defaults.MinLength != 8 || defaults.RequireUpper || defaults.RequireLower || defaults.RequireNumber || defaults.RequireSpecial || defaults.MaxAgeDays != 0 || defaults.HistoryCount != 0 {
		t.Fatalf("default policy = %+v", defaults)
	}

	stricter := PasswordPolicyConfig{MinLength: 16, RequireLower: true, MaxAgeDays: 30, HistoryCount: 20}
	if err := stricter.Normalize(ComplianceConfig{SOC2: true}); err != nil {
		t.Fatalf("normalize compliant policy: %v", err)
	}
	if stricter.MinLength != 16 || !stricter.RequireUpper || !stricter.RequireLower || !stricter.RequireNumber || !stricter.RequireSpecial || stricter.MaxAgeDays != 30 || stricter.HistoryCount != 20 {
		t.Fatalf("compliance did not preserve stricter policy and enforce minimums: %+v", stricter)
	}

	minimums := PasswordPolicyConfig{MinLength: 8}
	if err := minimums.Normalize(ComplianceConfig{HIPAA: true}); err != nil {
		t.Fatalf("normalize HIPAA policy: %v", err)
	}
	if minimums.MinLength != 12 || !minimums.RequireUpper || !minimums.RequireNumber || !minimums.RequireSpecial || minimums.MaxAgeDays != 90 || minimums.HistoryCount != 12 {
		t.Fatalf("HIPAA policy = %+v", minimums)
	}
}

func TestPasswordResetTTLDefaultsAndInvalidValueFallback(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("set configuration defaults: %v", err)
	}
	if cfg.Server.Auth.PasswordResetTTL != "1h" {
		t.Fatalf("default password reset TTL = %q, want 1h", cfg.Server.Auth.PasswordResetTTL)
	}
	cfg.Server.Auth.PasswordResetTTL = "invalid"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate configuration: %v", err)
	}
	if cfg.Server.Auth.PasswordResetTTL != "1h" {
		t.Fatalf("invalid password reset TTL fallback = %q, want 1h", cfg.Server.Auth.PasswordResetTTL)
	}
}

func TestPartialSessionTTLDefaultsRangeAndFallback(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("set configuration defaults: %v", err)
	}
	if cfg.Server.Auth.PartialSessionTTL != "5m" {
		t.Fatalf("default partial-session TTL = %q, want 5m", cfg.Server.Auth.PartialSessionTTL)
	}
	cfg.Server.Auth.PartialSessionTTL = "15m"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate upper-bound partial-session TTL: %v", err)
	}
	if cfg.Server.Auth.PartialSessionTTL != "15m" {
		t.Fatalf("valid partial-session TTL = %q, want 15m", cfg.Server.Auth.PartialSessionTTL)
	}
	cfg.Server.Auth.PartialSessionTTL = "16m"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate invalid partial-session TTL fallback: %v", err)
	}
	if cfg.Server.Auth.PartialSessionTTL != "5m" {
		t.Fatalf("invalid partial-session TTL fallback = %q, want 5m", cfg.Server.Auth.PartialSessionTTL)
	}
}

func TestPasswordPolicyRejectsNegativeLifecycleValues(t *testing.T) {
	for _, policy := range []PasswordPolicyConfig{
		{MinLength: -1},
		{MinLength: 8, MaxAgeDays: -1},
		{MinLength: 8, HistoryCount: -1},
	} {
		if err := policy.Normalize(ComplianceConfig{}); err == nil {
			t.Errorf("Normalize(%+v) unexpectedly succeeded", policy)
		}
	}
}

func TestLimitConfigDefaultsAndCPUScaledRequestLimit(t *testing.T) {
	var limits LimitConfig
	limits.setDefaults()
	if limits.MaxBodySize != "10MB" || limits.ReadTimeout != "30s" || limits.WriteTimeout != "30s" || limits.IdleTimeout != "120s" {
		t.Fatalf("limit defaults = %+v", limits)
	}
	if got := cpuScaledActiveRequestLimit(1); got != 64 {
		t.Fatalf("low CPU default = %d, want 64", got)
	}
	if got := cpuScaledActiveRequestLimit(2); got != 128 {
		t.Fatalf("CPU-scaled default = %d, want 128", got)
	}
	if got := cpuScaledActiveRequestLimit(128); got != 4096 {
		t.Fatalf("high CPU default = %d, want 4096", got)
	}
	if got := limits.ActiveRequestsLimit(); got != cpuScaledActiveRequestLimit(runtime.NumCPU()) {
		t.Fatalf("active request default = %d", got)
	}
}

func TestLimitConfigParsesAndNormalizes(t *testing.T) {
	for _, test := range []struct {
		value string
		want  int64
	}{
		{"10MB", 10 << 20},
		{"1GiB", 1 << 30},
		{"512KB", 512 << 10},
		{"4096B", 4096},
	} {
		got, err := parseLimitSize(test.value)
		if err != nil || got != test.want {
			t.Errorf("parseLimitSize(%q) = %d, %v; want %d", test.value, got, err, test.want)
		}
	}

	active := 65536
	limits := LimitConfig{
		MaxBodySize: "invalid", MaxActiveRequests: &active,
		ReadTimeout: "-1s", WriteTimeout: "bad", IdleTimeout: "0s",
	}
	limits.normalize()
	if limits.MaxBodySize != "10MB" || limits.MaxActiveRequests == nil || *limits.MaxActiveRequests != 65536 {
		t.Fatalf("invalid-value normalization = %+v", limits)
	}
	if limits.ReadTimeout != "30s" || limits.WriteTimeout != "30s" || limits.IdleTimeout != "120s" {
		t.Fatalf("timeout normalization = %+v", limits)
	}
	if got := limits.BodySizeBytes(); got != 10<<20 {
		t.Fatalf("body size bytes = %d, want %d", got, 10<<20)
	}

	active = 0
	limits.MaxActiveRequests = &active
	limits.normalize()
	if limits.MaxActiveRequests != nil || limits.ActiveRequestsLimit() != cpuScaledActiveRequestLimit(runtime.NumCPU()) {
		t.Fatalf("invalid active-request limit did not select CPU-scaled default: %+v", limits)
	}
}

func TestLimitConfigMalformedOptionalOverrideDoesNotRejectConfiguration(t *testing.T) {
	var cfg Config
	if err := yaml.Unmarshal([]byte("limit:\n  max_active_requests: many\n"), &cfg); err != nil {
		t.Fatalf("decode malformed optional override: %v", err)
	}
	if cfg.Limit.MaxActiveRequests != nil {
		t.Fatalf("malformed optional override = %v, want omitted CPU-scaled default", *cfg.Limit.MaxActiveRequests)
	}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("set configuration defaults: %v", err)
	}
	if got := cfg.Limit.ActiveRequestsLimit(); got != cpuScaledActiveRequestLimit(runtime.NumCPU()) {
		t.Fatalf("malformed override default = %d", got)
	}
}

func TestLimitConfigOmitsUnspecifiedConcurrencyFromYAML(t *testing.T) {
	var cfg Config
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("set configuration defaults: %v", err)
	}
	data, err := yaml.Marshal(&cfg)
	if err != nil {
		t.Fatalf("marshal configuration: %v", err)
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		t.Fatalf("decode marshaled configuration: %v", err)
	}
	limit, ok := root["limit"].(map[string]any)
	if !ok {
		t.Fatalf("limit configuration has type %T", root["limit"])
	}
	if _, ok := limit["max_active_requests"]; ok {
		t.Fatalf("unspecified max_active_requests was serialized: %s", data)
	}
}
