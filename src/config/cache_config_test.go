package config

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCacheConfigDefaultsAndURLInference(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults: %v", err)
	}
	if cfg.Server.Cache.Type != "memory" || cfg.Server.Cache.Port != 6379 || cfg.Server.Cache.PoolSize != 10 || cfg.Server.Cache.MinIdle != 2 {
		t.Fatalf("cache defaults = %+v", cfg.Server.Cache)
	}
	cfg.Server.Cache.URL = "valkeys://cache.example.invalid:6380/2"
	if err := cfg.Server.Cache.Validate(); err != nil {
		t.Fatalf("Validate URL config: %v", err)
	}
	if cfg.Server.Cache.Type != "valkey" || !cfg.Server.Cache.TLS {
		t.Fatalf("URL-derived cache type/TLS = %q/%t", cfg.Server.Cache.Type, cfg.Server.Cache.TLS)
	}
	unixCache := CacheConfig{URL: "unix://:cache-secret@/run/valkey/valkey.sock?db=2", Port: 6379, PoolSize: 10, MinIdle: 2, Timeout: "5s", TTL: "1h"}
	if err := unixCache.Validate(); err != nil {
		t.Fatalf("Validate Unix socket URL: %v", err)
	}
	if unixCache.Type != "valkey" || unixCache.DB != 2 || unixCache.TLS {
		t.Fatalf("Unix socket cache settings = %+v", unixCache)
	}
}

func TestCacheConfigTLSVerificationSettings(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults: %v", err)
	}
	cfg.Server.Cache.Type = "valkey"
	cfg.Server.Cache.Host = "cache.example.invalid"
	cfg.Server.Cache.TLSCA = "private-ca.pem"
	if err := cfg.Server.Cache.Validate(); err != nil {
		t.Fatalf("Validate CA-backed TLS: %v", err)
	}
	if !cfg.Server.Cache.TLS || cfg.Server.Cache.TLSSkipVerify {
		t.Fatalf("CA-backed TLS settings = tls:%t skip-verify:%t", cfg.Server.Cache.TLS, cfg.Server.Cache.TLSSkipVerify)
	}

	cfg.Server.Cache.URL = "redis://cache.example.invalid:6379/0"
	if err := cfg.Server.Cache.Validate(); err == nil {
		t.Fatal("Validate accepted a CA while the URL scheme disables TLS")
	}
}

func TestCacheConfigRejectsInvalidSettings(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*CacheConfig)
	}{
		{name: "unsupported type", edit: func(cache *CacheConfig) { cache.Type = "memcached" }},
		{name: "invalid port", edit: func(cache *CacheConfig) { cache.Port = 65536 }},
		{name: "invalid timeout", edit: func(cache *CacheConfig) { cache.Timeout = "soon" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := &Config{}
			if err := cfg.setDefaults(); err != nil {
				t.Fatalf("setDefaults: %v", err)
			}
			test.edit(&cfg.Server.Cache)
			if err := cfg.Server.Cache.Validate(); err == nil {
				t.Fatal("Validate accepted invalid cache configuration")
			}
		})
	}
}

func TestLoadSeedsCacheURLSecretOnlyOnFirstRun(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	cacheDir := filepath.Join(root, "cache")
	logDir := filepath.Join(root, "log")
	backupDir := filepath.Join(root, "backup")
	const savedURL = "valkey://:cache-secret@cache.example.invalid:6379/2"
	for _, name := range []string{"CONFIG_DIR", "DATA_DIR", "CACHE_DIR", "LOG_DIR", "BACKUP_DIR", "CACHE_TYPE", "CACHE_HOST", "CACHE_PORT", "CACHE_DB", "CACHE_USER", "CACHE_PASSWORD", "DATABASE_URL", "DB_TYPE", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_TOKEN", "SMTP_PASSWORD"} {
		t.Setenv(name, "")
	}
	t.Setenv("CACHE_URL", savedURL)

	first, err := LoadWithDirectories(configDir, dataDir, cacheDir, logDir, backupDir)
	if err != nil {
		t.Fatalf("first LoadWithDirectories: %v", err)
	}
	if first.Server.Cache.Type != "valkey" || first.Server.Cache.URL != "" || first.Server.Cache.ConnectionString() != savedURL {
		t.Fatalf("first-run cache config = %+v", first.Server.Cache)
	}
	serverYAML, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatalf("read server.yml: %v", err)
	}
	if strings.Contains(string(serverYAML), "cache-secret") || strings.Contains(string(serverYAML), savedURL) {
		t.Fatal("server.yml contains cache URL credentials")
	}
	secretYAML, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatalf("read secrets.yml: %v", err)
	}
	if !strings.Contains(string(secretYAML), savedURL) {
		t.Fatal("secrets.yml does not contain the first-run cache URL")
	}

	t.Setenv("CACHE_URL", "valkey://:later-secret@other.example.invalid:6379/0")
	second, err := LoadWithDirectories(configDir, dataDir, cacheDir, logDir, backupDir)
	if err != nil {
		t.Fatalf("second LoadWithDirectories: %v", err)
	}
	if second.Server.Cache.ConnectionString() != savedURL {
		t.Fatal("later CACHE_URL replaced the saved cache connection")
	}
}

func TestCacheURLEnvironmentWarnsOnceForIgnoredFields(t *testing.T) {
	for name, value := range map[string]string{
		"CACHE_URL":      "valkey://cache.example.invalid:6379/0",
		"CACHE_TYPE":     "redis",
		"CACHE_HOST":     "ignored.example.invalid",
		"CACHE_PORT":     "6380",
		"CACHE_DB":       "1",
		"CACHE_USER":     "ignored-user",
		"CACHE_PASSWORD": "ignored-secret",
	} {
		t.Setenv(name, value)
	}
	savedWriter := log.Writer()
	var output bytes.Buffer
	log.SetOutput(&output)
	t.Cleanup(func() { log.SetOutput(savedWriter) })
	warnIgnoredCacheEnvironment(CacheConfig{Type: "valkey", URL: "valkey://cache.example.invalid:6379/0"})
	message := output.String()
	if strings.Count(message, "WARN: ignoring") != 1 {
		t.Fatalf("expected one warning, got %q", message)
	}
	for _, name := range []string{"CACHE_TYPE", "CACHE_HOST", "CACHE_PORT", "CACHE_DB", "CACHE_USER", "CACHE_PASSWORD"} {
		if !strings.Contains(message, name) {
			t.Errorf("warning does not name %s: %q", name, message)
		}
	}
	if strings.Contains(message, "ignored-secret") || strings.Contains(message, "ignored.example.invalid") {
		t.Fatalf("warning exposed an environment value: %q", message)
	}
}
