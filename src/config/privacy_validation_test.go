package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidatePrivacySettingsUsesConfiguredDefaults(t *testing.T) {
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults: %v", err)
	}
	privacy := cfg.Server.Privacy
	if err := ValidatePrivacySettings(privacy); err != nil {
		t.Fatalf("valid default privacy settings rejected: %v", err)
	}

	privacy.Consent.Policy.URL = "javascript:alert(1)"
	if err := ValidatePrivacySettings(privacy); err == nil {
		t.Fatal("unsafe consent policy URL was accepted")
	}
}

func TestLoadFromFileFallsBackInvalidPrivacyLeaf(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	data := []byte("server:\n  privacy:\n    data:\n      sold: true\n    consent:\n      policy:\n        version: 'bad version'\n")
	if err := os.WriteFile(configPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{ConfigDir: configDir}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults: %v", err)
	}
	defaultVersion := cfg.Server.Privacy.Consent.Policy.Version
	if err := loadFromFile(configPath, cfg); err != nil {
		t.Fatalf("loadFromFile: %v", err)
	}
	if !cfg.Server.Privacy.Data.Sold {
		t.Fatal("valid privacy value did not load")
	}
	if cfg.Server.Privacy.Consent.Policy.Version != defaultVersion {
		t.Fatalf("invalid policy version = %q, want lower-layer %q", cfg.Server.Privacy.Consent.Policy.Version, defaultVersion)
	}
}

func TestDropInFallsBackInvalidPrivacyLeafToBase(t *testing.T) {
	configDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(configDir, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	dropIn := filepath.Join(configDir, "server.d", "privacy.yml")
	if err := os.WriteFile(dropIn, []byte("server:\n  privacy:\n    consent:\n      message: 'This valid lower-layer text remains.'\n      policy:\n        version: 'bad version'\n    cookies:\n      analytics_enabled: invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{ConfigDir: configDir}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults: %v", err)
	}
	cfg.Server.Privacy.Consent.Policy.Version = "base-v2"
	loadDropInConfigs(configDir, cfg)
	if cfg.Server.Privacy.Consent.Message != "This valid lower-layer text remains." {
		t.Fatalf("valid drop-in message = %q", cfg.Server.Privacy.Consent.Message)
	}
	if cfg.Server.Privacy.Consent.Policy.Version != "base-v2" {
		t.Fatalf("invalid drop-in policy version = %q, want base-v2", cfg.Server.Privacy.Consent.Policy.Version)
	}
	if !cfg.Server.Privacy.Cookies.PreferencesEnabled {
		t.Fatal("valid lower-layer cookie offer setting was not preserved")
	}
}

func TestLoadFromFileFallsBackWrongPrivacyScalarType(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	data := []byte("server:\n  privacy:\n    cookies:\n      analytics_enabled: enabled\n")
	if err := os.WriteFile(configPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults: %v", err)
	}
	if err := loadFromFile(configPath, cfg); err != nil {
		t.Fatalf("loadFromFile: %v", err)
	}
	if !cfg.Server.Privacy.Cookies.AnalyticsEnabled {
		t.Fatal("invalid boolean did not fall back to the lower-layer default")
	}
}

func TestLoadFromFileIgnoresUnsupportedPrivacyCookieKey(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	data := []byte("server:\n  privacy:\n    cookies:\n      essential:\n        enabled: false\n      analytics_enabled: true\n")
	if err := os.WriteFile(configPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults: %v", err)
	}
	if err := loadFromFile(configPath, cfg); err != nil {
		t.Fatalf("loadFromFile: %v", err)
	}
	if !cfg.Server.Privacy.Cookies.AnalyticsEnabled {
		t.Fatal("supported privacy setting did not load")
	}
}

func TestLoadFromFileFallsBackOnlyInvalidPrivacySharingField(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	data := []byte("server:\n  privacy:\n    data:\n      sharing:\n        - condition: custom\n          when: valid\n          data: custom data\n        - condition: email\n          when: " + strings.Repeat("x", 501) + "\n          data: email data\n")
	if err := os.WriteFile(configPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults: %v", err)
	}
	lowerSecondWhen := cfg.Server.Privacy.Data.Sharing[1].When
	if err := loadFromFile(configPath, cfg); err != nil {
		t.Fatalf("loadFromFile: %v", err)
	}
	sharing := cfg.Server.Privacy.Data.Sharing
	if len(sharing) != 2 || sharing[0] != (PrivacySharingConfig{Condition: "custom", When: "valid", Data: "custom data"}) {
		t.Fatalf("sharing values after fallback = %#v", sharing)
	}
	if sharing[1].When != lowerSecondWhen || sharing[1].Condition != "email" || sharing[1].Data != "email data" {
		t.Fatalf("invalid sharing field did not fall back independently: %#v", sharing[1])
	}
}

func TestLoadFromFileRejectsWrongPrivacyContainerType(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  privacy:\n    consent: []\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{}
	if err := cfg.setDefaults(); err != nil {
		t.Fatalf("setDefaults: %v", err)
	}
	if err := loadFromFile(configPath, cfg); err == nil {
		t.Fatal("wrong privacy container type was accepted")
	}
}
