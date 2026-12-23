package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadReloadCandidateMergesSourcesAndPreservesDirectories(t *testing.T) {
	configDir := t.TempDir()
	writeReloadTestFile(t, filepath.Join(configDir, "server.yml"), "server:\n  branding:\n    title: Base\n  debug: false\n")
	dropDir := filepath.Join(configDir, "server.d")
	if err := os.Mkdir(dropDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeReloadTestFile(t, filepath.Join(dropDir, "10-branding.yaml"), "server:\n  branding:\n    tagline: From drop-in\n")
	writeReloadTestFile(t, filepath.Join(dropDir, "20-branding.yml"), "server:\n  branding:\n    title: Override\n")
	if err := os.WriteFile(filepath.Join(dropDir, "ignored.bak"), []byte("not: yaml: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	active := &Config{ConfigDir: configDir, DataDir: "/active/data", CacheDir: "/active/cache", LogDir: "/active/log", BackupDir: "/active/backup"}
	active.Server.Branding.Title = "Active"
	candidate, err := LoadReloadCandidate(active)
	if err != nil {
		t.Fatalf("LoadReloadCandidate() error = %v", err)
	}
	if candidate.Server.Branding.Title != "Override" || candidate.Server.Branding.Tagline.Scalar != "From drop-in" {
		t.Fatalf("merged branding = %#v", candidate.Server.Branding)
	}
	if candidate.ConfigDir != active.ConfigDir || candidate.DataDir != active.DataDir || candidate.CacheDir != active.CacheDir || candidate.LogDir != active.LogDir || candidate.BackupDir != active.BackupDir {
		t.Fatalf("candidate directory fields do not match active config")
	}
	if active.Server.Branding.Title != "Active" {
		t.Fatal("active config was modified")
	}
}

func TestReloadFileSetStampTracksConfigLayersAndAssets(t *testing.T) {
	configDir := t.TempDir()
	dataDir := t.TempDir()
	cfg := &Config{ConfigDir: configDir, DataDir: dataDir}
	for _, path := range []string{filepath.Join(configDir, "server.d"), filepath.Join(dataDir, "assets")} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeReloadTestFile(t, filepath.Join(configDir, "server.yml"), "server:\n  branding:\n    title: Main\n")
	writeReloadTestFile(t, filepath.Join(configDir, "secrets.yml"), "server: {}\n")
	writeReloadTestFile(t, filepath.Join(configDir, "server.d", "10-branding.yml"), "server:\n  branding:\n    tagline: Drop-in\n")
	writeReloadTestFile(t, filepath.Join(dataDir, "assets", "logo.svg"), "<svg/>")
	first, err := ReloadFileSetStamp(cfg)
	if err != nil {
		t.Fatalf("ReloadFileSetStamp() = error %v", err)
	}
	writeReloadTestFile(t, filepath.Join(configDir, "server.d", "10-branding.yml"), "server:\n  branding:\n    tagline: Updated drop-in\n")
	second, err := ReloadFileSetStamp(cfg)
	if err != nil {
		t.Fatalf("ReloadFileSetStamp() after config change = error %v", err)
	}
	if first == second {
		t.Fatal("ReloadFileSetStamp() did not change after a drop-in edit")
	}
	writeReloadTestFile(t, filepath.Join(dataDir, "assets", "logo.svg"), "<svg><title>Updated</title></svg>")
	third, err := ReloadFileSetStamp(cfg)
	if err != nil {
		t.Fatalf("ReloadFileSetStamp() after asset change = error %v", err)
	}
	if second == third {
		t.Fatal("ReloadFileSetStamp() did not change after an asset edit")
	}
}

func TestLoadReloadCandidateRejectsMalformedInputWithoutChangingSource(t *testing.T) {
	configDir := t.TempDir()
	base := "server:\n  branding:\n    title: Good\n"
	writeReloadTestFile(t, filepath.Join(configDir, "server.yml"), base)
	dropDir := filepath.Join(configDir, "server.d")
	if err := os.Mkdir(dropDir, 0o700); err != nil {
		t.Fatal(err)
	}
	bad := "server: [broken\n"
	badPath := filepath.Join(dropDir, "20-bad.yml")
	writeReloadTestFile(t, badPath, bad)
	active := &Config{ConfigDir: configDir}
	active.Server.Branding.Title = "Last good"
	if candidate, err := LoadReloadCandidate(active); err == nil || candidate != nil {
		t.Fatalf("LoadReloadCandidate() = (%v, %v), want nil candidate and error", candidate, err)
	} else if !strings.Contains(err.Error(), "20-bad.yml") {
		t.Fatalf("error %q does not identify malformed drop-in", err)
	}
	if active.Server.Branding.Title != "Last good" {
		t.Fatal("active config was modified after rejected reload")
	}
	got, err := os.ReadFile(badPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != bad {
		t.Fatal("loader modified malformed source file")
	}
}

func TestLoadReloadCandidateReadsSecretsWithoutGeneratingThem(t *testing.T) {
	configDir := t.TempDir()
	writeReloadTestFile(t, filepath.Join(configDir, "server.yml"), "server:\n  branding:\n    title: Good\n")
	secretPath := filepath.Join(configDir, "secrets.yml")
	token := "adm_" + strings.Repeat("a", 32)
	writeReloadTestFile(t, secretPath, "server:\n  token: "+token+"\n")
	active := &Config{ConfigDir: configDir}
	candidate, err := LoadReloadCandidate(active)
	if err != nil {
		t.Fatalf("LoadReloadCandidate() error = %v", err)
	}
	if candidate.Server.OperatorToken != token || candidate.Server.OperatorTokenInvalid {
		t.Fatal("candidate did not load valid operator token from secrets.yml")
	}
	data, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "token: "+token) {
		t.Fatal("loader changed secrets.yml")
	}
}

func TestLoadReloadCandidateAppliesCommandLineOverridesAfterEnvironment(t *testing.T) {
	configDir := t.TempDir()
	writeReloadTestFile(t, filepath.Join(configDir, "server.yml"), "server:\n  address: 127.0.0.1\n  port: 8080\n  debug: true\n")
	active := &Config{ConfigDir: configDir}
	debug := false
	address := "0.0.0.0"
	port := "9090"
	candidate, err := LoadReloadCandidate(active, Overrides{Address: &address, Port: &port, Debug: &debug})
	if err != nil {
		t.Fatalf("LoadReloadCandidate() error = %v", err)
	}
	if candidate.Server.Address != address || candidate.Server.Port != 9090 || candidate.Server.Debug {
		t.Fatalf("candidate config = address %q port %d debug %t; want CLI overrides", candidate.Server.Address, candidate.Server.Port, candidate.Server.Debug)
	}
}

func TestLoadReloadCandidateFallsBackInvalidPrivacyLeafByLayer(t *testing.T) {
	configDir := t.TempDir()
	writeReloadTestFile(t, filepath.Join(configDir, "server.yml"), "server:\n  privacy:\n    consent:\n      message: Base message\n      policy:\n        version: base-v2\n")
	dropDir := filepath.Join(configDir, "server.d")
	if err := os.Mkdir(dropDir, 0700); err != nil {
		t.Fatal(err)
	}
	writeReloadTestFile(t, filepath.Join(dropDir, "privacy.yml"), "server:\n  privacy:\n    consent:\n      message: Drop-in message\n      policy:\n        version: 'bad version'\n    cookies:\n      analytics_enabled: invalid\n")
	candidate, err := LoadReloadCandidate(&Config{ConfigDir: configDir})
	if err != nil {
		t.Fatalf("LoadReloadCandidate: %v", err)
	}
	if candidate.Server.Privacy.Consent.Message != "Drop-in message" {
		t.Fatalf("valid drop-in privacy value = %q", candidate.Server.Privacy.Consent.Message)
	}
	if candidate.Server.Privacy.Consent.Policy.Version != "base-v2" {
		t.Fatalf("invalid drop-in privacy value = %q, want base-v2", candidate.Server.Privacy.Consent.Policy.Version)
	}
	if !candidate.Server.Privacy.Cookies.AnalyticsEnabled {
		t.Fatal("wrong-type drop-in cookie offer did not fall back to the lower layer")
	}
}

func TestLoadReloadCandidateRejectsWrongPrivacyContainerType(t *testing.T) {
	configDir := t.TempDir()
	writeReloadTestFile(t, filepath.Join(configDir, "server.yml"), "server:\n  privacy:\n    consent: []\n")
	if candidate, err := LoadReloadCandidate(&Config{ConfigDir: configDir}); err == nil || candidate != nil {
		t.Fatalf("LoadReloadCandidate = (%v, %v), want rejected candidate", candidate, err)
	}
}

func writeReloadTestFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}
