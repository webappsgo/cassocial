package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDirectoryOverrideValidation(t *testing.T) {
	root := t.TempDir()
	absolute := filepath.Join(root, "custom", "data")
	got, err := directoryOverride(absolute, "")
	if err != nil {
		t.Fatalf("directoryOverride(%q): %v", absolute, err)
	}
	if got != absolute {
		t.Fatalf("directoryOverride(%q) = %q, want %q", absolute, got, absolute)
	}

	for _, input := range []string{"../outside", "data/../outside", "bad\x00path", "bad\npath"} {
		if _, err := directoryOverride(input, ""); err == nil {
			t.Errorf("directoryOverride(%q) accepted an unsafe path", input)
		}
	}

	got, err = directoryOverride("relative/cache", "")
	if err != nil {
		t.Fatalf("directoryOverride(relative): %v", err)
	}
	if !filepath.IsAbs(got) || !strings.HasSuffix(got, filepath.Join("relative", "cache")) {
		t.Fatalf("directoryOverride(relative) = %q, want absolute path ending in relative/cache", got)
	}
}

func TestDetermineCacheDirOverrides(t *testing.T) {
	t.Setenv("CACHE_DIR", "/env/cache")
	if got := determineCacheDir(""); got != "/env/cache" {
		t.Fatalf("determineCacheDir() = %q, want environment override", got)
	}
	if got := determineCacheDir("/flag/cache"); got != "/flag/cache" {
		t.Fatalf("determineCacheDir(flag) = %q, want flag override", got)
	}
}

func TestDetermineBackupDirOverrides(t *testing.T) {
	t.Setenv("BACKUP_DIR", "/env/backups")
	if got := determineBackupDir("", "/data"); got != "/env/backups" {
		t.Fatalf("determineBackupDir() = %q, want environment override", got)
	}
	if got := determineBackupDir("/flag/backups", "/data"); got != "/flag/backups" {
		t.Fatalf("determineBackupDir(flag) = %q, want flag override", got)
	}
}

func TestLoadWithDirectoriesCreatesOverrides(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	cacheDir := filepath.Join(root, "cache")
	logDir := filepath.Join(root, "logs")
	backupDir := filepath.Join(root, "backups")
	for _, key := range []string{"CONFIG_DIR", "DATA_DIR", "CACHE_DIR", "LOG_DIR", "BACKUP_DIR", "DOMAIN"} {
		t.Setenv(key, "")
	}

	cfg, err := LoadWithDirectories(configDir, dataDir, cacheDir, logDir, backupDir)
	if err != nil {
		t.Fatalf("LoadWithDirectories(): %v", err)
	}
	if cfg.ConfigDir != configDir || cfg.DataDir != dataDir || cfg.CacheDir != cacheDir || cfg.LogDir != logDir || cfg.BackupDir != backupDir {
		t.Fatalf("directory overrides were not applied: config=%q data=%q cache=%q log=%q backup=%q", cfg.ConfigDir, cfg.DataDir, cfg.CacheDir, cfg.LogDir, cfg.BackupDir)
	}
	for _, dir := range []string{configDir, dataDir, cacheDir, logDir, backupDir, filepath.Join(dataDir, "db")} {
		info, err := os.Stat(dir)
		if err != nil {
			t.Errorf("directory %q was not created: %v", dir, err)
			continue
		}
		if !info.IsDir() {
			t.Errorf("path %q is not a directory", dir)
		}
	}
}

func TestLoadWithDirectoriesRejectsTraversal(t *testing.T) {
	if _, err := LoadWithDirectories("", "../outside", "", "", ""); err == nil {
		t.Fatal("LoadWithDirectories accepted a data directory containing traversal")
	}
}

func TestNormalizeConfiguredBaseURL(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"", "/"},
		{"/", "/"},
		{"/myproject/", "/myproject"},
		{"/myproject//v1", "/myproject/v1"},
	}
	for _, test := range tests {
		got, err := normalizeConfiguredBaseURL(test.input)
		if err != nil || got != test.want {
			t.Errorf("normalizeConfiguredBaseURL(%q) = %q, %v; want %q", test.input, got, err, test.want)
		}
	}
	for _, input := range []string{"relative", "/../outside", "/app?query=1", "/bad\\path", "/bad\npath"} {
		if _, err := normalizeConfiguredBaseURL(input); err == nil {
			t.Errorf("normalizeConfiguredBaseURL(%q) accepted an invalid prefix", input)
		}
	}
}
