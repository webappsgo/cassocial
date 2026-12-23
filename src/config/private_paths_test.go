package config

import (
	"path/filepath"
	"testing"
)

func TestPrivatePathsProtectsSetupTokenHash(t *testing.T) {
	cfg := &Config{ConfigDir: filepath.Join("root", "config")}
	want := filepath.Join(cfg.ConfigDir, "setup_token.txt")
	for _, target := range privatePaths(cfg) {
		if target.path == want && !target.directory {
			return
		}
	}
	t.Fatalf("private paths do not include setup token hash %q", want)
}
