//go:build !windows

package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEnforcePrivatePathsRepairsModesWithoutFollowingNestedLinks(t *testing.T) {
	root := t.TempDir()
	cfg := &Config{
		ConfigDir: filepath.Join(root, "config"),
		DataDir:   filepath.Join(root, "data"),
	}
	dropInDir := filepath.Join(cfg.ConfigDir, "server.d", "nested")
	assetDir := filepath.Join(cfg.DataDir, "assets")
	for _, dir := range []string{dropInDir, assetDir, filepath.Join(root, "outside")} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	for path, contents := range map[string]string{
		filepath.Join(cfg.ConfigDir, "server.yml"):                   "server: {}\n",
		filepath.Join(cfg.ConfigDir, "secrets.yml"):                  "secrets: {}\n",
		filepath.Join(cfg.ConfigDir, "server.d", "nested", "10.yml"): "server: {}\n",
		filepath.Join(assetDir, "public.txt"):                        "public asset\n",
		filepath.Join(root, "outside", "external.txt"):               "external asset\n",
	} {
		if err := os.WriteFile(path, []byte(contents), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(root, "outside", "external.txt"), filepath.Join(assetDir, "linked.txt")); err != nil {
		t.Fatal(err)
	}

	if err := enforcePrivatePaths(cfg); err != nil {
		t.Fatalf("enforcePrivatePaths(): %v", err)
	}
	for path, want := range map[string]os.FileMode{
		filepath.Join(cfg.ConfigDir, "server.d"): 0700,
		dropInDir:                                0700,
		assetDir:                                 0700,
		filepath.Join(cfg.ConfigDir, "server.yml"):                   0600,
		filepath.Join(cfg.ConfigDir, "secrets.yml"):                  0600,
		filepath.Join(cfg.ConfigDir, "server.d", "nested", "10.yml"): 0600,
		filepath.Join(assetDir, "public.txt"):                        0600,
		filepath.Join(root, "outside", "external.txt"):               0644,
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %q: %v", path, err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("mode for %q = %04o, want %04o", path, got, want)
		}
	}
}

func TestEnforcePrivatePathsAllowsReadOnlyPrivateConfigFiles(t *testing.T) {
	root := t.TempDir()
	cfg := &Config{ConfigDir: filepath.Join(root, "config"), DataDir: filepath.Join(root, "data")}
	if err := os.MkdirAll(cfg.ConfigDir, 0700); err != nil {
		t.Fatal(err)
	}
	serverConfig := filepath.Join(cfg.ConfigDir, "server.yml")
	if err := os.WriteFile(serverConfig, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	original := chmodPrivatePathFn
	chmodPrivatePathFn = func(path string, mode os.FileMode) error {
		if path == serverConfig {
			return os.ErrPermission
		}
		return original(path, mode)
	}
	t.Cleanup(func() { chmodPrivatePathFn = original })
	if err := enforcePrivatePaths(cfg); err != nil {
		t.Fatalf("read-only non-writable server.yml was rejected: %v", err)
	}
	if err := os.Chmod(serverConfig, 0644); err != nil {
		t.Fatal(err)
	}
	if err := enforcePrivatePaths(cfg); err == nil {
		t.Fatal("group-readable server.yml was accepted when its mode could not be fixed")
	}
}
