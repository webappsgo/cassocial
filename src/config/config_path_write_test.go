package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteConfigPathUpdatesEffectiveOwnerAndPreservesOtherValues(t *testing.T) {
	configDir := t.TempDir()
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	serverConfig := "server:\n  branding:\n    content:\n      about:\n        format: md\n        body: old\n"
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(serverConfig), 0600); err != nil {
		t.Fatal(err)
	}
	dropIn := "# local overrides\nserver:\n  branding:\n    content:\n      about:\n        # preserve this note\n        format: md\n        body: local\n  port: 8080\n"
	dropInPath := filepath.Join(dropInDir, "20-local.yml")
	if err := os.WriteFile(dropInPath, []byte(dropIn), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{ConfigDir: configDir}
	if err := cfg.WriteConfigPath([]string{"server", "branding", "content", "about", "body"}, "updated", false); err != nil {
		t.Fatalf("WriteConfigPath(): %v", err)
	}
	written, err := os.ReadFile(dropInPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(written), "# preserve this note") || !strings.Contains(string(written), "port: 8080") || !strings.Contains(string(written), "body: updated") {
		t.Fatalf("source drop-in did not retain unrelated content:\n%s", written)
	}
	if !strings.Contains(string(written), "# local overrides") {
		t.Fatalf("file comment was lost:\n%s", written)
	}
	base, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil || string(base) != serverConfig {
		t.Fatalf("base file changed: %v\n%s", err, base)
	}
	if info, err := os.Stat(dropInPath); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("drop-in mode = %v, %v; want 0600", info, err)
	}
}

func TestSaveSSLConfigWritesThroughCurrentSettingOwner(t *testing.T) {
	configDir := t.TempDir()
	cfg := &Config{ConfigDir: configDir}
	if err := cfg.setDefaults(); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Save(); err != nil {
		t.Fatalf("Save(): %v", err)
	}
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(dropInDir, "20-tls.yml")
	if err := os.WriteFile(dropInPath, []byte("server:\n  ssl:\n    min_version: TLS1.2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.Server.SSL.MinVersion = "TLS1.3"
	if err := cfg.SaveSSLConfig(); err != nil {
		t.Fatalf("SaveSSLConfig(): %v", err)
	}
	dropIn, err := os.ReadFile(dropInPath)
	if err != nil || !strings.Contains(string(dropIn), "min_version: TLS1.3") {
		t.Fatalf("TLS setting was not saved to its current source: %v\n%s", err, dropIn)
	}
	base, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil || strings.Contains(string(base), "min_version: TLS1.3") {
		t.Fatalf("TLS setting was incorrectly written to server.yml: %v\n%s", err, base)
	}
}

func TestSaveSSLConfigWritesSettingsWithoutLoadedSnapshot(t *testing.T) {
	configDir := t.TempDir()
	cfg := &Config{ConfigDir: configDir}
	cfg.Server.SSL.CertFile = "/etc/ssl/cassocial/fullchain.pem"
	cfg.Server.SSL.KeyFile = "/etc/ssl/cassocial/privkey.pem"
	cfg.Server.SSL.MinVersion = "TLS1.3"
	if err := cfg.SaveSSLConfig(); err != nil {
		t.Fatalf("SaveSSLConfig(): %v", err)
	}
	written, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"cert: /etc/ssl/cassocial/fullchain.pem", "key: /etc/ssl/cassocial/privkey.pem", "min_version: TLS1.3"} {
		if !strings.Contains(string(written), value) {
			t.Errorf("server.yml omitted %q: %s", value, written)
		}
	}
}

func TestWriteConfigPathUsesServerFileForBuiltInDefault(t *testing.T) {
	configDir := t.TempDir()
	cfg := &Config{ConfigDir: configDir}
	if err := cfg.WriteConfigPath([]string{"server", "pages", "contact", "enabled"}, true, false); err != nil {
		t.Fatalf("WriteConfigPath(): %v", err)
	}
	if _, err := os.Stat(filepath.Join(configDir, "server.yml")); err != nil {
		t.Fatalf("server.yml not written: %v", err)
	}
	if _, err := os.Stat(filepath.Join(configDir, "server.d")); !os.IsNotExist(err) {
		t.Fatalf("unexpected drop-in directory: %v", err)
	}
}

func TestConfigPathOwnerReportsEffectiveSource(t *testing.T) {
	configDir := t.TempDir()
	cfg := &Config{ConfigDir: configDir}
	owner, err := cfg.ConfigPathOwner([]string{"server", "pages", "help", "mcp"})
	if err != nil || owner != "server.yml" {
		t.Fatalf("default setting owner = %q, %v; want server.yml", owner, err)
	}
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "20-help.yml"), []byte("server:\n  pages:\n    help:\n      mcp: '# project guide'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	owner, err = cfg.ConfigPathOwner([]string{"server", "pages", "help", "mcp"})
	if err != nil || owner != filepath.Join("server.d", "20-help.yml") {
		t.Fatalf("drop-in setting owner = %q, %v", owner, err)
	}
}

func TestWriteConfigPathPreservesServerFileSymlinkAndUpdatesItsTarget(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	targetDir := filepath.Join(root, "external", "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(targetDir, 0755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(targetDir, "server.yml")
	if err := os.WriteFile(target, []byte("server:\n  port: 64000\n"), 0644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(configDir, "server.yml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{ConfigDir: configDir}
	if err := cfg.WriteConfigPath([]string{"server", "port"}, 64100, false); err != nil {
		t.Fatalf("WriteConfigPath(): %v", err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("server.yml link was replaced: info=%v err=%v", info, err)
	}
	updated, err := os.ReadFile(target)
	if err != nil || !strings.Contains(string(updated), "port: 64100") {
		t.Fatalf("symlink target was not updated: %v\n%s", err, updated)
	}
	if info, err := os.Stat(target); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("target mode = %v, %v; want 0600", info, err)
	}
}

func TestSaveServerConfigCreatesDanglingSymlinkTarget(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "external", "nested", "server.yml")
	link := filepath.Join(configDir, "server.yml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{ConfigDir: configDir}
	if err := cfg.setDefaults(); err != nil {
		t.Fatal(err)
	}
	if err := cfg.saveServerConfig(); err != nil {
		t.Fatalf("saveServerConfig(): %v", err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("dangling server.yml link was replaced: info=%v err=%v", info, err)
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("target file was not created: %v", err)
	}
}

func TestWriteSecretsValuesPreservesDanglingSymlinkTarget(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "external", "nested", "secrets.yml")
	link := filepath.Join(configDir, "secrets.yml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	values := map[string]interface{}{"server": map[string]interface{}{"security": map[string]interface{}{"encryption_key": "test-key"}}}
	if err := writeSecretsValues(configDir, link, values); err != nil {
		t.Fatalf("writeSecretsValues(): %v", err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("dangling secrets link was replaced: info=%v err=%v", info, err)
	}
	contents, err := os.ReadFile(target)
	if err != nil || !strings.Contains(string(contents), "encryption_key: test-key") {
		t.Fatalf("secrets target was not written: err=%v contents=%q", err, contents)
	}
	if info, err := os.Stat(target); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("secrets target mode = %v, %v; want 0600", info, err)
	}
}
