package service

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/server/store"
	"gopkg.in/yaml.v3"
)

func TestCompleteStandaloneClusterLeaveRemovesOnlyClusterState(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	logDir := filepath.Join(root, "logs")
	privateDir := filepath.Join(configDir, "security")
	if err := os.MkdirAll(privateDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("cluster:\n  node_id: node-a\nserver:\n  database:\n    driver: postgres\n    host: shared.example.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	privatePath := filepath.Join(privateDir, "pgp.priv.asc.enc")
	if err := os.WriteFile(privatePath, []byte("encrypted cluster private key"), 0600); err != nil {
		t.Fatal(err)
	}
	userContent := filepath.Join(dataDir, "uploads", "content.txt")
	if err := os.MkdirAll(filepath.Dir(userContent), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(userContent, []byte("keep user data"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := CompleteStandaloneClusterLeave(configDir, dataDir, logDir, "node-a", map[string]any{"server.port": 8443}); err != nil {
		t.Fatalf("complete local cluster cleanup: %v", err)
	}
	if _, err := os.Stat(privatePath); !os.IsNotExist(err) {
		t.Fatalf("shared PGP private key remains: %v", err)
	}
	content, err := os.ReadFile(userContent)
	if err != nil || string(content) != "keep user data" {
		t.Fatalf("user content = %q, %v", content, err)
	}
	data, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var settings map[string]any
	if err := yaml.Unmarshal(data, &settings); err != nil {
		t.Fatal(err)
	}
	if _, exists := settings["cluster"]; exists {
		t.Fatalf("cluster settings remain: %#v", settings["cluster"])
	}
	server, _ := settings["server"].(map[string]any)
	database, _ := server["database"].(map[string]any)
	if database["driver"] != "sqlite" || database["name"] != filepath.Join(dataDir, "db", "server.db") || server["port"] != 8443 {
		t.Fatalf("standalone server configuration = %#v", settings)
	}
	audit, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var event map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(audit))), &event); err != nil {
		t.Fatal(err)
	}
	if event["message"] != "cluster.removed_self_cleanup" || !strings.Contains(string(audit), "node-a") {
		t.Fatalf("local cleanup audit event = %s", audit)
	}
}

func TestCompleteStandaloneClusterLeaveRejectsPGPKeySymlink(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	logDir := filepath.Join(root, "logs")
	privateDir := filepath.Join(configDir, "security")
	if err := os.MkdirAll(privateDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  database:\n    driver: postgres\n"), 0600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "protected-user-file")
	if err := os.WriteFile(target, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(privateDir, "pgp.priv.asc.enc")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}
	if err := CompleteStandaloneClusterLeave(configDir, dataDir, logDir, "node-a", nil); err == nil {
		t.Fatal("cleanup accepted a symlinked PGP private key")
	}
	content, err := os.ReadFile(target)
	if err != nil || string(content) != "keep" {
		t.Fatalf("symlink target = %q, %v", content, err)
	}
	if _, err := os.Stat(filepath.Join(logDir, "audit.log")); !os.IsNotExist(err) {
		t.Fatalf("audit was written before refused cleanup: %v", err)
	}
}

func TestStandaloneClusterLeaveRecoveryMarkerCompletesCleanup(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	logDir := filepath.Join(root, "logs")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("cluster:\n  node_id: node-a\nserver:\n  database:\n    driver: postgres\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteStandaloneClusterLeaveRecoveryMarker(configDir, "node-a", map[string]any{"server.port": 8443}); err != nil {
		t.Fatalf("write recovery marker: %v", err)
	}
	markerPath := clusterLeaveRecoveryMarkerPath(configDir)
	info, err := os.Stat(markerPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("recovery marker permissions = %v, %v", info, err)
	}
	if err := CompleteStandaloneClusterLeaveFromMarker(configDir, dataDir, logDir); err != nil {
		t.Fatalf("complete cleanup from marker: %v", err)
	}
	if _, err := os.Stat(markerPath); !os.IsNotExist(err) {
		t.Fatalf("recovery marker remains after cleanup: %v", err)
	}
	if err := WriteStandaloneClusterLeaveRecoveryMarker(configDir, "node-a", map[string]any{"server.database.password": "secret"}); err == nil {
		t.Fatal("recovery marker accepted a secret setting")
	}
}

func TestStandaloneClusterLeaveRecoveryCompletesAfterSQLiteConfigWasWritten(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	logDir := filepath.Join(root, "logs")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("cluster:\n  node_id: node-a\nserver:\n  database:\n    driver: sqlite\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteStandaloneClusterLeaveRecoveryMarker(configDir, "node-a", map[string]any{"server.port": 8443}); err != nil {
		t.Fatalf("write recovery marker: %v", err)
	}
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("connect standalone database: %v", err)
	}
	defer func() { _ = db.Close() }()
	completed, err := RecoverStandaloneClusterLeave(db, configDir, dataDir, logDir)
	if err != nil || !completed {
		t.Fatalf("standalone recovery = %t, %v", completed, err)
	}
	if _, err := os.Stat(clusterLeaveRecoveryMarkerPath(configDir)); !os.IsNotExist(err) {
		t.Fatalf("recovery marker remains after standalone startup: %v", err)
	}
}

func TestCompletePrunedClusterRemovalWipesLocalClusterState(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	logDir := filepath.Join(root, "logs")
	privateDir := filepath.Join(configDir, "security")
	if err := os.MkdirAll(privateDir, 0700); err != nil {
		t.Fatal(err)
	}
	privatePath := filepath.Join(privateDir, "pgp.priv.asc.enc")
	if err := os.WriteFile(privatePath, []byte("encrypted private key"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("cluster:\n  node_id: node-a\nserver:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte("server:\n  security:\n    encryption_key: private-key\n    encryption_key_version: 4\n  database:\n    password: db-password\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := CompletePrunedClusterRemoval(configDir, logDir, "node-a"); err != nil {
		t.Fatalf("CompletePrunedClusterRemoval: %v", err)
	}
	if _, err := os.Stat(privatePath); !os.IsNotExist(err) {
		t.Fatalf("shared PGP private key remains: %v", err)
	}
	audit, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil || !strings.Contains(string(audit), "cluster.removed_self_cleanup") || !strings.Contains(string(audit), "node-a") {
		t.Fatalf("removed-node cleanup audit = %s, %v", audit, err)
	}
	secrets, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secrets), "private-key") || strings.Contains(string(secrets), "db-password") || strings.Contains(string(secrets), "cache-password") {
		t.Fatalf("cluster secrets remain after cleanup: %s", secrets)
	}
}
