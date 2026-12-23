package config

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestWriteSharedSettingsToServerFilePreservesLocalSettings(t *testing.T) {
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  fqdn: node.example.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteSharedSettingsToServerFile(configDir, map[string]any{
		"server.port":             8443,
		"web.security.policy":     "default-src 'self'",
		"project.feature.enabled": true,
	}); err != nil {
		t.Fatalf("WriteSharedSettingsToServerFile: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var values map[string]any
	if err := yaml.Unmarshal(data, &values); err != nil {
		t.Fatal(err)
	}
	server := nestedMap(values, "server")
	web := nestedMap(values, "web")
	project := nestedMap(values, "project")
	if server["fqdn"] != "node.example.test" || server["port"] != 8443 || web["security"].(map[string]any)["policy"] != "default-src 'self'" || project["feature"].(map[string]any)["enabled"] != true {
		t.Fatalf("merged server.yml = %#v", values)
	}
	info, err := os.Stat(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("server.yml permissions = %04o, want 0600", info.Mode().Perm())
	}
}

func TestWriteClusterSharedSettingsUsesGeneratedDropInAndOmitsNodeIdentity(t *testing.T) {
	configDir := t.TempDir()
	settings := map[string]any{
		"cluster.node_id":      "another-node",
		"cluster.prune_after":  "1h",
		"cluster.public_url":   "https://another.example.test",
		"server.port":          8443,
		"cluster.display_name": "Another node",
	}
	if err := WriteClusterSharedSettings(configDir, settings); err != nil {
		t.Fatalf("WriteClusterSharedSettings: %v", err)
	}
	path := filepath.Join(configDir, "server.d", "cluster.yml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(data, []byte(clusterSharedConfigHeader)) {
		t.Fatalf("generated drop-in header = %q", data)
	}
	var values map[string]any
	if err := yaml.Unmarshal(data, &values); err != nil {
		t.Fatal(err)
	}
	cluster := nestedMap(values, "cluster")
	if cluster["prune_after"] != "1h" || values["server"].(map[string]any)["port"] != 8443 {
		t.Fatalf("shared cluster drop-in = %#v", values)
	}
	for _, key := range []string{"node_id", "display_name", "public_url"} {
		if _, exists := cluster[key]; exists {
			t.Errorf("node-local cluster.%s was written to shared drop-in", key)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("cluster.yml permissions = %04o, want 0600", info.Mode().Perm())
	}
}

func TestClusterSharedSettingsExcludesNodeLocalValues(t *testing.T) {
	cfg := &Config{}
	cfg.Server.Port = 8443
	cfg.Server.Address = "127.0.0.1"
	cfg.Server.FQDN = "node.example.test"
	cfg.Server.Mode = "development"
	cfg.Server.APIVersion = "v2"
	cfg.Server.BaseURL = "/node"
	cfg.Server.PIDFile = true
	cfg.Server.Daemonize = true
	cfg.Server.Debug = true
	cfg.Server.Cache.URL = "redis://cache-secret@example.test"
	cfg.Server.SSL.CertFile = "node-cert.pem"
	cfg.Server.TrustedProxies.Additional = []string{"127.0.0.1"}
	cfg.Database.URL = "sqlserver://user:database-secret@example.test"
	cfg.Database.Password = "database-secret"
	cfg.Cluster.NodeID = "node-a"
	cfg.Cluster.DisplayName = "Node A"
	cfg.Cluster.PublicURL = "https://node.example.test"
	cfg.Cluster.PruneAfter = "2h"

	settings, err := cfg.ClusterSharedSettings()
	if err != nil {
		t.Fatalf("ClusterSharedSettings: %v", err)
	}
	for _, key := range []string{
		"server.port", "server.address", "server.fqdn", "server.mode", "server.api_version",
		"server.baseurl", "server.pidfile", "server.daemonize", "server.debug",
		"server.cache.url", "server.ssl.cert", "server.trusted_proxies.additional",
		"server.database.url", "server.database.password", "cluster.node_id",
		"cluster.display_name", "cluster.public_url",
	} {
		if _, exists := settings[key]; exists {
			t.Errorf("node-local setting %q was included", key)
		}
	}
	if settings["cluster.prune_after"] != "2h" {
		t.Errorf("shared cluster.prune_after = %#v, want 2h", settings["cluster.prune_after"])
	}
}

func TestDecodeClusterSettingPreservesIntegerValues(t *testing.T) {
	value, err := DecodeClusterSetting("2040")
	if err != nil {
		t.Fatalf("DecodeClusterSetting: %v", err)
	}
	if value != 2040 {
		t.Fatalf("decoded integer setting = %#v (%T), want int 2040", value, value)
	}
	if _, err := DecodeClusterSetting("not-json"); err == nil {
		t.Fatal("DecodeClusterSetting accepted invalid JSON")
	}
}

func TestCompletePrunedClusterConfigCleanupRemovesClusterSecretsAndIdentity(t *testing.T) {
	configDir := t.TempDir()
	serverPath := filepath.Join(configDir, "server.yml")
	secretsPath := filepath.Join(configDir, "secrets.yml")
	if err := os.WriteFile(serverPath, []byte("cluster:\n  node_id: node-a\nserver:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteClusterSharedSettings(configDir, map[string]any{"cluster.prune_after": "1h"}); err != nil {
		t.Fatalf("write generated cluster drop-in: %v", err)
	}
	secretYAML := "server:\n  security:\n    encryption_key: private-key\n    encryption_key_version: 4\n  database:\n    password: db-password\n    token: db-token\n    url: " + testPostgresURL("db-user", "db-url-secret", "db.example.test", "app") + "\n  cache:\n    password: cache-password\n    url: rediss://cache-user:cache-url-secret@cache.example.test/0\n  token: operator-token\n"
	if err := os.WriteFile(secretsPath, []byte(secretYAML), 0600); err != nil {
		t.Fatal(err)
	}
	if err := CompletePrunedClusterConfigCleanup(configDir); err != nil {
		t.Fatalf("CompletePrunedClusterConfigCleanup: %v", err)
	}
	serverData, err := os.ReadFile(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	var serverValues map[string]any
	if err := yaml.Unmarshal(serverData, &serverValues); err != nil {
		t.Fatal(err)
	}
	if _, exists := serverValues["cluster"]; exists || nestedMap(serverValues, "server")["port"] != 8080 {
		t.Fatalf("cleaned server.yml = %#v", serverValues)
	}
	if _, err := os.Stat(filepath.Join(configDir, "server.d", "cluster.yml")); !os.IsNotExist(err) {
		t.Fatalf("generated cluster drop-in remains: %v", err)
	}
	secretsData, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	var secrets map[string]any
	if err := yaml.Unmarshal(secretsData, &secrets); err != nil {
		t.Fatal(err)
	}
	server := nestedMap(secrets, "server")
	if _, exists := server["token"]; exists || len(nestedMap(server, "security")) != 0 || len(nestedMap(server, "database")) != 0 || len(nestedMap(server, "cache")) != 0 {
		t.Fatalf("cleaned secrets.yml = %#v", secrets)
	}
}

func TestWriteSharedSettingsRejectsAssetKeysWithoutChangingFile(t *testing.T) {
	configDir := t.TempDir()
	path := filepath.Join(configDir, "server.yml")
	original := []byte("server:\n  port: 8080\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteSharedSettingsToServerFile(configDir, map[string]any{"assets.logo": "content"}); err == nil {
		t.Fatal("asset key was accepted as server configuration")
	}
	actual, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(actual, original) {
		t.Fatalf("server.yml changed after rejected asset key: %q", actual)
	}
}

func TestWriteStandaloneSQLiteConfigRemovesRemoteConnectionSettings(t *testing.T) {
	configDir := t.TempDir()
	dataDir := filepath.Join(t.TempDir(), "data")
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  database:\n    driver: postgres\n    url: postgres://old.example.test/db\n    host: old.example.test\n    port: 5432\n    name: db\n    user: app\n    password: stale-secret\n    ssl_mode: require\n    max_connections: 12\ncluster:\n  node_id: node-a\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteStandaloneSQLiteConfig(configDir, dataDir, map[string]any{"server.port": 8443}); err != nil {
		t.Fatalf("WriteStandaloneSQLiteConfig: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var values map[string]any
	if err := yaml.Unmarshal(data, &values); err != nil {
		t.Fatal(err)
	}
	database := nestedMap(nestedMap(values, "server"), "database")
	if database["driver"] != "sqlite" || database["name"] != filepath.Join(dataDir, "db", "server.db") || database["max_connections"] != 12 {
		t.Fatalf("standalone database settings = %#v", database)
	}
	if _, exists := values["cluster"]; exists {
		t.Fatalf("cluster settings remain in standalone server.yml: %#v", values["cluster"])
	}
	for _, key := range []string{"url", "host", "port", "user", "password", "ssl_mode"} {
		if _, exists := database[key]; exists {
			t.Errorf("remote database field %q remains in server.yml", key)
		}
	}
}

func TestWriteStandaloneSecretsInstallsNewKeyAndVersion(t *testing.T) {
	configDir := t.TempDir()
	newKey := bytes.Repeat([]byte{0x5a}, 32)
	if err := WriteStandaloneSecrets(configDir, map[string]string{
		"server.token":                   "operator-token",
		"server.database.password":       "remote-password",
		"server.database.token":          "remote-token",
		"server.database.url":            testPostgresURL("remote-user", "remote-password", "db.example.test", "app"),
		"server.cache.password":          "cache-password",
		"server.cache.url":               "rediss://cache-user:cache-password@cache.example.test/0",
		"notify.email.smtp_password":     "smtp-secret",
		"server.security.encryption_key": "old-encryption-key",
	}, newKey); err != nil {
		t.Fatalf("WriteStandaloneSecrets: %v", err)
	}
	values, exists, err := readSecretsValues(configDir)
	if err != nil || !exists {
		t.Fatalf("readSecretsValues: exists=%t error=%v", exists, err)
	}
	server := nestedMap(values, "server")
	security := nestedMap(server, "security")
	if server["token"] != "operator-token" || security["encryption_key_version"] != 1 {
		t.Fatalf("standalone secrets = %#v", values)
	}
	if _, exists := nestedMap(server, "database")["password"]; exists {
		t.Fatal("remote database password remained in standalone secrets")
	}
	if _, exists := nestedMap(server, "database")["token"]; exists {
		t.Fatal("remote database token remained in standalone secrets")
	}
	if _, exists := nestedMap(server, "database")["url"]; exists {
		t.Fatal("remote database URL remained in standalone secrets")
	}
	if nestedMap(server, "cache")["password"] != "cache-password" {
		t.Fatal("node-local cache password was not retained in standalone secrets")
	}
	if nestedMap(server, "cache")["url"] != "rediss://cache-user:cache-password@cache.example.test/0" {
		t.Fatal("node-local cache URL was not retained in standalone secrets")
	}
	encoded, ok := security["encryption_key"].(string)
	if !ok {
		t.Fatalf("standalone encryption key has type %T", security["encryption_key"])
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || !bytes.Equal(decoded, newKey) {
		t.Fatalf("standalone encryption key decoded = (%x, %v)", decoded, err)
	}
	notifications := nestedMap(values, "notify")
	email := nestedMap(notifications, "email")
	if email["smtp_password"] != "smtp-secret" {
		t.Fatalf("nested standalone secret missing: %#v", values)
	}
	info, err := os.Stat(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml permissions = %04o, want 0600", info.Mode().Perm())
	}
}

func TestWriteStandaloneSecretsRejectsInvalidKeyWithoutReplacingSecrets(t *testing.T) {
	configDir := t.TempDir()
	path := filepath.Join(configDir, "secrets.yml")
	original := []byte("server:\n  token: old-token\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteStandaloneSecrets(configDir, map[string]string{"server.token": "new-token"}, []byte("short")); err == nil {
		t.Fatal("invalid standalone key was accepted")
	}
	actual, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(actual, original) {
		t.Fatalf("secrets.yml changed after invalid key: %q", actual)
	}
}

func TestWriteClusterAssetFilesUsesPrivateAtomicDestinations(t *testing.T) {
	dataDir := t.TempDir()
	contents := []byte("standalone asset")
	if err := WriteClusterAssetFiles(dataDir, map[string][]byte{"logo.png": contents}); err != nil {
		t.Fatalf("WriteClusterAssetFiles: %v", err)
	}
	assetPath := filepath.Join(dataDir, "assets", "logo.png")
	actual, err := os.ReadFile(assetPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(actual, contents) {
		t.Fatalf("asset contents = %q", actual)
	}
	assetInfo, err := os.Stat(assetPath)
	if err != nil {
		t.Fatal(err)
	}
	if assetInfo.Mode().Perm() != 0600 {
		t.Fatalf("asset permissions = %04o, want 0600", assetInfo.Mode().Perm())
	}
	directoryInfo, err := os.Stat(filepath.Join(dataDir, "assets"))
	if err != nil {
		t.Fatal(err)
	}
	if directoryInfo.Mode().Perm() != 0700 {
		t.Fatalf("asset directory permissions = %04o, want 0700", directoryInfo.Mode().Perm())
	}
	if err := WriteClusterAssetFiles(dataDir, map[string][]byte{"../outside": []byte("bad")}); err == nil {
		t.Fatal("path-traversal asset name was accepted")
	}
}

func TestWriteClusterSharedSecretsRetainsLocalValuesAndComments(t *testing.T) {
	configDir := t.TempDir()
	secretsPath := filepath.Join(configDir, "secrets.yml")
	initial := []byte("server:\n  # Preserve the local connection credential.\n  token: old-token # Keep this operator comment.\n  database:\n    password: local-db-password\n  cache:\n    password: local-cache-password\n  security:\n    encryption_key: 0123456789abcdef0123456789abcdef\n    stale_shared: old-value\n")
	if err := os.WriteFile(secretsPath, initial, 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteClusterSharedSecrets(configDir, map[string]string{
		"server.token":                           "cluster-token",
		"server.security.encryption_key_version": "4",
	}); err != nil {
		t.Fatalf("WriteClusterSharedSecrets: %v", err)
	}
	data, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, expected := range []string{"local-db-password", "local-cache-password", "0123456789abcdef0123456789abcdef", "cluster-token", "encryption_key_version: 4", "Preserve the local connection credential", "Keep this operator comment"} {
		if !strings.Contains(text, expected) {
			t.Errorf("secrets.yml does not retain %q: %s", expected, text)
		}
	}
	if strings.Contains(text, "stale_shared") || strings.Contains(text, "old-token") {
		t.Fatalf("stale cluster values remain in secrets.yml: %s", text)
	}
	info, err := os.Stat(secretsPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml mode = %v, err = %v; want 0600", info, err)
	}
	values, err := ClusterSharedSecretValues(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if values["server.token"] != "cluster-token" || values["server.security.encryption_key_version"] != "4" {
		t.Fatalf("cluster shared secrets = %#v", values)
	}
	if _, exists := values["server.database.password"]; exists {
		t.Fatal("node-local database password was included in shared secrets")
	}
	if _, exists := values["server.cache.password"]; exists {
		t.Fatal("node-local cache password was included in shared secrets")
	}
}

func TestAppendClusterSecretAuditOmitsValues(t *testing.T) {
	logDir := t.TempDir()
	if err := AppendClusterSecretAudit(logDir, "server.token", "node-a"); err != nil {
		t.Fatalf("AppendClusterSecretAudit: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, expected := range []string{"config.secret_changed", "server.token", "node-a"} {
		if !strings.Contains(text, expected) {
			t.Errorf("audit log does not contain %q: %s", expected, text)
		}
	}
	if strings.Contains(text, "secret-value") {
		t.Fatalf("audit log contains a secret value: %s", text)
	}
}

func TestClusterSharedSecretValuesRepairsLoosePermissionsBeforeReading(t *testing.T) {
	configDir := t.TempDir()
	path := filepath.Join(configDir, "secrets.yml")
	if err := os.WriteFile(path, []byte("server:\n  token: private-token\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := ClusterSharedSecretValues(configDir); err == nil {
		t.Fatal("ClusterSharedSecretValues accepted a group-readable secret file")
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("secret file mode = %v, err = %v; want 0600", info, err)
	}
	values, err := ClusterSharedSecretValues(configDir)
	if err != nil || values["server.token"] != "private-token" {
		t.Fatalf("ClusterSharedSecretValues after permission repair = %#v, %v", values, err)
	}
}

func TestApplyClusterAssetSnapshotRemovesOnlyTombstonedFiles(t *testing.T) {
	dataDir := t.TempDir()
	assetsDir := filepath.Join(dataDir, "assets")
	if err := os.Mkdir(assetsDir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string]string{"removed.png": "old", "kept.png": "local"} {
		if err := os.WriteFile(filepath.Join(assetsDir, name), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := ApplyClusterAssetSnapshot(dataDir, map[string][]byte{"current.png": []byte("shared")}, []string{"removed.png"}); err != nil {
		t.Fatalf("ApplyClusterAssetSnapshot: %v", err)
	}
	if _, err := os.Stat(filepath.Join(assetsDir, "removed.png")); !os.IsNotExist(err) {
		t.Fatalf("tombstoned asset remains or stat failed: %v", err)
	}
	for name, want := range map[string]string{"kept.png": "local", "current.png": "shared"} {
		got, err := os.ReadFile(filepath.Join(assetsDir, name))
		if err != nil || string(got) != want {
			t.Errorf("asset %s = %q, error %v; want %q", name, got, err, want)
		}
	}
	if err := ApplyClusterAssetSnapshot(dataDir, nil, []string{"../outside"}); err == nil {
		t.Fatal("invalid tombstone path was accepted")
	}
}

func TestWriteClusterAssetFilesRejectsSymlinkDestination(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	if err := os.Mkdir(dataDir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "outside")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dataDir, "assets")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := WriteClusterAssetFiles(dataDir, map[string][]byte{"logo.png": []byte("content")}); err == nil {
		t.Fatal("symlinked asset destination was accepted")
	}
	entries, err := os.ReadDir(target)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("symlink target received assets: %#v", entries)
	}
}
