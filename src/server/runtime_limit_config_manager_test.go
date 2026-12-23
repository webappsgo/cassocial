package server

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestRuntimeLimitConfigManagerReloadsValidCandidateAndRejectsInvalidFiles(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	writeConfig := func(data string) {
		t.Helper()
		if err := os.WriteFile(configPath, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeConfig("server: {}\n")
	cfg := &config.Config{ConfigDir: configDir}
	var applied []config.LimitConfig
	manager, err := newRuntimeLimitConfigManager(cfg, nil, func(limits config.LimitConfig) {
		applied = append(applied, limits.Clone())
	})
	if err != nil {
		t.Fatalf("newRuntimeLimitConfigManager() error = %v", err)
	}
	writeConfig("limit:\n  max_body_size: 2MB\n  max_active_requests: 12\n  read_timeout: 5s\n  write_timeout: 7s\n  idle_timeout: 9s\n")
	if err := manager.Check(context.Background()); err != nil {
		t.Fatalf("Check() valid change error = %v", err)
	}
	if len(applied) != 1 || applied[0].BodySizeBytes() != 2*1024*1024 || applied[0].ActiveRequestsLimit() != 12 {
		t.Fatalf("applied limits = %+v, want one 2MB/12-request snapshot", applied)
	}
	writeConfig("server: [invalid\n")
	if err := manager.Check(context.Background()); err == nil {
		t.Fatal("Check() accepted malformed changed configuration")
	}
	if len(applied) != 1 {
		t.Fatalf("invalid config changed runtime limits: %+v", applied)
	}
	writeConfig("limit:\n  max_body_size: 4MB\n  max_active_requests: 24\n")
	if err := manager.Check(context.Background()); err != nil {
		t.Fatalf("Check() repaired config error = %v", err)
	}
	if len(applied) != 2 || applied[1].BodySizeBytes() != 4*1024*1024 || applied[1].ActiveRequestsLimit() != 24 {
		t.Fatalf("applied limits after repair = %+v, want 4MB/24-request snapshot", applied)
	}
}

func TestRuntimeLimitConfigManagerPublishesURLSettingsAfterValidation(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	writeConfig := func(data string) {
		t.Helper()
		if err := os.WriteFile(configPath, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeConfig("server:\n  url_detection:\n    learning: true\n    live_reload: true\n")
	cfg := &config.Config{ConfigDir: configDir, Server: config.ServerConfig{URLDetection: config.URLDetectionConfig{Learning: true, MinSamples: 3, SampleWindow: "5m", LogChanges: true, LiveReload: true}}}
	var origins []string
	var detections []config.URLDetectionConfig
	manager, err := newRuntimeLimitConfigManager(cfg, nil, func(config.LimitConfig) {})
	if err != nil {
		t.Fatalf("newRuntimeLimitConfigManager() error = %v", err)
	}
	manager.applyURL = func(origin string, detection config.URLDetectionConfig) {
		origins = append(origins, origin)
		detections = append(detections, detection)
	}
	writeConfig("server:\n  public_origin: https://social.example.com\n  url_detection:\n    learning: false\n    live_reload: true\n")
	if err := manager.Check(context.Background()); err != nil {
		t.Fatalf("Check() valid URL settings error = %v", err)
	}
	if len(origins) != 1 || origins[0] != "https://social.example.com" || detections[0].Learning {
		t.Fatalf("published URL settings = origins %v, detections %v", origins, detections)
	}
	writeConfig("server:\n  url_detection:\n    learning: true\n    live_reload: true\n")
	if err := manager.Check(context.Background()); err != nil {
		t.Fatalf("Check() reverted URL settings error = %v", err)
	}
	if len(origins) != 2 || origins[1] != "" || !detections[1].Learning {
		t.Fatalf("reverted URL settings = origins %v, detections %v", origins, detections)
	}
	writeConfig("server: [invalid\n")
	if err := manager.Check(context.Background()); err == nil {
		t.Fatal("Check() accepted invalid configuration")
	}
	if len(origins) != 2 {
		t.Fatalf("invalid URL settings were published: origins %v", origins)
	}
}

func TestRuntimeLimitConfigManagerPublishesHandEditedClusterSecrets(t *testing.T) {
	configDir := t.TempDir()
	logDir := t.TempDir()
	key := []byte("0123456789abcdef0123456789abcdef")
	if err := config.WriteClusterSharedSecrets(configDir, map[string]string{"server.token": "edited-token"}); err != nil {
		t.Fatal(err)
	}
	db, err := store.Connect("sqlite", filepath.Join(t.TempDir(), "cluster.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	db.Driver = "pgx"
	for _, statement := range []string{
		`CREATE TABLE srv_secrets (key TEXT PRIMARY KEY, value_enc TEXT NOT NULL, version INTEGER NOT NULL, updated_at TIMESTAMP NOT NULL, updated_by TEXT NOT NULL)`,
		`CREATE TABLE srv_secret_audit (key TEXT NOT NULL, version INTEGER NOT NULL, node_id TEXT NOT NULL, created_at TIMESTAMP NOT NULL, delivered_at TIMESTAMP, PRIMARY KEY (key, version))`,
	} {
		if _, err := db.ExecR(statement); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &config.Config{
		ConfigDir: configDir,
		LogDir:    logDir,
		Cluster:   config.ClusterConfig{NodeID: "node-a"},
		Server:    config.ServerConfig{Security: config.SecurityConfig{EncryptionKey: key}},
	}
	manager := &runtimeLimitConfigManager{config: cfg, db: db, clusterMode: true}
	if err := manager.writeHandEditedClusterSecrets(context.Background()); err != nil {
		t.Fatalf("writeHandEditedClusterSecrets: %v", err)
	}
	brokenLogPath := filepath.Join(t.TempDir(), "audit-file")
	if err := os.WriteFile(brokenLogPath, []byte("blocked"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.LogDir = brokenLogPath
	if err := flushClusterSecretAudit(context.Background(), db, cfg); err == nil {
		t.Fatal("flushClusterSecretAudit accepted an unusable audit directory")
	}
	pending, err := db.PendingClusterSecretAudits(context.Background())
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending audit after failed delivery = %#v, %v", pending, err)
	}
	cfg.LogDir = logDir
	if err := flushClusterSecretAudit(context.Background(), db, cfg); err != nil {
		t.Fatalf("flushClusterSecretAudit: %v", err)
	}
	values, err := db.DecryptedClusterSecrets(key)
	if err != nil || values["server.token"] != "edited-token" {
		t.Fatalf("shared secrets = %#v, %v", values, err)
	}
	audit, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil || !strings.Contains(string(audit), `"event":"config.secret_changed"`) || !strings.Contains(string(audit), `"node":"node-a"`) || strings.Contains(string(audit), "edited-token") {
		t.Fatalf("secret audit = %s, err = %v", audit, err)
	}
	if err := config.WriteClusterSharedSecrets(configDir, map[string]string{}); err != nil {
		t.Fatal(err)
	}
	if err := manager.writeHandEditedClusterSecrets(context.Background()); err != nil {
		t.Fatalf("publish shared secret removal: %v", err)
	}
	if err := flushClusterSecretAudit(context.Background(), db, cfg); err != nil {
		t.Fatalf("flush removal audit: %v", err)
	}
	values, err = db.DecryptedClusterSecrets(key)
	if err != nil || len(values) != 0 {
		t.Fatalf("shared secrets after removal = %#v, %v", values, err)
	}
}

func TestRuntimeLimitConfigManagerReportsDeferredRestartSettings(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  port: 8080\n  mode: development\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{ConfigDir: configDir, Server: config.ServerConfig{Port: 8080, Mode: "development"}}
	manager, err := newRuntimeLimitConfigManager(cfg, nil, func(config.LimitConfig) {})
	if err != nil {
		t.Fatalf("newRuntimeLimitConfigManager() error = %v", err)
	}
	if err := os.WriteFile(configPath, []byte("server:\n  port: 8081\n  mode: production\n  ssl:\n    cert: /new/cert.pem\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := manager.Check(context.Background()); err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	pending, reasons := manager.PendingRestart()
	if !pending {
		t.Fatal("pending restart = false, want true")
	}
	if len(reasons) == 0 {
		t.Fatal("restart reasons are empty")
	}
	for _, want := range []string{"server.mode", "server.port", "server.ssl.cert"} {
		found := false
		for _, reason := range reasons {
			if reason == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("restart reasons %v do not include %q", reasons, want)
		}
	}
}

func TestRuntimeLimitConfigManagerClearsRestartSettingsWhenReverted(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	writeConfig := func(port int) {
		t.Helper()
		if err := os.WriteFile(configPath, []byte("server:\n  port: "+strconv.Itoa(port)+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeConfig(8080)
	active, err := config.LoadReloadCandidate(&config.Config{ConfigDir: configDir})
	if err != nil {
		t.Fatalf("LoadReloadCandidate() initial config error = %v", err)
	}
	manager, err := newRuntimeLimitConfigManager(active, nil, func(config.LimitConfig) {})
	if err != nil {
		t.Fatalf("newRuntimeLimitConfigManager() error = %v", err)
	}
	writeConfig(8081)
	if err := manager.Check(context.Background()); err != nil {
		t.Fatalf("Check() changed port error = %v", err)
	}
	if pending, _ := manager.PendingRestart(); !pending {
		t.Fatal("pending restart = false after a deferred port change")
	}
	writeConfig(8080)
	if err := manager.Check(context.Background()); err != nil {
		t.Fatalf("Check() reverted port error = %v", err)
	}
	if pending, reasons := manager.PendingRestart(); pending || len(reasons) != 0 {
		t.Fatalf("pending restart = %t, reasons = %v after reverting the port", pending, reasons)
	}
}

func TestRuntimeLimitConfigManagerStartWaitsForCancellation(t *testing.T) {
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	manager, err := newRuntimeLimitConfigManager(&config.Config{ConfigDir: configDir}, nil, func(config.LimitConfig) {})
	if err != nil {
		t.Fatalf("newRuntimeLimitConfigManager() error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := manager.Start(ctx)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("runtime configuration watcher did not stop after cancellation")
	}
}

func TestRuntimeLimitConfigManagerAppliesChangedTorSettingsOnce(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configPath, []byte("tor:\n  enabled: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{ConfigDir: configDir, Tor: config.TorConfig{Enabled: true}}
	var applied []config.TorConfig
	manager, err := newRuntimeLimitConfigManager(cfg, nil, func(config.LimitConfig) {}, func(tor config.TorConfig) error {
		applied = append(applied, tor)
		return nil
	})
	if err != nil {
		t.Fatalf("newRuntimeLimitConfigManager() error = %v", err)
	}
	if err := os.WriteFile(configPath, []byte("tor:\n  enabled: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := manager.Check(context.Background()); err != nil {
		t.Fatalf("Check() changed Tor config error = %v", err)
	}
	if len(applied) != 1 || applied[0].Enabled {
		t.Fatalf("applied Tor settings = %#v, want one disabled setting", applied)
	}
	if err := manager.Check(context.Background()); err != nil {
		t.Fatalf("Check() unchanged Tor config error = %v", err)
	}
	if len(applied) != 1 {
		t.Fatalf("unchanged Tor settings were reapplied: %#v", applied)
	}
}
