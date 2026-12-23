package server

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestClusterHeartbeatCollectorBuildsAndPublishesCurrentState(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	createClusterHeartbeatTables(t, db)
	for _, name := range []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"} {
		if err := db.SetAppSecret(name, "value"); err != nil {
			t.Fatal(err)
		}
	}
	learnedAt := time.Date(2026, time.December, 20, 12, 30, 0, 0, time.UTC)
	if _, err := db.Exec(`INSERT INTO learned_origins (host, observed_at) VALUES (?, ?)`, "example.test", learnedAt.Unix()); err != nil {
		t.Fatal(err)
	}
	startedAt := learnedAt.Add(-2 * time.Minute)
	now := learnedAt.Add(time.Minute)
	config := &config.Config{Cluster: config.ClusterConfig{NodeID: "node-a"}}
	collector := &ClusterHeartbeatCollector{
		DB: db, Config: config, Version: "1.2.3", CommitHash: "abc123", StartedAt: startedAt,
		Now:    func() time.Time { return now },
		Health: func() HealthChecks { return HealthChecks{"database": "ok", "disk": "ok", "scheduler": "ok"} },
		CollectSystemInfo: func(context.Context) (ClusterHeartbeatSystemInfo, error) {
			cpu, memoryUsed, memoryTotal, diskUsed, diskTotal := 12.5, uint64(100), uint64(200), uint64(300), uint64(400)
			return ClusterHeartbeatSystemInfo{
				CPUPercent: &cpu, MemoryUsedBytes: &memoryUsed, MemoryTotalBytes: &memoryTotal,
				DiskUsedBytes: &diskUsed, DiskTotalBytes: &diskTotal,
			}, nil
		},
		Tor: func() TorHealthFeature {
			return TorHealthFeature{Enabled: true, Status: "healthy", Hostname: "abc.onion"}
		},
		DatabasePing: func() error { return nil },
	}
	heartbeat, err := collector.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if heartbeat.ID != "node-a" || heartbeat.Version != "1.2.3" || heartbeat.CommitHash != "abc123" || !heartbeat.LastHeartbeat.Equal(now) || heartbeat.UptimeSeconds != 180 {
		t.Fatalf("heartbeat metadata = %#v", heartbeat)
	}
	if heartbeat.InstallationSecretVersion != 1 || heartbeat.CookieSigningKeyVersion != 1 || heartbeat.CSRFTokenSecretVersion != 1 || heartbeat.LearnedOriginsVersion == nil || !heartbeat.LearnedOriginsVersion.Equal(learnedAt) {
		t.Fatalf("heartbeat versions = %#v", heartbeat)
	}
	var payload map[string]any
	if err := json.Unmarshal(heartbeat.SystemInfo, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["cpu_percent"] != 12.5 || payload["database"].(map[string]any)["status"] != "healthy" || payload["tor"].(map[string]any)["onion_address"] != "abc.onion" {
		t.Fatalf("heartbeat payload = %#v", payload)
	}
	_, err = db.Exec(`INSERT INTO nodes (id, version, commit_hash, status, last_heartbeat, uptime_seconds, system_info, installation_secret_version, server_security_encryption_key_version, cookie_signing_key_version, csrf_token_secret_version, learned_origins_version) VALUES (?, '', '', 'healthy', ?, 0, '{}', 0, 0, 0, 0, NULL)`, "node-a", startedAt)
	if err != nil {
		t.Fatal(err)
	}
	if err := collector.Publish(context.Background()); err != nil {
		t.Fatalf("publish heartbeat: %v", err)
	}
	var version, commitHash, status string
	var storedAt time.Time
	if err := db.QueryRow(`SELECT version, commit_hash, status, last_heartbeat FROM nodes WHERE id = ?`, "node-a").Scan(&version, &commitHash, &status, &storedAt); err != nil {
		t.Fatal(err)
	}
	if version != "1.2.3" || commitHash != "abc123" || status != "healthy" || !storedAt.Equal(now) {
		t.Fatalf("stored heartbeat = %q %q %q %s", version, commitHash, status, storedAt)
	}
}

func TestClusterHeartbeatCollectorReportsRemovedNode(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	createClusterHeartbeatTables(t, db)
	for _, name := range []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"} {
		if err := db.SetAppSecret(name, "value"); err != nil {
			t.Fatal(err)
		}
	}
	collector := &ClusterHeartbeatCollector{
		DB: db, Config: &config.Config{Cluster: config.ClusterConfig{NodeID: "node-a"}},
		Version: "1.2.3", StartedAt: time.Now().UTC().Add(-time.Minute),
		Health:            func() HealthChecks { return HealthChecks{"database": "ok"} },
		CollectSystemInfo: func(context.Context) (ClusterHeartbeatSystemInfo, error) { return ClusterHeartbeatSystemInfo{}, nil },
		Tor:               func() TorHealthFeature { return TorHealthFeature{} },
		DatabasePing:      func() error { return nil },
	}
	if err := collector.Publish(context.Background()); !errors.Is(err, ErrClusterHeartbeatNodeRemoved) {
		t.Fatalf("publish error = %v, want removed-node signal", err)
	}
}

func TestClusterSystemCollectorReportsMemoryAndDiskUsage(t *testing.T) {
	collector := NewClusterSystemCollector(t.TempDir())
	info, err := collector.Collect(context.Background())
	if err != nil {
		t.Fatalf("collect system information: %v", err)
	}
	if info.MemoryUsedBytes == nil || info.MemoryTotalBytes == nil || *info.MemoryUsedBytes > *info.MemoryTotalBytes {
		t.Fatalf("memory metrics = %#v", info)
	}
	if info.DiskUsedBytes == nil || info.DiskTotalBytes == nil || *info.DiskUsedBytes > *info.DiskTotalBytes {
		t.Fatalf("disk metrics = %#v", info)
	}
}

func createClusterHeartbeatTables(t *testing.T, db *store.DB) {
	t.Helper()
	statements := []string{
		`CREATE TABLE nodes (id TEXT PRIMARY KEY, version TEXT NOT NULL, commit_hash TEXT NOT NULL, status TEXT NOT NULL, last_heartbeat TIMESTAMP NOT NULL, uptime_seconds INTEGER NOT NULL, system_info TEXT NOT NULL, installation_secret_version INTEGER NOT NULL, server_security_encryption_key_version INTEGER NOT NULL, cookie_signing_key_version INTEGER NOT NULL, csrf_token_secret_version INTEGER NOT NULL, learned_origins_version TIMESTAMP)`,
		`CREATE TABLE learned_origins (host TEXT PRIMARY KEY, observed_at INTEGER NOT NULL)`,
	}
	for _, statement := range statements {
		if _, err := db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
}
