package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func createClusterNodeTestTable(t *testing.T, db *DB) {
	t.Helper()
	_, err := db.Exec(`CREATE TABLE nodes (
		id VARCHAR(63) PRIMARY KEY, hostname VARCHAR(253) NOT NULL, ip_address TEXT NOT NULL,
		public_url TEXT NOT NULL, version TEXT NOT NULL, commit_hash TEXT NOT NULL, status TEXT NOT NULL,
		last_heartbeat TIMESTAMP NOT NULL, joined_at TIMESTAMP NOT NULL, display_name TEXT NOT NULL,
		uptime_seconds INTEGER NOT NULL, system_info TEXT NOT NULL,
		installation_secret_version INTEGER NOT NULL, server_security_encryption_key_version INTEGER NOT NULL,
		cookie_signing_key_version INTEGER NOT NULL, csrf_token_secret_version INTEGER NOT NULL,
		learned_origins_version TIMESTAMP
	)`)
	if err != nil {
		t.Fatalf("create cluster node test table: %v", err)
	}
}

func TestClusterNodeRecordAndHeartbeatLifecycle(t *testing.T) {
	db := newTestDB(t)
	createClusterNodeTestTable(t, db)
	now := time.Date(2026, time.December, 20, 12, 0, 0, 0, time.UTC)
	learnedAt := now.Add(-time.Minute)
	node := ClusterNodeRecord{
		ID: "node-one", Hostname: "one.example.com", IPAddress: "192.0.2.10", PublicURL: "https://one.example.com",
		Version: "1.2.3", CommitHash: "abc123", Status: "healthy", LastHeartbeat: now, JoinedAt: now,
		DisplayName: "Node One", UptimeSeconds: 90, SystemInfo: json.RawMessage(`{"cpu_percent":12}`),
		InstallationSecretVersion: 2, ServerSecurityEncryptionKeyVersion: 3, CookieSigningKeyVersion: 4,
		CSRFTokenSecretVersion: 5, LearnedOriginsVersion: &learnedAt,
	}
	if err := db.CreateClusterNodeRecord(node); err != nil {
		t.Fatalf("create cluster node: %v", err)
	}

	loaded, err := db.GetClusterNodeRecord(node.ID)
	if err != nil || loaded.ID != node.ID || loaded.IPAddress != node.IPAddress || loaded.LearnedOriginsVersion == nil || !loaded.LearnedOriginsVersion.Equal(learnedAt) {
		t.Fatalf("loaded node = %#v, %v", loaded, err)
	}
	listed, err := db.ListClusterNodeRecords()
	if err != nil || len(listed) != 1 || listed[0].ID != node.ID {
		t.Fatalf("listed nodes = %#v, %v", listed, err)
	}

	heartbeat := ClusterNodeHeartbeat{
		ID: node.ID, Version: "1.2.4", CommitHash: "def456", Status: "healthy", LastHeartbeat: now.Add(30 * time.Second),
		UptimeSeconds: 120, SystemInfo: json.RawMessage(`{"cpu_percent":8}`),
		InstallationSecretVersion: 3, ServerSecurityEncryptionKeyVersion: 3, CookieSigningKeyVersion: 4,
		CSRFTokenSecretVersion: 5, LearnedOriginsVersion: &now,
	}
	updated, err := db.UpdateClusterNodeHeartbeat(heartbeat)
	if err != nil || !updated {
		t.Fatalf("update heartbeat = %t, %v", updated, err)
	}
	loaded, err = db.GetClusterNodeRecord(node.ID)
	if err != nil || loaded.Version != heartbeat.Version || loaded.CommitHash != heartbeat.CommitHash || loaded.IPAddress != node.IPAddress || loaded.PublicURL != node.PublicURL {
		t.Fatalf("heartbeat changed unexpected node fields: %#v, %v", loaded, err)
	}

	updated, err = db.UpdateClusterNodeHeartbeat(ClusterNodeHeartbeat{ID: "missing-node", Status: "healthy", LastHeartbeat: now, SystemInfo: json.RawMessage(`{}`)})
	if err != nil || updated {
		t.Fatalf("missing node heartbeat = %t, %v; want false, nil", updated, err)
	}
	deleted, err := db.DeleteClusterNodeRecord(node.ID)
	if err != nil || !deleted {
		t.Fatalf("delete cluster node = %t, %v", deleted, err)
	}
	updated, err = db.UpdateClusterNodeHeartbeat(heartbeat)
	if err != nil || updated {
		t.Fatalf("heartbeat after removal = %t, %v; want false, nil", updated, err)
	}
}

func TestApplyClusterNodeIdentity(t *testing.T) {
	db := newTestDB(t)
	createClusterNodeTestTable(t, db)
	now := time.Date(2026, time.December, 20, 12, 0, 0, 0, time.UTC)
	for _, id := range []string{"node-a", "node-b"} {
		if err := db.CreateClusterNodeRecord(ClusterNodeRecord{
			ID: id, Hostname: id + ".example.com", PublicURL: "https://" + id + ".example.com",
			DisplayName: id, Status: "healthy", LastHeartbeat: now, JoinedAt: now, SystemInfo: json.RawMessage(`{}`),
		}); err != nil {
			t.Fatalf("CreateClusterNodeRecord(%q): %v", id, err)
		}
	}

	joined, err := db.ApplyClusterNodeIdentity(context.Background(), "node-a", "node-a", "Node A", "https://a.example.com")
	if err != nil || !joined {
		t.Fatalf("apply joined identity: joined = %t, error = %v", joined, err)
	}
	updated, err := db.GetClusterNodeRecord("node-a")
	if err != nil || updated.DisplayName != "Node A" || updated.PublicURL != "https://a.example.com" {
		t.Fatalf("updated node identity = %#v, error = %v", updated, err)
	}

	if _, err := db.ApplyClusterNodeIdentity(context.Background(), "node-a", "node-c", "Node A", "https://a.example.com"); !errors.Is(err, ErrClusterNodeIDImmutable) {
		t.Fatalf("joined ID change error = %v, want immutable error", err)
	}
	if _, err := db.ApplyClusterNodeIdentity(context.Background(), "node-c", "node-b", "Node C", "https://c.example.com"); !errors.Is(err, ErrClusterNodeIdentityIDConflict) {
		t.Fatalf("duplicate ID error = %v, want conflict error", err)
	}
	joined, err = db.ApplyClusterNodeIdentity(context.Background(), "node-c", "node-c", "Node C", "https://c.example.com")
	if err != nil || joined {
		t.Fatalf("apply standalone identity: joined = %t, error = %v", joined, err)
	}
}

func TestIsClusterNodeJoined(t *testing.T) {
	db := newTestDB(t)
	joined, err := db.IsClusterNodeJoined(context.Background(), "node-a")
	if err != nil || joined {
		t.Fatalf("membership without a local registry = %t, %v; want false, nil", joined, err)
	}
	createClusterNodeTestTable(t, db)
	joined, err = db.IsClusterNodeJoined(context.Background(), "node-a")
	if err != nil || joined {
		t.Fatalf("membership before registration = %t, %v; want false, nil", joined, err)
	}
	if _, err := db.Exec(`INSERT INTO nodes (id, hostname, ip_address, public_url, version, commit_hash, status, last_heartbeat, joined_at, display_name, uptime_seconds, system_info, installation_secret_version, server_security_encryption_key_version, cookie_signing_key_version, csrf_token_secret_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, "node-a", "node-a.example.com", "192.0.2.10", "https://node-a.example.com", "1.0.0", "abc123", "healthy", time.Now().UTC(), time.Now().UTC(), "Node A", 0, `{}`, 0, 0, 0, 0); err != nil {
		t.Fatalf("insert cluster node fixture: %v", err)
	}
	joined, err = db.IsClusterNodeJoined(context.Background(), "node-a")
	if err != nil || !joined {
		t.Fatalf("membership after registration = %t, %v; want true, nil", joined, err)
	}
	if _, err := db.IsClusterNodeJoined(context.Background(), "Node A"); err == nil {
		t.Fatal("invalid node ID was accepted")
	}
}

func TestClusterNodeValidationRejectsInvalidRecords(t *testing.T) {
	valid := ClusterNodeRecord{
		ID: "node-one", Hostname: "one.example.com", PublicURL: "https://one.example.com", Status: "healthy",
		LastHeartbeat: time.Now().UTC(), JoinedAt: time.Now().UTC(), DisplayName: "Node One", SystemInfo: json.RawMessage(`{}`),
	}
	cases := []struct {
		name   string
		mutate func(*ClusterNodeRecord)
	}{
		{name: "invalid node ID", mutate: func(node *ClusterNodeRecord) { node.ID = "Node One" }},
		{name: "unsupported state", mutate: func(node *ClusterNodeRecord) { node.Status = "unknown" }},
		{name: "negative uptime", mutate: func(node *ClusterNodeRecord) { node.UptimeSeconds = -1 }},
		{name: "invalid system JSON", mutate: func(node *ClusterNodeRecord) { node.SystemInfo = json.RawMessage(`{`) }},
		{name: "missing heartbeat time", mutate: func(node *ClusterNodeRecord) { node.LastHeartbeat = time.Time{} }},
		{name: "missing joined time", mutate: func(node *ClusterNodeRecord) { node.JoinedAt = time.Time{} }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			record := valid
			test.mutate(&record)
			if err := record.Validate(); err == nil {
				t.Fatal("invalid cluster node record passed validation")
			}
		})
	}
}
