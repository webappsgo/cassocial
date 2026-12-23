package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestClusterJoinTokenHash(t *testing.T) {
	if got := HashClusterJoinToken("node_test"); got != hashToken("node_test") {
		t.Fatalf("HashClusterJoinToken() = %q, want SHA-256 %q", got, hashToken("node_test"))
	}
	if got := HashClusterJoinToken("node_test"); strings.Contains(got, "node_test") {
		t.Fatalf("token hash contains plaintext: %q", got)
	}
}

func TestGenerateClusterJoinTokenPersistsOnlyHash(t *testing.T) {
	db := newTestDB(t)
	createClusterJoinTokenTable(t, db)
	now := time.Date(2026, time.December, 20, 12, 0, 0, 0, time.UTC)
	token, record, err := db.GenerateClusterJoinToken(context.Background(), "Node2.Example.com", " Node 2 ", "admin-1", "primary", now)
	if err != nil {
		t.Fatalf("GenerateClusterJoinToken: %v", err)
	}
	if len(token) != len("node_")+32 || !strings.HasPrefix(token, "node_") {
		t.Fatalf("generated token format is invalid: %q", token)
	}
	if record.TokenHash != HashClusterJoinToken(token) || record.Hostname != "node2.example.com" || record.Label != "Node 2" {
		t.Fatalf("generated token record is invalid: %+v", record)
	}
	var storedHash string
	if err := db.QueryRowR(`SELECT token_hash FROM cluster_join_tokens WHERE id = ?`, record.ID).Scan(&storedHash); err != nil {
		t.Fatalf("read stored token hash: %v", err)
	}
	if storedHash != HashClusterJoinToken(token) || storedHash == token {
		t.Fatalf("stored token is not a hash: %q", storedHash)
	}
}

func TestClusterJoinTokenConsumeIsBoundAndOneTime(t *testing.T) {
	db := newTestDB(t)
	createClusterJoinTokenTable(t, db)
	_, err := db.ExecR(`CREATE TABLE nodes (
		id TEXT PRIMARY KEY, hostname TEXT NOT NULL, ip_address TEXT NOT NULL, public_url TEXT NOT NULL,
		version TEXT NOT NULL, commit_hash TEXT NOT NULL, status TEXT NOT NULL,
		last_heartbeat TIMESTAMP NOT NULL, joined_at TIMESTAMP NOT NULL, display_name TEXT NOT NULL,
		uptime_seconds INTEGER NOT NULL, system_info TEXT NOT NULL,
		installation_secret_version INTEGER NOT NULL, server_security_encryption_key_version INTEGER NOT NULL,
		cookie_signing_key_version INTEGER NOT NULL, csrf_token_secret_version INTEGER NOT NULL,
		learned_origins_version TIMESTAMP
	)`)
	if err != nil {
		t.Fatalf("create node fixture: %v", err)
	}
	now := time.Date(2026, time.December, 20, 12, 0, 0, 0, time.UTC)
	const raw = "node_0123456789abcdef0123456789abcdef"
	record := ClusterJoinTokenRecord{
		ID: "token-id", TokenHash: HashClusterJoinToken(raw), Hostname: "node2.example.com",
		Label: " Node 2 ", CreatedBy: "admin-1", CreatedOn: "primary",
		CreatedAt: now, ExpiresAt: now.Add(clusterJoinTokenLifetime),
	}
	if err := db.CreateClusterJoinToken(context.Background(), record); err != nil {
		t.Fatalf("CreateClusterJoinToken: %v", err)
	}
	if _, consumed, err := db.ConsumeClusterJoinToken(context.Background(), raw, "other.example.com", now.Add(time.Minute)); err != nil || consumed {
		t.Fatalf("hostname mismatch consumed token: consumed=%v err=%v", consumed, err)
	}
	consumedRecord, consumed, err := db.ConsumeClusterJoinToken(context.Background(), raw, "NODE2.EXAMPLE.COM", now.Add(time.Minute))
	if err != nil || !consumed {
		t.Fatalf("ConsumeClusterJoinToken: consumed=%v err=%v", consumed, err)
	}
	if consumedRecord.ID != record.ID || consumedRecord.UsedAt == nil || !consumedRecord.LockoutUntil.Equal(now.Add(time.Minute+clusterJoinTokenReuseLockout)) {
		t.Fatalf("consumed token record is incomplete: %+v", consumedRecord)
	}
	node := clusterJoinNodeFixture(now)
	if err := db.CompleteClusterJoinRegistration(context.Background(), record.ID, node); err != nil {
		t.Fatalf("CompleteClusterJoinRegistration: %v", err)
	}
	var usedBy string
	if err := db.QueryRowR(`SELECT used_by FROM cluster_join_tokens WHERE id = ?`, record.ID).Scan(&usedBy); err != nil || usedBy != node.ID {
		t.Fatalf("token used_by = %q, err=%v", usedBy, err)
	}
	if _, consumed, err := db.ConsumeClusterJoinToken(context.Background(), raw, record.Hostname, now.Add(2*time.Minute)); err != nil || consumed {
		t.Fatalf("reused token was accepted: consumed=%v err=%v", consumed, err)
	}
	if ok, err := db.RecordClusterJoinTokenNode(context.Background(), record.ID, "node3"); err != nil || ok {
		t.Fatalf("token node reassignment succeeded: recorded=%v err=%v", ok, err)
	}
}

func TestClusterJoinRegistrationRollsBackNodeOnTokenAssignmentFailure(t *testing.T) {
	db := newTestDB(t)
	createClusterJoinTokenTable(t, db)
	_, err := db.ExecR(`CREATE TABLE nodes (
		id TEXT PRIMARY KEY, hostname TEXT NOT NULL, ip_address TEXT NOT NULL, public_url TEXT NOT NULL,
		version TEXT NOT NULL, commit_hash TEXT NOT NULL, status TEXT NOT NULL,
		last_heartbeat TIMESTAMP NOT NULL, joined_at TIMESTAMP NOT NULL, display_name TEXT NOT NULL,
		uptime_seconds INTEGER NOT NULL, system_info TEXT NOT NULL,
		installation_secret_version INTEGER NOT NULL, server_security_encryption_key_version INTEGER NOT NULL,
		cookie_signing_key_version INTEGER NOT NULL, csrf_token_secret_version INTEGER NOT NULL,
		learned_origins_version TIMESTAMP
	)`)
	if err != nil {
		t.Fatalf("create node fixture: %v", err)
	}
	if err := db.CompleteClusterJoinRegistration(context.Background(), "missing-token", clusterJoinNodeFixture(time.Now().UTC())); err == nil {
		t.Fatal("registration succeeded for an unknown token")
	}
	var count int
	if err := db.QueryRowR(`SELECT COUNT(*) FROM nodes`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("node was not rolled back: count=%d err=%v", count, err)
	}
}

func createClusterJoinTokenTable(t *testing.T, db *DB) {
	t.Helper()
	_, err := db.ExecR(`CREATE TABLE cluster_join_tokens (
		id TEXT PRIMARY KEY,
		token_hash TEXT NOT NULL UNIQUE,
		hostname TEXT NOT NULL,
		label TEXT NOT NULL,
		created_by TEXT NOT NULL,
		created_on TEXT NOT NULL,
		created_at TIMESTAMP NOT NULL,
		expires_at TIMESTAMP NOT NULL,
		used_at TIMESTAMP,
		used_by TEXT,
		lockout_until TIMESTAMP
	)`)
	if err != nil {
		t.Fatalf("create cluster token fixture: %v", err)
	}
}

func clusterJoinNodeFixture(now time.Time) ClusterNodeRecord {
	return ClusterNodeRecord{ID: "node2", Hostname: "node2.example.com", PublicURL: "https://node2.example.com", Status: "healthy", LastHeartbeat: now, JoinedAt: now, DisplayName: "Node 2", SystemInfo: []byte(`{}`)}
}

func TestValidClusterJoinHostname(t *testing.T) {
	valid := []string{"node2.example.com", "a.example", "localhost", "xn--bcher-kva.example"}
	for _, hostname := range valid {
		if !validClusterJoinHostname(hostname) {
			t.Errorf("validClusterJoinHostname(%q) = false", hostname)
		}
	}
	invalid := []string{"", "node.example.", "-node.example", "node-.example", "node..example", "node.example:443", "https://node.example", "node_name.example"}
	for _, hostname := range invalid {
		if validClusterJoinHostname(hostname) {
			t.Errorf("validClusterJoinHostname(%q) = true", hostname)
		}
	}
}
