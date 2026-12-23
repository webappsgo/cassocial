package store

import (
	"context"
	"testing"
	"time"
)

func TestPruneStaleClusterNodesRemovesOnlyOldNonPrimaryNodes(t *testing.T) {
	db := newClusterPruneTestDB(t)
	now := time.Date(2026, time.December, 21, 18, 0, 0, 0, time.UTC)
	if _, err := db.writeDB.Exec(`INSERT INTO srv_cluster_state (key, node_id, value) VALUES ('cluster.primary', '', '{"node_id":"node-a","epoch":2}')`); err != nil {
		t.Fatal(err)
	}
	insertPruneTestNode(t, db, "node-a", now.Add(-3*time.Hour), 1, 1, 1)
	insertPruneTestNode(t, db, "node-b", now.Add(-2*time.Hour), 2, 1, 3)
	insertPruneTestNode(t, db, "node-c", now.Add(-30*time.Second), 1, 1, 1)
	for name, version := range map[string]int64{"installation_secret": 4, "cookie_signing_key": 1, "csrf_token_secret": 5} {
		if _, err := db.writeDB.Exec(`INSERT INTO srv_app_secrets (name, version) VALUES (?, ?)`, name, version); err != nil {
			t.Fatal(err)
		}
	}
	pruned, err := db.PruneStaleClusterNodes(context.Background(), "node-a", time.Hour, now)
	if err != nil {
		t.Fatalf("PruneStaleClusterNodes: %v", err)
	}
	if len(pruned) != 1 || pruned[0].ID != "node-b" || !pruned[0].LastHeartbeat.Equal(now.Add(-2*time.Hour)) {
		t.Fatalf("pruned nodes = %#v", pruned)
	}
	var remaining int
	if err := db.writeDB.QueryRow(`SELECT COUNT(*) FROM srv_nodes WHERE id = 'node-b'`).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("stale node count = %d, %v", remaining, err)
	}
	if err := db.writeDB.QueryRow(`SELECT COUNT(*) FROM srv_nodes`).Scan(&remaining); err != nil || remaining != 2 {
		t.Fatalf("remaining node count = %d, %v", remaining, err)
	}
	var revocations, auditEvents int
	if err := db.writeDB.QueryRow(`SELECT COUNT(*) FROM srv_app_secret_revocations WHERE node_id = 'node-b'`).Scan(&revocations); err != nil || revocations != 5 {
		t.Fatalf("revocation count = %d, %v; want 5 reported/current versions", revocations, err)
	}
	if err := db.writeDB.QueryRow(`SELECT COUNT(*) FROM srv_audit_log WHERE action = 'cluster.node_pruned' AND resource_id = 'node-b'`).Scan(&auditEvents); err != nil || auditEvents != 1 {
		t.Fatalf("prune audit count = %d, %v", auditEvents, err)
	}
}

func TestPruneStaleClusterNodesOnlyRunsOnRecordedPrimary(t *testing.T) {
	db := newClusterPruneTestDB(t)
	now := time.Now().UTC()
	if _, err := db.writeDB.Exec(`INSERT INTO srv_cluster_state (key, node_id, value) VALUES ('cluster.primary', '', '{"node_id":"node-a","epoch":2}')`); err != nil {
		t.Fatal(err)
	}
	insertPruneTestNode(t, db, "node-b", now.Add(-2*time.Hour), 1, 1, 1)
	pruned, err := db.PruneStaleClusterNodes(context.Background(), "node-b", time.Hour, now)
	if err != nil || len(pruned) != 0 {
		t.Fatalf("non-primary prune = %#v, %v", pruned, err)
	}
	if _, err := db.PruneStaleClusterNodes(context.Background(), "node-a", 0, now); err != nil {
		t.Fatalf("disabled pruning: %v", err)
	}
	var count int
	if err := db.writeDB.QueryRow(`SELECT COUNT(*) FROM srv_nodes`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("node count after skipped prune = %d, %v", count, err)
	}
}

func newClusterPruneTestDB(t *testing.T) *DB {
	t.Helper()
	db, err := Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	db.Driver = "postgres"
	db.userWrite = nil
	statements := []string{
		`CREATE TABLE srv_cluster_state (key TEXT NOT NULL, node_id TEXT NOT NULL, value BLOB NOT NULL, updated_at TIMESTAMP, PRIMARY KEY(key, node_id))`,
		`CREATE TABLE srv_nodes (id TEXT PRIMARY KEY, last_heartbeat TIMESTAMP NOT NULL, installation_secret_version INTEGER NOT NULL, cookie_signing_key_version INTEGER NOT NULL, csrf_token_secret_version INTEGER NOT NULL)`,
		`CREATE TABLE srv_app_secrets (name TEXT PRIMARY KEY, version INTEGER NOT NULL)`,
		`CREATE TABLE srv_app_secret_revocations (name TEXT NOT NULL, version INTEGER NOT NULL, node_id TEXT NOT NULL, revoked_at TEXT NOT NULL, PRIMARY KEY(name, version, node_id))`,
		`CREATE TABLE srv_audit_log (id TEXT PRIMARY KEY, action TEXT NOT NULL, resource_type TEXT, resource_id TEXT, metadata TEXT, created_at TIMESTAMP)`,
	}
	for _, statement := range statements {
		if _, err := db.writeDB.Exec(statement); err != nil {
			t.Fatalf("create cluster prune test table: %v", err)
		}
	}
	return db
}

func insertPruneTestNode(t *testing.T, db *DB, id string, lastHeartbeat time.Time, installation, cookie, csrf int64) {
	t.Helper()
	_, err := db.writeDB.Exec(`INSERT INTO srv_nodes (id, last_heartbeat, installation_secret_version, cookie_signing_key_version, csrf_token_secret_version) VALUES (?, ?, ?, ?, ?)`, id, db.BindTime(lastHeartbeat), installation, cookie, csrf)
	if err != nil {
		t.Fatal(err)
	}
}
