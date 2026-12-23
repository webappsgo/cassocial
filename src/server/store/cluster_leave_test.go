package store

import (
	"context"
	"encoding/json"
	"testing"
)

func TestRemoveClusterNodeSelfHandsOffPrimaryAndRecordsRevocations(t *testing.T) {
	db := newClusterLeaveTestDB(t)
	if _, err := db.writeDB.Exec(`INSERT INTO srv_nodes (id, status, installation_secret_version, cookie_signing_key_version, csrf_token_secret_version) VALUES
		('node-a', 'healthy', 1, 0, 3), ('node-b', 'healthy', 2, 1, 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.writeDB.Exec(`INSERT INTO srv_cluster_state (key, node_id, value) VALUES ('cluster.primary', '', '{"node_id":"node-a","epoch":7}')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.writeDB.Exec(`INSERT INTO srv_app_secrets (name, value, version, updated_at) VALUES
		('installation_secret', 'x', 2, '2026-12-21T00:00:00Z'),
		('cookie_signing_key', 'x', 1, '2026-12-21T00:00:00Z'),
		('csrf_token_secret', 'x', 2, '2026-12-21T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if err := db.RemoveClusterNodeSelf(context.Background(), "node-a"); err != nil {
		t.Fatal(err)
	}
	var primaryJSON string
	if err := db.writeDB.QueryRow(`SELECT value FROM srv_cluster_state WHERE key = 'cluster.primary' AND node_id = ''`).Scan(&primaryJSON); err != nil {
		t.Fatal(err)
	}
	var primary clusterPrimaryValue
	if err := json.Unmarshal([]byte(primaryJSON), &primary); err != nil {
		t.Fatal(err)
	}
	if primary.NodeID != "node-b" || primary.Epoch != 8 {
		t.Fatalf("primary = %+v, want node-b at epoch 8", primary)
	}
	var remaining int
	if err := db.writeDB.QueryRow(`SELECT COUNT(*) FROM srv_nodes WHERE id = 'node-a'`).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("leaving node count = %d, %v; want 0", remaining, err)
	}
	rows, err := db.writeDB.Query(`SELECT name, version FROM srv_app_secret_revocations WHERE node_id = 'node-a' ORDER BY name, version`)
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		name    string
		version int64
	}{{"cookie_signing_key", 1}, {"csrf_token_secret", 3}, {"installation_secret", 1}, {"installation_secret", 2}}
	for i, expected := range want {
		if !rows.Next() {
			t.Fatalf("missing revocation %d: %s version %d", i, expected.name, expected.version)
		}
		var name string
		var version int64
		if err := rows.Scan(&name, &version); err != nil {
			t.Fatal(err)
		}
		if name != expected.name || version != expected.version {
			t.Errorf("revocation %d = %s version %d, want %s version %d", i, name, version, expected.name, expected.version)
		}
	}
	if rows.Next() {
		t.Error("unexpected extra revocation")
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	var action, resourceID string
	if err := db.writeDB.QueryRow(`SELECT action, resource_id FROM srv_audit_log WHERE action = 'cluster.node_removed'`).Scan(&action, &resourceID); err != nil {
		t.Fatal(err)
	}
	if action != "cluster.node_removed" || resourceID != "node-a" {
		t.Fatalf("audit = %s/%s", action, resourceID)
	}
}

func TestRemoveClusterNodeSelfDeletesPrimaryWhenNoSuccessor(t *testing.T) {
	db := newClusterLeaveTestDB(t)
	if _, err := db.writeDB.Exec(`INSERT INTO srv_nodes (id, status) VALUES ('node-a', 'healthy')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.writeDB.Exec(`INSERT INTO srv_cluster_state (key, node_id, value) VALUES ('cluster.primary', '', '{"node_id":"node-a","epoch":1}')`); err != nil {
		t.Fatal(err)
	}
	if err := db.RemoveClusterNodeSelf(context.Background(), "node-a"); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := db.writeDB.QueryRow(`SELECT COUNT(*) FROM srv_cluster_state WHERE key = 'cluster.primary' AND node_id = ''`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("primary row count = %d, %v; want 0", count, err)
	}
}

func TestRemoveClusterNodeSelfRollsBackRemovalWhenAuditFails(t *testing.T) {
	db := newClusterLeaveTestDB(t)
	if _, err := db.writeDB.Exec(`INSERT INTO srv_nodes (id, status, installation_secret_version) VALUES
		('node-a', 'healthy', 2), ('node-b', 'healthy', 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.writeDB.Exec(`INSERT INTO srv_cluster_state (key, node_id, value) VALUES ('cluster.primary', '', '{"node_id":"node-a","epoch":7}')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.writeDB.Exec(`INSERT INTO srv_app_secrets (name, value, version, updated_at) VALUES ('installation_secret', 'x', 3, '2026-12-21T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.writeDB.Exec(`CREATE TRIGGER reject_cluster_removal_audit BEFORE INSERT ON srv_audit_log BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	if err := db.RemoveClusterNodeSelf(context.Background(), "node-a"); err == nil {
		t.Fatal("removal succeeded although its audit write failed")
	}
	var nodes, revocations int
	if err := db.writeDB.QueryRow(`SELECT COUNT(*) FROM srv_nodes WHERE id = 'node-a'`).Scan(&nodes); err != nil {
		t.Fatal(err)
	}
	if err := db.writeDB.QueryRow(`SELECT COUNT(*) FROM srv_app_secret_revocations WHERE node_id = 'node-a'`).Scan(&revocations); err != nil {
		t.Fatal(err)
	}
	if nodes != 1 || revocations != 0 {
		t.Fatalf("after rollback: node rows=%d revocations=%d; want 1 and 0", nodes, revocations)
	}
	var primary string
	if err := db.writeDB.QueryRow(`SELECT value FROM srv_cluster_state WHERE key = 'cluster.primary' AND node_id = ''`).Scan(&primary); err != nil {
		t.Fatal(err)
	}
	if primary != `{"node_id":"node-a","epoch":7}` {
		t.Fatalf("primary after rollback = %s, want original primary unchanged", primary)
	}
}

func TestRemoveClusterNodeSelfRejectsInvalidNodeID(t *testing.T) {
	db := newClusterLeaveTestDB(t)
	if err := db.RemoveClusterNodeSelf(context.Background(), "../node"); err == nil {
		t.Fatal("invalid node ID was accepted")
	}
}

func newClusterLeaveTestDB(t *testing.T) *DB {
	t.Helper()
	db := newTestDB(t)
	db.Driver = "postgres"
	db.userWrite = nil
	for _, statement := range []string{
		`CREATE TABLE srv_nodes (id TEXT PRIMARY KEY, status TEXT NOT NULL, installation_secret_version BIGINT NOT NULL DEFAULT 0, cookie_signing_key_version BIGINT NOT NULL DEFAULT 0, csrf_token_secret_version BIGINT NOT NULL DEFAULT 0)`,
		`CREATE TABLE srv_cluster_state (key TEXT NOT NULL, node_id TEXT NOT NULL DEFAULT '', value TEXT NOT NULL, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY (key, node_id))`,
		`CREATE TABLE srv_app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, version BIGINT NOT NULL DEFAULT 1, updated_at TEXT NOT NULL)`,
		`CREATE TABLE srv_app_secret_revocations (name TEXT NOT NULL, version BIGINT NOT NULL, node_id TEXT NOT NULL, revoked_at TEXT NOT NULL, PRIMARY KEY (name, version, node_id))`,
		`CREATE TABLE srv_audit_log (id TEXT PRIMARY KEY, action TEXT NOT NULL, resource_type TEXT, resource_id TEXT, metadata TEXT, created_at TIMESTAMP NOT NULL)`,
	} {
		if _, err := db.writeDB.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	return db
}
