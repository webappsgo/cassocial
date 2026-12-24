package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func TestBeginClusterExportSnapshotRejectsUnsupportedDatabases(t *testing.T) {
	for _, db := range []*DB{nil, {Driver: "sqlite"}, {Driver: "libsql"}, {Driver: "mssql"}} {
		if snapshot, exclusions, err := db.BeginClusterExportSnapshot(context.Background()); err == nil || snapshot != nil || exclusions != nil {
			t.Errorf("BeginClusterExportSnapshot(%#v) = (%#v, %#v, %v), want unsupported error", db, snapshot, exclusions, err)
		}
	}
}

func TestSQLServerClusterExportUsesSnapshotIsolationAndDboTables(t *testing.T) {
	options := clusterExportTransactionOptions("sqlserver")
	if options.Isolation != sql.LevelSnapshot || options.ReadOnly {
		t.Fatalf("SQL Server export transaction options = %#v, want SNAPSHOT with read-only omitted", options)
	}
	if got := clusterExportRemoteName("sqlserver", "srv_config"); got != "dbo.srv_config" {
		t.Fatalf("SQL Server export table = %q, want dbo.srv_config", got)
	}
	other := clusterExportTransactionOptions("pgx")
	if other.Isolation != sql.LevelSerializable || !other.ReadOnly {
		t.Fatalf("PostgreSQL export transaction options = %#v, want read-only serializable", other)
	}
}

func TestClusterExportSnapshotRowCountsNilIsEmpty(t *testing.T) {
	var snapshot *ClusterExportSnapshot
	if counts := snapshot.RowCounts(); len(counts) != 0 {
		t.Fatalf("nil snapshot row counts = %#v, want empty", counts)
	}
}

func TestClusterExportSnapshotValidatesAndDecodesAssetRows(t *testing.T) {
	handle, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = handle.Close() }()
	tx, err := handle.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	contents := []byte("asset bytes")
	digest := sha256.Sum256(contents)
	content := fmt.Sprintf(`{"content_type":"image/png","sha256":"%x","data":"%s"}`, digest, base64.StdEncoding.EncodeToString(contents))
	snapshot := &ClusterExportSnapshot{
		tx: tx,
		configuration: []ClusterConfigEntry{
			{Key: "assets.logo.png", Value: content},
			{Key: "assets.removed.png", Value: `{"deleted":true}`},
			{Key: "server.site_name", Value: `"Cassocial"`},
		},
	}
	assets, err := snapshot.AssetFiles()
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 1 || !bytes.Equal(assets["logo.png"], contents) {
		t.Fatalf("decoded assets = %#v", assets)
	}
	deleted, err := snapshot.DeletedAssetNames()
	if err != nil || len(deleted) != 1 || deleted[0] != "removed.png" {
		t.Fatalf("decoded asset tombstones = %#v, error %v", deleted, err)
	}
	if err := snapshot.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestClusterExportSnapshotRejectsInvalidAssetRows(t *testing.T) {
	for _, entry := range []ClusterConfigEntry{
		{Key: "assets../logo.png", Value: `{"deleted":true}`},
		{Key: "assets.bad.png", Value: `{"content_type":"image/png","sha256":"00","data":"YQ=="}`},
		{Key: "assets.bad.png", Value: `{"content_type":"image/png","sha256":"00","data":"!!!"}`},
		{Key: "assets.bad.png", Value: `{"deleted":true,"extra":true}`},
	} {
		handle, err := sql.Open("sqlite", ":memory:")
		if err != nil {
			t.Fatal(err)
		}
		tx, err := handle.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
		if err != nil {
			_ = handle.Close()
			t.Fatal(err)
		}
		snapshot := &ClusterExportSnapshot{tx: tx, configuration: []ClusterConfigEntry{entry}}
		if _, err := snapshot.AssetFiles(); err == nil {
			_ = snapshot.Close()
			_ = handle.Close()
			t.Errorf("AssetFiles accepted row %#v", entry)
		}
		if err := snapshot.Close(); err != nil {
			_ = handle.Close()
			t.Fatal(err)
		}
		if err := handle.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestClusterExportSnapshotImportsAndVerifiesSQLiteRows(t *testing.T) {
	source, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = source.Close() }()
	if _, err := source.Exec(`CREATE TABLE srv_learned_origins (
		host TEXT PRIMARY KEY, scheme TEXT NOT NULL, first_seen INTEGER NOT NULL,
		observed_at INTEGER NOT NULL, source TEXT NOT NULL
	)`); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Exec(`INSERT INTO srv_learned_origins (host, scheme, first_seen, observed_at, source)
		VALUES ('example.test', 'https', 10, 20, 'trusted_proxy')`); err != nil {
		t.Fatal(err)
	}
	oldKey := bytes.Repeat([]byte{0x11}, 32)
	newKey := bytes.Repeat([]byte{0x22}, 32)
	encrypted, err := encryptTOTPSecret("cluster secret", oldKey)
	if err != nil {
		t.Fatal(err)
	}
	deleted, err := encryptTOTPSecret(clusterSecretDeleteMarker, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.Exec(`CREATE TABLE srv_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TIMESTAMP) `); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Exec(`INSERT INTO srv_settings (key, value, updated_at) VALUES ('encrypted', ?, CURRENT_TIMESTAMP)`, encrypted); err != nil {
		t.Fatal(err)
	}
	sourceTx, err := source.BeginTx(context.Background(), &sql.TxOptions{Isolation: sql.LevelSerializable, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := &ClusterExportSnapshot{
		tx:        sourceTx,
		backupDir: filepath.Join(t.TempDir(), "backups"),
		tables: map[string]ClusterExportTable{
			"learned_origins": {SQLiteName: "learned_origins", RemoteName: "srv_learned_origins", Destination: "server.db"},
			"settings":        {SQLiteName: "settings", RemoteName: "srv_settings", Destination: "server.db"},
		},
		counts: map[string]int64{"learned_origins": 1, "settings": 1},
		secrets: []ClusterSecretEntry{
			{Key: "server.token", ValueEnc: encrypted, Version: 1},
			{Key: "server.deleted", ValueEnc: deleted, Version: 2},
		},
	}
	defer func() { _ = snapshot.Close() }()
	secrets, err := snapshot.DecryptedSecrets(oldKey)
	if err != nil || secrets["server.token"] != "cluster secret" || len(secrets) != 1 {
		t.Fatalf("DecryptedSecrets = (%#v, %v)", secrets, err)
	}
	localDir := t.TempDir()
	serverPath := filepath.Join(localDir, "server.db")
	counts, err := snapshot.ImportToSQLite(context.Background(), serverPath, oldKey, newKey)
	if err != nil {
		t.Fatalf("ImportToSQLite: %v", err)
	}
	if counts["learned_origins"] != 1 {
		t.Fatalf("imported count = %d, want 1", counts["learned_origins"])
	}
	if counts["settings"] != 1 {
		t.Fatalf("imported settings count = %d, want 1", counts["settings"])
	}
	local, err := ConnectWithDBDir("sqlite", serverPath, "", "", filepath.Join(localDir, "backups"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = local.Close() }()
	var host, scheme, origin string
	if err := local.QueryRow(`SELECT host, scheme, source FROM learned_origins`).Scan(&host, &scheme, &origin); err != nil {
		t.Fatal(err)
	}
	if host != "example.test" || scheme != "https" || origin != "trusted_proxy" {
		t.Fatalf("imported row = (%q, %q, %q)", host, scheme, origin)
	}
	var reencrypted string
	if err := local.QueryRow(`SELECT value FROM settings WHERE key = 'encrypted'`).Scan(&reencrypted); err != nil {
		t.Fatal(err)
	}
	if plaintext, err := decryptTOTPSecret(reencrypted, newKey); err != nil || plaintext != "cluster secret" {
		t.Fatalf("decrypt standalone value = (%q, %v)", plaintext, err)
	}
	if _, err := decryptTOTPSecret(reencrypted, oldKey); err == nil {
		t.Fatal("standalone encrypted value still decrypts with the cluster key")
	}
}

func TestClusterExportSnapshotImportCountMismatchRollsBackDestination(t *testing.T) {
	source, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = source.Close() }()
	if _, err := source.Exec(`CREATE TABLE srv_learned_origins (host TEXT PRIMARY KEY, scheme TEXT NOT NULL, first_seen INTEGER NOT NULL, observed_at INTEGER NOT NULL, source TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Exec(`INSERT INTO srv_learned_origins VALUES ('example.test', 'https', 10, 20, 'trusted_proxy')`); err != nil {
		t.Fatal(err)
	}
	sourceTx, err := source.BeginTx(context.Background(), &sql.TxOptions{Isolation: sql.LevelSerializable, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	localDir := t.TempDir()
	snapshot := &ClusterExportSnapshot{
		tx:        sourceTx,
		backupDir: filepath.Join(localDir, "backups"),
		tables: map[string]ClusterExportTable{
			"learned_origins": {SQLiteName: "learned_origins", RemoteName: "srv_learned_origins", Destination: "server.db"},
		},
		counts: map[string]int64{"learned_origins": 2},
	}
	defer func() { _ = snapshot.Close() }()
	serverPath := filepath.Join(localDir, "server.db")
	local, err := ConnectWithDBDir("sqlite", serverPath, "", "", snapshot.backupDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := local.EnsureSchema(); err != nil {
		_ = local.Close()
		t.Fatal(err)
	}
	if err := local.RecordLearnedOrigin("existing.test", "https", time.Now()); err != nil {
		_ = local.Close()
		t.Fatal(err)
	}
	if err := local.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := snapshot.ImportToSQLite(context.Background(), serverPath, bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 32)); err == nil || !strings.Contains(err.Error(), "row count mismatch") {
		t.Fatalf("ImportToSQLite mismatch error = %v, want row count mismatch", err)
	}
	local, err = ConnectWithDBDir("sqlite", serverPath, "", "", snapshot.backupDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = local.Close() }()
	var retained int
	if err := local.QueryRow(`SELECT COUNT(*) FROM learned_origins WHERE host = 'existing.test'`).Scan(&retained); err != nil {
		t.Fatal(err)
	}
	if retained != 1 {
		t.Fatalf("pre-import destination row count after mismatch = %d, want 1", retained)
	}
}

func TestClusterExportInventoryMatchesTableOwnershipAndDestinations(t *testing.T) {
	for _, name := range []string{
		"admins", "users", "server_roles", "tokens", "password_resets", "password_history",
		"email_verifications", "totp_secrets", "webauthn_challenges", "reauth_proofs",
		"partial_sessions", "recovery_keys", "recovery_acknowledgements", "passkeys",
		"webauthn_users", "trusted_devices", "user_sessions", "custom_domains",
		"custom_domain_audit", "invites", "admin_preferences", "user_preferences",
		"user_consents", "privacy_requests", "privacy_subjects", "privacy_cleanup_outbox", "breach_notifications",
		"user_activations",
	} {
		if !userTables[name] {
			t.Errorf("canonical user table %q is absent from the ownership registry", name)
		}
	}
	for _, name := range []string{
		"delivery_views", "security_allowlist", "app_secrets", "app_secret_revocations",
		"learned_origins", "update_check_state", "security_reports", "security_thanks",
		"security_pgp_key_metadata", "compliance_breaches", "compliance_breach_events",
		"compliance_reports", "captcha_challenges", "agents", "agent_metrics", "agent_instructions",
	} {
		if !serverTables[name] {
			t.Errorf("canonical server table %q is absent from the ownership registry", name)
		}
	}
	tables, exclusions := ClusterExportInventory()
	byName := make(map[string]ClusterExportTable, len(tables))
	for _, table := range tables {
		if table.SQLiteName == "" || table.RemoteName == "" || table.Destination == "" {
			t.Fatalf("incomplete export table: %#v", table)
		}
		if _, exists := byName[table.SQLiteName]; exists {
			t.Fatalf("duplicate SQLite export table %q", table.SQLiteName)
		}
		byName[table.SQLiteName] = table
	}
	for name := range userTables {
		_, nonExportable := nonExportableUserTables[name]
		if clusterOnlyExportTables[name] || nonExportable || name == "config" || name == "config_meta" || name == "server_admins" {
			if _, exists := byName[name]; exists {
				t.Errorf("non-table export %q was included", name)
			}
			continue
		}
		table, exists := byName[name]
		if !exists || table.RemoteName != "usr_"+name || table.Destination != "users.db" {
			t.Errorf("user table %q has incorrect export mapping: %#v", name, table)
		}
	}
	for name := range serverTables {
		_, nonExportable := nonExportableProjectTables[name]
		if clusterOnlyExportTables[name] || nonExportable || name == "config" || name == "config_meta" || name == "srv_secrets" {
			if _, exists := byName[name]; exists {
				t.Errorf("non-table export %q was included", name)
			}
			continue
		}
		table, exists := byName[name]
		remoteName := "srv_" + name
		if strings.HasPrefix(name, "srv_") {
			remoteName = name
		}
		if !exists || table.RemoteName != remoteName || table.Destination != "server.db" {
			t.Errorf("server table %q has incorrect export mapping: %#v", name, table)
		}
	}
	if len(byName) != len(userTables)+len(serverTables)-len(clusterOnlyExportTables)-len(nonExportableProjectTables)-len(nonExportableUserTables)-4 {
		t.Fatalf("export inventory has %d tables; ownership registry implies %d", len(byName), len(userTables)+len(serverTables)-len(clusterOnlyExportTables)-len(nonExportableProjectTables)-len(nonExportableUserTables)-4)
	}

	excluded := make(map[string]string, len(exclusions))
	for _, entry := range exclusions {
		excluded[entry.RemoteName] = entry.Destination
	}
	for _, name := range []string{"nodes", "cluster_join_tokens", "srv_cluster_state", "outbox", "replica_acks", "secret_audit"} {
		remoteName := name
		if !strings.HasPrefix(name, "srv_") {
			remoteName = "srv_" + name
		}
		if got := excluded[remoteName]; !strings.HasPrefix(got, "none") {
			t.Errorf("cluster-only table %s destination = %q", remoteName, got)
		}
	}
	for remoteName, destination := range map[string]string{
		"srv_config": "server.yml", "srv_config_meta": "server.yml",
		"srv_secrets": "secrets.yml", "assets.*": "{data_dir}/assets/",
		"srv_agents":                  "none (optional feature not implemented)",
		"srv_agent_metrics":           "none (optional feature not implemented)",
		"srv_agent_instructions":      "none (optional feature not implemented)",
		"srv_cluster_nodes":           "none (legacy table; current cluster state uses nodes)",
		"srv_ip_allowlist":            "none (legacy table migrated to security_allowlist)",
		"usr_privacy_subjects_legacy": "none (legacy subject mappings are copied to privacy_subjects)",
		"usr_passkey_challenges":      "none (legacy challenges are migrated to webauthn_challenges)",
		"usr_user_data_requests":      "none (legacy requests are migrated to privacy_requests)",
		"usr_user_reauth_proofs":      "none (legacy proofs are migrated to reauth_proofs)",
		"usr_two_factor_backup_codes": "none (legacy table; current recovery keys replace backup codes)",
	} {
		if got := excluded[remoteName]; got != destination {
			t.Errorf("excluded %s destination = %q, want %q", remoteName, got, destination)
		}
	}
}
