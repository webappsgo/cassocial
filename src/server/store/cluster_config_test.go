package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestListClusterConfigAndEncryptedSecrets(t *testing.T) {
	handle, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = handle.Close() }()
	if _, err := handle.Exec(`CREATE TABLE srv_config (key TEXT PRIMARY KEY, value TEXT NOT NULL, revision INTEGER NOT NULL, updated_by TEXT NOT NULL, updated_at TIMESTAMP NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`CREATE TABLE srv_secrets (key TEXT PRIMARY KEY, value_enc TEXT NOT NULL, version INTEGER NOT NULL, updated_at TIMESTAMP NOT NULL, updated_by TEXT NOT NULL)`,
		`CREATE TABLE srv_secret_audit (key TEXT NOT NULL, version INTEGER NOT NULL, node_id TEXT NOT NULL, created_at TIMESTAMP NOT NULL, delivered_at TIMESTAMP, PRIMARY KEY (key, version))`,
	} {
		if _, err := handle.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := handle.Exec(`INSERT INTO srv_config VALUES ('a.key', '1', 2, 'node:a', '2026-12-21 12:00:00'), ('z.key', 'true', 1, 'admin', '2026-12-21 12:01:00')`); err != nil {
		t.Fatal(err)
	}
	if _, err := handle.Exec(`INSERT INTO srv_secrets VALUES ('server.token', 'enc:v1:opaque', 3, '2026-12-21 12:00:00', 'node:a')`); err != nil {
		t.Fatal(err)
	}
	db := &DB{writeDB: handle, Driver: "pgx"}
	configuration, err := db.ListClusterConfigEntries()
	if err != nil {
		t.Fatalf("ListClusterConfigEntries: %v", err)
	}
	if len(configuration) != 2 || configuration[0].Key != "a.key" || configuration[0].Revision != 2 || configuration[1].Key != "z.key" {
		t.Fatalf("shared configuration = %#v", configuration)
	}
	if configuration[0].UpdatedAt.IsZero() {
		t.Fatal("shared configuration timestamp was not read")
	}
	secrets, err := db.ListClusterSecretEntries()
	if err != nil {
		t.Fatalf("ListClusterSecretEntries: %v", err)
	}
	if len(secrets) != 1 || secrets[0].Key != "server.token" || secrets[0].ValueEnc != "enc:v1:opaque" || secrets[0].Version != 3 || secrets[0].UpdatedBy != "node:a" {
		t.Fatalf("shared secrets = %#v", secrets)
	}
	if secrets[0].UpdatedAt.Before(time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)) {
		t.Fatalf("secret timestamp = %s", secrets[0].UpdatedAt)
	}
	snapshotTx, err := handle.BeginTx(context.Background(), &sql.TxOptions{Isolation: sql.LevelSerializable, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	snapshotConfig, err := readClusterConfigEntries(context.Background(), snapshotTx, "pgx")
	if err != nil {
		_ = snapshotTx.Rollback()
		t.Fatalf("readClusterConfigEntries: %v", err)
	}
	snapshotSecrets, err := readClusterSecretEntries(context.Background(), snapshotTx, "pgx")
	if err != nil {
		_ = snapshotTx.Rollback()
		t.Fatalf("readClusterSecretEntries: %v", err)
	}
	if err := snapshotTx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if len(snapshotConfig) != 2 || len(snapshotSecrets) != 1 || snapshotSecrets[0].ValueEnc != secrets[0].ValueEnc {
		t.Fatalf("snapshot configuration/secrets = (%#v, %#v)", snapshotConfig, snapshotSecrets)
	}
}

func TestInitializeAndWriteClusterSecrets(t *testing.T) {
	handle, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = handle.Close() }()
	for _, statement := range []string{
		`CREATE TABLE srv_secrets (key TEXT PRIMARY KEY, value_enc TEXT NOT NULL, version INTEGER NOT NULL, updated_at TIMESTAMP NOT NULL, updated_by TEXT NOT NULL)`,
		`CREATE TABLE srv_secret_audit (key TEXT NOT NULL, version INTEGER NOT NULL, node_id TEXT NOT NULL, created_at TIMESTAMP NOT NULL, delivered_at TIMESTAMP, PRIMARY KEY (key, version))`,
	} {
		if _, err := handle.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	db := &DB{writeDB: handle, Driver: "pgx"}
	key := []byte("0123456789abcdef0123456789abcdef")
	seeded, err := db.InitializeClusterSecrets(context.Background(), map[string]string{
		"server.token":                   "initial-token",
		"server.security.encryption_key": "must-not-be-seeded",
		"server.database.password":       "node-local-password",
	}, key, "node-a")
	if err != nil || !seeded {
		t.Fatalf("InitializeClusterSecrets() = %v, %v; want true, nil", seeded, err)
	}
	entries, err := db.ListClusterSecretEntries()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Key != "server.token" || entries[0].ValueEnc == "initial-token" {
		t.Fatalf("seeded entries = %#v", entries)
	}
	plain, err := decryptTOTPSecret(entries[0].ValueEnc, key)
	if err != nil || plain != "initial-token" {
		t.Fatalf("decrypted seeded secret = %q, %v", plain, err)
	}
	version, err := db.WriteClusterSecret(context.Background(), "server.token", "rotated-token", key, "node:node-a")
	if err != nil || version != 2 {
		t.Fatalf("WriteClusterSecret() = %d, %v; want 2, nil", version, err)
	}
	currentVersion, err := db.ClusterSecretVersion(context.Background())
	if err != nil || currentVersion != version {
		t.Fatalf("ClusterSecretVersion() = %d, %v; want %d, nil", currentVersion, err, version)
	}
	entries, err = db.ListClusterSecretEntries()
	if err != nil || len(entries) != 1 {
		t.Fatalf("ListClusterSecretEntries() = %#v, %v", entries, err)
	}
	plain, err = decryptTOTPSecret(entries[0].ValueEnc, key)
	if err != nil || plain != "rotated-token" || entries[0].Version != version || entries[0].UpdatedBy != "node:node-a" {
		t.Fatalf("updated secret = %#v, plaintext %q, err %v", entries[0], plain, err)
	}
	deletedVersion, err := db.DeleteClusterSecret(context.Background(), "server.token", key, "node:node-a")
	if err != nil || deletedVersion != 3 {
		t.Fatalf("DeleteClusterSecret() = %d, %v; want 3, nil", deletedVersion, err)
	}
	values, err := db.DecryptedClusterSecrets(key)
	if err != nil || len(values) != 0 {
		t.Fatalf("DecryptedClusterSecrets() after delete = %#v, %v", values, err)
	}
	audits, err := db.PendingClusterSecretAudits(context.Background())
	if err != nil || len(audits) != 3 {
		t.Fatalf("PendingClusterSecretAudits() = %#v, %v; want three durable events", audits, err)
	}
	for _, event := range audits {
		if event.Key != "server.token" || event.NodeID != "node-a" || event.Version < 1 {
			t.Fatalf("pending audit event = %#v", event)
		}
		if err := db.MarkClusterSecretAuditDelivered(context.Background(), event.Key, event.Version); err != nil {
			t.Fatal(err)
		}
	}
	audits, err = db.PendingClusterSecretAudits(context.Background())
	if err != nil || len(audits) != 0 {
		t.Fatalf("pending audits after delivery = %#v, %v", audits, err)
	}
	seeded, err = db.InitializeClusterSecrets(context.Background(), map[string]string{"server.token": "stale"}, key, "node-a")
	if err != nil || seeded {
		t.Fatalf("repeated InitializeClusterSecrets() = %v, %v; want false, nil", seeded, err)
	}
}

func TestClusterEncryptionKeyRotationHandoffIsAtomicAndConverges(t *testing.T) {
	handle, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = handle.Close() }()
	for _, statement := range []string{
		`CREATE TABLE srv_app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1, updated_at TEXT NOT NULL)`,
		`CREATE TABLE srv_secrets (key TEXT PRIMARY KEY, value_enc TEXT NOT NULL, version INTEGER NOT NULL, updated_at TIMESTAMP NOT NULL, updated_by TEXT NOT NULL)`,
		`CREATE TABLE srv_secret_audit (key TEXT NOT NULL, version INTEGER NOT NULL, node_id TEXT NOT NULL, created_at TIMESTAMP NOT NULL, delivered_at TIMESTAMP, PRIMARY KEY (key, version))`,
		`CREATE TABLE nodes (id TEXT PRIMARY KEY, status TEXT NOT NULL, server_security_encryption_key_version INTEGER NOT NULL)`,
		`INSERT INTO nodes VALUES ('node-a', 'healthy', 4), ('node-b', 'offline', 2)`,
	} {
		if _, err := handle.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	db := &DB{writeDB: handle, Driver: "pgx"}
	oldKey := []byte("0123456789abcdef0123456789abcdef")
	newKey := []byte("abcdef0123456789abcdef0123456789")
	if _, err := db.WriteClusterSecret(context.Background(), "server.token", "shared-token", oldKey, "node:node-a"); err != nil {
		t.Fatal(err)
	}
	if err := db.PutAppSecretsAndEncryptionKeyRotationAtomically(map[string]string{"encryption_key_previous": "wrapped-old", "rotation_state": "pending"}, oldKey, newKey, 4, "node-a"); err != nil {
		t.Fatalf("persist rotation handoff: %v", err)
	}
	handoff, version, err := db.ClusterEncryptionKeyRotation(oldKey)
	if err != nil || version != 4 || !bytes.Equal(handoff, newKey) {
		t.Fatalf("read handoff = version %d, key match %t, error %v", version, bytes.Equal(handoff, newKey), err)
	}
	values, err := db.DecryptedClusterSecrets(oldKey)
	if err != nil || values["server.token"] != "shared-token" || len(values) != 1 {
		t.Fatalf("decrypted shared values = %#v, %v", values, err)
	}
	if err := db.ReencryptClusterSecrets(oldKey, newKey, "node-a"); err != nil {
		t.Fatal(err)
	}
	values, err = db.DecryptedClusterSecrets(newKey)
	if err != nil || values["server.token"] != "shared-token" {
		t.Fatalf("shared values after re-encryption = %#v, %v", values, err)
	}
	completed, err := db.CompleteClusterEncryptionKeyRotation(4)
	if err != nil || !completed {
		t.Fatalf("complete handoff = %t, %v", completed, err)
	}
	if _, _, err := db.ClusterEncryptionKeyRotation(oldKey); err != sql.ErrNoRows {
		t.Fatalf("handoff remains after convergence: %v", err)
	}
}

func TestWriteClusterConfigEntryUsesPerKeyCASAndGlobalVersion(t *testing.T) {
	handle, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = handle.Close() }()
	for _, statement := range []string{
		`CREATE TABLE srv_config (key TEXT PRIMARY KEY, value TEXT NOT NULL, revision INTEGER NOT NULL, updated_by TEXT NOT NULL, updated_at TIMESTAMP NOT NULL)`,
		`CREATE TABLE srv_config_meta (id INTEGER PRIMARY KEY, version INTEGER NOT NULL, updated_at TIMESTAMP NOT NULL)`,
	} {
		if _, err := handle.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	db := &DB{writeDB: handle, Driver: "pgx"}
	ctx := context.Background()
	revision, err := db.WriteClusterConfigEntry(ctx, "site.name", "First", nil, "admin")
	if err != nil || revision != 1 {
		t.Fatalf("insert shared setting = revision %d, %v", revision, err)
	}
	expected := int64(1)
	revision, err = db.WriteClusterConfigEntry(ctx, "site.name", "Second", &expected, "node:node-a")
	if err != nil || revision != 2 {
		t.Fatalf("update shared setting = revision %d, %v", revision, err)
	}
	if _, err := db.WriteClusterConfigEntry(ctx, "site.name", "Stale", &expected, "admin"); !errors.Is(err, ErrClusterConfigConflict) {
		t.Fatalf("stale update error = %v, want conflict", err)
	}
	if _, err := db.WriteClusterConfigEntry(ctx, "site.name", "Duplicate", nil, "admin"); !errors.Is(err, ErrClusterConfigConflict) {
		t.Fatalf("duplicate insert error = %v, want conflict", err)
	}
	var value string
	var currentRevision, globalVersion int64
	if err := db.QueryRowR(`SELECT value, revision FROM config WHERE key = ?`, "site.name").Scan(&value, &currentRevision); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowR(`SELECT version FROM config_meta WHERE id = 1`).Scan(&globalVersion); err != nil {
		t.Fatal(err)
	}
	if value != "Second" || currentRevision != 2 || globalVersion != 2 {
		t.Fatalf("persisted value=%q revision=%d global version=%d", value, currentRevision, globalVersion)
	}
	version, err := db.ClusterConfigVersion(ctx)
	if err != nil || version != globalVersion {
		t.Fatalf("ClusterConfigVersion() = %d, %v; want %d", version, err, globalVersion)
	}
}

func TestWriteClusterAssetEntriesUseRevisionCASAndTombstones(t *testing.T) {
	handle, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = handle.Close() }()
	for _, statement := range []string{
		`CREATE TABLE srv_config (key TEXT PRIMARY KEY, value TEXT NOT NULL, revision INTEGER NOT NULL, updated_by TEXT NOT NULL, updated_at TIMESTAMP NOT NULL)`,
		`CREATE TABLE srv_config_meta (id INTEGER PRIMARY KEY, version INTEGER NOT NULL, updated_at TIMESTAMP NOT NULL)`,
	} {
		if _, err := handle.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	db := &DB{writeDB: handle, Driver: "pgx"}
	ctx := context.Background()
	contents := []byte("image bytes")
	revision, err := db.WriteClusterAssetEntry(ctx, "logo.png", "image/png", contents, nil, "admin")
	if err != nil || revision != 1 {
		t.Fatalf("insert asset = revision %d, %v", revision, err)
	}
	var value string
	if err := db.QueryRowR(`SELECT value FROM config WHERE key = ?`, "assets.logo.png").Scan(&value); err != nil {
		t.Fatal(err)
	}
	var stored clusterAssetValue
	if err := json.Unmarshal([]byte(value), &stored); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(contents)
	if stored.ContentType != "image/png" || stored.SHA256 != hex.EncodeToString(digest[:]) || stored.Data != base64.StdEncoding.EncodeToString(contents) {
		t.Fatalf("stored asset content = %#v", stored)
	}
	expected := int64(1)
	revision, err = db.DeleteClusterAssetEntry(ctx, "logo.png", &expected, "node:node-a")
	if err != nil || revision != 2 {
		t.Fatalf("delete asset = revision %d, %v", revision, err)
	}
	if err := db.QueryRowR(`SELECT value FROM config WHERE key = ?`, "assets.logo.png").Scan(&value); err != nil {
		t.Fatal(err)
	}
	if value != `{"deleted":true}` {
		t.Fatalf("asset tombstone = %q", value)
	}
	if _, err := db.WriteClusterAssetEntry(ctx, "logo.png", "image/png", contents, &expected, "admin"); !errors.Is(err, ErrClusterConfigConflict) {
		t.Fatalf("stale asset write error = %v, want conflict", err)
	}
	var revisionCount, globalVersion int64
	if err := db.QueryRowR(`SELECT revision FROM config WHERE key = ?`, "assets.logo.png").Scan(&revisionCount); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowR(`SELECT version FROM config_meta WHERE id = 1`).Scan(&globalVersion); err != nil {
		t.Fatal(err)
	}
	if revisionCount != 2 || globalVersion != 2 {
		t.Fatalf("asset revision=%d global version=%d", revisionCount, globalVersion)
	}
}

func TestClusterConfigReadsRequireSharedDatabase(t *testing.T) {
	for _, db := range []*DB{nil, {Driver: "sqlite"}, {Driver: "libsql"}} {
		if _, err := db.ListClusterConfigEntries(); err == nil {
			t.Errorf("ListClusterConfigEntries(%#v) succeeded", db)
		}
		if _, err := db.ListClusterSecretEntries(); err == nil {
			t.Errorf("ListClusterSecretEntries(%#v) succeeded", db)
		}
	}
}

func TestSQLServerClusterConfigMetaInsertUsesLockedMerge(t *testing.T) {
	statement := clusterConfigMetaInsertSQL("sqlserver")
	for _, required := range []string{"MERGE dbo.srv_config_meta WITH (HOLDLOCK)", "WHEN NOT MATCHED THEN INSERT", "SYSUTCDATETIME()"} {
		if !strings.Contains(statement, required) {
			t.Errorf("SQL Server config metadata insert %q does not contain %q", statement, required)
		}
	}
	if strings.Contains(statement, "ON CONFLICT") || strings.Contains(statement, "ON DUPLICATE KEY") {
		t.Fatalf("SQL Server config metadata insert contains another dialect: %q", statement)
	}
}
