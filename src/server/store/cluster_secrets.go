package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

const clusterSecretDeleteMarker = "\x00cassocial.cluster-secret.deleted"

// ClusterSecretAuditEvent is a durable audit notification for one secret write.
type ClusterSecretAuditEvent struct {
	Key       string
	Version   int64
	NodeID    string
	CreatedAt time.Time
}

func insertClusterSecretAudit(ctx context.Context, tx *sql.Tx, db *DB, key string, version int64, nodeID string, createdAt time.Time) error {
	table := clusterSecretAuditTable(db)
	keyColumn := clusterSecretKeyColumn(db.Driver)
	query := db.Rebind(`INSERT INTO ` + table + ` (` + keyColumn + `, version, node_id, created_at, delivered_at) VALUES (?, ?, ?, ?, NULL)`)
	if _, err := tx.ExecContext(ctx, query, key, version, nodeID, createdAt); err != nil {
		return fmt.Errorf("queue shared secret audit for %q: %w", key, err)
	}
	return nil
}

func clusterSecretInsertQuery(db *DB) string {
	keyColumn := clusterSecretKeyColumn(db.Driver)
	return db.Rebind(`INSERT INTO srv_secrets (` + keyColumn + `, value_enc, version, updated_at, updated_by) VALUES (?, ?, ?, ?, ?)`)
}

func clusterSecretKeyColumn(driver string) string {
	if driver == "sqlserver" {
		return "[key]"
	}
	return "key"
}

func lockSQLServerClusterSecretWrites(ctx context.Context, tx *sql.Tx, db *DB) error {
	if db.Driver != "sqlserver" {
		return nil
	}
	query := db.Rebind(`DECLARE @result int;
		EXEC @result = sys.sp_getapplock @Resource = @p1, @LockMode = 'Exclusive', @LockOwner = 'Transaction', @LockTimeout = 60000;
		SELECT @result;`)
	var result int
	if err := tx.QueryRowContext(ctx, query, "cassocial-srv-secrets-write").Scan(&result); err != nil {
		return fmt.Errorf("acquire SQL Server shared secret write lock: %w", err)
	}
	if result < 0 {
		return fmt.Errorf("acquire SQL Server shared secret write lock returned %d", result)
	}
	return nil
}

// PendingClusterSecretAudits returns changes whose local audit log write
// still needs to complete.
func (db *DB) PendingClusterSecretAudits(ctx context.Context) ([]ClusterSecretAuditEvent, error) {
	if err := db.requireClusterDatabase(); err != nil {
		return nil, err
	}
	if ctx == nil {
		return nil, errors.New("cluster secret audit context is required")
	}
	keyColumn := clusterSecretKeyColumn(db.Driver)
	query := db.Rebind(`SELECT ` + keyColumn + `, version, node_id, created_at FROM ` + clusterSecretAuditTable(db) + ` WHERE delivered_at IS NULL ORDER BY version, ` + keyColumn)
	rows, err := db.writeDB.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list pending cluster secret audits: %w", err)
	}
	events := make([]ClusterSecretAuditEvent, 0)
	for rows.Next() {
		var event ClusterSecretAuditEvent
		if err := rows.Scan(&event.Key, &event.Version, &event.NodeID, &event.CreatedAt); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("read pending cluster secret audit: %w", err)
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, fmt.Errorf("iterate pending cluster secret audits: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close pending cluster secret audits: %w", err)
	}
	return events, nil
}

// MarkClusterSecretAuditDelivered marks an event after its audit record is
// durably appended to a local audit log.
func (db *DB) MarkClusterSecretAuditDelivered(ctx context.Context, key string, version int64) error {
	if err := db.requireClusterDatabase(); err != nil {
		return err
	}
	if ctx == nil || strings.TrimSpace(key) == "" || version < 1 {
		return errors.New("cluster secret audit key and version are required")
	}
	if err := db.ensureDatabaseWritable(databaseServer); err != nil {
		return err
	}
	query := db.Rebind(`UPDATE ` + clusterSecretAuditTable(db) + ` SET delivered_at = ? WHERE ` + clusterSecretKeyColumn(db.Driver) + ` = ? AND version = ? AND delivered_at IS NULL`)
	_, err := db.writeDB.ExecContext(ctx, query, time.Now().UTC(), key, version)
	if err != nil {
		return fmt.Errorf("mark cluster secret audit delivered: %w", err)
	}
	return nil
}

func clusterSecretAuditTable(db *DB) string {
	if db.Driver == "sqlserver" {
		return "dbo.srv_secret_audit"
	}
	return "srv_secret_audit"
}

// ClusterSecretVersion returns the greatest committed shared secret version.
func (db *DB) ClusterSecretVersion(ctx context.Context) (int64, error) {
	if err := db.requireClusterDatabase(); err != nil {
		return 0, err
	}
	var version sql.NullInt64
	if err := db.writeDB.QueryRowContext(ctx, "SELECT MAX(version) FROM srv_secrets").Scan(&version); err != nil {
		return 0, fmt.Errorf("read shared secret version: %w", err)
	}
	if !version.Valid {
		return 0, nil
	}
	return version.Int64, nil
}

// DecryptedClusterSecrets returns the current shared values for a protected
// local secrets.yml write.
func (db *DB) DecryptedClusterSecrets(encryptionKey []byte) (map[string]string, error) {
	if len(encryptionKey) != 32 {
		return nil, errors.New("cluster encryption key must be 32 bytes")
	}
	entries, err := db.ListClusterSecretEntries()
	if err != nil {
		return nil, err
	}
	values := make(map[string]string, len(entries))
	for _, entry := range entries {
		if entry.Key == "security.encryption_key_rotation" {
			continue
		}
		if !clusterSecretKeyShared(entry.Key) {
			return nil, fmt.Errorf("shared secret table contains node-local key %q", entry.Key)
		}
		value, err := decryptTOTPSecret(entry.ValueEnc, encryptionKey)
		if err != nil {
			return nil, fmt.Errorf("decrypt shared secret %q: %w", entry.Key, err)
		}
		if value != clusterSecretDeleteMarker {
			values[entry.Key] = value
		}
	}
	return values, nil
}

// ClusterEncryptionKeyRotation reads the pending key using the currently active key.
func (db *DB) ClusterEncryptionKeyRotation(currentKey []byte) ([]byte, int64, error) {
	if len(currentKey) != 32 {
		return nil, 0, errors.New("cluster encryption key must be 32 bytes")
	}
	query := db.Rebind(`SELECT value_enc, version FROM srv_secrets WHERE ` + clusterSecretKeyColumn(db.Driver) + ` = ?`)
	var encrypted string
	var version int64
	if err := db.writeDB.QueryRow(query, "security.encryption_key_rotation").Scan(&encrypted, &version); err != nil {
		return nil, 0, err
	}
	value, err := decryptTOTPSecret(encrypted, currentKey)
	if err != nil {
		return nil, 0, fmt.Errorf("decrypt cluster encryption key handoff: %w", err)
	}
	key := []byte(value)
	if len(key) != 32 || version < 1 {
		return nil, 0, errors.New("cluster encryption key handoff is invalid")
	}
	return key, version, nil
}

// ReencryptClusterSecrets moves shared values to the active cluster key.
func (db *DB) ReencryptClusterSecrets(oldKey, newKey []byte, nodeID string) error {
	if len(oldKey) != 32 || len(newKey) != 32 || !clusterNodeIDPattern.MatchString(nodeID) {
		return errors.New("cluster secret re-encryption is invalid")
	}
	ctx := context.Background()
	return db.Write(ctx, func(tx *sql.Tx) error {
		entries, err := readClusterSecretEntries(ctx, tx, db.Driver)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if entry.Key == "security.encryption_key_rotation" {
				continue
			}
			_, err := decryptTOTPSecret(entry.ValueEnc, newKey)
			if err != nil {
				plain, decryptErr := decryptTOTPSecret(entry.ValueEnc, oldKey)
				if decryptErr != nil {
					return fmt.Errorf("decrypt shared secret %q during key rotation: %w", entry.Key, decryptErr)
				}
				encoded, err := encryptTOTPSecret(plain, newKey)
				if err != nil {
					return fmt.Errorf("encrypt shared secret %q during key rotation: %w", entry.Key, err)
				}
				query := db.Rebind(`UPDATE srv_secrets SET value_enc = ?, updated_at = ?, updated_by = ? WHERE ` + clusterSecretKeyColumn(db.Driver) + ` = ?`)
				if _, err := tx.ExecContext(ctx, query, encoded, time.Now().UTC(), "node:"+nodeID, entry.Key); err != nil {
					return fmt.Errorf("update shared secret %q during key rotation: %w", entry.Key, err)
				}
			}
		}
		return nil
	})
}

// CompleteClusterEncryptionKeyRotation removes the handoff after all non-offline nodes report the target version.
func (db *DB) CompleteClusterEncryptionKeyRotation(version int64) (bool, error) {
	if err := db.requireClusterDatabase(); err != nil {
		return false, err
	}
	if version < 1 {
		return false, errors.New("cluster encryption key version is invalid")
	}
	if err := db.ensureDatabaseWritable(databaseServer); err != nil {
		return false, err
	}
	var lagging int64
	if err := db.writeDB.QueryRow(`SELECT COUNT(*) FROM nodes WHERE status <> 'offline' AND server_security_encryption_key_version < ?`, version).Scan(&lagging); err != nil {
		return false, fmt.Errorf("check cluster encryption key rollout: %w", err)
	}
	if lagging != 0 {
		return false, nil
	}
	query := db.Rebind(`DELETE FROM srv_secrets WHERE ` + clusterSecretKeyColumn(db.Driver) + ` = ? AND version <= ?`)
	if _, err := db.writeDB.Exec(query, "security.encryption_key_rotation", version); err != nil {
		return false, fmt.Errorf("remove completed cluster encryption key handoff: %w", err)
	}
	return true, nil
}

// DeleteClusterSecret records a versioned removal that every node can observe.
func (db *DB) DeleteClusterSecret(ctx context.Context, key string, encryptionKey []byte, updatedBy string) (int64, error) {
	return db.WriteClusterSecret(ctx, key, clusterSecretDeleteMarker, encryptionKey, updatedBy)
}

// InitializeClusterSecrets seeds an empty shared-secret table from the first
// node's file. The encryption key and node-local connection credentials are
// deliberately excluded.
func (db *DB) InitializeClusterSecrets(ctx context.Context, values map[string]string, encryptionKey []byte, nodeID string) (bool, error) {
	if err := db.requireClusterDatabase(); err != nil {
		return false, err
	}
	if len(encryptionKey) != 32 || !clusterNodeIDPattern.MatchString(nodeID) {
		return false, errors.New("shared secret initialization requires a valid encryption key and node ID")
	}
	if err := db.ensureDatabaseWritable(databaseServer); err != nil {
		return false, err
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		if !clusterSecretKeyShared(key) {
			continue
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	tx, err := db.writeDB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return false, fmt.Errorf("begin shared secret initialization: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := lockSQLServerClusterSecretWrites(ctx, tx, db); err != nil {
		return false, err
	}
	var count int64
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM srv_secrets").Scan(&count); err != nil {
		return false, fmt.Errorf("count shared secrets: %w", err)
	}
	if count != 0 {
		if err := tx.Commit(); err != nil {
			return false, fmt.Errorf("finish shared secret initialization check: %w", err)
		}
		return false, nil
	}
	for index, key := range keys {
		version := int64(index + 1)
		createdAt := time.Now().UTC()
		value, err := encryptTOTPSecret(values[key], encryptionKey)
		if err != nil {
			return false, fmt.Errorf("encrypt shared secret %q: %w", key, err)
		}
		query := clusterSecretInsertQuery(db)
		if _, err := tx.ExecContext(ctx, query, key, value, version, createdAt, "node:"+nodeID); err != nil {
			return false, fmt.Errorf("seed shared secret %q: %w", key, err)
		}
		if err := insertClusterSecretAudit(ctx, tx, db, key, version, nodeID, createdAt); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit shared secret initialization: %w", err)
	}
	return true, nil
}

// WriteClusterSecret stores a shared secret encrypted with the cluster key.
func (db *DB) WriteClusterSecret(ctx context.Context, key, value string, encryptionKey []byte, updatedBy string) (int64, error) {
	if err := db.requireClusterDatabase(); err != nil {
		return 0, err
	}
	if !clusterSecretKeyShared(key) || len(encryptionKey) != 32 || !strings.HasPrefix(updatedBy, "node:") || !clusterNodeIDPattern.MatchString(strings.TrimPrefix(updatedBy, "node:")) {
		return 0, errors.New("shared secret key, encryption key and writer are required")
	}
	if err := db.ensureDatabaseWritable(databaseServer); err != nil {
		return 0, err
	}
	encoded, err := encryptTOTPSecret(value, encryptionKey)
	if err != nil {
		return 0, fmt.Errorf("encrypt shared secret %q: %w", key, err)
	}
	tx, err := db.writeDB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return 0, fmt.Errorf("begin shared secret write: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := lockSQLServerClusterSecretWrites(ctx, tx, db); err != nil {
		return 0, err
	}
	var version sql.NullInt64
	if err := tx.QueryRowContext(ctx, "SELECT MAX(version) FROM srv_secrets").Scan(&version); err != nil {
		return 0, fmt.Errorf("read shared secret version: %w", err)
	}
	next := int64(1)
	if version.Valid {
		next = version.Int64 + 1
	}
	updatedAt := time.Now().UTC()
	if db.Driver == "sqlserver" {
		update := db.Rebind(`UPDATE srv_secrets SET value_enc = ?, version = ?, updated_at = ?, updated_by = ? WHERE ` + clusterSecretKeyColumn(db.Driver) + ` = ?`)
		result, err := tx.ExecContext(ctx, update, encoded, next, updatedAt, updatedBy, key)
		if err != nil {
			return 0, fmt.Errorf("update shared secret %q: %w", key, err)
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return 0, fmt.Errorf("check shared secret update %q: %w", key, err)
		}
		if rows == 0 {
			insert := clusterSecretInsertQuery(db)
			if _, err := tx.ExecContext(ctx, insert, key, encoded, next, updatedAt, updatedBy); err != nil {
				return 0, fmt.Errorf("insert shared secret %q: %w", key, err)
			}
		}
	} else {
		query := db.Rebind(`INSERT INTO srv_secrets (key, value_enc, version, updated_at, updated_by) VALUES (?, ?, ?, ?, ?) ON CONFLICT(key) DO UPDATE SET value_enc = excluded.value_enc, version = excluded.version, updated_at = excluded.updated_at, updated_by = excluded.updated_by`)
		if db.Driver == "mysql" || db.Driver == "mariadb" {
			query = db.Rebind(`INSERT INTO srv_secrets (key, value_enc, version, updated_at, updated_by) VALUES (?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE value_enc = VALUES(value_enc), version = VALUES(version), updated_at = VALUES(updated_at), updated_by = VALUES(updated_by)`)
		}
		if _, err := tx.ExecContext(ctx, query, key, encoded, next, updatedAt, updatedBy); err != nil {
			return 0, fmt.Errorf("write shared secret %q: %w", key, err)
		}
	}
	if err := insertClusterSecretAudit(ctx, tx, db, key, next, strings.TrimPrefix(updatedBy, "node:"), updatedAt); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit shared secret %q: %w", key, err)
	}
	return next, nil
}

// PutAppSecretsAndEncryptionKeyRotationAtomically persists rotation metadata and
// the replica handoff key in the same transaction.
func (db *DB) PutAppSecretsAndEncryptionKeyRotationAtomically(values map[string]string, oldKey, newKey []byte, version int64, nodeID string) error {
	if err := db.requireClusterDatabase(); err != nil {
		return err
	}
	if err := db.ensureDatabaseWritable(databaseServer); err != nil {
		return err
	}
	if len(oldKey) != 32 || len(newKey) != 32 || version < 1 || !clusterNodeIDPattern.MatchString(nodeID) {
		return errors.New("cluster encryption key rotation is invalid")
	}
	encoded, err := encryptTOTPSecret(string(newKey), oldKey)
	if err != nil {
		return fmt.Errorf("encrypt cluster encryption key handoff: %w", err)
	}
	ctx := context.Background()
	err = db.Write(ctx, func(tx *sql.Tx) error {
		query := `INSERT INTO app_secrets (name, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(name) DO UPDATE SET version = version + CASE WHEN value <> excluded.value THEN 1 ELSE 0 END, value = excluded.value, updated_at = excluded.updated_at`
		switch db.Driver {
		case "mysql", "mariadb":
			query = `INSERT INTO app_secrets (name, value, updated_at) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE version = version + IF(value <> VALUES(value), 1, 0), value = VALUES(value), updated_at = VALUES(updated_at)`
		case "sqlserver":
			query = `MERGE dbo.srv_app_secrets WITH (HOLDLOCK) AS target USING (SELECT ? AS name, ? AS value, ? AS updated_at) AS source ON target.name = source.name WHEN MATCHED THEN UPDATE SET version = target.version + CASE WHEN target.value <> source.value THEN 1 ELSE 0 END, value = source.value, updated_at = source.updated_at WHEN NOT MATCHED THEN INSERT (name, value, updated_at) VALUES (source.name, source.value, source.updated_at);`
		}
		query = db.Rebind(query)
		at := time.Now().UTC()
		for name, value := range values {
			if _, err := tx.ExecContext(ctx, query, name, value, at); err != nil {
				return fmt.Errorf("write app secret %s: %w", name, err)
			}
		}
		secretQuery := db.Rebind(`INSERT INTO srv_secrets (key, value_enc, version, updated_at, updated_by) VALUES (?, ?, ?, ?, ?) ON CONFLICT(key) DO UPDATE SET value_enc = excluded.value_enc, version = excluded.version, updated_at = excluded.updated_at, updated_by = excluded.updated_by`)
		switch db.Driver {
		case "mysql", "mariadb":
			secretQuery = db.Rebind(`INSERT INTO srv_secrets (key, value_enc, version, updated_at, updated_by) VALUES (?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE value_enc = VALUES(value_enc), version = VALUES(version), updated_at = VALUES(updated_at), updated_by = VALUES(updated_by)`)
		case "sqlserver":
			secretQuery = db.Rebind(`MERGE dbo.srv_secrets WITH (HOLDLOCK) AS target USING (SELECT ? AS [key], ? AS value_enc, ? AS version, ? AS updated_at, ? AS updated_by) AS source ON target.[key] = source.[key] WHEN MATCHED THEN UPDATE SET value_enc = source.value_enc, version = source.version, updated_at = source.updated_at, updated_by = source.updated_by WHEN NOT MATCHED THEN INSERT ([key], value_enc, version, updated_at, updated_by) VALUES (source.[key], source.value_enc, source.version, source.updated_at, source.updated_by);`)
		}
		if _, err := tx.ExecContext(ctx, secretQuery, "security.encryption_key_rotation", encoded, version, at, "node:"+nodeID); err != nil {
			return fmt.Errorf("write cluster encryption key handoff: %w", err)
		}
		return insertClusterSecretAudit(ctx, tx, db, "security.encryption_key_rotation", version, nodeID, at)
	})
	return err
}

func clusterSecretKeyShared(key string) bool {
	if strings.TrimSpace(key) != key || key == "" || len(key) > 255 || key != strings.ToLower(key) {
		return false
	}
	for _, part := range strings.Split(key, ".") {
		if strings.TrimSpace(part) == "" {
			return false
		}
	}
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "server.security.encryption_key",
		"server.database.password", "server.database.token", "server.database.url",
		"database.password", "database.token", "database.url",
		"db.password", "db.token", "db.url",
		"server.cache.password", "server.cache.url", "cache.password", "cache.url":
		return false
	default:
		return strings.TrimSpace(key) != ""
	}
}
