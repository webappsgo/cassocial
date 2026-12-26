package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

var ErrClusterConfigConflict = errors.New("shared configuration changed concurrently")

// ClusterConfigEntry is one shared setting stored in the remote database.
type ClusterConfigEntry struct {
	Key       string
	Value     string
	Revision  int64
	UpdatedBy string
	UpdatedAt time.Time
}

// InitializeClusterConfig seeds an empty shared configuration table while
// holding the database's cluster-wide initialization lock. It returns true
// only for the node that performed the seed.
func (db *DB) InitializeClusterConfig(ctx context.Context, values map[string]string, nodeID string) (seeded bool, retErr error) {
	if err := db.ensureDatabaseWritable(databaseServer); err != nil {
		return false, err
	}
	if err := db.requireClusterDatabase(); err != nil {
		return false, err
	}
	if !clusterNodeIDPattern.MatchString(nodeID) {
		return false, errors.New("cluster configuration seed requires a valid node ID")
	}
	if len(values) == 0 {
		return false, errors.New("cluster configuration seed requires shared settings")
	}
	keys := make([]string, 0, len(values))
	for key, value := range values {
		if strings.TrimSpace(key) == "" || !strings.Contains(key, ".") {
			return false, fmt.Errorf("shared configuration key %q is invalid", key)
		}
		if !json.Valid([]byte(value)) {
			return false, fmt.Errorf("shared configuration value for %q is not valid JSON", key)
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)

	conn, err := db.writeDB.Conn(ctx)
	if err != nil {
		return false, fmt.Errorf("open shared configuration initialization connection: %w", err)
	}
	defer func() { _ = conn.Close() }()

	locked := false
	switch db.Driver {
	case "mysql", "mariadb":
		var acquired sql.NullInt64
		if err := conn.QueryRowContext(ctx, "SELECT GET_LOCK(?, 60)", "cassocial-srv-config-init").Scan(&acquired); err != nil {
			return false, fmt.Errorf("acquire MySQL shared configuration initialization lock: %w", err)
		}
		if !acquired.Valid || acquired.Int64 != 1 {
			return false, errors.New("MySQL shared configuration initialization lock timed out")
		}
		locked = true
	case "sqlserver":
		var result int
		query := `DECLARE @result int;
			EXEC @result = sys.sp_getapplock @Resource = @p1, @LockMode = 'Exclusive', @LockOwner = 'Session', @LockTimeout = 60000;
			SELECT @result;`
		if err := conn.QueryRowContext(ctx, db.Rebind(query), "cassocial-srv-config-init").Scan(&result); err != nil {
			return false, fmt.Errorf("acquire SQL Server shared configuration initialization lock: %w", err)
		}
		if result < 0 {
			return false, fmt.Errorf("SQL Server shared configuration initialization lock returned %d", result)
		}
		locked = true
	}
	defer func() {
		if !locked {
			return
		}
		releaseFailed := false
		releaseCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		switch db.Driver {
		case "mysql", "mariadb":
			var released sql.NullInt64
			releaseErr := conn.QueryRowContext(releaseCtx, "SELECT RELEASE_LOCK(?)", "cassocial-srv-config-init").Scan(&released)
			if releaseErr == nil && (!released.Valid || released.Int64 != 1) {
				releaseErr = errors.New("MySQL shared configuration initialization lock was not released")
			}
			if releaseErr != nil {
				releaseFailed = true
				retErr = errors.Join(retErr, fmt.Errorf("release MySQL shared configuration initialization lock: %w", releaseErr))
			}
		case "sqlserver":
			var result int
			releaseErr := conn.QueryRowContext(releaseCtx, db.Rebind(`DECLARE @result int; EXEC @result = sys.sp_releaseapplock @Resource = @p1, @LockOwner = 'Session'; SELECT @result;`), "cassocial-srv-config-init").Scan(&result)
			if releaseErr != nil {
				releaseFailed = true
				retErr = errors.Join(retErr, fmt.Errorf("release SQL Server shared configuration initialization lock: %w", releaseErr))
			} else if result < 0 {
				releaseFailed = true
				retErr = errors.Join(retErr, fmt.Errorf("release SQL Server shared configuration initialization lock returned %d", result))
			}
		}
		if releaseFailed {
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		}
	}()

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin shared configuration initialization: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if db.Driver == "pgx" || db.Driver == "postgres" {
		if _, err := tx.ExecContext(ctx, db.Rebind(`SELECT pg_advisory_xact_lock(hashtext(?))`), "cassocial-srv-config-init"); err != nil {
			return false, fmt.Errorf("acquire PostgreSQL shared configuration initialization lock: %w", err)
		}
	}

	var count int64
	if err := tx.QueryRowContext(ctx, db.Rebind(`SELECT COUNT(*) FROM config`)).Scan(&count); err != nil {
		return false, fmt.Errorf("count shared configuration rows: %w", err)
	}
	if count != 0 {
		if err := tx.Commit(); err != nil {
			return false, fmt.Errorf("finish shared configuration initialization check: %w", err)
		}
		return false, nil
	}

	databaseNow := "CURRENT_TIMESTAMP"
	if db.Driver == "sqlserver" {
		databaseNow = "SYSUTCDATETIME()"
	}
	insert := fmt.Sprintf(`INSERT INTO config (key, value, revision, updated_by, updated_at) VALUES (?, ?, 1, ?, %s)`, databaseNow)
	if db.Driver == "sqlserver" {
		insert = db.adaptSQL(insert)
	}
	for _, key := range keys {
		if _, err := tx.ExecContext(ctx, db.Rebind(insert), key, values[key], "node:"+nodeID); err != nil {
			return false, fmt.Errorf("seed shared configuration key %q: %w", key, err)
		}
	}
	if _, err := tx.ExecContext(ctx, db.Rebind(clusterConfigMetaInsertSQL(db.Driver))); err != nil {
		return false, fmt.Errorf("initialize shared configuration version: %w", err)
	}
	advanceMeta := fmt.Sprintf(`UPDATE config_meta SET version = version + 1, updated_at = %s WHERE id = 1`, databaseNow)
	if _, err := tx.ExecContext(ctx, db.Rebind(advanceMeta)); err != nil {
		return false, fmt.Errorf("advance initial shared configuration version: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit shared configuration initialization: %w", err)
	}
	return true, nil
}

// WriteClusterConfigEntry applies one revision-checked shared setting update.
// A nil expectedRevision inserts a new row at revision 1; a non-nil value must
// match the current row revision. The cluster-wide version advances atomically.
func (db *DB) WriteClusterConfigEntry(ctx context.Context, key, value string, expectedRevision *int64, updatedBy string) (int64, error) {
	if err := db.requireClusterDatabase(); err != nil {
		return 0, err
	}
	if key == "" || updatedBy == "" || (expectedRevision != nil && *expectedRevision < 1) {
		return 0, errors.New("shared configuration key, writer and revision are invalid")
	}
	var revision int64
	insertFailed := false
	databaseNow := "CURRENT_TIMESTAMP"
	if db.Driver == "sqlserver" {
		databaseNow = "SYSUTCDATETIME()"
	}
	err := db.Write(ctx, func(tx *sql.Tx) error {
		var statement string
		if expectedRevision == nil {
			statement = fmt.Sprintf(`INSERT INTO config (key, value, revision, updated_by, updated_at) VALUES (?, ?, 1, ?, %s)`, databaseNow)
			if db.Driver == "sqlserver" {
				statement = db.adaptSQL(statement)
			}
			if _, err := tx.ExecContext(ctx, db.Rebind(statement), key, value, updatedBy); err != nil {
				insertFailed = true
				return err
			}
			revision = 1
		} else {
			statement = fmt.Sprintf(`UPDATE config SET value = ?, revision = revision + 1, updated_by = ?, updated_at = %s WHERE key = ? AND revision = ?`, databaseNow)
			if db.Driver == "sqlserver" {
				statement = db.adaptSQL(statement)
			}
			result, err := tx.ExecContext(ctx, db.Rebind(statement), value, updatedBy, key, *expectedRevision)
			if err != nil {
				return err
			}
			changed, err := result.RowsAffected()
			if err != nil {
				return fmt.Errorf("count shared configuration updates: %w", err)
			}
			if changed != 1 {
				return ErrClusterConfigConflict
			}
			revision = *expectedRevision + 1
		}
		insertMeta := clusterConfigMetaInsertSQL(db.Driver)
		if _, err := tx.ExecContext(ctx, db.Rebind(insertMeta)); err != nil {
			return fmt.Errorf("initialize shared configuration version: %w", err)
		}
		advanceMeta := fmt.Sprintf(`UPDATE config_meta SET version = version + 1, updated_at = %s WHERE id = 1`, databaseNow)
		if _, err := tx.ExecContext(ctx, db.Rebind(advanceMeta)); err != nil {
			return fmt.Errorf("advance shared configuration version: %w", err)
		}
		return nil
	})
	if err != nil && insertFailed {
		var existing string
		var currentRevision int64
		if queryErr := db.QueryRowR(`SELECT value, revision FROM config WHERE key = ?`, key).Scan(&existing, &currentRevision); queryErr == nil {
			return 0, ErrClusterConfigConflict
		}
	}
	if err != nil {
		return 0, err
	}
	return revision, nil
}

// WriteClusterAssetEntry stores image bytes under the shared asset revision
// contract. A nil expectedRevision inserts a new asset at revision 1.
func (db *DB) WriteClusterAssetEntry(ctx context.Context, name, contentType string, contents []byte, expectedRevision *int64, updatedBy string) (int64, error) {
	if !clusterAssetNamePattern.MatchString(name) || name == "." || name == ".." {
		return 0, errors.New("shared asset name is invalid")
	}
	switch contentType {
	case "image/png", "image/jpeg", "image/webp", "image/x-icon", "image/svg+xml":
	default:
		return 0, errors.New("shared asset content type is unsupported")
	}
	if len(contents) == 0 || len(contents) > 256*1024 {
		return 0, errors.New("shared asset size must be between 1 byte and 256 KiB")
	}
	digest := sha256.Sum256(contents)
	value, err := json.Marshal(clusterAssetValue{
		ContentType: contentType,
		SHA256:      hex.EncodeToString(digest[:]),
		Data:        base64.StdEncoding.EncodeToString(contents),
	})
	if err != nil {
		return 0, fmt.Errorf("encode shared asset %q: %w", name, err)
	}
	return db.WriteClusterConfigEntry(ctx, "assets."+name, string(value), expectedRevision, updatedBy)
}

// DeleteClusterAssetEntry writes the exact tombstone value through the shared
// asset revision contract instead of deleting the row.
func (db *DB) DeleteClusterAssetEntry(ctx context.Context, name string, expectedRevision *int64, updatedBy string) (int64, error) {
	if !clusterAssetNamePattern.MatchString(name) || name == "." || name == ".." {
		return 0, errors.New("shared asset name is invalid")
	}
	return db.WriteClusterConfigEntry(ctx, "assets."+name, `{"deleted":true}`, expectedRevision, updatedBy)
}

func clusterConfigMetaInsertSQL(driver string) string {
	statement := `INSERT INTO config_meta (id, version, updated_at) VALUES (1, 0, CURRENT_TIMESTAMP)`
	switch driver {
	case "mysql", "mariadb":
		return statement + ` ON DUPLICATE KEY UPDATE id = VALUES(id)`
	case "sqlserver":
		return `MERGE dbo.srv_config_meta WITH (HOLDLOCK) AS target
			USING (SELECT CAST(1 AS INTEGER) AS id) AS source ON target.id = source.id
			WHEN NOT MATCHED THEN INSERT (id, version, updated_at) VALUES (source.id, 0, SYSUTCDATETIME());`
	default:
		return statement + ` ON CONFLICT (id) DO NOTHING`
	}
}

// ClusterSecretEntry is one encrypted secret stored in the remote database.
type ClusterSecretEntry struct {
	Key       string
	ValueEnc  string
	Version   int64
	UpdatedAt time.Time
	UpdatedBy string
}

func (db *DB) requireClusterDatabase() error {
	if db == nil || db.writeDB == nil {
		return errors.New("cluster state requires an open shared database")
	}
	switch db.Driver {
	case "mysql", "mariadb", "pgx", "postgres", "sqlserver":
		return nil
	default:
		return fmt.Errorf("cluster state is unsupported for database driver %q", db.Driver)
	}
}

// ListClusterConfigEntries returns all shared settings in stable key order.
func (db *DB) ListClusterConfigEntries() ([]ClusterConfigEntry, error) {
	if err := db.requireClusterDatabase(); err != nil {
		return nil, err
	}
	rows, err := db.QueryR(`SELECT key, value, revision, updated_by, updated_at FROM config ORDER BY key`)
	if err != nil {
		return nil, fmt.Errorf("list shared configuration: %w", err)
	}
	entries, scanErr := scanClusterConfigEntries(rows)
	closeErr := rows.Close()
	if scanErr != nil {
		return nil, scanErr
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close shared configuration rows: %w", closeErr)
	}
	return entries, nil
}

// ClusterConfigVersion returns the shared configuration generation used by
// nodes to detect commits without comparing wall-clock timestamps.
func (db *DB) ClusterConfigVersion(ctx context.Context) (int64, error) {
	if err := db.requireClusterDatabase(); err != nil {
		return 0, err
	}
	var version int64
	if err := db.writeDB.QueryRowContext(ctx, db.Rebind("SELECT version FROM config_meta WHERE id = ?"), 1).Scan(&version); err != nil {
		return 0, fmt.Errorf("read shared configuration version: %w", err)
	}
	return version, nil
}

func readClusterConfigEntries(ctx context.Context, tx *sql.Tx, driver string) ([]ClusterConfigEntry, error) {
	table := clusterExportRemoteName(driver, "srv_config")
	rows, err := tx.QueryContext(ctx, `SELECT key, value, revision, updated_by, updated_at FROM `+table+` ORDER BY key`)
	if err != nil {
		return nil, fmt.Errorf("list shared configuration in snapshot: %w", err)
	}
	entries, scanErr := scanClusterConfigEntries(rows)
	closeErr := rows.Close()
	if scanErr != nil {
		return nil, scanErr
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close shared configuration snapshot rows: %w", closeErr)
	}
	return entries, nil
}

func scanClusterConfigEntries(rows interface {
	Next() bool
	Scan(...any) error
	Err() error
}) ([]ClusterConfigEntry, error) {
	entries := make([]ClusterConfigEntry, 0)
	for rows.Next() {
		var entry ClusterConfigEntry
		if err := rows.Scan(&entry.Key, &entry.Value, &entry.Revision, &entry.UpdatedBy, &entry.UpdatedAt); err != nil {
			return nil, fmt.Errorf("read shared configuration row: %w", err)
		}
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate shared configuration: %w", err)
	}
	return entries, nil
}

// ListClusterSecretEntries returns encrypted shared secrets in stable key order.
func (db *DB) ListClusterSecretEntries() ([]ClusterSecretEntry, error) {
	if err := db.requireClusterDatabase(); err != nil {
		return nil, err
	}
	rows, err := db.QueryR(`SELECT key, value_enc, version, updated_at, updated_by FROM srv_secrets ORDER BY key`)
	if err != nil {
		return nil, fmt.Errorf("list shared secrets: %w", err)
	}
	entries, scanErr := scanClusterSecretEntries(rows)
	closeErr := rows.Close()
	if scanErr != nil {
		return nil, scanErr
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close shared secret rows: %w", closeErr)
	}
	return entries, nil
}

func readClusterSecretEntries(ctx context.Context, tx *sql.Tx, driver string) ([]ClusterSecretEntry, error) {
	table := clusterExportRemoteName(driver, "srv_secrets")
	rows, err := tx.QueryContext(ctx, `SELECT key, value_enc, version, updated_at, updated_by FROM `+table+` ORDER BY key`)
	if err != nil {
		return nil, fmt.Errorf("list shared secrets in snapshot: %w", err)
	}
	entries, scanErr := scanClusterSecretEntries(rows)
	closeErr := rows.Close()
	if scanErr != nil {
		return nil, scanErr
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close shared secrets snapshot rows: %w", closeErr)
	}
	return entries, nil
}

func scanClusterSecretEntries(rows interface {
	Next() bool
	Scan(...any) error
	Err() error
}) ([]ClusterSecretEntry, error) {
	entries := make([]ClusterSecretEntry, 0)
	for rows.Next() {
		var entry ClusterSecretEntry
		if err := rows.Scan(&entry.Key, &entry.ValueEnc, &entry.Version, &entry.UpdatedAt, &entry.UpdatedBy); err != nil {
			return nil, fmt.Errorf("read shared secret row: %w", err)
		}
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate shared secrets: %w", err)
	}
	return entries, nil
}
