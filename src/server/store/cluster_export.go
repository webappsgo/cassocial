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
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// ClusterExportTable describes one registered table copied when a node leaves
// a shared database. RemoteName is the prefixed name in that database.
type ClusterExportTable struct {
	SQLiteName  string
	RemoteName  string
	Destination string
}

// ClusterExportExclusion describes shared data that is not copied as a table.
type ClusterExportExclusion struct {
	RemoteName  string
	Destination string
}

var nonExportableProjectTables = map[string]string{
	"agents":             "none (optional feature not implemented)",
	"agent_metrics":      "none (optional feature not implemented)",
	"agent_instructions": "none (optional feature not implemented)",
	"cluster_nodes":      "none (legacy table; current cluster state uses nodes)",
	"ip_allowlist":       "none (legacy table migrated to security_allowlist)",
}

var nonExportableUserTables = map[string]string{
	"passkey_challenges":      "none (legacy challenges are migrated to webauthn_challenges)",
	"privacy_subjects_legacy": "none (legacy subject mappings are copied to privacy_subjects)",
	"user_data_requests":      "none (legacy requests are migrated to privacy_requests)",
	"user_reauth_proofs":      "none (legacy proofs are migrated to reauth_proofs)",
	"two_factor_backup_codes": "none (legacy table; current recovery keys replace backup codes)",
}

// ClusterExportSnapshot keeps all source reads in one consistent read
// transaction and records the expected row count for every exported table.
type ClusterExportSnapshot struct {
	tx            *sql.Tx
	tables        map[string]ClusterExportTable
	counts        map[string]int64
	configuration []ClusterConfigEntry
	secrets       []ClusterSecretEntry
	backupDir     string
}

// BeginClusterExportSnapshot starts a consistent read of a supported shared
// database and counts every table in the export inventory before returning.
func (db *DB) BeginClusterExportSnapshot(ctx context.Context) (*ClusterExportSnapshot, []ClusterExportExclusion, error) {
	if db == nil || db.writeDB == nil {
		return nil, nil, errors.New("cluster export requires an open shared database")
	}
	switch db.Driver {
	case "mysql", "mariadb", "pgx", "postgres", "sqlserver":
	default:
		return nil, nil, fmt.Errorf("cluster export is unsupported for database driver %q", db.Driver)
	}
	tx, err := db.writeDB.BeginTx(ctx, clusterExportTransactionOptions(db.Driver))
	if err != nil {
		return nil, nil, fmt.Errorf("begin cluster export snapshot: %w", err)
	}
	tables, exclusions := ClusterExportInventory()
	snapshot := &ClusterExportSnapshot{
		tx: tx, tables: make(map[string]ClusterExportTable, len(tables)),
		counts: make(map[string]int64, len(tables)), backupDir: db.backupDir,
	}
	for _, table := range tables {
		table.RemoteName = clusterExportRemoteName(db.Driver, table.RemoteName)
		var count int64
		query := "SELECT COUNT(*) FROM " + table.RemoteName
		if err := tx.QueryRowContext(ctx, query).Scan(&count); err != nil {
			_ = tx.Rollback()
			return nil, nil, fmt.Errorf("count cluster export table %s: %w", table.RemoteName, err)
		}
		snapshot.tables[table.SQLiteName] = table
		snapshot.counts[table.SQLiteName] = count
	}
	snapshot.configuration, err = readClusterConfigEntries(ctx, tx, db.Driver)
	if err != nil {
		_ = tx.Rollback()
		return nil, nil, err
	}
	snapshot.secrets, err = readClusterSecretEntries(ctx, tx, db.Driver)
	if err != nil {
		_ = tx.Rollback()
		return nil, nil, err
	}
	return snapshot, exclusions, nil
}

func clusterExportTransactionOptions(driver string) *sql.TxOptions {
	options := &sql.TxOptions{Isolation: sql.LevelSerializable, ReadOnly: true}
	if driver == "sqlserver" {
		options.Isolation = sql.LevelSnapshot
		options.ReadOnly = false
	}
	return options
}

func clusterExportRemoteName(driver, name string) string {
	if driver == "sqlserver" && !strings.Contains(name, ".") {
		return "dbo." + name
	}
	return name
}

// RowCounts returns the snapshot's expected counts keyed by SQLite table name.
func (snapshot *ClusterExportSnapshot) RowCounts() map[string]int64 {
	if snapshot == nil {
		return map[string]int64{}
	}
	counts := make(map[string]int64, len(snapshot.counts))
	for name, count := range snapshot.counts {
		counts[name] = count
	}
	return counts
}

// ConfigurationEntries returns the shared settings captured by this snapshot.
func (snapshot *ClusterExportSnapshot) ConfigurationEntries() []ClusterConfigEntry {
	if snapshot == nil || snapshot.tx == nil {
		return nil
	}
	return append([]ClusterConfigEntry(nil), snapshot.configuration...)
}

// SecretEntries returns the encrypted shared secrets captured by this snapshot.
func (snapshot *ClusterExportSnapshot) SecretEntries() []ClusterSecretEntry {
	if snapshot == nil || snapshot.tx == nil {
		return nil
	}
	return append([]ClusterSecretEntry(nil), snapshot.secrets...)
}

// DecryptedSecrets returns snapshot secrets as plaintext for a protected
// secrets.yml write. The encryption key itself is never stored in srv_secrets.
func (snapshot *ClusterExportSnapshot) DecryptedSecrets(encryptionKey []byte) (map[string]string, error) {
	if snapshot == nil || snapshot.tx == nil {
		return nil, errors.New("cluster export snapshot is closed")
	}
	if len(encryptionKey) != 32 {
		return nil, errors.New("cluster encryption key must be 32 bytes")
	}
	values := make(map[string]string, len(snapshot.secrets))
	for _, entry := range snapshot.secrets {
		value, err := decryptTOTPSecret(entry.ValueEnc, encryptionKey)
		if err != nil {
			return nil, fmt.Errorf("decrypt shared secret %q for standalone export: %w", entry.Key, err)
		}
		if value == clusterSecretDeleteMarker {
			continue
		}
		values[entry.Key] = value
	}
	return values, nil
}

type clusterAssetValue struct {
	ContentType string `json:"content_type"`
	SHA256      string `json:"sha256"`
	Data        string `json:"data"`
	Deleted     *bool  `json:"deleted"`
}

var clusterAssetNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$`)

// AssetFiles validates and decodes the content rows in the shared config
// snapshot. Tombstones are omitted from the returned file set.
func (snapshot *ClusterExportSnapshot) AssetFiles() (map[string][]byte, error) {
	if snapshot == nil || snapshot.tx == nil {
		return nil, errors.New("cluster export snapshot is closed")
	}
	assets := make(map[string][]byte)
	seen := make(map[string]struct{})
	for _, entry := range snapshot.configuration {
		name, isAsset := strings.CutPrefix(entry.Key, "assets.")
		if !isAsset {
			continue
		}
		if !clusterAssetNamePattern.MatchString(name) || name == "." || name == ".." {
			return nil, fmt.Errorf("shared asset name %q is invalid", name)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal([]byte(entry.Value), &fields); err != nil || fields == nil {
			return nil, fmt.Errorf("shared asset %q is not a JSON object", name)
		}
		var value clusterAssetValue
		if err := json.Unmarshal([]byte(entry.Value), &value); err != nil {
			return nil, fmt.Errorf("decode shared asset %q: %w", name, err)
		}
		if value.Deleted != nil && *value.Deleted && value.Data == "" {
			if len(fields) != 1 {
				return nil, fmt.Errorf("shared asset tombstone %q has unexpected fields", name)
			}
			if _, exists := seen[name]; exists {
				return nil, fmt.Errorf("shared asset %q has duplicate rows", name)
			}
			seen[name] = struct{}{}
			continue
		}
		if value.ContentType == "" || value.SHA256 == "" || value.Data == "" || len(fields) != 3 {
			return nil, fmt.Errorf("shared asset %q has an invalid content row", name)
		}
		contents, err := base64.StdEncoding.Strict().DecodeString(value.Data)
		if err != nil || len(contents) > 256*1024 {
			return nil, fmt.Errorf("shared asset %q has invalid or oversized base64 content", name)
		}
		digest := sha256.Sum256(contents)
		if !strings.EqualFold(value.SHA256, hex.EncodeToString(digest[:])) {
			return nil, fmt.Errorf("shared asset %q checksum mismatch", name)
		}
		if _, exists := seen[name]; exists {
			return nil, fmt.Errorf("shared asset %q has duplicate rows", name)
		}
		seen[name] = struct{}{}
		assets[name] = contents
	}
	return assets, nil
}

// DeletedAssetNames returns validated tombstone names from the snapshot.
func (snapshot *ClusterExportSnapshot) DeletedAssetNames() ([]string, error) {
	if _, err := snapshot.AssetFiles(); err != nil {
		return nil, err
	}
	var names []string
	for _, entry := range snapshot.configuration {
		name, isAsset := strings.CutPrefix(entry.Key, "assets.")
		if !isAsset {
			continue
		}
		var value clusterAssetValue
		if err := json.Unmarshal([]byte(entry.Value), &value); err != nil {
			return nil, fmt.Errorf("decode shared asset %q: %w", name, err)
		}
		if value.Deleted != nil && *value.Deleted && value.Data == "" {
			names = append(names, name)
		}
	}
	return names, nil
}

// QueryTable reads one registered table within the snapshot transaction.
func (snapshot *ClusterExportSnapshot) QueryTable(ctx context.Context, sqliteName string) (*sql.Rows, error) {
	if snapshot == nil || snapshot.tx == nil {
		return nil, errors.New("cluster export snapshot is closed")
	}
	table, exists := snapshot.tables[sqliteName]
	if !exists {
		return nil, fmt.Errorf("table %q is not in the cluster export inventory", sqliteName)
	}
	return snapshot.tx.QueryContext(ctx, "SELECT * FROM "+table.RemoteName)
}

// Close ends the read-only snapshot transaction without making any changes.
func (snapshot *ClusterExportSnapshot) Close() error {
	if snapshot == nil || snapshot.tx == nil {
		return nil
	}
	tx := snapshot.tx
	snapshot.tx = nil
	if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		return fmt.Errorf("close cluster export snapshot: %w", err)
	}
	return nil
}

// ImportToSQLite replaces registered destination tables with rows read from
// this snapshot and verifies each destination count before returning.
func (snapshot *ClusterExportSnapshot) ImportToSQLite(ctx context.Context, serverDBPath string, oldEncryptionKey, newEncryptionKey []byte) (counts map[string]int64, resultErr error) {
	if snapshot == nil || snapshot.tx == nil {
		return nil, errors.New("cluster export snapshot is closed")
	}
	if filepath.Base(filepath.Clean(serverDBPath)) != "server.db" {
		return nil, errors.New("cluster export destination must be the server.db path")
	}
	if len(oldEncryptionKey) != 32 || len(newEncryptionKey) != 32 || bytes.Equal(oldEncryptionKey, newEncryptionKey) {
		return nil, errors.New("cluster export requires distinct 32-byte source and standalone encryption keys")
	}
	if snapshot.backupDir == "" {
		return nil, errors.New("cluster export requires the configured backup directory to prepare the SQLite schema")
	}
	local, err := ConnectWithDBDir("sqlite", serverDBPath, "", "", snapshot.backupDir)
	if err != nil {
		return nil, fmt.Errorf("open standalone SQLite destination: %w", err)
	}
	defer func() {
		if closeErr := local.Close(); closeErr != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close standalone SQLite destination: %w", closeErr))
		}
	}()
	if err := local.EnsureSchema(); err != nil {
		return nil, fmt.Errorf("prepare standalone SQLite schema: %w", err)
	}

	serverCounts, err := importClusterExportDestination(ctx, snapshot, local.writeDB, "server.db", oldEncryptionKey, newEncryptionKey)
	if err != nil {
		return nil, err
	}
	userCounts, err := importClusterExportDestination(ctx, snapshot, local.userWrite, "users.db", oldEncryptionKey, newEncryptionKey)
	if err != nil {
		return nil, err
	}
	counts = make(map[string]int64, len(serverCounts)+len(userCounts))
	for name, count := range serverCounts {
		counts[name] = count
	}
	for name, count := range userCounts {
		counts[name] = count
	}
	return counts, nil
}

func importClusterExportDestination(ctx context.Context, snapshot *ClusterExportSnapshot, destination *sql.DB, destinationName string, oldEncryptionKey, newEncryptionKey []byte) (map[string]int64, error) {
	tx, err := destination.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin %s import transaction: %w", destinationName, err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "PRAGMA defer_foreign_keys = ON"); err != nil {
		return nil, fmt.Errorf("defer %s import foreign keys: %w", destinationName, err)
	}
	counts := make(map[string]int64)
	for name, table := range snapshot.tables {
		if table.Destination != destinationName {
			continue
		}
		if _, exists := snapshot.counts[name]; !exists {
			return nil, fmt.Errorf("cluster snapshot has no row count for %s", table.RemoteName)
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+quoteSQLiteIdentifier(table.SQLiteName)); err != nil {
			return nil, fmt.Errorf("clear standalone table %s: %w", table.SQLiteName, err)
		}
		rows, err := snapshot.tx.QueryContext(ctx, "SELECT * FROM "+table.RemoteName)
		if err != nil {
			return nil, fmt.Errorf("read cluster table %s: %w", table.RemoteName, err)
		}
		columns, err := rows.Columns()
		if err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("read columns for cluster table %s: %w", table.RemoteName, err)
		}
		if len(columns) == 0 {
			_ = rows.Close()
			return nil, fmt.Errorf("cluster table %s has no columns", table.RemoteName)
		}
		quotedColumns := make([]string, len(columns))
		placeholders := make([]string, len(columns))
		for i, column := range columns {
			quotedColumns[i] = quoteSQLiteIdentifier(column)
			placeholders[i] = "?"
		}
		query := "INSERT INTO " + quoteSQLiteIdentifier(table.SQLiteName) + " (" + strings.Join(quotedColumns, ",") + ") VALUES (" + strings.Join(placeholders, ",") + ")"
		statement, err := tx.PrepareContext(ctx, query)
		if err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("prepare standalone table %s: %w", table.SQLiteName, err)
		}
		values := make([]any, len(columns))
		destinations := make([]any, len(columns))
		for i := range values {
			destinations[i] = &values[i]
		}
		var copied int64
		for rows.Next() {
			if err := rows.Scan(destinations...); err != nil {
				_ = statement.Close()
				_ = rows.Close()
				return nil, fmt.Errorf("scan cluster table %s: %w", table.RemoteName, err)
			}
			for i, value := range values {
				values[i], err = reencryptClusterExportValue(value, oldEncryptionKey, newEncryptionKey)
				if err != nil {
					_ = statement.Close()
					_ = rows.Close()
					return nil, fmt.Errorf("re-encrypt column %s from cluster table %s: %w", columns[i], table.RemoteName, err)
				}
			}
			if _, err := statement.ExecContext(ctx, values...); err != nil {
				_ = statement.Close()
				_ = rows.Close()
				return nil, fmt.Errorf("import row into standalone table %s: %w", table.SQLiteName, err)
			}
			copied++
		}
		rowsErr := rows.Err()
		closeStatementErr := statement.Close()
		closeRowsErr := rows.Close()
		if rowsErr != nil {
			return nil, fmt.Errorf("iterate cluster table %s: %w", table.RemoteName, rowsErr)
		}
		if closeStatementErr != nil {
			return nil, fmt.Errorf("close standalone table %s statement: %w", table.SQLiteName, closeStatementErr)
		}
		if closeRowsErr != nil {
			return nil, fmt.Errorf("close cluster table %s rows: %w", table.RemoteName, closeRowsErr)
		}
		var actual int64
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+quoteSQLiteIdentifier(table.SQLiteName)).Scan(&actual); err != nil {
			return nil, fmt.Errorf("count standalone table %s: %w", table.SQLiteName, err)
		}
		if actual != snapshot.counts[name] || copied != snapshot.counts[name] {
			return nil, fmt.Errorf("standalone table %s row count mismatch: snapshot=%d copied=%d imported=%d", table.SQLiteName, snapshot.counts[name], copied, actual)
		}
		counts[name] = actual
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit %s import transaction: %w", destinationName, err)
	}
	return counts, nil
}

func reencryptClusterExportValue(value any, oldEncryptionKey, newEncryptionKey []byte) (any, error) {
	var encoded string
	switch typed := value.(type) {
	case string:
		encoded = typed
	case []byte:
		if !bytes.HasPrefix(typed, []byte("enc:v1:")) {
			return value, nil
		}
		encoded = string(typed)
	default:
		return value, nil
	}
	if !strings.HasPrefix(encoded, "enc:v1:") {
		return value, nil
	}
	plaintext, err := decryptTOTPSecret(encoded, oldEncryptionKey)
	if err != nil {
		return nil, err
	}
	return encryptTOTPSecret(plaintext, newEncryptionKey)
}

func quoteSQLiteIdentifier(identifier string) string {
	return `"` + strings.ReplaceAll(identifier, `"`, `""`) + `"`
}

// ClusterExportInventory returns the complete, stable table and exclusion
// inventory for a node's standalone copy. Ownership comes from the same table
// registry used by SQLite routing.
func ClusterExportInventory() ([]ClusterExportTable, []ClusterExportExclusion) {
	tables := make([]ClusterExportTable, 0, len(userTables)+len(serverTables))
	for name := range userTables {
		if clusterOnlyExportTables[name] || name == "config" || name == "config_meta" || name == "server_admins" {
			continue
		}
		if _, excluded := nonExportableUserTables[name]; excluded {
			continue
		}
		tables = append(tables, ClusterExportTable{
			SQLiteName: name, RemoteName: exportRemoteName("usr_", name), Destination: "users.db",
		})
	}
	for name := range serverTables {
		if clusterOnlyExportTables[name] || name == "config" || name == "config_meta" || name == "srv_secrets" {
			continue
		}
		if _, excluded := nonExportableProjectTables[name]; excluded {
			continue
		}
		tables = append(tables, ClusterExportTable{
			SQLiteName: name, RemoteName: exportRemoteName("srv_", name), Destination: "server.db",
		})
	}
	sort.Slice(tables, func(i, j int) bool { return tables[i].RemoteName < tables[j].RemoteName })

	exclusions := []ClusterExportExclusion{
		{RemoteName: "srv_config", Destination: "server.yml"},
		{RemoteName: "srv_config_meta", Destination: "server.yml"},
		{RemoteName: "srv_secrets", Destination: "secrets.yml"},
		{RemoteName: "assets.*", Destination: "{data_dir}/assets/"},
	}
	for name := range clusterOnlyExportTables {
		exclusions = append(exclusions, ClusterExportExclusion{
			RemoteName: exportRemoteName("srv_", name), Destination: "none (cluster-only table)",
		})
	}
	for name, destination := range nonExportableProjectTables {
		exclusions = append(exclusions, ClusterExportExclusion{
			RemoteName: exportRemoteName("srv_", name), Destination: destination,
		})
	}
	for name, destination := range nonExportableUserTables {
		exclusions = append(exclusions, ClusterExportExclusion{
			RemoteName: exportRemoteName("usr_", name), Destination: destination,
		})
	}
	sort.Slice(exclusions, func(i, j int) bool { return exclusions[i].RemoteName < exclusions[j].RemoteName })
	return tables, exclusions
}

func exportRemoteName(prefix, name string) string {
	if strings.HasPrefix(name, prefix) {
		return name
	}
	return prefix + name
}

var clusterOnlyExportTables = map[string]bool{
	"nodes":               true,
	"cluster_join_tokens": true,
	"srv_cluster_state":   true,
	"outbox":              true,
	"replica_acks":        true,
	"secret_audit":        true,
}
