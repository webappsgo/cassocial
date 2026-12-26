package store

import (
	"context"
	crand "crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	mathrand "math/rand"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	mssql "github.com/microsoft/go-mssqldb"
	"github.com/tursodatabase/libsql-client-go/libsql"
	_ "modernc.org/sqlite"
)

// generateUUID returns a random hex string suitable for use as a row ID.
func generateUUID() string {
	b := make([]byte, 16)
	_, _ = crand.Read(b)
	return fmt.Sprintf("%x", b)
}

// NewUUID is the exported form of generateUUID for use by other packages.
func NewUUID() string {
	return generateUUID()
}

// sqliteTimeFmt is SQLite's native datetime format for string comparison
// with datetime('now') and CURRENT_TIMESTAMP.
const sqliteTimeFmt = "2006-01-02 15:04:05"

// BindTime returns a value suitable for binding a time.Time in a prepared
// statement. For SQLite the driver stores time.Time as RFC3339 (with 'T'
// separator and 'Z' suffix), which SQLite's datetime() function cannot parse
// in all versions. Pre-formatting to SQLite's native space-separated format
// ensures that plain string comparison with datetime('now') works correctly.
// For other drivers (postgres, mysql), time.Time is returned as-is.
func (db *DB) BindTime(t time.Time) interface{} {
	if db.Driver == "sqlite" || db.Driver == "libsql" {
		return t.UTC().Format(sqliteTimeFmt)
	}
	return t
}

// BindNullableTime returns a value suitable for binding a *time.Time that
// may be nil (NULL in the database). Nil is passed through as nil. Non-nil
// values are formatted via BindTime.
func (db *DB) BindNullableTime(t *time.Time) interface{} {
	if t == nil {
		return nil
	}
	return db.BindTime(*t)
}

// Rebind replaces `?` with `$N` for PostgreSQL and `@pN` for SQL Server.
// SQLite and MySQL keep question-mark placeholders.
func (db *DB) Rebind(query string) string {
	_, query = db.routeSQL(query)
	if db.Driver == "sqlserver" {
		return rebindSQLServer(query)
	}
	if db.Driver != "postgres" && db.Driver != "pgx" {
		return query
	}
	var out []byte
	n := 1
	for i := 0; i < len(query); i++ {
		if query[i] == '?' {
			out = append(out, fmt.Sprintf("$%d", n)...)
			n++
		} else {
			out = append(out, query[i])
		}
	}
	return string(out)
}

// ExecR runs Exec after rebinding `?` placeholders for the current driver.
func (db *DB) ExecR(query string, args ...interface{}) (sql.Result, error) {
	if db.Driver == "sqlserver" {
		query = db.adaptSQL(query)
	}
	return db.Exec(db.Rebind(query), args...)
}

// QueryR runs Query after rebinding `?` placeholders for the current driver.
func (db *DB) QueryR(query string, args ...interface{}) (*DatabaseRows, error) {
	return db.Query(db.Rebind(query), args...)
}

// QueryRowR runs QueryRow after rebinding `?` placeholders for the current driver.
func (db *DB) QueryRowR(query string, args ...interface{}) *DatabaseRow {
	return db.QueryRow(db.Rebind(query), args...)
}

type DB struct {
	writeDB *sql.DB
	// userWrite is the separately backed-up users.db handle for SQLite. Remote
	// drivers use the shared database handle and table prefixes instead.
	userWrite           *sql.DB
	Driver              string
	backupDir           string
	serverPath          string
	usersPath           string
	serverRead          *sql.DB
	usersRead           *sql.DB
	adminIDMap          map[string]string
	migrationUsersConn  *sql.Conn
	accountKeyMu        sync.RWMutex
	accountKeyTypes     map[string]AccountKeyType
	accountKeyColumns   map[string]string
	databaseAnomalyMu   sync.Mutex
	databaseAnomalyHook func(DatabaseAnomaly)
	databaseAnomalies   map[string]DatabaseAnomaly
	schemaMu            sync.RWMutex
	expectedSchema      map[string]map[string]map[string]struct{}
	trackSchemaExec     bool
	closeOnce           sync.Once
	closeErr            error
}

// Connect establishes a database connection
func Connect(driver, dbPath string) (*DB, error) {
	return ConnectWithDBDir(driver, dbPath, "")
}

// ConnectWithDBDir resolves SQLite locations before opening the database.
func ConnectWithDBDir(driver, databaseURL, dbDir string, tokens ...string) (*DB, error) {
	var dsn string
	dbPath := databaseURL
	token := ""
	backupDir := ""
	if len(tokens) != 0 {
		token = tokens[0]
	}
	if len(tokens) > 1 {
		backupDir = tokens[1]
	}
	inMemory := driver == "sqlite" && dbPath == ":memory:"
	memoryID := ""
	if inMemory {
		memoryID = generateUUID()
		dbPath = "file:cassocial-server-memory-" + memoryID + "?mode=memory&cache=shared"
	}

	// Build DSN based on driver
	switch driver {
	case "sqlite":
		if !inMemory {
			resolvedPath, err := resolveSQLitePath(databaseURL, dbDir)
			if err != nil {
				return nil, err
			}
			dbPath = resolvedPath
		}
		// Ensure directory exists
		dir := filepath.Dir(dbPath)
		if err := os.MkdirAll(dir, 0755); err != nil {
			return nil, fmt.Errorf("failed to create database directory: %w", err)
		}
		if filepath.Base(dbPath) == "server.db" {
			if _, err := os.Stat(dbPath); os.IsNotExist(err) {
				legacyPath := filepath.Join(filepath.Dir(dbPath), "cassocial.db")
				if _, legacyErr := os.Stat(legacyPath); legacyErr == nil {
					return nil, fmt.Errorf("legacy SQLite database detected; run cassocial --maintenance adopt-sqlite-split before startup")
				}
			}
		}
		dsn = sqliteDSN(dbPath, false)

	case "pgx", "postgres":
		driver = "pgx"
		dsn = dbPath // Expected to be connection string

	case "libsql", "turso":
		driver = "libsql"
		dsn = dbPath

	case "mysql":
		dsn = dbPath // Expected to be connection string

	case "mssql", "sqlserver":
		driver = "sqlserver"
		dsn = normalizeSQLServerDSN(dbPath)

	default:
		return nil, fmt.Errorf("unsupported database driver: %s", driver)
	}

	var db *sql.DB
	if driver == "libsql" {
		parsed, parseErr := url.Parse(dsn)
		if parseErr != nil || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
			return nil, fmt.Errorf("invalid database URL for key server.database.url")
		}
		switch strings.ToLower(parsed.Scheme) {
		case "libsql", "https", "http":
		default:
			return nil, fmt.Errorf("unsupported libSQL database URL scheme for key server.database.url")
		}
		if parsed.RawQuery != "" {
			return nil, fmt.Errorf("database URL query parameters are not allowed for key server.database.url")
		}
		if strings.EqualFold(parsed.Scheme, "http") {
			if err := validatePrivateLibSQLHost(parsed.Hostname()); err != nil {
				return nil, err
			}
		}
		connectorOptions := make([]libsql.Option, 0, 1)
		if token != "" {
			connectorOptions = append(connectorOptions, libsql.WithAuthToken(token))
		}
		connector, connectorErr := libsql.NewConnector(dsn, connectorOptions...)
		if connectorErr != nil {
			return nil, fmt.Errorf("failed to create libSQL database connector: %w", connectorErr)
		}
		db = sql.OpenDB(connector)
	} else {
		var openErr error
		db, openErr = sql.Open(driver, dsn)
		if openErr != nil {
			return nil, fmt.Errorf("failed to open database: %w", openErr)
		}
	}

	if driver == "sqlite" {
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)
		db.SetConnMaxLifetime(0)
	}
	if err := db.Ping(); err != nil {
		return nil, fmt.Errorf("failed to ping database: %w", err)
	}
	if driver == "sqlite" && !inMemory {
		if err := verifyWAL(db, dbPath); err != nil {
			_ = db.Close()
			return nil, err
		}
	}

	result := &DB{writeDB: db, Driver: driver, backupDir: backupDir}
	if driver == "sqlite" {
		usersPath := filepath.Join(filepath.Dir(dbPath), "users.db")
		if inMemory {
			usersPath = "file:cassocial-users-memory-" + memoryID + "?mode=memory&cache=shared"
		}
		users, err := sql.Open("sqlite", sqliteDSN(usersPath, false))
		if err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("open users database: %w", err)
		}
		if err := users.Ping(); err != nil {
			_ = users.Close()
			_ = db.Close()
			return nil, fmt.Errorf("ping users database: %w", err)
		}
		if !inMemory {
			if err := verifyWAL(users, usersPath); err != nil {
				_ = users.Close()
				_ = db.Close()
				return nil, err
			}
		}
		users.SetMaxOpenConns(1)
		users.SetMaxIdleConns(1)
		users.SetConnMaxLifetime(0)
		result.userWrite = users
		result.serverPath, result.usersPath = dbPath, usersPath
		serverRead, err := sql.Open("sqlite", sqliteDSN(dbPath, true))
		if err != nil {
			_ = users.Close()
			_ = db.Close()
			return nil, fmt.Errorf("open server read handle: %w", err)
		}
		serverRead.SetMaxOpenConns(25)
		if !inMemory {
			if err := verifyWAL(serverRead, dbPath); err != nil {
				_ = serverRead.Close()
				_ = users.Close()
				_ = db.Close()
				return nil, err
			}
		}
		usersRead, err := sql.Open("sqlite", sqliteDSN(usersPath, true))
		if err != nil {
			_ = serverRead.Close()
			_ = users.Close()
			_ = db.Close()
			return nil, fmt.Errorf("open users read handle: %w", err)
		}
		usersRead.SetMaxOpenConns(25)
		if !inMemory {
			if err := verifyWAL(usersRead, usersPath); err != nil {
				_ = usersRead.Close()
				_ = serverRead.Close()
				_ = users.Close()
				_ = db.Close()
				return nil, err
			}
		}
		result.serverRead, result.usersRead = serverRead, usersRead
		if err := detectUnadoptedSQLiteSplit(db, users); err != nil {
			_ = result.Close()
			return nil, err
		}
	} else {
		result.userWrite = db
	}
	return result, nil
}

func normalizeSQLServerDSN(dsn string) string {
	dsn = strings.TrimSpace(dsn)
	if strings.HasPrefix(strings.ToLower(dsn), "mssql://") {
		return "sqlserver://" + dsn[len("mssql://"):]
	}
	return dsn
}

func validatePrivateLibSQLHost(host string) error {
	addresses := make([]netip.Addr, 0, 1)
	if address, err := netip.ParseAddr(host); err == nil {
		addresses = append(addresses, address.Unmap())
	} else {
		resolved, lookupErr := net.LookupIP(host)
		if lookupErr != nil || len(resolved) == 0 {
			return fmt.Errorf("http libSQL database URL host must resolve to loopback or private addresses")
		}
		for _, address := range resolved {
			parsed, ok := netip.AddrFromSlice(address)
			if !ok {
				return fmt.Errorf("http libSQL database URL host must resolve to loopback or private addresses")
			}
			addresses = append(addresses, parsed.Unmap())
		}
	}
	for _, address := range addresses {
		if !address.IsLoopback() && !address.IsPrivate() {
			return fmt.Errorf("http libSQL database URL host must resolve to loopback or private addresses")
		}
	}
	return nil
}

func resolveSQLitePath(databaseURL, dbDir string) (string, error) {
	path := databaseURL
	if strings.HasPrefix(path, "file:") {
		parsed, err := url.Parse(path)
		if err != nil {
			return "", fmt.Errorf("invalid SQLite database URL: %w", err)
		}
		if parsed.RawQuery != "" || parsed.ForceQuery {
			return "", fmt.Errorf("SQLite database URL query is not allowed for key database.url")
		}
		if parsed.Host != "" {
			return "", fmt.Errorf("SQLite database URL host is not allowed for key database.url")
		}
		path = parsed.Path
	} else if strings.Contains(path, "?") {
		return "", fmt.Errorf("SQLite database URL query is not allowed for key database.url")
	}
	if path == "" {
		return "", fmt.Errorf("SQLite database path is empty for key database.url")
	}
	if !filepath.IsAbs(path) {
		if dbDir == "" {
			return "", fmt.Errorf("relative SQLite database path requires the database directory for key database.url")
		}
		path = filepath.Join(dbDir, path)
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve SQLite database path: %w", err)
	}
	return filepath.Clean(absolute), nil
}

func sqliteDSN(path string, readOnly bool) string {
	if path == ":memory:" {
		path = "file:cassocial-server-memory?mode=memory&cache=shared"
	} else if !strings.HasPrefix(path, "file:") {
		path = "file:" + filepath.ToSlash(path)
	}
	separator := "?"
	if strings.Contains(path, "?") {
		separator = "&"
	}
	dsn := path + separator + "_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)"
	if readOnly {
		return dsn + "&_pragma=query_only(1)"
	}
	return dsn + "&_txlock=immediate"
}

// SnapshotSQLiteFile creates a consistent online snapshot of one SQLite file.
func SnapshotSQLiteFile(sourcePath, snapshotPath string) error {
	if strings.TrimSpace(sourcePath) == "" || strings.TrimSpace(snapshotPath) == "" {
		return errors.New("SQLite source and snapshot paths are required")
	}
	source, err := sql.Open("sqlite", sqliteDSN(sourcePath, false))
	if err != nil {
		return fmt.Errorf("open SQLite snapshot source: %w", err)
	}
	source.SetMaxOpenConns(1)
	defer func() { _ = source.Close() }()
	if err := source.Ping(); err != nil {
		return fmt.Errorf("connect to SQLite snapshot source: %w", err)
	}
	statement := "VACUUM INTO '" + strings.ReplaceAll(snapshotPath, "'", "''") + "'"
	if _, err := source.Exec(statement); err != nil {
		return fmt.Errorf("create online SQLite snapshot: %w", err)
	}
	return nil
}

func (db *DB) createLibSQLPremigrationSnapshot(source *sql.Conn, table string) error {
	if source == nil || !regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`).MatchString(table) {
		return errors.New("a valid libSQL source table is required")
	}
	timestamp := time.Now().UTC().Format("20060102T150405Z")
	snapshot := table + "_premigration_" + timestamp
	var exists int
	if err := source.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, snapshot).Scan(&exists); err != nil {
		return fmt.Errorf("check snapshot table name: %w", err)
	}
	if exists != 0 {
		return errors.New("pre-migration snapshot table already exists")
	}
	var sourceRows int64
	if err := source.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM "`+table+`"`).Scan(&sourceRows); err != nil {
		return fmt.Errorf("count source rows: %w", err)
	}
	if _, err := source.ExecContext(context.Background(), `CREATE TABLE "`+snapshot+`" AS SELECT * FROM "`+table+`"`); err != nil {
		return fmt.Errorf("create libSQL snapshot table: %w", err)
	}
	var snapshotRows int64
	if err := source.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM "`+snapshot+`"`).Scan(&snapshotRows); err != nil {
		_, _ = source.ExecContext(context.Background(), `DROP TABLE "`+snapshot+`"`)
		return fmt.Errorf("count snapshot rows: %w", err)
	}
	if snapshotRows != sourceRows {
		_, _ = source.ExecContext(context.Background(), `DROP TABLE "`+snapshot+`"`)
		return fmt.Errorf("snapshot row count %d does not match source row count %d", snapshotRows, sourceRows)
	}
	return nil
}

func (db *DB) createSQLitePremigrationSnapshot(source *sql.Conn, sourcePath, table string) error {
	if db.backupDir == "" || source == nil {
		return errors.New("backup directory and SQLite source connection are required")
	}
	if !regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`).MatchString(table) {
		return errors.New("invalid table name")
	}
	directory := filepath.Join(db.backupDir, "premigration")
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create snapshot directory: %w", err)
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return fmt.Errorf("protect snapshot directory: %w", err)
	}
	base := filepath.Base(sourcePath)
	if base == "." || base == string(filepath.Separator) || base == "" || strings.HasPrefix(sourcePath, "file:") {
		base = "users.db"
	}
	name := base + "." + time.Now().UTC().Format("20060102T150405.000000000Z") + ".db"
	snapshotPath := filepath.Join(directory, name)
	if _, err := os.Lstat(snapshotPath); err == nil {
		return errors.New("snapshot path already exists")
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect snapshot path: %w", err)
	}
	var sourceRows int64
	if err := source.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM "`+table+`"`).Scan(&sourceRows); err != nil {
		return fmt.Errorf("count source rows: %w", err)
	}
	statement := "VACUUM INTO '" + strings.ReplaceAll(snapshotPath, "'", "''") + "'"
	if _, err := source.ExecContext(context.Background(), statement); err != nil {
		return fmt.Errorf("create online SQLite snapshot: %w", err)
	}
	if err := os.Chmod(snapshotPath, 0600); err != nil {
		_ = os.Remove(snapshotPath)
		return fmt.Errorf("protect snapshot file: %w", err)
	}
	copyDB, err := sql.Open("sqlite", sqliteDSN(snapshotPath, true))
	if err != nil {
		_ = os.Remove(snapshotPath)
		return fmt.Errorf("open snapshot for verification: %w", err)
	}
	defer func() { _ = copyDB.Close() }()
	var integrity string
	if err := copyDB.QueryRow(`PRAGMA integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
		_ = os.Remove(snapshotPath)
		if err != nil {
			return fmt.Errorf("check snapshot integrity: %w", err)
		}
		return fmt.Errorf("snapshot integrity check returned %q", integrity)
	}
	var snapshotRows int64
	if err := copyDB.QueryRow(`SELECT COUNT(*) FROM "` + table + `"`).Scan(&snapshotRows); err != nil {
		_ = os.Remove(snapshotPath)
		return fmt.Errorf("count snapshot rows: %w", err)
	}
	if snapshotRows != sourceRows {
		_ = os.Remove(snapshotPath)
		return fmt.Errorf("snapshot row count %d does not match source row count %d", snapshotRows, sourceRows)
	}
	return nil
}

func (db *DB) CleanupPremigrationSnapshots(now time.Time) error {
	if db.Driver == "libsql" {
		return db.cleanupLibSQLPremigrationSnapshots(now)
	}
	if db.backupDir == "" {
		return nil
	}
	directory := filepath.Join(db.backupDir, "premigration")
	entries, err := os.ReadDir(directory)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("list pre-migration snapshots: %w", err)
	}
	pattern := regexp.MustCompile(`^(server|users)\.db\.(\d{8}T\d{6}(?:\.\d{9})?Z)\.db$`)
	cutoff := now.UTC().Add(-7 * 24 * time.Hour)
	for _, entry := range entries {
		match := pattern.FindStringSubmatch(entry.Name())
		if match == nil || !entry.Type().IsRegular() {
			continue
		}
		created, err := parsePremigrationSnapshotTime(match[2])
		if err != nil || !created.Before(cutoff) {
			continue
		}
		if err := os.Remove(filepath.Join(directory, entry.Name())); err != nil {
			return fmt.Errorf("delete expired pre-migration snapshot %q: %w", entry.Name(), err)
		}
	}
	return nil
}

func parsePremigrationSnapshotTime(value string) (time.Time, error) {
	if strings.Contains(value, ".") {
		return time.Parse("20060102T150405.000000000Z", value)
	}
	return time.Parse("20060102T150405Z", value)
}

func (db *DB) cleanupLibSQLPremigrationSnapshots(now time.Time) error {
	if db.writeDB == nil {
		return errors.New("libSQL database handle is unavailable")
	}
	rows, err := db.writeDB.Query(`SELECT name FROM sqlite_master WHERE type='table'`)
	if err != nil {
		return fmt.Errorf("list libSQL tables for snapshot cleanup: %w", err)
	}
	var expired []string
	pattern := regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*_premigration_(\d{8}T\d{6}Z)$`)
	cutoff := now.UTC().Add(-7 * 24 * time.Hour)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read libSQL table name: %w", err)
		}
		match := pattern.FindStringSubmatch(name)
		if match == nil {
			continue
		}
		created, err := time.Parse("20060102T150405Z", match[1])
		if err == nil && created.Before(cutoff) {
			expired = append(expired, name)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate libSQL tables: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close libSQL table list: %w", err)
	}
	for _, name := range expired {
		if _, err := db.Exec(`DROP TABLE "` + strings.ReplaceAll(name, `"`, `""`) + `"`); err != nil {
			return fmt.Errorf("drop expired libSQL pre-migration snapshot %q: %w", name, err)
		}
	}
	return nil
}

const sqliteSplitApplicationID = 0x43535350

func detectUnadoptedSQLiteSplit(server, users *sql.DB) error {
	var appID, legacyUsers int
	if err := server.QueryRow("PRAGMA application_id").Scan(&appID); err != nil {
		return err
	}
	if appID == sqliteSplitApplicationID {
		return nil
	}
	if err := server.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('users','profiles','links','server_admins','sessions')`).Scan(&legacyUsers); err != nil {
		return err
	}
	if legacyUsers == 0 {
		return nil
	}
	return fmt.Errorf("legacy mixed SQLite database detected; run cassocial --maintenance adopt-sqlite-split before startup")
}

func verifyWAL(handle *sql.DB, path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var mode string
	if err := handle.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
		return fmt.Errorf("verify SQLite WAL for %q: %w", path, err)
	}
	if !strings.EqualFold(mode, "wal") {
		return fmt.Errorf("SQLite database %q refused WAL mode (reported %q)", path, mode)
	}
	return nil
}

// Close closes both local database files. Remote databases share one handle.
func (db *DB) Close() error {
	db.closeOnce.Do(func() { db.closeErr = db.closeHandles() })
	return db.closeErr
}

func (db *DB) closeHandles() error {
	if db.Driver == "sqlite" {
		var first error
		for _, handle := range []*sql.DB{db.writeDB, db.userWrite} {
			if handle != nil && db.ensureDatabaseWritable(databaseForHandle(db, handle)) == nil {
				if _, err := handle.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil && first == nil {
					first = fmt.Errorf("checkpoint SQLite database: %w", err)
				}
			}
		}
		for _, handle := range []*sql.DB{db.serverRead, db.usersRead, db.userWrite, db.writeDB} {
			if handle != nil && handle != db.writeDB && handle != db.userWrite {
				if err := handle.Close(); err != nil && first == nil {
					first = err
				}
			}
		}
		if db.userWrite != nil && db.userWrite != db.writeDB {
			if err := db.userWrite.Close(); err != nil && first == nil {
				first = err
			}
		}
		if db.writeDB != nil {
			if err := db.writeDB.Close(); err != nil && first == nil {
				first = err
			}
		}
		return first
	}
	if db.userWrite == nil || db.userWrite == db.writeDB {
		return db.writeDB.Close()
	}
	usersErr := db.userWrite.Close()
	serverErr := db.writeDB.Close()
	if usersErr != nil {
		return usersErr
	}
	return serverErr
}

var userTables = map[string]bool{
	"users": true, "admins": true, "server_admins": true, "tokens": true,
	"password_resets": true, "password_history": true, "email_verifications": true, "totp_secrets": true,
	"passkeys": true, "trusted_devices": true, "custom_domains": true, "custom_domain_audit": true,
	"passkey_challenges": true, "account_login_failures": true,
	"user_reauth_proofs": true,
	"reauth_proofs":      true,
	"profiles":           true, "links": true, "profile_themes": true, "qr_code_settings": true,
	"footer_items": true, "profile_tags": true, "profile_maintenance": true,
	"profile_verification": true, "featured_profiles": true, "import_jobs": true,
	"server_roles": true, "server_role_seeds": true, "invites": true,
	"data_exports": true, "user_consent": true, "user_consents": true, "api_keys": true, "api_webhooks": true,
	"analytics": true, "analytics_sessions": true, "analytics_hourly": true,
	"profile_views": true, "link_clicks": true, "shortlinks": true, "user_preferences": true,
	"two_factor_backup_codes": true, "email_verification_tokens": true,
	"password_reset_tokens": true,
	"recovery_keys":         true, "recovery_acknowledgements": true,
	"webauthn_challenges": true, "webauthn_users": true,
	"partial_sessions":   true,
	"user_notifications": true, "user_sessions": true, "user_activations": true, "user_activity": true,
	"server_admin_backup_codes": true, "admin_preferences": true, "admin_notifications": true,
	"external_oidc_sessions": true,
	"privacy_requests":       true, "privacy_subjects": true, "privacy_subjects_legacy": true,
	"breach_notifications":   true,
	"privacy_cleanup_outbox": true, "user_data_requests": true,
}

var serverTables = map[string]bool{
	"settings": true, "services": true, "themes": true, "audit_log": true,
	"learned_origins": true, "learned_origin_samples": true, "cluster_nodes": true, "nodes": true,
	"cluster_join_tokens": true, "outbox": true, "replica_acks": true, "health_statistics": true,
	"srv_cluster_state":    true,
	"health_request_hours": true, "admin_sessions": true, "app_secrets": true,
	"captcha_challenges": true, "security_reports": true, "security_thanks": true,
	"delivery_views": true, "security_allowlist": true, "security_pgp_key_metadata": true,
	"compliance_breaches": true, "compliance_breach_events": true, "compliance_reports": true, "compliance_report_lock": true,
	"agents": true, "agent_metrics": true, "agent_instructions": true,
	"ip_allowlist": true, "blocked_patterns": true, "reported_content": true,
	"app_secret_revocations": true,
	"oidc_logout_jtis":       true,
	"rate_limits":            true, "ip_blocks": true, "ip_block_history": true, "scheduler_tasks": true,
	"contact_webhook_outbox": true,
	"scheduler_history":      true, "scheduler_task_locks": true,
	"backups": true, "config": true, "config_meta": true,
	"srv_secrets": true, "srv_secret_audit": true, "secret_audit": true, "update_check_state": true,
}

func (db *DB) routeSQL(query string) (*sql.DB, string) {
	// Table ownership is determined only from SQL table positions. Identifiers in
	// predicates, literals, comments, and column lists are never rewritten.
	tables, edits := sqlTableOperands(query)
	owner := 0
	for _, table := range tables {
		t := strings.ToLower(table)
		if t == "information_schema" || t == "sys" {
			continue
		}
		kind := 0
		if userTables[t] {
			kind = 1
		} else if serverTables[t] {
			kind = 2
		}
		if kind == 0 {
			continue
		}
		if owner != 0 && owner != kind && db.usesSplitSQLite() {
			return nil, query
		}
		owner = kind
	}
	for i := len(edits) - 1; i >= 0; i-- {
		e := edits[i]
		if strings.EqualFold(e.name, "information_schema") || strings.EqualFold(e.name, "sys") {
			continue
		}
		query = query[:e.start] + db.tableName(e.name) + query[e.end:]
	}
	if db.usesSplitSQLite() && owner == 1 && db.userWrite != nil {
		return db.userWrite, query
	}
	return db.writeDB, query
}

type sqlEdit struct {
	start, end int
	name       string
}

func sqlTableOperands(query string) ([]string, []sqlEdit) {
	// Small SQL lexer: ignore quoted strings/comments and consume identifiers
	// following table-introducing keywords (including CREATE INDEX ON).
	type token struct {
		text       string
		start, end int
		word       bool
	}
	var ts []token
	for i := 0; i < len(query); {
		if query[i] == '\'' || query[i] == '"' || query[i] == '`' {
			q := query[i]
			s := i
			i++
			for i < len(query) {
				if query[i] == q {
					if i+1 < len(query) && query[i+1] == q {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			ts = append(ts, token{text: query[s+1 : i-1], start: s + 1, end: i - 1, word: q != '\''})
			continue
		}
		if query[i] == '-' && i+1 < len(query) && query[i+1] == '-' {
			for i < len(query) && query[i] != '\n' {
				i++
			}
			continue
		}
		if query[i] == '/' && i+1 < len(query) && query[i+1] == '*' {
			i += 2
			for i+1 < len(query) && (query[i] != '*' || query[i+1] != '/') {
				i++
			}
			if i+1 < len(query) {
				i += 2
			}
			continue
		}
		if isSQLIdentStart(query[i]) {
			s := i
			i++
			for i < len(query) && isSQLIdent(query[i]) {
				i++
			}
			ts = append(ts, token{text: query[s:i], start: s, end: i, word: true})
			continue
		}
		i++
	}
	var names []string
	var edits []sqlEdit
	for i, t := range ts {
		if !t.word {
			continue
		}
		k := strings.ToUpper(t.text)
		if k != "FROM" && k != "JOIN" && k != "INTO" && k != "UPDATE" && k != "TABLE" && k != "REFERENCES" && k != "ON" {
			continue
		}
		if k == "UPDATE" && i > 0 && (strings.EqualFold(ts[i-1].text, "BEFORE") || strings.EqualFold(ts[i-1].text, "AFTER") || strings.EqualFold(ts[i-1].text, "OF")) {
			continue
		}
		if k == "UPDATE" && i > 0 && strings.EqualFold(ts[i-1].text, "THEN") {
			continue
		}
		if k == "ON" {
			createTableTarget := false
			indexOrTriggerKeyword := false
			for j := i - 1; j >= 0; j-- {
				word := strings.ToUpper(ts[j].text)
				if word == "INDEX" || word == "TRIGGER" {
					indexOrTriggerKeyword = true
				}
				if word == "CREATE" {
					createTableTarget = indexOrTriggerKeyword
					break
				}
			}
			if !createTableTarget {
				continue
			}
		}
		next := i + 1
		if k == "TABLE" && next < len(ts) && strings.EqualFold(ts[next].text, "IF") {
			next++
			if next < len(ts) && strings.EqualFold(ts[next].text, "NOT") {
				next++
			}
			if next < len(ts) && strings.EqualFold(ts[next].text, "EXISTS") {
				next++
			}
		}
		if next >= len(ts) {
			continue
		}
		n := ts[next]
		if !n.word {
			continue
		}
		if (k == "FROM" || k == "JOIN") && (strings.EqualFold(n.text, "SELECT") || strings.EqualFold(n.text, "VALUES")) {
			continue
		}
		if k != "REFERENCES" {
			names = append(names, n.text)
		}
		edits = append(edits, sqlEdit{n.start, n.end, n.text})
	}
	return names, edits
}
func isSQLIdentStart(c byte) bool { return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func isSQLIdent(c byte) bool      { return isSQLIdentStart(c) || c >= '0' && c <= '9' }

func (db *DB) tableName(name string) string {
	name = strings.ToLower(name)
	if name == "dbo" {
		return name
	}
	name = strings.TrimPrefix(name, "dbo.")
	if name == "server_admins" {
		name = "admins"
	}
	if strings.HasPrefix(name, "srv_") || strings.HasPrefix(name, "usr_") {
		if db.Driver == "sqlserver" {
			return "dbo." + name
		}
		return name
	}
	if db.usesSplitSQLite() {
		return name
	}
	if userTables[name] {
		name = "usr_" + name
	} else if serverTables[name] {
		name = "srv_" + name
	}
	if db.Driver == "sqlserver" {
		return "dbo." + name
	}
	return name
}

func rebindSQLServer(query string) string {
	var output strings.Builder
	output.Grow(len(query) + 16)
	parameter := 1
	for index := 0; index < len(query); {
		switch {
		case query[index] == '\'' || query[index] == '"':
			quote := query[index]
			output.WriteByte(query[index])
			index++
			for index < len(query) {
				output.WriteByte(query[index])
				if query[index] == quote {
					index++
					if index < len(query) && query[index] == quote {
						output.WriteByte(query[index])
						index++
						continue
					}
					break
				}
				index++
			}
		case query[index] == '[':
			for index < len(query) {
				output.WriteByte(query[index])
				if query[index] == ']' {
					index++
					if index < len(query) && query[index] == ']' {
						output.WriteByte(query[index])
						index++
						continue
					}
					break
				}
				index++
			}
		case index+1 < len(query) && query[index:index+2] == "--":
			for index < len(query) && query[index] != '\n' {
				output.WriteByte(query[index])
				index++
			}
		case index+1 < len(query) && query[index:index+2] == "/*":
			depth := 1
			output.WriteString("/*")
			index += 2
			for index < len(query) && depth > 0 {
				if index+1 < len(query) && query[index:index+2] == "/*" {
					depth++
					output.WriteString("/*")
					index += 2
				} else if index+1 < len(query) && query[index:index+2] == "*/" {
					depth--
					output.WriteString("*/")
					index += 2
				} else {
					output.WriteByte(query[index])
					index++
				}
			}
		case query[index] == '?':
			_, _ = fmt.Fprintf(&output, "@p%d", parameter)
			parameter++
			index++
		default:
			output.WriteByte(query[index])
			index++
		}
	}
	return output.String()
}

func (db *DB) usesSplitSQLite() bool {
	return db.Driver == "sqlite" || (db.writeDB != nil && db.userWrite != nil && db.userWrite != db.writeDB)
}

// Exec, Query, and QueryRow route statements to the database that owns their
// tables while retaining the existing store API.
func (db *DB) Exec(query string, args ...any) (sql.Result, error) {
	if db.Driver == "sqlserver" {
		query = db.adaptSQL(query)
		query = db.Rebind(query)
	}
	handle, query := db.routeSQL(query)
	if handle == nil {
		return nil, fmt.Errorf("query spans SQLite server.db and users.db ownership")
	}
	if err := db.ensureDatabaseWritable(databaseForHandle(db, handle)); err != nil {
		return nil, err
	}
	if db.Driver == "sqlite" {
		var result sql.Result
		err := db.writeFor(context.Background(), handle == db.userWrite, func(tx *sql.Tx) error { var e error; result, e = tx.Exec(query, args...); return e })
		if err != nil {
			db.observeDatabaseError(databaseForHandle(db, handle), err)
		} else {
			db.recordExecutedSchema(databaseForHandle(db, handle), query)
		}
		return result, err
	}
	result, err := handle.Exec(query, args...)
	if err != nil {
		db.observeDatabaseError(databaseForHandle(db, handle), err)
	} else {
		db.recordExecutedSchema(databaseForHandle(db, handle), query)
	}
	return result, err
}

func (db *DB) Query(query string, args ...any) (*DatabaseRows, error) {
	if db.Driver == "sqlserver" {
		query = db.Rebind(db.adaptSQL(query))
	}
	handle, query := db.routeSQL(query)
	if handle == nil {
		return nil, fmt.Errorf("query spans SQLite server.db and users.db ownership")
	}
	database := databaseForHandle(db, handle)
	if sqlQueryMayWrite(query) {
		if err := db.ensureDatabaseWritable(database); err != nil {
			return nil, err
		}
	}
	handle = db.readFor(handle)
	queryTimeout := 5 * time.Second
	if strings.Contains(strings.ToUpper(query), " JOIN ") {
		queryTimeout = 15 * time.Second
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(queryTimeout, cancel)
	rows, err := handle.QueryContext(ctx, query, args...)
	if err != nil {
		cancel()
		db.observeDatabaseError(database, err)
		return nil, err
	}
	return &DatabaseRows{rows: rows, db: db, database: database, cancel: cancel}, nil
}

func (db *DB) QueryRow(query string, args ...any) *DatabaseRow {
	if db.Driver == "sqlserver" {
		query = db.Rebind(db.adaptSQL(query))
	}
	handle, query := db.routeSQL(query)
	if handle == nil {
		handle = db.serverRead
		if handle == nil {
			handle = db.writeDB
		}
		return &DatabaseRow{row: handle.QueryRow("SELECT * FROM cassocial_mixed_database_query_rejected"), db: db, database: databaseServer}
	}
	database := databaseForHandle(db, handle)
	if sqlQueryMayWrite(query) {
		if err := db.ensureDatabaseWritable(database); err != nil {
			return &DatabaseRow{db: db, database: database, err: err}
		}
	}
	handle = db.readFor(handle)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(5*time.Second, cancel)
	return &DatabaseRow{row: handle.QueryRowContext(ctx, query, args...), db: db, database: database}
}

func (db *DB) Ping() error {
	if err := db.writeDB.Ping(); err != nil {
		db.observeDatabaseError(databaseServer, err)
		return err
	}
	if db.Driver == "sqlite" && db.userWrite != nil && db.userWrite != db.writeDB {
		if err := db.userWrite.Ping(); err != nil {
			db.observeDatabaseError(databaseUsers, err)
			return err
		}
	}
	return nil
}

// CheckHealth runs a bounded query through both the server write and read handles.
func (db *DB) CheckHealth(ctx context.Context) error {
	if db == nil || db.writeDB == nil {
		return fmt.Errorf("server database handle unavailable")
	}
	for _, handle := range []*sql.DB{db.writeDB, db.readFor(db.writeDB)} {
		probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		var value int
		err := handle.QueryRowContext(probeCtx, "SELECT 1").Scan(&value)
		cancel()
		if err != nil {
			return err
		}
		if value != 1 {
			return fmt.Errorf("health query returned %d", value)
		}
	}
	return nil
}

func (db *DB) Stats() sql.DBStats {
	stats := db.writeDB.Stats()
	if db.Driver == "sqlite" && db.userWrite != nil && db.userWrite != db.writeDB {
		for _, handle := range []*sql.DB{db.userWrite, db.serverRead, db.usersRead} {
			other := handle.Stats()
			stats.MaxOpenConnections += other.MaxOpenConnections
			stats.OpenConnections += other.OpenConnections
			stats.InUse += other.InUse
			stats.Idle += other.Idle
			stats.WaitCount += other.WaitCount
			stats.WaitDuration += other.WaitDuration
			stats.MaxIdleClosed += other.MaxIdleClosed
			stats.MaxIdleTimeClosed += other.MaxIdleTimeClosed
			stats.MaxLifetimeClosed += other.MaxLifetimeClosed
		}
	}
	return stats
}

func (db *DB) readFor(handle *sql.DB) *sql.DB {
	if !db.usesSplitSQLite() {
		return handle
	}
	if handle == db.userWrite {
		if db.usersRead != nil {
			return db.usersRead
		}
		return handle
	}
	if db.serverRead != nil {
		return db.serverRead
	}
	return handle
}

// Write executes a bounded immediate transaction against the server database.
func (db *DB) Write(ctx context.Context, fn func(*sql.Tx) error) error {
	return db.writeFor(ctx, false, fn)
}

func (db *DB) writeUsers(ctx context.Context, fn func(*sql.Tx) error) error {
	return db.writeFor(ctx, true, fn)
}

// BeginUsers starts a transaction against the user-owned database.
func (db *DB) BeginUsers() (*sql.Tx, error) {
	handle := db.userWrite
	if handle == nil {
		handle = db.writeDB
	}
	if handle == nil {
		return nil, fmt.Errorf("user database handle unavailable")
	}
	if err := db.ensureDatabaseWritable(databaseUsers); err != nil {
		return nil, err
	}
	tx, err := handle.Begin()
	if err != nil {
		db.observeDatabaseError(databaseForHandle(db, handle), err)
	}
	return tx, err
}

func (db *DB) writeFor(ctx context.Context, users bool, fn func(*sql.Tx) error) (returnErr error) {
	database := databaseServer
	if users {
		database = databaseUsers
	}
	defer func() { db.observeDatabaseError(database, returnErr) }()
	handle := db.writeDB
	if users {
		handle = db.userWrite
	}
	if handle == nil {
		return fmt.Errorf("database handle unavailable")
	}
	if err := db.ensureDatabaseWritable(database); err != nil {
		return err
	}
	if db.Driver != "sqlite" {
		tx, err := handle.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if err = fn(tx); err != nil {
			_ = tx.Rollback()
			return err
		}
		return tx.Commit()
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		e := func() error {
			var tx *sql.Tx
			var beginErr error
			if users && db.migrationUsersConn != nil {
				tx, beginErr = db.migrationUsersConn.BeginTx(ctx, nil)
			} else {
				tx, beginErr = handle.BeginTx(ctx, nil)
			}
			if beginErr != nil {
				return beginErr
			}
			defer func() { _ = tx.Rollback() }()
			if callbackErr := fn(tx); callbackErr != nil {
				return callbackErr
			}
			if commitErr := tx.Commit(); commitErr != nil {
				var rollbackErr error
				if users && db.migrationUsersConn != nil {
					_, rollbackErr = db.migrationUsersConn.ExecContext(ctx, "ROLLBACK")
				} else {
					_, rollbackErr = handle.ExecContext(ctx, "ROLLBACK")
				}
				if rollbackErr != nil && !strings.Contains(strings.ToLower(rollbackErr.Error()), "no transaction") {
					return errors.Join(commitErr, fmt.Errorf("rollback SQLite transaction after commit failure: %w", rollbackErr))
				}
				return commitErr
			}
			return nil
		}()
		err = e
		if !isSQLiteBusy(err) {
			return err
		}
		delay := time.Duration(25<<attempt)*time.Millisecond + time.Duration(mathrand.Intn(25))*time.Millisecond
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return err
}
func isSQLiteBusy(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToUpper(err.Error())
	return strings.Contains(msg, "SQLITE_BUSY") || strings.Contains(msg, "SQLITE_LOCKED") || strings.Contains(msg, "DATABASE IS LOCKED")
}

func adoptLegacySQLiteDatabase(dbPath string) error {
	if filepath.Base(dbPath) != "server.db" {
		return nil
	}
	if _, err := os.Stat(dbPath); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	legacyPath := filepath.Join(filepath.Dir(dbPath), "cassocial.db")
	if _, err := os.Stat(legacyPath); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	legacy, err := sql.Open("sqlite", legacyPath)
	if err != nil {
		return fmt.Errorf("open %q: %w", legacyPath, err)
	}
	defer func() { _ = legacy.Close() }()

	temporary, err := os.CreateTemp(filepath.Dir(dbPath), ".server-db-adopt-*.tmp")
	if err != nil {
		return fmt.Errorf("create snapshot path: %w", err)
	}
	temporaryPath := temporary.Name()
	if err := temporary.Close(); err != nil {
		_ = os.Remove(temporaryPath)
		return fmt.Errorf("close snapshot path: %w", err)
	}
	if err := os.Remove(temporaryPath); err != nil {
		return fmt.Errorf("prepare snapshot path: %w", err)
	}
	defer func() { _ = os.Remove(temporaryPath) }()

	statement := "VACUUM INTO '" + strings.ReplaceAll(temporaryPath, "'", "''") + "'"
	if _, err := legacy.Exec(statement); err != nil {
		return fmt.Errorf("snapshot %q: %w", legacyPath, err)
	}
	if err := os.Chmod(temporaryPath, 0600); err != nil {
		return fmt.Errorf("restrict snapshot permissions: %w", err)
	}
	if err := os.Rename(temporaryPath, dbPath); err != nil {
		return fmt.Errorf("install snapshot as %q: %w", dbPath, err)
	}
	return nil
}

type schemaPhase uint8

const (
	schemaPhaseTables schemaPhase = iota
	schemaPhaseColumns
	schemaPhaseData
	schemaPhaseIndexes
)

func ensureSchemaPhases(steps ...func(schemaPhase) error) error {
	for phase := schemaPhaseTables; phase <= schemaPhaseIndexes; phase++ {
		for _, step := range steps {
			if err := step(phase); err != nil {
				return err
			}
		}
	}
	return nil
}

func schemaPhaseFor(statement schemaStatement) (schemaPhase, error) {
	for _, line := range strings.Split(statement.sql, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "--") {
			continue
		}
		upper := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(upper, "CREATE TABLE "):
			return schemaPhaseTables, nil
		case strings.HasPrefix(upper, "ALTER TABLE "):
			return schemaPhaseColumns, nil
		case strings.HasPrefix(upper, "INSERT "), strings.HasPrefix(upper, "INSERT OR "),
			strings.HasPrefix(upper, "UPDATE "), strings.HasPrefix(upper, "DELETE "),
			strings.HasPrefix(upper, "REPLACE "):
			return schemaPhaseData, nil
		case strings.HasPrefix(upper, "CREATE INDEX "), strings.HasPrefix(upper, "CREATE UNIQUE INDEX "),
			strings.HasPrefix(upper, "CREATE VIEW "), strings.HasPrefix(upper, "CREATE TRIGGER "):
			return schemaPhaseIndexes, nil
		default:
			return 0, fmt.Errorf("unclassified schema statement %q", statement.name)
		}
	}
	return 0, fmt.Errorf("empty schema statement %q", statement.name)
}

func orderedSchemaStatements() ([4][]schemaStatement, error) {
	var phases [4][]schemaStatement
	for _, statement := range schemaStatements {
		phase, err := schemaPhaseFor(statement)
		if err != nil {
			return phases, err
		}
		phases[phase] = append(phases[phase], statement)
	}
	return phases, nil
}

func runSchemaPhases(phases [4][]schemaStatement, apply func(schemaStatement) error, steps []func(schemaPhase) error, afterData func() error) error {
	for phase := schemaPhaseTables; phase <= schemaPhaseIndexes; phase++ {
		for _, statement := range phases[phase] {
			if err := apply(statement); err != nil {
				return err
			}
		}
		for _, step := range steps {
			if err := step(phase); err != nil {
				return err
			}
		}
		if phase == schemaPhaseData && afterData != nil {
			if err := afterData(); err != nil {
				return err
			}
		}
	}
	return nil
}

// EnsureSchema creates tables, adds columns, migrates data, and creates indexes
// in that order on every startup. It preserves rows and uses no migration files
// or schema-version table.
func (db *DB) EnsureSchema() error {
	db.schemaMu.Lock()
	db.trackSchemaExec = true
	db.schemaMu.Unlock()
	defer func() {
		db.schemaMu.Lock()
		db.trackSchemaExec = false
		db.schemaMu.Unlock()
	}()
	phases, err := orderedSchemaStatements()
	if err != nil {
		return err
	}
	steps := []func(schemaPhase) error{
		db.ensureUserAccountSchemaPhase,
		db.ensureMFACredentialSchemaPhase,
		db.ensureUserEmailSchemaPhase,
		db.ensureUserActivationSchemaPhase,
		db.ensureWebSessionSchemaPhase,
	}
	steps = append(steps,
		db.ensurePublicSecuritySchemaPhase,
		db.ensureInviteSchemaPhase,
		db.ensureUserComplianceRequestSchemaPhase,
		db.ensureCustomDomainSchemaPhase,
		db.ensureContactWebhookSchemaPhase,
	)
	if err := runSchemaPhases(phases, db.applySchemaStatement, steps, db.migrateLegacyLearnedOriginScheme); err != nil {
		return err
	}
	return db.ValidateSchema()
}

func (db *DB) applySchemaStatement(statement schemaStatement) error {
	if statement.name == "cluster remote schema" && (db.Driver == "sqlite" || db.Driver == "libsql") {
		return nil
	}
	sql, err := db.resolveAccountIDDDL(statement.sql)
	if err != nil {
		return fmt.Errorf("resolve account-key types in schema statement %s: %w", statement.name, err)
	}
	if db.Driver == "mysql" {
		exists, err := db.mysqlIndexAlreadyExists(sql)
		if err != nil {
			return fmt.Errorf("inspect schema statement %s: %w", statement.name, err)
		}
		if exists {
			return nil
		}
	}
	query := db.adaptSQL(sql)
	if _, err := db.ExecR(query); err != nil {
		if strings.Contains(strings.ToUpper(statement.sql), "ALTER TABLE") && isDuplicateColumnError(err) {
			return nil
		}
		if db.Driver == "sqlserver" && strings.Contains(strings.ToUpper(statement.sql), "INSERT OR IGNORE") && isSQLServerDuplicateKeyError(err) {
			return nil
		}
		return fmt.Errorf("apply schema statement %s: %w", statement.name, err)
	}
	return nil
}

// AdoptLegacySQLiteSplit performs the explicit, idempotent pre-start adoption
// from the former single-file database. It keeps a recoverable online backup
// and leaves all source rows in server.db.
func AdoptLegacySQLiteSplit(serverPath string, backupDirs ...string) error {
	backupDir := ""
	if len(backupDirs) > 0 {
		backupDir = backupDirs[0]
	}
	if filepath.Base(serverPath) != "server.db" {
		return fmt.Errorf("SQLite adoption requires the server.db path")
	}
	if err := os.MkdirAll(filepath.Dir(serverPath), 0700); err != nil {
		return err
	}
	if _, statErr := os.Stat(serverPath); os.IsNotExist(statErr) {
		legacyPath := filepath.Join(filepath.Dir(serverPath), "cassocial.db")
		if _, legacyErr := os.Stat(legacyPath); legacyErr == nil {
			legacy, openErr := sql.Open("sqlite", sqliteDSN(legacyPath, false))
			if openErr != nil {
				return openErr
			}
			legacy.SetMaxOpenConns(1)
			backupErr := backupSQLiteOnce(legacy, legacyPath+".pre-split.bak")
			_ = legacy.Close()
			if backupErr != nil {
				return fmt.Errorf("backup legacy source before adoption: %w", backupErr)
			}
		} else if !os.IsNotExist(legacyErr) {
			return legacyErr
		}
	} else if statErr != nil {
		return statErr
	}
	if err := adoptLegacySQLiteDatabase(serverPath); err != nil {
		return fmt.Errorf("prepare legacy SQLite database: %w", err)
	}
	server, err := sql.Open("sqlite", sqliteDSN(serverPath, false))
	if err != nil {
		return err
	}
	defer func() { _ = server.Close() }()
	usersPath := filepath.Join(filepath.Dir(serverPath), "users.db")
	users, err := sql.Open("sqlite", sqliteDSN(usersPath, false))
	if err != nil {
		return err
	}
	defer func() { _ = users.Close() }()
	server.SetMaxOpenConns(1)
	server.SetMaxIdleConns(1)
	users.SetMaxOpenConns(1)
	users.SetMaxIdleConns(1)
	var appID int
	if err = server.QueryRow("PRAGMA application_id").Scan(&appID); err != nil {
		return err
	}
	if appID == sqliteSplitApplicationID {
		return nil
	}
	var oldTables int
	if err = server.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('users','profiles','links','server_admins','sessions')`).Scan(&oldTables); err != nil {
		return err
	}
	if oldTables == 0 {
		if _, err = users.Exec(fmt.Sprintf("PRAGMA application_id = %d", sqliteSplitApplicationID)); err != nil {
			return err
		}
		_, err = server.Exec(fmt.Sprintf("PRAGMA application_id = %d", sqliteSplitApplicationID))
		return err
	}
	backupPath := serverPath + ".pre-split.bak"
	if err = backupSQLiteOnce(server, backupPath); err != nil {
		return fmt.Errorf("create required server.db adoption backup: %w", err)
	}
	usersBackup := usersPath + ".pre-split.bak"
	if _, statErr := os.Stat(usersPath); statErr == nil {
		if err = backupSQLiteOnce(users, usersBackup); err != nil {
			return fmt.Errorf("create required users.db adoption backup: %w", err)
		}
	} else if !os.IsNotExist(statErr) {
		return statErr
	}
	wrapped := &DB{writeDB: server, userWrite: users, Driver: "sqlite", backupDir: backupDir, serverPath: serverPath, usersPath: usersPath}
	if err := wrapped.prepareLegacyAccountKeyTables(server, users); err != nil {
		return fmt.Errorf("prepare legacy account-key types for SQLite split: %w", err)
	}
	if err = wrapped.EnsureSchema(); err != nil {
		return fmt.Errorf("prepare split schemas: %w", err)
	}
	migrationConn, err := users.Conn(context.Background())
	if err != nil {
		return err
	}
	wrapped.migrationUsersConn = migrationConn
	defer func() {
		_, _ = migrationConn.ExecContext(context.Background(), "PRAGMA foreign_keys = ON")
		wrapped.migrationUsersConn = nil
		_ = migrationConn.Close()
	}()
	if _, err = migrationConn.ExecContext(context.Background(), "PRAGMA foreign_keys = OFF"); err != nil {
		return err
	}
	if _, err = migrationConn.ExecContext(context.Background(), "ATTACH DATABASE ? AS adoption_server", serverPath); err != nil {
		return fmt.Errorf("attach server database for administrator reference adoption: %w", err)
	}
	if err = wrapped.rebuildAdminsForAdoption(); err != nil {
		return fmt.Errorf("adopt canonical administrator IDs: %w", err)
	}
	if err = wrapped.migrateLegacySQLiteUserTables(); err != nil {
		return fmt.Errorf("copy legacy rows to users.db: %w", err)
	}
	rows, checkErr := migrationConn.QueryContext(context.Background(), `PRAGMA foreign_key_check`)
	if checkErr != nil {
		return checkErr
	}
	if rows.Next() {
		var table string
		var rowID any
		var parent string
		var fk int
		_ = rows.Scan(&table, &rowID, &parent, &fk)
		_ = rows.Close()
		return fmt.Errorf("adoption left an invalid foreign key in %s referencing %s", table, parent)
	}
	if err = rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()
	if _, err = migrationConn.ExecContext(context.Background(), "PRAGMA foreign_keys = ON"); err != nil {
		return err
	}
	// The marker is written only after every source row has been copied. A
	// repeat after interruption safely resumes through INSERT OR IGNORE.
	if _, err = migrationConn.ExecContext(context.Background(), fmt.Sprintf("PRAGMA application_id = %d", sqliteSplitApplicationID)); err != nil {
		return err
	}
	if _, err = server.Exec(fmt.Sprintf("PRAGMA application_id = %d", sqliteSplitApplicationID)); err != nil {
		return err
	}
	return nil
}

func backupSQLiteOnce(db *sql.DB, backupPath string) error {
	if _, err := os.Stat(backupPath); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	escaped := strings.ReplaceAll(backupPath, "'", "''")
	if _, err := db.Exec("VACUUM INTO '" + escaped + "'"); err != nil {
		return err
	}
	return os.Chmod(backupPath, 0600)
}

func (db *DB) prepareLegacyAccountKeyTables(source, target *sql.DB) error {
	for _, item := range []struct{ source, target string }{{"users", "users"}, {"server_admins", "admins"}} {
		rows, err := source.Query(`PRAGMA table_info("` + item.source + `")`)
		if err != nil {
			return fmt.Errorf("inspect legacy %s key: %w", item.source, err)
		}
		var declaredType string
		for rows.Next() {
			var cid, notNull, primary int
			var name, kind string
			var defaultValue any
			if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primary); err != nil {
				_ = rows.Close()
				return fmt.Errorf("read legacy %s key: %w", item.source, err)
			}
			if name == "id" {
				declaredType = kind
				break
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read legacy %s key: %w", item.source, err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close legacy %s key metadata: %w", item.source, err)
		}
		if declaredType == "" {
			continue
		}
		keyType, err := accountKeyTypeFromSQL(declaredType)
		if err != nil {
			return fmt.Errorf("unsupported legacy %s.id declaration %q", item.source, declaredType)
		}
		if keyType != AccountKeyText {
			continue
		}
		var exists int
		if err := target.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, item.target).Scan(&exists); err != nil {
			return fmt.Errorf("inspect split %s table: %w", item.target, err)
		}
		if exists != 0 {
			continue
		}
		needle := "CREATE TABLE IF NOT EXISTS " + item.source + " ("
		var ddl string
		for _, statement := range schemaStatements {
			if strings.Contains(statement.sql, needle) {
				ddl = db.adaptSQL(statement.sql)
				break
			}
		}
		if ddl == "" {
			return fmt.Errorf("canonical account table DDL for %s was not found", item.source)
		}
		ddl = strings.Replace(ddl, needle, "CREATE TABLE IF NOT EXISTS "+item.target+" (", 1)
		ddl = strings.Replace(ddl, "id INTEGER PRIMARY KEY AUTOINCREMENT", "id "+declaredType+" PRIMARY KEY", 1)
		if _, err := target.Exec(ddl); err != nil {
			return fmt.Errorf("create split %s table with legacy key type: %w", item.target, err)
		}
	}
	return nil
}

func (db *DB) rebuildAdminsForAdoption() error {
	conn := db.migrationUsersConn
	if conn == nil {
		return errors.New("administrator adoption requires the pinned users writer")
	}
	info, err := conn.QueryContext(context.Background(), `PRAGMA table_info(admins)`)
	if err != nil {
		return err
	}
	var columns []string
	idType := ""
	idPrimary := false
	for info.Next() {
		var cid, notNull, primary int
		var name, kind string
		var defaultValue any
		if err = info.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primary); err != nil {
			_ = info.Close()
			return err
		}
		columns = append(columns, name)
		if name == "id" {
			idType = kind
			idPrimary = primary == 1
		}
	}
	if err = info.Err(); err != nil {
		_ = info.Close()
		return err
	}
	if err = info.Close(); err != nil {
		return err
	}
	if strings.EqualFold(strings.TrimSpace(idType), "INTEGER") && idPrimary {
		var ddl string
		if err = conn.QueryRowContext(context.Background(), `SELECT sql FROM sqlite_master WHERE type='table' AND name='admins'`).Scan(&ddl); err != nil {
			return err
		}
		if strings.Contains(strings.ToUpper(ddl), "AUTOINCREMENT") {
			return nil
		}
	}
	if idType == "" {
		return fmt.Errorf("users.db admins table has no id column")
	}
	keyType, err := accountKeyTypeFromSQL(idType)
	if err != nil {
		return fmt.Errorf("unsupported users.db admins key type %q", idType)
	}
	if keyType == AccountKeyText {
		return nil
	}
	canonical := map[string]bool{"id": true, "username": true, "email": true, "password_hash": true, "role": true, "is_primary": true, "totp_enabled": true, "two_factor_enabled": true, "totp_secret": true, "two_factor_secret": true, "created_at": true, "updated_at": true, "last_login": true, "source": true, "external_id": true, "groups": true, "last_sync": true}
	for _, column := range columns {
		if !canonical[column] {
			return fmt.Errorf("users.db admins has unsupported column %q; refusing to discard it during key adoption", column)
		}
	}
	rows, err := conn.QueryContext(context.Background(), `SELECT `+quotedColumns(columns)+` FROM admins ORDER BY rowid`)
	if err != nil {
		return err
	}
	type existingAdmin struct {
		oldID  string
		values []any
	}
	var admins []existingAdmin
	idIndex := -1
	for i, col := range columns {
		if col == "id" {
			idIndex = i
		}
	}
	for rows.Next() {
		values := make([]any, len(columns))
		dest := make([]any, len(columns))
		for i := range values {
			dest[i] = &values[i]
		}
		if err = rows.Scan(dest...); err != nil {
			_ = rows.Close()
			return err
		}
		oldID := fmt.Sprint(values[idIndex])
		stored := append([]any(nil), values[:idIndex]...)
		stored = append(stored, values[idIndex+1:]...)
		admins = append(admins, existingAdmin{oldID: oldID, values: stored})
	}
	if err = rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	insertColumns := make([]string, 0, len(columns)-1)
	for _, column := range columns {
		if column != "id" {
			insertColumns = append(insertColumns, column)
		}
	}
	quotedInsert := quotedColumns(insertColumns)
	marks := strings.TrimRight(strings.Repeat("?,", len(insertColumns)), ",")
	refsToRemap, err := adminReferenceTables(conn, "main")
	if err != nil {
		return err
	}
	serverRefs, err := adminReferenceTables(conn, "adoption_server")
	if err != nil {
		return err
	}
	newMap := make(map[string]string, len(admins))
	err = db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		if _, e := tx.Exec(`CREATE TABLE admins__adoption (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'admin', is_primary BOOLEAN DEFAULT 0, two_factor_enabled BOOLEAN DEFAULT 0, two_factor_secret TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, last_login TIMESTAMP, source TEXT NOT NULL DEFAULT 'local', external_id TEXT, "groups" TEXT NOT NULL DEFAULT '[]', last_sync INTEGER)`); e != nil {
			return e
		}
		for _, admin := range admins {
			if _, e := tx.Exec(`INSERT INTO admins__adoption (`+quotedInsert+`) VALUES (`+marks+`)`, admin.values...); e != nil {
				return e
			}
			var newID int64
			if e := tx.QueryRow(`SELECT id FROM admins__adoption WHERE username = ?`, adminString(columns, admin.values, "username")).Scan(&newID); e != nil {
				return e
			}
			newMap[admin.oldID] = strconv.FormatInt(newID, 10)
		}
		for _, table := range refsToRemap {
			if e := remapAdminRefTx(tx, table, newMap); e != nil {
				return e
			}
		}
		for _, table := range serverRefs {
			if e := remapAdminRefTx(tx, table, newMap); e != nil {
				return e
			}
		}
		if _, e := tx.Exec(`DROP TABLE admins`); e != nil {
			return e
		}
		if _, e := tx.Exec(`ALTER TABLE admins__adoption RENAME TO admins`); e != nil {
			return e
		}
		if _, e := tx.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_admins_external_identity ON admins(source, external_id)`); e != nil {
			return e
		}
		check, e := tx.Query(`PRAGMA foreign_key_check`)
		if e != nil {
			return e
		}
		if check.Next() {
			var table string
			var rowID any
			var parent string
			var fk int
			_ = check.Scan(&table, &rowID, &parent, &fk)
			_ = check.Close()
			return fmt.Errorf("foreign key check failed in %s referencing %s", table, parent)
		}
		if e = check.Err(); e != nil {
			_ = check.Close()
			return e
		}
		return check.Close()
	})
	if err != nil {
		return err
	}
	db.adminIDMap = newMap
	return nil
}

func quotedColumns(columns []string) string {
	quoted := make([]string, len(columns))
	for i, column := range columns {
		quoted[i] = `"` + strings.ReplaceAll(column, `"`, `""`) + `"`
	}
	return strings.Join(quoted, ",")
}

func adminReferenceTables(conn *sql.Conn, schema string) ([]string, error) {
	if schema != "main" && schema != "adoption_server" {
		return nil, fmt.Errorf("unsupported admin reference schema %q", schema)
	}
	rows, err := conn.QueryContext(context.Background(), `SELECT name FROM `+schema+`.sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	var names []string
	for rows.Next() {
		var name string
		if err = rows.Scan(&name); err != nil {
			_ = rows.Close()
			return nil, err
		}
		names = append(names, name)
	}
	if err = rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err = rows.Close(); err != nil {
		return nil, err
	}
	var refs []string
	for _, name := range names {
		if schema == "main" && name == "admins" {
			continue
		}
		rows, e := conn.QueryContext(context.Background(), `PRAGMA `+schema+`.table_info("`+strings.ReplaceAll(name, `"`, `""`)+`")`)
		if e != nil {
			return nil, e
		}
		hasAdminID := false
		for rows.Next() {
			var cid, notNull, primary int
			var column, kind string
			var defaultValue any
			if e = rows.Scan(&cid, &column, &kind, &notNull, &defaultValue, &primary); e != nil {
				_ = rows.Close()
				return nil, e
			}
			if column == "admin_id" {
				hasAdminID = true
			}
		}
		if e = rows.Err(); e != nil {
			_ = rows.Close()
			return nil, e
		}
		if e = rows.Close(); e != nil {
			return nil, e
		}
		if hasAdminID {
			refs = append(refs, schema+"."+name)
		}
	}
	return refs, nil
}

func adminString(columns []string, values []any, name string) string {
	index, idIndex := -1, -1
	for i, column := range columns {
		if column == name {
			index = i
		}
		if column == "id" {
			idIndex = i
		}
	}
	if index < 0 {
		return ""
	}
	if index > idIndex {
		index--
	}
	if index < len(values) {
		return fmt.Sprint(values[index])
	}
	return ""
}

func remapAdminRefTx(tx *sql.Tx, table string, mapping map[string]string) error {
	parts := strings.SplitN(table, ".", 2)
	if len(parts) != 2 {
		return fmt.Errorf("invalid administrator reference table %q", table)
	}
	quoted := `"` + strings.ReplaceAll(parts[0], `"`, `""`) + `"."` + strings.ReplaceAll(parts[1], `"`, `""`) + `"`
	rows, err := tx.Query(`SELECT DISTINCT admin_id FROM ` + quoted + ` WHERE admin_id IS NOT NULL`)
	if err != nil {
		return err
	}
	var oldIDs []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			_ = rows.Close()
			return err
		}
		oldIDs = append(oldIDs, id)
	}
	if err = rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	for _, oldID := range oldIDs {
		newID, ok := mapping[oldID]
		if !ok {
			return fmt.Errorf("%s.admin_id references unknown legacy administrator ID %q", table, oldID)
		}
		if _, err = tx.Exec(`UPDATE `+quoted+` SET admin_id = ? WHERE admin_id = ?`, newID, oldID); err != nil {
			return err
		}
	}
	return nil
}

// migrateLegacySQLiteUserTables copies user-owned rows left in the former
// single-file database into users.db. INSERT OR IGNORE keeps this safe to run
// on every startup and leaves the original rows intact as a recovery source.
func (db *DB) migrateLegacySQLiteUserTables() error {
	if db.userWrite == nil || db.userWrite == db.writeDB {
		return nil
	}
	tables := []struct{ source, target string }{
		{"users", "users"},
		{"profiles", "profiles"}, {"user_preferences", "user_preferences"},
		{"tokens", "tokens"}, {"email_verifications", "email_verifications"}, {"email_verification_tokens", "email_verification_tokens"},
		{"password_reset_tokens", "password_reset_tokens"}, {"two_factor_backup_codes", "two_factor_backup_codes"},
		{"admin_preferences", "admin_preferences"}, {"server_admin_backup_codes", "server_admin_backup_codes"},
		{"admin_notifications", "admin_notifications"}, {"user_notifications", "user_notifications"},
		{"links", "links"}, {"profile_themes", "profile_themes"}, {"qr_code_settings", "qr_code_settings"},
		{"footer_items", "footer_items"}, {"profile_tags", "profile_tags"}, {"profile_maintenance", "profile_maintenance"},
		{"profile_verification", "profile_verification"}, {"featured_profiles", "featured_profiles"},
		{"import_jobs", "import_jobs"}, {"data_exports", "data_exports"}, {"user_consent", "user_consent"},
		{"api_keys", "api_keys"}, {"api_webhooks", "api_webhooks"}, {"analytics", "analytics"},
		{"analytics_sessions", "analytics_sessions"}, {"analytics_hourly", "analytics_hourly"},
		{"profile_views", "profile_views"}, {"link_clicks", "link_clicks"}, {"shortlinks", "shortlinks"},
		{"user_sessions", "user_sessions"},
	}
	if err := db.copyLegacyAdmins(); err != nil {
		return fmt.Errorf("copy legacy administrators: %w", err)
	}
	if err := db.remapLegacyServerAdminSessions(); err != nil {
		return err
	}
	for _, item := range tables {
		if err := db.copyLegacyTable(item.source, item.target); err != nil {
			return fmt.Errorf("migrate %s to users.db.%s: %w", item.source, item.target, err)
		}
	}
	if err := db.migrateLegacyMixedSessions(); err != nil {
		return err
	}
	return nil
}

func (db *DB) copyLegacyAdmins() error {
	var exists int
	if err := db.writeDB.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='server_admins'`).Scan(&exists); err != nil || exists == 0 {
		return err
	}
	columns, err := sqliteColumnNames(db.writeDB, "server_admins")
	if err != nil {
		return err
	}
	oldIDIndex, usernameIndex := -1, -1
	for i, col := range columns {
		if col == "id" {
			oldIDIndex = i
		}
		if col == "username" {
			usernameIndex = i
		}
	}
	if oldIDIndex < 0 || usernameIndex < 0 {
		return fmt.Errorf("legacy admins table is missing its ID or username column")
	}
	targetHandle := sqliteQueryer(db.userWrite)
	if db.migrationUsersConn != nil {
		targetHandle = db.migrationUsersConn
	}
	targetColumns, err := sqliteColumnNames(targetHandle, "admins")
	if err != nil {
		return err
	}
	legacyColumns := []struct {
		name string
		ddl  string
	}{{"totp_enabled", "BOOLEAN NOT NULL DEFAULT FALSE"}, {"two_factor_enabled", "BOOLEAN NOT NULL DEFAULT FALSE"}, {"totp_secret", "TEXT"}, {"two_factor_secret", "TEXT"}}
	targetColumnSet := make(map[string]bool, len(targetColumns))
	for _, column := range targetColumns {
		targetColumnSet[column] = true
	}
	for _, legacy := range legacyColumns {
		sourceHasColumn := false
		for _, sourceColumn := range columns {
			if sourceColumn == legacy.name {
				sourceHasColumn = true
				break
			}
		}
		if !sourceHasColumn || targetColumnSet[legacy.name] {
			continue
		}
		if _, err := targetHandle.ExecContext(context.Background(), `ALTER TABLE admins ADD COLUMN `+legacy.name+` `+legacy.ddl); err != nil {
			return fmt.Errorf("preserve legacy administrator MFA column %s: %w", legacy.name, err)
		}
	}
	if targetColumns, err = sqliteColumnNames(targetHandle, "admins"); err != nil {
		return err
	}
	allowed := make(map[string]bool, len(targetColumns))
	for _, column := range targetColumns {
		allowed[column] = true
	}
	for _, column := range columns {
		if column != "id" && !allowed[column] {
			return fmt.Errorf("legacy server_admins has unsupported column %q; refusing to omit administrator data", column)
		}
	}
	keyType, err := db.AccountKeyType("admin")
	if err != nil {
		return fmt.Errorf("inspect split administrator key type: %w", err)
	}
	insertColumns := append([]string(nil), columns[:oldIDIndex]...)
	if keyType == AccountKeyText {
		insertColumns = append(insertColumns, columns[oldIDIndex])
	}
	insertColumns = append(insertColumns, columns[oldIDIndex+1:]...)
	quoted := make([]string, len(insertColumns))
	placeholders := make([]string, len(insertColumns))
	for i, col := range insertColumns {
		quoted[i] = `"` + strings.ReplaceAll(col, `"`, `""`) + `"`
		placeholders[i] = "?"
	}
	selectCols := make([]string, len(columns))
	for i, col := range columns {
		selectCols[i] = `"` + strings.ReplaceAll(col, `"`, `""`) + `"`
	}
	rows, err := db.writeDB.Query(`SELECT ` + strings.Join(selectCols, ",") + ` FROM server_admins ORDER BY created_at, username`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	if db.adminIDMap == nil {
		db.adminIDMap = make(map[string]string)
	}
	batch := make([][]any, 0, 500)
	oldIDs := make([]string, 0, 500)
	usernames := make([]string, 0, 500)
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		e := db.writeUsers(context.Background(), func(tx *sql.Tx) error {
			for i, values := range batch {
				insertValues := values
				if keyType == AccountKeyInteger {
					insertValues = append([]any(nil), values[:oldIDIndex]...)
					insertValues = append(insertValues, values[oldIDIndex+1:]...)
				}
				if _, err := tx.Exec(`INSERT OR IGNORE INTO admins (`+strings.Join(quoted, ",")+`) VALUES (`+strings.Join(placeholders, ",")+`)`, insertValues...); err != nil {
					return err
				}
				if keyType == AccountKeyText {
					var textID string
					if err := tx.QueryRow(`SELECT id FROM admins WHERE username = ?`, usernames[i]).Scan(&textID); err != nil {
						return err
					}
					if textID != oldIDs[i] {
						return fmt.Errorf("legacy administrator %q conflicts with existing ID %q", oldIDs[i], textID)
					}
					db.adminIDMap[oldIDs[i]] = textID
					continue
				}
				var id int64
				if err := tx.QueryRow(`SELECT id FROM admins WHERE username = ?`, usernames[i]).Scan(&id); err != nil {
					return err
				}
				mapped := strconv.FormatInt(id, 10)
				if prior, ok := db.adminIDMap[oldIDs[i]]; ok && prior != mapped {
					return fmt.Errorf("legacy administrator ID %q maps inconsistently to %s and %s", oldIDs[i], prior, mapped)
				}
				db.adminIDMap[oldIDs[i]] = mapped
			}
			return nil
		})
		if e != nil {
			return e
		}
		batch = batch[:0]
		oldIDs = oldIDs[:0]
		usernames = usernames[:0]
		time.Sleep(10 * time.Millisecond)
		return nil
	}
	for rows.Next() {
		values := make([]any, len(columns))
		dest := make([]any, len(columns))
		for i := range values {
			dest[i] = &values[i]
		}
		if err = rows.Scan(dest...); err != nil {
			return err
		}
		oldIDs = append(oldIDs, fmt.Sprint(values[oldIDIndex]))
		usernames = append(usernames, fmt.Sprint(values[usernameIndex]))
		record := append([]any(nil), values[:oldIDIndex]...)
		if keyType == AccountKeyText {
			record = append(record, values[oldIDIndex])
		}
		record = append(record, values[oldIDIndex+1:]...)
		batch = append(batch, record)
		if len(batch) == 500 {
			if err = flush(); err != nil {
				return err
			}
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	return flush()
}

func (db *DB) remapLegacyServerAdminSessions() error {
	var exists int
	if err := db.writeDB.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='admin_sessions'`).Scan(&exists); err != nil {
		return err
	}
	if exists > 0 {
		if err := db.Write(context.Background(), func(tx *sql.Tx) error { return remapAdminRefTx(tx, "main.admin_sessions", db.adminIDMap) }); err != nil {
			return err
		}
	}
	return nil
}

func (db *DB) copyLegacyTable(sourceTable, targetTable string) error {
	var exists int
	if err := db.writeDB.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, sourceTable).Scan(&exists); err != nil || exists == 0 {
		return err
	}
	sourceColumns, err := sqliteColumnNames(db.writeDB, sourceTable)
	if err != nil {
		return err
	}
	targetHandle := sqliteQueryer(db.userWrite)
	if db.migrationUsersConn != nil {
		targetHandle = db.migrationUsersConn
	}
	targetColumns, err := sqliteColumnNames(targetHandle, targetTable)
	if err != nil {
		return err
	}
	allowed := make(map[string]bool, len(targetColumns))
	for _, column := range targetColumns {
		allowed[column] = true
	}
	columns := make([]string, 0, len(sourceColumns))
	for _, column := range sourceColumns {
		if allowed[column] {
			columns = append(columns, column)
		}
	}
	if len(columns) == 0 {
		return nil
	}
	adminIDColumn := -1
	for i, column := range columns {
		if column == "admin_id" {
			adminIDColumn = i
			break
		}
	}
	quoted := make([]string, len(columns))
	placeholders := make([]string, len(columns))
	for i, column := range columns {
		quoted[i] = `"` + strings.ReplaceAll(column, `"`, `""`) + `"`
		placeholders[i] = "?"
	}
	rows, err := db.writeDB.Query(`SELECT ` + strings.Join(quoted, ",") + ` FROM "` + sourceTable + `"`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	insertSQL := `INSERT OR IGNORE INTO "` + targetTable + `" (` + strings.Join(quoted, ",") + `) VALUES (` + strings.Join(placeholders, ",") + `)`
	batch := make([][]any, 0, 500)
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		if err := db.writeUsers(context.Background(), func(tx *sql.Tx) error {
			for _, values := range batch {
				if _, err := tx.Exec(insertSQL, values...); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
		batch = batch[:0]
		time.Sleep(10 * time.Millisecond)
		return nil
	}
	for rows.Next() {
		values := make([]any, len(columns))
		dest := make([]any, len(columns))
		for i := range values {
			dest[i] = &values[i]
		}
		if err := rows.Scan(dest...); err != nil {
			return err
		}
		if adminIDColumn >= 0 {
			oldID := fmt.Sprint(values[adminIDColumn])
			mapped, ok := db.adminIDMap[oldID]
			if !ok {
				return fmt.Errorf("legacy %s.admin_id references unknown administrator ID %q", sourceTable, oldID)
			}
			values[adminIDColumn] = mapped
		}
		batch = append(batch, values)
		if len(batch) == 500 {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return flush()
}

type sqliteQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func sqliteColumnNames(handle sqliteQueryer, table string) ([]string, error) {
	rows, err := handle.QueryContext(context.Background(), `PRAGMA table_info("`+strings.ReplaceAll(table, `"`, `""`)+`")`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var columns []string
	for rows.Next() {
		var cid, notNull, primary int
		var name, kind string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primary); err != nil {
			return nil, err
		}
		columns = append(columns, name)
	}
	return columns, rows.Err()
}

// migrateLegacyMixedSessions separates rows from the former mixed session
// table. Source rows remain untouched; destination inserts are idempotent.
func (db *DB) migrateLegacyMixedSessions() error {
	var exists int
	if err := db.writeDB.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'sessions'`).Scan(&exists); err != nil || exists == 0 {
		return err
	}
	type legacySession struct {
		rowID                                  int64
		id, ownerID, ownerType, username, role string
		expiresAt, createdAt                   any
	}
	var last int64
	for {
		rows, err := db.writeDB.Query(`SELECT rowid,id,user_id,user_type,username,role,expires_at,created_at FROM sessions WHERE rowid>? ORDER BY rowid LIMIT 500`, last)
		if err != nil {
			return err
		}
		batch := make([]legacySession, 0, 500)
		for rows.Next() {
			var session legacySession
			if err = rows.Scan(&session.rowID, &session.id, &session.ownerID, &session.ownerType, &session.username, &session.role, &session.expiresAt, &session.createdAt); err != nil {
				_ = rows.Close()
				return err
			}
			batch = append(batch, session)
		}
		if err = rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err = rows.Close(); err != nil {
			return err
		}
		if len(batch) == 0 {
			return nil
		}
		last = batch[len(batch)-1].rowID
		for _, ownerType := range []string{"user", "admin"} {
			write := db.Write
			if ownerType == "user" {
				write = db.writeUsers
			}
			err = write(context.Background(), func(tx *sql.Tx) error {
				for _, session := range batch {
					if session.ownerType != ownerType {
						continue
					}
					ownerID := session.ownerID
					if ownerType == "admin" {
						mapped, ok := db.adminIDMap[ownerID]
						if !ok {
							return fmt.Errorf("legacy admin session references unknown administrator ID %q", ownerID)
						}
						ownerID = mapped
					}
					column, table := "user_id", "user_sessions"
					if ownerType == "admin" {
						column, table = "admin_id", "admin_sessions"
					}
					created := legacySessionUnix(session.createdAt)
					expires := legacySessionUnix(session.expiresAt)
					rowID, e := newOpaqueWebSessionID()
					if e != nil {
						return fmt.Errorf("generate migrated session row ID: %w", e)
					}
					query := `INSERT OR IGNORE INTO ` + table + ` (id, token_hash, ` + column + `, username, role, ip_address, user_agent, created_at, expires_at, last_active) VALUES (?, ?, ?, ?, ?, '', '', ?, ?, ?)`
					if _, e := tx.Exec(query, rowID, WebSessionTokenHash(session.id), ownerID, session.username, session.role, created, expires, created); e != nil {
						return e
					}
				}
				return nil
			})
			if err != nil {
				return err
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func legacySessionUnix(value any) int64 {
	switch v := value.(type) {
	case int64:
		return v
	case float64:
		return int64(v)
	case []byte:
		return legacySessionUnix(string(v))
	case string:
		if parsed, err := time.Parse(time.RFC3339Nano, v); err == nil {
			return parsed.Unix()
		}
		if parsed, err := time.Parse("2006-01-02 15:04:05", v); err == nil {
			return parsed.UTC().Unix()
		}
		var parsed int64
		_, _ = fmt.Sscan(v, &parsed)
		return parsed
	default:
		return 0
	}
}

func (db *DB) mysqlIndexAlreadyExists(query string) (bool, error) {
	_, query = db.routeSQL(query)
	marker := "CREATE INDEX IF NOT EXISTS "
	index := strings.Index(strings.ToUpper(query), marker)
	uniqueMarker := "CREATE UNIQUE INDEX IF NOT EXISTS "
	if uniqueIndex := strings.Index(strings.ToUpper(query), uniqueMarker); uniqueIndex >= 0 && (index < 0 || uniqueIndex < index) {
		marker = uniqueMarker
		index = uniqueIndex
	}
	if index < 0 {
		return false, nil
	}
	definition := strings.TrimSpace(query[index+len(marker):])
	fields := strings.Fields(definition)
	if len(fields) < 3 || !strings.EqualFold(fields[1], "ON") {
		return false, fmt.Errorf("invalid index statement")
	}
	table := strings.Trim(fields[2], "(`")
	var count int
	err := db.QueryRow(`SELECT COUNT(*) FROM information_schema.statistics
		WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ?`, table, fields[0]).Scan(&count)
	return count > 0, err
}

func isDuplicateColumnError(err error) bool {
	if err == nil {
		return false
	}
	if sqlServerErrorCode(err) == 2705 {
		return true
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "duplicate column") ||
		strings.Contains(message, "column already exists") ||
		strings.Contains(message, "duplicate column name") ||
		strings.Contains(message, "already exists")
}

func sqlServerErrorCode(err error) int32 {
	var serverError mssql.Error
	if errors.As(err, &serverError) {
		if len(serverError.All) != 0 {
			for index := len(serverError.All) - 1; index >= 0; index-- {
				if serverError.All[index].Number != 0 {
					return serverError.All[index].Number
				}
			}
		}
		return serverError.Number
	}
	var serverErrorPointer *mssql.Error
	if errors.As(err, &serverErrorPointer) && serverErrorPointer != nil {
		return serverErrorPointer.Number
	}
	return 0
}

func isSQLServerDuplicateKeyError(err error) bool {
	code := sqlServerErrorCode(err)
	return code == 2601 || code == 2627
}

// adaptSQL adapts SQLite SQL to PostgreSQL or MySQL
func (db *DB) adaptSQL(sql string) string {
	switch db.Driver {
	case "sqlserver":
		return db.adaptSQLServer(sql)
	case "sqlite":
		// SQLite cannot enforce foreign keys across the two database files.
		// These IDs remain logical references; server-side authorization and
		// audit event construction validate actors before rows are written.
		sql = strings.ReplaceAll(sql, "REFERENCES server_admins(", "REFERENCES admins(")
		if strings.Contains(sql, "CREATE TABLE IF NOT EXISTS audit_log") {
			sql = strings.ReplaceAll(sql, " REFERENCES users(id)", "")
		}
		if strings.Contains(sql, "CREATE TABLE IF NOT EXISTS blocked_patterns") {
			sql = strings.ReplaceAll(sql, " REFERENCES users(id)", "")
		}
		if strings.Contains(sql, "CREATE TABLE IF NOT EXISTS reported_content") {
			sql = strings.ReplaceAll(sql, " REFERENCES users(id)", "")
		}
		if strings.Contains(sql, "CREATE TABLE IF NOT EXISTS links") {
			sql = strings.ReplaceAll(sql, "service_id TEXT REFERENCES services(id)", "service_id TEXT")
		}
	case "pgx":
		// PostgreSQL integer columns hold Unix seconds and counters beyond 2038.
		sql = strings.ReplaceAll(sql, "INTEGER PRIMARY KEY AUTOINCREMENT", "BIGSERIAL PRIMARY KEY")
		sql = strings.ReplaceAll(sql, "TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16))))", "TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text")
		sql = strings.ReplaceAll(sql, "strftime('%s', 'now')", "EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)::bigint")
		sql = regexp.MustCompile(`\bINTEGER\b`).ReplaceAllString(sql, "BIGINT")
		sql = strings.ReplaceAll(sql, " TIMESTAMP", " TIMESTAMPTZ")
		booleanDefault := regexp.MustCompile(`(?i)(\bBOOLEAN\b(?:\s+NOT\s+NULL)?\s+DEFAULT\s+)([01])\b`)
		sql = booleanDefault.ReplaceAllStringFunc(sql, func(value string) string {
			parts := booleanDefault.FindStringSubmatch(value)
			if len(parts) != 3 {
				return value
			}
			if parts[2] == "0" {
				return parts[1] + "false"
			}
			return parts[1] + "true"
		})
		if strings.Contains(sql, "INSERT OR IGNORE INTO") {
			sql = strings.Replace(sql, "INSERT OR IGNORE INTO", "INSERT INTO", 1) + " ON CONFLICT DO NOTHING"
		}
		if strings.Contains(sql, "ALTER TABLE") {
			sql = strings.Replace(sql, " ADD COLUMN ", " ADD COLUMN IF NOT EXISTS ", 1)
		}

	case "mysql":
		// MySQL adaptations
		sql = strings.ReplaceAll(sql, "INTEGER PRIMARY KEY AUTOINCREMENT", "BIGINT PRIMARY KEY AUTO_INCREMENT")
		sql = strings.ReplaceAll(sql, `"groups"`, "`groups`")
		sql = strings.ReplaceAll(sql, "source TEXT", "source VARCHAR(255)")
		sql = strings.ReplaceAll(sql, "external_id TEXT", "external_id VARCHAR(255)")
		sql = strings.ReplaceAll(sql, "TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16))))", "CHAR(36) PRIMARY KEY DEFAULT (UUID())")
		// Epoch defaults must be written by the application: older MySQL and
		// MariaDB versions clamp UNIX_TIMESTAMP() at the 2038 boundary.
		sql = strings.ReplaceAll(sql, " DEFAULT (strftime('%s', 'now'))", "")
		sql = strings.ReplaceAll(sql, "strftime('%s', 'now')", "UNIX_TIMESTAMP()")
		sql = regexp.MustCompile(`\bINTEGER\b`).ReplaceAllString(sql, "BIGINT")
		sql = regexp.MustCompile(`\bTIMESTAMP\b`).ReplaceAllString(sql, "DATETIME")
		sql = strings.ReplaceAll(sql, "TEXT PRIMARY KEY", "VARCHAR(255) PRIMARY KEY")
		sql = strings.ReplaceAll(sql, "TEXT NOT NULL REFERENCES", "VARCHAR(255) NOT NULL REFERENCES")
		sql = strings.ReplaceAll(sql, "TEXT REFERENCES", "VARCHAR(255) REFERENCES")
		sql = strings.ReplaceAll(sql, "BOOLEAN DEFAULT 0", "TINYINT(1) DEFAULT 0")
		sql = strings.ReplaceAll(sql, "BOOLEAN DEFAULT 1", "TINYINT(1) DEFAULT 1")
		sql = strings.ReplaceAll(sql, "BOOLEAN DEFAULT", "TINYINT(1) DEFAULT")
		sql = strings.ReplaceAll(sql, "INSERT OR IGNORE", "INSERT IGNORE")
		sql = strings.ReplaceAll(sql, "CREATE UNIQUE INDEX IF NOT EXISTS", "CREATE UNIQUE INDEX")
		sql = strings.ReplaceAll(sql, "CREATE INDEX IF NOT EXISTS", "CREATE INDEX")
	}

	return sql
}

func (db *DB) adaptSQLServer(statement string) string {
	upper := strings.ToUpper(statement)
	if strings.Contains(upper, "CREATE TABLE") || strings.Contains(upper, "ALTER TABLE") {
		statement = regexp.MustCompile(`(?i)INTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT`).ReplaceAllString(statement, "BIGINT IDENTITY(1,1) PRIMARY KEY")
		statement = regexp.MustCompile(`(?i)TEXT\s+PRIMARY\s+KEY`).ReplaceAllString(statement, "NVARCHAR(255) PRIMARY KEY")
		statement = regexp.MustCompile(`(?i)TEXT\s+(UNIQUE\s+)?NOT\s+NULL\s+UNIQUE`).ReplaceAllString(statement, "NVARCHAR(255) NOT NULL UNIQUE")
		statement = regexp.MustCompile(`(?i)TEXT\s+UNIQUE`).ReplaceAllString(statement, "NVARCHAR(255) UNIQUE")
		statement = regexp.MustCompile(`(?i)TEXT\s+NOT\s+NULL\s+REFERENCES`).ReplaceAllString(statement, "NVARCHAR(255) NOT NULL REFERENCES")
		statement = regexp.MustCompile(`(?i)TEXT\s+REFERENCES`).ReplaceAllString(statement, "NVARCHAR(255) REFERENCES")
		statement = db.adaptSQLServerTextColumns(statement)
		statement = regexp.MustCompile(`(?i)\bTEXT\b`).ReplaceAllString(statement, "NVARCHAR(MAX)")
		statement = regexp.MustCompile(`(?i)\bINTEGER\b`).ReplaceAllString(statement, "BIGINT")
		statement = regexp.MustCompile(`(?i)\bBOOLEAN\b`).ReplaceAllString(statement, "BIT")
		booleanCheck := regexp.MustCompile(`(?i)(CHECK\s*\(\s*granted\s+IN\s*)\(\s*FALSE\s*,\s*TRUE\s*\)`)
		statement = booleanCheck.ReplaceAllString(statement, `${1}(0, 1)`)
		statement = regexp.MustCompile(`(?i)\bDEFAULT\s+FALSE\b`).ReplaceAllString(statement, "DEFAULT 0")
		statement = regexp.MustCompile(`(?i)\bDEFAULT\s+TRUE\b`).ReplaceAllString(statement, "DEFAULT 1")
		statement = regexp.MustCompile(`(?i)\bBLOB\b`).ReplaceAllString(statement, "VARBINARY(MAX)")
		statement = regexp.MustCompile(`(?i)\bTIMESTAMP\b`).ReplaceAllString(statement, "DATETIME2")
		statement = regexp.MustCompile(`(?i)\bUUID\b`).ReplaceAllString(statement, "UNIQUEIDENTIFIER")
		jsonColumn := regexp.MustCompile(`(?i)(\b([a-z_][a-z0-9_]*\s+)JSON\b)(\s+NOT\s+NULL)?`)
		statement = jsonColumn.ReplaceAllStringFunc(statement, func(value string) string {
			parts := jsonColumn.FindStringSubmatch(value)
			if len(parts) != 4 {
				return value
			}
			name := strings.TrimSpace(parts[2])
			return parts[2] + "NVARCHAR(MAX)" + parts[3] + " CHECK (ISJSON(" + name + ") = 1)"
		})
		statement = regexp.MustCompile(`(?i)\blength\s*\(`).ReplaceAllString(statement, "LEN(")
		statement = strings.ReplaceAll(statement, "lower(hex(randomblob(16)))", "LOWER(REPLACE(CONVERT(varchar(36), NEWID()), '-', ''))")
		statement = regexp.MustCompile(`(?i)strftime\('%s',\s*'now'\)`).ReplaceAllString(statement, "DATEDIFF_BIG(SECOND, CONVERT(datetime2, '1970-01-01T00:00:00', 126), SYSUTCDATETIME())")
		statement = db.adaptSQLServerVarchars(statement)
	}
	statement = db.guardSQLServerTables(statement)
	statement = db.guardSQLServerColumns(statement)
	statement = db.guardSQLServerIndexes(statement)
	statement = regexp.MustCompile(`(?i)INSERT\s+OR\s+IGNORE\s+INTO`).ReplaceAllString(statement, "INSERT INTO")
	return quoteSQLServerKeyIdentifiers(statement)
}

func quoteSQLServerKeyIdentifiers(statement string) string {
	var output strings.Builder
	output.Grow(len(statement))
	previousWord := ""
	for index := 0; index < len(statement); {
		if statement[index] == '\'' || statement[index] == '"' || statement[index] == '`' {
			quote := statement[index]
			start := index
			index++
			for index < len(statement) {
				if statement[index] == quote {
					if index+1 < len(statement) && statement[index+1] == quote {
						index += 2
						continue
					}
					index++
					break
				}
				index++
			}
			output.WriteString(statement[start:index])
			continue
		}
		if statement[index] == '[' {
			start := index
			index++
			for index < len(statement) {
				if statement[index] == ']' {
					if index+1 < len(statement) && statement[index+1] == ']' {
						index += 2
						continue
					}
					index++
					break
				}
				index++
			}
			output.WriteString(statement[start:index])
			continue
		}
		if index+1 < len(statement) && statement[index:index+2] == "--" {
			start := index
			for index < len(statement) && statement[index] != '\n' {
				index++
			}
			output.WriteString(statement[start:index])
			continue
		}
		if index+1 < len(statement) && statement[index:index+2] == "/*" {
			start := index
			index += 2
			for index+1 < len(statement) && statement[index:index+2] != "*/" {
				index++
			}
			if index+1 < len(statement) {
				index += 2
			}
			output.WriteString(statement[start:index])
			continue
		}
		if isSQLIdentStart(statement[index]) {
			start := index
			index++
			for index < len(statement) && isSQLIdent(statement[index]) {
				index++
			}
			word := statement[start:index]
			if strings.EqualFold(word, "key") && previousWord != "PRIMARY" && previousWord != "UNIQUE" && previousWord != "FOREIGN" {
				output.WriteString("[key]")
			} else {
				output.WriteString(word)
			}
			previousWord = strings.ToUpper(word)
			continue
		}
		output.WriteByte(statement[index])
		index++
	}
	return output.String()
}

func (db *DB) adaptSQLServerTextColumns(statement string) string {
	alterColumn := regexp.MustCompile(`(?i)(ALTER\s+TABLE\s+((?:dbo\.)?[a-z_][a-z0-9_]*)\s+ADD\s+(?:COLUMN\s+)?([a-z_][a-z0-9_]*\s+))TEXT\b`)
	statement = alterColumn.ReplaceAllStringFunc(statement, func(value string) string {
		parts := alterColumn.FindStringSubmatch(value)
		if len(parts) != 4 {
			return value
		}
		indexed := db.sqlServerIndexedColumns(parts[2])
		columnName := strings.ToLower(strings.TrimSpace(parts[3]))
		if indexed[columnName] {
			return parts[1] + "NVARCHAR(255)"
		}
		return value
	})
	createTable := regexp.MustCompile(`(?is)CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?((?:dbo\.)?[a-z_][a-z0-9_]*)\s*\(`)
	match := createTable.FindStringSubmatch(statement)
	if len(match) < 2 {
		return statement
	}
	indexed := db.sqlServerIndexedColumns(match[1])
	for _, line := range strings.Split(statement, "\n") {
		upper := strings.ToUpper(line)
		if !strings.Contains(upper, " UNIQUE") && !strings.Contains(upper, "PRIMARY KEY") {
			continue
		}
		if columnName := regexp.MustCompile(`^\s*([a-z_][a-z0-9_]*)\s+`).FindStringSubmatch(line); len(columnName) == 2 {
			indexed[strings.ToLower(columnName[1])] = true
		}
	}
	markSQLServerConstraintColumns(statement, indexed)
	column := regexp.MustCompile(`(?i)(\b[a-z_][a-z0-9_]*\s+)TEXT\b`)
	return column.ReplaceAllStringFunc(statement, func(value string) string {
		parts := column.FindStringSubmatch(value)
		if len(parts) != 2 {
			return value
		}
		columnName := regexp.MustCompile(`\w+`).FindString(parts[1])
		name := strings.ToLower(columnName)
		if indexed[name] {
			return parts[1] + "NVARCHAR(255)"
		}
		return value
	})
}

func (db *DB) sqlServerIndexedColumns(table string) map[string]bool {
	indexed := make(map[string]bool)
	table = db.tableName(table)
	indexStatement := regexp.MustCompile(`(?is)CREATE\s+(?:UNIQUE\s+)?INDEX\s+IF\s+NOT\s+EXISTS\s+[a-z_][a-z0-9_]*\s+ON\s+((?:dbo\.)?[a-z_][a-z0-9_]*)\s*\(([^)]*)\)`)
	for _, statement := range schemaStatements {
		match := indexStatement.FindStringSubmatch(statement.sql)
		if len(match) != 3 || db.tableName(match[1]) != table {
			continue
		}
		for _, field := range strings.Split(match[2], ",") {
			field = strings.TrimSpace(field)
			field = strings.TrimSuffix(strings.TrimSuffix(field, " DESC"), " ASC")
			if regexp.MustCompile(`^[a-z_][a-z0-9_]*$`).MatchString(field) {
				indexed[field] = true
			}
		}
	}
	return indexed
}

func markSQLServerConstraintColumns(statement string, indexed map[string]bool) {
	constraint := regexp.MustCompile(`(?i)\b(?:PRIMARY\s+KEY|UNIQUE)\s*\(([^)]*)\)`)
	for _, match := range constraint.FindAllStringSubmatch(statement, -1) {
		for _, field := range strings.Split(match[1], ",") {
			field = strings.TrimSpace(field)
			field = strings.TrimSuffix(strings.TrimSuffix(field, " DESC"), " ASC")
			if regexp.MustCompile(`^[a-z_][a-z0-9_]*$`).MatchString(field) {
				indexed[strings.ToLower(field)] = true
			}
		}
	}
}

func (db *DB) adaptSQLServerVarchars(statement string) string {
	indexed := make(map[string]bool)
	tableNameMatch := regexp.MustCompile(`(?i)(?:CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?|ALTER\s+TABLE\s+)((?:dbo\.)?[a-z_][a-z0-9_]*)`).FindStringSubmatch(statement)
	if len(tableNameMatch) == 2 {
		indexed = db.sqlServerIndexedColumns(tableNameMatch[1])
	}
	for _, line := range strings.Split(statement, "\n") {
		upper := strings.ToUpper(line)
		if !strings.Contains(upper, " UNIQUE") && !strings.Contains(upper, "PRIMARY KEY") {
			continue
		}
		if columnName := regexp.MustCompile(`^\s*([a-z_][a-z0-9_]*)\s+`).FindStringSubmatch(line); len(columnName) == 2 {
			indexed[strings.ToLower(columnName[1])] = true
		}
	}
	markSQLServerConstraintColumns(statement, indexed)
	column := regexp.MustCompile(`(?i)(\b[a-z_][a-z0-9_]*\s+)VARCHAR\s*\(\s*([0-9]+)\s*\)`)
	return column.ReplaceAllStringFunc(statement, func(value string) string {
		parts := column.FindStringSubmatch(value)
		if len(parts) != 3 {
			return value
		}
		width, err := strconv.Atoi(parts[2])
		if err != nil {
			return value
		}
		name := strings.ToLower(regexp.MustCompile(`\w+`).FindString(parts[1]))
		if indexed[name] {
			return parts[1] + "NVARCHAR(255)"
		}
		width *= 2
		if width > 4000 {
			width = 4000
		}
		return parts[1] + fmt.Sprintf("NVARCHAR(%d)", width)
	})
}

func (db *DB) guardSQLServerTables(statement string) string {
	createTable := regexp.MustCompile(`(?is)CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+((?:dbo\.)?[a-z_][a-z0-9_]*)\s*\(`)
	return createTable.ReplaceAllStringFunc(statement, func(value string) string {
		parts := createTable.FindStringSubmatch(value)
		if len(parts) != 2 {
			return value
		}
		table := db.tableName(parts[1])
		return fmt.Sprintf("IF OBJECT_ID(N'%s', N'U') IS NULL CREATE TABLE %s (", table, table)
	})
}

func (db *DB) guardSQLServerColumns(statement string) string {
	if strings.Contains(strings.ToUpper(statement), "IF COL_LENGTH(") {
		return statement
	}
	addColumn := regexp.MustCompile(`(?is)ALTER\s+TABLE\s+((?:dbo\.)?[a-z_][a-z0-9_]*)\s+ADD\s+(?:COLUMN\s+)?("?[a-z_][a-z0-9_]*"?)\s+`)
	return addColumn.ReplaceAllStringFunc(statement, func(value string) string {
		parts := addColumn.FindStringSubmatch(value)
		if len(parts) != 3 {
			return value
		}
		table := db.tableName(parts[1])
		column := strings.Trim(parts[2], `"`)
		return fmt.Sprintf("IF COL_LENGTH(N'%s', N'%s') IS NULL ALTER TABLE %s ADD %s ", table, column, table, parts[2])
	})
}

func (db *DB) guardSQLServerIndexes(statement string) string {
	createIndex := regexp.MustCompile(`(?is)CREATE\s+(UNIQUE\s+)?INDEX\s+IF\s+NOT\s+EXISTS\s+([a-z_][a-z0-9_]*)\s+ON\s+((?:dbo\.)?[a-z_][a-z0-9_]*)`)
	return createIndex.ReplaceAllStringFunc(statement, func(value string) string {
		parts := createIndex.FindStringSubmatch(value)
		if len(parts) != 4 {
			return value
		}
		table := db.tableName(parts[3])
		unique := strings.TrimSpace(parts[1])
		index := parts[2]
		return fmt.Sprintf("IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'%s' AND object_id = OBJECT_ID(N'%s')) CREATE %s INDEX %s ON %s", index, table, unique, index, table)
	})
}

// getEUID returns the effective user ID. Overridable in tests.
var getEUID = os.Geteuid

// getDataDirectory returns the appropriate data directory
func getDataDirectory() (string, error) {
	// Check for portable mode
	if _, err := os.Stat("./data"); err == nil {
		return "./data", nil
	}

	// Check if running as root/system
	if getEUID() == 0 {
		dir := "/var/lib/cassocial"
		if err := os.MkdirAll(dir, 0755); err != nil {
			return "", fmt.Errorf("create data directory %q: %w", dir, err)
		}
		return dir, nil
	}

	// User installation
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve user home directory: %w", err)
	}
	dir := filepath.Join(homeDir, ".local", "share", "cassocial")
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", fmt.Errorf("create data directory %q: %w", dir, err)
	}
	return dir, nil
}

// GetSetting retrieves a setting value
func (db *DB) GetSetting(key string) (string, error) {
	var value string
	err := db.QueryRowR("SELECT value FROM settings WHERE key = ?", key).Scan(&value)
	if err != nil {
		return "", err
	}
	return value, nil
}

// SetSetting updates or inserts a setting
func (db *DB) SetSetting(key, value string) error {
	var query string
	if db.Driver == "mysql" {
		query = `
			INSERT INTO settings (key, value, updated_at)
			VALUES (?, ?, CURRENT_TIMESTAMP)
			ON DUPLICATE KEY UPDATE value = VALUES(value), updated_at = CURRENT_TIMESTAMP
		`
	} else {
		query = `
			INSERT INTO settings (key, value, updated_at)
			VALUES (?, ?, CURRENT_TIMESTAMP)
			ON CONFLICT(key) DO UPDATE SET value = EXCLUDED.value, updated_at = CURRENT_TIMESTAMP
		`
	}

	_, err := db.ExecR(query, key, value)
	return err
}

// DeleteSetting removes one shared setting.
func (db *DB) DeleteSetting(key string) error {
	_, err := db.ExecR("DELETE FROM settings WHERE key = ?", key)
	return err
}

// GetAllSettings retrieves all settings
func (db *DB) GetAllSettings() (map[string]string, error) {
	rows, err := db.QueryR("SELECT key, value FROM settings")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	settings := make(map[string]string)
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return nil, err
		}
		settings[key] = value
	}

	return settings, rows.Err()
}

// User CRUD operations
// Per PART 23: Regular User operations

// GetUserByID retrieves a user by ID
func (db *DB) GetUserByID(id string) (*User, error) {
	accountID, err := db.AccountIDArg("user", id)
	if err != nil {
		return nil, err
	}
	user := &User{}
	user.AccountType = "user"
	err = db.QueryRowR(`
SELECT id, username, email, COALESCE(password_hash, ''), role, status,
       email_verified, created_at, updated_at, last_login
FROM users WHERE id = ?
`, accountID).Scan(
		&user.ID, &user.Username, &user.Email, &user.PasswordHash,
		&user.Role, &user.Status, &user.EmailVerified,
		&user.CreatedAt, &user.UpdatedAt, &user.LastLogin,
	)
	if err != nil {
		return nil, err
	}
	user.TwoFactorEnabled, err = db.HasActiveMFA("user", user.ID)
	if err != nil {
		return nil, err
	}
	return user, nil
}

// GetUserByEmail retrieves a user by email
func (db *DB) GetUserByEmail(email string) (*User, error) {
	user := &User{}
	user.AccountType = "user"
	err := db.QueryRowR(`
SELECT id, username, email, COALESCE(password_hash, ''), role, status,
       email_verified, created_at, updated_at, last_login
FROM users WHERE LOWER(email) = LOWER(?)
`, email).Scan(
		&user.ID, &user.Username, &user.Email, &user.PasswordHash,
		&user.Role, &user.Status, &user.EmailVerified,
		&user.CreatedAt, &user.UpdatedAt, &user.LastLogin,
	)
	if err != nil {
		return nil, err
	}
	user.TwoFactorEnabled, err = db.HasActiveMFA("user", user.ID)
	if err != nil {
		return nil, err
	}
	return user, nil
}

// GetUserByUsername retrieves a user by username
func (db *DB) GetUserByUsername(username string) (*User, error) {
	user := &User{}
	user.AccountType = "user"
	err := db.QueryRowR(`
SELECT id, username, email, COALESCE(password_hash, ''), role, status,
       email_verified, created_at, updated_at, last_login
FROM users WHERE LOWER(username) = LOWER(?)
`, username).Scan(
		&user.ID, &user.Username, &user.Email, &user.PasswordHash,
		&user.Role, &user.Status, &user.EmailVerified,
		&user.CreatedAt, &user.UpdatedAt, &user.LastLogin,
	)
	if err != nil {
		return nil, err
	}
	user.TwoFactorEnabled, err = db.HasActiveMFA("user", user.ID)
	if err != nil {
		return nil, err
	}
	return user, nil
}

// CreateUser creates a new user
func (db *DB) CreateUser(user *User) error {
	var roleID int64
	if err := db.QueryRowR(`SELECT id FROM server_roles WHERE name = ?`, user.Role).Scan(&roleID); err != nil {
		return fmt.Errorf("resolve regular-user role %q: %w", user.Role, err)
	}
	keyType, err := db.AccountKeyType("user")
	if err != nil {
		return err
	}
	if keyType == AccountKeyInteger {
		if db.Driver == "pgx" || db.Driver == "postgres" {
			err = db.QueryRowR(`
INSERT INTO users (username, email, password_hash, role, role_id, status,
                   email_verified, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
RETURNING id
`, user.Username, user.Email, user.PasswordHash, user.Role, roleID,
				user.Status, user.EmailVerified).Scan(&user.ID)
			return err
		}
		if db.Driver == "sqlserver" {
			query := fmt.Sprintf(`
INSERT INTO %s (username, email, password_hash, role, role_id, status,
                   email_verified, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
			`, db.tableName("users"))
			query = sqlServerInsertOutputID(query)
			return db.writeDB.QueryRow(rebindSQLServer(query), user.Username, user.Email, user.PasswordHash, user.Role, roleID,
				user.Status, user.EmailVerified).Scan(&user.ID)
		}
		result, insertErr := db.ExecR(`
INSERT INTO users (username, email, password_hash, role, role_id, status,
                   email_verified, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
`, user.Username, user.Email, user.PasswordHash, user.Role, roleID,
			user.Status, user.EmailVerified)
		if insertErr != nil {
			return insertErr
		}
		id, insertErr := result.LastInsertId()
		if insertErr != nil {
			return insertErr
		}
		user.ID = strconv.FormatInt(id, 10)
		return nil
	}
	if user.ID == "" {
		return fmt.Errorf("text user key requires an explicit ID")
	}
	_, err = db.ExecR(`
INSERT INTO users (id, username, email, password_hash, role, role_id, status,
                   email_verified, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
`, user.ID, user.Username, user.Email, user.PasswordHash, user.Role, roleID,
		user.Status, user.EmailVerified)
	return err
}

// UpdateUser updates an existing user
func (db *DB) UpdateUser(user *User) error {
	accountID, err := db.AccountIDArg("user", user.ID)
	if err != nil {
		return err
	}
	var roleID int64
	if err := db.QueryRowR(`SELECT id FROM server_roles WHERE name = ?`, user.Role).Scan(&roleID); err != nil {
		return fmt.Errorf("resolve regular-user role %q: %w", user.Role, err)
	}
	_, err = db.ExecR(`
UPDATE users SET
username = ?, email = ?, password_hash = ?, role = ?, role_id = ?, status = ?,
email_verified = ?,
updated_at = CURRENT_TIMESTAMP
WHERE id = ?
	`, user.Username, user.Email, user.PasswordHash, user.Role, roleID, user.Status,
		user.EmailVerified, accountID)
	return err
}

// DeleteUser deletes a user
func (db *DB) DeleteUser(id string) error {
	accountID, err := db.AccountIDArg("user", id)
	if err != nil {
		return err
	}
	_, err = db.ExecR("DELETE FROM users WHERE id = ?", accountID)
	return err
}

// ListUsers retrieves a paginated list of users
func (db *DB) ListUsers(limit, offset int) ([]*User, error) {
	rows, err := db.QueryR(`
SELECT id, username, email, COALESCE(password_hash, ''), role, status,
       email_verified, created_at, updated_at, last_login
FROM users
ORDER BY created_at DESC
LIMIT ? OFFSET ?
`, limit, offset)
	if db.Driver == "sqlserver" {
		rows, err = db.QueryR(`
SELECT id, username, email, COALESCE(password_hash, ''), role, status,
       email_verified, created_at, updated_at, last_login
FROM users
ORDER BY created_at DESC
OFFSET ? ROWS FETCH NEXT ? ROWS ONLY
`, offset, limit)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var users []*User
	for rows.Next() {
		user := &User{}
		user.AccountType = "user"
		if err := rows.Scan(
			&user.ID, &user.Username, &user.Email, &user.PasswordHash,
			&user.Role, &user.Status, &user.EmailVerified,
			&user.CreatedAt, &user.UpdatedAt, &user.LastLogin,
		); err != nil {
			return nil, err
		}
		user.TwoFactorEnabled, err = db.HasActiveMFA("user", user.ID)
		if err != nil {
			return nil, err
		}
		users = append(users, user)
	}

	return users, rows.Err()
}

// CountUsers returns the total number of users
func (db *DB) CountUsers() (int, error) {
	var count int
	err := db.QueryRowR("SELECT COUNT(*) FROM users").Scan(&count)
	return count, err
}

// Server Admin operations
// Per PART 23: Server Admins are separate from Regular Users

// GetServerAdminByID retrieves a server admin by ID
func (db *DB) GetServerAdminByID(id string) (*ServerAdmin, error) {
	accountID, err := db.AccountIDArg("admin", id)
	if err != nil {
		return nil, err
	}
	admin := &ServerAdmin{}
	err = db.QueryRowR(`
SELECT id, username, email, email_verified, password_hash, is_primary,
       created_at, updated_at, last_login
FROM server_admins WHERE id = ?
`, accountID).Scan(
		&admin.ID, &admin.Username, &admin.Email, &admin.EmailVerified, &admin.PasswordHash,
		&admin.IsPrimary,
		&admin.CreatedAt, &admin.UpdatedAt, &admin.LastLogin,
	)
	if err != nil {
		return nil, err
	}
	admin.TwoFactorEnabled, err = db.HasActiveMFA("admin", admin.ID)
	if err != nil {
		return nil, err
	}
	return admin, nil
}

// GetServerAdminByEmail retrieves a server admin by email
func (db *DB) GetServerAdminByEmail(email string) (*ServerAdmin, error) {
	admin := &ServerAdmin{}
	err := db.QueryRowR(`
SELECT id, username, email, email_verified, password_hash, is_primary,
       created_at, updated_at, last_login
FROM server_admins WHERE email = ?
`, email).Scan(
		&admin.ID, &admin.Username, &admin.Email, &admin.EmailVerified, &admin.PasswordHash,
		&admin.IsPrimary,
		&admin.CreatedAt, &admin.UpdatedAt, &admin.LastLogin,
	)
	if err != nil {
		return nil, err
	}
	admin.TwoFactorEnabled, err = db.HasActiveMFA("admin", admin.ID)
	if err != nil {
		return nil, err
	}
	return admin, nil
}

// GetServerAdminByUsername retrieves a server admin by username
func (db *DB) GetServerAdminByUsername(username string) (*ServerAdmin, error) {
	admin := &ServerAdmin{}
	err := db.QueryRowR(`
SELECT id, username, email, email_verified, password_hash, is_primary,
       created_at, updated_at, last_login
FROM server_admins WHERE username = ?
`, username).Scan(
		&admin.ID, &admin.Username, &admin.Email, &admin.EmailVerified, &admin.PasswordHash,
		&admin.IsPrimary,
		&admin.CreatedAt, &admin.UpdatedAt, &admin.LastLogin,
	)
	if err != nil {
		return nil, err
	}
	admin.TwoFactorEnabled, err = db.HasActiveMFA("admin", admin.ID)
	if err != nil {
		return nil, err
	}
	return admin, nil
}

// CreateServerAdmin creates a new server admin
func (db *DB) CreateServerAdmin(admin *ServerAdmin) error {
	keyType, err := db.AccountKeyType("admin")
	if err != nil {
		return err
	}
	if keyType == AccountKeyInteger {
		if db.Driver == "pgx" || db.Driver == "postgres" {
			err = db.QueryRowR(`INSERT INTO server_admins (username, email, email_verified, password_hash, is_primary, created_at, updated_at, password_changed_at) VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP) RETURNING id`, admin.Username, admin.Email, admin.EmailVerified, admin.PasswordHash, admin.IsPrimary).Scan(&admin.ID)
			return err
		}
		result, err := db.ExecR(`INSERT INTO server_admins (username, email, email_verified, password_hash, is_primary, created_at, updated_at, password_changed_at) VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`, admin.Username, admin.Email, admin.EmailVerified, admin.PasswordHash, admin.IsPrimary)
		if err != nil {
			return err
		}
		id, err := result.LastInsertId()
		if err != nil {
			return err
		}
		admin.ID = strconv.FormatInt(id, 10)
		return nil
	}
	if admin.ID == "" {
		return fmt.Errorf("text admin key requires an explicit ID")
	}
	_, err = db.ExecR(`
INSERT INTO server_admins (id, username, email, email_verified, password_hash, is_primary,
                            created_at, updated_at, password_changed_at)
VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
`, admin.ID, admin.Username, admin.Email, admin.EmailVerified, admin.PasswordHash, admin.IsPrimary,
	)
	return err
}

// UpdateServerAdmin updates an existing server admin
func (db *DB) UpdateServerAdmin(admin *ServerAdmin) error {
	accountID, err := db.AccountIDArg("admin", admin.ID)
	if err != nil {
		return err
	}
	_, err = db.ExecR(`
UPDATE server_admins SET
username = ?, email = ?, email_verified = ?, password_hash = ?, is_primary = ?,
updated_at = CURRENT_TIMESTAMP
WHERE id = ?
`, admin.Username, admin.Email, admin.EmailVerified, admin.PasswordHash, admin.IsPrimary,
		accountID)
	return err
}

// RenameServerAdminUsername updates one account under the user-store write lock.
func (db *DB) RenameServerAdminUsername(adminID, oldName, newName string) (bool, error) {
	accountID, err := db.AccountIDArg("admin", adminID)
	if err != nil {
		return false, err
	}
	changed := false
	err = db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		result, err := tx.Exec(db.Rebind("UPDATE admins SET username = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND username = ?"), newName, accountID, oldName)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		changed = count > 0
		return err
	})
	return changed, err
}

// DeleteServerAdmin deletes a server admin
// Per PART 23: Primary Admin cannot be deleted
func (db *DB) DeleteServerAdmin(id string) error {
	accountID, err := db.AccountIDArg("admin", id)
	if err != nil {
		return err
	}
	var isPrimary bool
	err = db.QueryRowR("SELECT is_primary FROM server_admins WHERE id = ?", accountID).Scan(&isPrimary)
	if err != nil {
		return err
	}

	if isPrimary {
		return fmt.Errorf("cannot delete primary admin")
	}

	_, err = db.ExecR("DELETE FROM server_admins WHERE id = ?", accountID)
	return err
}

// GetPrimaryAdmin retrieves the primary admin
func (db *DB) GetPrimaryAdmin() (*ServerAdmin, error) {
	admin := &ServerAdmin{}
	err := db.QueryRowR(`
SELECT id, username, email, email_verified, password_hash, is_primary,
       created_at, updated_at, last_login
FROM server_admins WHERE is_primary = ?
`, true).Scan(
		&admin.ID, &admin.Username, &admin.Email, &admin.EmailVerified, &admin.PasswordHash,
		&admin.IsPrimary,
		&admin.CreatedAt, &admin.UpdatedAt, &admin.LastLogin,
	)
	if err != nil {
		return nil, err
	}
	admin.TwoFactorEnabled, err = db.HasActiveMFA("admin", admin.ID)
	if err != nil {
		return nil, err
	}
	return admin, nil
}

// ListServerAdmins retrieves all server admins
func (db *DB) ListServerAdmins() ([]*ServerAdmin, error) {
	rows, err := db.QueryR(`
SELECT id, username, email, email_verified, password_hash, is_primary,
       created_at, updated_at, last_login
FROM server_admins
ORDER BY is_primary DESC, created_at ASC
`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var admins []*ServerAdmin
	for rows.Next() {
		admin := &ServerAdmin{}
		if err := rows.Scan(
			&admin.ID, &admin.Username, &admin.Email, &admin.EmailVerified, &admin.PasswordHash,
			&admin.IsPrimary,
			&admin.CreatedAt, &admin.UpdatedAt, &admin.LastLogin,
		); err != nil {
			return nil, err
		}
		admin.TwoFactorEnabled, err = db.HasActiveMFA("admin", admin.ID)
		if err != nil {
			return nil, err
		}
		admins = append(admins, admin)
	}

	return admins, rows.Err()
}

// Session operations
// Per PART 23: Session management for authentication

// CreateSession creates a new session
func (db *DB) CreateSession(session *Session) error {
	created := session.CreatedAt
	if created.IsZero() {
		created = time.Now().UTC()
	}
	subjectType := session.UserType
	if subjectType == "" {
		subjectType = "user"
	}
	rowID, err := newOpaqueWebSessionID()
	if err != nil {
		return err
	}
	token := session.CookieToken
	if token == "" {
		token = session.ID
	}
	return db.CreateWebSession(&WebSession{ID: rowID, Token: token, SubjectID: session.UserID, SubjectType: subjectType,
		Username: session.Username, Role: session.Role, CreatedAt: created, ExpiresAt: session.ExpiresAt, LastActivity: created})
}

// GetSession retrieves a session by ID
func (db *DB) GetSession(sessionID string) (*Session, error) {
	for _, subjectType := range []string{"user", "admin"} {
		stored, err := db.GetWebSession(sessionID, subjectType)
		if err == nil {
			return &Session{ID: stored.ID, CookieToken: sessionID, UserID: stored.SubjectID, UserType: subjectType, Username: stored.Username,
				Role: stored.Role, ExpiresAt: stored.ExpiresAt, CreatedAt: stored.CreatedAt}, nil
		}
		if err != sql.ErrNoRows {
			return nil, err
		}
	}
	return nil, sql.ErrNoRows
}

// DeleteSession deletes a session
func (db *DB) DeleteSession(sessionID string) error {
	if _, err := db.ExecR("DELETE FROM user_sessions WHERE token_hash = ? OR id = ?", WebSessionTokenHash(sessionID), sessionID); err != nil {
		return err
	}
	_, err := db.ExecR("DELETE FROM admin_sessions WHERE token_hash = ? OR id = ?", WebSessionTokenHash(sessionID), sessionID)
	return err
}

// DeleteSessionsByUserID deletes all sessions for a user
func (db *DB) DeleteSessionsByUserID(userID string) error {
	accountID, err := db.AccountIDArg("user", userID)
	if err != nil {
		return err
	}
	_, err = db.ExecR("DELETE FROM user_sessions WHERE user_id = ?", accountID)
	return err
}

// CleanupExpiredSessions removes expired sessions
func (db *DB) CleanupExpiredSessions() error {
	ctx := context.Background()
	now := time.Now().UTC().Unix()
	for _, sessionTable := range []struct {
		table     string
		userOwned bool
	}{{"user_sessions", true}, {"admin_sessions", false}} {
		if _, err := db.cleanupExpiredRows(ctx, sessionTable.userOwned, sessionTable.table, "id", "expires_at < ?", now); err != nil {
			return err
		}
	}
	return nil
}

// Email verification operations
// Per PART 23: Email verification flow

// CreateEmailVerificationToken creates a verification token.
// token.TokenHash must be the SHA-256 hex digest of the raw token — never the raw token itself.
func (db *DB) CreateEmailVerificationToken(token *EmailVerificationToken) error {
	if token == nil || token.UserID == "" || token.TokenHash == "" {
		return errors.New("email verification token is required")
	}
	user, err := db.GetUserByID(token.UserID)
	if err != nil {
		return err
	}
	return db.SaveUserEmailVerification(token.UserID, user.Email, "account", token.TokenHash, token.ExpiresAt)
}

// GetEmailVerificationToken retrieves a verification token by its SHA-256 hash.
func (db *DB) GetEmailVerificationToken(tokenHash string) (*EmailVerificationToken, error) {
	evt := &EmailVerificationToken{}
	err := db.QueryRowR(`
SELECT id, token_hash, user_id, expires_at, created_at
FROM email_verifications WHERE token_hash = ? AND user_type = 'user' AND purpose = 'account' AND verified_at IS NULL
`, tokenHash).Scan(&evt.ID, &evt.TokenHash, &evt.UserID, &evt.ExpiresAt, &evt.CreatedAt)
	if err != nil {
		return nil, err
	}
	return evt, nil
}

// DeleteEmailVerificationToken deletes a verification token by its SHA-256 hash.
func (db *DB) DeleteEmailVerificationToken(tokenHash string) error {
	_, err := db.ExecR("DELETE FROM email_verifications WHERE token_hash = ? AND user_type = 'user'", tokenHash)
	return err
}

// DeleteExpiredEmailVerificationTokens removes expired tokens
func (db *DB) DeleteExpiredEmailVerificationTokens() error {
	_, err := db.ExecR("DELETE FROM email_verifications WHERE expires_at <= ? OR verified_at IS NOT NULL", db.BindTime(time.Now().UTC()))
	return err
}

// Password reset operations
// Per PART 23: Password reset flow

// CreatePasswordResetToken creates a password reset token
func (db *DB) CreatePasswordResetToken(token *PasswordResetToken) error {
	if token == nil {
		return errors.New("password reset token is required")
	}
	created := token.CreatedAt
	if created.IsZero() {
		created = time.Now().UTC()
	}
	return db.CreatePasswordResetRecord(token.Token, token.UserID, created, token.ExpiresAt)
}

// GetPasswordResetToken retrieves a password reset token
func (db *DB) GetPasswordResetToken(token string) (*PasswordResetToken, error) {
	return db.GetPasswordResetRecord(token, time.Now().UTC())
}

// DeletePasswordResetToken deletes a password reset token
func (db *DB) DeletePasswordResetToken(token string) error {
	if token == "" {
		return errors.New("password reset token is required")
	}
	_, err := db.ExecR(`UPDATE password_resets SET used_at = ? WHERE token_hash = ? AND used_at IS NULL`, db.BindTime(time.Now().UTC()), passwordResetTokenHash(token))
	return err
}

// DeleteExpiredPasswordResetTokens removes expired tokens
func (db *DB) DeleteExpiredPasswordResetTokens() error {
	_, err := db.ExecR(`DELETE FROM password_resets WHERE used_at IS NOT NULL OR expires_at <= ?`, db.BindTime(time.Now().UTC()))
	return err
}

// CleanupExpiredTokens deletes expired credentials and simple challenges in
// batches of at most 500 rows per transaction, yielding between batches.
func (db *DB) CleanupExpiredTokens(ctx context.Context, now time.Time) (int64, error) {
	var total int64
	for _, item := range []struct {
		table, primary, condition string
		value                     any
	}{
		{"tokens", "id", "expires_at IS NOT NULL AND expires_at <= ?", db.BindTime(now)},
		{"password_resets", "id", "used_at IS NOT NULL OR expires_at <= ?", db.BindTime(now)},
		{"password_reset_tokens", "token", "expires_at <= ?", db.BindTime(now)},
		{"email_verifications", "id", "verified_at IS NOT NULL OR expires_at <= ?", db.BindTime(now)},
		{"email_verification_tokens", "id", "expires_at <= ?", db.BindTime(now)},
	} {
		count, err := db.cleanupExpiredRows(ctx, true, item.table, item.primary, item.condition, item.value)
		total += count
		if err != nil {
			return total, err
		}
	}
	count, err := db.cleanupExpiredRows(ctx, false, "captcha_challenges", "id", "answer_hash = '' OR expires_at <= ?", now.UTC().Unix())
	total += count
	return total, err
}

func (db *DB) cleanupExpiredRows(ctx context.Context, users bool, table, primary, condition string, value any) (int64, error) {
	var total int64
	for {
		subquery := `SELECT ` + primary + ` FROM ` + table + ` WHERE (` + condition + `) ORDER BY ` + primary + ` LIMIT 500`
		switch db.Driver {
		case "mysql":
			subquery = `SELECT ` + primary + ` FROM (SELECT ` + primary + ` FROM ` + table + ` WHERE (` + condition + `) ORDER BY ` + primary + ` LIMIT 500) AS expired_rows`
		case "sqlserver":
			subquery = `SELECT TOP (500) ` + primary + ` FROM ` + table + ` WHERE (` + condition + `) ORDER BY ` + primary
		}
		query := `DELETE FROM ` + table + ` WHERE ` + primary + ` IN (` + subquery + `)`
		var result sql.Result
		write := db.Write
		if users {
			write = db.writeUsers
		}
		err := write(ctx, func(tx *sql.Tx) error { var err error; result, err = tx.Exec(db.Rebind(query), value); return err })
		if err != nil {
			return total, err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return total, err
		}
		total += count
		if count < 500 {
			return total, nil
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return total, ctx.Err()
		case <-timer.C:
		}
	}
}
