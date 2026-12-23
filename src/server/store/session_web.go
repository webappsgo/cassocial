package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// WebSession stores browser sessions separately from API tokens.
type WebSession struct {
	ID           string
	Token        string `json:"-"`
	TokenHash    string `json:"-"`
	SubjectID    string
	SubjectType  string
	AuthMethod   string
	Source       string
	IDPSID       string
	IDPSub       string
	Username     string
	Role         string
	CreatedAt    time.Time
	ExpiresAt    time.Time
	IPAddress    string
	UserAgent    string
	LastActivity time.Time
}

// MatchesCookieToken compares a presented cookie token with the stored digest.
func (session *WebSession) MatchesCookieToken(token string) bool {
	return session != nil && token != "" && session.TokenHash != "" && subtle.ConstantTimeCompare([]byte(session.TokenHash), []byte(WebSessionTokenHash(token))) == 1
}

// EnsureWebSessionSchema creates the distinct admin and regular-user session
// tables. Call it before serving requests that use browser authentication.
func (db *DB) EnsureWebSessionSchema() error {
	return ensureSchemaPhases(db.ensureWebSessionSchemaPhase)
}

func (db *DB) ensureWebSessionSchemaPhase(phase schemaPhase) error {
	if phase == schemaPhaseIndexes {
		return db.ensureWebSessionIndexes()
	}
	if phase != schemaPhaseTables {
		return nil
	}
	adminIDType, err := db.accountIDColumnType("admin")
	if err != nil {
		return fmt.Errorf("resolve admin session key type: %w", err)
	}
	userIDType, err := db.accountIDColumnType("user")
	if err != nil {
		return fmt.Errorf("resolve user session key type: %w", err)
	}
	statements := []string{
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS admin_sessions (
			id VARCHAR(128) PRIMARY KEY,
			token_hash CHAR(64) NOT NULL,
			admin_id %s NOT NULL,
			source VARCHAR(255) NOT NULL DEFAULT 'local',
			idp_sid VARCHAR(255),
			idp_sub VARCHAR(255),
			username VARCHAR(255) NOT NULL,
			role VARCHAR(255) NOT NULL,
			ip_address VARCHAR(64) NOT NULL,
			user_agent VARCHAR(512) NOT NULL DEFAULT '',
			created_at BIGINT NOT NULL,
			expires_at BIGINT NOT NULL,
			last_active BIGINT NOT NULL,
			auth_method VARCHAR(32) NOT NULL DEFAULT 'password' CHECK (auth_method IN ('password', 'server_token', 'passkey'))
		)`, adminIDType),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS user_sessions (
			id VARCHAR(128) PRIMARY KEY,
			token_hash CHAR(64) NOT NULL,
			user_id %s NOT NULL,
			source VARCHAR(255) NOT NULL DEFAULT 'local',
			idp_sid VARCHAR(255),
			idp_sub VARCHAR(255),
			username VARCHAR(255) NOT NULL,
			role VARCHAR(255) NOT NULL,
			ip_address VARCHAR(64) NOT NULL,
			user_agent VARCHAR(512) NOT NULL DEFAULT '',
			created_at BIGINT NOT NULL,
			expires_at BIGINT NOT NULL,
			last_active BIGINT NOT NULL
		)`, userIDType),
	}
	for _, statement := range statements {
		if _, err := db.Exec(statement); err != nil {
			return fmt.Errorf("create web session schema: %w", err)
		}
	}
	for _, table := range []struct {
		name      string
		userOwned bool
	}{{"admin_sessions", false}, {"user_sessions", true}} {
		if err := db.migrateWebSessionTokens(table.name, table.userOwned); err != nil {
			return fmt.Errorf("migrate %s token storage: %w", table.name, err)
		}
		for _, column := range []struct {
			name string
			ddl  string
		}{{"source", "VARCHAR(255) NOT NULL DEFAULT 'local'"}, {"idp_sid", "VARCHAR(255)"}, {"idp_sub", "VARCHAR(255)"}} {
			exists, err := db.tableColumnExists(table.name, column.name)
			if err != nil {
				return fmt.Errorf("inspect %s.%s: %w", table.name, column.name, err)
			}
			if !exists {
				if _, err := db.Exec(fmt.Sprintf("ALTER TABLE %s ADD %s %s", table.name, column.name, column.ddl)); err != nil {
					return fmt.Errorf("add %s.%s: %w", table.name, column.name, err)
				}
			}
		}
	}
	if exists, err := db.tableColumnExists("admin_sessions", "auth_method"); err != nil {
		return fmt.Errorf("inspect admin session authentication method: %w", err)
	} else if !exists {
		if _, err := db.Exec(`ALTER TABLE admin_sessions ADD auth_method VARCHAR(32) NOT NULL DEFAULT 'password'`); err != nil {
			return fmt.Errorf("add admin session authentication method: %w", err)
		}
	}
	return nil
}

// WebSessionTokenHash returns the SHA-256 digest used to look up browser sessions.
func WebSessionTokenHash(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}

func (db *DB) migrateWebSessionTokens(table string, userOwned bool) error {
	hasTokenHash, err := db.tableColumnExists(table, "token_hash")
	if err != nil {
		return err
	}
	if !hasTokenHash {
		if _, err := db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN token_hash CHAR(64)", table)); err != nil {
			return err
		}
	}
	write := db.Write
	if userOwned {
		write = db.writeUsers
	}
	physicalTable := db.tableName(table)
	err = write(context.Background(), func(tx *sql.Tx) error {
		rows, err := tx.Query(db.Rebind(fmt.Sprintf("SELECT id, token_hash FROM %s", physicalTable)))
		if err != nil {
			return err
		}
		type legacySession struct {
			id        string
			tokenHash sql.NullString
		}
		var pending []legacySession
		for rows.Next() {
			var item legacySession
			if err := rows.Scan(&item.id, &item.tokenHash); err != nil {
				_ = rows.Close()
				return err
			}
			if !item.tokenHash.Valid || item.tokenHash.String == "" {
				pending = append(pending, item)
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, item := range pending {
			rowID, err := newOpaqueWebSessionID()
			if err != nil {
				return fmt.Errorf("generate migrated session row ID: %w", err)
			}
			result, err := tx.Exec(db.Rebind(fmt.Sprintf("UPDATE %s SET id = ?, token_hash = ? WHERE id = ? AND (token_hash IS NULL OR token_hash = '')", physicalTable)), rowID, WebSessionTokenHash(item.id), item.id)
			if err != nil {
				return err
			}
			if count, err := result.RowsAffected(); err != nil || count != 1 {
				if err != nil {
					return err
				}
				if count == 0 {
					var migratedHash string
					if err := tx.QueryRow(db.Rebind(fmt.Sprintf("SELECT token_hash FROM %s WHERE token_hash = ?", physicalTable)), WebSessionTokenHash(item.id)).Scan(&migratedHash); err == nil && migratedHash == WebSessionTokenHash(item.id) {
						continue
					}
				}
				return fmt.Errorf("session row changed during token migration")
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return db.normalizeWebSessionTokenHash(table, userOwned)
}

func (db *DB) normalizeWebSessionTokenHash(table string, userOwned bool) error {
	physicalTable := db.tableName(table)
	notNull, exists, err := db.webSessionTokenHashConstraint(physicalTable, table, userOwned)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("%s.token_hash column is missing after migration", table)
	}
	if notNull {
		return nil
	}
	switch db.Driver {
	case "postgres", "pgx":
		_, err := db.Exec(fmt.Sprintf("ALTER TABLE %s ALTER COLUMN token_hash SET NOT NULL", physicalTable))
		return err
	case "mysql":
		_, err := db.Exec(fmt.Sprintf("ALTER TABLE %s MODIFY COLUMN token_hash CHAR(64) NOT NULL", physicalTable))
		return err
	case "sqlserver":
		_, err := db.Exec(fmt.Sprintf("ALTER TABLE %s ALTER COLUMN token_hash CHAR(64) NOT NULL", physicalTable))
		return err
	case "sqlite", "libsql":
		return db.rebuildWebSessionTokenHashConstraint(physicalTable, table, userOwned)
	default:
		return fmt.Errorf("cannot enforce web session token hash constraint for database driver %q", db.Driver)
	}
}

func (db *DB) webSessionTokenHashConstraint(physicalTable, table string, userOwned bool) (notNull, exists bool, resultErr error) {
	switch db.Driver {
	case "postgres", "pgx":
		var nullable string
		err := db.QueryRowR(`SELECT is_nullable FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = ? AND column_name = 'token_hash'`, physicalTable).Scan(&nullable)
		return nullable == "NO", err == nil, err
	case "mysql":
		var nullable string
		err := db.QueryRowR(`SELECT is_nullable FROM information_schema.columns
			WHERE table_schema = DATABASE() AND table_name = ? AND column_name = 'token_hash'`, physicalTable).Scan(&nullable)
		return nullable == "NO", err == nil, err
	case "sqlserver":
		var nullable string
		name := strings.TrimPrefix(physicalTable, "dbo.")
		err := db.QueryRowR(`SELECT is_nullable FROM information_schema.columns
			WHERE table_schema = 'dbo' AND table_name = ? AND column_name = 'token_hash'`, name).Scan(&nullable)
		return nullable == "NO", err == nil, err
	case "sqlite", "libsql":
		handle := db.writeDB
		if db.Driver == "sqlite" && db.usesSplitSQLite() && userOwned {
			handle = db.userWrite
		}
		if handle == nil {
			return false, false, fmt.Errorf("database handle unavailable while inspecting %s.token_hash", table)
		}
		rows, err := handle.Query("PRAGMA table_info(" + quoteSQLiteIdentifier(physicalTable) + ")")
		if err != nil {
			return false, false, err
		}
		defer func() { resultErr = errors.Join(resultErr, rows.Close()) }()
		for rows.Next() {
			var cid, columnNotNull, primaryKey int
			var name, kind string
			var defaultValue sql.NullString
			if err := rows.Scan(&cid, &name, &kind, &columnNotNull, &defaultValue, &primaryKey); err != nil {
				return false, false, err
			}
			if name == "token_hash" {
				return columnNotNull == 1, true, rows.Err()
			}
		}
		return false, false, rows.Err()
	default:
		return false, false, fmt.Errorf("unsupported web session driver %q", db.Driver)
	}
}

func (db *DB) rebuildWebSessionTokenHashConstraint(physicalTable, table string, userOwned bool) error {
	temporaryTable := physicalTable + "_token_hash_not_null"
	ownerColumn := "admin_id"
	if table == "user_sessions" {
		ownerColumn = "user_id"
	}
	quotedTable := quoteSQLiteIdentifier(physicalTable)
	quotedTemporary := quoteSQLiteIdentifier(temporaryTable)
	write := db.Write
	if userOwned {
		write = db.writeUsers
	}
	return write(context.Background(), func(tx *sql.Tx) error {
		var missing int
		if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE token_hash IS NULL OR token_hash = ''`, quotedTable))).Scan(&missing); err != nil {
			return err
		}
		if missing != 0 {
			return fmt.Errorf("%s has %d missing token hashes before constraint migration", table, missing)
		}
		create := fmt.Sprintf(`CREATE TABLE %s (
			id VARCHAR(128) PRIMARY KEY,
			token_hash CHAR(64) NOT NULL,
			%s VARCHAR(128) NOT NULL,
			username VARCHAR(255) NOT NULL,
			role VARCHAR(255) NOT NULL,
			ip_address VARCHAR(64) NOT NULL,
			user_agent VARCHAR(512) NOT NULL DEFAULT '',
			created_at BIGINT NOT NULL,
			expires_at BIGINT NOT NULL,
			last_active BIGINT NOT NULL
		)`, quotedTemporary, ownerColumn)
		if _, err := tx.Exec(create); err != nil {
			return fmt.Errorf("create constrained %s table: %w", table, err)
		}
		columns := "id, token_hash, " + ownerColumn + ", username, role, ip_address, user_agent, created_at, expires_at, last_active"
		if _, err := tx.Exec("INSERT INTO " + quotedTemporary + " (" + columns + ") SELECT " + columns + " FROM " + quotedTable); err != nil {
			return fmt.Errorf("copy %s rows into constrained table: %w", table, err)
		}
		var sourceCount, copiedCount int
		if err := tx.QueryRow("SELECT COUNT(*) FROM " + quotedTable).Scan(&sourceCount); err != nil {
			return err
		}
		if err := tx.QueryRow("SELECT COUNT(*) FROM " + quotedTemporary).Scan(&copiedCount); err != nil {
			return err
		}
		if copiedCount != sourceCount {
			return fmt.Errorf("%s row count changed during token hash constraint migration: source=%d copied=%d", table, sourceCount, copiedCount)
		}
		if _, err := tx.Exec("DROP TABLE " + quotedTable); err != nil {
			return fmt.Errorf("replace legacy %s table: %w", table, err)
		}
		if _, err := tx.Exec("ALTER TABLE " + quotedTemporary + " RENAME TO " + quotedTable); err != nil {
			return fmt.Errorf("rename constrained %s table: %w", table, err)
		}
		return nil
	})
}

func newOpaqueWebSessionID() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func (db *DB) ensureWebSessionIndexes() error {
	indexes := []struct {
		name   string
		table  string
		field  string
		unique bool
	}{
		{"idx_admin_sessions_admin", "admin_sessions", "admin_id", false},
		{"idx_admin_sessions_expires", "admin_sessions", "expires_at", false},
		{"idx_admin_sessions_source", "admin_sessions", "source", false},
		{"idx_admin_sessions_idp", "admin_sessions", "source, idp_sid, idp_sub", false},
		{"idx_admin_sessions_token_hash", "admin_sessions", "token_hash", true},
		{"idx_user_sessions_user", "user_sessions", "user_id", false},
		{"idx_user_sessions_expires", "user_sessions", "expires_at", false},
		{"idx_user_sessions_source", "user_sessions", "source", false},
		{"idx_user_sessions_idp", "user_sessions", "source, idp_sid, idp_sub", false},
		{"idx_user_sessions_token_hash", "user_sessions", "token_hash", true},
	}
	for _, index := range indexes {
		if db.Driver == "mysql" {
			var count int
			if err := db.QueryRow(`SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ?`, db.tableName(index.table), index.name).Scan(&count); err != nil {
				return fmt.Errorf("check web session index %s: %w", index.name, err)
			}
			if count > 0 {
				continue
			}
		} else if db.Driver == "sqlserver" {
			var count int
			if err := db.QueryRowR(`SELECT COUNT(*) FROM sys.indexes WHERE object_id = OBJECT_ID(?) AND name = ?`, db.tableName(index.table), index.name).Scan(&count); err != nil {
				return fmt.Errorf("check web session index %s: %w", index.name, err)
			}
			if count > 0 {
				continue
			}
		}
		unique := ""
		if index.unique {
			unique = "UNIQUE "
		}
		query := fmt.Sprintf(`CREATE %sINDEX %s ON %s(%s)`, unique, index.name, index.table, index.field)
		if db.Driver != "mysql" && db.Driver != "sqlserver" {
			query = fmt.Sprintf(`CREATE %sINDEX IF NOT EXISTS %s ON %s(%s)`, unique, index.name, index.table, index.field)
		}
		if _, err := db.Exec(query); err != nil {
			return fmt.Errorf("create web session index %s: %w", index.name, err)
		}
	}
	return nil
}

func sessionTable(subjectType string) (string, string, error) {
	switch subjectType {
	case "admin":
		return "admin_sessions", "admin_id", nil
	case "user":
		return "user_sessions", "user_id", nil
	default:
		return "", "", fmt.Errorf("unsupported web session subject type %q", subjectType)
	}
}

func sessionSource(source string) string {
	if strings.TrimSpace(source) == "" {
		return "local"
	}
	return source
}

func nullableSessionValue(value string) any {
	if value == "" {
		return nil
	}
	return value
}

// CreateWebSession inserts an admin or regular-user browser session.
func (db *DB) CreateWebSession(session *WebSession) error {
	table, subjectColumn, err := sessionTable(session.SubjectType)
	if err != nil {
		return err
	}
	if session.Token == "" {
		return fmt.Errorf("browser session token is required")
	}
	query := fmt.Sprintf(`INSERT INTO %s
		(id, token_hash, %s, source, idp_sid, idp_sub, username, role, ip_address, user_agent, created_at, expires_at, last_active)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, table, subjectColumn)
	if session.SubjectType == "admin" {
		method := session.AuthMethod
		if method == "" {
			method = "password"
		}
		if method != "password" && method != "server_token" && method != "passkey" {
			return fmt.Errorf("unsupported admin session authentication method %q", method)
		}
		query = fmt.Sprintf(`INSERT INTO %s
			(id, token_hash, %s, source, idp_sid, idp_sub, username, role, ip_address, user_agent, created_at, expires_at, last_active, auth_method)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, table, subjectColumn)
		_, err = db.ExecR(query, session.ID, WebSessionTokenHash(session.Token), session.SubjectID, sessionSource(session.Source),
			nullableSessionValue(session.IDPSID), nullableSessionValue(session.IDPSub), session.Username, session.Role, session.IPAddress, session.UserAgent,
			session.CreatedAt.Unix(), session.ExpiresAt.Unix(), session.LastActivity.Unix(), method)
		return err
	}
	_, err = db.ExecR(query, session.ID, WebSessionTokenHash(session.Token), session.SubjectID, sessionSource(session.Source),
		nullableSessionValue(session.IDPSID), nullableSessionValue(session.IDPSub), session.Username, session.Role, session.IPAddress, session.UserAgent,
		session.CreatedAt.Unix(), session.ExpiresAt.Unix(), session.LastActivity.Unix())
	return err
}

// ReplaceWebSession atomically replaces an existing browser session ID.
func (db *DB) ReplaceWebSession(oldID string, session *WebSession) error {
	table, subjectColumn, err := sessionTable(session.SubjectType)
	if err != nil {
		return err
	}
	write := db.Write
	if session.SubjectType == "user" {
		write = db.writeUsers
	}
	physicalTable := db.tableName(table)
	return write(context.Background(), func(tx *sql.Tx) error {
		query := fmt.Sprintf(`DELETE FROM %s WHERE token_hash = ?`, physicalTable)
		result, err := tx.Exec(db.Rebind(query), WebSessionTokenHash(oldID))
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return fmt.Errorf("browser session not found")
		}
		if session.Token == "" {
			return fmt.Errorf("browser session token is required")
		}
		query = fmt.Sprintf(`INSERT INTO %s
			(id, token_hash, %s, source, idp_sid, idp_sub, username, role, ip_address, user_agent, created_at, expires_at, last_active)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, physicalTable, subjectColumn)
		if session.SubjectType == "admin" {
			method := session.AuthMethod
			if method == "" {
				method = "password"
			}
			if method != "password" && method != "server_token" && method != "passkey" {
				return fmt.Errorf("unsupported admin session authentication method %q", method)
			}
			query = fmt.Sprintf(`INSERT INTO %s
				(id, token_hash, %s, source, idp_sid, idp_sub, username, role, ip_address, user_agent, created_at, expires_at, last_active, auth_method)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, physicalTable, subjectColumn)
			_, err = tx.Exec(db.Rebind(query), session.ID, WebSessionTokenHash(session.Token), session.SubjectID, sessionSource(session.Source),
				nullableSessionValue(session.IDPSID), nullableSessionValue(session.IDPSub), session.Username, session.Role, session.IPAddress,
				session.UserAgent, session.CreatedAt.Unix(), session.ExpiresAt.Unix(), session.LastActivity.Unix(), method)
			return err
		}
		_, err = tx.Exec(db.Rebind(query), session.ID, WebSessionTokenHash(session.Token), session.SubjectID, sessionSource(session.Source),
			nullableSessionValue(session.IDPSID), nullableSessionValue(session.IDPSub), session.Username, session.Role, session.IPAddress, session.UserAgent, session.CreatedAt.Unix(),
			session.ExpiresAt.Unix(), session.LastActivity.Unix())
		return err
	})
}

// GetWebSession retrieves a session from the table belonging to subjectType.
func (db *DB) GetWebSession(sessionID, subjectType string) (*WebSession, error) {
	table, subjectColumn, err := sessionTable(subjectType)
	if err != nil {
		return nil, err
	}
	query := fmt.Sprintf(`SELECT id, %s, source, idp_sid, idp_sub, username, role, created_at, expires_at, ip_address, user_agent, last_active, token_hash
		FROM %s WHERE token_hash = ?`, subjectColumn, table)
	if subjectType == "admin" {
		query = fmt.Sprintf(`SELECT id, %s, source, idp_sid, idp_sub, username, role, created_at, expires_at, ip_address, user_agent, last_active, token_hash, auth_method
			FROM %s WHERE token_hash = ?`, subjectColumn, table)
	}
	session := &WebSession{SubjectType: subjectType}
	var createdAt, expiresAt, lastActivity int64
	var idpSID, idpSub sql.NullString
	scanTargets := []any{&session.ID, &session.SubjectID, &session.Source, &idpSID, &idpSub, &session.Username, &session.Role, &createdAt, &expiresAt, &session.IPAddress, &session.UserAgent, &lastActivity, &session.TokenHash}
	if subjectType == "admin" {
		scanTargets = append(scanTargets, &session.AuthMethod)
	}
	if err := db.QueryRowR(query, WebSessionTokenHash(sessionID)).Scan(scanTargets...); err != nil {
		return nil, err
	}
	session.CreatedAt = time.Unix(createdAt, 0).UTC()
	session.ExpiresAt = time.Unix(expiresAt, 0).UTC()
	session.LastActivity = time.Unix(lastActivity, 0).UTC()
	session.IDPSID, session.IDPSub = idpSID.String, idpSub.String
	return session, nil
}

// GetAccountPasswordChangedAt returns the account timestamp used to invalidate
// browser sessions issued before the current password.
func (db *DB) GetAccountPasswordChangedAt(accountKind, accountID string) (time.Time, error) {
	table, _, err := passwordAccountTable(db, accountKind)
	if err != nil {
		return time.Time{}, err
	}
	if strings.TrimSpace(accountID) == "" {
		return time.Time{}, errors.New("account ID is required")
	}
	storedID, err := db.AccountIDArg(accountKind, accountID)
	if err != nil {
		return time.Time{}, err
	}
	var changedAt sql.NullTime
	query := fmt.Sprintf("SELECT password_changed_at FROM %s WHERE id = ?", db.tableName(table))
	if err := db.QueryRowR(query, storedID).Scan(&changedAt); err != nil {
		return time.Time{}, err
	}
	if !changedAt.Valid {
		return time.Time{}, errors.New("account password change time is unavailable")
	}
	return changedAt.Time.UTC(), nil
}

// FinalizeAdminPasswordChange updates the retained session and removes all
// other admin sessions in one server-database transaction.
func (db *DB) FinalizeAdminPasswordChange(adminID, keepSessionID string, changedAt time.Time) error {
	if strings.TrimSpace(adminID) == "" {
		return errors.New("admin ID is required")
	}
	accountID, err := db.AccountIDArg("admin", adminID)
	if err != nil {
		return err
	}
	sessions := db.tableName("admin_sessions")
	return db.Write(context.Background(), func(tx *sql.Tx) error {
		if keepSessionID != "" {
			result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET created_at = ? WHERE id = ? AND admin_id = ?`, sessions)),
				changedAt.UTC().Unix(), keepSessionID, accountID)
			if err != nil {
				return err
			}
			if count, err := result.RowsAffected(); err != nil || count != 1 {
				if err != nil {
					return err
				}
				return errors.New("active admin session changed during password update")
			}
		}
		query := fmt.Sprintf(`DELETE FROM %s WHERE admin_id = ?`, sessions)
		args := []any{accountID}
		if keepSessionID != "" {
			query += ` AND id <> ?`
			args = append(args, keepSessionID)
		}
		_, err := tx.Exec(db.Rebind(query), args...)
		return err
	})
}

// GetWebSessionByID retrieves a session by its non-secret row identifier.
func (db *DB) GetWebSessionByID(id, subjectType string) (*WebSession, error) {
	table, subjectColumn, err := sessionTable(subjectType)
	if err != nil {
		return nil, err
	}
	query := fmt.Sprintf(`SELECT id, %s, source, idp_sid, idp_sub, username, role, created_at, expires_at, ip_address, user_agent, last_active, token_hash
		FROM %s WHERE id = ?`, subjectColumn, table)
	if subjectType == "admin" {
		query = fmt.Sprintf(`SELECT id, %s, source, idp_sid, idp_sub, username, role, created_at, expires_at, ip_address, user_agent, last_active, token_hash, auth_method
			FROM %s WHERE id = ?`, subjectColumn, table)
	}
	session := &WebSession{SubjectType: subjectType}
	var createdAt, expiresAt, lastActivity int64
	var idpSID, idpSub sql.NullString
	scanTargets := []any{&session.ID, &session.SubjectID, &session.Source, &idpSID, &idpSub, &session.Username, &session.Role, &createdAt, &expiresAt, &session.IPAddress, &session.UserAgent, &lastActivity, &session.TokenHash}
	if subjectType == "admin" {
		scanTargets = append(scanTargets, &session.AuthMethod)
	}
	if err := db.QueryRowR(query, id).Scan(scanTargets...); err != nil {
		return nil, err
	}
	session.CreatedAt = time.Unix(createdAt, 0).UTC()
	session.ExpiresAt = time.Unix(expiresAt, 0).UTC()
	session.LastActivity = time.Unix(lastActivity, 0).UTC()
	session.IDPSID, session.IDPSub = idpSID.String, idpSub.String
	return session, nil
}

// UpdateWebSessionActivity extends a session's sliding expiration.
func (db *DB) UpdateWebSessionActivity(sessionID, subjectType string, lastActivity, expiresAt time.Time) error {
	table, _, err := sessionTable(subjectType)
	if err != nil {
		return err
	}
	query := fmt.Sprintf(`UPDATE %s SET last_active = ?, expires_at = ? WHERE token_hash = ?`, table)
	_, err = db.ExecR(query, lastActivity.Unix(), expiresAt.Unix(), WebSessionTokenHash(sessionID))
	return err
}

// DeleteWebSession removes a session from its type-specific table.
func (db *DB) DeleteWebSession(sessionID, subjectType string) error {
	table, _, err := sessionTable(subjectType)
	if err != nil {
		return err
	}
	query := fmt.Sprintf(`DELETE FROM %s WHERE token_hash = ? OR id = ?`, table)
	_, err = db.ExecR(query, WebSessionTokenHash(sessionID), sessionID)
	return err
}

// DeleteWebSessionsBySubject removes all sessions for one account.
func (db *DB) DeleteWebSessionsBySubject(subjectID, subjectType string) error {
	table, subjectColumn, err := sessionTable(subjectType)
	if err != nil {
		return err
	}
	query := fmt.Sprintf(`DELETE FROM %s WHERE %s = ?`, table, subjectColumn)
	_, err = db.ExecR(query, subjectID)
	return err
}

// DeleteOtherWebSessions removes every session for an account except the
// session completing a password change.
func (db *DB) DeleteOtherWebSessions(subjectID, subjectType, keepSessionID string) error {
	table, subjectColumn, err := sessionTable(subjectType)
	if err != nil {
		return err
	}
	query := fmt.Sprintf(`DELETE FROM %s WHERE %s = ? AND id <> ?`, table, subjectColumn)
	_, err = db.ExecR(query, subjectID, keepSessionID)
	return err
}

// ListWebSessions returns sessions for one account, newest first.
func (db *DB) ListWebSessions(subjectID, subjectType string) ([]*WebSession, error) {
	table, subjectColumn, err := sessionTable(subjectType)
	if err != nil {
		return nil, err
	}
	query := fmt.Sprintf(`SELECT id, %s, source, idp_sid, idp_sub, username, role, created_at, expires_at, ip_address, user_agent, last_active, token_hash
		FROM %s WHERE %s = ? ORDER BY created_at DESC`, subjectColumn, table, subjectColumn)
	if subjectType == "admin" {
		query = fmt.Sprintf(`SELECT id, %s, source, idp_sid, idp_sub, username, role, created_at, expires_at, ip_address, user_agent, last_active, token_hash, auth_method
			FROM %s WHERE %s = ? ORDER BY created_at DESC`, subjectColumn, table, subjectColumn)
	}
	rows, err := db.QueryR(query, subjectID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var sessions []*WebSession
	for rows.Next() {
		session := &WebSession{SubjectType: subjectType}
		var createdAt, expiresAt, lastActivity int64
		var idpSID, idpSub sql.NullString
		scanTargets := []any{&session.ID, &session.SubjectID, &session.Source, &idpSID, &idpSub, &session.Username, &session.Role, &createdAt, &expiresAt, &session.IPAddress, &session.UserAgent, &lastActivity, &session.TokenHash}
		if subjectType == "admin" {
			scanTargets = append(scanTargets, &session.AuthMethod)
		}
		if err := rows.Scan(scanTargets...); err != nil {
			return nil, err
		}
		session.CreatedAt = time.Unix(createdAt, 0).UTC()
		session.ExpiresAt = time.Unix(expiresAt, 0).UTC()
		session.LastActivity = time.Unix(lastActivity, 0).UTC()
		session.IDPSID, session.IDPSub = idpSID.String, idpSub.String
		sessions = append(sessions, session)
	}
	return sessions, rows.Err()
}

// CleanupExpiredWebSessions deletes expired rows from both account tables.
func (db *DB) CleanupExpiredWebSessions(now time.Time) error {
	for _, sessionTable := range []struct {
		table     string
		userOwned bool
	}{{"admin_sessions", false}, {"user_sessions", true}} {
		if _, err := db.cleanupExpiredRows(context.Background(), sessionTable.userOwned, sessionTable.table, "id", "expires_at < ?", now.UTC().Unix()); err != nil {
			return err
		}
	}
	return nil
}

// CountActiveWebSessions counts unexpired admin and regular-user sessions.
func (db *DB) CountActiveWebSessions(now time.Time) (int, error) {
	var count int
	for _, table := range []string{"admin_sessions", "user_sessions"} {
		var tableCount int
		query := fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE expires_at >= ?`, table)
		if err := db.QueryRowR(query, now.Unix()).Scan(&tableCount); err != nil {
			return 0, err
		}
		count += tableCount
	}
	return count, nil
}

// CountActiveWebSessionSubjects counts distinct active account IDs for one
// account type.
func (db *DB) CountActiveWebSessionSubjects(now time.Time, subjectType string) (int, error) {
	table, subjectColumn, err := sessionTable(subjectType)
	if err != nil {
		return 0, err
	}
	query := fmt.Sprintf(`SELECT COUNT(DISTINCT %s) FROM %s WHERE expires_at >= ?`, subjectColumn, table)
	var count int
	if err := db.QueryRowR(query, now.Unix()).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

// ListActiveAdminSessionUsernames returns only usernames with an unexpired
// admin session, the sole cross-account admin session detail exposed in the UI.
func (db *DB) ListActiveAdminSessionUsernames(now time.Time) ([]string, error) {
	rows, err := db.QueryR(`SELECT DISTINCT username FROM admin_sessions WHERE expires_at >= ? ORDER BY username`, now.Unix())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var usernames []string
	for rows.Next() {
		var username string
		if err := rows.Scan(&username); err != nil {
			return nil, err
		}
		usernames = append(usernames, username)
	}
	return usernames, rows.Err()
}
