package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

func sqlServerUnqualifiedTable(name string) string {
	return strings.TrimPrefix(strings.TrimSpace(name), "dbo.")
}

var (
	ErrDuplicateTokenName = errors.New("a token with that name already exists")
	ErrAPITokenRevoked    = errors.New("API token was revoked")
	ErrAPITokenExpired    = errors.New("API token has expired")
)

// UserSettings contains the account and preference settings exposed to one user.
type UserSettings struct {
	Account       UserAccountSettings      `json:"account"`
	Privacy       UserPrivacySettings      `json:"privacy"`
	Notifications UserNotificationSettings `json:"notifications"`
	Appearance    UserAppearanceSettings   `json:"appearance"`
}

// UserAccountSettings contains the user's public profile and localization fields.
type UserAccountSettings struct {
	DisplayName string `json:"display_name"`
	AvatarURL   string `json:"-"`
	Bio         string `json:"bio"`
	Location    string `json:"location"`
	Website     string `json:"website"`
	Timezone    string `json:"timezone"`
}

// UserPrivacySettings controls profile visibility and public profile fields.
type UserPrivacySettings struct {
	Visibility    string `json:"visibility"`
	ShowEmail     bool   `json:"show_email"`
	UseTorNetwork *bool  `json:"use_tor_network"`
}

// UserNotificationSettings stores per-event notification channel overrides.
type UserNotificationSettings struct {
	WebUI map[string]bool `json:"webui"`
	Email map[string]bool `json:"email"`
}

// UserAppearanceSettings contains theme and accessibility preferences.
type UserAppearanceSettings struct {
	Theme        string `json:"theme"`
	FontSize     string `json:"font_size"`
	ReduceMotion bool   `json:"reduce_motion"`
	DateFormat   string `json:"date_format"`
	TimeFormat   string `json:"time_format"`
}

// UserAPIToken stores metadata for a user's opaque bearer token. The raw token
// is returned only by CreateUserAPIToken and is never stored.
type UserAPIToken struct {
	ID          int64      `json:"id"`
	OwnerType   string     `json:"owner_type,omitempty"`
	OwnerID     string     `json:"owner_id,omitempty"`
	Name        string     `json:"name"`
	TokenPrefix string     `json:"token_prefix"`
	TokenLast4  string     `json:"token_last4,omitempty"`
	Scope       string     `json:"scope"`
	ExpiresAt   *time.Time `json:"expires_at"`
	LastUsedAt  *time.Time `json:"last_used_at"`
	CreatedAt   time.Time  `json:"created_at"`
}

// EnsureUserAccountSchema creates the preferences and token tables and adds
// account settings columns to existing user tables without changing user data.
func (db *DB) EnsureUserAccountSchema() error {
	if err := ensureSchemaPhases(db.ensureUserAccountSchemaPhase); err != nil {
		return err
	}
	return db.EnsureMFACredentialSchema()
}

func (db *DB) ensureUserAccountSchemaPhase(phase schemaPhase) error {
	switch phase {
	case schemaPhaseTables:
		return db.ensureUserAccountTables()
	case schemaPhaseColumns:
		return db.ensureUserAccountColumns()
	case schemaPhaseData:
		return db.migrateUserAccountSchema()
	case schemaPhaseIndexes:
		return db.ensureUserAccountIndexes()
	default:
		return nil
	}
}

func (db *DB) ensureUserAccountTables() error {
	userIDType, err := db.accountIDColumnType("user")
	if err != nil {
		return fmt.Errorf("resolve user preference key type: %w", err)
	}
	ownerIDType, err := db.polymorphicOwnerIDType()
	if err != nil {
		return fmt.Errorf("resolve account token and passkey owner key type: %w", err)
	}
	rpIDType := "VARCHAR(253)"
	if db.Driver == "sqlserver" {
		rpIDType = "NVARCHAR(253)"
	}
	preferenceDDL := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS user_preferences (
		user_id %s PRIMARY KEY,
		show_email BOOLEAN NOT NULL DEFAULT FALSE,
		use_tor_network BOOLEAN DEFAULT NULL,
		show_activity BOOLEAN NOT NULL DEFAULT TRUE,
		searchable BOOLEAN NOT NULL DEFAULT TRUE,
		notifications VARCHAR(8192) NOT NULL DEFAULT '{}',
		theme VARCHAR(16) NOT NULL DEFAULT 'dark',
		font_size VARCHAR(16) NOT NULL DEFAULT 'medium',
		reduce_motion BOOLEAN NOT NULL DEFAULT FALSE,
		date_format VARCHAR(16) NOT NULL DEFAULT 'auto',
		time_format VARCHAR(8) NOT NULL DEFAULT 'auto',
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`, userIDType)
	if _, err := db.Exec(preferenceDDL); err != nil {
		return fmt.Errorf("create user preferences schema: %w", err)
	}
	tokenDDL := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS tokens (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		owner_type VARCHAR(16) NOT NULL,
		owner_id %s NOT NULL,
		name VARCHAR(100) NOT NULL,
		token_hash CHAR(64) NOT NULL UNIQUE,
		token_prefix VARCHAR(8) NOT NULL,
		token_last4 VARCHAR(4) NOT NULL DEFAULT '',
		scope VARCHAR(16) NOT NULL DEFAULT 'global',
		agent_id VARCHAR(128),
		expires_at TIMESTAMP,
		last_used_at TIMESTAMP,
		created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(owner_type, owner_id, name)
	)`, ownerIDType)
	switch db.Driver {
	case "pgx", "postgres":
		tokenDDL = strings.Replace(tokenDDL, "id INTEGER PRIMARY KEY AUTOINCREMENT", "id BIGSERIAL PRIMARY KEY", 1)
	case "mysql":
		tokenDDL = strings.Replace(tokenDDL, "id INTEGER PRIMARY KEY AUTOINCREMENT", "id BIGINT AUTO_INCREMENT PRIMARY KEY", 1)
	case "sqlserver":
		tokenDDL = strings.Replace(tokenDDL, "id INTEGER PRIMARY KEY AUTOINCREMENT", "id BIGINT IDENTITY(1,1) PRIMARY KEY", 1)
	}
	if _, err := db.Exec(tokenDDL); err != nil {
		return fmt.Errorf("create token schema: %w", err)
	}
	passkeyDDL := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS passkeys (
		id VARCHAR(128) PRIMARY KEY,
		credential_id VARCHAR(1024) NOT NULL UNIQUE,
		user_type VARCHAR(16) NOT NULL DEFAULT 'user',
		user_id %s NOT NULL,
		name VARCHAR(64) NOT NULL,
		public_key TEXT NOT NULL,
		rp_id %s NOT NULL DEFAULT '',
		sign_count BIGINT NOT NULL DEFAULT 0,
		transports TEXT,
		aaguid VARCHAR(128),
		credential_json TEXT NOT NULL,
		state VARCHAR(16) NOT NULL DEFAULT 'active' CHECK (state IN ('pending_ack', 'active', 'unreadable')),
		ack_hash CHAR(64),
		recovery_hashes TEXT,
		recovery_digest CHAR(64),
		pending_expires_at INTEGER,
		created_at INTEGER NOT NULL DEFAULT (strftime('%%s', 'now')),
		last_used INTEGER
	)`, ownerIDType, rpIDType)
	if _, err := db.Exec(db.adaptSQL(passkeyDDL)); err != nil {
		return fmt.Errorf("create passkey schema: %w", err)
	}
	trustedDeviceDDL := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS trusted_devices (
		id TEXT PRIMARY KEY,
		user_type VARCHAR(16) NOT NULL,
		user_id %s NOT NULL,
		device_hash TEXT NOT NULL,
		name TEXT,
		created_at INTEGER NOT NULL DEFAULT (strftime('%%s', 'now')),
		expires_at INTEGER NOT NULL,
		last_used INTEGER
	)`, ownerIDType)
	if _, err := db.Exec(db.adaptSQL(trustedDeviceDDL)); err != nil {
		return fmt.Errorf("create trusted device schema: %w", err)
	}
	webAuthnChallengeDDL := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS webauthn_challenges (
		id TEXT PRIMARY KEY,
		purpose TEXT NOT NULL CHECK (purpose IN ('register', 'login', 'reauth')),
		user_type TEXT,
		user_id %s,
		binding TEXT,
		challenge TEXT NOT NULL,
		rp_id %s NOT NULL,
		origin TEXT NOT NULL,
		session_data TEXT NOT NULL,
		expires_at INTEGER NOT NULL,
		used_at INTEGER
	)`, ownerIDType, rpIDType)
	if _, err := db.Exec(db.adaptSQL(webAuthnChallengeDDL)); err != nil {
		return fmt.Errorf("create WebAuthn challenge schema: %w", err)
	}
	webAuthnUserDDL := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS webauthn_users (
		user_type TEXT NOT NULL,
		user_id %s NOT NULL,
		rp_id %s NOT NULL,
		user_handle TEXT NOT NULL UNIQUE,
		created_at INTEGER NOT NULL DEFAULT (strftime('%%s', 'now')),
		PRIMARY KEY (user_type, user_id, rp_id)
	)`, ownerIDType, rpIDType)
	if _, err := db.Exec(db.adaptSQL(webAuthnUserDDL)); err != nil {
		return fmt.Errorf("create WebAuthn user schema: %w", err)
	}
	reauthProofDDL := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS reauth_proofs (
		id TEXT PRIMARY KEY,
		user_id %s NOT NULL,
		binding TEXT NOT NULL,
		expires_at TIMESTAMP NOT NULL,
		used_at TIMESTAMP
	)`, userIDType)
	if _, err := db.Exec(reauthProofDDL); err != nil {
		return fmt.Errorf("create reauthentication proof schema: %w", err)
	}
	userConsentDDL := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS user_consents (
		id TEXT PRIMARY KEY,
		user_id %s NOT NULL REFERENCES users(id) ON DELETE NO ACTION,
		category VARCHAR(16) NOT NULL CHECK (category IN ('essential', 'preferences', 'analytics')),
		granted BOOLEAN NOT NULL CHECK (granted IN (FALSE, TRUE)),
		policy_version VARCHAR(128) NOT NULL,
		source VARCHAR(32) NOT NULL CHECK (source IN ('account_update', 'user_import', 'web_consent')),
		occurred_at VARCHAR(64) NOT NULL
	)`, userIDType)
	if _, err := db.Exec(userConsentDDL); err != nil {
		return fmt.Errorf("create user consent schema: %w", err)
	}
	breachNotificationDDL := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS breach_notifications (
		breach_id VARCHAR(36) NOT NULL,
		user_id %s NOT NULL,
		status VARCHAR(16) NOT NULL CHECK (status IN ('queued', 'sent', 'failed')),
		queued_at INTEGER NOT NULL,
		sent_at INTEGER,
		error TEXT NOT NULL DEFAULT '',
		PRIMARY KEY (breach_id, user_id)
	)`, userIDType)
	if _, err := db.Exec(db.adaptSQL(breachNotificationDDL)); err != nil {
		return fmt.Errorf("create breach notification schema: %w", err)
	}
	return nil
}

func (db *DB) ensureUserAccountColumns() error {
	columns := []struct {
		name    string
		typeSQL string
	}{
		{"display_name", "VARCHAR(100) NOT NULL DEFAULT ''"},
		{"avatar_url", "VARCHAR(2048) NOT NULL DEFAULT ''"},
		{"bio", "VARCHAR(500) NOT NULL DEFAULT ''"},
		{"location", "VARCHAR(100) NOT NULL DEFAULT ''"},
		{"website", "VARCHAR(2048) NOT NULL DEFAULT ''"},
		{"timezone", "VARCHAR(100)"},
		{"visibility", "VARCHAR(16) NOT NULL DEFAULT 'public'"},
	}
	for _, column := range columns {
		exists, err := db.userColumnExists(column.name)
		if err != nil {
			return fmt.Errorf("inspect users.%s: %w", column.name, err)
		}
		if exists {
			continue
		}
		query := fmt.Sprintf("ALTER TABLE users ADD COLUMN %s %s", column.name, column.typeSQL)
		if _, err := db.Exec(query); err != nil {
			return fmt.Errorf("add users.%s: %w", column.name, err)
		}
	}
	if exists, err := db.userPreferenceColumnExists("notifications"); err != nil {
		return fmt.Errorf("inspect user_preferences.notifications: %w", err)
	} else if !exists {
		if _, err := db.Exec(`ALTER TABLE user_preferences ADD COLUMN notifications VARCHAR(8192) NOT NULL DEFAULT '{}'`); err != nil {
			return fmt.Errorf("add user_preferences.notifications: %w", err)
		}
	}
	if exists, err := db.userPreferenceColumnExists("use_tor_network"); err != nil {
		return fmt.Errorf("inspect user_preferences.use_tor_network: %w", err)
	} else if !exists {
		if _, err := db.Exec(`ALTER TABLE user_preferences ADD COLUMN use_tor_network BOOLEAN DEFAULT NULL`); err != nil {
			return fmt.Errorf("add user_preferences.use_tor_network: %w", err)
		}
	}
	if exists, err := db.tableColumnExists("tokens", "token_last4"); err != nil {
		return fmt.Errorf("inspect tokens.token_last4: %w", err)
	} else if !exists {
		if _, err := db.Exec(`ALTER TABLE tokens ADD COLUMN token_last4 VARCHAR(4) NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("add tokens.token_last4: %w", err)
		}
	}
	rpIDType := "VARCHAR(253)"
	if db.Driver == "sqlserver" {
		rpIDType = "NVARCHAR(253)"
	}
	stateExists, err := db.tableColumnExists("passkeys", "state")
	if err != nil {
		return fmt.Errorf("inspect passkeys.state: %w", err)
	}
	legacyStatusExists, err := db.tableColumnExists("passkeys", "status")
	if err != nil {
		return fmt.Errorf("inspect legacy passkeys.status: %w", err)
	}
	if err := db.migratePasskeyLifecycleState(stateExists, legacyStatusExists); err != nil {
		return err
	}
	if err := db.migratePasskeyTimestampColumns(); err != nil {
		return err
	}
	for _, column := range []struct{ name, typeSQL string }{
		{"user_type", "VARCHAR(16) NOT NULL DEFAULT 'user'"},
		{"rp_id", rpIDType + " NOT NULL DEFAULT ''"},
		{"aaguid", "VARCHAR(128)"},
		{"credential_json", "TEXT NOT NULL DEFAULT '{}'"},
		{"transports", "TEXT"},
		{"ack_hash", "CHAR(64)"},
		{"recovery_hashes", "TEXT"},
		{"recovery_digest", "CHAR(64)"},
	} {
		exists, err := db.tableColumnExists("passkeys", column.name)
		if err != nil {
			return fmt.Errorf("inspect passkeys.%s: %w", column.name, err)
		}
		if !exists {
			if _, err := db.Exec(fmt.Sprintf("ALTER TABLE passkeys ADD COLUMN %s %s", column.name, column.typeSQL)); err != nil {
				return fmt.Errorf("add passkeys.%s: %w", column.name, err)
			}
		}
	}
	if err := db.ensureSQLServerPasskeyRPIDWidth(); err != nil {
		return err
	}
	if err := db.ensureSQLServerVarcharWidth(db.tableName("trusted_devices"), "user_type", "NVARCHAR(16)", 32); err != nil {
		return fmt.Errorf("migrate SQL Server trusted_devices.user_type: %w", err)
	}
	return nil
}

func (db *DB) migratePasskeyLifecycleState(stateExists, legacyStatusExists bool) error {
	addState := `ALTER TABLE passkeys ADD COLUMN state VARCHAR(16) NOT NULL DEFAULT 'active' CHECK (state IN ('pending_ack', 'active', 'unreadable'))`
	backfill := `UPDATE passkeys SET state = CASE WHEN status = 'pending_ack' THEN 'pending_ack' WHEN status = 'active' THEN 'active' ELSE 'unreadable' END WHERE state = 'active' AND COALESCE(status, '') <> 'active'`
	if db.Driver == "mysql" && !stateExists {
		if _, err := db.Exec(addState); err != nil {
			return fmt.Errorf("add passkeys.state: %w", err)
		}
		stateExists = true
	}
	if !stateExists || legacyStatusExists {
		if err := db.writeUsers(context.Background(), func(tx *sql.Tx) error {
			if !stateExists {
				query := db.Rebind(db.adaptSQL(addState))
				if _, err := tx.Exec(query); err != nil {
					return fmt.Errorf("add passkeys.state: %w", err)
				}
			}
			if legacyStatusExists {
				query := db.Rebind(db.adaptSQL(backfill))
				if _, err := tx.Exec(query); err != nil {
					return fmt.Errorf("migrate legacy passkeys.status: %w", err)
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

func (db *DB) ensureSQLServerVarcharWidth(table, column, typeSQL string, maxBytes int) error {
	if db.Driver != "sqlserver" {
		return nil
	}
	var currentBytes int
	if err := db.QueryRow(`SELECT max_length FROM sys.columns WHERE object_id = OBJECT_ID(?) AND name = ?`, table, column).Scan(&currentBytes); err != nil {
		return fmt.Errorf("inspect %s.%s width: %w", table, column, err)
	}
	if currentBytes >= 0 && currentBytes <= maxBytes {
		return nil
	}
	quotedColumn := "[" + strings.ReplaceAll(column, "]", "]]") + "]"
	var oversized int
	if err := db.QueryRow(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE DATALENGTH(%s) > ?`, table, quotedColumn), maxBytes).Scan(&oversized); err != nil {
		return fmt.Errorf("check %s.%s values before narrowing: %w", table, column, err)
	}
	if oversized > 0 {
		return fmt.Errorf("cannot narrow %s.%s: %d stored values exceed %d bytes", table, column, oversized, maxBytes)
	}
	if _, err := db.Exec(fmt.Sprintf(`ALTER TABLE %s ALTER COLUMN %s %s NOT NULL`, table, quotedColumn, typeSQL)); err != nil {
		return fmt.Errorf("narrow %s.%s: %w", table, column, err)
	}
	return nil
}

func (db *DB) ensureSQLServerPasskeyRPIDWidth() error {
	if db.Driver != "sqlserver" {
		return nil
	}
	table := db.tableName("passkeys")
	var maxLength int
	if err := db.QueryRow(`SELECT max_length FROM sys.columns WHERE object_id = OBJECT_ID(?) AND name = 'rp_id'`, table).Scan(&maxLength); err != nil {
		return fmt.Errorf("inspect SQL Server passkeys.rp_id width: %w", err)
	}
	if maxLength == -1 {
		var oversized int
		if err := db.QueryRow(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE LEN(rp_id) > 253`, table)).Scan(&oversized); err != nil {
			return fmt.Errorf("check SQL Server passkeys.rp_id values before narrowing: %w", err)
		}
		if oversized > 0 {
			return fmt.Errorf("cannot narrow SQL Server passkeys.rp_id: %d stored values exceed 253 characters", oversized)
		}
		var oldDefault sql.NullString
		if err := db.QueryRow(`SELECT dc.name FROM sys.default_constraints dc
			JOIN sys.columns c ON c.object_id = dc.parent_object_id AND c.column_id = dc.parent_column_id
			WHERE dc.parent_object_id = OBJECT_ID(?) AND c.name = 'rp_id'`, table).Scan(&oldDefault); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("inspect SQL Server passkeys.rp_id default: %w", err)
		}
		if oldDefault.Valid {
			constraintName := strings.ReplaceAll(oldDefault.String, "]", "]]")
			if _, err := db.Exec(fmt.Sprintf(`ALTER TABLE %s DROP CONSTRAINT [%s]`, table, constraintName)); err != nil {
				return fmt.Errorf("remove SQL Server passkeys.rp_id default for narrowing: %w", err)
			}
		}
		if _, err := db.Exec(fmt.Sprintf(`ALTER TABLE %s ALTER COLUMN rp_id NVARCHAR(253) NOT NULL`, table)); err != nil {
			return fmt.Errorf("narrow SQL Server passkeys.rp_id for indexing: %w", err)
		}
	}
	var defaultConstraint sql.NullString
	if err := db.QueryRow(`SELECT dc.name FROM sys.default_constraints dc
		JOIN sys.columns c ON c.object_id = dc.parent_object_id AND c.column_id = dc.parent_column_id
		WHERE dc.parent_object_id = OBJECT_ID(?) AND c.name = 'rp_id'`, table).Scan(&defaultConstraint); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("inspect SQL Server passkeys.rp_id default: %w", err)
	}
	if defaultConstraint.Valid {
		return nil
	}
	constraintName := "DF_" + strings.ReplaceAll(sqlServerUnqualifiedTable(table), ".", "_") + "_rp_id"
	if _, err := db.Exec(fmt.Sprintf(`ALTER TABLE %s ADD CONSTRAINT [%s] DEFAULT ('') FOR rp_id`, table, constraintName)); err != nil {
		return fmt.Errorf("restore SQL Server passkeys.rp_id default: %w", err)
	}
	return nil
}

func (db *DB) migrateUserAccountSchema() error {
	if err := db.ensureNullableUserTimezone(); err != nil {
		return fmt.Errorf("make users.timezone nullable: %w", err)
	}
	if exists, err := db.tableColumnExists("user_reauth_proofs", "id_hash"); err != nil {
		return fmt.Errorf("inspect legacy reauthentication proof schema: %w", err)
	} else if exists {
		if _, err := db.Exec(`INSERT INTO reauth_proofs (id, user_id, binding, expires_at, used_at)
			SELECT legacy.id_hash, legacy.user_id, legacy.binding_hash, legacy.expires_at, legacy.consumed_at
			FROM user_reauth_proofs AS legacy
			WHERE NOT EXISTS (SELECT 1 FROM reauth_proofs AS current WHERE current.id = legacy.id_hash)`); err != nil {
			return fmt.Errorf("migrate legacy reauthentication proofs: %w", err)
		}
	}
	return nil
}

func (db *DB) ensureUserAccountIndexes() error {
	for _, index := range []struct{ name, table, field string }{
		{"idx_tokens_hash", "tokens", "token_hash"},
		{"idx_tokens_owner", "tokens", "owner_type, owner_id"},
		{"idx_passkeys_user", "passkeys", "user_type, user_id"},
		{"idx_passkeys_user_rp", "passkeys", "user_type, user_id, rp_id"},
	} {
		if err := db.ensureUserAccountIndex(index.name, index.table, index.field); err != nil {
			return err
		}
	}
	for _, index := range []struct{ name, table, field string }{
		{"idx_reauth_proofs_user", "reauth_proofs", "user_id"},
		{"idx_webauthn_challenges_expires", "webauthn_challenges", "expires_at"},
		{"idx_user_consents_user_time", "user_consents", "user_id, occurred_at"},
		{"idx_trusted_devices_user", "trusted_devices", "user_type, user_id"},
		{"idx_trusted_devices_expires", "trusted_devices", "expires_at"},
		{"idx_breach_notifications_user", "breach_notifications", "user_id"},
		{"idx_breach_notifications_status", "breach_notifications", "breach_id, status"},
	} {
		if err := db.ensureUserAccountIndex(index.name, index.table, index.field); err != nil {
			return err
		}
	}
	return nil
}

func (db *DB) ensureUserAccountIndex(name, table, field string) error {
	if db.Driver == "sqlserver" {
		var count int
		qualifiedTable := db.tableName(table)
		if err := db.QueryRowR(`SELECT COUNT(*) FROM sys.indexes WHERE object_id = OBJECT_ID(?) AND name = ?`, qualifiedTable, name).Scan(&count); err != nil {
			return fmt.Errorf("inspect user account index %s: %w", name, err)
		}
		if count > 0 {
			return nil
		}
		_, err := db.Exec(fmt.Sprintf("CREATE INDEX %s ON %s(%s)", name, qualifiedTable, field))
		return err
	}
	if db.Driver == "mysql" {
		var count int
		if err := db.QueryRowR(`SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ?`, db.tableName(table), name).Scan(&count); err != nil {
			return fmt.Errorf("inspect user account index %s: %w", name, err)
		}
		if count > 0 {
			return nil
		}
		_, err := db.Exec(fmt.Sprintf("CREATE INDEX %s ON %s(%s)", name, table, field))
		return err
	}
	_, err := db.Exec(fmt.Sprintf("CREATE INDEX IF NOT EXISTS %s ON %s(%s)", name, table, field))
	return err
}

func (db *DB) ensureNullableUserTimezone() error {
	switch db.Driver {
	case "pgx", "postgres":
		var nullable string
		if err := db.QueryRowR(`SELECT is_nullable FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ? AND column_name = 'timezone'`, db.tableName("users")).Scan(&nullable); err != nil {
			return err
		}
		if nullable == "NO" {
			if _, err := db.Exec(`ALTER TABLE users ALTER COLUMN timezone DROP NOT NULL, ALTER COLUMN timezone DROP DEFAULT`); err != nil {
				return err
			}
		}
		_, err := db.Exec(`UPDATE users SET timezone = NULL WHERE timezone = 'auto'`)
		return err
	case "mysql":
		var nullable string
		if err := db.QueryRowR(`SELECT is_nullable FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = 'timezone'`, db.tableName("users")).Scan(&nullable); err != nil {
			return err
		}
		if nullable != "YES" {
			if _, err := db.Exec(`ALTER TABLE users MODIFY COLUMN timezone VARCHAR(100) NULL DEFAULT NULL`); err != nil {
				return err
			}
		}
		_, err := db.Exec(`UPDATE users SET timezone = NULL WHERE timezone = 'auto'`)
		return err
	case "sqlserver":
		var nullable string
		if err := db.QueryRowR(`SELECT is_nullable FROM information_schema.columns WHERE table_schema = 'dbo' AND table_name = 'usr_users' AND column_name = 'timezone'`).Scan(&nullable); err != nil {
			return err
		}
		if nullable != "YES" {
			if _, err := db.Exec(`ALTER TABLE dbo.usr_users ALTER COLUMN timezone NVARCHAR(200) NULL`); err != nil {
				return err
			}
		}
		_, err := db.Exec(`UPDATE dbo.usr_users SET timezone = NULL WHERE timezone = 'auto'`)
		return err
	case "sqlite", "libsql":
		return db.migrateSQLiteUserTimezone()
	default:
		return nil
	}
}

func (db *DB) migrateSQLiteUserTimezone() error {
	if err := db.ensureDatabaseWritable(databaseUsers); err != nil {
		return err
	}
	table := db.tableName("users")
	handle := db.userWrite
	if handle == nil {
		handle = db.writeDB
	}
	if handle == nil {
		return fmt.Errorf("user database handle unavailable")
	}
	ctx := context.Background()
	conn, err := handle.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if _, err = conn.ExecContext(ctx, `PRAGMA foreign_keys = OFF`); err != nil {
		return err
	}
	defer func() { _, _ = conn.ExecContext(ctx, `PRAGMA foreign_keys = ON`) }()

	needsTimezoneMigration := false
	needsPasswordHashMigration := false
	needsUsernameRuleMigration := false
	roleIDIsNotNull := false
	hasRoleID := false
	rows, err := conn.QueryContext(ctx, `PRAGMA table_info("`+table+`")`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, dataType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return err
		}
		if name == "timezone" {
			needsTimezoneMigration = notNull != 0 || (defaultValue.Valid && strings.EqualFold(strings.Trim(defaultValue.String, "'\"`"), "auto"))
		}
		if name == "password_hash" {
			needsPasswordHashMigration = notNull != 0
		}
		if name == "role_id" {
			hasRoleID = true
			roleIDIsNotNull = notNull != 0
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	var currentCreateSQL string
	if err := conn.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&currentCreateSQL); err != nil {
		return err
	}
	usernameRulePattern := regexp.MustCompile(`(?i)CHECK\s*\(\s*length\s*\(\s*username\s*\)\s+BETWEEN\s+3\s+AND\s+30\s*\)`)
	needsUsernameRuleMigration = usernameRulePattern.MatchString(currentCreateSQL)
	roleConstraintPattern := regexp.MustCompile(`(?i)(\brole\s+TEXT(?:\s+NOT\s+NULL)?)\s+CHECK\s*\(\s*role\s+IN\s*\([^)]*\)\s*\)`)
	needsRoleConstraintMigration := roleConstraintPattern.MatchString(currentCreateSQL)
	needsRoleIDNotNullMigration := false
	if hasRoleID && !roleIDIsNotNull {
		var unassigned int
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM "`+table+`" WHERE role_id IS NULL`).Scan(&unassigned); err != nil {
			return err
		}
		needsRoleIDNotNullMigration = unassigned == 0
	}
	if !needsTimezoneMigration && !needsPasswordHashMigration && !needsUsernameRuleMigration && !needsRoleConstraintMigration && !needsRoleIDNotNullMigration {
		return nil
	}
	if db.Driver == "libsql" {
		if err := db.createLibSQLPremigrationSnapshot(conn, table); err != nil {
			return fmt.Errorf("pre-migration snapshot for users table: %w", err)
		}
	} else if db.Driver == "sqlite" && db.backupDir == "" && strings.HasPrefix(db.usersPath, "file:cassocial-users-memory-") {
		// In-memory SQLite databases have no durable source file to snapshot.
	} else {
		if err := db.createSQLitePremigrationSnapshot(conn, db.usersPath, table); err != nil {
			return fmt.Errorf("pre-migration snapshot for users table: %w", err)
		}
	}

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	rollback := func(err error) error {
		_ = tx.Rollback()
		return err
	}
	var createSQL string
	if err := tx.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&createSQL); err != nil {
		return rollback(err)
	}
	originalCreateSQL := createSQL
	notNullPattern := regexp.MustCompile(`(?i)(\btimezone\s+[^,\n]*?)\s+NOT\s+NULL`)
	if needsTimezoneMigration {
		defaultPattern := regexp.MustCompile(`(?i)(\btimezone\s+[^,\n]*?)\s+DEFAULT\s+'auto'`)
		createSQL = notNullPattern.ReplaceAllString(createSQL, `$1`)
		createSQL = defaultPattern.ReplaceAllString(createSQL, `$1`)
	}
	if needsPasswordHashMigration {
		passwordHashNotNullPattern := regexp.MustCompile(`(?i)(\bpassword_hash\s+[^,\n]*?)\s+NOT\s+NULL`)
		createSQL = passwordHashNotNullPattern.ReplaceAllString(createSQL, `$1`)
	}
	if needsUsernameRuleMigration {
		createSQL = usernameRulePattern.ReplaceAllString(createSQL, `CHECK (length(username) BETWEEN 2 AND 39)`)
	}
	if needsRoleConstraintMigration {
		createSQL = roleConstraintPattern.ReplaceAllString(createSQL, `${1}`)
	}
	if needsRoleIDNotNullMigration {
		roleIDPattern := regexp.MustCompile(`(?i)\brole_id\s+INTEGER(?:\s+NOT\s+NULL)?(?:\s+DEFAULT\s+[^,\s]+)?(?:\s+REFERENCES\s+[^\s,]+(?:\s*\([^)]*\))?)?`)
		createSQL = roleIDPattern.ReplaceAllString(createSQL, `role_id INTEGER NOT NULL DEFAULT 3 REFERENCES server_roles(id)`)
	}
	if createSQL == originalCreateSQL {
		return rollback(fmt.Errorf("users table declaration could not be migrated"))
	}
	quotedTable := regexp.QuoteMeta(table)
	tablePattern := regexp.MustCompile(`(?i)(CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?)(["'\x60]?` + quotedTable + `["'\x60]?)`)
	if !tablePattern.MatchString(createSQL) {
		return rollback(fmt.Errorf("users table declaration could not be renamed for migration"))
	}
	migrationTable := table + "_timezone_migration"
	createSQL = tablePattern.ReplaceAllString(createSQL, `${1}`+migrationTable)
	var objects []string
	objectRows, err := tx.QueryContext(ctx, `SELECT sql FROM sqlite_master WHERE tbl_name=? AND type IN ('index','trigger') AND sql IS NOT NULL ORDER BY type, name`, table)
	if err != nil {
		return rollback(err)
	}
	for objectRows.Next() {
		var statement string
		if err := objectRows.Scan(&statement); err != nil {
			_ = objectRows.Close()
			return rollback(err)
		}
		objects = append(objects, statement)
	}
	if err := objectRows.Err(); err != nil {
		_ = objectRows.Close()
		return rollback(err)
	}
	if err := objectRows.Close(); err != nil {
		return rollback(err)
	}
	var columns []string
	columnRows, err := tx.QueryContext(ctx, `PRAGMA table_info("`+table+`")`)
	if err != nil {
		return rollback(err)
	}
	for columnRows.Next() {
		var cid, required, primaryKey int
		var name, dataType string
		var defaultValue sql.NullString
		if err := columnRows.Scan(&cid, &name, &dataType, &required, &defaultValue, &primaryKey); err != nil {
			_ = columnRows.Close()
			return rollback(err)
		}
		columns = append(columns, `"`+strings.ReplaceAll(name, `"`, `""`)+`"`)
	}
	if err := columnRows.Err(); err != nil {
		_ = columnRows.Close()
		return rollback(err)
	}
	if err := columnRows.Close(); err != nil {
		return rollback(err)
	}
	if _, err := tx.ExecContext(ctx, createSQL); err != nil {
		return rollback(err)
	}
	columnList := strings.Join(columns, ", ")
	if _, err := tx.ExecContext(ctx, `INSERT INTO "`+migrationTable+`" (`+columnList+`) SELECT `+columnList+` FROM "`+table+`"`); err != nil {
		return rollback(err)
	}
	if needsTimezoneMigration {
		if _, err := tx.ExecContext(ctx, `UPDATE "`+migrationTable+`" SET timezone = NULL WHERE timezone = 'auto'`); err != nil {
			return rollback(err)
		}
	}
	var sourceRows, replacementRows int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM "`+table+`"`).Scan(&sourceRows); err != nil {
		return rollback(fmt.Errorf("count source users after copy: %w", err))
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM "`+migrationTable+`"`).Scan(&replacementRows); err != nil {
		return rollback(fmt.Errorf("count replacement users: %w", err))
	}
	if replacementRows != sourceRows {
		return rollback(fmt.Errorf("replacement row count %d does not match source row count %d", replacementRows, sourceRows))
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE "`+table+`"`); err != nil {
		return rollback(err)
	}
	if _, err := tx.ExecContext(ctx, `ALTER TABLE "`+migrationTable+`" RENAME TO "`+table+`"`); err != nil {
		return rollback(err)
	}
	foreignKeys, err := tx.QueryContext(ctx, `PRAGMA foreign_key_check("`+table+`")`)
	if err != nil {
		return rollback(fmt.Errorf("check users foreign keys: %w", err))
	}
	if foreignKeys.Next() {
		var child string
		var rowID sql.NullInt64
		var parent string
		var constraint int
		if err := foreignKeys.Scan(&child, &rowID, &parent, &constraint); err != nil {
			_ = foreignKeys.Close()
			return rollback(fmt.Errorf("read users foreign-key violation: %w", err))
		}
		_ = foreignKeys.Close()
		return rollback(fmt.Errorf("users foreign-key check failed: table %s references %s", child, parent))
	}
	if err := foreignKeys.Err(); err != nil {
		_ = foreignKeys.Close()
		return rollback(fmt.Errorf("iterate users foreign-key check: %w", err))
	}
	if err := foreignKeys.Close(); err != nil {
		return rollback(fmt.Errorf("close users foreign-key check: %w", err))
	}
	for _, statement := range objects {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return rollback(err)
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return nil
}

func (db *DB) tableColumnExists(table, name string) (bool, error) {
	table = db.tableName(table)
	switch db.Driver {
	case "pgx", "postgres":
		var count int
		err := db.QueryRowR(`SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ? AND column_name = ?`, table, name).Scan(&count)
		return count > 0, err
	case "mysql":
		var count int
		err := db.QueryRowR(`SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?`, table, name).Scan(&count)
		return count > 0, err
	case "sqlserver":
		var count int
		table = sqlServerUnqualifiedTable(table)
		err := db.QueryRowR(`SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = 'dbo' AND table_name = ? AND column_name = ?`, table, name).Scan(&count)
		return count > 0, err
	default:
		handle := db.writeDB
		if db.usesSplitSQLite() && userTables[strings.ToLower(strings.TrimSpace(table))] {
			handle = db.userWrite
		}
		rows, err := handle.Query("PRAGMA table_info(" + table + ")")
		if err != nil {
			return false, err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var cid, notNull, primaryKey int
			var column, dataType string
			var defaultValue sql.NullString
			if err := rows.Scan(&cid, &column, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
				return false, err
			}
			if column == name {
				return true, nil
			}
		}
		return false, rows.Err()
	}
}

func (db *DB) userPreferenceColumnExists(name string) (bool, error) {
	table := db.tableName("user_preferences")
	switch db.Driver {
	case "pgx", "postgres":
		var count int
		err := db.QueryRowR(`SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ? AND column_name = ?`, table, name).Scan(&count)
		return count > 0, err
	case "mysql":
		var count int
		err := db.QueryRowR(`SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?`, table, name).Scan(&count)
		return count > 0, err
	case "sqlserver":
		var count int
		err := db.QueryRowR(`SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = 'dbo' AND table_name = ? AND column_name = ?`, sqlServerUnqualifiedTable(table), name).Scan(&count)
		return count > 0, err
	default:
		handle := db.userWrite
		if handle == nil {
			handle = db.writeDB
		}
		rows, err := handle.Query("PRAGMA table_info(" + table + ")")
		if err != nil {
			return false, err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var cid, notNull, primaryKey int
			var column, dataType string
			var defaultValue sql.NullString
			if err := rows.Scan(&cid, &column, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
				return false, err
			}
			if column == name {
				return true, nil
			}
		}
		return false, rows.Err()
	}
}

func (db *DB) userColumnExists(name string) (bool, error) {
	table := db.tableName("users")
	switch db.Driver {
	case "pgx", "postgres":
		var count int
		err := db.QueryRowR(`SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ? AND column_name = ?`, table, name).Scan(&count)
		return count > 0, err
	case "mysql":
		var count int
		err := db.QueryRowR(`SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?`, table, name).Scan(&count)
		return count > 0, err
	case "sqlserver":
		var count int
		err := db.QueryRowR(`SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = 'dbo' AND table_name = 'usr_users' AND column_name = ?`, name).Scan(&count)
		return count > 0, err
	default:
		handle := db.userWrite
		if handle == nil {
			handle = db.writeDB
		}
		rows, err := handle.Query("PRAGMA table_info(" + table + ")")
		if err != nil {
			return false, err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var cid int
			var column, dataType string
			var notNull, primaryKey int
			var defaultValue sql.NullString
			if err := rows.Scan(&cid, &column, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
				return false, err
			}
			if column == name {
				return true, nil
			}
		}
		return false, rows.Err()
	}
}

// GetUserSettings loads the settings categories, creating preference defaults
// on first access.
func (db *DB) GetUserSettings(userID string) (*UserSettings, error) {
	accountID, err := db.AccountIDArg("user", userID)
	if err != nil {
		return nil, err
	}
	settings := &UserSettings{}
	var timezone sql.NullString
	err = db.QueryRowR(`SELECT display_name, avatar_url, bio, location, website, timezone, visibility FROM users WHERE id = ?`, accountID).Scan(
		&settings.Account.DisplayName, &settings.Account.AvatarURL, &settings.Account.Bio, &settings.Account.Location, &settings.Account.Website,
		&timezone, &settings.Privacy.Visibility)
	if err != nil {
		return nil, err
	}
	if timezone.Valid {
		settings.Account.Timezone = timezone.String
	}
	insertPreference := `INSERT INTO user_preferences (user_id) VALUES (?) ON CONFLICT(user_id) DO NOTHING`
	if db.Driver == "sqlserver" {
		insertPreference = `MERGE dbo.usr_user_preferences WITH (HOLDLOCK) AS target
			USING (SELECT ? AS user_id) AS source ON target.user_id = source.user_id
			WHEN NOT MATCHED THEN INSERT (user_id) VALUES (source.user_id);`
	}
	if _, err := db.ExecR(insertPreference, accountID); err != nil {
		if db.Driver == "mysql" {
			if _, err = db.ExecR(`INSERT IGNORE INTO user_preferences (user_id) VALUES (?)`, accountID); err != nil {
				return nil, err
			}
		} else {
			return nil, err
		}
	}
	var notifications string
	var useTorNetwork sql.NullBool
	err = db.QueryRowR(`SELECT show_email, use_tor_network, notifications, theme, font_size, reduce_motion, date_format, time_format FROM user_preferences WHERE user_id = ?`, accountID).Scan(
		&settings.Privacy.ShowEmail,
		&useTorNetwork,
		&notifications,
		&settings.Appearance.Theme, &settings.Appearance.FontSize, &settings.Appearance.ReduceMotion,
		&settings.Appearance.DateFormat, &settings.Appearance.TimeFormat)
	if err != nil {
		return nil, err
	}
	if useTorNetwork.Valid {
		value := useTorNetwork.Bool
		settings.Privacy.UseTorNetwork = &value
	}
	if err := json.Unmarshal([]byte(notifications), &settings.Notifications); err != nil {
		return nil, fmt.Errorf("decode user notification preferences: %w", err)
	}
	if settings.Notifications.WebUI == nil {
		settings.Notifications.WebUI = map[string]bool{}
	}
	if settings.Notifications.Email == nil {
		settings.Notifications.Email = map[string]bool{}
	}
	return settings, nil
}

// GetUserVisibility returns the account visibility without creating preferences
// or changing database state during a public profile read.
func (db *DB) GetUserVisibility(userID string) (string, error) {
	accountID, err := db.AccountIDArg("user", userID)
	if err != nil {
		return "", err
	}
	var visibility string
	if err := db.QueryRowR(`SELECT visibility FROM users WHERE id = ?`, accountID).Scan(&visibility); err != nil {
		return "", err
	}
	return visibility, nil
}

// UpdateUserSettings persists all setting categories for one account.
func (db *DB) UpdateUserSettings(userID string, settings *UserSettings) error {
	accountID, err := db.AccountIDArg("user", userID)
	if err != nil {
		return err
	}
	var timezone any
	if settings.Account.Timezone != "" {
		timezone = settings.Account.Timezone
	}
	notifications, err := json.Marshal(settings.Notifications)
	if err != nil {
		return fmt.Errorf("encode user notification preferences: %w", err)
	}
	return db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		result, err := tx.Exec(db.Rebind(`UPDATE users SET display_name = ?, bio = ?, location = ?, website = ?, timezone = ?, visibility = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`),
			settings.Account.DisplayName, settings.Account.Bio, settings.Account.Location, settings.Account.Website, timezone, settings.Privacy.Visibility, accountID)
		if err != nil {
			return err
		}
		if affected, err := result.RowsAffected(); err != nil {
			return err
		} else if affected == 0 {
			return sql.ErrNoRows
		}
		preferenceUpsert := `INSERT INTO user_preferences (user_id, show_email, use_tor_network, notifications, theme, font_size, reduce_motion, date_format, time_format, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(user_id) DO UPDATE SET show_email=excluded.show_email, use_tor_network=excluded.use_tor_network, notifications=excluded.notifications, theme=excluded.theme, font_size=excluded.font_size, reduce_motion=excluded.reduce_motion, date_format=excluded.date_format, time_format=excluded.time_format, updated_at=CURRENT_TIMESTAMP`
		if db.Driver == "sqlserver" {
			preferenceUpsert = `MERGE dbo.usr_user_preferences WITH (HOLDLOCK) AS target
				USING (SELECT ? AS user_id, ? AS show_email, ? AS use_tor_network, ? AS notifications, ? AS theme, ? AS font_size,
					? AS reduce_motion, ? AS date_format, ? AS time_format) AS source
				ON target.user_id = source.user_id
				WHEN MATCHED THEN UPDATE SET show_email=source.show_email, use_tor_network=source.use_tor_network, notifications=source.notifications,
					theme=source.theme, font_size=source.font_size, reduce_motion=source.reduce_motion,
					date_format=source.date_format, time_format=source.time_format, updated_at=SYSUTCDATETIME()
				WHEN NOT MATCHED THEN INSERT (user_id, show_email, use_tor_network, notifications, theme, font_size, reduce_motion, date_format, time_format, updated_at)
					VALUES (source.user_id, source.show_email, source.use_tor_network, source.notifications, source.theme, source.font_size, source.reduce_motion,
						source.date_format, source.time_format, SYSUTCDATETIME());`
		}
		if _, err = tx.Exec(db.Rebind(preferenceUpsert),
			accountID, settings.Privacy.ShowEmail, settings.Privacy.UseTorNetwork, string(notifications),
			settings.Appearance.Theme, settings.Appearance.FontSize, settings.Appearance.ReduceMotion,
			settings.Appearance.DateFormat, settings.Appearance.TimeFormat); err != nil {
			if db.Driver != "mysql" {
				return err
			}
			if _, err := tx.Exec(db.Rebind(`INSERT INTO user_preferences (user_id, show_email, use_tor_network, notifications, theme, font_size, reduce_motion, date_format, time_format, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
			ON DUPLICATE KEY UPDATE show_email=VALUES(show_email), use_tor_network=VALUES(use_tor_network), notifications=VALUES(notifications), theme=VALUES(theme), font_size=VALUES(font_size), reduce_motion=VALUES(reduce_motion), date_format=VALUES(date_format), time_format=VALUES(time_format), updated_at=CURRENT_TIMESTAMP`),
				accountID, settings.Privacy.ShowEmail, settings.Privacy.UseTorNetwork, string(notifications),
				settings.Appearance.Theme, settings.Appearance.FontSize, settings.Appearance.ReduceMotion,
				settings.Appearance.DateFormat, settings.Appearance.TimeFormat); err != nil {
				return err
			}
		}
		return nil
	})
}

// CreateUserAPIToken stores a token hash and returns its integer ID.
func (db *DB) CreateUserAPIToken(token *UserAPIToken, tokenHash string, userID string) error {
	ownerID, err := db.polymorphicAccountIDArg("user", userID)
	if err != nil {
		return err
	}
	query := `INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope, expires_at) VALUES ('user', ?, ?, ?, ?, ?, ?, ?)`
	args := []any{ownerID, token.Name, tokenHash, token.TokenPrefix, token.TokenLast4, token.Scope, db.BindNullableTime(token.ExpiresAt)}
	if db.Driver == "sqlserver" {
		insert := strings.Replace(query, ") VALUES", ") OUTPUT INSERTED.id VALUES", 1)
		return db.QueryRowR(insert, args...).Scan(&token.ID)
	}
	if db.Driver == "pgx" || db.Driver == "postgres" {
		return db.QueryRowR(query+` RETURNING id`, args...).Scan(&token.ID)
	}
	result, err := db.ExecR(query, args...)
	if err != nil {
		message := strings.ToLower(err.Error())
		if strings.Contains(message, "unique constraint") || strings.Contains(message, "duplicate key") || strings.Contains(message, "duplicate entry") {
			return ErrDuplicateTokenName
		}
		return err
	}
	token.ID, err = result.LastInsertId()
	return err
}

// CreateAdminAPIToken stores a server-admin token digest without persisting the
// plaintext credential.
func (db *DB) CreateAdminAPIToken(token *UserAPIToken, tokenHash, adminID string) error {
	ownerID, err := db.polymorphicAccountIDArg("admin", adminID)
	if err != nil {
		return err
	}
	token.OwnerType, token.OwnerID = "admin", adminID
	query := `INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope, expires_at) VALUES ('admin', ?, ?, ?, ?, ?, ?, ?)`
	args := []any{ownerID, token.Name, tokenHash, token.TokenPrefix, token.TokenLast4, token.Scope, db.BindNullableTime(token.ExpiresAt)}
	if db.Driver == "sqlserver" {
		insert := strings.Replace(query, ") VALUES", ") OUTPUT INSERTED.id VALUES", 1)
		return db.QueryRowR(insert, args...).Scan(&token.ID)
	}
	if db.Driver == "pgx" || db.Driver == "postgres" {
		return db.QueryRowR(query+` RETURNING id`, args...).Scan(&token.ID)
	}
	result, err := db.ExecR(query, args...)
	if err != nil {
		message := strings.ToLower(err.Error())
		if strings.Contains(message, "unique constraint") || strings.Contains(message, "duplicate key") || strings.Contains(message, "duplicate entry") {
			return ErrDuplicateTokenName
		}
		return err
	}
	token.ID, err = result.LastInsertId()
	return err
}

// RotateUserAPIToken replaces one user's secret while preserving its settings.
func (db *DB) RotateUserAPIToken(userID string, id int64, tokenHash, tokenPrefix, tokenLast4 string) (bool, error) {
	ownerID, err := db.polymorphicAccountIDArg("user", userID)
	if err != nil {
		return false, err
	}
	result, err := db.ExecR(`UPDATE tokens SET token_hash = ?, token_prefix = ?, token_last4 = ?, last_used_at = NULL WHERE owner_type = 'user' AND owner_id = ? AND id = ?`, tokenHash, tokenPrefix, tokenLast4, ownerID, id)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count > 0, err
}

// ListUserAPITokens returns metadata only; token hashes are never exposed.
func (db *DB) ListUserAPITokens(userID string) ([]UserAPIToken, error) {
	ownerID, err := db.polymorphicAccountIDArg("user", userID)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryR(`SELECT id, name, token_prefix, token_last4, scope, expires_at, last_used_at, created_at FROM tokens WHERE owner_type = 'user' AND owner_id = ? ORDER BY created_at DESC, id DESC`, ownerID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var tokens []UserAPIToken
	for rows.Next() {
		var token UserAPIToken
		var expiresAt, lastUsedAt sql.NullTime
		if err := rows.Scan(&token.ID, &token.Name, &token.TokenPrefix, &token.TokenLast4, &token.Scope, &expiresAt, &lastUsedAt, &token.CreatedAt); err != nil {
			return nil, err
		}
		if expiresAt.Valid {
			token.ExpiresAt = &expiresAt.Time
		}
		if lastUsedAt.Valid {
			token.LastUsedAt = &lastUsedAt.Time
		}
		tokens = append(tokens, token)
	}
	return tokens, rows.Err()
}

// ListAdminAPITokens returns metadata only for tokens owned by one server admin.
func (db *DB) ListAdminAPITokens(adminID string) ([]UserAPIToken, error) {
	ownerID, err := db.polymorphicAccountIDArg("admin", adminID)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryR(`SELECT id, owner_type, owner_id, name, token_prefix, token_last4, scope, expires_at, last_used_at, created_at FROM tokens WHERE owner_type = 'admin' AND owner_id = ? ORDER BY created_at DESC, id DESC`, ownerID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var tokens []UserAPIToken
	for rows.Next() {
		var token UserAPIToken
		var expiresAt, lastUsedAt sql.NullTime
		if err := rows.Scan(&token.ID, &token.OwnerType, &token.OwnerID, &token.Name, &token.TokenPrefix, &token.TokenLast4, &token.Scope, &expiresAt, &lastUsedAt, &token.CreatedAt); err != nil {
			return nil, err
		}
		if expiresAt.Valid {
			token.ExpiresAt = &expiresAt.Time
		}
		if lastUsedAt.Valid {
			token.LastUsedAt = &lastUsedAt.Time
		}
		tokens = append(tokens, token)
	}
	return tokens, rows.Err()
}

// GetAdminAPITokenByName returns metadata only for the named token owned by one server admin.
func (db *DB) GetAdminAPITokenByName(adminID, name string) (*UserAPIToken, error) {
	ownerID, err := db.polymorphicAccountIDArg("admin", adminID)
	if err != nil {
		return nil, err
	}
	var token UserAPIToken
	var expiresAt, lastUsedAt sql.NullTime
	err = db.QueryRowR(`SELECT id, owner_type, owner_id, name, token_prefix, token_last4, scope, expires_at, last_used_at, created_at FROM tokens WHERE owner_type = 'admin' AND owner_id = ? AND name = ?`, ownerID, name).Scan(
		&token.ID, &token.OwnerType, &token.OwnerID, &token.Name, &token.TokenPrefix, &token.TokenLast4, &token.Scope, &expiresAt, &lastUsedAt, &token.CreatedAt)
	if err != nil {
		return nil, err
	}
	if expiresAt.Valid {
		token.ExpiresAt = &expiresAt.Time
	}
	if lastUsedAt.Valid {
		token.LastUsedAt = &lastUsedAt.Time
	}
	return &token, nil
}

// GetAdminAPIToken returns metadata only when the specified server admin owns the token.
func (db *DB) GetAdminAPIToken(adminID string, id int64) (*UserAPIToken, error) {
	ownerID, err := db.polymorphicAccountIDArg("admin", adminID)
	if err != nil {
		return nil, err
	}
	var token UserAPIToken
	var expiresAt, lastUsedAt sql.NullTime
	err = db.QueryRowR(`SELECT id, owner_type, owner_id, name, token_prefix, token_last4, scope, expires_at, last_used_at, created_at FROM tokens WHERE owner_type = 'admin' AND owner_id = ? AND id = ?`, ownerID, id).Scan(
		&token.ID, &token.OwnerType, &token.OwnerID, &token.Name, &token.TokenPrefix, &token.TokenLast4, &token.Scope, &expiresAt, &lastUsedAt, &token.CreatedAt)
	if err != nil {
		return nil, err
	}
	if expiresAt.Valid {
		token.ExpiresAt = &expiresAt.Time
	}
	if lastUsedAt.Valid {
		token.LastUsedAt = &lastUsedAt.Time
	}
	return &token, nil
}

// RotateAdminAPIToken replaces a secret only when the specified server admin owns it.
func (db *DB) RotateAdminAPIToken(adminID string, id int64, tokenHash, tokenPrefix, tokenLast4 string) (bool, error) {
	ownerID, err := db.polymorphicAccountIDArg("admin", adminID)
	if err != nil {
		return false, err
	}
	result, err := db.ExecR(`UPDATE tokens SET token_hash = ?, token_prefix = ?, token_last4 = ?, last_used_at = NULL WHERE owner_type = 'admin' AND owner_id = ? AND id = ?`, tokenHash, tokenPrefix, tokenLast4, ownerID, id)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count > 0, err
}

// DeleteAdminAPIToken revokes a token only when the specified server admin owns it.
func (db *DB) DeleteAdminAPIToken(adminID string, id int64) (bool, error) {
	ownerID, err := db.polymorphicAccountIDArg("admin", adminID)
	if err != nil {
		return false, err
	}
	result, err := db.ExecR(`DELETE FROM tokens WHERE owner_type = 'admin' AND owner_id = ? AND id = ?`, ownerID, id)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count > 0, err
}

// AdoptAdminAPIToken promotes an active owned token to the profile token name.
func (db *DB) AdoptAdminAPIToken(adminID, tokenHash string) (bool, error) {
	ownerID, err := db.polymorphicAccountIDArg("admin", adminID)
	if err != nil {
		return false, err
	}
	adopted := false
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err = db.writeFor(ctx, true, func(tx *sql.Tx) error {
		var id int64
		var scope, storedHash string
		var expiresAt sql.NullTime
		err := tx.QueryRowContext(ctx, db.Rebind(`SELECT id, scope, token_hash, expires_at FROM tokens WHERE owner_type = 'admin' AND owner_id = ? AND token_hash = ?`), ownerID, tokenHash).Scan(&id, &scope, &storedHash, &expiresAt)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if subtle.ConstantTimeCompare([]byte(storedHash), []byte(tokenHash)) != 1 || scope == "agent" || (expiresAt.Valid && !expiresAt.Time.After(time.Now())) {
			return nil
		}
		var existingID int64
		err = tx.QueryRowContext(ctx, db.Rebind(`SELECT id FROM tokens WHERE owner_type = 'admin' AND owner_id = ? AND name = 'profile'`), ownerID).Scan(&existingID)
		if err == nil && existingID == id {
			adopted = true
			return nil
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err == nil {
			if _, err := tx.ExecContext(ctx, db.Rebind(`DELETE FROM tokens WHERE owner_type = 'admin' AND owner_id = ? AND id = ?`), ownerID, existingID); err != nil {
				return err
			}
		}
		result, err := tx.ExecContext(ctx, db.Rebind(`UPDATE tokens SET name = 'profile' WHERE owner_type = 'admin' AND owner_id = ? AND id = ? AND token_hash = ?`), ownerID, id, tokenHash)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return ErrAPITokenRevoked
		}
		adopted = true
		return nil
	})
	return adopted, err
}

// ListAllAPITokens returns token metadata for administrative inventory pages.
// Hashes and plaintext credentials are never selected.
func (db *DB) ListAllAPITokens() ([]UserAPIToken, error) {
	rows, err := db.QueryR(`SELECT id, owner_type, owner_id, name, token_prefix, token_last4, scope, expires_at, last_used_at, created_at FROM tokens ORDER BY created_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var tokens []UserAPIToken
	for rows.Next() {
		var token UserAPIToken
		var expiresAt, lastUsedAt sql.NullTime
		if err := rows.Scan(&token.ID, &token.OwnerType, &token.OwnerID, &token.Name, &token.TokenPrefix, &token.TokenLast4, &token.Scope, &expiresAt, &lastUsedAt, &token.CreatedAt); err != nil {
			return nil, err
		}
		if expiresAt.Valid {
			token.ExpiresAt = &expiresAt.Time
		}
		if lastUsedAt.Valid {
			token.LastUsedAt = &lastUsedAt.Time
		}
		tokens = append(tokens, token)
	}
	return tokens, rows.Err()
}

// GetAPITokenByID returns token metadata without exposing its hash.
func (db *DB) GetAPITokenByID(id int64) (*UserAPIToken, error) {
	var token UserAPIToken
	var expiresAt, lastUsedAt sql.NullTime
	err := db.QueryRowR(`SELECT id, owner_type, owner_id, name, token_prefix, token_last4, scope, expires_at, last_used_at, created_at FROM tokens WHERE id = ?`, id).Scan(
		&token.ID, &token.OwnerType, &token.OwnerID, &token.Name, &token.TokenPrefix, &token.TokenLast4, &token.Scope, &expiresAt, &lastUsedAt, &token.CreatedAt)
	if err != nil {
		return nil, err
	}
	if expiresAt.Valid {
		token.ExpiresAt = &expiresAt.Time
	}
	if lastUsedAt.Valid {
		token.LastUsedAt = &lastUsedAt.Time
	}
	return &token, nil
}

// RotateAPIToken replaces a token secret while preserving its owner and settings.
func (db *DB) RotateAPIToken(id int64, tokenHash, tokenPrefix, tokenLast4 string) (bool, error) {
	result, err := db.ExecR(`UPDATE tokens SET token_hash = ?, token_prefix = ?, token_last4 = ?, last_used_at = NULL WHERE id = ?`, tokenHash, tokenPrefix, tokenLast4, id)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count > 0, err
}

// DeleteAPITokenByID revokes any user or admin token by its metadata ID.
func (db *DB) DeleteAPITokenByID(id int64) (bool, error) {
	result, err := db.ExecR(`DELETE FROM tokens WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count > 0, err
}

// GetUserAPIToken returns a token's metadata only when the current user owns it.
func (db *DB) GetUserAPIToken(userID string, id int64) (*UserAPIToken, error) {
	ownerID, err := db.polymorphicAccountIDArg("user", userID)
	if err != nil {
		return nil, err
	}
	var token UserAPIToken
	var expiresAt, lastUsedAt sql.NullTime
	err = db.QueryRowR(`SELECT id, name, token_prefix, token_last4, scope, expires_at, last_used_at, created_at FROM tokens WHERE owner_type = 'user' AND owner_id = ? AND id = ?`, ownerID, id).Scan(
		&token.ID, &token.Name, &token.TokenPrefix, &token.TokenLast4, &token.Scope, &expiresAt, &lastUsedAt, &token.CreatedAt)
	if err != nil {
		return nil, err
	}
	if expiresAt.Valid {
		token.ExpiresAt = &expiresAt.Time
	}
	if lastUsedAt.Valid {
		token.LastUsedAt = &lastUsedAt.Time
	}
	return &token, nil
}

// DeleteUserAPIToken revokes one token only when the current user owns it.
func (db *DB) DeleteUserAPIToken(userID string, id int64) (bool, error) {
	ownerID, err := db.polymorphicAccountIDArg("user", userID)
	if err != nil {
		return false, err
	}
	result, err := db.ExecR(`DELETE FROM tokens WHERE owner_type = 'user' AND owner_id = ? AND id = ?`, ownerID, id)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count > 0, err
}

// LookupAPIToken finds a bearer token by its SHA-256 hash and returns only
// ownership and authorization metadata for middleware validation.
func (db *DB) LookupAPIToken(tokenHash string) (*UserAPIToken, error) {
	var token UserAPIToken
	var expiresAt, lastUsedAt sql.NullTime
	err := db.QueryRowR(`SELECT id, owner_type, owner_id, name, token_prefix, token_last4, scope, expires_at, last_used_at, created_at FROM tokens WHERE token_hash = ?`, tokenHash).Scan(
		&token.ID, &token.OwnerType, &token.OwnerID, &token.Name, &token.TokenPrefix, &token.TokenLast4, &token.Scope,
		&expiresAt, &lastUsedAt, &token.CreatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrAPITokenRevoked
		}
		return nil, err
	}
	if expiresAt.Valid {
		token.ExpiresAt = &expiresAt.Time
		if !token.ExpiresAt.After(time.Now()) {
			return &token, ErrAPITokenExpired
		}
	}
	if lastUsedAt.Valid {
		token.LastUsedAt = &lastUsedAt.Time
	}
	return &token, nil
}

// HasAPITokenPrefix reports whether a stored token uses the supplied public prefix.
func (db *DB) HasAPITokenPrefix(prefix string) (bool, error) {
	var exists bool
	err := db.QueryRowR(`SELECT CASE WHEN EXISTS (SELECT 1 FROM tokens WHERE token_prefix = ?) THEN 1 ELSE 0 END`, prefix).Scan(&exists)
	return exists, err
}

// MarkAPITokenUsed records the last successful use of a token.
func (db *DB) MarkAPITokenUsed(id int64) error {
	_, err := db.ExecR(`UPDATE tokens SET last_used_at = CURRENT_TIMESTAMP WHERE id = ?`, id)
	return err
}
