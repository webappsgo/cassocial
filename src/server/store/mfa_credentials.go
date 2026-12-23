package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

const mfaEnrollmentLifetime = 15 * time.Minute

var ErrMFAEnrollmentNotAcknowledgable = errors.New("MFA enrollment cannot be acknowledged")
var ErrMFARequired = errors.New("MFA_REQUIRED: the last allowed factor cannot be removed")
var ErrRecoveryKeyInvalid = errors.New("recovery key is invalid")

// TOTPSecret is a canonical encrypted TOTP credential.
type TOTPSecret struct {
	ID               int64
	UserType         string
	UserID           string
	Secret           string
	State            string
	PendingExpiresAt *time.Time
	CreatedAt        time.Time
	LastUsed         *time.Time
}

// EnsureMFACredentialSchema creates the shared MFA persistence tables.
func (db *DB) EnsureMFACredentialSchema() error {
	return ensureSchemaPhases(db.ensureMFACredentialSchemaPhase)
}

func (db *DB) ensureMFACredentialSchemaPhase(phase schemaPhase) error {
	if phase == schemaPhaseTables {
		ownerIDType, err := db.polymorphicOwnerIDType()
		if err != nil {
			return fmt.Errorf("determine MFA owner ID type: %w", err)
		}
		idType := "INTEGER PRIMARY KEY AUTOINCREMENT"
		switch db.Driver {
		case "pgx", "postgres":
			idType = "BIGSERIAL PRIMARY KEY"
		case "mysql":
			idType = "BIGINT AUTO_INCREMENT PRIMARY KEY"
		case "sqlserver":
			idType = "BIGINT IDENTITY(1,1) PRIMARY KEY"
		}
		statements := []string{
			fmt.Sprintf(`CREATE TABLE IF NOT EXISTS totp_secrets (
			id %s,
			user_type VARCHAR(16) NOT NULL CHECK (user_type IN ('admin', 'user')),
			user_id %s NOT NULL,
			secret TEXT NOT NULL,
			state VARCHAR(16) NOT NULL DEFAULT 'pending_setup' CHECK (state IN ('pending_setup', 'pending_ack', 'active')),
			pending_expires_at BIGINT,
			created_at BIGINT NOT NULL,
			last_used BIGINT
		)`, idType, ownerIDType),
			fmt.Sprintf(`CREATE TABLE IF NOT EXISTS recovery_keys (
			id %s,
			user_type VARCHAR(16) NOT NULL CHECK (user_type IN ('admin', 'user')),
			user_id %s NOT NULL,
			set_id VARCHAR(64) NOT NULL,
			key_hash CHAR(64) NOT NULL UNIQUE,
			state VARCHAR(16) NOT NULL DEFAULT 'pending_ack' CHECK (state IN ('pending_ack', 'active')),
			used_at BIGINT,
			created_at BIGINT NOT NULL
			)`, idType, ownerIDType),
			fmt.Sprintf(`CREATE TABLE IF NOT EXISTS recovery_acknowledgements (
			id_hash CHAR(64) PRIMARY KEY,
			user_type VARCHAR(16) NOT NULL CHECK (user_type IN ('admin', 'user')),
			user_id %s NOT NULL,
			credential_kind VARCHAR(16) NOT NULL CHECK (credential_kind IN ('totp', 'passkey')),
			credential_id VARCHAR(128) NOT NULL,
			set_id VARCHAR(64) NOT NULL,
			expires_at BIGINT NOT NULL,
			used_at BIGINT
			)`, ownerIDType),
			fmt.Sprintf(`CREATE TABLE IF NOT EXISTS partial_sessions (
			token_hash CHAR(64) PRIMARY KEY,
			user_type VARCHAR(16) NOT NULL CHECK (user_type IN ('admin', 'user')),
			user_id %s NOT NULL,
			expires_at BIGINT NOT NULL,
			consumed_at BIGINT
			)`, ownerIDType),
		}
		for _, statement := range statements {
			if _, err := db.Exec(statement); err != nil {
				return fmt.Errorf("create MFA credential schema: %w", err)
			}
		}
		return nil
	}
	if phase == schemaPhaseData {
		if err := db.migrateLegacyUserBackupCodes(); err != nil {
			return err
		}
		return db.migrateLegacyPasskeyChallenges()
	}
	if phase != schemaPhaseIndexes {
		return nil
	}
	for _, index := range []struct {
		name, table, columns string
		unique               bool
	}{
		{"idx_totp_user", "totp_secrets", "user_type, user_id", true},
		{"idx_recovery_keys_user", "recovery_keys", "user_type, user_id, set_id", false},
		{"idx_recovery_ack_expiry", "recovery_acknowledgements", "expires_at", false},
		{"idx_partial_sessions_expires", "partial_sessions", "expires_at", false},
	} {
		if db.Driver == "mysql" {
			var count int
			if err := db.QueryRowR(`SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ?`, db.tableName(index.table), index.name).Scan(&count); err != nil {
				return fmt.Errorf("inspect %s index: %w", index.name, err)
			}
			if count > 0 {
				continue
			}
			unique := ""
			if index.unique {
				unique = "UNIQUE "
			}
			if _, err := db.Exec(fmt.Sprintf("CREATE %sINDEX %s ON %s(%s)", unique, index.name, index.table, index.columns)); err != nil {
				return fmt.Errorf("create %s index: %w", index.name, err)
			}
			continue
		}
		if db.Driver == "sqlserver" {
			var count int
			if err := db.QueryRowR(`SELECT COUNT(*) FROM sys.indexes WHERE object_id = OBJECT_ID(?) AND name = ?`, db.tableName(index.table), index.name).Scan(&count); err != nil {
				return fmt.Errorf("inspect %s index: %w", index.name, err)
			}
			if count > 0 {
				continue
			}
			unique := ""
			if index.unique {
				unique = "UNIQUE "
			}
			if _, err := db.Exec(fmt.Sprintf("CREATE %sINDEX %s ON %s(%s)", unique, index.name, db.tableName(index.table), index.columns)); err != nil {
				return fmt.Errorf("create %s index: %w", index.name, err)
			}
			continue
		}
		unique := ""
		if index.unique {
			unique = "UNIQUE "
		}
		if _, err := db.Exec(fmt.Sprintf("CREATE %sINDEX IF NOT EXISTS %s ON %s(%s)", unique, index.name, index.table, index.columns)); err != nil {
			return fmt.Errorf("create %s index: %w", index.name, err)
		}
	}
	return nil
}

type legacyUserBackupCode struct {
	userID    string
	codeHash  string
	usedAt    sql.NullTime
	createdAt time.Time
}

func (db *DB) migrateLegacyUserBackupCodes() error {
	legacyTable := db.tableName("two_factor_backup_codes")
	return db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		exists, err := physicalTableExistsTx(tx, db, legacyTable)
		if err != nil || !exists {
			return err
		}
		rows, err := tx.QueryContext(context.Background(), "SELECT user_id, code_hash, used_at, created_at FROM "+legacyTable)
		if err != nil {
			return fmt.Errorf("read legacy user backup codes: %w", err)
		}
		legacyCodes := make([]legacyUserBackupCode, 0)
		for rows.Next() {
			var code legacyUserBackupCode
			var rawUserID any
			if err := rows.Scan(&rawUserID, &code.codeHash, &code.usedAt, &code.createdAt); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scan legacy user backup code: %w", err)
			}
			code.userID = fmt.Sprint(rawUserID)
			if code.userID == "<nil>" || code.codeHash == "" || code.createdAt.IsZero() {
				_ = rows.Close()
				return errors.New("legacy user backup code has incomplete fields")
			}
			legacyCodes = append(legacyCodes, code)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("iterate legacy user backup codes: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close legacy user backup codes: %w", err)
		}
		for _, code := range legacyCodes {
			userID, err := db.polymorphicAccountIDArg("user", code.userID)
			if err != nil {
				return fmt.Errorf("resolve legacy backup-code owner: %w", err)
			}
			var existing int
			if err := tx.QueryRowContext(context.Background(), db.Rebind(`SELECT COUNT(*) FROM recovery_keys WHERE key_hash = ?`), code.codeHash).Scan(&existing); err != nil {
				return fmt.Errorf("check migrated recovery key: %w", err)
			}
			if existing != 0 {
				continue
			}
			var usedAt any
			if code.usedAt.Valid {
				usedAt = code.usedAt.Time.Unix()
			}
			if _, err := tx.ExecContext(context.Background(), db.Rebind(`INSERT INTO recovery_keys (user_type, user_id, set_id, key_hash, state, used_at, created_at) VALUES ('user', ?, 'legacy', ?, 'active', ?, ?)`), userID, code.codeHash, usedAt, code.createdAt.Unix()); err != nil {
				return fmt.Errorf("migrate legacy user backup code: %w", err)
			}
		}
		return nil
	})
}

func (db *DB) polymorphicOwnerIDType() (string, error) {
	adminType, err := db.AccountKeyType("admin")
	if err != nil {
		return "", err
	}
	userType, err := db.AccountKeyType("user")
	if err != nil {
		return "", err
	}
	if adminType == AccountKeyText || userType == AccountKeyText {
		if db.Driver == "sqlite" || db.Driver == "libsql" {
			return "TEXT", nil
		}
		return "VARCHAR(255)", nil
	}
	if db.Driver == "pgx" || db.Driver == "postgres" || db.Driver == "mysql" || db.Driver == "sqlserver" {
		return "BIGINT", nil
	}
	return "INTEGER", nil
}

// MigrateLegacyMFACredentials adopts active TOTP secrets from upgraded account tables.
func (db *DB) MigrateLegacyMFACredentials(encryptionKey []byte) error {
	if len(encryptionKey) != 32 {
		return errors.New("TOTP encryption key must be 32 bytes")
	}
	for _, source := range []struct {
		kind  string
		table string
		users bool
	}{{"admin", "server_admins", true}, {"user", "users", true}} {
		table := db.tableName(source.table)
		secretColumn := ""
		for _, candidate := range []string{"totp_secret", "two_factor_secret"} {
			exists, err := db.tableColumnExists(source.table, candidate)
			if err != nil {
				return fmt.Errorf("inspect legacy %s TOTP secret: %w", source.kind, err)
			}
			if exists {
				secretColumn = candidate
				break
			}
		}
		enabledColumn := ""
		for _, candidate := range []string{"totp_enabled", "two_factor_enabled"} {
			exists, err := db.tableColumnExists(source.table, candidate)
			if err != nil {
				return fmt.Errorf("inspect legacy %s TOTP flag: %w", source.kind, err)
			}
			if exists {
				enabledColumn = candidate
				break
			}
		}
		if secretColumn == "" && enabledColumn == "" {
			continue
		}
		secretNullable := false
		if secretColumn != "" {
			nullable, nullableErr := db.legacyColumnNullable(source.table, secretColumn)
			if nullableErr != nil {
				return fmt.Errorf("inspect legacy %s TOTP secret nullability: %w", source.kind, nullableErr)
			}
			secretNullable = nullable
		}
		err := db.writeFor(context.Background(), source.users, func(tx *sql.Tx) error {
			selectSecret, selectEnabled := "''", "0"
			if secretColumn != "" {
				selectSecret = "COALESCE(" + secretColumn + ", '')"
			}
			if enabledColumn != "" {
				selectEnabled = "COALESCE(" + enabledColumn + ", 0)"
			}
			rows, err := tx.Query("SELECT id, " + selectSecret + ", " + selectEnabled + " FROM " + table)
			if err != nil {
				return err
			}
			type legacyRow struct {
				id, secret string
				enabled    bool
			}
			var legacy []legacyRow
			for rows.Next() {
				var row legacyRow
				if err := rows.Scan(&row.id, &row.secret, &row.enabled); err != nil {
					_ = rows.Close()
					return err
				}
				legacy = append(legacy, row)
			}
			if err := rows.Close(); err != nil {
				return err
			}
			totpTable := db.tableName("totp_secrets")
			for _, row := range legacy {
				ownerIDArg, argErr := db.polymorphicAccountIDArg(source.kind, row.id)
				if argErr != nil {
					return argErr
				}
				accountIDArg, argErr := db.AccountIDArg(source.kind, row.id)
				if argErr != nil {
					return argErr
				}
				if row.secret != "" && row.enabled {
					var exists int
					if err := tx.QueryRow(db.Rebind(fmt.Sprintf("SELECT COUNT(*) FROM %s WHERE user_type = ? AND user_id = ?", totpTable)), source.kind, ownerIDArg).Scan(&exists); err != nil {
						return err
					}
					if exists == 0 {
						secret := row.secret
						if !strings.HasPrefix(secret, "enc:v1:") {
							secret, err = encryptTOTPSecret(secret, encryptionKey)
							if err != nil {
								return err
							}
						}
						if _, err := tx.Exec(db.Rebind(fmt.Sprintf("INSERT INTO %s (user_type, user_id, secret, state, pending_expires_at, created_at) VALUES (?, ?, ?, 'active', NULL, ?)", totpTable)), source.kind, ownerIDArg, secret, time.Now().UTC().Unix()); err != nil {
							return err
						}
					}
				}
				updates := make([]string, 0, 2)
				if secretColumn != "" {
					if secretNullable {
						updates = append(updates, secretColumn+" = NULL")
					} else {
						updates = append(updates, secretColumn+" = ''")
					}
				}
				if enabledColumn != "" {
					updates = append(updates, enabledColumn+" = FALSE")
				}
				if _, err := tx.Exec(db.Rebind("UPDATE "+table+" SET "+strings.Join(updates, ", ")+" WHERE id = ?"), accountIDArg); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("migrate legacy %s TOTP credentials: %w", source.kind, err)
		}
	}
	return nil
}

func (db *DB) legacyColumnNullable(table, column string) (bool, error) {
	table = db.tableName(table)
	switch db.Driver {
	case "pgx", "postgres":
		var nullable string
		err := db.QueryRowR(`SELECT is_nullable FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ? AND column_name = ?`, table, column).Scan(&nullable)
		return strings.EqualFold(nullable, "YES"), err
	case "mysql":
		var nullable string
		err := db.QueryRowR(`SELECT is_nullable FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?`, table, column).Scan(&nullable)
		return strings.EqualFold(nullable, "YES"), err
	case "sqlserver":
		var nullable string
		table = strings.TrimPrefix(table, "dbo.")
		err := db.QueryRowR(`SELECT is_nullable FROM information_schema.columns WHERE table_schema = 'dbo' AND table_name = ? AND column_name = ?`, table, column).Scan(&nullable)
		return strings.EqualFold(nullable, "YES"), err
	default:
		handle := db.writeDB
		if db.usesSplitSQLite() && userTables[table] {
			handle = db.userWrite
		}
		rows, err := handle.Query("PRAGMA table_info(" + table + ")")
		if err != nil {
			return false, err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var cid, notNull, primaryKey int
			var name, dataType string
			var defaultValue sql.NullString
			if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
				return false, err
			}
			if name == column {
				return notNull == 0, nil
			}
		}
		if err := rows.Err(); err != nil {
			return false, err
		}
		return false, fmt.Errorf("column %s.%s does not exist", table, column)
	}
}

// StoreTOTPSecret encrypts and stores a TOTP secret under the active encryption key.
func (db *DB) StoreTOTPSecret(userType, userID, secret, state string, expiresAt *time.Time, encryptionKey []byte, now time.Time) (int64, error) {
	if !validMFAOwner(userType, userID) || secret == "" || (state != "pending_setup" && state != "pending_ack" && state != "active") {
		return 0, errors.New("invalid TOTP credential")
	}
	ownerIDArg, err := db.polymorphicAccountIDArg(userType, userID)
	if err != nil {
		return 0, err
	}
	encoded, err := encryptTOTPSecret(secret, encryptionKey)
	if err != nil {
		return 0, err
	}
	var expiry any
	if state != "active" {
		if expiresAt == nil || !expiresAt.After(now) || expiresAt.After(now.Add(mfaEnrollmentLifetime)) {
			return 0, errors.New("pending TOTP expiry must be within 15 minutes")
		}
		expiry = expiresAt.Unix()
	}
	query := `INSERT INTO totp_secrets (user_type, user_id, secret, state, pending_expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)`
	args := []any{userType, ownerIDArg, encoded, state, expiry, now.Unix()}
	if state == "pending_setup" {
		var id int64
		err := db.writeFor(context.Background(), true, func(tx *sql.Tx) error {
			for _, pendingQuery := range []string{
				`DELETE FROM webauthn_challenges WHERE user_type = ? AND user_id = ? AND purpose = 'register' AND used_at IS NULL`,
				`DELETE FROM passkeys WHERE user_type = ? AND user_id = ? AND state = 'pending_ack'`,
				`DELETE FROM totp_secrets WHERE user_type = ? AND user_id = ? AND state <> 'active'`,
				`DELETE FROM recovery_acknowledgements WHERE user_type = ? AND user_id = ? AND used_at IS NULL`,
				`DELETE FROM recovery_keys WHERE user_type = ? AND user_id = ? AND state = 'pending_ack'`,
			} {
				if _, err := tx.Exec(db.Rebind(pendingQuery), userType, ownerIDArg); err != nil {
					return err
				}
			}
			if db.Driver == "pgx" || db.Driver == "postgres" {
				return tx.QueryRow(db.Rebind(query+` RETURNING id`), args...).Scan(&id)
			}
			if db.Driver == "sqlserver" {
				insert := strings.Replace(query, ") VALUES", ") OUTPUT INSERTED.id VALUES", 1)
				return tx.QueryRow(db.Rebind(insert), args...).Scan(&id)
			}
			result, err := tx.Exec(db.Rebind(query), args...)
			if err != nil {
				return err
			}
			id, err = result.LastInsertId()
			return err
		})
		return id, err
	}
	if db.Driver == "pgx" || db.Driver == "postgres" {
		var id int64
		err := db.QueryRowR(query+` RETURNING id`, args...).Scan(&id)
		return id, err
	}
	if db.Driver == "sqlserver" {
		var id int64
		insert := strings.Replace(query, ") VALUES", ") OUTPUT INSERTED.id VALUES", 1)
		err := db.QueryRowR(insert, args...).Scan(&id)
		return id, err
	}
	result, err := db.ExecR(query, args...)
	if err != nil {
		return 0, err
	}
	id, err := result.LastInsertId()
	return id, err
}

// GetTOTPSecret returns a decrypted TOTP secret for a credential owner.
func (db *DB) GetTOTPSecret(id int64, userID, userType string, encryptionKey []byte) (*TOTPSecret, error) {
	ownerIDArg, err := db.polymorphicAccountIDArg(userType, userID)
	if err != nil {
		return nil, err
	}
	var credential TOTPSecret
	var encrypted string
	var expires, lastUsed sql.NullInt64
	var created int64
	err = db.QueryRowR(`SELECT id, user_type, user_id, secret, state, pending_expires_at, created_at, last_used FROM totp_secrets WHERE id = ? AND user_id = ? AND user_type = ?`, id, ownerIDArg, userType).Scan(&credential.ID, &credential.UserType, &credential.UserID, &encrypted, &credential.State, &expires, &created, &lastUsed)
	if err != nil {
		return nil, err
	}
	credential.Secret, err = decryptTOTPSecret(encrypted, encryptionKey)
	if err != nil {
		return nil, err
	}
	credential.CreatedAt = time.Unix(created, 0).UTC()
	if expires.Valid {
		value := time.Unix(expires.Int64, 0).UTC()
		credential.PendingExpiresAt = &value
	}
	if lastUsed.Valid {
		value := time.Unix(lastUsed.Int64, 0).UTC()
		credential.LastUsed = &value
	}
	return &credential, nil
}

// GetTOTPSecretForOwner returns the current active or pending credential for an owner.
func (db *DB) GetTOTPSecretForOwner(userType, userID string, states []string, encryptionKey []byte) (*TOTPSecret, error) {
	if !validMFAOwner(userType, userID) || len(states) == 0 {
		return nil, sql.ErrNoRows
	}
	ownerIDArg, err := db.polymorphicAccountIDArg(userType, userID)
	if err != nil {
		return nil, err
	}
	for _, state := range states {
		if state != "pending_setup" && state != "pending_ack" && state != "active" {
			return nil, errors.New("invalid TOTP credential state")
		}
	}
	placeholders := strings.TrimRight(strings.Repeat("?,", len(states)), ",")
	args := []any{userType, ownerIDArg}
	for _, state := range states {
		args = append(args, state)
	}
	var id int64
	query := `SELECT id FROM totp_secrets WHERE user_type = ? AND user_id = ? AND state IN (` + placeholders + `) ORDER BY id DESC LIMIT 1`
	if db.Driver == "sqlserver" {
		query = `SELECT TOP (1) id FROM totp_secrets WHERE user_type = ? AND user_id = ? AND state IN (` + placeholders + `) ORDER BY id DESC`
	}
	err = db.QueryRowR(query, args...).Scan(&id)
	if err != nil {
		return nil, err
	}
	return db.GetTOTPSecret(id, userID, userType, encryptionKey)
}

// HasActiveMFA reports whether the owner has an active canonical authenticator or passkey.
func (db *DB) HasActiveMFA(userType, userID string) (bool, error) {
	if !validMFAOwner(userType, userID) {
		return false, errors.New("invalid MFA owner")
	}
	ownerIDArg, err := db.polymorphicAccountIDArg(userType, userID)
	if err != nil {
		return false, err
	}
	var count int
	if err := db.QueryRowR(`SELECT COUNT(*) FROM totp_secrets WHERE user_type = ? AND user_id = ? AND state = 'active'`, userType, ownerIDArg).Scan(&count); err != nil {
		return false, err
	}
	if count > 0 {
		return true, nil
	}
	err = db.QueryRowR(`SELECT COUNT(*) FROM passkeys WHERE user_type = ? AND user_id = ? AND state = 'active'`, userType, ownerIDArg).Scan(&count)
	return count > 0, err
}

// HasActiveMFAForMethods checks only active factors allowed by the configured policy.
func (db *DB) HasActiveMFAForMethods(userType, userID string, methods []string) (bool, error) {
	if !validMFAOwner(userType, userID) {
		return false, errors.New("invalid MFA owner")
	}
	ownerIDArg, err := db.polymorphicAccountIDArg(userType, userID)
	if err != nil {
		return false, err
	}
	for _, method := range methods {
		switch method {
		case "totp":
			var count int
			if err := db.QueryRowR(`SELECT COUNT(*) FROM totp_secrets WHERE user_type = ? AND user_id = ? AND state = 'active'`, userType, ownerIDArg).Scan(&count); err != nil {
				return false, err
			}
			if count > 0 {
				return true, nil
			}
		case "passkey":
			var count int
			if err := db.QueryRowR(`SELECT COUNT(*) FROM passkeys WHERE user_type = ? AND user_id = ? AND state = 'active'`, userType, ownerIDArg).Scan(&count); err != nil {
				return false, err
			}
			if count > 0 {
				return true, nil
			}
		default:
			return false, fmt.Errorf("unsupported MFA method %q", method)
		}
	}
	return false, nil
}

// RecoveryKeyStatus reports the available active recovery keys and configured set.
func (db *DB) RecoveryKeyStatus(userType, userID string) (int, bool, error) {
	if !validMFAOwner(userType, userID) {
		return 0, false, errors.New("invalid MFA owner")
	}
	ownerIDArg, err := db.polymorphicAccountIDArg(userType, userID)
	if err != nil {
		return 0, false, err
	}
	var remaining int
	if err := db.QueryRowR(`SELECT COUNT(*) FROM recovery_keys WHERE user_type = ? AND user_id = ? AND state = 'active' AND used_at IS NULL`, userType, ownerIDArg).Scan(&remaining); err != nil {
		return 0, false, err
	}
	var configured bool
	if err := db.QueryRowR(`SELECT EXISTS(SELECT 1 FROM recovery_keys WHERE user_type = ? AND user_id = ? AND state = 'active')`, userType, ownerIDArg).Scan(&configured); err != nil {
		return 0, false, err
	}
	return remaining, configured, nil
}

// ReplaceRecoveryKeys atomically replaces an active recovery-key set.
func (db *DB) ReplaceRecoveryKeys(userType, userID string, keys []string, now time.Time) error {
	if !validMFAOwner(userType, userID) || len(keys) != 10 {
		return errors.New("invalid recovery-key set")
	}
	ownerIDArg, err := db.polymorphicAccountIDArg(userType, userID)
	if err != nil {
		return err
	}
	setID := generateUUID()
	recoveryTable := db.tableName("recovery_keys")
	return db.writeFor(context.Background(), true, func(tx *sql.Tx) error {
		if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE user_type = ? AND user_id = ?`, recoveryTable)), userType, ownerIDArg); err != nil {
			return err
		}
		for _, key := range keys {
			normalized := strings.ToLower(strings.TrimSpace(key))
			if !validRecoveryKey(normalized) {
				return errors.New("recovery key has an invalid format")
			}
			hash := hashMFAValue(normalized)
			if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`INSERT INTO %s (user_type, user_id, set_id, key_hash, state, created_at) VALUES (?, ?, ?, ?, 'active', ?)`, recoveryTable)), userType, ownerIDArg, setID, hash, now.Unix()); err != nil {
				return err
			}
		}
		return nil
	})
}

// DisableTOTP removes TOTP and keeps recovery keys when an active passkey remains.
func (db *DB) DisableTOTP(userType, userID string) error {
	if !validMFAOwner(userType, userID) {
		return errors.New("invalid MFA owner")
	}
	ownerIDArg, err := db.polymorphicAccountIDArg(userType, userID)
	if err != nil {
		return err
	}
	recoveryTable := db.tableName("recovery_keys")
	totpTable := db.tableName("totp_secrets")
	passkeysTable := db.tableName("passkeys")
	return db.writeFor(context.Background(), true, func(tx *sql.Tx) error {
		var passkeyCount int
		if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE user_type = ? AND user_id = ? AND state = 'active'`, passkeysTable)), userType, ownerIDArg).Scan(&passkeyCount); err != nil {
			return err
		}
		keepRecoveryKeys := passkeyCount > 0
		if !keepRecoveryKeys {
			if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE user_type = ? AND user_id = ?`, recoveryTable)), userType, ownerIDArg); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE user_type = ? AND user_id = ?`, totpTable)), userType, ownerIDArg); err != nil {
			return err
		}
		return nil
	})
}

// DisableUserTOTPWithPolicy consumes any recovery proof and removes TOTP while
// holding the account row lock used by every user-factor removal.
func (db *DB) DisableUserTOTPWithPolicy(userID, recoveryKey string, useRecoveryKey, required bool, methods []string, now time.Time) error {
	if !validMFAOwner("user", userID) {
		return errors.New("invalid MFA owner")
	}
	ownerIDArg, err := db.polymorphicAccountIDArg("user", userID)
	if err != nil {
		return err
	}
	usersTable := db.tableName("users")
	totpTable := db.tableName("totp_secrets")
	passkeysTable := db.tableName("passkeys")
	recoveryTable := db.tableName("recovery_keys")
	return db.writeFor(context.Background(), true, func(tx *sql.Tx) error {
		if err := lockMFAUser(tx, db, usersTable, ownerIDArg); err != nil {
			return err
		}
		var activeTOTP int
		if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE user_type = 'user' AND user_id = ? AND state = 'active'`, totpTable)), ownerIDArg).Scan(&activeTOTP); err != nil {
			return err
		}
		if activeTOTP == 0 {
			return sql.ErrNoRows
		}
		if required && containsMFAKind(methods, "totp") {
			allowedFactor, err := activeAllowedMFAOtherThan(tx, db, ownerIDArg, methods, true, "")
			if err != nil {
				return err
			}
			if !allowedFactor {
				return ErrMFARequired
			}
		}
		if useRecoveryKey {
			normalized := strings.ToLower(strings.TrimSpace(recoveryKey))
			if !validRecoveryKey(normalized) {
				return ErrRecoveryKeyInvalid
			}
			result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET used_at = ? WHERE user_type = 'user' AND user_id = ? AND state = 'active' AND key_hash = ? AND used_at IS NULL`, recoveryTable)), now.UTC().Unix(), ownerIDArg, hashMFAValue(normalized))
			if err != nil {
				return err
			}
			if changed, err := result.RowsAffected(); err != nil {
				return err
			} else if changed != 1 {
				return ErrRecoveryKeyInvalid
			}
		}
		var activePasskeys int
		if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE user_type = 'user' AND user_id = ? AND state = 'active'`, passkeysTable)), ownerIDArg).Scan(&activePasskeys); err != nil {
			return err
		}
		if activePasskeys == 0 {
			if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE user_type = 'user' AND user_id = ?`, recoveryTable)), ownerIDArg); err != nil {
				return err
			}
		}
		_, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE user_type = 'user' AND user_id = ?`, totpTable)), ownerIDArg)
		return err
	})
}

func lockMFAUser(tx *sql.Tx, db *DB, usersTable string, ownerIDArg any) error {
	if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET id = id WHERE id = ?`, usersTable)), ownerIDArg); err != nil {
		return err
	}
	var count int
	if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE id = ?`, usersTable)), ownerIDArg).Scan(&count); err != nil {
		return err
	}
	if count != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func containsMFAKind(methods []string, expected string) bool {
	for _, method := range methods {
		if method == expected {
			return true
		}
	}
	return false
}

func activeAllowedMFAOtherThan(tx *sql.Tx, db *DB, ownerIDArg any, methods []string, excludeTOTP bool, excludePasskeyID string) (bool, error) {
	for _, method := range methods {
		switch method {
		case "totp":
			if excludeTOTP {
				continue
			}
			var count int
			err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE user_type = 'user' AND user_id = ? AND state = 'active'`, db.tableName("totp_secrets"))), ownerIDArg).Scan(&count)
			if err != nil {
				return false, err
			}
			if count > 0 {
				return true, nil
			}
		case "passkey":
			query := fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE user_type = 'user' AND user_id = ? AND state = 'active'`, db.tableName("passkeys"))
			args := []any{ownerIDArg}
			if excludePasskeyID != "" {
				query += ` AND id <> ?`
				args = append(args, excludePasskeyID)
			}
			var count int
			if err := tx.QueryRow(db.Rebind(query), args...).Scan(&count); err != nil {
				return false, err
			}
			if count > 0 {
				return true, nil
			}
		default:
			return false, fmt.Errorf("unsupported MFA method %q", method)
		}
	}
	return false, nil
}

// PrepareTOTPRecoveryAcknowledgement stages ten hashed keys and binds them to one pending TOTP credential.
func (db *DB) PrepareTOTPRecoveryAcknowledgement(userType, userID string, totpID int64, keys []string, now time.Time) (string, error) {
	if !validMFAOwner(userType, userID) || totpID <= 0 || len(keys) != 10 {
		return "", errors.New("invalid pending TOTP recovery-key set")
	}
	ownerIDArg, err := db.polymorphicAccountIDArg(userType, userID)
	if err != nil {
		return "", err
	}
	setID := generateUUID()
	acknowledgementID := generateUUID()
	totpTable := db.tableName("totp_secrets")
	recoveryTable := db.tableName("recovery_keys")
	acknowledgementTable := db.tableName("recovery_acknowledgements")
	return acknowledgementID, db.writeFor(context.Background(), true, func(tx *sql.Tx) error {
		result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET state = 'pending_ack', pending_expires_at = ? WHERE id = ? AND user_type = ? AND user_id = ? AND state = 'pending_setup' AND pending_expires_at > ?`, totpTable)), now.Add(mfaEnrollmentLifetime).Unix(), totpID, userType, ownerIDArg, now.Unix())
		if err != nil {
			return err
		}
		if changed, err := result.RowsAffected(); err != nil || changed != 1 {
			return ErrMFAEnrollmentNotAcknowledgable
		}
		for _, key := range keys {
			normalized := strings.ToLower(strings.TrimSpace(key))
			if !validRecoveryKey(normalized) {
				return errors.New("recovery key has an invalid format")
			}
			if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`INSERT INTO %s (user_type, user_id, set_id, key_hash, state, created_at) VALUES (?, ?, ?, ?, 'pending_ack', ?)`, recoveryTable)), userType, ownerIDArg, setID, hashMFAValue(normalized), now.Unix()); err != nil {
				return err
			}
		}
		_, err = tx.Exec(db.Rebind(fmt.Sprintf(`INSERT INTO %s (id_hash, user_type, user_id, credential_kind, credential_id, set_id, expires_at) VALUES (?, ?, ?, 'totp', ?, ?, ?)`, acknowledgementTable)), hashMFAValue(acknowledgementID), userType, ownerIDArg, fmt.Sprint(totpID), setID, now.Add(mfaEnrollmentLifetime).Unix())
		return err
	})
}

// AcknowledgeTOTPRecoveryKeys activates the bound TOTP credential and key set once.
func (db *DB) AcknowledgeTOTPRecoveryKeys(userType, userID, acknowledgementID string, now time.Time) error {
	if !validMFAOwner(userType, userID) || acknowledgementID == "" {
		return ErrMFAEnrollmentNotAcknowledgable
	}
	ownerIDArg, err := db.polymorphicAccountIDArg(userType, userID)
	if err != nil {
		return err
	}
	acknowledgementTable := db.tableName("recovery_acknowledgements")
	totpTable := db.tableName("totp_secrets")
	recoveryTable := db.tableName("recovery_keys")
	return db.writeFor(context.Background(), true, func(tx *sql.Tx) error {
		var credentialID, setID string
		var expires int64
		err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT credential_id, set_id, expires_at FROM %s WHERE id_hash = ? AND user_type = ? AND user_id = ? AND credential_kind = 'totp' AND used_at IS NULL`, acknowledgementTable)), hashMFAValue(acknowledgementID), userType, ownerIDArg).Scan(&credentialID, &setID, &expires)
		if err != nil || expires <= now.Unix() {
			return ErrMFAEnrollmentNotAcknowledgable
		}
		result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET used_at = ? WHERE id_hash = ? AND expires_at > ? AND used_at IS NULL`, acknowledgementTable)), now.Unix(), hashMFAValue(acknowledgementID), now.Unix())
		if err != nil {
			return err
		}
		if changed, err := result.RowsAffected(); err != nil || changed != 1 {
			return ErrMFAEnrollmentNotAcknowledgable
		}
		result, err = tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET state = 'active', pending_expires_at = NULL WHERE id = ? AND user_type = ? AND user_id = ? AND state = 'pending_ack' AND pending_expires_at > ?`, totpTable)), credentialID, userType, ownerIDArg, now.Unix())
		if err != nil {
			return err
		}
		if changed, err := result.RowsAffected(); err != nil || changed != 1 {
			return ErrMFAEnrollmentNotAcknowledgable
		}
		result, err = tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET state = 'active' WHERE user_type = ? AND user_id = ? AND set_id = ? AND state = 'pending_ack'`, recoveryTable)), userType, ownerIDArg, setID)
		if err != nil {
			return err
		}
		if changed, err := result.RowsAffected(); err != nil || changed != 10 {
			return ErrMFAEnrollmentNotAcknowledgable
		}
		_, err = tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE user_type = ? AND user_id = ? AND set_id <> ?`, recoveryTable)), userType, ownerIDArg, setID)
		if err != nil {
			return err
		}
		return err
	})
}

// ConsumeRecoveryKey marks a matching recovery key used exactly once.
func (db *DB) ConsumeRecoveryKey(userType, userID, key string, now time.Time) (int, bool, error) {
	normalized := strings.ToLower(strings.TrimSpace(key))
	if !validMFAOwner(userType, userID) || !validRecoveryKey(normalized) {
		return 0, false, nil
	}
	return db.ConsumeRecoveryKeyHash(userType, userID, hashMFAValue(normalized), now)
}

// ConsumeRecoveryKeyHash consumes one canonical recovery key selected by its SHA-256 digest.
func (db *DB) ConsumeRecoveryKeyHash(userType, userID, keyHash string, now time.Time) (int, bool, error) {
	if !validMFAOwner(userType, userID) || len(keyHash) != 64 {
		return 0, false, nil
	}
	if _, err := hex.DecodeString(keyHash); err != nil {
		return 0, false, nil
	}
	ownerIDArg, err := db.polymorphicAccountIDArg(userType, userID)
	if err != nil {
		return 0, false, nil
	}
	consumed := false
	var remaining int
	recoveryTable := db.tableName("recovery_keys")
	err = db.writeFor(context.Background(), true, func(tx *sql.Tx) error {
		result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET used_at = ? WHERE user_type = ? AND user_id = ? AND state = 'active' AND key_hash = ? AND used_at IS NULL`, recoveryTable)), now.Unix(), userType, ownerIDArg, keyHash)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		consumed = changed == 1
		if !consumed {
			return nil
		}
		return tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE user_type = ? AND user_id = ? AND state = 'active' AND used_at IS NULL`, recoveryTable)), userType, ownerIDArg).Scan(&remaining)
	})
	return remaining, consumed, err
}

// DeleteExpiredMFAState removes expired enrollment credentials and acknowledgements.
func (db *DB) DeleteExpiredMFAState(now time.Time) error {
	for _, item := range []struct {
		query string
		value int64
	}{
		{`DELETE FROM recovery_acknowledgements WHERE expires_at <= ? OR used_at IS NOT NULL`, now.Unix()},
		{`DELETE FROM totp_secrets WHERE state <> 'active' AND pending_expires_at <= ?`, now.Unix()},
		{`DELETE FROM recovery_keys WHERE state = 'pending_ack' AND created_at <= ?`, now.Add(-mfaEnrollmentLifetime).Unix()},
	} {
		if _, err := db.ExecR(item.query, item.value); err != nil {
			return err
		}
	}
	return nil
}

// ClearPendingMFAEnrollment invalidates unfinished TOTP and passkey enrollment state for one account.
func (db *DB) ClearPendingMFAEnrollment(userType, userID string) error {
	if !validMFAOwner(userType, userID) {
		return errors.New("invalid MFA owner")
	}
	ownerIDArg, err := db.polymorphicAccountIDArg(userType, userID)
	if err != nil {
		return err
	}
	return db.writeFor(context.Background(), true, func(tx *sql.Tx) error {
		for _, query := range []string{
			`DELETE FROM webauthn_challenges WHERE user_type = ? AND user_id = ? AND purpose = 'register' AND used_at IS NULL`,
			`DELETE FROM passkeys WHERE user_type = ? AND user_id = ? AND state = 'pending_ack'`,
			`DELETE FROM totp_secrets WHERE user_type = ? AND user_id = ? AND state <> 'active'`,
			`DELETE FROM recovery_acknowledgements WHERE user_type = ? AND user_id = ? AND used_at IS NULL`,
			`DELETE FROM recovery_keys WHERE user_type = ? AND user_id = ? AND state = 'pending_ack'`,
		} {
			if _, err := tx.Exec(db.Rebind(query), userType, ownerIDArg); err != nil {
				return err
			}
		}
		return nil
	})
}

func validMFAOwner(userType, userID string) bool {
	if userID == "" || len(userID) > 128 {
		return false
	}
	if userType == "user" {
		return true
	}
	return userType == "admin"
}

func hashMFAValue(value string) string {
	hash := sha256.Sum256([]byte(value))
	return hex.EncodeToString(hash[:])
}

func validRecoveryKey(value string) bool {
	if len(value) != 13 || value[8] != '-' {
		return false
	}
	if _, err := hex.DecodeString(value[:8]); err != nil {
		return false
	}
	_, err := hex.DecodeString(value[9:])
	return err == nil
}

func encryptTOTPSecret(secret string, key []byte) (string, error) {
	if len(key) != 32 {
		return "", errors.New("TOTP encryption key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, []byte(secret), nil)
	return "enc:v1:" + base64.StdEncoding.EncodeToString(sealed), nil
}

func decryptTOTPSecret(encoded string, key []byte) (string, error) {
	if len(key) != 32 {
		return "", errors.New("TOTP encryption key must be 32 bytes")
	}
	value, ok := strings.CutPrefix(encoded, "enc:v1:")
	if !ok {
		return "", errors.New("TOTP secret is not encrypted")
	}
	sealed, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(sealed) < aead.NonceSize()+aead.Overhead() {
		return "", errors.New("encrypted TOTP secret is truncated")
	}
	nonce, ciphertext := sealed[:aead.NonceSize()], sealed[aead.NonceSize():]
	plain, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// ReencryptTOTPSecrets idempotently moves canonical TOTP rows to the active key.
func (db *DB) ReencryptTOTPSecrets(oldKey, newKey []byte) error {
	if len(oldKey) != 32 || len(newKey) != 32 {
		return errors.New("TOTP key rotation requires two 32-byte keys")
	}
	rows, err := db.QueryR(`SELECT id, secret FROM totp_secrets ORDER BY id`)
	if err != nil {
		return fmt.Errorf("read TOTP credentials for key rotation: %w", err)
	}
	type encryptedCredential struct {
		id     int64
		secret string
	}
	credentials := make([]encryptedCredential, 0)
	for rows.Next() {
		var credential encryptedCredential
		if err := rows.Scan(&credential.id, &credential.secret); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read TOTP credential for key rotation: %w", err)
		}
		credentials = append(credentials, credential)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("read TOTP credentials for key rotation: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close TOTP credentials for key rotation: %w", err)
	}
	for _, credential := range credentials {
		if _, err := decryptTOTPSecret(credential.secret, newKey); err == nil {
			continue
		}
		plain, err := decryptTOTPSecret(credential.secret, oldKey)
		if err != nil {
			return fmt.Errorf("decrypt TOTP credential %d for key rotation: %w", credential.id, err)
		}
		rotated, err := encryptTOTPSecret(plain, newKey)
		if err != nil {
			return fmt.Errorf("encrypt TOTP credential %d for key rotation: %w", credential.id, err)
		}
		result, err := db.ExecR(`UPDATE totp_secrets SET secret = ? WHERE id = ? AND secret = ?`, rotated, credential.id, credential.secret)
		if err != nil {
			return fmt.Errorf("update TOTP credential %d for key rotation: %w", credential.id, err)
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			if err != nil {
				return fmt.Errorf("verify TOTP credential %d key rotation: %w", credential.id, err)
			}
			return fmt.Errorf("TOTP credential %d changed during key rotation", credential.id)
		}
	}
	return nil
}
