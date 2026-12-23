package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrInvalidUserEmailVerification hides whether a verification token is unknown, expired, or used.
var ErrInvalidUserEmailVerification = errors.New("invalid or expired email verification")

// UserEmailSettings contains private email addresses and verification state for one user.
type UserEmailSettings struct {
	AccountEmail              string
	AccountEmailVerified      bool
	PendingAccountEmail       string
	NotificationEmail         sql.NullString
	NotificationEmailVerified bool
	PendingNotificationEmail  string
}

// EnsureUserEmailSchema adds optional notification email fields and verification state.
func (db *DB) EnsureUserEmailSchema() error {
	return ensureSchemaPhases(db.ensureUserEmailSchemaPhase)
}

func (db *DB) ensureUserEmailSchemaPhase(phase schemaPhase) error {
	if phase == schemaPhaseColumns {
		for _, column := range []struct{ name, typeSQL string }{
			{"notification_email", "VARCHAR(320)"},
			{"notification_email_verified", "BOOLEAN NOT NULL DEFAULT FALSE"},
		} {
			exists, err := db.userColumnExists(column.name)
			if err != nil {
				return fmt.Errorf("inspect users.%s: %w", column.name, err)
			}
			if !exists {
				if _, err := db.Exec(fmt.Sprintf("ALTER TABLE users ADD COLUMN %s %s", column.name, column.typeSQL)); err != nil {
					return fmt.Errorf("add users.%s: %w", column.name, err)
				}
			}
		}
		return nil
	}
	if phase == schemaPhaseTables {
		ownerIDType, err := db.polymorphicOwnerIDType()
		if err != nil {
			return fmt.Errorf("resolve email verification owner key type: %w", err)
		}
		table := db.tableName("email_verifications")
		ddl := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
		id CHAR(36) PRIMARY KEY,
		token_hash CHAR(64) NOT NULL UNIQUE,
		user_type VARCHAR(16) NOT NULL,
		user_id %s NOT NULL,
		email VARCHAR(320) NOT NULL,
		purpose VARCHAR(16) NOT NULL,
		created_at TIMESTAMP NOT NULL,
		expires_at TIMESTAMP NOT NULL,
		verified_at TIMESTAMP
	)`, table, ownerIDType)
		if _, err := db.Exec(ddl); err != nil {
			return fmt.Errorf("create user email verification schema: %w", err)
		}
		return nil
	}
	if phase == schemaPhaseIndexes {
		return db.ensureUserEmailIndexes()
	}
	if phase == schemaPhaseData {
		return db.MigrateLegacyEmailVerificationTokens(time.Now().UTC())
	}
	return nil
}

func (db *DB) ensureUserEmailIndexes() error {
	table := db.tableName("email_verifications")
	if db.Driver == "mysql" {
		var count int
		if err := db.QueryRowR(`SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ?`, table, "idx_email_verifications_user_purpose").Scan(&count); err != nil {
			return fmt.Errorf("inspect user email verification index: %w", err)
		}
		if count == 0 {
			if _, err := db.Exec(fmt.Sprintf("CREATE INDEX idx_email_verifications_user_purpose ON %s(user_type, user_id, purpose)", table)); err != nil {
				return fmt.Errorf("create user email verification index: %w", err)
			}
		}
	} else if db.Driver == "sqlserver" {
		var count int
		if err := db.QueryRowR(`SELECT COUNT(*) FROM sys.indexes WHERE object_id = OBJECT_ID(?) AND name = ?`, table, "idx_email_verifications_user_purpose").Scan(&count); err != nil {
			return fmt.Errorf("inspect user email verification index: %w", err)
		}
		if count == 0 {
			if _, err := db.Exec(fmt.Sprintf("CREATE INDEX idx_email_verifications_user_purpose ON %s(user_type, user_id, purpose)", table)); err != nil {
				return fmt.Errorf("create user email verification index: %w", err)
			}
		}
	} else if _, err := db.Exec(fmt.Sprintf("CREATE INDEX IF NOT EXISTS idx_email_verifications_user_purpose ON %s(user_type, user_id, purpose)", table)); err != nil {
		return fmt.Errorf("create user email verification index: %w", err)
	}
	return nil
}

func (db *DB) MigrateLegacyEmailVerificationTokens(now time.Time) error {
	if now.IsZero() {
		return errors.New("email verification migration time is required")
	}
	legacy := db.tableName("email_verification_tokens")
	canonical := db.tableName("email_verifications")
	users := db.tableName("users")
	hasLegacy, err := db.tableColumnExists("email_verification_tokens", "user_id")
	if err != nil || !hasLegacy {
		return err
	}
	tx, err := db.BeginUsers()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.Query(db.Rebind(fmt.Sprintf(`SELECT ev.user_id, ev.token_hash, ev.created_at, ev.expires_at, u.email FROM %s ev JOIN %s u ON u.id = ev.user_id WHERE ev.token_hash IS NOT NULL`, legacy, users)))
	if err != nil {
		return err
	}
	type legacyEmailVerification struct {
		userID, tokenHash, email string
		createdAt, expiresAt     time.Time
	}
	var items []legacyEmailVerification
	for rows.Next() {
		var item legacyEmailVerification
		if err := rows.Scan(&item.userID, &item.tokenHash, &item.createdAt, &item.expiresAt, &item.email); err != nil {
			_ = rows.Close()
			return err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, item := range items {
		if !item.expiresAt.After(now) || item.tokenHash == "" || item.email == "" {
			continue
		}
		var exists int
		if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE token_hash = ?`, canonical)), item.tokenHash).Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`INSERT INTO %s (id, token_hash, user_type, user_id, email, purpose, created_at, expires_at) VALUES (?, ?, 'user', ?, ?, 'account', ?, ?)`, canonical)), NewUUID(), item.tokenHash, item.userID, item.email, db.BindTime(item.createdAt.UTC()), db.BindTime(item.expiresAt.UTC())); err != nil {
				return err
			}
		}
	}
	if _, err := tx.Exec(fmt.Sprintf(`DELETE FROM %s`, legacy)); err != nil {
		return err
	}
	return tx.Commit()
}

// GetUserEmailSettings returns email addresses and live pending verification targets.
func (db *DB) GetUserEmailSettings(userID string) (*UserEmailSettings, error) {
	if userID == "" {
		return nil, errors.New("user ID is required")
	}
	accountID, err := db.AccountIDArg("user", userID)
	if err != nil {
		return nil, err
	}
	var settings UserEmailSettings
	if err := db.QueryRowR(`SELECT email, email_verified, notification_email, notification_email_verified FROM users WHERE id = ?`, accountID).Scan(
		&settings.AccountEmail, &settings.AccountEmailVerified, &settings.NotificationEmail, &settings.NotificationEmailVerified,
	); err != nil {
		return nil, err
	}
	verifications := db.tableName("email_verifications")
	ownerID, err := db.polymorphicAccountIDArg("user", userID)
	if err != nil {
		return nil, err
	}
	for _, pending := range []struct {
		purpose string
		dest    *string
	}{
		{"account", &settings.PendingAccountEmail},
		{"notification", &settings.PendingNotificationEmail},
	} {
		query := fmt.Sprintf(`SELECT email FROM %s WHERE user_type = 'user' AND user_id = ? AND purpose = ? AND expires_at > ? AND verified_at IS NULL ORDER BY created_at DESC LIMIT 1`, verifications)
		if db.Driver == "sqlserver" {
			query = fmt.Sprintf(`SELECT TOP (1) email FROM %s WHERE user_type = 'user' AND user_id = ? AND purpose = ? AND expires_at > ? AND verified_at IS NULL ORDER BY created_at DESC`, verifications)
		}
		err := db.QueryRowR(query, ownerID, pending.purpose, db.BindTime(time.Now().UTC())).Scan(pending.dest)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("load pending %s email: %w", pending.purpose, err)
		}
	}
	return &settings, nil
}

// SaveUserEmailVerification replaces a user's pending verification for one email purpose.
func (db *DB) SaveUserEmailVerification(userID, email, purpose, tokenHash string, expiresAt time.Time) error {
	if userID == "" || email == "" || tokenHash == "" || (purpose != "account" && purpose != "notification") {
		return errors.New("invalid email verification request")
	}
	accountID, err := db.polymorphicAccountIDArg("user", userID)
	if err != nil {
		return err
	}
	table := db.tableName("email_verifications")
	return db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE user_type = 'user' AND user_id = ? AND purpose = ? AND verified_at IS NULL`, table)), accountID, purpose); err != nil {
			return err
		}
		_, err := tx.Exec(db.Rebind(fmt.Sprintf(`INSERT INTO %s (id, token_hash, user_type, user_id, email, purpose, created_at, expires_at) VALUES (?, ?, 'user', ?, ?, ?, ?, ?)`, table)), NewUUID(), tokenHash, accountID, email, purpose, db.BindTime(time.Now().UTC()), db.BindTime(expiresAt))
		return err
	})
}

// UserEmailVerificationValid checks a hashed, unexpired user email token without consuming it.
func (db *DB) UserEmailVerificationValid(tokenHash string, now time.Time) (bool, error) {
	if tokenHash == "" {
		return false, nil
	}
	var storedHash string
	table := db.tableName("email_verifications")
	err := db.QueryRowR(fmt.Sprintf(`SELECT token_hash FROM %s WHERE token_hash = ? AND user_type = 'user' AND purpose IN ('account', 'notification') AND expires_at > ? AND verified_at IS NULL`, table), tokenHash, db.BindTime(now)).Scan(&storedHash)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare([]byte(storedHash), []byte(tokenHash)) == 1, nil
}

// ApplyUserEmailVerification atomically applies and consumes a pending email change.
func (db *DB) ApplyUserEmailVerification(tokenHash string, now time.Time) error {
	if tokenHash == "" {
		return ErrInvalidUserEmailVerification
	}
	table := db.tableName("email_verifications")
	users := db.tableName("users")
	return db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		var storedHash, userID, email, purpose string
		if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT token_hash, user_id, email, purpose FROM %s WHERE token_hash = ? AND user_type = 'user' AND expires_at > ? AND verified_at IS NULL`, table)), tokenHash, db.BindTime(now)).Scan(&storedHash, &userID, &email, &purpose); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrInvalidUserEmailVerification
			}
			return err
		}
		if subtle.ConstantTimeCompare([]byte(storedHash), []byte(tokenHash)) != 1 {
			return ErrInvalidUserEmailVerification
		}
		accountID, err := db.polymorphicAccountIDArg("user", userID)
		if err != nil {
			return err
		}
		var query string
		switch purpose {
		case "account":
			query = fmt.Sprintf(`UPDATE %s SET email = ?, email_verified = ?, updated_at = ? WHERE id = ?`, users)
		case "notification":
			query = fmt.Sprintf(`UPDATE %s SET notification_email = ?, notification_email_verified = ?, updated_at = ? WHERE id = ?`, users)
		default:
			return ErrInvalidUserEmailVerification
		}
		updated, err := tx.Exec(db.Rebind(query), email, true, db.BindTime(now), accountID)
		if err != nil {
			if isEmailUniqueViolation(err) {
				return ErrUserEmailAlreadyInUse
			}
			return err
		}
		rows, err := updated.RowsAffected()
		if err != nil {
			return err
		}
		if rows != 1 {
			return sql.ErrNoRows
		}
		result, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE token_hash = ?`, table)), tokenHash)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return ErrInvalidUserEmailVerification
		}
		return nil
	})
}

// ErrUserEmailAlreadyInUse reports a unique account email conflict.
var ErrUserEmailAlreadyInUse = errors.New("email is already in use")

func isEmailUniqueViolation(err error) bool {
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "unique constraint") || strings.Contains(message, "duplicate entry") || strings.Contains(message, "duplicate key")
}

// UpdateUserEmailImmediately saves an already verified address and removes stale pending tokens.
func (db *DB) UpdateUserEmailImmediately(userID, email, purpose string, now time.Time) error {
	accountID, err := db.AccountIDArg("user", userID)
	if err != nil {
		return err
	}
	ownerID, err := db.polymorphicAccountIDArg("user", userID)
	if err != nil {
		return err
	}
	users := db.tableName("users")
	var query string
	switch purpose {
	case "account":
		query = fmt.Sprintf(`UPDATE %s SET email = ?, email_verified = ?, updated_at = ? WHERE id = ?`, users)
	case "notification":
		query = fmt.Sprintf(`UPDATE %s SET notification_email = ?, notification_email_verified = ?, updated_at = ? WHERE id = ?`, users)
	default:
		return errors.New("invalid email purpose")
	}
	verifications := db.tableName("email_verifications")
	err = db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		result, err := tx.Exec(db.Rebind(query), email, true, db.BindTime(now), accountID)
		if err != nil {
			return err
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if rows != 1 {
			return sql.ErrNoRows
		}
		_, err = tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE user_type = 'user' AND user_id = ? AND purpose = ? AND verified_at IS NULL`, verifications)), ownerID, purpose)
		return err
	})
	if err != nil {
		if isEmailUniqueViolation(err) {
			return ErrUserEmailAlreadyInUse
		}
		return err
	}
	return nil
}

// RemoveUserNotificationEmail restores account email fallback and clears pending notification changes.
func (db *DB) RemoveUserNotificationEmail(userID string, now time.Time) error {
	accountID, err := db.AccountIDArg("user", userID)
	if err != nil {
		return err
	}
	ownerID, err := db.polymorphicAccountIDArg("user", userID)
	if err != nil {
		return err
	}
	verifications := db.tableName("email_verifications")
	users := db.tableName("users")
	return db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET notification_email = NULL, notification_email_verified = ?, updated_at = ? WHERE id = ?`, users)), false, db.BindTime(now), accountID)
		if err != nil {
			return err
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if rows != 1 {
			return sql.ErrNoRows
		}
		_, err = tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE user_type = 'user' AND user_id = ? AND purpose = 'notification' AND verified_at IS NULL`, verifications)), ownerID)
		return err
	})
}

// DeleteUserEmailVerification removes a token after its message could not be delivered.
func (db *DB) DeleteUserEmailVerification(tokenHash string) error {
	_, err := db.ExecR(`DELETE FROM email_verifications WHERE token_hash = ? AND user_type = 'user'`, tokenHash)
	return err
}
