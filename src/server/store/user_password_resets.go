package store

import (
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

var ErrPasswordResetTokenNotFound = errors.New("password reset token is invalid, expired, or used")

func passwordResetTokenHash(token string) string {
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}

func (db *DB) CreatePasswordResetRecord(token, userID string, createdAt, expiresAt time.Time) error {
	if token == "" || userID == "" || createdAt.IsZero() || !expiresAt.After(createdAt) {
		return errors.New("invalid password reset record")
	}
	accountID, err := db.polymorphicAccountIDArg("user", userID)
	if err != nil {
		return err
	}
	table := db.tableName("password_resets")
	tx, err := db.BeginUsers()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE user_type = 'user' AND user_id = ? AND used_at IS NULL`, table)), accountID); err != nil {
		return err
	}
	if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`INSERT INTO %s (token_hash, user_type, user_id, created_at, expires_at) VALUES (?, 'user', ?, ?, ?)`, table)), passwordResetTokenHash(token), accountID, db.BindTime(createdAt.UTC()), db.BindTime(expiresAt.UTC())); err != nil {
		return err
	}
	return tx.Commit()
}

func (db *DB) GetPasswordResetRecord(token string, now time.Time) (*PasswordResetToken, error) {
	if token == "" || now.IsZero() {
		return nil, ErrPasswordResetTokenNotFound
	}
	table := db.tableName("password_resets")
	item := &PasswordResetToken{Token: token}
	candidateHash := passwordResetTokenHash(token)
	var storedHash string
	err := db.QueryRowR(fmt.Sprintf(`SELECT token_hash, user_id, expires_at, created_at FROM %s WHERE token_hash = ? AND user_type = 'user' AND used_at IS NULL AND expires_at > ?`, table), candidateHash, db.BindTime(now.UTC())).Scan(&storedHash, &item.UserID, &item.ExpiresAt, &item.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrPasswordResetTokenNotFound
	}
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(storedHash), []byte(candidateHash)) != 1 {
		return nil, ErrPasswordResetTokenNotFound
	}
	return item, nil
}

func (db *DB) DeletePasswordResetRecords(userID string, now time.Time) error {
	if strings.TrimSpace(userID) == "" || now.IsZero() {
		return errors.New("user ID and invalidation time are required")
	}
	accountID, err := db.polymorphicAccountIDArg("user", userID)
	if err != nil {
		return err
	}
	table := db.tableName("password_resets")
	_, err = db.ExecR(fmt.Sprintf(`UPDATE %s SET used_at = ? WHERE user_type = 'user' AND user_id = ? AND used_at IS NULL`, table), db.BindTime(now.UTC()), accountID)
	return err
}

func (db *DB) MigrateLegacyPasswordResetRecords(now time.Time) error {
	if now.IsZero() {
		return errors.New("migration time is required")
	}
	users := db.tableName("users")
	resets := db.tableName("password_resets")
	legacyTable := db.tableName("password_reset_tokens")
	hasLegacyToken, err := db.tableColumnExists("users", "password_reset_token")
	if err != nil {
		return fmt.Errorf("inspect legacy users.password_reset_token: %w", err)
	}
	hasLegacyExpiry, err := db.tableColumnExists("users", "password_reset_expires")
	if err != nil {
		return fmt.Errorf("inspect legacy users.password_reset_expires: %w", err)
	}
	if hasLegacyToken != hasLegacyExpiry {
		return errors.New("legacy user password reset columns are incomplete")
	}
	hasLegacyTable, err := db.tableColumnExists("password_reset_tokens", "token")
	if err != nil {
		return err
	}
	tx, err := db.BeginUsers()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	type legacyReset struct {
		id, token        string
		created, expires time.Time
	}
	var items []legacyReset
	if hasLegacyToken {
		rows, err := tx.Query(db.Rebind(fmt.Sprintf(`SELECT id, password_reset_token, password_reset_expires FROM %s WHERE password_reset_token IS NOT NULL AND password_reset_expires IS NOT NULL`, users)))
		if err != nil {
			return err
		}
		for rows.Next() {
			var item legacyReset
			if err := rows.Scan(&item.id, &item.token, &item.expires); err != nil {
				_ = rows.Close()
				return err
			}
			item.created = now.UTC()
			items = append(items, item)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
	}
	if hasLegacyTable {
		rows, err := tx.Query(db.Rebind(fmt.Sprintf(`SELECT token, user_id, created_at, expires_at FROM %s`, legacyTable)))
		if err != nil {
			return err
		}
		for rows.Next() {
			var item legacyReset
			if err := rows.Scan(&item.token, &item.id, &item.created, &item.expires); err != nil {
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
	}
	for _, item := range items {
		if item.expires.After(now) {
			tokenHash := item.token
			if decoded, err := hex.DecodeString(item.token); err != nil || len(decoded) != sha256.Size {
				tokenHash = passwordResetTokenHash(item.token)
			}
			var exists int
			if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE token_hash = ?`, resets)), tokenHash).Scan(&exists); err != nil {
				return err
			}
			if exists == 0 {
				if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`INSERT INTO %s (token_hash, user_type, user_id, created_at, expires_at) VALUES (?, 'user', ?, ?, ?)`, resets)), tokenHash, item.id, db.BindTime(item.created.UTC()), db.BindTime(item.expires.UTC())); err != nil {
					return err
				}
			}
		}
		if hasLegacyToken {
			if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET password_reset_token = NULL, password_reset_expires = NULL WHERE id = ?`, users)), item.id); err != nil {
				return err
			}
		}
	}
	if hasLegacyTable {
		if _, err := tx.Exec(fmt.Sprintf(`DELETE FROM %s`, legacyTable)); err != nil {
			return err
		}
	}
	return tx.Commit()
}
