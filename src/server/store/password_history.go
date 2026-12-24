package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

var ErrPasswordHistoryConflict = errors.New("password changed concurrently")

// ListPasswordHistory returns recent hashes for one account, newest first.
func (db *DB) ListPasswordHistory(accountKind, accountID string) ([]string, error) {
	if _, _, err := passwordAccountTable(db, accountKind); err != nil {
		return nil, err
	}
	if accountID == "" {
		return nil, errors.New("account ID is required")
	}
	ownerID, err := db.polymorphicAccountIDArg(accountKind, accountID)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryR(`SELECT hash FROM password_history WHERE account_kind = ? AND account_id = ? ORDER BY created_at DESC, id DESC`, accountKind, ownerID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	hashes := []string{}
	for rows.Next() {
		var hash string
		if err := rows.Scan(&hash); err != nil {
			return nil, err
		}
		hashes = append(hashes, hash)
	}
	return hashes, rows.Err()
}

// UpdateAccountPasswordWithHistory updates an account hash and its retained
// history in one transaction, rejecting a concurrent password change.
func (db *DB) UpdateAccountPasswordWithHistory(accountKind, accountID, expectedHash, newHash string, historyCount int, changedAt time.Time) error {
	accountTable, passwordColumn, err := passwordAccountTable(db, accountKind)
	if err != nil {
		return err
	}
	if accountID == "" || newHash == "" || historyCount < 0 {
		return errors.New("account ID, password hash, and a non-negative history count are required")
	}
	storedID, err := db.AccountIDArg(accountKind, accountID)
	if err != nil {
		return err
	}
	ownerID, err := db.polymorphicAccountIDArg(accountKind, accountID)
	if err != nil {
		return err
	}
	accountTable = db.tableName(accountTable)
	historyTable := db.tableName("password_history")
	return db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		var current sql.NullString
		query := fmt.Sprintf(`SELECT %s FROM %s WHERE id = ?`, passwordColumn, accountTable)
		if err := tx.QueryRow(db.Rebind(query), storedID).Scan(&current); err != nil {
			return err
		}
		if current.String != expectedHash {
			return ErrPasswordHistoryConflict
		}
		query = fmt.Sprintf(`UPDATE %s SET %s = ?, password_changed_at = ?, updated_at = ?, failed_attempts = 0, locked_until = NULL WHERE id = ? AND %s = ?`, accountTable, passwordColumn, passwordColumn)
		result, err := tx.Exec(db.Rebind(query), newHash, db.BindTime(changedAt), db.BindTime(changedAt), storedID, expectedHash)
		if err != nil {
			return err
		}
		if affected, err := result.RowsAffected(); err != nil || affected != 1 {
			if err != nil {
				return err
			}
			return ErrPasswordHistoryConflict
		}
		if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE account_kind = ? AND account_id = ?`, db.tableName("account_login_failures"))), accountKind, ownerID); err != nil {
			return err
		}
		return db.storePasswordHistoryTx(tx, historyTable, accountKind, ownerID, current, historyCount, changedAt)
	})
}

// UpdateAdminPasswordWithHistoryAndSessions commits password and browser
// session changes together when both tables share a remote database.
func (db *DB) UpdateAdminPasswordWithHistoryAndSessions(adminID, expectedHash, newHash string, historyCount int, changedAt time.Time, keepSessionID string) error {
	if db.Driver == "sqlite" {
		return errors.New("admin password and sessions use separate SQLite databases")
	}
	if adminID == "" || newHash == "" || historyCount < 0 {
		return errors.New("admin ID, password hash, and a non-negative history count are required")
	}
	accountID, err := db.AccountIDArg("admin", adminID)
	if err != nil {
		return err
	}
	ownerID, err := db.polymorphicAccountIDArg("admin", adminID)
	if err != nil {
		return err
	}
	admins := db.tableName("server_admins")
	history := db.tableName("password_history")
	sessions := db.tableName("admin_sessions")
	return db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		var current sql.NullString
		if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT password_hash FROM %s WHERE id = ?`, admins)), accountID).Scan(&current); err != nil {
			return err
		}
		if current.String != expectedHash {
			return ErrPasswordHistoryConflict
		}
		result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET password_hash = ?, password_changed_at = ?, updated_at = ?, failed_attempts = 0, locked_until = NULL WHERE id = ? AND password_hash = ?`, admins)), newHash, db.BindTime(changedAt), db.BindTime(changedAt), accountID, expectedHash)
		if err != nil {
			return err
		}
		if affected, err := result.RowsAffected(); err != nil || affected != 1 {
			if err != nil {
				return err
			}
			return ErrPasswordHistoryConflict
		}
		if err := db.storePasswordHistoryTx(tx, history, "admin", ownerID, current, historyCount, changedAt); err != nil {
			return err
		}
		if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE account_kind = 'admin' AND account_id = ?`, db.tableName("account_login_failures"))), ownerID); err != nil {
			return err
		}
		if keepSessionID != "" {
			result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET created_at = ? WHERE id = ? AND admin_id = ?`, sessions)), changedAt.UTC().Unix(), keepSessionID, accountID)
			if err != nil {
				return err
			}
			if affected, err := result.RowsAffected(); err != nil || affected != 1 {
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
		_, err = tx.Exec(db.Rebind(query), args...)
		return err
	})
}

// UpdateUserPasswordFromReset consumes a live reset token and updates its
// password and retained history as one transaction.
func (db *DB) UpdateUserPasswordFromReset(userID, token, expectedHash, newHash string, historyCount int, changedAt time.Time) error {
	if userID == "" || token == "" || newHash == "" || historyCount < 0 {
		return errors.New("user ID, reset token, password hash, and a non-negative history count are required")
	}
	accountID, err := db.AccountIDArg("user", userID)
	if err != nil {
		return err
	}
	ownerID, err := db.polymorphicAccountIDArg("user", userID)
	if err != nil {
		return err
	}
	users := db.tableName("users")
	history := db.tableName("password_history")
	resets := db.tableName("password_resets")
	return db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		query := fmt.Sprintf(`UPDATE %s SET used_at = ? WHERE token_hash = ? AND user_type = 'user' AND user_id = ? AND used_at IS NULL AND expires_at > ?`, resets)
		result, err := tx.Exec(db.Rebind(query), db.BindTime(changedAt), passwordResetTokenHash(token), ownerID, db.BindTime(changedAt))
		if err != nil {
			return err
		}
		if affected, err := result.RowsAffected(); err != nil || affected != 1 {
			if err != nil {
				return err
			}
			return ErrPasswordHistoryConflict
		}
		query = fmt.Sprintf(`UPDATE %s SET password_hash = ?, password_reset_token = NULL, password_reset_expires = NULL, password_changed_at = ?, updated_at = ?, failed_attempts = 0, locked_until = NULL WHERE id = ? AND password_hash = ?`, users)
		result, err = tx.Exec(db.Rebind(query), newHash, db.BindTime(changedAt), db.BindTime(changedAt), accountID, expectedHash)
		if err != nil {
			return err
		}
		if affected, err := result.RowsAffected(); err != nil || affected != 1 {
			if err != nil {
				return err
			}
			return ErrPasswordHistoryConflict
		}
		if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE user_id = ?`, db.tableName("user_sessions"))), accountID); err != nil {
			return fmt.Errorf("invalidate user sessions after password reset: %w", err)
		}
		if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE account_kind = 'user' AND account_id = ?`, db.tableName("account_login_failures"))), ownerID); err != nil {
			return fmt.Errorf("clear account lockout history after password reset: %w", err)
		}
		return db.storePasswordHistoryTx(tx, history, "user", ownerID, sql.NullString{String: expectedHash, Valid: expectedHash != ""}, historyCount, changedAt)
	})
}

func (db *DB) storePasswordHistoryTx(tx *sql.Tx, historyTable, accountKind string, accountID any, current sql.NullString, historyCount int, changedAt time.Time) error {
	if historyCount == 0 {
		_, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE account_kind = ? AND account_id = ?`, historyTable)), accountKind, accountID)
		return err
	}
	if current.Valid && current.String != "" {
		if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`INSERT INTO %s (account_kind, account_id, hash, created_at) VALUES (?, ?, ?, ?)`, historyTable)), accountKind, accountID, current.String, db.BindTime(changedAt)); err != nil {
			return err
		}
	}
	rows, err := tx.Query(db.Rebind(fmt.Sprintf(`SELECT id FROM %s WHERE account_kind = ? AND account_id = ? ORDER BY created_at DESC, id DESC`, historyTable)), accountKind, accountID)
	if err != nil {
		return err
	}
	ids := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rowErr := rows.Err()
	if err := rows.Close(); err != nil {
		return err
	}
	if rowErr != nil {
		return rowErr
	}
	if len(ids) > historyCount {
		for _, id := range ids[historyCount:] {
			if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE id = ?`, historyTable)), id); err != nil {
				return err
			}
		}
	}
	return nil
}

func passwordAccountTable(db *DB, accountKind string) (string, string, error) {
	switch accountKind {
	case "admin":
		return "server_admins", "password_hash", nil
	case "user":
		return "users", "password_hash", nil
	default:
		return "", "", fmt.Errorf("unsupported password account kind %q", accountKind)
	}
}
