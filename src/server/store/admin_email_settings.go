package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// ErrInvalidAdminEmailVerification hides whether an admin verification token is unknown, expired, or used.
var ErrInvalidAdminEmailVerification = errors.New("invalid or expired admin email verification")

// AdminEmailSettings contains private admin addresses and verification state.
type AdminEmailSettings struct {
	AccountEmail              string
	AccountEmailVerified      bool
	NotificationEmail         sql.NullString
	NotificationEmailVerified bool
	PendingAccountEmail       string
	PendingNotificationEmail  string
}

func checkAdminAccountEmailTx(tx *sql.Tx, db *DB, admins, email, excludeAdminID string) error {
	accountID, err := db.AccountIDArg("admin", excludeAdminID)
	if err != nil {
		return err
	}
	var count int
	err = tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE LOWER(email) = LOWER(?) AND id <> ?`, admins)), email, accountID).Scan(&count)
	if err != nil {
		return err
	}
	if count > 0 {
		return ErrUserEmailAlreadyInUse
	}
	return nil
}

// UpdateAdminProfileIdentity updates an admin account and its browser sessions.
func (db *DB) UpdateAdminProfileIdentity(adminID, oldUsername, newUsername, accountEmail string, accountEmailVerified bool, notificationEmail sql.NullString, notificationEmailVerified bool) (bool, error) {
	if adminID == "" || oldUsername == "" || newUsername == "" || accountEmail == "" {
		return false, errors.New("admin ID, username, and account email are required")
	}
	accountID, err := db.AccountIDArg("admin", adminID)
	if err != nil {
		return false, err
	}
	ownerID, err := db.polymorphicAccountIDArg("admin", adminID)
	if err != nil {
		return false, err
	}
	admins := db.tableName("admins")
	sessions := db.tableName("admin_sessions")
	verifications := db.tableName("email_verifications")
	renamedSessions := false
	if oldUsername != newUsername {
		if err := db.Write(context.Background(), func(tx *sql.Tx) error {
			_, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET username = ? WHERE admin_id = ?`, sessions)), newUsername, accountID)
			return err
		}); err != nil {
			return false, err
		}
		renamedSessions = true
	}
	rollbackSessions := func() error {
		if !renamedSessions {
			return nil
		}
		return db.Write(context.Background(), func(tx *sql.Tx) error {
			_, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET username = ? WHERE admin_id = ?`, sessions)), oldUsername, accountID)
			return err
		})
	}
	updated := false
	err = db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		var previousEmail string
		var previousEmailVerified bool
		var previousNotificationEmail sql.NullString
		var previousNotificationEmailVerified bool
		if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT email, email_verified, notification_email, notification_email_verified FROM %s WHERE id = ? AND username = ?`, admins)), accountID, oldUsername).Scan(&previousEmail, &previousEmailVerified, &previousNotificationEmail, &previousNotificationEmailVerified); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return err
		}
		if previousEmail != accountEmail {
			if err := checkAdminAccountEmailTx(tx, db, admins, accountEmail, adminID); err != nil {
				return err
			}
		}
		if oldUsername != newUsername || previousEmail != accountEmail || previousEmailVerified != accountEmailVerified || previousNotificationEmail != notificationEmail || previousNotificationEmailVerified != notificationEmailVerified {
			_, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET username = ?, email = ?, email_verified = ?, notification_email = ?, notification_email_verified = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND username = ?`, admins)), newUsername, accountEmail, accountEmailVerified, notificationEmail, notificationEmailVerified, accountID, oldUsername)
			if err != nil {
				if isEmailUniqueViolation(err) {
					return ErrUserEmailAlreadyInUse
				}
				return err
			}
		}
		updated = true
		if previousEmail != accountEmail {
			if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE user_type = 'admin' AND user_id = ? AND purpose = 'account' AND verified_at IS NULL`, verifications)), ownerID); err != nil {
				return err
			}
		}
		if previousNotificationEmail != notificationEmail {
			_, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE user_type = 'admin' AND user_id = ? AND purpose = 'notification' AND verified_at IS NULL`, verifications)), ownerID)
			return err
		}
		return nil
	})
	if err != nil || !updated {
		if rollbackErr := rollbackSessions(); rollbackErr != nil {
			if err != nil {
				return false, errors.Join(err, rollbackErr)
			}
			return false, rollbackErr
		}
		return false, err
	}
	return true, nil
}

// GetAdminEmailSettings returns current and pending admin email addresses and verification state.
func (db *DB) GetAdminEmailSettings(adminID string) (*AdminEmailSettings, error) {
	if adminID == "" {
		return nil, errors.New("admin ID is required")
	}
	accountID, err := db.AccountIDArg("admin", adminID)
	if err != nil {
		return nil, err
	}
	ownerID, err := db.polymorphicAccountIDArg("admin", adminID)
	if err != nil {
		return nil, err
	}
	admins := db.tableName("admins")
	var settings AdminEmailSettings
	if err := db.QueryRowR(fmt.Sprintf(`SELECT email, email_verified, notification_email, notification_email_verified FROM %s WHERE id = ?`, admins), accountID).Scan(
		&settings.AccountEmail,
		&settings.AccountEmailVerified,
		&settings.NotificationEmail,
		&settings.NotificationEmailVerified,
	); err != nil {
		return nil, err
	}
	verifications := db.tableName("email_verifications")
	for _, pending := range []struct {
		purpose string
		dest    *string
	}{
		{"account", &settings.PendingAccountEmail},
		{"notification", &settings.PendingNotificationEmail},
	} {
		query := fmt.Sprintf(`SELECT email FROM %s WHERE user_type = 'admin' AND user_id = ? AND purpose = ? AND expires_at > ? AND verified_at IS NULL ORDER BY created_at DESC LIMIT 1`, verifications)
		if db.Driver == "sqlserver" {
			query = fmt.Sprintf(`SELECT email FROM %s WHERE user_type = 'admin' AND user_id = ? AND purpose = ? AND expires_at > ? AND verified_at IS NULL ORDER BY created_at DESC OFFSET 0 ROWS FETCH NEXT 1 ROWS ONLY`, verifications)
		}
		err := db.QueryRowR(query, ownerID, pending.purpose, db.BindTime(time.Now().UTC())).Scan(pending.dest)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("load pending admin %s email: %w", pending.purpose, err)
		}
	}
	return &settings, nil
}

// SaveAdminEmailVerification replaces the pending admin verification for one email purpose.
func (db *DB) SaveAdminEmailVerification(adminID, email, purpose, tokenHash string, expiresAt time.Time) error {
	decodedHash, hashErr := hex.DecodeString(tokenHash)
	if adminID == "" || email == "" || hashErr != nil || len(decodedHash) != 32 || (purpose != "account" && purpose != "notification") || !expiresAt.After(time.Now()) {
		return errors.New("invalid admin email verification request")
	}
	accountID, err := db.AccountIDArg("admin", adminID)
	if err != nil {
		return err
	}
	ownerID, err := db.polymorphicAccountIDArg("admin", adminID)
	if err != nil {
		return err
	}
	verifications := db.tableName("email_verifications")
	admins := db.tableName("admins")
	return db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		var exists int
		if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE id = ?`, admins)), accountID).Scan(&exists); err != nil {
			return err
		}
		if exists != 1 {
			return sql.ErrNoRows
		}
		if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE user_type = 'admin' AND user_id = ? AND purpose = ? AND verified_at IS NULL`, verifications)), ownerID, purpose); err != nil {
			return err
		}
		_, err := tx.Exec(db.Rebind(fmt.Sprintf(`INSERT INTO %s (id, token_hash, user_type, user_id, email, purpose, created_at, expires_at) VALUES (?, ?, 'admin', ?, ?, ?, ?, ?)`, verifications)), NewUUID(), tokenHash, ownerID, email, purpose, db.BindTime(time.Now().UTC()), db.BindTime(expiresAt))
		return err
	})
}

// AdminEmailVerificationValid checks a hashed, unexpired admin email token without consuming it.
func (db *DB) AdminEmailVerificationValid(tokenHash string, now time.Time) (bool, error) {
	if tokenHash == "" {
		return false, nil
	}
	var count int
	verifications := db.tableName("email_verifications")
	err := db.QueryRowR(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE token_hash = ? AND user_type = 'admin' AND purpose IN ('account', 'notification') AND expires_at > ? AND verified_at IS NULL`, verifications), tokenHash, db.BindTime(now)).Scan(&count)
	return count == 1, err
}

// ApplyAdminEmailVerification atomically applies and consumes a pending admin email change.
func (db *DB) ApplyAdminEmailVerification(tokenHash string, now time.Time) error {
	if tokenHash == "" {
		return ErrInvalidAdminEmailVerification
	}
	admins := db.tableName("admins")
	verifications := db.tableName("email_verifications")
	return db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		var adminID, email, purpose string
		if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT user_id, email, purpose FROM %s WHERE token_hash = ? AND user_type = 'admin' AND expires_at > ? AND verified_at IS NULL`, verifications)), tokenHash, db.BindTime(now)).Scan(&adminID, &email, &purpose); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrInvalidAdminEmailVerification
			}
			return err
		}
		accountID, err := db.AccountIDArg("admin", adminID)
		if err != nil {
			return err
		}
		column := ""
		switch purpose {
		case "account":
			column = "email"
		case "notification":
			column = "notification_email"
		default:
			return ErrInvalidAdminEmailVerification
		}
		if purpose == "account" {
			if err := checkAdminAccountEmailTx(tx, db, admins, email, adminID); err != nil {
				return err
			}
		}
		result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET %s = ?, %s_verified = ?, updated_at = ? WHERE id = ?`, admins, column, column)), email, true, db.BindTime(now), accountID)
		if err != nil {
			if isEmailUniqueViolation(err) {
				return ErrUserEmailAlreadyInUse
			}
			return err
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if rows != 1 {
			return sql.ErrNoRows
		}
		deleted, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE token_hash = ? AND user_type = 'admin'`, verifications)), tokenHash)
		if err != nil {
			return err
		}
		rows, err = deleted.RowsAffected()
		if err != nil {
			return err
		}
		if rows != 1 {
			return ErrInvalidAdminEmailVerification
		}
		return nil
	})
}

// UpdateAdminEmailImmediately persists an already verified admin email address.
func (db *DB) UpdateAdminEmailImmediately(adminID, email, purpose string, now time.Time) error {
	if adminID == "" || email == "" {
		return errors.New("admin ID and email are required")
	}
	accountID, err := db.AccountIDArg("admin", adminID)
	if err != nil {
		return err
	}
	ownerID, err := db.polymorphicAccountIDArg("admin", adminID)
	if err != nil {
		return err
	}
	column := ""
	switch purpose {
	case "account":
		column = "email"
	case "notification":
		column = "notification_email"
	default:
		return errors.New("invalid admin email purpose")
	}
	admins := db.tableName("admins")
	verifications := db.tableName("email_verifications")
	return db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		if purpose == "account" {
			if err := checkAdminAccountEmailTx(tx, db, admins, email, adminID); err != nil {
				return err
			}
		}
		result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET %s = ?, %s_verified = ?, updated_at = ? WHERE id = ?`, admins, column, column)), email, true, db.BindTime(now), accountID)
		if err != nil {
			if isEmailUniqueViolation(err) {
				return ErrUserEmailAlreadyInUse
			}
			return err
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if rows != 1 {
			return sql.ErrNoRows
		}
		_, err = tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE user_type = 'admin' AND user_id = ? AND purpose = ? AND verified_at IS NULL`, verifications)), ownerID, purpose)
		return err
	})
}

// RemoveAdminNotificationEmail restores account email fallback and clears pending changes.
func (db *DB) RemoveAdminNotificationEmail(adminID string, now time.Time) error {
	if adminID == "" {
		return errors.New("admin ID is required")
	}
	accountID, err := db.AccountIDArg("admin", adminID)
	if err != nil {
		return err
	}
	ownerID, err := db.polymorphicAccountIDArg("admin", adminID)
	if err != nil {
		return err
	}
	admins := db.tableName("admins")
	verifications := db.tableName("email_verifications")
	return db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET notification_email = NULL, notification_email_verified = ?, updated_at = ? WHERE id = ?`, admins)), false, db.BindTime(now), accountID)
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
		_, err = tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE user_type = 'admin' AND user_id = ? AND purpose = 'notification' AND verified_at IS NULL`, verifications)), ownerID)
		return err
	})
}

// DeleteAdminEmailVerification removes a pending token after its message cannot be delivered.
func (db *DB) DeleteAdminEmailVerification(tokenHash string) error {
	_, err := db.ExecR(`DELETE FROM email_verifications WHERE token_hash = ? AND user_type = 'admin'`, tokenHash)
	return err
}
