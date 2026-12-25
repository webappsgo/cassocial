package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// RecoverPrimaryAdminCredentials atomically replaces the primary admin password
// and profile token in the users database.
func (db *DB) RecoverPrimaryAdminCredentials(adminID, passwordHash, tokenHash, tokenPrefix, tokenLast4 string, now time.Time) error {
	if strings.TrimSpace(adminID) == "" || passwordHash == "" || tokenHash == "" || tokenPrefix == "" || tokenLast4 == "" {
		return errors.New("primary admin recovery credentials are incomplete")
	}
	ownerID, err := db.polymorphicAccountIDArg("admin", adminID)
	if err != nil {
		return err
	}
	adminTable := db.tableName("server_admins")
	tokenTable := db.tableName("tokens")
	return db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		result, err := tx.Exec(db.Rebind("UPDATE "+adminTable+" SET password_hash = ?, updated_at = ?, password_changed_at = ? WHERE id = ? AND is_primary = ?"), passwordHash, db.BindTime(now.UTC()), db.BindTime(now.UTC()), ownerID, true)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return sql.ErrNoRows
		}
		if _, err := tx.Exec(db.Rebind("DELETE FROM "+tokenTable+" WHERE owner_type = 'admin' AND owner_id = ? AND name = 'profile'"), ownerID); err != nil {
			return err
		}
		_, err = tx.Exec(db.Rebind("INSERT INTO "+tokenTable+" (owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope, expires_at, created_at) VALUES ('admin', ?, 'profile', ?, ?, ?, 'global', NULL, ?)"), ownerID, tokenHash, tokenPrefix, tokenLast4, db.BindTime(now.UTC()))
		return err
	})
}
