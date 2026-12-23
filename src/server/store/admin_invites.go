package store

import (
	"database/sql"
	"fmt"
)

// CreateInvitedServerAdminTx creates an admin in the transaction consuming
// the invite. The primary administrator cannot be created through an invite.
func (db *DB) CreateInvitedServerAdminTx(tx *sql.Tx, admin *ServerAdmin) error {
	if tx == nil || admin == nil {
		return fmt.Errorf("invite transaction and admin account are required")
	}
	query := `INSERT INTO server_admins (username, email, email_verified, password_hash, role, is_primary, created_at, updated_at, password_changed_at) VALUES (?, ?, ?, ?, 'admin', FALSE, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`
	if db.Driver == "postgres" || db.Driver == "pgx" {
		return tx.QueryRow(db.Rebind(query+` RETURNING id`), admin.Username, admin.Email, admin.EmailVerified, admin.PasswordHash).Scan(&admin.ID)
	}
	if db.Driver == "sqlserver" {
		return tx.QueryRow(db.Rebind(sqlServerInsertOutputID(query)), admin.Username, admin.Email, admin.EmailVerified, admin.PasswordHash).Scan(&admin.ID)
	}
	result, err := tx.Exec(db.Rebind(query), admin.Username, admin.Email, admin.EmailVerified, admin.PasswordHash)
	if err != nil {
		return err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return err
	}
	admin.ID = fmt.Sprint(id)
	return nil
}
