package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

func externalIdentityTable(accountType string) (string, error) {
	switch accountType {
	case "user":
		return "users", nil
	case "admin":
		return "admins", nil
	default:
		return "", fmt.Errorf("unsupported external account type %q", accountType)
	}
}

func (db *DB) externalGroupsColumn() string {
	if db.Driver == "mysql" {
		return "`groups`"
	}
	return `"groups"`
}

// LookupExternalOIDCIdentity resolves identities by immutable provider source
// and subject, never by username or email.
func (db *DB) LookupExternalOIDCIdentity(source, externalID string) (id, username, email, role, accountType string, groups []string, err error) {
	for _, candidate := range []string{"user", "admin"} {
		table, tableErr := externalIdentityTable(candidate)
		if tableErr != nil {
			err = tableErr
			return
		}
		var encoded string
		query := fmt.Sprintf("SELECT id, username, email, role, %s FROM %s WHERE source = ? AND external_id = ?", db.externalGroupsColumn(), table)
		err = db.QueryRowR(query, source, externalID).Scan(&id, &username, &email, &role, &encoded)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return
		}
		accountType = candidate
		if encoded != "" {
			if decodeErr := json.Unmarshal([]byte(encoded), &groups); decodeErr != nil {
				err = fmt.Errorf("decode external identity groups: %w", decodeErr)
				return
			}
		}
		return
	}
	err = nil
	return
}

// CreateExternalOIDCIdentity persists a first-login account after username
// confirmation. The password value is intentionally an unusable random marker.
func (db *DB) CreateExternalOIDCIdentity(source, externalID, username, email, role, accountType string, groups []string) (string, error) {
	if _, err := externalIdentityTable(accountType); err != nil {
		return "", err
	}
	if strings.TrimSpace(source) == "" || strings.TrimSpace(externalID) == "" || strings.TrimSpace(username) == "" {
		return "", errors.New("external identity source, subject, and username are required")
	}
	encoded, err := json.Marshal(groups)
	if err != nil {
		return "", fmt.Errorf("encode external identity groups: %w", err)
	}
	keyType, err := db.AccountKeyType(accountType)
	if err != nil {
		return "", err
	}
	id := ""
	if keyType == AccountKeyText {
		id = generateUUID()
	}
	err = db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		var roleID int64
		if accountType != "admin" {
			if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT id FROM %s WHERE name = ?`, db.tableName("server_roles"))), role).Scan(&roleID); err != nil {
				return fmt.Errorf("resolve regular-user role %q: %w", role, err)
			}
		}
		createdAt := time.Now().UTC().Unix()
		var query string
		var args []any
		if accountType == "admin" {
			if keyType == AccountKeyInteger {
				query = fmt.Sprintf(`INSERT INTO admins (username, email, password_hash, role, is_primary, source, external_id, %s, last_sync, created_at, updated_at) VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`, db.externalGroupsColumn())
				args = []any{username, email, "external-only:" + generateUUID(), role, source, externalID, string(encoded), createdAt}
			} else {
				query = fmt.Sprintf(`INSERT INTO admins (id, username, email, password_hash, role, is_primary, source, external_id, %s, last_sync, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`, db.externalGroupsColumn())
				args = []any{id, username, email, "external-only:" + generateUUID(), role, source, externalID, string(encoded), createdAt}
			}
		} else if keyType == AccountKeyInteger {
			query = fmt.Sprintf(`INSERT INTO %s (username, email, password_hash, role, role_id, status, email_verified, source, external_id, %s, last_sync, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'active', 1, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`, db.tableName("users"), db.externalGroupsColumn())
			args = []any{username, email, "external-only:" + generateUUID(), role, roleID, source, externalID, string(encoded), createdAt}
		} else {
			query = fmt.Sprintf(`INSERT INTO %s (id, username, email, password_hash, role, role_id, status, email_verified, source, external_id, %s, last_sync, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 'active', 1, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`, db.tableName("users"), db.externalGroupsColumn())
			args = []any{id, username, email, "external-only:" + generateUUID(), role, roleID, source, externalID, string(encoded), createdAt}
		}
		if keyType == AccountKeyInteger && (db.Driver == "pgx" || db.Driver == "postgres") {
			return tx.QueryRow(db.Rebind(query+" RETURNING id"), args...).Scan(&id)
		}
		if keyType == AccountKeyInteger && db.Driver == "sqlserver" {
			return tx.QueryRow(db.Rebind(sqlServerInsertOutputID(query)), args...).Scan(&id)
		}
		result, insertErr := tx.Exec(db.Rebind(query), args...)
		if insertErr != nil {
			return insertErr
		}
		if keyType == AccountKeyInteger {
			insertedID, idErr := result.LastInsertId()
			if idErr != nil {
				return idErr
			}
			id = strconv.FormatInt(insertedID, 10)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// SyncExternalOIDCIdentity refreshes mutable provider claims for a known
// identity while leaving its stable source+external_id key unchanged.
func (db *DB) SyncExternalOIDCIdentity(id, accountType, email, role string, groups []string) error {
	table, err := externalIdentityTable(accountType)
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(groups)
	if err != nil {
		return fmt.Errorf("encode external identity groups: %w", err)
	}
	query := fmt.Sprintf("UPDATE %s SET email = ?, role = ?, %s = ?, last_sync = ? WHERE id = ? AND source <> 'local'", table, db.externalGroupsColumn())
	result, err := db.ExecR(query, email, role, string(encoded), time.Now().UTC().Unix(), id)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return errors.New("external identity account not found")
	}
	return nil
}

// ExternalOIDCUsernameExists checks the account type's local username space.
func (db *DB) ExternalOIDCUsernameExists(username, accountType string) (bool, error) {
	table, err := externalIdentityTable(accountType)
	if err != nil {
		return false, err
	}
	var count int
	if err := db.QueryRowR(fmt.Sprintf("SELECT COUNT(*) FROM %s WHERE LOWER(username) = LOWER(?)", table), username).Scan(&count); err != nil {
		return false, err
	}
	return count > 0, nil
}

// RecordExternalOIDCSession binds a local browser session to the immutable
// provider identity and retains the ID token needed for RP-initiated logout.
func (db *DB) RecordExternalOIDCSession(source, externalID, sid, sessionID, accountType, idToken string) error {
	if source == "" || externalID == "" || sessionID == "" {
		return errors.New("OIDC source, subject, and session ID are required")
	}
	if _, err := externalIdentityTable(accountType); err != nil {
		return err
	}
	return db.writeUsers(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(db.Rebind(`INSERT INTO external_oidc_sessions (source, external_id, sid, session_id, account_type, id_token, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`), source, externalID, sid, sessionID, accountType, idToken, time.Now().UTC().Unix())
		return err
	})
}

// LookupExternalOIDCSession returns the provider logout binding for a session.
func (db *DB) LookupExternalOIDCSession(sessionID string) (source, externalID, accountType, idToken string, err error) {
	err = db.QueryRowR(`SELECT source, external_id, account_type, id_token FROM external_oidc_sessions WHERE session_id = ?`, sessionID).Scan(&source, &externalID, &accountType, &idToken)
	return
}

// LookupExternalOIDCSessionDetails returns the provider session index as well
// as the stable external identity for OIDC and SAML logout handling.
func (db *DB) LookupExternalOIDCSessionDetails(sessionID string) (source, externalID, sid, accountType, idToken string, err error) {
	err = db.QueryRowR(`SELECT source, external_id, sid, account_type, id_token FROM external_oidc_sessions WHERE session_id = ?`, sessionID).Scan(&source, &externalID, &sid, &accountType, &idToken)
	return
}

// DeleteExternalOIDCSession removes one session's provider binding.
func (db *DB) DeleteExternalOIDCSession(sessionID string) error {
	var accountType string
	err := db.QueryRowR(`SELECT account_type FROM external_oidc_sessions WHERE session_id = ?`, sessionID).Scan(&accountType)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return db.deleteExternalOIDCSessions([]externalOIDCSession{{id: sessionID, accountType: accountType}})
}

// RevokeExternalOIDCSessions deletes only sessions for the named provider and
// subject or provider session ID. A request without either selector is denied.
func (db *DB) RevokeExternalOIDCSessions(source, subject, sid string) error {
	if source == "" || (subject == "" && sid == "") {
		return errors.New("OIDC source and subject or provider session ID are required")
	}
	query := `SELECT session_id, account_type FROM external_oidc_sessions WHERE source = ? AND (1 = 0`
	args := []any{source}
	if subject != "" {
		query += ` OR external_id = ?`
		args = append(args, subject)
	}
	if sid != "" {
		query += ` OR sid = ?`
		args = append(args, sid)
	}
	query += `)`
	rows, err := db.QueryR(query, args...)
	if err != nil {
		return err
	}
	var sessions []externalOIDCSession
	for rows.Next() {
		var session externalOIDCSession
		if err = rows.Scan(&session.id, &session.accountType); err != nil {
			_ = rows.Close()
			return err
		}
		sessions = append(sessions, session)
	}
	if err = rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	return db.deleteExternalOIDCSessions(sessions)
}

// RevokeAllExternalSessions deletes every active provider session for a removed provider.
func (db *DB) RevokeAllExternalSessions(source string) error {
	if strings.TrimSpace(source) == "" {
		return errors.New("external session source is required")
	}
	var sessions []externalOIDCSession
	rows, err := db.QueryR(`SELECT session_id, account_type FROM external_oidc_sessions WHERE source = ?`, source)
	if err != nil {
		return err
	}
	for rows.Next() {
		var session externalOIDCSession
		if err := rows.Scan(&session.id, &session.accountType); err != nil {
			_ = rows.Close()
			return err
		}
		sessions = append(sessions, session)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	return db.deleteExternalOIDCSessions(sessions)
}

type externalOIDCSession struct{ id, accountType string }

func (db *DB) deleteExternalOIDCSessions(sessions []externalOIDCSession) error {
	for start := 0; start < len(sessions); start += 500 {
		end := start + 500
		if end > len(sessions) {
			end = len(sessions)
		}
		batch := sessions[start:end]
		adminIDs := make([]any, 0, len(batch))
		userIDs := make([]any, 0, len(batch))
		for _, s := range batch {
			switch s.accountType {
			case "admin":
				adminIDs = append(adminIDs, s.id)
			case "user":
				userIDs = append(userIDs, s.id)
			}
		}
		if len(adminIDs) > 0 {
			if err := db.Write(context.Background(), func(tx *sql.Tx) error {
				q := `DELETE FROM admin_sessions WHERE id IN (` + placeholders(len(adminIDs)) + `)`
				_, err := tx.Exec(db.Rebind(q), adminIDs...)
				return err
			}); err != nil {
				return err
			}
		}
		if err := db.writeUsers(context.Background(), func(tx *sql.Tx) error {
			if len(userIDs) > 0 {
				q := `DELETE FROM user_sessions WHERE id IN (` + placeholders(len(userIDs)) + `)`
				if _, err := tx.Exec(db.Rebind(q), userIDs...); err != nil {
					return err
				}
			}
			ids := make([]any, 0, len(batch))
			for _, s := range batch {
				ids = append(ids, s.id)
			}
			q := `DELETE FROM external_oidc_sessions WHERE session_id IN (` + placeholders(len(ids)) + `)`
			_, err := tx.Exec(db.Rebind(q), ids...)
			return err
		}); err != nil {
			return err
		}
		time.Sleep(10 * time.Millisecond)
	}
	return nil
}

func placeholders(count int) string {
	if count <= 0 {
		return ""
	}
	return strings.TrimRight(strings.Repeat("?,", count), ",")
}

// AcceptOIDCBackchannelLogoutJTI atomically rejects a previously used token ID.
func (db *DB) AcceptOIDCBackchannelLogoutJTI(source, jti string, expiresAt time.Time) (bool, error) {
	if source == "" || jti == "" {
		return false, errors.New("OIDC source and token ID are required")
	}
	accepted := false
	err := db.Write(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.Exec(db.Rebind(`DELETE FROM oidc_logout_jtis WHERE expires_at <= ?`), time.Now().UTC().Unix()); err != nil {
			return err
		}
		query := `INSERT OR IGNORE INTO oidc_logout_jtis (source, jti, expires_at) VALUES (?, ?, ?)`
		switch db.Driver {
		case "mysql":
			query = `INSERT IGNORE INTO oidc_logout_jtis (source, jti, expires_at) VALUES (?, ?, ?)`
		case "pgx":
			query = `INSERT INTO oidc_logout_jtis (source, jti, expires_at) VALUES (?, ?, ?) ON CONFLICT(source,jti) DO NOTHING`
		case "sqlserver":
			query = sqlServerLogoutJTIMERGE(db.tableName("oidc_logout_jtis"))
			var action string
			queryErr := tx.QueryRow(db.Rebind(query), source, jti, expiresAt.UTC().Unix()).Scan(&action)
			if errors.Is(queryErr, sql.ErrNoRows) {
				return nil
			}
			if queryErr != nil {
				return queryErr
			}
			accepted = action == "INSERT"
			return nil
		}
		result, err := tx.Exec(db.Rebind(query), source, jti, expiresAt.UTC().Unix())
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		accepted = count == 1
		return err
	})
	return accepted, err
}

func sqlServerLogoutJTIMERGE(table string) string {
	return fmt.Sprintf(`MERGE %s WITH (HOLDLOCK) AS target USING (SELECT ? AS source_value, ? AS jti_value, ? AS expires_value) AS incoming ON target.source = incoming.source_value AND target.jti = incoming.jti_value WHEN NOT MATCHED THEN INSERT (source, jti, expires_at) VALUES (incoming.source_value, incoming.jti_value, incoming.expires_value) OUTPUT $action`, table)
}
