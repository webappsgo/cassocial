package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrPartialSessionInvalid indicates a partial login token is missing, consumed, or expired.
var ErrPartialSessionInvalid = errors.New("partial session is invalid or expired")

// ErrPartialSessionRecoveryInvalid indicates a recovery key did not match its partial login owner.
var ErrPartialSessionRecoveryInvalid = errors.New("partial session recovery key is invalid")

type PartialSession struct {
	UserType string
	UserID   string
	Expires  time.Time
}

func partialSessionHash(token string) string {
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}

// CreatePartialSession stores only the SHA-256 hash of a one-use login token.
func (db *DB) CreatePartialSession(token, userType, userID string, expires time.Time) error {
	if token == "" || (userType != "admin" && userType != "user") || userID == "" || !expires.After(time.Now()) {
		return errors.New("invalid partial session")
	}
	ownerIDArg, err := db.polymorphicAccountIDArg(userType, userID)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Unix()
	table := db.tableName("partial_sessions")
	if _, err := db.ExecR(fmt.Sprintf(`DELETE FROM %s WHERE expires_at <= ? OR consumed_at IS NOT NULL`, table), now); err != nil {
		return fmt.Errorf("clean expired partial sessions: %w", err)
	}
	if _, err := db.ExecR(fmt.Sprintf(`INSERT INTO %s (token_hash, user_type, user_id, expires_at) VALUES (?, ?, ?, ?)`, table), partialSessionHash(token), userType, ownerIDArg, expires.UTC().Unix()); err != nil {
		return fmt.Errorf("create partial session: %w", err)
	}
	return nil
}

// GetPartialSession returns an unconsumed, unexpired partial login session.
func (db *DB) GetPartialSession(token string, now time.Time) (*PartialSession, error) {
	if token == "" {
		return nil, ErrPartialSessionInvalid
	}
	table := db.tableName("partial_sessions")
	var session PartialSession
	var expires int64
	err := db.QueryRowR(fmt.Sprintf(`SELECT user_type, user_id, expires_at FROM %s WHERE token_hash = ? AND consumed_at IS NULL AND expires_at > ?`, table), partialSessionHash(token), now.UTC().Unix()).Scan(&session.UserType, &session.UserID, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrPartialSessionInvalid
	}
	if err != nil {
		return nil, err
	}
	session.Expires = time.Unix(expires, 0).UTC()
	return &session, nil
}

// ConsumePartialSession atomically marks a valid partial login session used.
func (db *DB) ConsumePartialSession(token string, now time.Time) (*PartialSession, error) {
	if token == "" {
		return nil, ErrPartialSessionInvalid
	}
	tx, err := db.BeginUsers()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	table := db.tableName("partial_sessions")
	result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET consumed_at = ? WHERE token_hash = ? AND consumed_at IS NULL AND expires_at > ?`, table)), now.UTC().Unix(), partialSessionHash(token), now.UTC().Unix())
	if err != nil {
		return nil, err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return nil, err
	}
	if rows != 1 {
		return nil, ErrPartialSessionInvalid
	}
	var session PartialSession
	var expires int64
	if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT user_type, user_id, expires_at FROM %s WHERE token_hash = ?`, table)), partialSessionHash(token)).Scan(&session.UserType, &session.UserID, &expires); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	session.Expires = time.Unix(expires, 0).UTC()
	return &session, nil
}

// ConsumePartialSessionRecovery atomically consumes a login handoff and one recovery key.
func (db *DB) ConsumePartialSessionRecovery(token, userType, userID, recoveryKey string, now time.Time) (int, error) {
	normalized := strings.ToLower(strings.TrimSpace(recoveryKey))
	if !validMFAOwner(userType, userID) || !validRecoveryKey(normalized) {
		return 0, ErrPartialSessionRecoveryInvalid
	}
	ownerIDArg, err := db.polymorphicAccountIDArg(userType, userID)
	if err != nil {
		return 0, err
	}
	tx, err := db.BeginUsers()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	partialTable := db.tableName("partial_sessions")
	result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET consumed_at = ? WHERE token_hash = ? AND user_type = ? AND user_id = ? AND consumed_at IS NULL AND expires_at > ?`, partialTable)), now.UTC().Unix(), partialSessionHash(token), userType, ownerIDArg, now.UTC().Unix())
	if err != nil {
		return 0, err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return 0, err
	}
	if changed != 1 {
		return 0, ErrPartialSessionInvalid
	}
	recoveryTable := db.tableName("recovery_keys")
	result, err = tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET used_at = ? WHERE user_type = ? AND user_id = ? AND state = 'active' AND key_hash = ? AND used_at IS NULL`, recoveryTable)), now.UTC().Unix(), userType, ownerIDArg, hashMFAValue(normalized))
	if err != nil {
		return 0, err
	}
	changed, err = result.RowsAffected()
	if err != nil {
		return 0, err
	}
	if changed != 1 {
		return 0, ErrPartialSessionRecoveryInvalid
	}
	var remaining int
	if err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE user_type = ? AND user_id = ? AND state = 'active' AND used_at IS NULL`, recoveryTable)), userType, ownerIDArg).Scan(&remaining); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return remaining, nil
}

// DeletePartialSession removes a partial login session by its token hash.
func (db *DB) DeletePartialSession(token string) error {
	if token == "" {
		return nil
	}
	_, err := db.ExecR(fmt.Sprintf(`DELETE FROM %s WHERE token_hash = ?`, db.tableName("partial_sessions")), partialSessionHash(token))
	return err
}
