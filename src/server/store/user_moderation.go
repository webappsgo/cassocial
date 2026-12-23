package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

var ErrModeratedUserNotFound = errors.New("moderated user not found")
var ErrUserOwnsOrganizations = errors.New("user still owns organizations")

type UserActivity struct {
	EventType  string
	OccurredAt time.Time
	Result     string
}

type UserAPIUsageDay struct {
	Date         time.Time
	RequestCount int64
}

func (db *DB) SetModeratedUserState(userID, status string, enabled bool, deletedAt, purgeAfter *time.Time, now time.Time) (int64, error) {
	if userID == "" || now.IsZero() || (status != "active" && status != "pending" && status != "suspended") {
		return 0, errors.New("invalid moderated user state")
	}
	accountID, err := db.AccountIDArg("user", userID)
	if err != nil {
		return 0, err
	}
	tx, err := db.BeginUsers()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var existing sql.NullTime
	if err := tx.QueryRow(db.Rebind(`SELECT moderation_deleted_at FROM users WHERE id = ?`), accountID).Scan(&existing); err != nil {
		return 0, err
	}
	if existing.Valid && deletedAt == nil {
		return 0, ErrModeratedUserNotFound
	}
	if deletedAt != nil && purgeAfter == nil {
		return 0, errors.New("soft-deleted users require a purge time")
	}
	var deletedValue, purgeValue any
	if deletedAt != nil {
		deletedValue = db.BindTime(deletedAt.UTC())
	}
	if purgeAfter != nil {
		purgeValue = db.BindTime(purgeAfter.UTC())
	}
	if _, err := tx.Exec(db.Rebind(`UPDATE users SET status = ?, enabled = ?, moderation_deleted_at = ?, moderation_purge_after = ?, updated_at = ? WHERE id = ?`), status, enabled, deletedValue, purgeValue, db.BindTime(now.UTC()), accountID); err != nil {
		return 0, err
	}
	var revoked int64
	if !enabled {
		if err := tx.QueryRow(db.Rebind(`SELECT COUNT(*) FROM user_sessions WHERE user_id = ? AND expires_at > ?`), accountID, now.UTC().Unix()).Scan(&revoked); err != nil {
			return 0, err
		}
		if _, err := tx.Exec(db.Rebind(`DELETE FROM user_sessions WHERE user_id = ?`), accountID); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return revoked, nil
}

func (db *DB) RevokeModeratedUserSessions(userID string, now time.Time) (int64, error) {
	if strings.TrimSpace(userID) == "" || now.IsZero() {
		return 0, errors.New("invalid moderated session revocation")
	}
	accountID, err := db.AccountIDArg("user", userID)
	if err != nil {
		return 0, err
	}
	tx, err := db.BeginUsers()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var exists int
	if err := tx.QueryRow(db.Rebind(`SELECT COUNT(*) FROM users WHERE id = ?`), accountID).Scan(&exists); err != nil {
		return 0, err
	}
	if exists == 0 {
		return 0, ErrModeratedUserNotFound
	}
	var revoked int64
	if err := tx.QueryRow(db.Rebind(`SELECT COUNT(*) FROM user_sessions WHERE user_id = ? AND expires_at > ?`), accountID, now.UTC().Unix()).Scan(&revoked); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(db.Rebind(`DELETE FROM user_sessions WHERE user_id = ?`), accountID); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return revoked, nil
}

func (db *DB) DeleteModeratedUser(userID string, deletedAt, purgeAfter time.Time) ([]string, int64, error) {
	if strings.TrimSpace(userID) == "" || deletedAt.IsZero() || purgeAfter.Before(deletedAt.Add(30*24*time.Hour)) {
		return nil, 0, errors.New("invalid moderated user deletion")
	}
	accountID, err := db.AccountIDArg("user", userID)
	if err != nil {
		return nil, 0, err
	}
	exists, err := db.tableColumnExists("organizations", "owner_user_id")
	if err != nil {
		return nil, 0, err
	}
	var owned []string
	if exists {
		rows, err := db.QueryR(fmt.Sprintf(`SELECT slug FROM %s WHERE owner_user_id = ? ORDER BY slug`, db.tableName("organizations")), accountID)
		if err != nil {
			return nil, 0, err
		}
		for rows.Next() {
			var slug string
			if err := rows.Scan(&slug); err != nil {
				_ = rows.Close()
				return nil, 0, err
			}
			owned = append(owned, slug)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, 0, err
		}
		if err := rows.Close(); err != nil {
			return nil, 0, err
		}
	}
	if len(owned) > 0 {
		return owned, 0, ErrUserOwnsOrganizations
	}
	tx, err := db.BeginUsers()
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var alreadyDeleted sql.NullTime
	if err := tx.QueryRow(db.Rebind(`SELECT moderation_deleted_at FROM users WHERE id = ?`), accountID).Scan(&alreadyDeleted); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, 0, ErrModeratedUserNotFound
		}
		return nil, 0, err
	}
	if alreadyDeleted.Valid {
		return nil, 0, ErrModeratedUserNotFound
	}
	var revoked int64
	if err := tx.QueryRow(db.Rebind(`SELECT COUNT(*) FROM user_sessions WHERE user_id = ? AND expires_at > ?`), accountID, deletedAt.UTC().Unix()).Scan(&revoked); err != nil {
		return nil, 0, err
	}
	if _, err := tx.Exec(db.Rebind(`UPDATE users SET status = 'suspended', enabled = FALSE, moderation_deleted_at = ?, moderation_purge_after = ?, updated_at = ? WHERE id = ?`), db.BindTime(deletedAt.UTC()), db.BindTime(purgeAfter.UTC()), db.BindTime(deletedAt.UTC()), accountID); err != nil {
		return nil, 0, err
	}
	if _, err := tx.Exec(db.Rebind(`DELETE FROM user_sessions WHERE user_id = ?`), accountID); err != nil {
		return nil, 0, err
	}
	if err := tx.Commit(); err != nil {
		return nil, 0, err
	}
	return nil, revoked, nil
}

func (db *DB) RecordUserActivity(userID, eventType, result string, occurredAt time.Time) error {
	if userID == "" || (eventType != "login" && eventType != "api_request") || (result != "success" && result != "failed") {
		return errors.New("invalid user activity")
	}
	accountID, err := db.AccountIDArg("user", userID)
	if err != nil {
		return err
	}
	if occurredAt.IsZero() {
		occurredAt = time.Now().UTC()
	}
	_, err = db.ExecR(`INSERT INTO user_activity (user_id, event_type, occurred_at, result, request_count) VALUES (?, ?, ?, ?, 1)`, accountID, eventType, db.BindTime(occurredAt.UTC()), result)
	return err
}

func (db *DB) DeleteExpiredUserActivity(now time.Time) error {
	if now.IsZero() {
		return errors.New("activity cleanup time is required")
	}
	loginCutoff := now.UTC().Add(-90 * 24 * time.Hour)
	apiCutoff := now.UTC().AddDate(-1, -1, 0)
	_, err := db.ExecR(`DELETE FROM user_activity WHERE (event_type = 'login' AND occurred_at < ?) OR (event_type = 'api_request' AND occurred_at < ?)`, db.BindTime(loginCutoff), db.BindTime(apiCutoff))
	return err
}

func (db *DB) ListUserLoginActivity(userID string, limit int) ([]UserActivity, error) {
	if userID == "" || limit < 1 || limit > 20 {
		return nil, errors.New("invalid user activity query")
	}
	accountID, err := db.AccountIDArg("user", userID)
	if err != nil {
		return nil, err
	}
	query := `SELECT event_type, occurred_at, result FROM user_activity WHERE user_id = ? AND event_type = 'login' AND occurred_at >= ? ORDER BY occurred_at DESC LIMIT ?`
	if db.Driver == "sqlserver" {
		query = `SELECT event_type, occurred_at, result FROM user_activity WHERE user_id = ? AND event_type = 'login' AND occurred_at >= ? ORDER BY occurred_at DESC OFFSET 0 ROWS FETCH NEXT ? ROWS ONLY`
	}
	rows, err := db.QueryR(query, accountID, db.BindTime(time.Now().UTC().Add(-90*24*time.Hour)), limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := make([]UserActivity, 0, limit)
	for rows.Next() {
		var item UserActivity
		if err := rows.Scan(&item.EventType, &item.OccurredAt, &item.Result); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (db *DB) ListUserAPIUsage(userID string, days int) ([]UserAPIUsageDay, error) {
	if userID == "" || days < 1 || days > 30 {
		return nil, errors.New("invalid user activity query")
	}
	accountID, err := db.AccountIDArg("user", userID)
	if err != nil {
		return nil, err
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -days)
	dateExpression := "DATE(occurred_at)"
	if db.Driver == "sqlserver" {
		dateExpression = "CONVERT(varchar(10), CAST(occurred_at AS date), 23)"
	}
	query := `SELECT ` + dateExpression + `, SUM(request_count) FROM user_activity WHERE user_id = ? AND event_type = 'api_request' AND occurred_at >= ? GROUP BY ` + dateExpression + ` ORDER BY ` + dateExpression + ` DESC`
	rows, err := db.QueryR(query, accountID, db.BindTime(cutoff))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := make([]UserAPIUsageDay, 0, days)
	for rows.Next() {
		var raw string
		var item UserAPIUsageDay
		if err := rows.Scan(&raw, &item.RequestCount); err != nil {
			return nil, err
		}
		item.Date, err = time.Parse("2006-01-02", raw)
		if err != nil {
			return nil, fmt.Errorf("parse user activity date: %w", err)
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (db *DB) UserOwnedOrganizationSlugs(userID string) ([]string, error) {
	if userID == "" {
		return nil, errors.New("user ID is required")
	}
	accountID, err := db.AccountIDArg("user", userID)
	if err != nil {
		return nil, err
	}
	exists, err := db.tableColumnExists("organizations", "owner_user_id")
	if err != nil || !exists {
		return nil, err
	}
	rows, err := db.QueryR(fmt.Sprintf(`SELECT slug FROM %s WHERE owner_user_id = ? ORDER BY slug`, db.tableName("organizations")), accountID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	slugs := make([]string, 0)
	for rows.Next() {
		var slug string
		if err := rows.Scan(&slug); err != nil {
			return nil, err
		}
		slugs = append(slugs, slug)
	}
	return slugs, rows.Err()
}

func (db *DB) ModeratedUserPurgeAfter(userID string) (sql.NullTime, error) {
	accountID, err := db.AccountIDArg("user", userID)
	if err != nil {
		return sql.NullTime{}, err
	}
	var purgeAfter sql.NullTime
	err = db.QueryRowR(`SELECT moderation_purge_after FROM users WHERE id = ? AND moderation_deleted_at IS NOT NULL`, accountID).Scan(&purgeAfter)
	if errors.Is(err, sql.ErrNoRows) {
		return sql.NullTime{}, ErrModeratedUserNotFound
	}
	return purgeAfter, err
}

func (db *DB) PurgeModeratedUsers(now time.Time, limit int) ([]string, error) {
	if now.IsZero() || limit < 1 || limit > 1000 {
		return nil, errors.New("invalid moderation purge request")
	}
	query := `SELECT id FROM users WHERE moderation_deleted_at IS NOT NULL AND moderation_purge_after IS NOT NULL AND moderation_purge_after <= ? ORDER BY moderation_purge_after, id LIMIT ?`
	if db.Driver == "sqlserver" {
		query = `SELECT id FROM users WHERE moderation_deleted_at IS NOT NULL AND moderation_purge_after IS NOT NULL AND moderation_purge_after <= ? ORDER BY moderation_purge_after, id OFFSET 0 ROWS FETCH NEXT ? ROWS ONLY`
	}
	rows, err := db.QueryR(query, db.BindTime(now.UTC()), limit)
	if err != nil {
		return nil, err
	}
	var due []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		due = append(due, id)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	purged := make([]string, 0, len(due))
	for _, userID := range due {
		accountID, idErr := db.AccountIDArg("user", userID)
		if idErr != nil {
			return purged, idErr
		}
		tx, err := db.BeginUsers()
		if err != nil {
			return purged, err
		}
		ownsOrganization := false
		exists, err := tableColumnExistsTx(tx, db, "organizations", "owner_user_id")
		if err == nil && exists {
			var count int
			err = tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE owner_user_id = ?`, db.tableName("organizations"))), accountID).Scan(&count)
			ownsOrganization = count > 0
		}
		if err != nil {
			_ = tx.Rollback()
			return purged, err
		}
		if ownsOrganization {
			_ = tx.Rollback()
			continue
		}
		if err := db.DeleteUserOwnedRecordsTx(tx, userID, "moderation-purge"); err != nil {
			_ = tx.Rollback()
			return purged, err
		}
		if err := tx.Commit(); err != nil {
			return purged, err
		}
		purged = append(purged, userID)
	}
	return purged, nil
}
