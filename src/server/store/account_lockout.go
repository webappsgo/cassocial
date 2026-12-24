package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

type AccountLockoutPolicy struct {
	SoftAttempts      int
	SoftWindow        time.Duration
	SoftDuration      time.Duration
	HardAttempts      int
	HardWindow        time.Duration
	HardDuration      time.Duration
	PermanentAttempts int
	PermanentWindow   time.Duration
}

type AccountLockoutState struct {
	FailedAttempts int
	LockedUntil    *time.Time
	Permanent      bool
}

type LockedAccount struct {
	Kind        string     `json:"kind"`
	ID          string     `json:"id"`
	LockedUntil *time.Time `json:"locked_until"`
}

func (db *DB) RecordAccountLoginFailure(ctx context.Context, kind, id string, at time.Time, policy AccountLockoutPolicy) (AccountLockoutState, error) {
	table, accountID, err := accountLockoutTarget(db, kind, id)
	if err != nil {
		return AccountLockoutState{}, err
	}
	if at.IsZero() || policy.SoftAttempts < 1 || policy.HardAttempts <= policy.SoftAttempts || policy.PermanentAttempts <= policy.HardAttempts || policy.SoftWindow <= 0 || policy.SoftDuration <= 0 || policy.HardWindow <= 0 || policy.HardDuration <= 0 || policy.PermanentWindow <= 0 {
		return AccountLockoutState{}, errors.New("invalid account lockout policy or time")
	}
	ownerID, err := db.polymorphicAccountIDArg(kind, id)
	if err != nil {
		return AccountLockoutState{}, err
	}
	state := AccountLockoutState{}
	err = db.writeUsers(ctx, func(tx *sql.Tx) error {
		attempts := db.tableName("account_login_failures")
		if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`INSERT INTO %s (account_kind, account_id, attempted_at) VALUES (?, ?, ?)`, attempts)), kind, ownerID, at.UTC().Unix()); err != nil {
			return err
		}
		if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE account_kind = ? AND account_id = ? AND attempted_at <= ?`, attempts)), kind, ownerID, at.UTC().Add(-policy.PermanentWindow).Unix()); err != nil {
			return err
		}
		countSince := func(window time.Duration) (int, error) {
			var count int
			err := tx.QueryRow(db.Rebind(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE account_kind = ? AND account_id = ? AND attempted_at > ?`, attempts)), kind, ownerID, at.UTC().Add(-window).Unix()).Scan(&count)
			return count, err
		}
		count24h, err := countSince(policy.PermanentWindow)
		if err != nil {
			return err
		}
		count1h, err := countSince(policy.HardWindow)
		if err != nil {
			return err
		}
		count15m, err := countSince(policy.SoftWindow)
		if err != nil {
			return err
		}
		state.FailedAttempts = count24h
		var lockedUntil any
		switch {
		case count24h >= policy.PermanentAttempts:
			state.Permanent = true
		case count1h >= policy.HardAttempts:
			until := at.UTC().Add(policy.HardDuration)
			state.LockedUntil = &until
			lockedUntil = until.Unix()
		case count15m >= policy.SoftAttempts:
			until := at.UTC().Add(policy.SoftDuration)
			state.LockedUntil = &until
			lockedUntil = until.Unix()
		}
		query := fmt.Sprintf(`UPDATE %s SET failed_attempts = ?, locked_until = ? WHERE id = ?`, db.tableName(table))
		result, err := tx.Exec(db.Rebind(query), state.FailedAttempts, lockedUntil, accountID)
		if err != nil {
			return err
		}
		if changed, err := result.RowsAffected(); err != nil || changed != 1 {
			if err != nil {
				return err
			}
			return sql.ErrNoRows
		}
		if kind == "user" {
			_, err = tx.Exec(db.Rebind(`INSERT INTO user_activity (user_id, event_type, occurred_at, result, request_count) VALUES (?, 'login', ?, 'failed', 1)`), accountID, db.BindTime(at.UTC()))
		}
		return err
	})
	return state, err
}

func (db *DB) AccountLoginLockout(kind, id string, permanentAttempts int) (AccountLockoutState, error) {
	table, accountID, err := accountLockoutTarget(db, kind, id)
	if err != nil {
		return AccountLockoutState{}, err
	}
	var attempts int
	var locked sql.NullInt64
	query := fmt.Sprintf(`SELECT failed_attempts, locked_until FROM %s WHERE id = ?`, db.tableName(table))
	if err := db.QueryRowR(query, accountID).Scan(&attempts, &locked); err != nil {
		return AccountLockoutState{}, err
	}
	state := AccountLockoutState{FailedAttempts: attempts, Permanent: attempts >= permanentAttempts && !locked.Valid}
	if locked.Valid {
		until := time.Unix(locked.Int64, 0).UTC()
		state.LockedUntil = &until
	}
	return state, nil
}

func (db *DB) ResetAccountLoginLockout(ctx context.Context, kind, id string) error {
	table, accountID, err := accountLockoutTarget(db, kind, id)
	if err != nil {
		return err
	}
	ownerID, err := db.polymorphicAccountIDArg(kind, id)
	if err != nil {
		return err
	}
	return db.writeUsers(ctx, func(tx *sql.Tx) error {
		result, err := tx.Exec(db.Rebind(fmt.Sprintf(`UPDATE %s SET failed_attempts = 0, locked_until = NULL WHERE id = ?`, db.tableName(table))), accountID)
		if err != nil {
			return err
		}
		if affected, err := result.RowsAffected(); err != nil || affected != 1 {
			if err != nil {
				return err
			}
			return sql.ErrNoRows
		}
		_, err = tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE account_kind = ? AND account_id = ?`, db.tableName("account_login_failures"))), kind, ownerID)
		return err
	})
}

func (db *DB) ListLockedAccounts(permanentAttempts int) ([]LockedAccount, error) {
	if permanentAttempts < 1 {
		return nil, errors.New("permanent lock threshold must be positive")
	}
	accounts := make([]LockedAccount, 0)
	for _, entry := range []struct{ kind, table string }{{"user", "users"}, {"admin", "server_admins"}} {
		query := fmt.Sprintf(`SELECT id, locked_until FROM %s WHERE (locked_until IS NOT NULL AND locked_until > ?) OR (failed_attempts >= ? AND locked_until IS NULL)`, db.tableName(entry.table))
		rows, err := db.QueryR(query, time.Now().UTC().Unix(), permanentAttempts)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var accountID string
			var rawUntil sql.NullInt64
			if err := rows.Scan(&accountID, &rawUntil); err != nil {
				_ = rows.Close()
				return nil, err
			}
			account := LockedAccount{Kind: entry.kind, ID: accountID}
			if rawUntil.Valid {
				until := time.Unix(rawUntil.Int64, 0).UTC()
				account.LockedUntil = &until
			}
			accounts = append(accounts, account)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
	}
	return accounts, nil
}

func accountLockoutTarget(db *DB, kind, id string) (string, any, error) {
	if kind != "user" && kind != "admin" {
		return "", nil, errors.New("account kind must be user or admin")
	}
	if strings.TrimSpace(id) == "" {
		return "", nil, errors.New("account ID is required")
	}
	accountID, err := db.AccountIDArg(kind, id)
	if err != nil {
		return "", nil, err
	}
	table := "users"
	if kind == "admin" {
		table = "server_admins"
	}
	return table, accountID, nil
}
