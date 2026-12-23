package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// IPBlockRecord is the persistence representation of an active or historical IP block.
type IPBlockRecord struct {
	CIDR          string
	IP            string
	Type          string
	Reason        string
	BlockedAt     time.Time
	ExpiresAt     *time.Time
	OffenseCount  int
	AutoBlocked   bool
	BlockedBy     string
	ReleasedAt    *time.Time
	ReleasedBy    string
	ReleaseReason string
}

// SaveIPBlock atomically replaces the active block and appends a history entry.
func (db *DB) SaveIPBlock(ctx context.Context, record IPBlockRecord) error {
	return db.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(db.Rebind(latestActiveIPBlockHistoryUpdate(db)), record.BlockedAt.Unix(), "system", "replaced", record.CIDR); err != nil {
			return err
		}
		if _, err := tx.Exec(db.Rebind(`DELETE FROM ip_blocks WHERE cidr = ?`), record.CIDR); err != nil {
			return err
		}
		_, err := tx.Exec(db.Rebind(`INSERT INTO ip_blocks (cidr, ip, block_type, reason, blocked_at, expires_at, offense_count, auto_blocked, blocked_by)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`),
			record.CIDR, record.IP, record.Type, record.Reason, record.BlockedAt.Unix(), nullableUnix(record.ExpiresAt), record.OffenseCount, record.AutoBlocked, record.BlockedBy)
		if err != nil {
			return err
		}
		_, err = tx.Exec(db.Rebind(`INSERT INTO ip_block_history (id, cidr, ip, block_type, reason, blocked_at, expires_at, offense_count, auto_blocked, blocked_by)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`), NewUUID(), record.CIDR, record.IP, record.Type, record.Reason,
			record.BlockedAt.Unix(), nullableUnix(record.ExpiresAt), record.OffenseCount, record.AutoBlocked, record.BlockedBy)
		return err
	})
}

// ListIPBlockHistory returns recent block events with their release details.
func (db *DB) ListIPBlockHistory(limit int) ([]IPBlockRecord, error) {
	if limit < 1 || limit > 1000 {
		limit = 100
	}
	query := `SELECT cidr, ip, block_type, reason, blocked_at, expires_at, offense_count, auto_blocked, blocked_by, released_at, released_by, release_reason FROM ip_block_history ORDER BY blocked_at DESC LIMIT ?`
	if db.Driver == "sqlserver" {
		query = `SELECT cidr, ip, block_type, reason, blocked_at, expires_at, offense_count, auto_blocked, blocked_by, released_at, released_by, release_reason FROM ip_block_history ORDER BY blocked_at DESC OFFSET 0 ROWS FETCH NEXT ? ROWS ONLY`
	}
	rows, err := db.QueryR(query, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var records []IPBlockRecord
	for rows.Next() {
		var r IPBlockRecord
		var blockedAt int64
		var expiresAt, releasedAt sql.NullInt64
		var auto bool
		if err := rows.Scan(&r.CIDR, &r.IP, &r.Type, &r.Reason, &blockedAt, &expiresAt, &r.OffenseCount, &auto, &r.BlockedBy, &releasedAt, &r.ReleasedBy, &r.ReleaseReason); err != nil {
			return nil, err
		}
		r.BlockedAt = time.Unix(blockedAt, 0).UTC()
		r.AutoBlocked = auto
		if expiresAt.Valid {
			t := time.Unix(expiresAt.Int64, 0).UTC()
			r.ExpiresAt = &t
		}
		if releasedAt.Valid {
			t := time.Unix(releasedAt.Int64, 0).UTC()
			r.ReleasedAt = &t
		}
		records = append(records, r)
	}
	return records, rows.Err()
}

// GetIPBlock returns the active block for a canonical CIDR.
func (db *DB) GetIPBlock(cidr string) (*IPBlockRecord, error) {
	return scanIPBlock(db.QueryRowR(`SELECT cidr, ip, block_type, reason, blocked_at, expires_at, offense_count, auto_blocked, blocked_by FROM ip_blocks WHERE cidr = ?`, cidr))
}

// ListIPBlocks returns active blocks in deterministic address order.
func (db *DB) ListIPBlocks() ([]IPBlockRecord, error) {
	rows, err := db.QueryR(`SELECT cidr, ip, block_type, reason, blocked_at, expires_at, offense_count, auto_blocked, blocked_by FROM ip_blocks ORDER BY cidr`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var records []IPBlockRecord
	for rows.Next() {
		item, err := scanIPBlock(rows)
		if err != nil {
			return nil, err
		}
		records = append(records, *item)
	}
	return records, rows.Err()
}

// IPBlockOffenseCount counts prior automatic block events since the supplied time.
func (db *DB) IPBlockOffenseCount(cidr string, since time.Time) (int, error) {
	var count int
	err := db.QueryRowR(`SELECT COUNT(*) FROM ip_block_history WHERE cidr = ? AND auto_blocked = ? AND blocked_at >= ?`, cidr, true, since.Unix()).Scan(&count)
	return count, err
}

// IsIPBlocked reports whether any active prefix contains the given address.
func (db *DB) IsIPBlocked(address string) (bool, error) {
	var count int
	err := db.QueryRowR(`SELECT COUNT(*) FROM ip_blocks WHERE cidr = ?`, address).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

// RemoveIPBlock releases one active block and records the release in its latest history row.
func (db *DB) RemoveIPBlock(ctx context.Context, cidr, releasedBy, reason string, now time.Time) (bool, error) {
	removed := false
	err := db.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.Exec(db.Rebind(`DELETE FROM ip_blocks WHERE cidr = ?`), cidr)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		removed = n > 0
		if !removed {
			return nil
		}
		query := latestActiveIPBlockHistoryUpdate(db)
		_, err = tx.Exec(db.Rebind(query), now.Unix(), releasedBy, reason, cidr)
		return err
	})
	return removed, err
}

func latestActiveIPBlockHistoryUpdate(db *DB) string {
	latest := `SELECT id FROM ip_block_history WHERE cidr = ? AND released_at IS NULL ORDER BY blocked_at DESC LIMIT 1`
	if db.Driver == "sqlserver" {
		latest = `SELECT TOP (1) id FROM ip_block_history WHERE cidr = ? AND released_at IS NULL ORDER BY blocked_at DESC`
	}
	return `UPDATE ip_block_history SET released_at = ?, released_by = ?, release_reason = ? WHERE id = (` + latest + `)`
}

// ExpireIPBlocks removes expired active rows while preserving history.
func (db *DB) ExpireIPBlocks(ctx context.Context, now time.Time) ([]IPBlockRecord, error) {
	var expired []IPBlockRecord
	err := db.Write(ctx, func(tx *sql.Tx) error {
		rows, err := tx.Query(db.Rebind(`SELECT cidr, ip, block_type, reason, blocked_at, expires_at, offense_count, auto_blocked, blocked_by FROM ip_blocks WHERE expires_at IS NOT NULL AND expires_at <= ?`), now.Unix())
		if err != nil {
			return err
		}
		for rows.Next() {
			item, scanErr := scanIPBlock(rows)
			if scanErr != nil {
				return errors.Join(scanErr, rows.Close())
			}
			expired = append(expired, *item)
		}
		if err = rows.Err(); err != nil {
			return errors.Join(err, rows.Close())
		}
		if err = rows.Close(); err != nil {
			return err
		}
		for _, item := range expired {
			if _, err = tx.Exec(db.Rebind(`DELETE FROM ip_blocks WHERE cidr = ?`), item.CIDR); err != nil {
				return err
			}
			if _, err = tx.Exec(db.Rebind(latestActiveIPBlockHistoryUpdate(db)), now.Unix(), "system", "expired", item.CIDR); err != nil {
				return err
			}
		}
		return nil
	})
	return expired, err
}

// PurgeExpiredIPBlockHistory deletes only released history entries older than the retention cutoff.
func (db *DB) PurgeExpiredIPBlockHistory(ctx context.Context, before time.Time) (int64, error) {
	result, err := db.ExecR(`DELETE FROM ip_block_history WHERE released_at IS NOT NULL AND released_at < ?`, before.Unix())
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

type ipBlockScanner interface{ Scan(...any) error }

func scanIPBlock(scanner ipBlockScanner) (*IPBlockRecord, error) {
	var r IPBlockRecord
	var blockedAt int64
	var expiresAt sql.NullInt64
	var auto bool
	err := scanner.Scan(&r.CIDR, &r.IP, &r.Type, &r.Reason, &blockedAt, &expiresAt, &r.OffenseCount, &auto, &r.BlockedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("scan IP block: %w", err)
	}
	r.BlockedAt = time.Unix(blockedAt, 0).UTC()
	r.AutoBlocked = auto
	if expiresAt.Valid {
		t := time.Unix(expiresAt.Int64, 0).UTC()
		r.ExpiresAt = &t
	}
	return &r, nil
}

func nullableUnix(value *time.Time) any {
	if value == nil {
		return nil
	}
	return value.Unix()
}
