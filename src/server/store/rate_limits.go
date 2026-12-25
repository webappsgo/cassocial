package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// RateLimitCounter is the durable snapshot of one in-memory rate-limit bucket.
type RateLimitCounter struct {
	Key         string
	Count       int
	PrevCount   int
	WindowStart int64
	UpdatedAt   int64
}

// LoadRateLimitCounters reads the newest durable snapshots still inside retention.
func (db *DB) LoadRateLimitCounters(expireBefore int64, limit int) (counters []RateLimitCounter, resultErr error) {
	if limit <= 0 {
		return nil, fmt.Errorf("load rate-limit counters: limit must be positive")
	}
	table := db.tableName("rate_limits")
	keyColumn := rateLimitKeyColumn(db.Driver)
	rows, err := db.QueryR(db.Rebind(rateLimitCounterLoadSQL(table, keyColumn, db.Driver)), rateLimitCounterLoadArgs(db.Driver, expireBefore, limit)...)
	if err != nil {
		return nil, fmt.Errorf("load rate-limit counters: %w", err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close rate-limit counter rows: %w", err))
		}
	}()

	counters = make([]RateLimitCounter, 0)
	for rows.Next() {
		var counter RateLimitCounter
		if err := rows.Scan(&counter.Key, &counter.Count, &counter.PrevCount, &counter.WindowStart, &counter.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan rate-limit counter: %w", err)
		}
		counters = append(counters, counter)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read rate-limit counters: %w", err)
	}
	return counters, nil
}

func rateLimitCounterLoadSQL(table, keyColumn, driver string) string {
	if driver == "sqlserver" {
		return fmt.Sprintf(`SELECT TOP (?) %s, count, prev_count, window_start, updated_at FROM %s WHERE window_start > ? ORDER BY updated_at DESC, %s`, keyColumn, table, keyColumn)
	}
	return fmt.Sprintf(`SELECT %s, count, prev_count, window_start, updated_at FROM %s WHERE window_start > ? ORDER BY updated_at DESC, %s LIMIT ?`, keyColumn, table, keyColumn)
}

func rateLimitCounterLoadArgs(driver string, expireBefore int64, limit int) []any {
	if driver == "sqlserver" {
		return []any{limit, expireBefore}
	}
	return []any{expireBefore, limit}
}

// SaveRateLimitCounters atomically upserts a snapshot and prunes rows past the
// shared retention cutoff. A failed transaction leaves the prior snapshot intact.
func (db *DB) SaveRateLimitCounters(ctx context.Context, counters []RateLimitCounter, expireBefore int64) error {
	for _, counter := range counters {
		if counter.Key == "" || counter.Count < 0 || counter.PrevCount < 0 || counter.WindowStart < 0 || counter.UpdatedAt < 0 {
			return fmt.Errorf("save rate-limit counters: invalid counter")
		}
	}

	table := db.tableName("rate_limits")
	upsert := rateLimitCounterUpsertSQL(table, db.Driver)
	return db.Write(ctx, func(tx *sql.Tx) error {
		for _, counter := range counters {
			if _, err := tx.Exec(db.Rebind(upsert), counter.Key, counter.Count, counter.PrevCount, counter.WindowStart, counter.UpdatedAt); err != nil {
				return fmt.Errorf("upsert rate-limit counter: %w", err)
			}
		}
		if _, err := tx.Exec(db.Rebind(fmt.Sprintf(`DELETE FROM %s WHERE window_start <= ?`, table)), expireBefore); err != nil {
			return fmt.Errorf("prune rate-limit counters: %w", err)
		}
		return nil
	})
}

func rateLimitCounterUpsertSQL(table, driver string) string {
	keyColumn := rateLimitKeyColumn(driver)
	query := fmt.Sprintf(`INSERT INTO %s (%s, count, prev_count, window_start, updated_at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (%s) DO UPDATE SET count=excluded.count, prev_count=excluded.prev_count, window_start=excluded.window_start, updated_at=excluded.updated_at`, table, keyColumn, keyColumn)
	switch driver {
	case "mysql":
		query = fmt.Sprintf("INSERT INTO %s (`key`, count, prev_count, window_start, updated_at) VALUES (?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE count=VALUES(count), prev_count=VALUES(prev_count), window_start=VALUES(window_start), updated_at=VALUES(updated_at)", table)
	case "sqlserver":
		query = fmt.Sprintf(`MERGE %s WITH (HOLDLOCK) AS target
			USING (SELECT ? AS [key], ? AS count, ? AS prev_count, ? AS window_start, ? AS updated_at) AS source
			ON target.[key] = source.[key]
			WHEN MATCHED THEN UPDATE SET count=source.count, prev_count=source.prev_count, window_start=source.window_start, updated_at=source.updated_at
			WHEN NOT MATCHED THEN INSERT ([key], count, prev_count, window_start, updated_at)
			VALUES (source.[key], source.count, source.prev_count, source.window_start, source.updated_at);`, table)
	}
	return query
}

func rateLimitKeyColumn(driver string) string {
	switch driver {
	case "mysql":
		return "`key`"
	case "sqlserver":
		return "[key]"
	default:
		return "key"
	}
}
