package store

import (
	"database/sql"
	"fmt"
	"time"
)

// LearnedOriginSample records one trusted-proxy observation used for inference.
type LearnedOriginSample struct {
	Host       string
	ObservedAt time.Time
}

func (db *DB) RecordLearnedOrigin(host, scheme string, now time.Time) error {
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("record learned origin: invalid proxy scheme")
	}
	var query string
	switch db.Driver {
	case "mysql":
		query = `INSERT INTO learned_origins (host, scheme, first_seen, observed_at, source) VALUES (?, ?, ?, ?, 'trusted_proxy')
		ON DUPLICATE KEY UPDATE observed_at = IF(observed_at <= VALUES(observed_at) - 60 OR scheme <> VALUES(scheme), VALUES(observed_at), observed_at), scheme = VALUES(scheme)`
	case "sqlserver":
		query = `MERGE dbo.srv_learned_origins WITH (HOLDLOCK) AS target
		USING (SELECT ? AS host, ? AS scheme, ? AS first_seen, ? AS observed_at) AS source
		ON target.host = source.host
		WHEN MATCHED THEN UPDATE SET
			observed_at = CASE WHEN target.observed_at <= source.observed_at - 60 OR target.scheme <> source.scheme THEN source.observed_at ELSE target.observed_at END,
			scheme = source.scheme
		WHEN NOT MATCHED THEN INSERT (host, scheme, first_seen, observed_at, source)
			VALUES (source.host, source.scheme, source.first_seen, source.observed_at, 'trusted_proxy');`
	default:
		query = `INSERT INTO learned_origins (host, scheme, first_seen, observed_at, source) VALUES (?, ?, ?, ?, 'trusted_proxy')
		ON CONFLICT (host) DO UPDATE SET observed_at = CASE WHEN learned_origins.observed_at <= excluded.observed_at - 60 OR learned_origins.scheme <> excluded.scheme THEN excluded.observed_at ELSE learned_origins.observed_at END, scheme = excluded.scheme`
	}
	result, err := db.ExecR(query, host, scheme, now.Unix(), now.Unix())
	if err != nil {
		return fmt.Errorf("record learned origin: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed > 0 {
		return db.CleanupLearnedOrigins(now)
	}
	return nil
}

func (db *DB) LatestLearnedOriginScheme() (string, error) {
	var scheme string
	query := `SELECT scheme FROM learned_origins ORDER BY observed_at DESC, host ASC LIMIT 1`
	if db.Driver == "sqlserver" {
		query = `SELECT TOP (1) scheme FROM learned_origins ORDER BY observed_at DESC, host ASC`
	}
	err := db.QueryRowR(query).Scan(&scheme)
	if err != nil {
		return "", err
	}
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("read latest learned origin scheme: invalid stored scheme")
	}
	return scheme, nil
}

func (db *DB) migrateLegacyLearnedOriginScheme() error {
	scheme, err := db.GetSetting("trusted_proxy_scheme")
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read legacy trusted-proxy scheme: %w", err)
	}
	if scheme != "http" && scheme != "https" {
		return nil
	}
	var host string
	query := `SELECT host FROM learned_origins ORDER BY observed_at DESC, host ASC LIMIT 1`
	if db.Driver == "sqlserver" {
		query = `SELECT TOP (1) host FROM learned_origins ORDER BY observed_at DESC, host ASC`
	}
	err = db.QueryRowR(query).Scan(&host)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return fmt.Errorf("find latest learned origin for scheme migration: %w", err)
	}
	if _, err := db.ExecR(`UPDATE learned_origins SET scheme = ? WHERE host = ?`, scheme, host); err != nil {
		return fmt.Errorf("migrate legacy trusted-proxy scheme: %w", err)
	}
	if err := db.DeleteSetting("trusted_proxy_scheme"); err != nil {
		return fmt.Errorf("remove migrated trusted-proxy scheme: %w", err)
	}
	return nil
}

func (db *DB) ListLearnedOrigins(now time.Time) ([]string, error) {
	query := `SELECT host FROM learned_origins WHERE observed_at >= ? ORDER BY observed_at DESC, host ASC LIMIT 1000`
	if db.Driver == "sqlserver" {
		query = `SELECT TOP (1000) host FROM learned_origins WHERE observed_at >= ? ORDER BY observed_at DESC, host ASC`
	}
	rows, err := db.QueryR(query, now.Add(-30*24*time.Hour).Unix())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var hosts []string
	for rows.Next() {
		var host string
		if err := rows.Scan(&host); err != nil {
			return nil, err
		}
		hosts = append(hosts, host)
	}
	return hosts, rows.Err()
}

func (db *DB) RecordLearnedOriginSample(host string, now time.Time, window time.Duration) error {
	if _, err := db.ExecR(`INSERT INTO learned_origin_samples (host, observed_at) VALUES (?, ?)`, host, now.Unix()); err != nil {
		return fmt.Errorf("record learned origin sample: %w", err)
	}
	if _, err := db.ExecR(`DELETE FROM learned_origin_samples WHERE observed_at < ?`, now.Add(-window).Unix()); err != nil {
		return fmt.Errorf("remove expired learned origin samples: %w", err)
	}
	return nil
}

func (db *DB) ListLearnedOriginSamples(now time.Time, window time.Duration) ([]string, error) {
	records, err := db.ListLearnedOriginSampleRecords(now, window)
	if err != nil {
		return nil, err
	}
	hosts := make([]string, 0, len(records))
	for _, record := range records {
		hosts = append(hosts, record.Host)
	}
	return hosts, nil
}

func (db *DB) ListLearnedOriginSampleRecords(now time.Time, window time.Duration) ([]LearnedOriginSample, error) {
	rows, err := db.QueryR(`SELECT host, observed_at FROM learned_origin_samples WHERE observed_at >= ? ORDER BY observed_at DESC`, now.Add(-window).Unix())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var samples []LearnedOriginSample
	for rows.Next() {
		var sample LearnedOriginSample
		var observedAt int64
		if err := rows.Scan(&sample.Host, &observedAt); err != nil {
			return nil, err
		}
		sample.ObservedAt = time.Unix(observedAt, 0)
		samples = append(samples, sample)
	}
	return samples, rows.Err()
}

func (db *DB) CleanupLearnedOrigins(now time.Time) error {
	if _, err := db.ExecR(`DELETE FROM learned_origins WHERE observed_at < ?`, now.Add(-30*24*time.Hour).Unix()); err != nil {
		return fmt.Errorf("remove expired learned origins: %w", err)
	}
	query := `DELETE FROM learned_origins WHERE host NOT IN (SELECT host FROM (SELECT host FROM learned_origins ORDER BY observed_at DESC, host ASC LIMIT 1000) AS recent_origins)`
	if db.Driver == "sqlserver" {
		query = `DELETE FROM learned_origins WHERE host IN (SELECT host FROM (SELECT host, ROW_NUMBER() OVER (ORDER BY observed_at DESC, host ASC) AS origin_rank FROM learned_origins) AS ranked_origins WHERE origin_rank > 1000)`
	}
	if _, err := db.ExecR(query); err != nil {
		return fmt.Errorf("limit learned origins: %w", err)
	}
	return nil
}
