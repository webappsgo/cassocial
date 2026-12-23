package server

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/cassocial/src/server/store"
)

const healthStatsFlushInterval = 30 * time.Second

// HealthStats keeps public aggregate request statistics in memory and batches persistence.
type HealthStats struct {
	mu             sync.Mutex
	dbMu           sync.Mutex
	db             *store.DB
	persistedTotal int64
	persisted24h   int64
	pendingTotal   int64
	pendingHours   map[string]int64
	active         int64
}

// NewHealthStats initializes the shared lifetime counter and hourly bucket tables.
func NewHealthStats(db *store.DB) (*HealthStats, error) {
	if db == nil {
		return nil, fmt.Errorf("health statistics require a database")
	}
	for _, statement := range []string{
		"CREATE TABLE IF NOT EXISTS health_statistics (id INTEGER PRIMARY KEY, requests_total BIGINT NOT NULL)",
		"CREATE TABLE IF NOT EXISTS health_request_hours (hour_utc VARCHAR(20) PRIMARY KEY, requests BIGINT NOT NULL)",
	} {
		if _, err := db.ExecR(statement); err != nil {
			return nil, fmt.Errorf("initialize health statistics: %w", err)
		}
	}
	if _, err := db.ExecR("INSERT INTO health_statistics (id, requests_total) VALUES (1, 0)"); err != nil {
		var existing int64
		if queryErr := db.QueryRowR("SELECT requests_total FROM health_statistics WHERE id = 1").Scan(&existing); queryErr != nil {
			return nil, fmt.Errorf("initialize health statistics row: %w", err)
		}
	}
	stats := &HealthStats{db: db, pendingHours: make(map[string]int64)}
	if err := stats.Refresh(); err != nil {
		return nil, err
	}
	return stats, nil
}

// Middleware counts all requests except public health probes and metrics scrapes.
func (s *HealthStats) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.begin(r.URL.Path)
		defer s.end()
		next.ServeHTTP(w, r)
	})
}

func (s *HealthStats) begin(path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active++
	if excludedHealthRequest(path) {
		return
	}
	hour := time.Now().UTC().Truncate(time.Hour).Format(time.RFC3339)
	s.pendingTotal++
	s.pendingHours[hour]++
}

func (s *HealthStats) end() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active > 0 {
		s.active--
	}
}

func excludedHealthRequest(path string) bool {
	if path == "/metrics" || path == "/server/metrics" {
		return true
	}
	if path == "/server/healthz" || path == "/healthz" || path == "/api/healthz" {
		return true
	}
	return strings.HasPrefix(path, "/api/") && strings.HasSuffix(path, "/server/healthz") || strings.HasPrefix(path, "/api/") && strings.HasSuffix(path, "/server/healthz.txt")
}

// Snapshot returns cached aggregate counters without querying the database.
func (s *HealthStats) Snapshot() (total, requests24h, active int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	requests24h = s.persisted24h
	cutoff := time.Now().UTC().Truncate(time.Hour).Add(-23 * time.Hour).Format(time.RFC3339)
	for hour, count := range s.pendingHours {
		if hour >= cutoff {
			requests24h += count
		}
	}
	return s.persistedTotal + s.pendingTotal, requests24h, s.active
}

// Run refreshes shared counters and flushes local batches every 30 seconds.
func (s *HealthStats) Run(ctx context.Context) {
	ticker := time.NewTicker(healthStatsFlushInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.Flush(); err != nil {
				continue
			}
			_ = s.Refresh()
		}
	}
}

// Flush writes local request deltas atomically so multiple cluster nodes add to shared totals.
func (s *HealthStats) Flush() error {
	s.dbMu.Lock()
	defer s.dbMu.Unlock()
	s.mu.Lock()
	count := s.pendingTotal
	hours := s.pendingHours
	s.pendingTotal = 0
	s.pendingHours = make(map[string]int64)
	s.mu.Unlock()
	if count == 0 {
		return nil
	}
	cutoff := time.Now().UTC().Truncate(time.Hour).Add(-23 * time.Hour).Format(time.RFC3339)
	err := s.db.Write(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.Exec(s.db.Rebind("UPDATE health_statistics SET requests_total = requests_total + ? WHERE id = 1"), count); err != nil {
			return fmt.Errorf("persist health request total: %w", err)
		}
		for hour, requests := range hours {
			if err := addHealthHourTx(s.db, tx, hour, requests); err != nil {
				return fmt.Errorf("persist health request bucket: %w", err)
			}
		}
		if _, err := tx.Exec(s.db.Rebind("DELETE FROM health_request_hours WHERE hour_utc < ?"), cutoff); err != nil {
			return fmt.Errorf("prune health request buckets: %w", err)
		}
		return nil
	})
	if err != nil {
		s.restorePending(count, hours)
		return fmt.Errorf("persist health statistics batch: %w", err)
	}
	s.mu.Lock()
	s.persistedTotal += count
	for hour, requests := range hours {
		if hour >= cutoff {
			s.persisted24h += requests
		}
	}
	s.mu.Unlock()
	return nil
}

func addHealthHourTx(db *store.DB, tx *sql.Tx, hour string, count int64) error {
	query := "INSERT INTO health_request_hours (hour_utc, requests) VALUES (?, ?) ON CONFLICT(hour_utc) DO UPDATE SET requests = health_request_hours.requests + excluded.requests"
	if db.Driver == "mysql" {
		query = "INSERT INTO health_request_hours (hour_utc, requests) VALUES (?, ?) ON DUPLICATE KEY UPDATE requests = requests + VALUES(requests)"
	}
	_, err := tx.Exec(db.Rebind(query), hour, count)
	return err
}

func (s *HealthStats) restorePending(count int64, hours map[string]int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pendingTotal += count
	for hour, requests := range hours {
		s.pendingHours[hour] += requests
	}
}

// Refresh updates the cached shared totals; it is called at startup and by the scheduler loop.
func (s *HealthStats) Refresh() error {
	s.dbMu.Lock()
	defer s.dbMu.Unlock()
	var total, requests24h int64
	if err := s.db.QueryRowR("SELECT requests_total FROM health_statistics WHERE id = 1").Scan(&total); err != nil {
		return fmt.Errorf("refresh health request total: %w", err)
	}
	cutoff := time.Now().UTC().Truncate(time.Hour).Add(-23 * time.Hour).Format(time.RFC3339)
	if err := s.db.QueryRowR("SELECT COALESCE(SUM(requests), 0) FROM health_request_hours WHERE hour_utc >= ?", cutoff).Scan(&requests24h); err != nil {
		return fmt.Errorf("refresh health request buckets: %w", err)
	}
	s.mu.Lock()
	s.persistedTotal, s.persisted24h = total, requests24h
	s.mu.Unlock()
	return nil
}
