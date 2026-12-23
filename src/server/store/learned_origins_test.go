package store

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func TestLearnedOriginThrottleExpiryAndRetentionLimit(t *testing.T) {
	db := newFullTestDB(t)
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	if err := db.RecordLearnedOrigin("proxy.example", "https", now); err != nil {
		t.Fatal(err)
	}
	var observed int64
	if err := db.QueryRowR(`SELECT observed_at FROM learned_origins WHERE host = ?`, "proxy.example").Scan(&observed); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordLearnedOrigin("proxy.example", "https", now.Add(30*time.Second)); err != nil {
		t.Fatal(err)
	}
	var throttled int64
	if err := db.QueryRowR(`SELECT observed_at FROM learned_origins WHERE host = ?`, "proxy.example").Scan(&throttled); err != nil {
		t.Fatal(err)
	}
	if throttled != observed {
		t.Fatalf("origin updated inside one minute: %d != %d", throttled, observed)
	}
	if err := db.RecordLearnedOrigin("proxy.example", "https", now.Add(61*time.Second)); err != nil {
		t.Fatal(err)
	}
	var updated int64
	if err := db.QueryRowR(`SELECT observed_at FROM learned_origins WHERE host = ?`, "proxy.example").Scan(&updated); err != nil {
		t.Fatal(err)
	}
	if updated != now.Add(61*time.Second).Unix() {
		t.Fatalf("origin observed_at = %d, want %d", updated, now.Add(61*time.Second).Unix())
	}
	if err := db.CleanupLearnedOrigins(now.Add(31 * 24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if hosts, err := db.ListLearnedOrigins(now.Add(31 * 24 * time.Hour)); err != nil || len(hosts) != 0 {
		t.Fatalf("expired origins = %v, err=%v", hosts, err)
	}

	for index := 0; index < 1001; index++ {
		timestamp := now.Add(time.Duration(index) * time.Minute).Unix()
		if _, err := db.ExecR(`INSERT INTO learned_origins (host, first_seen, observed_at, source) VALUES (?, ?, ?, 'trusted_proxy')`, fmt.Sprintf("node-%04d.example", index), timestamp, timestamp); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.CleanupLearnedOrigins(now.Add(1002 * time.Minute)); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := db.QueryRowR(`SELECT COUNT(*) FROM learned_origins`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1000 {
		t.Fatalf("retained origin count = %d, want 1000", count)
	}
}

func TestLearnedOriginSamplesRespectAnalysisWindow(t *testing.T) {
	db := newFullTestDB(t)
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	if err := db.RecordLearnedOriginSample("example.com", now.Add(-10*time.Minute), 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordLearnedOriginSample("www.example.com", now, 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	hosts, err := db.ListLearnedOriginSamples(now, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 1 || hosts[0] != "www.example.com" {
		t.Fatalf("recent learned origin samples = %v, want only www.example.com", hosts)
	}
}

func TestLatestLearnedOriginSchemeUsesNewestObservation(t *testing.T) {
	db := newFullTestDB(t)
	first := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	if err := db.RecordLearnedOrigin("first.example", "https", first); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordLearnedOrigin("second.example", "http", first.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	scheme, err := db.LatestLearnedOriginScheme()
	if err != nil || scheme != "http" {
		t.Fatalf("latest learned scheme = %q, err %v; want http", scheme, err)
	}
	if err := db.RecordLearnedOrigin("first.example", "https", first.Add(90*time.Second)); err != nil {
		t.Fatal(err)
	}
	scheme, err = db.LatestLearnedOriginScheme()
	if err != nil || scheme != "https" {
		t.Fatalf("latest refreshed learned scheme = %q, err %v; want https", scheme, err)
	}
	if err := db.RecordLearnedOrigin("first.example", "http", first.Add(91*time.Second)); err != nil {
		t.Fatal(err)
	}
	scheme, err = db.LatestLearnedOriginScheme()
	if err != nil || scheme != "http" {
		t.Fatalf("latest scheme after proxy change = %q, err %v; want http", scheme, err)
	}
	if err := db.RecordLearnedOrigin("expired.example", "https", first.Add(-31*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	scheme, err = db.LatestLearnedOriginScheme()
	if err != nil || scheme != "http" {
		t.Fatalf("expired learned scheme = %q, err %v; want newest current scheme http", scheme, err)
	}
	if err := db.RecordLearnedOrigin("invalid.example", "ftp", first); err == nil {
		t.Fatal("invalid learned proxy scheme accepted")
	}
}

func TestEnsureSchemaAddsLearnedOriginSchemeToExistingTable(t *testing.T) {
	db, err := Connect("sqlite", filepath.Join(t.TempDir(), "legacy.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.backupDir = t.TempDir()
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.ExecR(`CREATE TABLE learned_origins (host TEXT PRIMARY KEY, first_seen INTEGER NOT NULL, observed_at INTEGER NOT NULL, source TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecR("INSERT INTO learned_origins (host, first_seen, observed_at, source) VALUES (?, ?, ?, ?)", "legacy.example", 1, 1, "trusted_proxy"); err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema() for legacy learned_origins: %v", err)
	}
	var scheme string
	if err := db.QueryRowR(`SELECT scheme FROM learned_origins WHERE host = ?`, "legacy.example").Scan(&scheme); err != nil {
		t.Fatal(err)
	}
	if scheme != "https" {
		t.Fatalf("migrated learned origin scheme = %q, want https default", scheme)
	}
}

func TestEnsureSchemaMigratesLegacyTrustedProxyScheme(t *testing.T) {
	db := newFullTestDB(t)
	now := time.Now().UTC().Truncate(time.Second)
	if err := db.RecordLearnedOrigin("proxy.example", "https", now); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("trusted_proxy_scheme", "http"); err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema() legacy scheme migration: %v", err)
	}
	if scheme, err := db.LatestLearnedOriginScheme(); err != nil || scheme != "http" {
		t.Fatalf("migrated learned scheme = %q, err %v; want http", scheme, err)
	}
	if _, err := db.GetSetting("trusted_proxy_scheme"); err == nil {
		t.Fatal("legacy trusted-proxy setting remains after migration")
	}
}
