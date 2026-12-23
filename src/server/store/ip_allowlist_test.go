package store

import (
	"errors"
	"testing"

	"database/sql"
)

func TestIPAllowlistEntryCRUD(t *testing.T) {
	db, err := Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close allowlist database: %v", err)
		}
	})
	if err := db.EnsurePublicSecuritySchema(); err != nil {
		t.Fatal(err)
	}
	created, err := db.CreateIPAllowlistEntry("192.0.2.7/24", " Office network ", "operator")
	if err != nil {
		t.Fatal(err)
	}
	if created.CIDR != "192.0.2.0/24" || created.Description != "Office network" {
		t.Fatalf("CreateIPAllowlistEntry() = %#v", created)
	}
	entries, err := db.ListIPAllowlistEntries()
	if err != nil || len(entries) != 1 || entries[0].ID != created.ID || entries[0].AddedBy != "operator" {
		t.Fatalf("ListIPAllowlistEntries() = %#v, %v", entries, err)
	}
	if err := db.DeleteIPAllowlistEntry(created.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteIPAllowlistEntry(created.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing delete error = %v, want sql.ErrNoRows", err)
	}
}

func TestPublicSecuritySchemaMigratesLegacyIPAllowlist(t *testing.T) {
	db, err := Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close allowlist migration database: %v", err)
		}
	})
	if _, err := db.Exec(`CREATE TABLE ip_allowlist (
		id VARCHAR(36) PRIMARY KEY, cidr VARCHAR(128) NOT NULL, description VARCHAR(255) NOT NULL,
		added_at VARCHAR(64) NOT NULL, added_by VARCHAR(255) NOT NULL
	)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO ip_allowlist (id, cidr, description, added_at, added_by)
		VALUES ('legacy-entry', '192.0.2.0/24', 'Legacy office', '2026-12-23T00:00:00Z', 'operator')`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := db.EnsurePublicSecuritySchema(); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := db.ListIPAllowlistEntries()
	if err != nil || len(entries) != 1 || entries[0].ID != "legacy-entry" {
		t.Fatalf("migrated allowlist entries = %#v, %v", entries, err)
	}
}
