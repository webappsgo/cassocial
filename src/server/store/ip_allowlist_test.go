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
