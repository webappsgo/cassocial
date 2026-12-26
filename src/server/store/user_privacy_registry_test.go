package store

import (
	"database/sql"
	"strings"
	"testing"
)

func TestUserPrivacyOwnershipRegistryCoversAccountTables(t *testing.T) {
	entries := make(map[string]privacyOwnershipEntry, len(userPrivacyOwnershipRegistry))
	for _, entry := range userPrivacyOwnershipRegistry {
		if entry.Table == "" || entry.OwnerKind == "" {
			t.Errorf("privacy ownership entry is incomplete: %#v", entry)
			continue
		}
		if _, exists := entries[entry.Table]; exists {
			t.Errorf("duplicate privacy ownership entry for %q", entry.Table)
		}
		entries[entry.Table] = entry
		if entry.ExportGroup == "" && entry.ExemptionReason == "" {
			t.Errorf("privacy ownership entry %q has no export classification or reason", entry.Table)
		}
		if entry.ExportGroup != "" && entry.ExportOrderBy == "" {
			t.Errorf("exported privacy ownership entry %q has no stable ordering", entry.Table)
		}
		if entry.Database != "" || entry.ReferenceColumn != "" || entry.CleanupAction != "" {
			if entry.Database == "" || entry.ReferenceColumn == "" || entry.CleanupAction == "" {
				t.Errorf("privacy ownership entry %q has incomplete cleanup metadata", entry.Table)
			}
		}
	}
	auditEntry := entries["audit_log"]
	if auditEntry.Database != "server.db" || auditEntry.ReferenceColumn != "id" || auditEntry.CleanupAction != "anonymize" {
		t.Errorf("audit mirror cleanup metadata = %#v", auditEntry)
	}

	db := newTestDB(t)
	handles := []*sql.DB{db.userWrite, db.writeDB}
	seenHandles := make(map[*sql.DB]bool)
	for _, handle := range handles {
		if handle == nil || seenHandles[handle] {
			continue
		}
		seenHandles[handle] = true
		rows, err := handle.Query(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`)
		if err != nil {
			t.Fatalf("list privacy ownership tables: %v", err)
		}
		var tables []string
		for rows.Next() {
			var table string
			if err := rows.Scan(&table); err != nil {
				_ = rows.Close()
				t.Fatalf("read privacy ownership table: %v", err)
			}
			tables = append(tables, table)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			t.Fatalf("iterate privacy ownership tables: %v", err)
		}
		if err := rows.Close(); err != nil {
			t.Fatalf("close privacy ownership tables: %v", err)
		}
		for _, table := range tables {
			quoted := `"` + strings.ReplaceAll(table, `"`, `""`) + `"`
			columns, err := handle.Query("PRAGMA table_info(" + quoted + ")")
			if err != nil {
				t.Fatalf("inspect privacy ownership table %s: %v", table, err)
			}
			hasOwnerType := false
			hasOwnerID := false
			for columns.Next() {
				var cid, notNull, primaryKey int
				var name, dataType string
				var defaultValue sql.NullString
				if err := columns.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
					_ = columns.Close()
					t.Fatalf("read privacy ownership columns for %s: %v", table, err)
				}
				if name != "user_id" {
					if name == "owner_type" {
						hasOwnerType = true
					}
					if name == "owner_id" {
						hasOwnerID = true
					}
					continue
				}
				if _, ok := getPrivacyOwnershipEntry(table); !ok {
					t.Errorf("table %s has user_id but is absent from the privacy ownership registry", table)
				}
			}
			if err := columns.Err(); err != nil {
				_ = columns.Close()
				t.Fatalf("iterate privacy ownership columns for %s: %v", table, err)
			}
			if err := columns.Close(); err != nil {
				t.Fatalf("close privacy ownership columns for %s: %v", table, err)
			}
			if hasOwnerType && hasOwnerID {
				if _, ok := getPrivacyOwnershipEntry(table); !ok {
					t.Errorf("polymorphic owner table %s is absent from the privacy ownership registry", table)
				}
			}
			foreignKeys, err := handle.Query("PRAGMA foreign_key_list(" + quoted + ")")
			if err != nil {
				t.Fatalf("inspect privacy owner foreign keys for %s: %v", table, err)
			}
			for foreignKeys.Next() {
				var id, sequence int
				var parent, from, to, onUpdate, onDelete, match string
				if err := foreignKeys.Scan(&id, &sequence, &parent, &from, &to, &onUpdate, &onDelete, &match); err != nil {
					_ = foreignKeys.Close()
					t.Fatalf("read privacy owner foreign keys for %s: %v", table, err)
				}
				if parent == "custom_domains" {
					if _, ok := getPrivacyOwnershipEntry(table); !ok {
						t.Errorf("table %s references custom_domains but is absent from the privacy ownership registry", table)
					}
				}
			}
			if err := foreignKeys.Err(); err != nil {
				_ = foreignKeys.Close()
				t.Fatalf("iterate privacy owner foreign keys for %s: %v", table, err)
			}
			if err := foreignKeys.Close(); err != nil {
				t.Fatalf("close privacy owner foreign keys for %s: %v", table, err)
			}
		}
	}
	if len(entries) == 0 {
		t.Fatal("privacy ownership registry is empty")
	}
}
