package store

import (
	"database/sql"
	"testing"
)

func TestCreateServerAdminSetsPasswordChangedAt(t *testing.T) {
	db, err := Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	db.backupDir = t.TempDir()
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	admin := &ServerAdmin{Username: "changedatadmin", Email: "changedatadmin@example.invalid", PasswordHash: "argon2id-hash"}
	if err := db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("CreateServerAdmin: %v", err)
	}
	var changedAt sql.NullTime
	if err := db.QueryRowR(`SELECT password_changed_at FROM server_admins WHERE id = ?`, admin.ID).Scan(&changedAt); err != nil {
		t.Fatalf("read password_changed_at: %v", err)
	}
	if !changedAt.Valid {
		t.Fatal("password_changed_at is NULL after admin creation")
	}
}
