package server

import (
	"database/sql"
	"testing"
)

func TestRegisterSetsPasswordChangedAt(t *testing.T) {
	a := newTestAuth(t)
	user, err := a.Register("changedatuser", "changedat@example.invalid", "TestPass123!")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	var changedAt sql.NullTime
	if err := a.db.QueryRowR(`SELECT password_changed_at FROM users WHERE id = ?`, user.ID).Scan(&changedAt); err != nil {
		t.Fatalf("read password_changed_at: %v", err)
	}
	if !changedAt.Valid {
		t.Fatal("password_changed_at is NULL after registration")
	}
}
