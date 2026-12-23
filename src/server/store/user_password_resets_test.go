package store

import (
	"testing"
	"time"
)

func TestMigrateLegacyPasswordResetTokensStoresOnlyHash(t *testing.T) {
	db := newTestDB(t)
	userID := createAccountIDTestUser(t, db, "", "legacyreset", "legacyreset@example.invalid", "hash")
	token := "legacy-reset-token"
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	if _, err := db.ExecR(`INSERT INTO password_reset_tokens (token, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)`, token, userID, db.BindTime(now.Add(time.Hour)), db.BindTime(now)); err != nil {
		t.Fatalf("insert legacy reset token: %v", err)
	}
	if err := db.MigrateLegacyPasswordResetRecords(now); err != nil {
		t.Fatalf("migrate legacy reset token: %v", err)
	}
	var stored, storedUser string
	if err := db.QueryRowR(`SELECT token_hash, user_id FROM password_resets WHERE token_hash = ?`, hashToken(token)).Scan(&stored, &storedUser); err != nil {
		t.Fatalf("read migrated reset record: %v", err)
	}
	if stored != hashToken(token) || storedUser != userID {
		t.Fatalf("migrated record hash=%q user=%q", stored, storedUser)
	}
	var remaining int
	if err := db.QueryRowR(`SELECT COUNT(*) FROM password_reset_tokens`).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatalf("legacy reset tokens remaining = %d, want 0", remaining)
	}
}
