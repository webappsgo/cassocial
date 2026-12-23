package store

import (
	"testing"
	"time"
)

func TestMigrateLegacyEmailVerificationTokenStoresCanonicalRecord(t *testing.T) {
	db := newTestDB(t)
	userID := createAccountIDTestUser(t, db, "", "legacyemail", "legacyemail@example.invalid", "hash")
	token := "legacy-email-token"
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	if _, err := db.ExecR(`INSERT INTO email_verification_tokens (user_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?)`, userID, hashToken(token), db.BindTime(now.Add(time.Hour)), db.BindTime(now)); err != nil {
		t.Fatalf("insert legacy email token: %v", err)
	}
	if err := db.MigrateLegacyEmailVerificationTokens(now); err != nil {
		t.Fatalf("migrate legacy email token: %v", err)
	}
	valid, err := db.UserEmailVerificationValid(hashToken(token), now)
	if err != nil || !valid {
		t.Fatalf("canonical email token valid = (%t, %v), want (true, nil)", valid, err)
	}
	var email, purpose string
	if err := db.QueryRowR(`SELECT email, purpose FROM email_verifications WHERE token_hash = ?`, hashToken(token)).Scan(&email, &purpose); err != nil {
		t.Fatalf("read canonical email token: %v", err)
	}
	if email != "legacyemail@example.invalid" || purpose != "account" {
		t.Fatalf("migrated email=%q purpose=%q", email, purpose)
	}
	var remaining int
	if err := db.QueryRowR(`SELECT COUNT(*) FROM email_verification_tokens`).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatalf("legacy email token rows remaining = %d, want 0", remaining)
	}
}
