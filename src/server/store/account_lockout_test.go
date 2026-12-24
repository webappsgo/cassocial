package store

import (
	"context"
	"testing"
	"time"
)

func TestAccountLoginLockoutThresholdsAndReset(t *testing.T) {
	db := newTestDB(t)
	userID := createAccountIDTestUser(t, db, "", "lockout-user", "lockout-user@example.invalid", "hash")
	policy := AccountLockoutPolicy{
		SoftAttempts: 5, SoftWindow: 15 * time.Minute, SoftDuration: 15 * time.Minute,
		HardAttempts: 10, HardWindow: time.Hour, HardDuration: time.Hour,
		PermanentAttempts: 15, PermanentWindow: 24 * time.Hour,
	}
	start := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	for attempt := 1; attempt <= policy.PermanentAttempts; attempt++ {
		state, err := db.RecordAccountLoginFailure(context.Background(), "user", userID, start.Add(time.Duration(attempt-1)*time.Minute), policy)
		if err != nil {
			t.Fatalf("record failure %d: %v", attempt, err)
		}
		switch attempt {
		case policy.SoftAttempts:
			if state.LockedUntil == nil || !state.LockedUntil.Equal(start.Add(19*time.Minute)) {
				t.Fatalf("soft lock state = %#v", state)
			}
		case policy.HardAttempts:
			if state.LockedUntil == nil || !state.LockedUntil.Equal(start.Add(9*time.Minute+time.Hour)) {
				t.Fatalf("hard lock state = %#v", state)
			}
		case policy.PermanentAttempts:
			if !state.Permanent || state.LockedUntil != nil {
				t.Fatalf("permanent lock state = %#v", state)
			}
		}
	}
	locked, err := db.ListLockedAccounts(policy.PermanentAttempts)
	if err != nil || len(locked) != 1 || locked[0].Kind != "user" || locked[0].ID != userID || locked[0].LockedUntil != nil {
		t.Fatalf("locked accounts = %#v, err=%v", locked, err)
	}
	if err := db.ResetAccountLoginLockout(context.Background(), "user", userID); err != nil {
		t.Fatalf("reset lockout: %v", err)
	}
	state, err := db.AccountLoginLockout("user", userID, policy.PermanentAttempts)
	if err != nil || state.FailedAttempts != 0 || state.Permanent || state.LockedUntil != nil {
		t.Fatalf("reset state = %#v, err=%v", state, err)
	}
	locked, err = db.ListLockedAccounts(policy.PermanentAttempts)
	if err != nil || len(locked) != 0 {
		t.Fatalf("locked accounts after reset = %#v, err=%v", locked, err)
	}
}

func TestAccountLoginLockoutSeparatesUserAndAdmin(t *testing.T) {
	db := newTestDB(t)
	userID := createAccountIDTestUser(t, db, "", "lockout-user-separate", "lockout-user-separate@example.invalid", "hash")
	admin := &ServerAdmin{Username: "lockout-admin-separate", Email: "lockout-admin-separate@example.invalid", PasswordHash: "hash"}
	if err := db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	policy := AccountLockoutPolicy{
		SoftAttempts: 1, SoftWindow: time.Minute, SoftDuration: time.Minute,
		HardAttempts: 2, HardWindow: time.Hour, HardDuration: time.Hour,
		PermanentAttempts: 3, PermanentWindow: 24 * time.Hour,
	}
	if _, err := db.RecordAccountLoginFailure(context.Background(), "user", userID, time.Now().UTC(), policy); err != nil {
		t.Fatalf("record user failure: %v", err)
	}
	userState, err := db.AccountLoginLockout("user", userID, policy.PermanentAttempts)
	if err != nil || userState.LockedUntil == nil {
		t.Fatalf("user state = %#v, err=%v", userState, err)
	}
	adminState, err := db.AccountLoginLockout("admin", admin.ID, policy.PermanentAttempts)
	if err != nil || adminState.LockedUntil != nil || adminState.FailedAttempts != 0 {
		t.Fatalf("admin state = %#v, err=%v", adminState, err)
	}
}
