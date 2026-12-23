package store

import (
	"errors"
	"testing"
	"time"
)

func TestUserModerationActivityAndRetention(t *testing.T) {
	db := newTestDB(t)
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	userID := createAccountIDTestUser(t, db, "", "moderationactivity", "moderation-activity@example.invalid", "hash")
	for _, event := range []struct {
		kind, result string
		at           time.Time
	}{
		{"login", "success", now.Add(-time.Hour)},
		{"login", "failed", now.Add(-2 * time.Hour)},
		{"api_request", "success", now.Add(-time.Hour)},
		{"api_request", "success", now.Add(-2 * time.Hour)},
		{"login", "success", now.Add(-91 * 24 * time.Hour)},
		{"api_request", "success", now.AddDate(-1, -2, 0)},
	} {
		if err := db.RecordUserActivity(userID, event.kind, event.result, event.at); err != nil {
			t.Fatalf("record %s activity: %v", event.kind, err)
		}
	}
	if err := db.RecordUserActivity("", "login", "success", now); err == nil {
		t.Fatal("RecordUserActivity accepted an empty user ID")
	}
	logins, err := db.ListUserLoginActivity(userID, 20)
	if err != nil {
		t.Fatalf("list login activity: %v", err)
	}
	if len(logins) != 2 || logins[0].Result != "success" || logins[1].Result != "failed" {
		t.Fatalf("login activity = %#v, want recent success and failure", logins)
	}
	usage, err := db.ListUserAPIUsage(userID, 30)
	if err != nil {
		t.Fatalf("list API usage: %v", err)
	}
	if len(usage) != 1 || usage[0].RequestCount != 2 {
		t.Fatalf("API usage = %#v, want one day with two requests", usage)
	}
	if err := db.DeleteExpiredUserActivity(now); err != nil {
		t.Fatalf("delete expired activity: %v", err)
	}
	var remaining int
	if err := db.QueryRowR(`SELECT COUNT(*) FROM user_activity`).Scan(&remaining); err != nil {
		t.Fatalf("count retained activity: %v", err)
	}
	if remaining != 4 {
		t.Fatalf("retained activity rows = %d, want 4", remaining)
	}
}

func TestPurgeModeratedUsersRemovesDueAccountsAndRetainsFutureAccounts(t *testing.T) {
	db := newTestDB(t)
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	var dueID, futureID string
	for _, fixture := range []struct {
		id         string
		purgeAfter time.Time
	}{
		{"moderation-purge-due", now.Add(-time.Minute)},
		{"moderation-purge-future", now.Add(time.Minute)},
	} {
		userID := createAccountIDTestUser(t, db, "", fixture.id, fixture.id+"@example.invalid", "hash")
		if _, err := db.ExecR(`UPDATE users SET role_id = 3, status = 'suspended', email_verified = FALSE, enabled = FALSE, account_status = 'active', moderation_deleted_at = ?, moderation_purge_after = ? WHERE id = ?`, db.BindTime(now.Add(-30*24*time.Hour)), db.BindTime(fixture.purgeAfter), userID); err != nil {
			t.Fatalf("seed moderated user %s: %v", fixture.id, err)
		}
		if err := db.RecordUserActivity(userID, "login", "failed", now); err != nil {
			t.Fatalf("record activity for %s: %v", fixture.id, err)
		}
		if fixture.purgeAfter.Before(now) {
			dueID = userID
		} else {
			futureID = userID
		}
	}
	purged, err := db.PurgeModeratedUsers(now, 100)
	if err != nil {
		t.Fatalf("purge due moderated users: %v", err)
	}
	if len(purged) != 1 || purged[0] != dueID {
		t.Fatalf("purged IDs = %#v, want only due account", purged)
	}
	var count int
	if err := db.QueryRowR(`SELECT COUNT(*) FROM users WHERE id = ?`, dueID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("due account count=%d err=%v, want 0", count, err)
	}
	if err := db.QueryRowR(`SELECT COUNT(*) FROM user_activity WHERE user_id = ?`, dueID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("purged account activity count=%d err=%v, want 0", count, err)
	}
	if err := db.QueryRowR(`SELECT COUNT(*) FROM users WHERE id = ?`, futureID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("future account count=%d err=%v, want 1", count, err)
	}
}

func TestModeratedUserStateRevokesSessionsAtomically(t *testing.T) {
	db := newTestDB(t)
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	userID := createAccountIDTestUser(t, db, "", "moderationstate", "moderationstate@example.invalid", "hash")
	if err := db.CreateWebSession(&WebSession{ID: "moderation-state-session-row", Token: "moderation-state-session", SubjectID: userID, SubjectType: "user", Username: "moderationstate", Role: "user", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatalf("create session: %v", err)
	}
	revoked, err := db.SetModeratedUserState(userID, "suspended", false, nil, nil, now)
	if err != nil || revoked != 1 {
		t.Fatalf("disable user: revoked=%d err=%v, want one session", revoked, err)
	}
	var status string
	var enabled bool
	if err := db.QueryRowR(`SELECT status, enabled FROM users WHERE id = ?`, userID).Scan(&status, &enabled); err != nil {
		t.Fatalf("read disabled state: %v", err)
	}
	if status != "suspended" || enabled {
		t.Fatalf("disabled state status=%q enabled=%t", status, enabled)
	}
	if _, err := db.SetModeratedUserState(userID, "active", true, nil, nil, now); err != nil {
		t.Fatalf("enable user: %v", err)
	}
	if _, err := db.ExecR(`CREATE TABLE organizations (slug TEXT PRIMARY KEY, owner_user_id INTEGER NOT NULL)`); err != nil {
		t.Fatalf("create organization fixture: %v", err)
	}
	if _, err := db.ExecR(`INSERT INTO organizations (slug, owner_user_id) VALUES ('owned-org', ?)`, userID); err != nil {
		t.Fatalf("insert organization: %v", err)
	}
	owned, _, err := db.DeleteModeratedUser(userID, now, now.Add(30*24*time.Hour))
	if !errors.Is(err, ErrUserOwnsOrganizations) || len(owned) != 1 || owned[0] != "owned-org" {
		t.Fatalf("delete owned user: slugs=%v err=%v, want ownership conflict", owned, err)
	}
	if err := db.QueryRowR(`SELECT status, enabled FROM users WHERE id = ?`, userID).Scan(&status, &enabled); err != nil {
		t.Fatalf("read state after blocked delete: %v", err)
	}
	if status != "active" || !enabled {
		t.Fatalf("blocked delete changed user state to %q enabled=%t", status, enabled)
	}
}
