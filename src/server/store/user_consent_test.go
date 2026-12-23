package store

import (
	"context"
	"testing"
	"time"
)

func TestAppendUserConsentsKeepsHistoryAndLatest(t *testing.T) {
	db := newTestDB(t)
	userID := createAccountIDTestUser(t, db, "consent-history-user", "consenthistory", "consent-history@example.invalid", "hash")
	first := time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC)
	if err := db.AppendUserConsents(context.Background(), userID, "2", "account_update", map[string]bool{"preferences": true, "analytics": false}, first); err != nil {
		t.Fatalf("append initial consent: %v", err)
	}
	second := first.Add(time.Minute)
	if err := db.AppendUserConsents(context.Background(), userID, "3", "user_import", map[string]bool{"preferences": false}, second); err != nil {
		t.Fatalf("append updated consent: %v", err)
	}
	snapshot, err := db.GetUserConsents(userID)
	if err != nil {
		t.Fatalf("read consents: %v", err)
	}
	if len(snapshot.History) != 3 || snapshot.Latest["preferences"].Granted || !snapshot.Latest["analytics"].OccurredAt.Equal(first) {
		t.Fatalf("unexpected consent snapshot: %+v", snapshot)
	}
	if snapshot.History[0].PolicyVersion != "3" || snapshot.History[0].Source != "user_import" {
		t.Fatalf("latest history row = %+v", snapshot.History[0])
	}
}

func TestAppendUserConsentsRejectsInvalidBatchWithoutPartialWrite(t *testing.T) {
	db := newTestDB(t)
	userID := createAccountIDTestUser(t, db, "consent-invalid-user", "consentinvalid", "consent-invalid@example.invalid", "hash")
	err := db.AppendUserConsents(context.Background(), userID, "1", "account_update", map[string]bool{"preferences": true, "unknown": false}, time.Now())
	if err == nil {
		t.Fatal("AppendUserConsents accepted an unknown category")
	}
	var count int
	if err := db.QueryRowR(`SELECT COUNT(*) FROM user_consents WHERE user_id = ?`, userID).Scan(&count); err != nil {
		t.Fatalf("count consent rows: %v", err)
	}
	if count != 0 {
		t.Fatalf("invalid batch wrote %d consent rows", count)
	}
}
