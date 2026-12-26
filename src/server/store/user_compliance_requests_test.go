package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSQLServerPrivacyClaimSelectionUsesSkipLockedBoundedOrder(t *testing.T) {
	query := privacyClaimSelectionQuery(&DB{Driver: "sqlserver"}, "dbo.usr_privacy_requests")
	for _, required := range []string{"SELECT TOP (?)", "dbo.usr_privacy_requests", "UPDLOCK", "READPAST", "ROWLOCK", "ORDER BY created_at ASC, id ASC"} {
		if !strings.Contains(query, required) {
			t.Errorf("SQL Server claim query %q does not contain %q", query, required)
		}
	}
	if strings.Contains(strings.ToUpper(query), "LIMIT") {
		t.Fatalf("SQL Server claim query contains LIMIT: %q", query)
	}
}

func TestUserDataRequestLifecycleAndCapability(t *testing.T) {
	db := newTestDB(t)
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	userID := insertComplianceTestUser(t, db, "compliance-user")
	domain, err := db.CreateCustomDomain(context.Background(), CustomDomainOwnerUser, userID, "privacy-delete.example", false, false, "user", userID, now)
	if err != nil {
		t.Fatalf("CreateCustomDomain: %v", err)
	}
	proof := saveComplianceTestProof(t, db, userID, "session-binding", now.Add(15*time.Minute))

	created, err := db.RequestUserDataDeletion(context.Background(), userID, proof, "session-binding", now)
	if err != nil {
		t.Fatalf("create deletion request: %v", err)
	}
	if created.Capability == "" || created.Reused {
		t.Fatalf("first deletion request should return one capability: %#v", created)
	}
	if len(created.Capability) == 0 {
		t.Fatal("status capability was empty")
	}
	var storedHash string
	if err := db.queryComplianceUserRow(`SELECT status_hash FROM privacy_requests WHERE id = ?`, created.Request.ID).Scan(&storedHash); err != nil {
		t.Fatalf("read stored capability hash: %v", err)
	}
	digest := sha256.Sum256([]byte(created.Capability))
	if storedHash != hex.EncodeToString(digest[:]) || storedHash == created.Capability {
		t.Fatal("status capability was not stored as its SHA-256 digest")
	}

	if jobs, err := db.ClaimPrivacyRequests(context.Background(), "worker", now.Add(23*time.Hour), 10); err != nil || len(jobs) != 0 {
		t.Fatalf("deletion was claimable during cooling-off: jobs=%d err=%v", len(jobs), err)
	}
	jobs, err := db.ClaimPrivacyRequests(context.Background(), "worker", now.Add(24*time.Hour), 10)
	if err != nil || len(jobs) != 1 || jobs[0].Attempts != 1 || jobs[0].Status != UserDataRequestProcessing {
		t.Fatalf("claim after cooling-off: jobs=%#v err=%v", jobs, err)
	}
	if _, err := db.ExecR(`INSERT INTO breach_notifications (breach_id, user_id, status, queued_at) VALUES (?, ?, 'queued', ?)`, "breach-delete-test", userID, now.Unix()); err != nil {
		t.Fatalf("insert queued breach notification: %v", err)
	}
	if err := db.CompleteUserDataDeletion(context.Background(), created.Request.ID, "worker", func(tx *sql.Tx) error {
		return db.DeleteUserOwnedRecordsTx(tx, userID, created.Request.ID)
	}, now.Add(25*time.Hour)); err != nil {
		t.Fatalf("complete deletion: %v", err)
	}
	var deletedOwnerID sql.NullString
	if err := db.queryComplianceUserRow(`SELECT user_id FROM privacy_requests WHERE id = ?`, created.Request.ID).Scan(&deletedOwnerID); err != nil {
		t.Fatalf("read completed request owner: %v", err)
	}
	if deletedOwnerID.Valid {
		t.Fatal("completed deletion still identifies the account")
	}
	var notificationCount int
	if err := db.QueryRowR(`SELECT COUNT(*) FROM breach_notifications WHERE breach_id = ? AND user_id = ?`, "breach-delete-test", userID).Scan(&notificationCount); err != nil {
		t.Fatalf("count queued breach notifications after account deletion: %v", err)
	}
	if notificationCount != 0 {
		t.Fatalf("queued breach notification remains after account deletion: %d", notificationCount)
	}
	if _, err := db.GetCustomDomainByID(domain.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("custom domain remains after account deletion: %v", err)
	}
	var auditRows int
	if err := db.QueryRowR(`SELECT COUNT(*) FROM custom_domain_audit WHERE domain_name = ?`, domain.Domain).Scan(&auditRows); err != nil {
		t.Fatalf("count custom-domain audit rows after account deletion: %v", err)
	}
	if auditRows != 0 {
		t.Fatalf("custom-domain audit rows remain after account deletion: %d", auditRows)
	}
	if err := db.queryComplianceUserRow(`SELECT user_id FROM privacy_subjects WHERE user_id = ?`, userID).Scan(new(string)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("subject mapping remains after deletion: %v", err)
	}

	result, consumed, err := db.ConsumeUserDeletionStatusCapability(context.Background(), created.Request.ID, created.Capability, now.Add(26*time.Hour))
	if err != nil || !consumed || result == nil || result.Status != UserDataRequestCompleted {
		t.Fatalf("consume terminal status capability: request=%#v consumed=%v err=%v", result, consumed, err)
	}
	if _, consumed, err := db.ConsumeUserDeletionStatusCapability(context.Background(), created.Request.ID, created.Capability, now.Add(26*time.Hour)); err != nil || consumed {
		t.Fatalf("status capability replay succeeded: consumed=%v err=%v", consumed, err)
	}
}

func TestPrivacySchemaMigratesLegacyRowsIdempotently(t *testing.T) {
	db := newTestDB(t)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	legacySubject := complianceUserTable(db, "privacy_subjects_legacy")
	legacyRequest := complianceUserTable(db, "user_data_requests")
	if _, err := db.ExecR(fmt.Sprintf(`CREATE TABLE %s (user_id TEXT PRIMARY KEY, subject_id TEXT NOT NULL UNIQUE, created_at TIMESTAMP NOT NULL)`, legacySubject)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecR(fmt.Sprintf(`CREATE TABLE %s (
		id TEXT PRIMARY KEY, user_id TEXT, subject_id TEXT NOT NULL, kind TEXT NOT NULL, status TEXT NOT NULL,
		active_key TEXT NOT NULL UNIQUE, failure_code TEXT NOT NULL DEFAULT '', file_path TEXT NOT NULL DEFAULT '',
		file_size INTEGER NOT NULL DEFAULT 0, created_at TIMESTAMP NOT NULL, updated_at TIMESTAMP NOT NULL,
		claimed_at TIMESTAMP, claimed_by TEXT NOT NULL DEFAULT '', attempts INTEGER NOT NULL DEFAULT 0,
		expires_at TIMESTAMP, cooling_off_until TIMESTAMP, terminal_at TIMESTAMP,
		status_capability_hash TEXT NOT NULL DEFAULT '', status_capability_consumed_at TIMESTAMP,
		status_capability_expires_at TIMESTAMP)`, legacyRequest)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecR(fmt.Sprintf(`INSERT INTO %s (user_id, subject_id, created_at) VALUES (?, ?, ?)`, legacySubject), "legacy-user", "opaque-legacy-ref", now.Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecR(fmt.Sprintf(`INSERT INTO %s (id, user_id, subject_id, kind, status, active_key, created_at, updated_at, cooling_off_until) VALUES (?, ?, ?, 'deletion', 'queued', ?, ?, ?, ?)`, legacyRequest), "legacy-request", "legacy-user", "opaque-legacy-ref", "legacy-user:deletion", db.BindTime(now), db.BindTime(now), db.BindTime(now.Add(24*time.Hour))); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := db.EnsureUserComplianceRequestSchema(); err != nil {
			t.Fatalf("ensure canonical privacy schema: %v", err)
		}
	}
	var requestCount, subjectCount int
	if err := db.QueryRowR(`SELECT COUNT(*) FROM privacy_requests WHERE id = ? AND kind = 'delete' AND subject_ref = ?`, "legacy-request", "opaque-legacy-ref").Scan(&requestCount); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowR(`SELECT COUNT(*) FROM privacy_subjects WHERE user_id = ? AND subject_ref = ?`, "legacy-user", "opaque-legacy-ref").Scan(&subjectCount); err != nil {
		t.Fatal(err)
	}
	if requestCount != 1 || subjectCount != 1 {
		t.Fatalf("migration counts request=%d subject=%d", requestCount, subjectCount)
	}
}

func TestPrivacySchemaMigratesLegacySubjectsWithoutLegacyRequests(t *testing.T) {
	db := newTestDB(t)
	legacySubject := complianceUserTable(db, "privacy_subjects_legacy")
	if _, err := db.ExecR(fmt.Sprintf(`CREATE TABLE %s (user_id TEXT PRIMARY KEY, subject_id TEXT NOT NULL UNIQUE, created_at TIMESTAMP NOT NULL)`, legacySubject)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecR(fmt.Sprintf(`INSERT INTO %s (user_id, subject_id, created_at) VALUES (?, ?, ?)`, legacySubject), "legacy-user", "opaque-legacy-ref", db.BindTime(time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC))); err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureUserComplianceRequestSchema(); err != nil {
		t.Fatalf("ensure canonical privacy schema: %v", err)
	}
	var subjectCount int
	if err := db.QueryRowR(`SELECT COUNT(*) FROM privacy_subjects WHERE user_id = ? AND subject_ref = ?`, "legacy-user", "opaque-legacy-ref").Scan(&subjectCount); err != nil {
		t.Fatal(err)
	}
	if subjectCount != 1 {
		t.Fatalf("migrated subject count = %d, want 1", subjectCount)
	}
}

func TestUserDataRequestProofOwnershipAndCancellation(t *testing.T) {
	db := newTestDB(t)
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	ownerA := insertComplianceTestUser(t, db, "owner-a")
	ownerB := insertComplianceTestUser(t, db, "owner-b")
	proof := saveComplianceTestProof(t, db, ownerA, "binding-a", now.Add(15*time.Minute))
	created, err := db.RequestUserDataExport(context.Background(), ownerA, proof, "binding-a", now)
	if err != nil {
		t.Fatalf("create export request: %v", err)
	}
	if _, err := db.RequestUserDataExport(context.Background(), ownerA, proof, "binding-a", now); !errors.Is(err, ErrUserDataRequestProof) {
		t.Fatalf("replayed identity proof was accepted: %v", err)
	}
	if request, err := db.GetUserDataRequest(created.Request.ID, ownerB); err == nil || request != nil {
		t.Fatalf("another account read a request: request=%#v err=%v", request, err)
	}
	duplicateProof := saveComplianceTestProof(t, db, ownerA, "binding-a", now.Add(15*time.Minute))
	duplicate, err := db.RequestUserDataExport(context.Background(), ownerA, duplicateProof, "binding-a", now.Add(time.Minute))
	if err != nil || !duplicate.Reused || duplicate.Request.ID != created.Request.ID {
		t.Fatalf("duplicate active export was not reused: result=%#v err=%v", duplicate, err)
	}

	delProof := saveComplianceTestProof(t, db, ownerA, "binding-a", now.Add(15*time.Minute))
	deletion, err := db.RequestUserDataDeletion(context.Background(), ownerA, delProof, "binding-a", now)
	if err != nil {
		t.Fatalf("create deletion request: %v", err)
	}
	cancelProof := saveComplianceTestProof(t, db, ownerA, "binding-a", now.Add(2*time.Hour))
	cancelled, err := db.CancelUserDataDeletion(context.Background(), deletion.Request.ID, ownerA, cancelProof, "binding-a", now.Add(time.Hour))
	if err != nil || !cancelled {
		t.Fatalf("cancel queued deletion: cancelled=%v err=%v", cancelled, err)
	}
	if _, consumed, err := db.ConsumeUserDeletionStatusCapability(context.Background(), deletion.Request.ID, deletion.Capability, now.Add(2*time.Hour)); err != nil || !consumed {
		t.Fatalf("consume cancelled deletion capability: consumed=%v err=%v", consumed, err)
	}
}

func TestPrivacyWorkerRecoveryAndExportRetention(t *testing.T) {
	db := newTestDB(t)
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	userID := insertComplianceTestUser(t, db, "worker-user")
	for i := 0; i < userDataRequestMaxAttempts; i++ {
		proof := saveComplianceTestProof(t, db, userID, "binding", now.Add(15*time.Minute))
		if _, err := db.RequestUserDataExport(context.Background(), userID, proof, "binding", now.Add(time.Duration(i)*time.Second)); err != nil && i == 0 {
			t.Fatalf("create export request: %v", err)
		}
		jobs, err := db.ClaimPrivacyRequests(context.Background(), "worker", now.Add(time.Duration(i)*time.Second), 1)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("claim attempt %d: jobs=%d err=%v", i+1, len(jobs), err)
		}
		if recovered, err := db.RecoverAbandonedPrivacyRequests(context.Background(), now.Add(time.Duration(i)*time.Second+16*time.Minute)); err != nil || recovered != 1 {
			t.Fatalf("recover attempt %d: count=%d err=%v", i+1, recovered, err)
		}
	}
	request, err := db.GetUserDataRequest(jobsRequestID(t, db), userID)
	if err != nil || request.Status != UserDataRequestFailed || request.FailureCode != "worker_lost" || request.Attempts != 3 {
		t.Fatalf("exhausted request state: request=%#v err=%v", request, err)
	}

	proof := saveComplianceTestProof(t, db, userID, "binding", now.Add(2*time.Hour))
	ready, err := db.RequestUserDataExport(context.Background(), userID, proof, "binding", now.Add(time.Hour))
	if err != nil {
		t.Fatalf("create second export: %v", err)
	}
	jobs, err := db.ClaimPrivacyRequests(context.Background(), "worker", now.Add(time.Hour), 1)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("claim second export: jobs=%d err=%v", len(jobs), err)
	}
	if err := db.MarkUserExportReady(context.Background(), ready.Request.ID, "worker", "/encrypted/export", 42, now.Add(time.Hour)); err != nil {
		t.Fatalf("mark export ready: %v", err)
	}
	files, err := db.ListExpiredUserExports(now.Add(8*24*time.Hour), 10)
	if err != nil || len(files) != 1 || files[0].RequestID != ready.Request.ID {
		t.Fatalf("list expired export: files=%#v err=%v", files, err)
	}
	if err := db.MarkUserExportExpired(context.Background(), ready.Request.ID, now.Add(8*24*time.Hour)); err != nil {
		t.Fatalf("mark export expired: %v", err)
	}
	if deleted, err := db.DeleteTerminalUserDataRequests(context.Background(), now.Add(31*24*time.Hour)); err != nil || deleted != 2 {
		t.Fatalf("delete terminal request metadata: deleted=%d err=%v", deleted, err)
	}
}

func TestUserDataDeletionCallbackRollbackMarksFailure(t *testing.T) {
	db := newTestDB(t)
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	userID := insertComplianceTestUser(t, db, "rollback-user")
	proof := saveComplianceTestProof(t, db, userID, "binding", now.Add(time.Hour))
	created, err := db.RequestUserDataDeletion(context.Background(), userID, proof, "binding", now)
	if err != nil {
		t.Fatalf("create deletion: %v", err)
	}
	jobs, err := db.ClaimPrivacyRequests(context.Background(), "worker", now.Add(24*time.Hour), 1)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("claim deletion: jobs=%d err=%v", len(jobs), err)
	}
	wantErr := errors.New("delete failed")
	err = db.CompleteUserDataDeletion(context.Background(), created.Request.ID, "worker", func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM users WHERE id = ?`, userID); err != nil {
			return err
		}
		return wantErr
	}, now.Add(25*time.Hour))
	if !errors.Is(err, wantErr) {
		t.Fatalf("callback failure not returned: %v", err)
	}
	var exists int
	if err := db.QueryRowR(`SELECT COUNT(*) FROM users WHERE id = ?`, userID).Scan(&exists); err != nil || exists != 1 {
		t.Fatalf("user deletion did not roll back: count=%d err=%v", exists, err)
	}
	request, err := db.getUserDataRequest(`id = ?`, created.Request.ID)
	if err != nil || request.Status != UserDataRequestFailed || request.FailureCode != "deletion_failed" {
		t.Fatalf("failure state missing: request=%#v err=%v", request, err)
	}
}

func TestCountUserDataExportsSinceUsesAccountAndTimeWindow(t *testing.T) {
	db := newTestDB(t)
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	userID := insertComplianceTestUser(t, db, "export-count-user")
	otherID := insertComplianceTestUser(t, db, "export-count-other")
	for i, row := range []struct {
		userID string
		at     time.Time
	}{
		{userID, now.Add(-time.Hour + time.Second)},
		{userID, now.Add(-time.Hour - time.Second)},
		{otherID, now},
	} {
		if _, err := db.ExecR(`INSERT INTO privacy_requests (id, user_id, subject_ref, kind, status, active_key, run_after, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, fmt.Sprintf("export-count-%d", i), row.userID, "subject", storedPrivacyKind(UserDataRequestExport), UserDataRequestCompleted, fmt.Sprintf("active-%d", i), row.at.Unix(), row.at.Unix(), row.at.Unix()); err != nil {
			t.Fatalf("insert export row %d: %v", i, err)
		}
	}
	count, err := db.CountUserDataExportsSince(userID, now.Add(-time.Hour))
	if err != nil || count != 1 {
		t.Fatalf("recent export count = %d, err=%v; want 1", count, err)
	}
}

func insertComplianceTestUser(t *testing.T, db *DB, userID string) string {
	t.Helper()
	return createAccountIDTestUser(t, db, userID, userID, userID+"@example.invalid", "hash")
}

var complianceTestProofCounter atomic.Uint64

func saveComplianceTestProof(t *testing.T, db *DB, userID, binding string, expires time.Time) string {
	t.Helper()
	proof := fmt.Sprintf("%064x", complianceTestProofCounter.Add(1))
	if _, err := db.ExecR(`INSERT INTO reauth_proofs (id, user_id, binding, expires_at) VALUES (?, ?, ?, ?)`, complianceTokenHash(proof), userID, binding, db.BindTime(expires)); err != nil {
		t.Fatalf("insert proof: %v", err)
	}
	return proof
}

func jobsRequestID(t *testing.T, db *DB) string {
	t.Helper()
	var id string
	if err := db.queryComplianceUserRow(`SELECT id FROM privacy_requests WHERE kind = ? ORDER BY created_at ASC, id ASC LIMIT 1`, UserDataRequestExport).Scan(&id); err != nil {
		t.Fatalf("load request ID: %v", err)
	}
	return id
}
