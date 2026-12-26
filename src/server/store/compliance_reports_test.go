package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestComplianceReportQueueClaimAndImmutableSnapshot(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 16, 0, 0, 0, time.UTC)
	queued, err := db.CreateComplianceReport(ctx, "gdpr", "admin-1", now)
	if err != nil {
		t.Fatalf("create report: %v", err)
	}
	if queued.State != ComplianceReportQueued || queued.Standard != "gdpr" || queued.RequestedBy != "admin-1" {
		t.Fatalf("queued report = %#v", queued)
	}
	if _, err := db.CreateComplianceReport(ctx, "hipaa", "admin-2", now); !errors.Is(err, ErrComplianceReportConflict) {
		t.Fatalf("second active report error = %v", err)
	}
	if _, err := db.CreateComplianceReport(ctx, "unknown", "admin-1", now); !errors.Is(err, ErrInvalidComplianceReport) {
		t.Fatalf("invalid standard error = %v", err)
	}
	if _, err := db.CreateComplianceReport(ctx, "", "", now); !errors.Is(err, ErrInvalidComplianceReport) {
		t.Fatalf("missing actor error = %v", err)
	}
	claimed, err := db.ClaimQueuedComplianceReports(ctx, now.Add(time.Minute), 10)
	if err != nil || len(claimed) != 1 || claimed[0].ID != queued.ID || claimed[0].State != ComplianceReportProcessing {
		t.Fatalf("claimed reports = %#v, err=%v", claimed, err)
	}
	if again, err := db.ClaimQueuedComplianceReports(ctx, now.Add(2*time.Minute), 10); err != nil || len(again) != 0 {
		t.Fatalf("second claim = %#v, err=%v", again, err)
	}
	snapshot := json.RawMessage(`{"id":"` + queued.ID + `","generated_at":"2026-12-25T16:01:00Z","standards":["gdpr"],"scores":{"gdpr":50},"findings":[]}`)
	hash, err := db.CompleteComplianceReport(ctx, queued.ID, snapshot, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("complete report: %v", err)
	}
	digest := sha256.Sum256(snapshot)
	if hash != hex.EncodeToString(digest[:]) {
		t.Fatalf("report hash = %q", hash)
	}
	ready, err := db.GetComplianceReport(ctx, queued.ID)
	if err != nil || ready.State != ComplianceReportReady || ready.SHA256 != hash || string(ready.Snapshot) != string(snapshot) || !ready.AuditPending {
		t.Fatalf("ready report = %#v, err=%v", ready, err)
	}
	changedSnapshot := json.RawMessage(`{"id":"` + queued.ID + `","generated_at":"2026-12-25T16:02:00Z","standards":["gdpr"],"scores":{"gdpr":100},"findings":[]}`)
	if _, err := db.CompleteComplianceReport(ctx, queued.ID, changedSnapshot, now.Add(2*time.Minute)); !errors.Is(err, ErrComplianceReportConflict) {
		t.Fatalf("attempt to replace immutable snapshot error = %v", err)
	}
	stillReady, err := db.GetComplianceReport(ctx, queued.ID)
	if err != nil || string(stillReady.Snapshot) != string(snapshot) {
		t.Fatalf("snapshot changed after conflict = %#v, err=%v", stillReady, err)
	}
	pending, err := db.PendingComplianceReportAudits(ctx, 10)
	if err != nil || len(pending) != 1 || pending[0].ID != queued.ID {
		t.Fatalf("pending audit reports = %#v, err=%v", pending, err)
	}
	if err := db.MarkComplianceReportAuditComplete(ctx, queued.ID); err != nil {
		t.Fatalf("complete audit marker: %v", err)
	}
	if pending, err = db.PendingComplianceReportAudits(ctx, 10); err != nil || len(pending) != 0 {
		t.Fatalf("completed audit marker remains: %#v, err=%v", pending, err)
	}
}

func TestComplianceReportRecoveryAndFailure(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 17, 0, 0, 0, time.UTC)
	stale, err := db.CreateComplianceReport(ctx, "", "admin-2", now)
	if err != nil {
		t.Fatalf("create stale report: %v", err)
	}
	claimed, err := db.ClaimQueuedComplianceReports(ctx, now.Add(time.Minute), 10)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim report: %#v, err=%v", claimed, err)
	}
	if count, err := db.RecoverAbandonedComplianceReports(ctx, now.Add(5*time.Minute), 10*time.Minute); err != nil || count != 0 {
		t.Fatalf("premature recovery count=%d, err=%v", count, err)
	}
	if count, err := db.RecoverAbandonedComplianceReports(ctx, now.Add(12*time.Minute), 10*time.Minute); err != nil || count != 1 {
		t.Fatalf("stale recovery count=%d, err=%v", count, err)
	}
	recovered, err := db.GetComplianceReport(ctx, stale.ID)
	if err != nil || recovered.State != ComplianceReportQueued || recovered.StartedAt != nil {
		t.Fatalf("recovered report = %#v, err=%v", recovered, err)
	}
	claimed, err = db.ClaimQueuedComplianceReports(ctx, now.Add(13*time.Minute), 10)
	if err != nil || len(claimed) != 1 || claimed[0].ID != stale.ID {
		t.Fatalf("reclaimed report = %#v, err=%v", claimed, err)
	}
	if err := db.FailComplianceReport(ctx, stale.ID, "evaluation_failed"); err != nil {
		t.Fatalf("fail report: %v", err)
	}
	failed, err := db.GetComplianceReport(ctx, stale.ID)
	if err != nil || failed.State != ComplianceReportFailed || failed.Error != "evaluation_failed" {
		t.Fatalf("failed report = %#v, err=%v", failed, err)
	}
	if err := db.FailComplianceReport(ctx, stale.ID, "Evaluation failed"); !errors.Is(err, ErrInvalidComplianceReport) {
		t.Fatalf("non-stable failure code error = %v", err)
	}
	if err := db.FailComplianceReport(ctx, "missing", "evaluation_failed"); !errors.Is(err, ErrComplianceReportNotFound) {
		t.Fatalf("missing report error = %v", err)
	}
}

func TestComplianceReportConcurrentCreateAllowsOneActive(t *testing.T) {
	db := newTestDB(t)
	const requests = 8
	errorsByRequest := make(chan error, requests)
	var workers sync.WaitGroup
	for index := 0; index < requests; index++ {
		workers.Add(1)
		go func(index int) {
			defer workers.Done()
			_, err := db.CreateComplianceReport(context.Background(), "gdpr", fmt.Sprintf("admin-%d", index), time.Now().UTC())
			errorsByRequest <- err
		}(index)
	}
	workers.Wait()
	close(errorsByRequest)
	succeeded, conflicted := 0, 0
	for err := range errorsByRequest {
		switch {
		case err == nil:
			succeeded++
		case errors.Is(err, ErrComplianceReportConflict):
			conflicted++
		default:
			t.Errorf("concurrent create error = %v", err)
		}
	}
	if succeeded != 1 || conflicted != requests-1 {
		t.Fatalf("concurrent create outcomes: succeeded=%d conflicted=%d", succeeded, conflicted)
	}
}

func TestComplianceReportAuditMarkerMigrationIsIdempotent(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	if err := db.ensureComplianceReportAuditColumn(ctx); err != nil {
		t.Fatalf("ensure audit marker: %v", err)
	}
	if err := db.ensureComplianceReportAuditColumn(ctx); err != nil {
		t.Fatalf("repeat audit marker migration: %v", err)
	}
	if exists, err := db.complianceReportAuditColumnExists(); err != nil || !exists {
		t.Fatalf("audit marker exists=%t, err=%v", exists, err)
	}
}

func TestComplianceReportExpiresAfterSevenDaysAndCleanupWaitsForAudit(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	report, err := db.CreateComplianceReport(ctx, "gdpr", "admin-1", now)
	if err != nil {
		t.Fatalf("create report: %v", err)
	}
	if _, err := db.ClaimQueuedComplianceReports(ctx, now, 1); err != nil {
		t.Fatalf("claim report: %v", err)
	}
	if _, err := db.CompleteComplianceReport(ctx, report.ID, []byte(`{"id":"`+report.ID+`"}`), now); err != nil {
		t.Fatalf("complete report: %v", err)
	}
	ready, err := db.GetComplianceReport(ctx, report.ID)
	if err != nil || ready.ExpiresAt == nil || !ready.ExpiresAt.Equal(now.Add(7*24*time.Hour)) {
		t.Fatalf("report expiry = %#v, err=%v", ready, err)
	}
	if deleted, err := db.DeleteExpiredComplianceReports(ctx, now.Add(8*24*time.Hour)); err != nil || deleted != 0 {
		t.Fatalf("cleanup removed report before audit completion: deleted=%d err=%v", deleted, err)
	}
	if err := db.MarkComplianceReportAuditComplete(ctx, report.ID); err != nil {
		t.Fatalf("mark audit complete: %v", err)
	}
	deleted, err := db.DeleteExpiredComplianceReports(ctx, now.Add(8*24*time.Hour))
	if err != nil || deleted != 1 {
		t.Fatalf("cleanup deleted=%d err=%v", deleted, err)
	}
	if _, err := db.GetComplianceReport(ctx, report.ID); !errors.Is(err, ErrComplianceReportNotFound) {
		t.Fatalf("expired report lookup error = %v", err)
	}
}
