package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestBreachStoreCreateUpdateAndTimeline(t *testing.T) {
	db := newTestDB(t)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	created, err := db.CreateBreach(context.Background(), CreateBreachInput{
		ID: "breach-test-1", Severity: SeverityHigh, Type: "data exposure", Summary: "Access was detected", Description: "Internal investigation details", OccurredAt: now.Add(-time.Hour), DiscoveredAt: now,
		DetectedBy: "admin-1", DetectionMethod: "manual", AffectedData: []string{"email", "profile"}, AffectedCount: 12, Compliance: []string{"gdpr"}, NotifyDeadline: now.Add(24 * time.Hour), Actor: "admin-1", At: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if created.Status != BreachDetected || created.ID != "breach-test-1" {
		t.Fatalf("unexpected created breach: %+v", created)
	}
	status := BreachInvestigating
	note := "Access disabled and logs preserved"
	if err := db.UpdateBreach(context.Background(), created.ID, BreachDetected, BreachUpdate{Status: &status, Containment: &note}, "admin-1", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	got, err := db.GetBreach(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != BreachInvestigating || got.Containment != note || len(got.Timeline) != 2 {
		t.Fatalf("unexpected updated breach: %+v", got)
	}
	if got.Timeline[1].Event != "status_changed" {
		t.Fatalf("unexpected timeline event: %+v", got.Timeline[1])
	}
	if err := db.UpdateBreach(context.Background(), created.ID, BreachDetected, BreachUpdate{Containment: &note}, "admin-1", now.Add(2*time.Minute)); !errors.Is(err, ErrBreachConflict) {
		t.Fatalf("stale update error = %v, want conflict", err)
	}
	backward := BreachDetected
	if err := db.UpdateBreach(context.Background(), created.ID, BreachInvestigating, BreachUpdate{Status: &backward}, "admin-1", now.Add(3*time.Minute)); !errors.Is(err, ErrInvalidBreach) {
		t.Fatalf("backward update error = %v, want invalid breach", err)
	}
	resolved := BreachResolved
	if err := db.UpdateBreach(context.Background(), created.ID, BreachInvestigating, BreachUpdate{Status: &resolved}, "admin-1", now.Add(4*time.Minute)); err != nil {
		t.Fatal(err)
	}
	rootCause := "A credential was exposed"
	if err := db.UpdateBreach(context.Background(), created.ID, BreachResolved, BreachUpdate{RootCause: &rootCause}, "admin-1", now.Add(5*time.Minute)); !errors.Is(err, ErrInvalidBreach) {
		t.Fatalf("resolved breach edit error = %v, want invalid breach", err)
	}
}

func TestBreachStoreValidatesPersistenceInput(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	input := CreateBreachInput{Severity: SeverityCritical, Type: "unauthorized access", Summary: "Incident", Description: "Details", OccurredAt: now, DiscoveredAt: now, DetectedBy: "system", DetectionMethod: "automated", AffectedData: []string{"email"}, NotifyDeadline: now}
	if err := validateCreateBreach(input); err != nil {
		t.Fatalf("valid input rejected: %v", err)
	}
	input.AffectedCount = -1
	if err := validateCreateBreach(input); !errors.Is(err, ErrInvalidBreach) {
		t.Fatalf("negative affected count error = %v, want invalid breach", err)
	}
	long := make([]rune, 4001)
	for i := range long {
		long[i] = 'x'
	}
	status := BreachResolved
	note := string(long)
	if validBreachUpdate(BreachUpdate{Status: &status, RootCause: &note}) {
		t.Fatal("long breach note accepted")
	}
}

func TestBreachNotifyingDoesNotMarkNoticeSent(t *testing.T) {
	db := newTestDB(t)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	created, err := db.CreateBreach(context.Background(), CreateBreachInput{
		ID: "breach-notifying-test", Severity: SeverityHigh, Type: "data_exposure", Summary: "Notice lifecycle",
		Description: "Internal details", OccurredAt: now, DiscoveredAt: now, DetectedBy: "admin-1",
		DetectionMethod: "manual", AffectedData: []string{"email"}, NotifyDeadline: now.Add(time.Hour), Actor: "admin-1", At: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	status := BreachNotifying
	if err := db.UpdateBreach(context.Background(), created.ID, BreachDetected, BreachUpdate{Status: &status}, "admin-1", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	updated, err := db.GetBreach(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.NotifiedAt != nil || len(updated.Timeline) != 2 || updated.Timeline[1].Event != "status_changed" {
		t.Fatalf("queued notice was recorded as delivered: %#v", updated)
	}
}

func TestReconcileBreachNotificationMarkersRepairsInterruptedDeliveryWrite(t *testing.T) {
	db := newTestDB(t)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	created, err := db.CreateBreach(context.Background(), CreateBreachInput{
		ID: "breach-marker-recovery", Severity: SeverityHigh, Type: "data_exposure", Summary: "Notice recovery",
		Description: "Internal details", OccurredAt: now, DiscoveredAt: now, DetectedBy: "admin-1",
		DetectionMethod: "manual", AffectedData: []string{"email"}, NotifyDeadline: now.Add(time.Hour), Actor: "admin-1", At: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	sentAt := now.Add(2 * time.Hour)
	if _, err := db.ExecR(`INSERT INTO breach_notifications (breach_id, user_id, status, queued_at, sent_at) VALUES (?, ?, 'sent', ?, ?)`, created.ID, "private-user-reference", now.Unix(), sentAt.Unix()); err != nil {
		t.Fatal(err)
	}
	if err := db.ReconcileBreachNotificationMarkers(context.Background()); err != nil {
		t.Fatalf("reconcile sent notification marker: %v", err)
	}
	updated, err := db.GetBreach(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.NotifiedAt == nil || !updated.NotifiedAt.Equal(sentAt) || len(updated.Timeline) != 2 || updated.Timeline[1].Event != "late_notice" {
		t.Fatalf("reconciled breach notification = %#v", updated)
	}
	if err := db.ReconcileBreachNotificationMarkers(context.Background()); err != nil {
		t.Fatalf("repeat reconciliation: %v", err)
	}
	updated, err = db.GetBreach(created.ID)
	if err != nil || len(updated.Timeline) != 2 {
		t.Fatalf("repeated reconciliation duplicated timeline: %#v, %v", updated, err)
	}
}

func TestCalculateBreachNotifyDeadlineUsesStrictestWindow(t *testing.T) {
	discovered := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name      string
		severity  Severity
		standards []string
		want      time.Time
	}{
		{name: "critical immediate", severity: SeverityCritical, standards: []string{"gdpr"}, want: discovered},
		{name: "high severity", severity: SeverityHigh, standards: []string{"gdpr", "hipaa"}, want: discovered.Add(24 * time.Hour)},
		{name: "medium gdpr", severity: SeverityMedium, standards: []string{"gdpr"}, want: discovered.Add(72 * time.Hour)},
		{name: "low gdpr", severity: SeverityLow, standards: []string{"gdpr", "lgpd"}, want: discovered.Add(72 * time.Hour)},
		{name: "low hipaa", severity: SeverityLow, standards: []string{"hipaa"}, want: discovered.Add(7 * 24 * time.Hour)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := CalculateBreachNotifyDeadline(discovered, test.severity, test.standards)
			if err != nil {
				t.Fatal(err)
			}
			if !got.Equal(test.want) {
				t.Fatalf("deadline = %s, want %s", got, test.want)
			}
		})
	}
}

func TestBreachAffectedSummaryReturnsAggregatesOnly(t *testing.T) {
	db := newTestDB(t)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	created, err := db.CreateBreach(context.Background(), CreateBreachInput{
		ID: "breach-summary-1", Severity: SeverityMedium, Type: "data exposure", Summary: "Incident", Description: "Details",
		OccurredAt: now.Add(-time.Hour), DiscoveredAt: now, DetectedBy: "system", DetectionMethod: "automated",
		AffectedData: []string{"email"}, AffectedCount: 8, Compliance: []string{}, NotifyDeadline: now.Add(72 * time.Hour), At: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	for index, status := range []string{"queued", "queued", "sent", "failed"} {
		if _, err := db.ExecR(`INSERT INTO breach_notifications (breach_id, user_id, status, queued_at) VALUES (?, ?, ?, ?)`, created.ID, fmt.Sprintf("internal-user-%d", index), status, now.Unix()); err != nil {
			t.Fatal(err)
		}
	}

	summary, err := db.GetBreachAffectedSummary(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.AffectedCount != 8 || len(summary.AffectedData) != 1 || summary.AffectedData[0] != "email" {
		t.Fatalf("unexpected aggregate: %+v", summary)
	}
	if summary.Notifications != (BreachNotificationCounts{Queued: 2, Sent: 1, Failed: 1}) {
		t.Fatalf("unexpected notification counts: %+v", summary.Notifications)
	}
}

func TestSnapshotBreachNotificationsQueuesOnlyActiveVerifiedRecipientsOnce(t *testing.T) {
	db := newTestDB(t)
	verified := &User{Username: "breach-verified", Email: "verified@example.invalid", Role: "user", Status: "active", EmailVerified: true}
	if err := db.CreateUser(verified); err != nil {
		t.Fatal(err)
	}
	unverified := &User{Username: "breach-unverified", Email: "unverified@example.invalid", Role: "user", Status: "active"}
	if err := db.CreateUser(unverified); err != nil {
		t.Fatal(err)
	}
	alternateEmail := &User{Username: "breach-notification-email", Email: "account@example.invalid", Role: "user", Status: "active"}
	if err := db.CreateUser(alternateEmail); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecR(`UPDATE users SET notification_email = ?, notification_email_verified = ? WHERE id = ?`, "alerts@example.invalid", true, alternateEmail.ID); err != nil {
		t.Fatal(err)
	}
	suspended := &User{Username: "breach-suspended", Email: "suspended@example.invalid", Role: "user", Status: "suspended", EmailVerified: true}
	if err := db.CreateUser(suspended); err != nil {
		t.Fatal(err)
	}
	disabled := &User{Username: "breach-disabled", Email: "disabled@example.invalid", Role: "user", Status: "active", EmailVerified: true}
	if err := db.CreateUser(disabled); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecR(`UPDATE users SET enabled = ? WHERE id = ?`, false, disabled.ID); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	if _, err := db.CreateBreach(context.Background(), CreateBreachInput{
		ID: "breach-notify-1", Severity: SeverityHigh, Type: "data exposure", Summary: "Incident", Description: "Details",
		OccurredAt: now.Add(-time.Hour), DiscoveredAt: now, DetectedBy: "admin-1", DetectionMethod: "manual",
		AffectedData: []string{"email"}, NotifyDeadline: now.Add(24 * time.Hour), At: now,
	}); err != nil {
		t.Fatal(err)
	}
	eligible, err := db.CountEligibleBreachNotificationRecipients("breach-notify-1")
	if err != nil || eligible != 2 {
		t.Fatalf("notification preview count = %d, %v; want 2", eligible, err)
	}
	queued, err := db.SnapshotBreachNotifications(context.Background(), "breach-notify-1", now)
	if err != nil {
		t.Fatal(err)
	}
	if queued != 2 {
		t.Fatalf("queued recipients = %d, want 2", queued)
	}
	eligible, err = db.CountEligibleBreachNotificationRecipients("breach-notify-1")
	if err != nil || eligible != 0 {
		t.Fatalf("notification preview after snapshot = %d, %v; want 0", eligible, err)
	}
	queued, err = db.SnapshotBreachNotifications(context.Background(), "breach-notify-1", now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if queued != 0 {
		t.Fatalf("second snapshot queued recipients = %d, want 0", queued)
	}
	var count int
	if err := db.queryComplianceUserRow(`SELECT COUNT(*) FROM breach_notifications WHERE breach_id = ?`, "breach-notify-1").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("notification rows = %d, want 2", count)
	}
	recipients, err := db.ListQueuedBreachNotifications(100)
	if err != nil || len(recipients) != 2 {
		t.Fatalf("queued notification recipients = %#v, %v", recipients, err)
	}
	addresses := map[string]bool{}
	for _, recipient := range recipients {
		addresses[recipient.Email] = true
		if recipient.BreachID != "breach-notify-1" || recipient.UserID == "" || recipient.Username == "" {
			t.Fatalf("incomplete private recipient record: %#v", recipient)
		}
	}
	if !addresses["verified@example.invalid"] || !addresses["alerts@example.invalid"] {
		t.Fatalf("notification worker recipients = %#v", addresses)
	}
	deadline := now.Add(24 * time.Hour)
	var failedUser string
	for _, recipient := range recipients {
		if recipient.Email == "verified@example.invalid" {
			failedUser = recipient.UserID
			if err := db.RecordBreachNotificationAttempt(context.Background(), recipient.BreachID, recipient.UserID, errors.New("mail unavailable"), now.Add(time.Hour)); err != nil {
				t.Fatalf("record failed notification: %v", err)
			}
			continue
		}
		if err := db.RecordBreachNotificationAttempt(context.Background(), recipient.BreachID, recipient.UserID, nil, deadline.Add(time.Second)); err != nil {
			t.Fatalf("record late notification: %v", err)
		}
	}
	recipients, err = db.ListQueuedBreachNotifications(100)
	if err != nil || len(recipients) != 0 {
		t.Fatalf("queued recipients after terminal failure = %#v, %v", recipients, err)
	}
	summary, err := db.GetBreachAffectedSummary("breach-notify-1")
	if err != nil || summary.Notifications != (BreachNotificationCounts{Sent: 1, Failed: 1}) {
		t.Fatalf("delivered notification aggregate = %#v, %v", summary, err)
	}
	if err := db.RecordBreachNotificationAttempt(context.Background(), "breach-notify-1", failedUser, nil, deadline.Add(2*time.Minute)); err != nil {
		t.Fatalf("ignore a repeated attempt after terminal failure: %v", err)
	}
	summary, err = db.GetBreachAffectedSummary("breach-notify-1")
	if err != nil || summary.Notifications != (BreachNotificationCounts{Sent: 1, Failed: 1}) {
		t.Fatalf("notification aggregate changed after terminal failure = %#v, %v", summary, err)
	}
	breach, err := db.GetBreach("breach-notify-1")
	if err != nil || breach.NotifiedAt == nil || !breach.NotifiedAt.Equal(deadline.Add(time.Second)) {
		t.Fatalf("breach notification time = %#v, %v", breach, err)
	}
	if len(breach.Timeline) != 2 || breach.Timeline[1].Event != "late_notice" {
		t.Fatalf("notification timeline = %#v", breach.Timeline)
	}
}
