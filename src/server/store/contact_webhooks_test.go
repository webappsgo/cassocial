package store

import (
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/notify"
)

func TestContactWebhookOutboxClaimsRetriesAndCompletes(t *testing.T) {
	db := newTestDB(t)
	if err := db.EnsureContactWebhookSchema(); err != nil {
		t.Fatalf("EnsureContactWebhookSchema: %v", err)
	}
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	payload, err := notify.EncodeWebhookEvent(notify.WebhookEvent{Role: "admin", Event: "admin.backup_failed", Subject: "summary", Body: "backup task failed", Severity: "critical", Timestamp: now, ProjectName: "cassocial", ProjectVersion: "devel", AppURL: "https://cassocial.example"})
	if err != nil {
		t.Fatal(err)
	}
	id, err := db.QueueContactWebhook("admin", "generic", "admin.backup_failed", payload, now)
	if err != nil {
		t.Fatalf("QueueContactWebhook: %v", err)
	}
	if len(id) != 36 || id[14] != '7' || id[19] != '8' && id[19] != '9' && id[19] != 'a' && id[19] != 'b' {
		t.Fatalf("delivery ID %q is not UUID v7", id)
	}
	claimed, err := db.ClaimContactWebhooks(now, time.Minute, 10)
	if err != nil {
		t.Fatalf("ClaimContactWebhooks: %v", err)
	}
	if len(claimed) != 1 || claimed[0].ID != id || claimed[0].Attempt != 1 || claimed[0].Role != "admin" || claimed[0].Transport != "generic" {
		t.Fatalf("claimed delivery = %#v", claimed)
	}
	if again, err := db.ClaimContactWebhooks(now.Add(30*time.Second), time.Minute, 10); err != nil || len(again) != 0 {
		t.Fatalf("claim during lease = %#v, %v", again, err)
	}
	next := now.Add(2 * time.Minute)
	if err := db.RetryContactWebhook(id, 1, "temporary failure", next); err != nil {
		t.Fatalf("RetryContactWebhook: %v", err)
	}
	if due, err := db.ClaimContactWebhooks(now.Add(time.Minute), time.Minute, 10); err != nil || len(due) != 0 {
		t.Fatalf("early retry claim = %#v, %v", due, err)
	}
	retry, err := db.ClaimContactWebhooks(next, time.Minute, 10)
	if err != nil || len(retry) != 1 || retry[0].Attempt != 2 {
		t.Fatalf("retry claim = %#v, %v", retry, err)
	}
	if err := db.CompleteContactWebhook(id, 2); err != nil {
		t.Fatalf("CompleteContactWebhook: %v", err)
	}
	if complete, err := db.ClaimContactWebhooks(next.Add(time.Hour), time.Minute, 10); err != nil || len(complete) != 0 {
		t.Fatalf("claim completed delivery = %#v, %v", complete, err)
	}
}

func TestContactWebhookOutboxRejectsOversizedPayload(t *testing.T) {
	db := newTestDB(t)
	if err := db.EnsureContactWebhookSchema(); err != nil {
		t.Fatalf("EnsureContactWebhookSchema: %v", err)
	}
	if _, err := db.QueueContactWebhook("admin", "generic", "admin.event", make([]byte, 64*1024+1), time.Now().UTC()); err == nil {
		t.Fatal("QueueContactWebhook accepted an oversized payload")
	}
}
