package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/notify"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestQueueContactWebhooksUsesRoleFallbackAndSummaryPayload(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("connect test database: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	if err := db.EnsureContactWebhookSchema(); err != nil {
		t.Fatalf("ensure webhook schema: %v", err)
	}
	cfg := &config.Config{}
	cfg.Server.Contact.Admin.Webhooks = map[string]string{"generic": "https://hooks.example.invalid/admin"}
	cfg.Server.Contact.Admin.Secrets = map[string]string{"generic": strings.Repeat("a", 64)}
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	event := notify.WebhookEvent{
		Role: "security", Event: "security.report_received", Subject: "submitted text",
		Body: "private report body", Severity: "warning", Timestamp: now,
		ProjectName: "cassocial", ProjectVersion: "test", AppURL: "https://cassocial.example",
		TrackingID: "sec_1234567890abcdef", Component: "web",
	}
	queued, err := QueueContactWebhooks(db, cfg, event, now)
	if err != nil || queued != 1 {
		t.Fatalf("queue security webhooks = %d, %v; want one fallback", queued, err)
	}
	deliveries, err := db.ClaimContactWebhooks(now, time.Minute, 10)
	if err != nil || len(deliveries) != 1 {
		t.Fatalf("claim security webhook = %#v, %v", deliveries, err)
	}
	if deliveries[0].Role != "admin" || deliveries[0].Transport != "generic" {
		t.Fatalf("fallback target = %s.%s, want admin.generic", deliveries[0].Role, deliveries[0].Transport)
	}
	var got notify.WebhookEvent
	if err := json.Unmarshal(deliveries[0].Payload, &got); err != nil {
		t.Fatalf("decode webhook payload: %v", err)
	}
	if strings.Contains(string(deliveries[0].Payload), "private report body") || strings.Contains(string(deliveries[0].Payload), "submitted text") {
		t.Fatalf("webhook payload contains submitted report content: %s", deliveries[0].Payload)
	}
	if got.TrackingID != event.TrackingID || !strings.Contains(got.Body, "--maintenance security export") {
		t.Fatalf("security webhook summary = %#v", got)
	}
}

func TestQueueContactWebhooksAppliesPrivacySummaryToAbuseEvents(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("connect test database: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	if err := db.EnsureContactWebhookSchema(); err != nil {
		t.Fatalf("ensure webhook schema: %v", err)
	}
	cfg := &config.Config{}
	cfg.Server.Contact.Abuse.Webhooks = map[string]string{"generic": "https://hooks.example.invalid/abuse"}
	cfg.Server.Contact.Abuse.Secrets = map[string]string{"generic": strings.Repeat("b", 64)}
	now := time.Now().UTC().Truncate(time.Second)
	event := notify.WebhookEvent{Role: "abuse", Event: "contact.abuse", Subject: "report subject", Body: "report body with private email", Severity: "warning", Timestamp: now}
	if queued, err := QueueContactWebhooks(db, cfg, event, now); err != nil || queued != 1 {
		t.Fatalf("queue abuse webhook = %d, %v", queued, err)
	}
	deliveries, err := db.ClaimContactWebhooks(now, time.Minute, 10)
	if err != nil || len(deliveries) != 1 {
		t.Fatalf("claim abuse webhook = %#v, %v", deliveries, err)
	}
	if strings.Contains(string(deliveries[0].Payload), "report body") || strings.Contains(string(deliveries[0].Payload), "private email") {
		t.Fatalf("abuse webhook payload contains contact/report content: %s", deliveries[0].Payload)
	}
}
