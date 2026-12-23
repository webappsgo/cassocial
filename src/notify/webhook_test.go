package notify

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestWebhookAdapterPayloads(t *testing.T) {
	event := WebhookEvent{Role: "admin", Event: "admin.backup_failed", Subject: "Backup failed", Body: "See admin panel", Severity: "critical", Timestamp: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), ProjectName: "cassocial", ProjectVersion: "1.2.3", AppURL: "https://cassocial.example", TrackingID: "sec_123"}
	cases := []struct {
		name        string
		url         string
		contentType string
		check       func(t *testing.T, body []byte, target *url.URL)
	}{
		{"discord", "https://discord.example/hook", "application/json", func(t *testing.T, body []byte, _ *url.URL) {
			var value map[string]string
			if err := json.Unmarshal(body, &value); err != nil || value["username"] != "cassocial" || !strings.Contains(value["content"], "Backup failed") {
				t.Fatalf("discord payload = %s, error %v", body, err)
			}
		}},
		{"slack", "https://slack.example/hook", "application/json", func(t *testing.T, body []byte, _ *url.URL) {
			var value map[string]string
			if err := json.Unmarshal(body, &value); err != nil || !strings.Contains(value["text"], "Backup failed") {
				t.Fatalf("slack payload = %s, error %v", body, err)
			}
		}},
		{"mattermost", "https://mattermost.example/hook", "application/json", func(t *testing.T, body []byte, _ *url.URL) {
			var value map[string]string
			if err := json.Unmarshal(body, &value); err != nil || value["text"] == "" {
				t.Fatalf("mattermost payload = %s, error %v", body, err)
			}
		}},
		{"generic", "https://generic.example/hook", "application/json", func(t *testing.T, body []byte, _ *url.URL) {
			var value map[string]any
			if err := json.Unmarshal(body, &value); err != nil || value["timestamp"] != "2026-01-02T03:04:05Z" || value["tracking_id"] != "sec_123" {
				t.Fatalf("generic payload = %s, error %v", body, err)
			}
		}},
		{"pushover", "https://api.pushover.net/1/messages.json?user=user-key&token=app-token", "application/x-www-form-urlencoded", func(t *testing.T, body []byte, _ *url.URL) {
			form, err := url.ParseQuery(string(body))
			if err != nil || form.Get("priority") != "1" || form.Get("user") != "user-key" || form.Get("token") != "app-token" {
				t.Fatalf("pushover payload = %s, error %v", body, err)
			}
		}},
		{"gotify", "https://gotify.example?token=app-token", "application/json", func(t *testing.T, body []byte, target *url.URL) {
			var value map[string]any
			if err := json.Unmarshal(body, &value); err != nil || value["priority"] != float64(8) || target.Path != "/message" || target.Query().Get("token") != "app-token" {
				t.Fatalf("gotify target=%s payload=%s error=%v", target, body, err)
			}
		}},
		{"telegram", "https://api.telegram.org/bot123/sendMessage?chat_id=42", "application/x-www-form-urlencoded", func(t *testing.T, body []byte, target *url.URL) {
			if len(body) != 0 || target.Query().Get("chat_id") != "42" || !strings.Contains(target.Query().Get("text"), "Backup failed") {
				t.Fatalf("telegram target=%s body=%q", target, body)
			}
		}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			target, err := url.Parse(test.url)
			if err != nil {
				t.Fatal(err)
			}
			requestURL, body, contentType, err := buildWebhookRequest(test.name, target, event)
			if err != nil || contentType != test.contentType {
				t.Fatalf("buildWebhookRequest content type=%q error=%v", contentType, err)
			}
			requestTarget, err := url.Parse(requestURL)
			if err != nil {
				t.Fatal(err)
			}
			test.check(t, body, requestTarget)
		})
	}
}

func TestSecurityReportWebhookIsSummaryOnly(t *testing.T) {
	event := WebhookEvent{Role: "security", Event: "security.report_received", Subject: "attacker@example.test secret report", Body: "sensitive report body https://private.example", Severity: "critical", Timestamp: time.Now(), ProjectName: "cassocial", TrackingID: "sec_123", Component: "web/login"}
	summary := securityReportSummary(event)
	if strings.Contains(summary.Subject+summary.Body, "attacker@example.test") || strings.Contains(summary.Subject+summary.Body, "sensitive report body") || strings.Contains(summary.Subject+summary.Body, "https://") {
		t.Fatalf("security notification contains private data: %#v", summary)
	}
	if !strings.Contains(summary.Body, "sec_123") || !strings.Contains(summary.Body, "web/login") || !strings.Contains(summary.Body, "security export") {
		t.Fatalf("security summary is missing report reference: %q", summary.Body)
	}
}

func TestContactWebhookNormalizationDropsSubmittedContent(t *testing.T) {
	event := WebhookEvent{Role: "abuse", Event: "abuse.report_received", Subject: "private subject", Body: "private message sender@example.test https://target.example", Severity: "warning", Timestamp: time.Now(), ProjectName: "cassocial", TrackingID: "report-123"}
	normalized := NormalizeWebhookEvent(event)
	if strings.Contains(normalized.Subject+normalized.Body, "private") || strings.Contains(normalized.Subject+normalized.Body, "sender@example.test") || strings.Contains(normalized.Subject+normalized.Body, "https://") || normalized.TrackingID != "" {
		t.Fatalf("contact webhook contains submitted content: %#v", normalized)
	}
}

func TestFailureLogGateRateLimitsPerRoleAndTransport(t *testing.T) {
	gate := &FailureLogGate{}
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if !gate.Allow("admin", "generic", now) {
		t.Fatal("first failure was not allowed")
	}
	if gate.Allow("admin", "generic", now.Add(30*time.Second)) {
		t.Fatal("second failure inside one minute was allowed")
	}
	if !gate.Allow("security", "generic", now.Add(30*time.Second)) {
		t.Fatal("separate role was incorrectly rate-limited")
	}
	if !gate.Allow("admin", "generic", now.Add(time.Minute)) {
		t.Fatal("failure at one-minute boundary was not allowed")
	}
}

func TestWebhookRetryScheduleAndRetryAfter(t *testing.T) {
	want := []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour, 6 * time.Hour, 24 * time.Hour}
	for index, delay := range want {
		got, ok := NextWebhookRetry(index+1, 0)
		if !ok || got != delay {
			t.Errorf("retry %d = %s, %t; want %s", index+1, got, ok, delay)
		}
	}
	if _, ok := NextWebhookRetry(7, 0); ok {
		t.Fatal("retry schedule continued after final delay")
	}
	if got, ok := NextWebhookRetry(1, 2*time.Minute); !ok || got != 2*time.Minute {
		t.Fatalf("Retry-After delay = %s, %t", got, ok)
	}
}

func TestWebhookRetryClassificationExcludesPolicyAndCancellationErrors(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "DNS failure", err: errWebhookDNSFailure, want: true},
		{name: "timeout", err: context.DeadlineExceeded, want: true},
		{name: "private destination rejected", err: errWebhookTargetDenied, want: false},
		{name: "cancelled dispatch", err: context.Canceled, want: false},
		{name: "unclassified failure", err: errors.New("invalid address"), want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := isRetryableWebhookTransportError(test.err); got != test.want {
				t.Fatalf("isRetryableWebhookTransportError(%v) = %t, want %t", test.err, got, test.want)
			}
		})
	}
}

func TestWebhookIPValidationRejectsInternalRanges(t *testing.T) {
	for _, value := range []string{"127.0.0.1", "10.0.0.1", "192.168.1.1", "100.64.0.1", "100.127.255.254", "169.254.1.2", "::1", "fc00::1", "fe80::1"} {
		address, err := netip.ParseAddr(value)
		if err != nil {
			t.Fatal(err)
		}
		if publicWebhookIP(address) {
			t.Errorf("publicWebhookIP(%s) = true", value)
		}
	}
	publicAddress, err := netip.ParseAddr("100.128.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if !publicWebhookIP(publicAddress) {
		t.Errorf("publicWebhookIP(%s) = false; address is outside CGNAT range", publicAddress)
	}
}
