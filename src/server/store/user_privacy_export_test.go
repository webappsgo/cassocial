package store

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestBuildUserPrivacyExportIncludesOwnedDataAndExcludesCredentials(t *testing.T) {
	db := newTestDB(t)
	user := &User{
		ID: "privacy-export-user", Username: "privacyexport", Email: "privacyexport@example.invalid",
		PasswordHash: "must-not-export-password-hash", Role: "user", Status: "active",
	}
	if err := db.CreateUser(user); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	domain, err := db.CreateCustomDomain(t.Context(), CustomDomainOwnerUser, user.ID, "privacy-export.example", false, false, "user", user.ID, time.Now().UTC())
	if err != nil {
		t.Fatalf("CreateCustomDomain: %v", err)
	}
	if _, err := db.StoreTOTPSecret("user", user.ID, "must-not-export-totp-secret", "active", nil,
		[]byte("0123456789abcdef0123456789abcdef"), time.Now().UTC()); err != nil {
		t.Fatalf("StoreTOTPSecret: %v", err)
	}
	if _, err := db.ExecR(`INSERT INTO profiles (id, user_id, slug, display_name, avatar_url) VALUES (?, ?, ?, ?, ?)`,
		"privacy-export-profile", user.ID, "privacyexport", "Privacy Export", "https://example.invalid/avatar.png"); err != nil {
		t.Fatalf("insert profile: %v", err)
	}
	if _, err := db.ExecR(`INSERT INTO links (id, profile_id, title, url, position) VALUES (?, ?, ?, ?, ?)`,
		"privacy-export-link", "privacy-export-profile", "Example", "https://example.invalid", 1); err != nil {
		t.Fatalf("insert link: %v", err)
	}
	if _, err := db.ExecR(`INSERT INTO api_webhooks (id, user_id, name, url, secret, events) VALUES (?, ?, ?, ?, ?, ?)`,
		"privacy-export-webhook", user.ID, "Webhook", "https://user:credential@example.invalid/hook", "must-not-export-webhook-secret", "[]"); err != nil {
		t.Fatalf("insert webhook: %v", err)
	}
	if err := db.AppendUserConsents(t.Context(), user.ID, "policy-1", "account_update", map[string]bool{"analytics": false}, time.Now().UTC()); err != nil {
		t.Fatalf("AppendUserConsents: %v", err)
	}
	encoded, err := db.BuildUserPrivacyExport(user.ID, time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC))
	if err != nil {
		t.Fatalf("BuildUserPrivacyExport: %v", err)
	}
	var document map[string]any
	if err := json.Unmarshal(encoded, &document); err != nil {
		t.Fatalf("decode export: %v", err)
	}
	if document["format"] != float64(1) {
		t.Fatalf("export format=%v, want 1", document["format"])
	}
	account := document["account"].(map[string]any)
	if account["username"] != user.Username || account["email"] != user.Email {
		t.Fatalf("account fields=%v", account)
	}
	resources := document["resources"].(map[string]any)
	profiles := resources["profiles"].([]any)
	if len(profiles) != 1 || profiles[0].(map[string]any)["display_name"] != "Privacy Export" {
		t.Fatalf("profile rows=%v", profiles)
	}
	links := resources["links"].([]any)
	if len(links) != 1 || links[0].(map[string]any)["url"] != "https://example.invalid" {
		t.Fatalf("link rows=%v", links)
	}
	webhooks := resources["api_webhooks"].([]any)
	if len(webhooks) != 1 {
		t.Fatalf("webhook rows=%v", webhooks)
	}
	domains := resources["custom_domains"].([]any)
	if len(domains) != 1 || domains[0].(map[string]any)["domain"] != domain.Domain {
		t.Fatalf("custom domain rows=%v", domains)
	}
	for _, sensitive := range []string{"must-not-export-password-hash", "must-not-export-totp-secret", "must-not-export-webhook-secret", "credential@example.invalid"} {
		if strings.Contains(string(encoded), sensitive) {
			t.Fatalf("export contains sensitive value %q", sensitive)
		}
	}
	if strings.Contains(string(encoded), domain.VerificationToken) {
		t.Fatal("export contains a custom-domain verification token")
	}
	if !strings.Contains(string(encoded), "https://example.invalid/avatar.png") || !strings.Contains(string(encoded), "consent_history") {
		t.Fatalf("export omitted expected assets or consent history: %s", encoded)
	}
}
