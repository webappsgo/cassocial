package store

import (
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestCleanupExpiredPreviousSecrets(t *testing.T) {
	db := newTestDB(t)
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	if err := db.PutAppSecretsAtomic(map[string]string{
		"cookie_signing_key_previous":       "old-cookie",
		"cookie_signing_key_previous_until": now.Add(-time.Second).Format(time.RFC3339),
		"csrf_token_secret_previous":        "old-csrf",
		"csrf_token_secret_previous_until":  now.Add(time.Hour).Format(time.RFC3339),
		"installation_secret":               "current-installation",
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.CleanupExpiredPreviousSecrets(now); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"cookie_signing_key_previous", "cookie_signing_key_previous_until"} {
		if _, err := db.GetAppSecret(name); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("%s error = %v, want no row", name, err)
		}
	}
	for _, name := range []string{"csrf_token_secret_previous", "csrf_token_secret_previous_until", "installation_secret"} {
		if _, err := db.GetAppSecret(name); err != nil {
			t.Fatalf("%s should remain: %v", name, err)
		}
	}
}

func TestAppSecretVersionsAdvanceOnlyWhenValuesChange(t *testing.T) {
	db := newTestDB(t)
	if err := db.SetAppSecret("installation_secret", "first"); err != nil {
		t.Fatal(err)
	}
	version, err := db.GetAppSecretVersion("installation_secret")
	if err != nil || version != 1 {
		t.Fatalf("initial version = %d, %v; want 1", version, err)
	}
	if err := db.SetAppSecret("installation_secret", "first"); err != nil {
		t.Fatal(err)
	}
	version, err = db.GetAppSecretVersion("installation_secret")
	if err != nil || version != 1 {
		t.Fatalf("unchanged version = %d, %v; want 1", version, err)
	}
	if err := db.PutAppSecretsAtomic(map[string]string{"installation_secret": "second"}); err != nil {
		t.Fatal(err)
	}
	version, err = db.GetAppSecretVersion("installation_secret")
	if err != nil || version != 2 {
		t.Fatalf("rotated version = %d, %v; want 2", version, err)
	}
}

func TestEnsureAppSecretsTableAddsVersionToLegacyTable(t *testing.T) {
	handle, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = handle.Close() }()
	if _, err := handle.Exec(`CREATE TABLE app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := handle.Exec(`INSERT INTO app_secrets (name, value, updated_at) VALUES ('installation_secret', 'kept', '2026-12-21T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	db := &DB{writeDB: handle, Driver: "sqlite"}
	if err := db.EnsureAppSecretsTable(); err != nil {
		t.Fatal(err)
	}
	value, err := db.GetAppSecret("installation_secret")
	if err != nil || value != "kept" {
		t.Fatalf("legacy secret = %q, %v; want preserved value", value, err)
	}
	version, err := db.GetAppSecretVersion("installation_secret")
	if err != nil || version != 1 {
		t.Fatalf("legacy version = %d, %v; want 1", version, err)
	}
}
