package store

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestAdminEmailVerificationLifecycle(t *testing.T) {
	db := newTestDB(t)
	admin := newTestAdmin("email-flow", true)
	if err := db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	now := time.Now().UTC()
	tokenHash := strings.Repeat("a", 64)
	if err := db.SaveAdminEmailVerification(admin.ID, "updated@example.invalid", "account", "plaintext-token", now.Add(time.Hour)); err == nil {
		t.Fatal("SaveAdminEmailVerification accepted a non-hash token")
	}
	if valid, err := db.AdminEmailVerificationValid("", now); err != nil || valid {
		t.Fatalf("empty token validity = %t, %v; want false, nil", valid, err)
	}
	if err := db.SaveAdminEmailVerification(admin.ID, "updated@example.invalid", "account", tokenHash, now.Add(time.Hour)); err != nil {
		t.Fatalf("save account verification: %v", err)
	}
	settings, err := db.GetAdminEmailSettings(admin.ID)
	if err != nil {
		t.Fatalf("get pending email settings: %v", err)
	}
	if settings.AccountEmail != admin.Email || settings.AccountEmailVerified || settings.PendingAccountEmail != "updated@example.invalid" {
		t.Fatalf("pending account email settings = %+v", settings)
	}
	if valid, err := db.AdminEmailVerificationValid(tokenHash, now); err != nil || !valid {
		t.Fatalf("account token validity = %t, %v; want true, nil", valid, err)
	}
	if err := db.ApplyAdminEmailVerification(tokenHash, now); err != nil {
		t.Fatalf("apply account verification: %v", err)
	}
	if err := db.ApplyAdminEmailVerification(tokenHash, now); !errors.Is(err, ErrInvalidAdminEmailVerification) {
		t.Fatalf("replayed token error = %v; want invalid verification", err)
	}
	settings, err = db.GetAdminEmailSettings(admin.ID)
	if err != nil {
		t.Fatalf("get verified email settings: %v", err)
	}
	if settings.AccountEmail != "updated@example.invalid" || !settings.AccountEmailVerified {
		t.Fatalf("verified account email settings = %+v", settings)
	}
}

func TestAdminEmailSchemaMigrationPreservesExistingAdmins(t *testing.T) {
	db, err := Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	db.backupDir = t.TempDir()
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.ExecR(`CREATE TABLE server_admins (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		username TEXT UNIQUE NOT NULL,
		email TEXT UNIQUE NOT NULL,
		password_hash TEXT NOT NULL,
		role TEXT NOT NULL DEFAULT 'admin',
		is_primary BOOLEAN DEFAULT 0,
		two_factor_enabled BOOLEAN DEFAULT 0,
		two_factor_secret TEXT,
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		last_login TIMESTAMP
	)`); err != nil {
		t.Fatalf("create legacy admin schema: %v", err)
	}
	if _, err := db.ExecR(`INSERT INTO server_admins (username, email, password_hash) VALUES (?, ?, ?)`, "legacy-admin", "legacy@example.invalid", "hash"); err != nil {
		t.Fatalf("insert legacy admin: %v", err)
	}
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("migrate schema: %v", err)
	}
	settings, err := db.GetAdminEmailSettings("1")
	if err != nil {
		t.Fatalf("read migrated admin email settings: %v", err)
	}
	if settings.AccountEmail != "legacy@example.invalid" || settings.AccountEmailVerified || settings.NotificationEmail.Valid || settings.NotificationEmailVerified {
		t.Fatalf("migrated admin email settings = %+v", settings)
	}
}

func TestAdminNotificationEmailFallbackAndImmediateUpdate(t *testing.T) {
	db := newTestDB(t)
	admin := newTestAdmin("notification-email", true)
	if err := db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	now := time.Now().UTC()
	if err := db.UpdateAdminEmailImmediately(admin.ID, "alerts@example.invalid", "notification", now); err != nil {
		t.Fatalf("update notification email: %v", err)
	}
	settings, err := db.GetAdminEmailSettings(admin.ID)
	if err != nil {
		t.Fatalf("get notification email settings: %v", err)
	}
	if !settings.NotificationEmail.Valid || settings.NotificationEmail.String != "alerts@example.invalid" || !settings.NotificationEmailVerified {
		t.Fatalf("notification email settings = %+v", settings)
	}
	if err := db.RemoveAdminNotificationEmail(admin.ID, now.Add(time.Minute)); err != nil {
		t.Fatalf("remove notification email: %v", err)
	}
	settings, err = db.GetAdminEmailSettings(admin.ID)
	if err != nil {
		t.Fatalf("get fallback notification settings: %v", err)
	}
	if settings.NotificationEmail.Valid || settings.NotificationEmailVerified {
		t.Fatalf("notification email did not return to account fallback: %+v", settings)
	}
}

func TestAdminAccountEmailUniquenessIsCaseInsensitive(t *testing.T) {
	db := newTestDB(t)
	first := newTestAdmin("email-unique-1", false)
	second := newTestAdmin("email-unique-2", false)
	for _, admin := range []*ServerAdmin{first, second} {
		if err := db.CreateServerAdmin(admin); err != nil {
			t.Fatalf("create admin %q: %v", admin.Username, err)
		}
	}
	err := db.UpdateAdminEmailImmediately(second.ID, strings.ToUpper(first.Email), "account", time.Now().UTC())
	if !errors.Is(err, ErrUserEmailAlreadyInUse) {
		t.Fatalf("case-insensitive duplicate account email error = %v; want email conflict", err)
	}
}

func TestAdminProfileIdentityUpdatesAccountAndSessions(t *testing.T) {
	db := newTestDB(t)
	admin := newTestAdmin("profile-identity", true)
	if err := db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	now := time.Now().UTC()
	session := &WebSession{
		ID:           "profile-session",
		Token:        "profile-session-token",
		SubjectID:    admin.ID,
		SubjectType:  "admin",
		Username:     admin.Username,
		Role:         "admin",
		CreatedAt:    now,
		ExpiresAt:    now.Add(time.Hour),
		IPAddress:    "192.0.2.1",
		LastActivity: now,
	}
	if err := db.CreateWebSession(session); err != nil {
		t.Fatalf("create admin session: %v", err)
	}
	notificationEmail := sql.NullString{String: "alerts@example.invalid", Valid: true}
	changed, err := db.UpdateAdminProfileIdentity(admin.ID, admin.Username, "renamed-admin", "renamed@example.invalid", true, notificationEmail, true)
	if err != nil || !changed {
		t.Fatalf("update profile identity = %t, %v; want true, nil", changed, err)
	}
	var sessionUsername string
	if err := db.QueryRowR("SELECT username FROM admin_sessions WHERE id = ?", session.ID).Scan(&sessionUsername); err != nil {
		t.Fatalf("read updated admin session: %v", err)
	}
	if sessionUsername != "renamed-admin" {
		t.Fatalf("session username = %q, want renamed-admin", sessionUsername)
	}
	settings, err := db.GetAdminEmailSettings(admin.ID)
	if err != nil {
		t.Fatalf("read updated email settings: %v", err)
	}
	if settings.AccountEmail != "renamed@example.invalid" || !settings.AccountEmailVerified || !settings.NotificationEmail.Valid || settings.NotificationEmail.String != notificationEmail.String || !settings.NotificationEmailVerified {
		t.Fatalf("updated admin email settings = %+v", settings)
	}

	rollbackAdmin := newTestAdmin("profile-rollback", false)
	if err := db.CreateServerAdmin(rollbackAdmin); err != nil {
		t.Fatalf("create rollback admin: %v", err)
	}
	if _, err := db.ExecR("DROP TABLE admin_sessions"); err != nil {
		t.Fatalf("drop admin sessions for rollback case: %v", err)
	}
	changed, err = db.UpdateAdminProfileIdentity(rollbackAdmin.ID, rollbackAdmin.Username, "partial-rename", "partial@example.invalid", true, sql.NullString{}, false)
	if err == nil || changed {
		t.Fatalf("update without session table = %t, %v; want false and error", changed, err)
	}
	settings, err = db.GetAdminEmailSettings(rollbackAdmin.ID)
	if err != nil {
		t.Fatalf("read rolled-back email settings: %v", err)
	}
	if settings.AccountEmail != rollbackAdmin.Email || settings.AccountEmailVerified {
		t.Fatalf("failed profile identity update was not rolled back: %+v", settings)
	}
}
