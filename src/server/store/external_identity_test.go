package store

import (
	"strings"
	"testing"
	"time"
)

func TestSQLServerLogoutJTIMERGEIsAtomicAndBounded(t *testing.T) {
	query := sqlServerLogoutJTIMERGE("dbo.srv_oidc_logout_jtis")
	for _, required := range []string{"MERGE dbo.srv_oidc_logout_jtis WITH (HOLDLOCK)", "target.source = incoming.source_value", "WHEN NOT MATCHED THEN INSERT", "OUTPUT $action", "? AS source_value", "? AS jti_value", "? AS expires_value"} {
		if !strings.Contains(query, required) {
			t.Errorf("SQL Server logout-JTI MERGE %q does not contain %q", query, required)
		}
	}
}

func TestExternalOIDCIdentityUsesStableSourceAndSubject(t *testing.T) {
	db := newTestDB(t)
	groups := []string{"members", "reviewers"}
	id, err := db.CreateExternalOIDCIdentity("oidc:primary", "subject-123", "newuser", "user@example.invalid", "user", "user", groups)
	if err != nil {
		t.Fatalf("CreateExternalOIDCIdentity: %v", err)
	}
	gotID, username, email, role, accountType, gotGroups, err := db.LookupExternalOIDCIdentity("oidc:primary", "subject-123")
	if err != nil {
		t.Fatalf("LookupExternalOIDCIdentity: %v", err)
	}
	if gotID != id || username != "newuser" || email != "user@example.invalid" || role != "user" || accountType != "user" {
		t.Fatalf("identity = (%q, %q, %q, %q, %q), unexpected values", gotID, username, email, role, accountType)
	}
	if len(gotGroups) != len(groups) || gotGroups[0] != groups[0] || gotGroups[1] != groups[1] {
		t.Fatalf("groups = %v, want %v", gotGroups, groups)
	}
	if exists, err := db.ExternalOIDCUsernameExists("NEWUSER", "user"); err != nil || !exists {
		t.Fatalf("ExternalOIDCUsernameExists = (%v, %v), want (true, nil)", exists, err)
	}
	if exists, err := db.ExternalOIDCUsernameExists("newuser", "admin"); err != nil || exists {
		t.Fatalf("admin username collision = (%v, %v), want (false, nil)", exists, err)
	}
	if _, err := db.CreateExternalOIDCIdentity("oidc:other", "subject-123", "otheruser", "other@example.invalid", "user", "user", nil); err != nil {
		t.Fatalf("same subject at another provider should be distinct: %v", err)
	}
	if _, err := db.CreateExternalOIDCIdentity("oidc:primary", "subject-123", "duplicate", "duplicate@example.invalid", "user", "user", nil); err == nil {
		t.Fatal("duplicate provider source and subject was accepted")
	}
	updatedGroups := []string{"members"}
	if err := db.SyncExternalOIDCIdentity(id, "user", "updated@example.invalid", "user", updatedGroups); err != nil {
		t.Fatalf("SyncExternalOIDCIdentity: %v", err)
	}
	gotID, username, email, role, accountType, gotGroups, err = db.LookupExternalOIDCIdentity("oidc:primary", "subject-123")
	if err != nil {
		t.Fatalf("LookupExternalOIDCIdentity after sync: %v", err)
	}
	if gotID != id || username != "newuser" || email != "updated@example.invalid" || role != "user" || accountType != "user" || len(gotGroups) != 1 || gotGroups[0] != "members" {
		t.Fatalf("synced identity = (%q, %q, %q, %q, %q, %v), unexpected values", gotID, username, email, role, accountType, gotGroups)
	}
}

func TestExternalOIDCAdminIdentityUsesUsersDatabase(t *testing.T) {
	db := newTestDB(t)
	id, err := db.CreateExternalOIDCIdentity("oidc:primary", "admin-subject", "externaladmin", "admin@example.invalid", "admin", "admin", []string{"operators"})
	if err != nil {
		t.Fatalf("CreateExternalOIDCIdentity(admin): %v", err)
	}
	var count int
	if err := db.userWrite.QueryRow(`SELECT COUNT(*) FROM admins WHERE id = ?`, id).Scan(&count); err != nil {
		t.Fatalf("inspect users.db admin: %v", err)
	}
	if count != 1 {
		t.Fatalf("users.db admin rows = %d, want 1", count)
	}
	if err := db.writeDB.QueryRow(`SELECT COUNT(*) FROM admins WHERE id = ?`, id).Scan(&count); err == nil {
		t.Fatal("admin account was also written to server.db")
	}
}

func TestExternalOIDCLogoutRevokesBoundWebSessionsAndRejectsReplay(t *testing.T) {
	db := newTestDB(t)
	userID, err := db.CreateExternalOIDCIdentity("oidc:provider", "subject-logout", "logoutuser", "logout@example.invalid", "user", "user", nil)
	if err != nil {
		t.Fatal(err)
	}
	adminID, err := db.CreateExternalOIDCIdentity("oidc:provider", "admin-subject", "logoutadmin", "logout-admin@example.invalid", "admin", "admin", nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, session := range []*WebSession{{ID: "user-session-row", Token: "user-session-token", SubjectID: userID, SubjectType: "user", Username: "logoutuser", Role: "user", CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastActivity: now}, {ID: "admin-session-row", Token: "admin-session-token", SubjectID: adminID, SubjectType: "admin", Username: "logoutadmin", Role: "admin", CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastActivity: now}} {
		if err := db.CreateWebSession(session); err != nil {
			t.Fatal(err)
		}
		if err := db.RecordExternalOIDCSession("oidc:provider", map[bool]string{true: "admin-subject", false: "subject-logout"}[session.SubjectType == "admin"], "provider-sid", session.ID, session.SubjectType, "signed-id-token"); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.RevokeExternalOIDCSessions("oidc:provider", "subject-logout", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetWebSession("user-session-token", "user"); err == nil {
		t.Fatal("user browser session remained after back-channel logout")
	}
	if _, err := db.GetWebSession("admin-session-token", "admin"); err != nil {
		t.Fatal("unrelated administrator browser session was revoked")
	}
	first, err := db.AcceptOIDCBackchannelLogoutJTI("oidc:provider", "logout-jti", now.Add(time.Minute))
	if err != nil || !first {
		t.Fatalf("first JTI acceptance=(%v,%v)", first, err)
	}
	second, err := db.AcceptOIDCBackchannelLogoutJTI("oidc:provider", "logout-jti", now.Add(time.Minute))
	if err != nil || second {
		t.Fatalf("replayed JTI acceptance=(%v,%v)", second, err)
	}
}
