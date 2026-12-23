package store

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func TestExpiredSessionCleanupRoutesEachTableToItsOwningDatabase(t *testing.T) {
	db := newTestDB(t)
	if err := db.EnsureWebSessionSchema(); err != nil {
		t.Fatalf("EnsureWebSessionSchema: %v", err)
	}
	userID := createAccountIDTestUser(t, db, "", "cleanupuser", "cleanup@example.invalid", "hash")
	admin := &ServerAdmin{Username: "cleanupadmin", Email: "cleanup-admin@example.invalid", PasswordHash: "hash", IsPrimary: true}
	if err := db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("create cleanup admin: %v", err)
	}
	now := time.Now().UTC()
	insertPair := func(suffix string, expiresAt int64) {
		t.Helper()
		for _, session := range []struct {
			table, ownerColumn, ownerID string
		}{{"user_sessions", "user_id", userID}, {"admin_sessions", "admin_id", admin.ID}} {
			query := fmt.Sprintf(`INSERT INTO %s (id, token_hash, %s, username, role, ip_address, user_agent, created_at, expires_at, last_active) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, session.table, session.ownerColumn)
			token := session.table + "-" + suffix + "-token"
			if _, err := db.ExecR(query, session.table+"-"+suffix, WebSessionTokenHash(token), session.ownerID, session.ownerID, "user", "127.0.0.1", "test", now.Unix(), expiresAt, now.Unix()); err != nil {
				t.Fatalf("insert %s: %v", session.table, err)
			}
		}
	}
	assertAbsent := func(suffix string) {
		t.Helper()
		for _, table := range []string{"user_sessions", "admin_sessions"} {
			var count int
			if err := db.QueryRowR(`SELECT COUNT(*) FROM `+table+` WHERE id = ?`, table+"-"+suffix).Scan(&count); err != nil {
				t.Fatalf("count %s: %v", table, err)
			}
			if count != 0 {
				t.Errorf("expired %s row remains after cleanup", table)
			}
		}
	}

	insertPair("scheduled", now.Add(-time.Minute).Unix())
	if err := db.CleanupExpiredSessions(); err != nil {
		t.Fatalf("CleanupExpiredSessions: %v", err)
	}
	assertAbsent("scheduled")

	insertPair("web", now.Add(-time.Minute).Unix())
	if err := db.CleanupExpiredWebSessions(now); err != nil {
		t.Fatalf("CleanupExpiredWebSessions: %v", err)
	}
	assertAbsent("web")
}

func TestWebSessionStoresOpaqueIDAndOnlyCookieHash(t *testing.T) {
	db := newTestDB(t)
	if err := db.EnsureWebSessionSchema(); err != nil {
		t.Fatalf("EnsureWebSessionSchema: %v", err)
	}
	userID := createAccountIDTestUser(t, db, "", "sessionowner", "sessionowner@example.invalid", "hash")
	now := time.Now().UTC()
	const rowID = "opaque-web-session-row"
	const cookieToken = "raw-browser-cookie-token"
	session := &WebSession{ID: rowID, Token: cookieToken, SubjectID: userID, SubjectType: "user", Source: "oidc:example", IDPSID: "provider-session", IDPSub: "provider-subject", Username: "sessionowner", Role: "user", CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastActivity: now}
	if err := db.CreateWebSession(session); err != nil {
		t.Fatalf("CreateWebSession: %v", err)
	}
	var storedID, storedHash string
	if err := db.QueryRowR(`SELECT id, token_hash FROM user_sessions WHERE id = ?`, rowID).Scan(&storedID, &storedHash); err != nil {
		t.Fatalf("read stored session credential: %v", err)
	}
	if storedID != rowID || storedID == cookieToken {
		t.Fatalf("stored row ID = %q, want opaque ID %q distinct from cookie token", storedID, rowID)
	}
	if storedHash != WebSessionTokenHash(cookieToken) || storedHash == cookieToken {
		t.Fatalf("stored token hash = %q, want SHA-256 of cookie token", storedHash)
	}
	loaded, err := db.GetWebSession(cookieToken, "user")
	if err != nil || loaded.ID != rowID || loaded.Source != "oidc:example" || loaded.IDPSID != "provider-session" || loaded.IDPSub != "provider-subject" {
		t.Fatalf("lookup by cookie token = (%#v, %v), want row ID %q", loaded, err, rowID)
	}
	if !loaded.MatchesCookieToken(cookieToken) || loaded.MatchesCookieToken("wrong-token") {
		t.Fatal("cookie-token comparison did not match only the stored session token")
	}
	if err := db.DeleteWebSession(rowID, "user"); err != nil {
		t.Fatalf("revoke by opaque row ID: %v", err)
	}
	if _, err := db.GetWebSession(cookieToken, "user"); err == nil {
		t.Fatal("revoked session remains available by cookie token")
	}
}

func TestAdminWebSessionPersistsAuthenticationMethod(t *testing.T) {
	db := newTestDB(t)
	if err := db.EnsureWebSessionSchema(); err != nil {
		t.Fatalf("EnsureWebSessionSchema: %v", err)
	}
	admin := &ServerAdmin{Username: "passkeyadmin", Email: "passkeyadmin@example.invalid", PasswordHash: "hash", IsPrimary: true}
	if err := db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("create passkey admin: %v", err)
	}
	now := time.Now().UTC()
	session := &WebSession{ID: "passkey-admin-session-row", Token: "passkey-admin-session-cookie", SubjectID: admin.ID, SubjectType: "admin", AuthMethod: "passkey", Username: "passkeyadmin", Role: "admin", CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastActivity: now}
	if err := db.CreateWebSession(session); err != nil {
		t.Fatalf("CreateWebSession: %v", err)
	}
	loaded, err := db.GetWebSession(session.Token, "admin")
	if err != nil || loaded.AuthMethod != "passkey" {
		t.Fatalf("loaded admin auth method = %q, err=%v; want passkey", loaded.AuthMethod, err)
	}
	byID, err := db.GetWebSessionByID(session.ID, "admin")
	if err != nil || byID.AuthMethod != "passkey" {
		t.Fatalf("admin session detail auth method = %q, err=%v; want passkey", byID.AuthMethod, err)
	}
	listed, err := db.ListWebSessions(session.SubjectID, "admin")
	if err != nil || len(listed) != 1 || listed[0].AuthMethod != "passkey" {
		t.Fatalf("admin session list = %#v, err=%v; want one passkey session", listed, err)
	}
	invalid := *session
	invalid.ID = "invalid-auth-method-session"
	invalid.Token = "invalid-auth-method-cookie"
	invalid.AuthMethod = "invalid"
	if err := db.CreateWebSession(&invalid); err == nil {
		t.Fatal("admin session API accepted an invalid authentication method")
	}
}

func TestRemoteAdminPasswordAndSessionUpdateRollsBackTogether(t *testing.T) {
	db := newRemotePasswordSessionTestDB(t)
	changedAt := time.Now().UTC().Truncate(time.Second).Add(time.Second)
	if _, err := db.writeDB.Exec(`INSERT INTO usr_admins (id, password_hash, password_changed_at, updated_at) VALUES ('admin-a', 'old-hash', '2020-01-01T00:00:00Z', '2020-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.writeDB.Exec(`INSERT INTO srv_admin_sessions (id, admin_id, created_at) VALUES ('session-current', 'admin-a', 100), ('session-other', 'admin-a', 101)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.writeDB.Exec(`CREATE TRIGGER reject_remote_session_delete BEFORE DELETE ON srv_admin_sessions
		WHEN OLD.id = 'session-other' BEGIN SELECT RAISE(ABORT, 'session cleanup unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateAdminPasswordWithHistoryAndSessions("admin-a", "old-hash", "new-hash", 2, changedAt, "session-current"); err == nil {
		t.Fatal("password/session update succeeded despite rejected session cleanup")
	}
	var hash string
	var changed string
	if err := db.writeDB.QueryRow(`SELECT password_hash, password_changed_at FROM usr_admins WHERE id = 'admin-a'`).Scan(&hash, &changed); err != nil {
		t.Fatal(err)
	}
	if hash != "old-hash" || changed != "2020-01-01T00:00:00Z" {
		t.Fatalf("admin after rollback = hash %q changed_at %q", hash, changed)
	}
	var sessions, history int
	if err := db.writeDB.QueryRow(`SELECT COUNT(*) FROM srv_admin_sessions`).Scan(&sessions); err != nil {
		t.Fatal(err)
	}
	if err := db.writeDB.QueryRow(`SELECT COUNT(*) FROM usr_password_history`).Scan(&history); err != nil {
		t.Fatal(err)
	}
	if sessions != 2 || history != 0 {
		t.Fatalf("rows after rollback: sessions=%d history=%d; want 2 and 0", sessions, history)
	}
}

func newRemotePasswordSessionTestDB(t *testing.T) *DB {
	t.Helper()
	db := newTestDB(t)
	if err := db.userWrite.Close(); err != nil {
		t.Fatal(err)
	}
	if err := db.serverRead.Close(); err != nil {
		t.Fatal(err)
	}
	if err := db.usersRead.Close(); err != nil {
		t.Fatal(err)
	}
	db.userWrite = db.writeDB
	db.serverRead = nil
	db.usersRead = nil
	db.Driver = "postgres"
	for _, statement := range []string{
		`CREATE TABLE usr_admins (id TEXT PRIMARY KEY, password_hash TEXT NOT NULL, password_changed_at TIMESTAMP, updated_at TIMESTAMP)`,
		`CREATE TABLE usr_password_history (id INTEGER PRIMARY KEY AUTOINCREMENT, account_kind TEXT NOT NULL, account_id TEXT NOT NULL, hash TEXT NOT NULL, created_at TIMESTAMP NOT NULL)`,
		`CREATE TABLE srv_admin_sessions (id TEXT PRIMARY KEY, admin_id TEXT NOT NULL, created_at BIGINT NOT NULL)`,
	} {
		if _, err := db.writeDB.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func TestWebSessionMigrationHashesExistingCookieAndReplacesRowID(t *testing.T) {
	db, err := ConnectWithDBDir("sqlite", ":memory:", "", "", filepath.Join(t.TempDir(), "backup"))
	if err != nil {
		t.Fatalf("ConnectWithDBDir: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, statement := range []string{
		`CREATE TABLE admins (id TEXT PRIMARY KEY, username TEXT NOT NULL)`,
		`CREATE TABLE users (id TEXT PRIMARY KEY, username TEXT NOT NULL)`,
		`INSERT INTO admins (id, username) VALUES ('admin-legacy', 'legacyadmin')`,
		`INSERT INTO users (id, username) VALUES ('user-legacy', 'legacyuser')`,
	} {
		if _, err := db.ExecR(statement); err != nil {
			t.Fatalf("create legacy account fixture: %v", err)
		}
	}
	legacySchema := `CREATE TABLE %s (
		id VARCHAR(128) PRIMARY KEY,
		%s VARCHAR(128) NOT NULL,
		username VARCHAR(255) NOT NULL,
		role VARCHAR(255) NOT NULL,
		ip_address VARCHAR(64) NOT NULL,
		user_agent VARCHAR(512) NOT NULL DEFAULT '',
		created_at BIGINT NOT NULL,
		expires_at BIGINT NOT NULL,
		last_active BIGINT NOT NULL
	)`
	now := time.Now().UTC()
	for _, item := range []struct {
		table, ownerColumn, ownerID, oldToken, kind string
	}{{"admin_sessions", "admin_id", "admin-legacy", "legacy-admin-cookie-value", "admin"}, {"user_sessions", "user_id", "user-legacy", "legacy-user-cookie-value", "user"}} {
		if _, err := db.ExecR(fmt.Sprintf(legacySchema, item.table, item.ownerColumn)); err != nil {
			t.Fatalf("create legacy %s table: %v", item.table, err)
		}
		insert := fmt.Sprintf(`INSERT INTO %s (id, %s, username, role, ip_address, user_agent, created_at, expires_at, last_active) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, item.table, item.ownerColumn)
		if _, err := db.ExecR(insert, item.oldToken, item.ownerID, "legacyuser", item.kind, "192.0.2.8", "legacy", now.Unix(), now.Add(time.Hour).Unix(), now.Unix()); err != nil {
			t.Fatalf("insert legacy %s session: %v", item.table, err)
		}
	}
	if err := db.EnsureWebSessionSchema(); err != nil {
		t.Fatalf("migrate legacy sessions: %v", err)
	}
	if err := db.EnsureWebSessionSchema(); err != nil {
		t.Fatalf("repeat session migration: %v", err)
	}
	for _, item := range []struct{ token, kind string }{{"legacy-admin-cookie-value", "admin"}, {"legacy-user-cookie-value", "user"}} {
		stored, err := db.GetWebSession(item.token, item.kind)
		if err != nil {
			t.Fatalf("lookup migrated %s session: %v", item.kind, err)
		}
		if stored.ID == item.token || stored.ID == "" {
			t.Errorf("migrated %s row ID = %q, must be opaque and distinct from cookie token", item.kind, stored.ID)
		}
		if stored.TokenHash != WebSessionTokenHash(item.token) {
			t.Errorf("migrated %s token hash does not match cookie token", item.kind)
		}
		if item.kind == "admin" && stored.AuthMethod != "password" {
			t.Errorf("migrated admin auth method = %q, want password", stored.AuthMethod)
		}
		var count int
		query := fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE id = ?`, map[string]string{"admin": "admin_sessions", "user": "user_sessions"}[item.kind])
		if err := db.QueryRowR(query, item.token).Scan(&count); err != nil {
			t.Fatalf("check migrated %s raw token: %v", item.kind, err)
		}
		if count != 0 {
			t.Errorf("migrated %s table still stores raw cookie token in id", item.kind)
		}
		table, ownerColumn := "admin_sessions", "admin_id"
		if item.kind == "user" {
			table, ownerColumn = "user_sessions", "user_id"
		}
		insert := fmt.Sprintf(`INSERT INTO %s (id, token_hash, %s, username, role, ip_address, user_agent, created_at, expires_at, last_active) VALUES (?, NULL, ?, ?, ?, ?, ?, ?, ?, ?)`, table, ownerColumn)
		if _, err := db.ExecR(insert, "null-hash-"+item.kind, item.kind+"-owner", "legacyuser", item.kind, "192.0.2.8", "test", now.Unix(), now.Add(time.Hour).Unix(), now.Unix()); err == nil {
			t.Errorf("migrated %s table accepted a NULL token hash", item.kind)
		}
	}
}
