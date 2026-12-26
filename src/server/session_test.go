package server

import (
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/server/store"
)

func newTestSessionManager(t *testing.T) *SessionManager {
	t.Helper()
	sm := NewSessionManager(60)
	t.Cleanup(func() { _ = sm.Close() })
	return sm // 60 minute timeout
}

func TestNewSessionManager_Default(t *testing.T) {
	sm := NewSessionManager(0)
	t.Cleanup(func() { _ = sm.Close() })
	if sm == nil {
		t.Fatal("NewSessionManager returned nil")
	}
	// Default is 1440 minutes
	if sm.timeout != 1440*time.Minute {
		t.Errorf("timeout = %v, want %v", sm.timeout, 1440*time.Minute)
	}
}

func TestNewSessionManager_Custom(t *testing.T) {
	sm := NewSessionManager(30)
	t.Cleanup(func() { _ = sm.Close() })
	if sm.timeout != 30*time.Minute {
		t.Errorf("timeout = %v, want 30m", sm.timeout)
	}
}

func TestSessionManagerCloseStopsCleanupLoop(t *testing.T) {
	sm := NewSessionManager(60)
	if err := sm.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case <-sm.cleanupDone:
	case <-time.After(time.Second):
		t.Fatal("session cleanup loop did not stop")
	}
	if err := sm.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestCreateSession(t *testing.T) {
	sm := newTestSessionManager(t)
	session, err := sm.CreateSession("user-1", "alice", "user", "127.0.0.1", "TestBrowser/1.0")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if session == nil {
		t.Fatal("CreateSession returned nil session")
	}
	if session.ID == "" || session.CookieToken == "" || session.ID == session.CookieToken {
		t.Error("session ID is empty")
	}
	if session.UserID != "user-1" {
		t.Errorf("UserID = %q, want user-1", session.UserID)
	}
	if session.Username != "alice" {
		t.Errorf("Username = %q, want alice", session.Username)
	}
	if session.Role != "user" {
		t.Errorf("Role = %q, want user", session.Role)
	}
}

func TestPersistentSessionSeparatesOpaqueIDFromCookieToken(t *testing.T) {
	auth := newTestAuth(t)
	sm, err := NewPersistentSessionManager(60, auth.db)
	if err != nil {
		t.Fatalf("NewPersistentSessionManager: %v", err)
	}
	t.Cleanup(func() { _ = sm.Close() })
	session, err := sm.CreateSession("persistent-user", "persistent", "user", "192.0.2.4", "test-agent")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if session.ID == "" || session.CookieToken == "" || session.ID == session.CookieToken {
		t.Fatal("persistent session did not return distinct opaque ID and cookie token")
	}
	var rowID, tokenHash string
	if err := auth.db.QueryRowR(`SELECT id, token_hash FROM user_sessions WHERE id = ?`, session.ID).Scan(&rowID, &tokenHash); err != nil {
		t.Fatalf("read persistent session: %v", err)
	}
	if rowID != session.ID || tokenHash != store.WebSessionTokenHash(session.CookieToken) {
		t.Fatalf("stored session = (%q, %q), want opaque ID and cookie SHA-256", rowID, tokenHash)
	}
	if rowID == session.CookieToken || tokenHash == session.CookieToken {
		t.Fatal("database persisted the raw cookie token")
	}
	loaded, err := sm.GetTypedSession(session.CookieToken, "user")
	if err != nil || loaded.ID != session.ID || loaded.CookieToken != session.CookieToken {
		t.Fatalf("lookup by cookie token = (%#v, %v), want the original opaque ID and token", loaded, err)
	}
}

func TestObserveTypedSessionIPInvalidatesChangedAddress(t *testing.T) {
	sm := newTestSessionManager(t)
	session, err := sm.CreateSession("user-ip", "alice", "user", "192.0.2.10", "test-agent")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	observed, ok, anomaly, invalidated := sm.ObserveTypedSessionIP(session.CookieToken, "user", "192.0.2.11")
	if ok || !anomaly || !invalidated || observed == nil || observed.ID != session.ID {
		t.Fatalf("changed address result = (%#v, %t, %t, %t), want invalidated anomaly", observed, ok, anomaly, invalidated)
	}
	if _, ok := sm.ValidateTypedSession(session.CookieToken, "user"); ok {
		t.Fatal("session remained valid after an address change")
	}
}

func TestObserveTypedSessionIPKeepsSameAddress(t *testing.T) {
	sm := newTestSessionManager(t)
	session, err := sm.CreateSession("user-ip-stable", "alice", "user", "192.0.2.10", "test-agent")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	observed, ok, anomaly, invalidated := sm.ObserveTypedSessionIP(session.CookieToken, "user", "192.0.2.10")
	if !ok || anomaly || invalidated || observed == nil || observed.ID != session.ID {
		t.Fatalf("same address result = (%#v, %t, %t, %t), want valid session", observed, ok, anomaly, invalidated)
	}
}

func TestObserveTypedSessionIPReportsFailedInvalidation(t *testing.T) {
	auth := newTestAuth(t)
	sm, err := NewPersistentSessionManager(60, auth.db)
	if err != nil {
		t.Fatalf("NewPersistentSessionManager: %v", err)
	}
	t.Cleanup(func() { _ = sm.Close() })
	session, err := sm.CreateSession("user-ip-delete-failure", "alice", "user", "192.0.2.10", "test-agent")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if _, err := auth.db.ExecR(`CREATE TRIGGER reject_session_delete BEFORE DELETE ON user_sessions BEGIN SELECT RAISE(FAIL, 'delete rejected'); END`); err != nil {
		t.Fatalf("create delete failure trigger: %v", err)
	}
	observed, ok, anomaly, invalidated := sm.ObserveTypedSessionIP(session.CookieToken, "user", "192.0.2.11")
	if ok || !anomaly || invalidated || observed == nil || observed.ID != session.ID {
		t.Fatalf("failed deletion result = (%#v, %t, %t, %t), want detected but not invalidated", observed, ok, anomaly, invalidated)
	}
	if _, ok := sm.ValidateTypedSession(session.CookieToken, "user"); !ok {
		t.Fatal("session was not retained after deletion failed")
	}
}

func TestGetSession_Found(t *testing.T) {
	sm := newTestSessionManager(t)
	created, _ := sm.CreateSession("user-1", "alice", "user", "127.0.0.1", "")

	got, err := sm.GetSession(created.CookieToken)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if got.ID != created.ID {
		t.Errorf("ID = %q, want %q", got.ID, created.ID)
	}
}

func TestGetSession_NotFound(t *testing.T) {
	sm := newTestSessionManager(t)
	_, err := sm.GetSession("nonexistent-session-id")
	if err == nil {
		t.Error("GetSession should return error for nonexistent session")
	}
}

func TestGetSession_Expired(t *testing.T) {
	sm := NewSessionManager(0)
	t.Cleanup(func() { _ = sm.Close() })
	created, _ := sm.CreateSession("user-1", "alice", "user", "127.0.0.1", "")

	// Manually expire the session
	sm.mu.Lock()
	sm.sessions[created.CookieToken].ExpiresAt = time.Now().Add(-1 * time.Hour)
	sm.mu.Unlock()

	_, err := sm.GetSession(created.CookieToken)
	if err == nil {
		t.Error("GetSession should return error for expired session")
	}
}

func TestValidateSession_Valid(t *testing.T) {
	sm := newTestSessionManager(t)
	created, _ := sm.CreateSession("user-1", "alice", "user", "127.0.0.1", "")

	session, ok := sm.ValidateSession(created.CookieToken)
	if !ok {
		t.Error("ValidateSession returned false for valid session")
	}
	if session == nil {
		t.Error("ValidateSession returned nil session")
	}
}

func TestValidateSession_Invalid(t *testing.T) {
	sm := newTestSessionManager(t)
	_, ok := sm.ValidateSession("bad-session-id")
	if ok {
		t.Error("ValidateSession returned true for invalid session")
	}
}

func TestDestroySession(t *testing.T) {
	sm := newTestSessionManager(t)
	created, _ := sm.CreateSession("user-1", "alice", "user", "127.0.0.1", "")

	sm.DestroySession(created.CookieToken)

	_, err := sm.GetSession(created.CookieToken)
	if err == nil {
		t.Error("session should be gone after DestroySession")
	}
}

func TestDestroySession_NonExistent(t *testing.T) {
	sm := newTestSessionManager(t)
	// Should not panic
	sm.DestroySession("does-not-exist")
}

func TestDestroyUserSessions(t *testing.T) {
	sm := newTestSessionManager(t)
	s1, _ := sm.CreateSession("user-1", "alice", "user", "127.0.0.1", "browser1")
	s2, _ := sm.CreateSession("user-1", "alice", "user", "127.0.0.2", "browser2")
	s3, _ := sm.CreateSession("user-2", "bob", "user", "127.0.0.1", "browser1")

	if err := sm.DestroyUserSessions("user-1"); err != nil {
		t.Fatalf("DestroyUserSessions: %v", err)
	}

	if _, err := sm.GetSession(s1.CookieToken); err == nil {
		t.Error("s1 should be destroyed")
	}
	if _, err := sm.GetSession(s2.CookieToken); err == nil {
		t.Error("s2 should be destroyed")
	}
	// user-2's session should survive
	if _, err := sm.GetSession(s3.CookieToken); err != nil {
		t.Errorf("s3 (user-2) should still exist: %v", err)
	}
}

func TestGetUserSessions(t *testing.T) {
	sm := newTestSessionManager(t)
	if _, err := sm.CreateSession("user-1", "alice", "user", "127.0.0.1", "b1"); err != nil {
		t.Fatalf("create first session: %v", err)
	}
	if _, err := sm.CreateSession("user-1", "alice", "user", "127.0.0.2", "b2"); err != nil {
		t.Fatalf("create second session: %v", err)
	}
	if _, err := sm.CreateSession("user-2", "bob", "user", "127.0.0.1", "b1"); err != nil {
		t.Fatalf("create third session: %v", err)
	}

	sessions := sm.GetUserSessions("user-1")
	if len(sessions) != 2 {
		t.Errorf("GetUserSessions(user-1) = %d, want 2", len(sessions))
	}
}

func TestGetUserSessions_Empty(t *testing.T) {
	sm := newTestSessionManager(t)
	sessions := sm.GetUserSessions("no-such-user")
	if len(sessions) != 0 {
		t.Errorf("GetUserSessions for unknown user = %d, want 0", len(sessions))
	}
}

func TestUpdateSessionActivity(t *testing.T) {
	sm := newTestSessionManager(t)
	created, _ := sm.CreateSession("user-1", "alice", "user", "127.0.0.1", "")

	before := created.LastActivity

	time.Sleep(2 * time.Millisecond)
	sm.UpdateSessionActivity(created.CookieToken)

	sm.mu.RLock()
	updated := sm.sessions[created.CookieToken]
	sm.mu.RUnlock()

	if !updated.LastActivity.After(before) {
		t.Error("LastActivity was not updated")
	}
}

func TestUpdateSessionActivity_NonExistent(t *testing.T) {
	sm := newTestSessionManager(t)
	// Should not panic
	sm.UpdateSessionActivity("does-not-exist")
}

func TestGetActiveSessions(t *testing.T) {
	sm := newTestSessionManager(t)
	if _, err := sm.CreateSession("u1", "a", "user", "127.0.0.1", ""); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if _, err := sm.CreateSession("u2", "b", "user", "127.0.0.1", ""); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	count := sm.GetActiveSessions()
	if count != 2 {
		t.Errorf("GetActiveSessions = %d, want 2", count)
	}
}

func TestGetActiveUsers(t *testing.T) {
	sm := newTestSessionManager(t)
	if _, err := sm.CreateSession("u1", "alice", "user", "127.0.0.1", "b1"); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	// These sessions belong to the same user but use different addresses.
	if _, err := sm.CreateSession("u1", "alice", "user", "127.0.0.2", "b2"); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if _, err := sm.CreateSession("u2", "bob", "user", "127.0.0.1", "b1"); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	users := sm.GetActiveUsers()
	if users != 2 {
		t.Errorf("GetActiveUsers = %d, want 2", users)
	}
}

func TestCleanupExpired(t *testing.T) {
	sm := newTestSessionManager(t)
	created, _ := sm.CreateSession("u1", "alice", "user", "127.0.0.1", "")

	// Manually expire
	sm.mu.Lock()
	sm.sessions[created.CookieToken].ExpiresAt = time.Now().Add(-1 * time.Hour)
	sm.mu.Unlock()

	if err := sm.cleanupExpired(); err != nil {
		t.Fatalf("cleanup expired sessions: %v", err)
	}

	if sm.GetActiveSessions() != 0 {
		t.Error("expired session should have been cleaned up")
	}
}

func TestExtendSession(t *testing.T) {
	sm := newTestSessionManager(t)
	created, _ := sm.CreateSession("u1", "alice", "user", "127.0.0.1", "")
	original := created.ExpiresAt

	time.Sleep(2 * time.Millisecond)
	if err := sm.ExtendSession(created.CookieToken, 2*time.Hour); err != nil {
		t.Fatalf("ExtendSession: %v", err)
	}

	sm.mu.RLock()
	extended := sm.sessions[created.CookieToken]
	sm.mu.RUnlock()

	if !extended.ExpiresAt.After(original) {
		t.Error("ExpiresAt was not extended")
	}
}

func TestExtendSession_NotFound(t *testing.T) {
	sm := newTestSessionManager(t)
	err := sm.ExtendSession("nonexistent", time.Hour)
	if err == nil {
		t.Error("ExtendSession should return error for nonexistent session")
	}
}

func TestSetGetSessionTimeout(t *testing.T) {
	sm := newTestSessionManager(t)
	sm.SetSessionTimeout(90)
	timeout := sm.GetSessionTimeout()
	if timeout != 90*time.Minute {
		t.Errorf("GetSessionTimeout = %v, want 90m", timeout)
	}
}

func TestGenerateSessionID_Unique(t *testing.T) {
	id1, err := generateSessionID()
	if err != nil {
		t.Fatalf("generateSessionID: %v", err)
	}
	id2, err := generateSessionID()
	if err != nil {
		t.Fatalf("generateSessionID: %v", err)
	}
	if id1 == id2 {
		t.Error("generateSessionID returned identical IDs")
	}
}

func TestGenerateSessionID_NotEmpty(t *testing.T) {
	id, err := generateSessionID()
	if err != nil {
		t.Fatalf("generateSessionID: %v", err)
	}
	if id == "" {
		t.Error("generateSessionID returned empty string")
	}
}

func TestGetSessionInfo(t *testing.T) {
	sm := newTestSessionManager(t)
	session, _ := sm.CreateSession("u1", "alice", "user", "192.168.1.1", "Firefox")

	info := session.GetSessionInfo(session.CookieToken)
	if info == nil {
		t.Fatal("GetSessionInfo returned nil")
	}
	if !info.IsCurrent {
		t.Error("IsCurrent should be true for own session")
	}
	if info.IPAddress != "192.168.1.1" {
		t.Errorf("IPAddress = %q, want 192.168.1.1", info.IPAddress)
	}
}

func TestGetSessionInfo_OtherSession(t *testing.T) {
	sm := newTestSessionManager(t)
	session, _ := sm.CreateSession("u1", "alice", "user", "127.0.0.1", "")

	info := session.GetSessionInfo("different-session-id")
	if info.IsCurrent {
		t.Error("IsCurrent should be false for a different session")
	}
}

// TestCleanupLoop_Fires verifies that the background cleanup goroutine actually executes
// by setting an extremely short cleanup interval and waiting for it to fire.
func TestCleanupLoop_Fires(t *testing.T) {
	sm := &SessionManager{
		sessions: make(map[string]*Session),
		timeout:  time.Hour,
		cleanup:  time.Millisecond,
	}
	sm.startCleanupLoop()
	t.Cleanup(func() { _ = sm.Close() })

	// Create an already-expired session.
	created, err := sm.CreateSession("u-loop", "alice", "user", "127.0.0.1", "")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	sm.mu.Lock()
	sm.sessions[created.CookieToken].ExpiresAt = time.Now().Add(-time.Hour)
	sm.mu.Unlock()

	// Wait up to 200 ms for the expired session to be removed.
	deadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(deadline) {
		sm.mu.RLock()
		_, still := sm.sessions[created.CookieToken]
		sm.mu.RUnlock()
		if !still {
			return // cleaned up — success
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Error("cleanupLoop did not remove expired session within 200 ms")
}

func TestGetUserSessionsInfo(t *testing.T) {
	sm := newTestSessionManager(t)
	s1, _ := sm.CreateSession("u1", "alice", "user", "127.0.0.1", "")
	if _, err := sm.CreateSession("u1", "alice", "user", "127.0.0.2", ""); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	infos := sm.GetUserSessionsInfo("u1", s1.CookieToken)
	if len(infos) != 2 {
		t.Errorf("GetUserSessionsInfo = %d entries, want 2", len(infos))
	}

	// Exactly one should be IsCurrent
	currentCount := 0
	for _, info := range infos {
		if info.IsCurrent {
			currentCount++
		}
	}
	if currentCount != 1 {
		t.Errorf("currentCount = %d, want 1", currentCount)
	}
}
