package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/cassocial/src/server/store"
)

// randReaderSession is the source of random bytes for generateSessionID.
// Replaced in tests to inject failures.
var randReaderSession io.Reader = rand.Reader

// Session represents a user session
type Session struct {
	ID           string
	CookieToken  string `json:"-"`
	tokenHash    string
	UserID       string
	UserType     string
	AuthMethod   string
	Source       string
	IDPSID       string
	IDPSub       string
	Username     string
	Role         string
	CreatedAt    time.Time
	ExpiresAt    time.Time
	IPAddress    string
	UserAgent    string
	LastActivity time.Time
}

// SessionManager manages user sessions
type SessionManager struct {
	mu           sync.RWMutex
	sessions     map[string]*Session
	timeout      time.Duration
	adminTimeout time.Duration
	repository   *store.DB
	cleanup      time.Duration
	cleanupStop  chan struct{}
	cleanupDone  chan struct{}
	cleanupOnce  sync.Once
}

// NewSessionManager creates a new SessionManager
func NewSessionManager(timeoutMinutes int) *SessionManager {
	if timeoutMinutes == 0 {
		timeoutMinutes = 1440 // Default 24 hours
	}

	sm := &SessionManager{
		sessions:     make(map[string]*Session),
		timeout:      time.Duration(timeoutMinutes) * time.Minute,
		adminTimeout: 30 * 24 * time.Hour,
		cleanup:      time.Minute * 15, // Cleanup every 15 minutes
	}

	sm.startCleanupLoop()

	return sm
}

// NewPersistentSessionManager creates a session manager backed by separate
// admin_sessions and user_sessions tables. A zero timeout uses the PART 23
// defaults: seven days for users and thirty days for admins.
func NewPersistentSessionManager(userTimeoutMinutes int, db *store.DB) (*SessionManager, error) {
	if db == nil {
		return nil, fmt.Errorf("session database is required")
	}
	if err := db.EnsureWebSessionSchema(); err != nil {
		return nil, err
	}
	if userTimeoutMinutes <= 0 {
		userTimeoutMinutes = 7 * 24 * 60
	}
	sm := &SessionManager{
		sessions:     make(map[string]*Session),
		timeout:      time.Duration(userTimeoutMinutes) * time.Minute,
		adminTimeout: 30 * 24 * time.Hour,
		repository:   db,
		cleanup:      15 * time.Minute,
	}
	sm.startCleanupLoop()
	return sm, nil
}

func (sm *SessionManager) startCleanupLoop() {
	sm.cleanupStop = make(chan struct{})
	sm.cleanupDone = make(chan struct{})
	go func() {
		defer close(sm.cleanupDone)
		sm.cleanupLoop()
	}()
}

// Close stops the expired-session cleanup loop before its backing store closes.
func (sm *SessionManager) Close() error {
	if sm == nil || sm.cleanupStop == nil {
		return nil
	}
	sm.cleanupOnce.Do(func() { close(sm.cleanupStop) })
	<-sm.cleanupDone
	return nil
}

// CreateSession creates a new session for a user
func (sm *SessionManager) CreateSession(userID, username, role, ipAddress, userAgent string) (*Session, error) {
	return sm.CreateTypedSession(userID, "user", username, role, ipAddress, userAgent)
}

// CreateAdminSession creates a persistent Server Admin browser session.
func (sm *SessionManager) CreateAdminSession(adminID, username, role, ipAddress, userAgent string) (*Session, error) {
	return sm.CreateTypedSession(adminID, "admin", username, role, ipAddress, userAgent)
}

// PrepareAdminSession builds an admin session for an enclosing transaction.
func (sm *SessionManager) PrepareAdminSession(adminID, username, role, ipAddress, userAgent string) (*Session, error) {
	return sm.prepareTypedSession(adminID, "admin", username, role, ipAddress, userAgent, "password")
}

// RememberSession adds a session that was persisted by an enclosing transaction.
func (sm *SessionManager) RememberSession(session *Session) {
	if session == nil {
		return
	}
	sm.mu.Lock()
	sm.sessions[session.CookieToken] = session
	sm.mu.Unlock()
}

// CreateTypedSession creates a session in the account-type-specific store.
func (sm *SessionManager) CreateTypedSession(userID, userType, username, role, ipAddress, userAgent string) (*Session, error) {
	return sm.CreateTypedSessionWithAuthMethod(userID, userType, username, role, ipAddress, userAgent, "password")
}

// CreateTypedSessionWithAuthMethod persists which credential completed an account login.
func (sm *SessionManager) CreateTypedSessionWithAuthMethod(userID, userType, username, role, ipAddress, userAgent, authMethod string) (*Session, error) {
	return sm.CreateTypedSessionWithSource(userID, userType, username, role, ipAddress, userAgent, authMethod, "local", "", "")
}

// CreateTypedSessionWithSource persists the authentication source and optional IdP binding.
func (sm *SessionManager) CreateTypedSessionWithSource(userID, userType, username, role, ipAddress, userAgent, authMethod, source, idpSID, idpSub string) (*Session, error) {
	if source == "" {
		source = "local"
	}
	provider := ""
	if source != "local" {
		kind, name, ok := strings.Cut(source, ":")
		if ok && name != "" && (kind == "oidc" || kind == "saml" || kind == "ldap") {
			provider = name
		}
	}
	if source != "local" && provider == "" {
		return nil, fmt.Errorf("unsupported session authentication source %q", source)
	}
	if strings.HasPrefix(source, "oidc:") {
		if idpSID == "" && idpSub == "" {
			return nil, fmt.Errorf("OIDC session subject or session ID is required")
		}
	} else if idpSID != "" || idpSub != "" {
		return nil, fmt.Errorf("identity-provider session fields are only valid for OIDC sessions")
	}
	session, err := sm.prepareTypedSession(userID, userType, username, role, ipAddress, userAgent, authMethod)
	if err != nil {
		return nil, err
	}
	session.Source, session.IDPSID, session.IDPSub = source, idpSID, idpSub
	if sm.repository != nil {
		if err := sm.repository.CreateWebSession(&store.WebSession{
			ID: session.ID, Token: session.CookieToken, SubjectID: session.UserID, SubjectType: session.UserType,
			Username: session.Username, Role: session.Role, CreatedAt: session.CreatedAt,
			ExpiresAt: session.ExpiresAt, IPAddress: session.IPAddress, UserAgent: session.UserAgent,
			LastActivity: session.LastActivity, AuthMethod: session.AuthMethod,
			Source: session.Source, IDPSID: session.IDPSID, IDPSub: session.IDPSub,
		}); err != nil {
			return nil, fmt.Errorf("store browser session: %w", err)
		}
	}
	sm.RememberSession(session)
	return session, nil
}

func (sm *SessionManager) prepareTypedSession(userID, userType, username, role, ipAddress, userAgent, authMethod string) (*Session, error) {
	if userType != "admin" && userType != "user" {
		return nil, fmt.Errorf("unsupported session account type %q", userType)
	}
	if authMethod == "" {
		authMethod = "password"
	}
	if authMethod != "password" && authMethod != "server_token" && authMethod != "passkey" {
		return nil, fmt.Errorf("unsupported session authentication method %q", authMethod)
	}
	cookieToken, err := generateSessionID()
	if err != nil {
		return nil, fmt.Errorf("failed to generate session token: %w", err)
	}
	recordID, err := generateSessionID()
	if err != nil {
		return nil, fmt.Errorf("failed to generate session record ID: %w", err)
	}

	now := time.Now().UTC()
	expiresAt := now.Add(sm.sessionTimeout(userType))
	session := &Session{
		ID:           recordID,
		CookieToken:  cookieToken,
		tokenHash:    store.WebSessionTokenHash(cookieToken),
		UserID:       userID,
		UserType:     userType,
		AuthMethod:   authMethod,
		Source:       "local",
		Username:     username,
		Role:         role,
		CreatedAt:    now,
		ExpiresAt:    expiresAt,
		IPAddress:    ipAddress,
		UserAgent:    userAgent,
		LastActivity: now,
	}
	return session, nil
}

// GetSession retrieves a session by ID
func (sm *SessionManager) GetSession(sessionID string) (*Session, error) {
	if sm.repository != nil {
		for _, userType := range []string{"admin", "user"} {
			if session, err := sm.GetTypedSession(sessionID, userType); err == nil {
				return session, nil
			}
		}
		return nil, fmt.Errorf("session not found")
	}
	sm.mu.RLock()
	session, exists := sm.sessions[sessionID]
	sm.mu.RUnlock()

	if !exists {
		return nil, fmt.Errorf("session not found")
	}

	// Check if session has expired
	if time.Now().After(session.ExpiresAt) {
		sm.DestroySession(sessionID)
		return nil, fmt.Errorf("session expired")
	}

	// Update last activity
	sm.mu.Lock()
	session.LastActivity = time.Now()
	// Optionally extend expiration on activity (sliding expiration)
	session.ExpiresAt = time.Now().Add(sm.sessionTimeout(session.UserType))
	sm.mu.Unlock()

	return session, nil
}

// GetTypedSession validates a cookie against only the requested account-type
// session table. Use this for admin_session and user_session cookies so a
// credential from one account class cannot authenticate as the other.
func (sm *SessionManager) GetTypedSession(sessionID, userType string) (*Session, error) {
	if userType != "admin" && userType != "user" {
		return nil, fmt.Errorf("unsupported session account type %q", userType)
	}
	if sm.repository == nil {
		sm.mu.RLock()
		session, exists := sm.sessions[sessionID]
		sm.mu.RUnlock()
		if !exists || session.UserType != userType {
			return nil, fmt.Errorf("session not found")
		}
		if !time.Now().Before(session.ExpiresAt) {
			if err := sm.DestroyTypedSession(sessionID, userType); err != nil {
				return nil, fmt.Errorf("expire browser session: %w", err)
			}
			return nil, fmt.Errorf("session expired")
		}
		sm.mu.Lock()
		session.LastActivity = time.Now()
		session.ExpiresAt = session.LastActivity.Add(sm.sessionTimeout(userType))
		sm.mu.Unlock()
		return session, nil
	}
	stored, err := sm.repository.GetWebSession(sessionID, userType)
	if err != nil {
		return nil, fmt.Errorf("session not found")
	}
	session := fromStoredWebSession(stored)
	session.CookieToken = sessionID
	if userType == "admin" {
		changedAt, err := sm.repository.GetAccountPasswordChangedAt("admin", session.UserID)
		if err != nil || session.CreatedAt.Before(changedAt) {
			if destroyErr := sm.DestroyTypedSession(sessionID, userType); destroyErr != nil {
				return nil, fmt.Errorf("invalidate stale admin session: %w", destroyErr)
			}
			return nil, fmt.Errorf("admin session predates the current password")
		}
	}
	now := time.Now().UTC()
	if !now.Before(session.ExpiresAt) {
		if err := sm.DestroyTypedSession(sessionID, userType); err != nil {
			return nil, fmt.Errorf("expire browser session: %w", err)
		}
		return nil, fmt.Errorf("session expired")
	}
	session.LastActivity = now
	session.ExpiresAt = now.Add(sm.sessionTimeout(userType))
	if err := sm.repository.UpdateWebSessionActivity(session.CookieToken, userType, session.LastActivity, session.ExpiresAt); err != nil {
		return nil, fmt.Errorf("refresh browser session: %w", err)
	}
	return session, nil
}

// RotateTypedSession replaces a valid browser session ID immediately.
func (sm *SessionManager) RotateTypedSession(sessionID, userType string) (*Session, error) {
	if userType != "admin" && userType != "user" {
		return nil, fmt.Errorf("unsupported session account type %q", userType)
	}
	current, err := sm.GetTypedSession(sessionID, userType)
	if err != nil {
		return nil, err
	}
	next, err := sm.prepareTypedSession(current.UserID, current.UserType, current.Username,
		current.Role, current.IPAddress, current.UserAgent, current.AuthMethod)
	if err != nil {
		return nil, err
	}
	next.Source, next.IDPSID, next.IDPSub = current.Source, current.IDPSID, current.IDPSub
	if sm.repository != nil {
		stored := &store.WebSession{
			ID: next.ID, Token: next.CookieToken, SubjectID: next.UserID, SubjectType: next.UserType,
			Username: next.Username, Role: next.Role, CreatedAt: next.CreatedAt,
			ExpiresAt: next.ExpiresAt, IPAddress: next.IPAddress, UserAgent: next.UserAgent,
			LastActivity: next.LastActivity, AuthMethod: next.AuthMethod,
			Source: next.Source, IDPSID: next.IDPSID, IDPSub: next.IDPSub,
		}
		if err := sm.repository.ReplaceWebSession(sessionID, stored); err != nil {
			return nil, fmt.Errorf("rotate browser session: %w", err)
		}
	}
	sm.mu.Lock()
	if sm.repository == nil {
		current, exists := sm.sessions[sessionID]
		if !exists || current.UserType != userType || !time.Now().Before(current.ExpiresAt) {
			sm.mu.Unlock()
			return nil, fmt.Errorf("session not found")
		}
	}
	delete(sm.sessions, sessionID)
	sm.sessions[next.CookieToken] = next
	sm.mu.Unlock()
	return next, nil
}

// ValidateSession validates a session and returns the session if valid
func (sm *SessionManager) ValidateSession(sessionID string) (*Session, bool) {
	session, err := sm.GetSession(sessionID)
	if err != nil {
		return nil, false
	}
	return session, true
}

// ValidateTypedSession validates a session using only the requested account
// type's persistent table.
func (sm *SessionManager) ValidateTypedSession(sessionID, userType string) (*Session, bool) {
	session, err := sm.GetTypedSession(sessionID, userType)
	if err != nil {
		return nil, false
	}
	return session, true
}

// ObserveTypedSessionIP rejects and removes a browser session when its client
// address changes from the address recorded at authentication.
func (sm *SessionManager) ObserveTypedSessionIP(sessionID, userType, ipAddress string) (*Session, bool, bool, bool) {
	session, ok := sm.ValidateTypedSession(sessionID, userType)
	if !ok || session == nil || session.IPAddress == "" || ipAddress == "" || session.IPAddress == ipAddress {
		return session, ok, false, false
	}
	if err := sm.DestroyTypedSession(sessionID, userType); err != nil {
		log.Printf("failed to invalidate %s browser session after an IP address change: %v", userType, err)
		return session, false, true, false
	}
	return session, false, true, true
}

// DestroySession removes a session
func (sm *SessionManager) DestroySession(sessionID string) {
	if sm.repository != nil {
		for _, userType := range []string{"admin", "user"} {
			if _, err := sm.repository.GetWebSession(sessionID, userType); err == nil {
				if err := sm.DestroyTypedSession(sessionID, userType); err != nil {
					log.Printf("destroy %s browser session: %v", userType, err)
				}
				return
			}
		}
	}
	sm.mu.Lock()
	delete(sm.sessions, sessionID)
	sm.mu.Unlock()
}

// DestroyTypedSession removes a session from only the specified account type.
func (sm *SessionManager) DestroyTypedSession(sessionID, userType string) error {
	if userType != "admin" && userType != "user" {
		return fmt.Errorf("unsupported session account type %q", userType)
	}
	if sm.repository != nil {
		if err := sm.repository.DeleteWebSession(sessionID, userType); err != nil {
			return fmt.Errorf("delete %s browser session: %w", userType, err)
		}
	}
	sm.mu.Lock()
	for key, session := range sm.sessions {
		if session.UserType == userType && (key == sessionID || session.ID == sessionID) {
			delete(sm.sessions, key)
		}
	}
	sm.mu.Unlock()
	return nil
}

// DestroyUserSessions removes all sessions for a user
func (sm *SessionManager) DestroyUserSessions(userID string) error {
	if sm.repository != nil {
		if err := sm.repository.DeleteWebSessionsBySubject(userID, "user"); err != nil {
			return fmt.Errorf("delete user browser sessions: %w", err)
		}
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()

	for id, session := range sm.sessions {
		if session.UserType != "admin" && session.UserID == userID {
			delete(sm.sessions, id)
		}
	}
	return nil
}

// DestroyAdminSessions removes all sessions for a Server Admin.
func (sm *SessionManager) DestroyAdminSessions(adminID string) {
	if sm.repository != nil {
		_ = sm.repository.DeleteWebSessionsBySubject(adminID, "admin")
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	for id, session := range sm.sessions {
		if session.UserType == "admin" && session.UserID == adminID {
			delete(sm.sessions, id)
		}
	}
}

// GetUserSessions returns all active sessions for a user
func (sm *SessionManager) GetUserSessions(userID string) []*Session {
	if sm.repository != nil {
		stored, err := sm.repository.ListWebSessions(userID, "user")
		if err != nil {
			return nil
		}
		now := time.Now()
		sessions := make([]*Session, 0, len(stored))
		for _, item := range stored {
			if now.Before(item.ExpiresAt) {
				sessions = append(sessions, fromStoredWebSession(item))
			}
		}
		return sessions
	}
	sm.mu.RLock()
	defer sm.mu.RUnlock()

	var sessions []*Session
	now := time.Now()

	for _, session := range sm.sessions {
		if session.UserType != "admin" && session.UserID == userID && now.Before(session.ExpiresAt) {
			sessions = append(sessions, session)
		}
	}

	return sessions
}

// UpdateSessionActivity updates the last activity time for a session
func (sm *SessionManager) UpdateSessionActivity(sessionID string) {
	if sm.repository != nil {
		session, err := sm.getStoredSession(sessionID)
		if err != nil {
			return
		}
		now := time.Now().UTC()
		_ = sm.repository.UpdateWebSessionActivity(sessionID, session.UserType, now, now.Add(sm.sessionTimeout(session.UserType)))
		return
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()

	if session, exists := sm.sessions[sessionID]; exists {
		session.LastActivity = time.Now()
		// Sliding expiration - extend session on activity
		session.ExpiresAt = time.Now().Add(sm.sessionTimeout(session.UserType))
		if sm.repository != nil {
			_ = sm.repository.UpdateWebSessionActivity(sessionID, session.UserType, session.LastActivity, session.ExpiresAt)
		}
	}
}

// GetActiveSessions returns the number of active sessions
func (sm *SessionManager) GetActiveSessions() int {
	if sm.repository != nil {
		count, err := sm.repository.CountActiveWebSessions(time.Now())
		if err == nil {
			return count
		}
		return 0
	}
	sm.mu.RLock()
	defer sm.mu.RUnlock()

	count := 0
	now := time.Now()

	for _, session := range sm.sessions {
		if now.Before(session.ExpiresAt) {
			count++
		}
	}

	return count
}

// GetActiveUsers returns the number of unique active users
func (sm *SessionManager) GetActiveUsers() int {
	if sm.repository != nil {
		count, err := sm.repository.CountActiveWebSessionSubjects(time.Now(), "user")
		if err == nil {
			return count
		}
		return 0
	}
	sm.mu.RLock()
	defer sm.mu.RUnlock()

	users := make(map[string]bool)
	now := time.Now()

	for _, session := range sm.sessions {
		if session.UserType != "admin" && now.Before(session.ExpiresAt) {
			users[session.UserID] = true
		}
	}

	return len(users)
}

// cleanupLoop periodically removes expired sessions
func (sm *SessionManager) cleanupLoop() {
	ticker := time.NewTicker(sm.cleanup)
	defer ticker.Stop()

	for {
		select {
		case <-sm.cleanupStop:
			return
		case <-ticker.C:
			if err := sm.cleanupExpired(); err != nil {
				log.Printf("failed to clean up browser sessions: %v", err)
			}
		}
	}
}

// cleanupExpired removes all expired sessions
func (sm *SessionManager) cleanupExpired() error {
	var repositoryErr error
	if sm.repository != nil {
		if err := sm.repository.CleanupExpiredWebSessions(time.Now()); err != nil {
			repositoryErr = fmt.Errorf("clean up persisted browser sessions: %w", err)
		}
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()

	now := time.Now()
	for id, session := range sm.sessions {
		if now.After(session.ExpiresAt) {
			delete(sm.sessions, id)
		}
	}
	return repositoryErr
}

// CleanupExpiredSessions removes expired persistent and in-memory sessions.
func (sm *SessionManager) CleanupExpiredSessions() error {
	return sm.cleanupExpired()
}

// ExtendSession extends the expiration time of a session
func (sm *SessionManager) ExtendSession(sessionID string, duration time.Duration) error {
	if sm.repository != nil {
		session, err := sm.getStoredSession(sessionID)
		if err != nil {
			return err
		}
		expiresAt := time.Now().UTC().Add(duration)
		return sm.repository.UpdateWebSessionActivity(sessionID, session.UserType, session.LastActivity, expiresAt)
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()

	session, exists := sm.sessions[sessionID]
	if !exists {
		return fmt.Errorf("session not found")
	}

	session.ExpiresAt = time.Now().Add(duration)
	return nil
}

func (sm *SessionManager) sessionTimeout(userType string) time.Duration {
	if userType == "admin" && sm.adminTimeout > 0 {
		return sm.adminTimeout
	}
	return sm.timeout
}

func (sm *SessionManager) getStoredSession(sessionID string) (*Session, error) {
	for _, userType := range []string{"admin", "user"} {
		stored, err := sm.repository.GetWebSession(sessionID, userType)
		if err == nil {
			session := fromStoredWebSession(stored)
			session.CookieToken = sessionID
			return session, nil
		}
	}
	return nil, fmt.Errorf("session not found")
}

func fromStoredWebSession(stored *store.WebSession) *Session {
	return &Session{
		ID: stored.ID, tokenHash: stored.TokenHash,
		UserID: stored.SubjectID, UserType: stored.SubjectType,
		AuthMethod: stored.AuthMethod,
		Source:     stored.Source, IDPSID: stored.IDPSID, IDPSub: stored.IDPSub,
		Username: stored.Username, Role: stored.Role, CreatedAt: stored.CreatedAt,
		ExpiresAt: stored.ExpiresAt, IPAddress: stored.IPAddress, UserAgent: stored.UserAgent,
		LastActivity: stored.LastActivity,
	}
}

// SetSessionTimeout updates the default session timeout
func (sm *SessionManager) SetSessionTimeout(minutes int) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.timeout = time.Duration(minutes) * time.Minute
}

// GetSessionTimeout returns the current session timeout
func (sm *SessionManager) GetSessionTimeout() time.Duration {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.timeout
}

// generateSessionID generates a cryptographically secure session ID
func generateSessionID() (string, error) {
	b := make([]byte, 32)
	if _, err := io.ReadFull(randReaderSession, b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// SessionInfo returns public session information (without sensitive data)
type SessionInfo struct {
	ID           string    `json:"id"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	IPAddress    string    `json:"ip_address"`
	UserAgent    string    `json:"user_agent"`
	LastActivity time.Time `json:"last_activity"`
	IsCurrent    bool      `json:"is_current"`
}

// GetSessionInfo returns sanitized session information
func (s *Session) GetSessionInfo(currentSessionID string) *SessionInfo {
	currentHash := store.WebSessionTokenHash(currentSessionID)
	return &SessionInfo{
		ID:           s.ID,
		CreatedAt:    s.CreatedAt,
		ExpiresAt:    s.ExpiresAt,
		IPAddress:    s.IPAddress,
		UserAgent:    s.UserAgent,
		LastActivity: s.LastActivity,
		IsCurrent:    s.tokenHash != "" && subtle.ConstantTimeCompare([]byte(s.tokenHash), []byte(currentHash)) == 1,
	}
}

// MatchesCookieToken reports whether the supplied cookie token belongs to a session.
func (s *Session) MatchesCookieToken(token string) bool {
	return token != "" && s.tokenHash != "" && subtle.ConstantTimeCompare([]byte(s.tokenHash), []byte(store.WebSessionTokenHash(token))) == 1
}

// GetUserSessionsInfo returns sanitized session information for all user sessions
func (sm *SessionManager) GetUserSessionsInfo(userID, currentSessionID string) []*SessionInfo {
	sessions := sm.GetUserSessions(userID)
	var infos []*SessionInfo

	for _, session := range sessions {
		infos = append(infos, session.GetSessionInfo(currentSessionID))
	}

	return infos
}
