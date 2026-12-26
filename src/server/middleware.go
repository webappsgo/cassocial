package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/store"
)

// ContextKey is a custom type for context keys to avoid collisions
type ContextKey string

const (
	// ContextKeyUserID is the context key for user ID
	ContextKeyUserID ContextKey = "user_id"
	// ContextKeyUsername is the context key for username
	ContextKeyUsername ContextKey = "username"
	// ContextKeyRole is the context key for user role
	ContextKeyRole ContextKey = "role"
	// ContextKeyClaims is the context key for full JWT claims
	ContextKeyClaims ContextKey = "claims"
	// ContextKeyTokenScope carries the scope of an authenticated opaque API token.
	ContextKeyTokenScope ContextKey = "token_scope"
	ContextKeyUserType   ContextKey = "user_type"
	ContextKeyI2P        ContextKey = "i2p_request"
)

func WithI2PRequest(ctx context.Context) context.Context {
	return context.WithValue(ctx, ContextKeyI2P, true)
}

func IsI2PRequest(ctx context.Context) bool {
	value, _ := ctx.Value(ContextKeyI2P).(bool)
	return value
}

// Middleware provides authentication middleware functionality
type Middleware struct {
	auth                        *Auth
	sessions                    *SessionManager
	logger                      *Logger
	authFailureRecorder         func(string)
	tokenFailureRecorder        func(string) (bool, time.Time)
	adminMFARequired            func() bool
	adminMFAMethods             func() []string
	adminMFASettingsURL         func(string) string
	userMFARequired             func() bool
	userMFAMethods              func() []string
	securityHeaderConfig        func() config.WebConfig
	primaryRecoveryPending      func(string) bool
	privilegeEscalationRecorder func(*http.Request, bool)
	sessionAnomalyRecorder      func(*http.Request, *Session, bool)
}

func (m *Middleware) SetPrimaryRecoveryCheck(check func(string) bool) {
	m.primaryRecoveryPending = check
}

// SetAuthFailureRecorder records invalid, expired, and revoked bearer-token attempts.
func (m *Middleware) SetAuthFailureRecorder(record func(string)) {
	m.authFailureRecorder = record
}

// SetTokenFailureRecorder supplies prefix and global failed-token budgets.
func (m *Middleware) SetTokenFailureRecorder(record func(string) (bool, time.Time)) {
	m.tokenFailureRecorder = record
}

// SetPrivilegeEscalationRecorder records an authenticated user token at an admin endpoint.
func (m *Middleware) SetPrivilegeEscalationRecorder(record func(*http.Request, bool)) {
	m.privilegeEscalationRecorder = record
}

// SetSessionAnomalyRecorder connects invalidated browser sessions to breach
// records and account notifications.
func (m *Middleware) SetSessionAnomalyRecorder(record func(*http.Request, *Session, bool)) {
	m.sessionAnomalyRecorder = record
}

// SetLogger supplies the application audit logger to auth middleware.
func (m *Middleware) SetLogger(logger *Logger) {
	m.logger = logger
}

// NewMiddleware creates a new Middleware instance
func NewMiddleware(auth *Auth) *Middleware {
	return &Middleware{auth: auth}
}

// SetSecurityHeaderConfig supplies live security-header settings.
func (m *Middleware) SetSecurityHeaderConfig(configure func() config.WebConfig) {
	if m != nil {
		m.securityHeaderConfig = configure
	}
}

// SetSessionManager supplies the persistent browser-session store before the
// router starts serving requests.
func (m *Middleware) SetSessionManager(sessions *SessionManager) {
	m.sessions = sessions
}

// SetAdminMFAPolicy supplies live admin MFA requirement and allowed methods.
func (m *Middleware) SetAdminMFAPolicy(required func() bool, methods func() []string, settingsURL func(string) string) {
	m.adminMFARequired, m.adminMFAMethods, m.adminMFASettingsURL = required, methods, settingsURL
}

// SetUserMFAPolicy supplies live Regular User MFA requirement and allowed methods.
func (m *Middleware) SetUserMFAPolicy(required func() bool, methods func() []string) {
	m.userMFARequired, m.userMFAMethods = required, methods
}

func (m *Middleware) requireUserMFA(w http.ResponseWriter, r *http.Request, userID string) bool {
	if m.userMFARequired == nil || !m.userMFARequired() || allowedDuringMFAEnrollment(r) {
		return true
	}
	methods := []string{"totp", "passkey"}
	if m.userMFAMethods != nil {
		methods = m.userMFAMethods()
	}
	enrolled, err := m.auth.db.HasActiveMFAForMethods("user", userID, methods)
	if err != nil {
		m.forbiddenResponse(w, "MFA_STATUS_UNAVAILABLE")
		return false
	}
	if enrolled {
		return true
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		m.mfaEnrollmentRequiredResponse(w, "/users/security")
		return false
	}
	http.Redirect(w, r, "/users/security", http.StatusSeeOther)
	return false
}

func allowedDuringMFAEnrollment(r *http.Request) bool {
	path := strings.TrimSuffix(r.URL.Path, "/")
	if strings.HasSuffix(path, "/users/security") || strings.HasSuffix(path, "/users/security/2fa") || strings.Contains(path, "/users/security/2fa/") || strings.HasSuffix(path, "/users/security/passkeys") || strings.Contains(path, "/users/security/passkeys/") || strings.HasSuffix(path, "/users/security/recovery") || strings.HasSuffix(path, "/users/security/recovery/regenerate") || strings.HasSuffix(path, "/users/security/recovery-keys/ack") || strings.HasSuffix(path, "/users/security/reauth/passkey/challenge") || strings.HasSuffix(path, "/users/reauthenticate") || strings.HasSuffix(path, "/users/reauthenticate/passkey/challenge") || strings.HasSuffix(path, "/users/logout") || strings.HasSuffix(path, "/server/auth/logout") {
		return true
	}
	return false
}

func (m *Middleware) requireAdminMFA(w http.ResponseWriter, r *http.Request, adminID, username string) bool {
	if m.adminMFARequired == nil || !m.adminMFARequired() || strings.Contains(r.URL.Path, "/profile/security") || strings.HasSuffix(r.URL.Path, "/logout") {
		return true
	}
	methods := []string{"totp", "passkey"}
	if m.adminMFAMethods != nil {
		methods = m.adminMFAMethods()
	}
	enrolled, err := m.auth.db.HasActiveMFAForMethods("admin", adminID, methods)
	if err != nil {
		m.forbiddenResponse(w, "MFA_STATUS_UNAVAILABLE")
		return false
	}
	if enrolled {
		return true
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		securityURL := "/server/security"
		if m.adminMFASettingsURL != nil {
			securityURL = m.adminMFASettingsURL(username)
		}
		m.mfaEnrollmentRequiredResponse(w, securityURL)
		return false
	}
	if m.adminMFASettingsURL != nil {
		http.Redirect(w, r, m.adminMFASettingsURL(username), http.StatusSeeOther)
		return false
	}
	m.forbiddenResponse(w, "MFA_ENROLLMENT_REQUIRED")
	return false
}

func (m *Middleware) mfaEnrollmentRequiredResponse(w http.ResponseWriter, securityURL string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_, _ = fmt.Fprintf(w, `{"error":"MFA_ENROLLMENT_REQUIRED","security_url":%q}`, securityURL)
}

func (m *Middleware) BrowserSessionOwner(sessionID, ownerType string) (string, bool) {
	if m.sessions == nil || (ownerType != "admin" && ownerType != "user") {
		return "", false
	}
	session, ok := m.sessions.ValidateTypedSession(sessionID, ownerType)
	if !ok || session.UserID == "" {
		return "", false
	}
	return session.UserID, true
}

// RequireUserSession authenticates a browser request using only the
// user_session cookie and regular-user session table.
func (m *Middleware) RequireUserSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, ok := m.browserSession(w, r, "user_session", "user")
		if !ok {
			return
		}
		user, err := m.auth.GetUserByID(session.UserID)
		if err != nil || !user.IsActive() {
			m.redirectToLogin(w, r)
			return
		}
		if m.requirePasswordChange(w, r, "user", session.UserID) {
			return
		}
		if !m.requireUserMFA(w, r, session.UserID) {
			return
		}
		next.ServeHTTP(w, r.WithContext(sessionContext(r.Context(), session, user.Role)))
	})
}

// RequireAdminSession authenticates a browser request using only the
// admin_session cookie and Server Admin session table.
func (m *Middleware) RequireAdminSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if m.sessions == nil {
			http.Error(w, "browser sessions are unavailable", http.StatusServiceUnavailable)
			return
		}
		cookie, err := r.Cookie("admin_session")
		if err != nil || cookie.Value == "" {
			m.redirectRegularUserOrLogin(w, r)
			return
		}
		session, ok := m.observeBrowserSession(r, cookie.Value, "admin")
		if !ok {
			m.redirectRegularUserOrLogin(w, r)
			return
		}
		_, err = m.auth.db.GetServerAdminByID(session.UserID)
		if err != nil {
			m.redirectRegularUserOrLogin(w, r)
			return
		}
		if m.primaryRecoveryPending != nil && m.primaryRecoveryPending(session.UserID) {
			m.redirectToLogin(w, r)
			return
		}
		if m.requirePasswordChange(w, r, "admin", session.UserID) {
			return
		}
		if !m.requireAdminMFA(w, r, session.UserID, session.Username) {
			return
		}
		next.ServeHTTP(w, r.WithContext(sessionContext(r.Context(), session, "admin")))
	})
}

func (m *Middleware) redirectRegularUserOrLogin(w http.ResponseWriter, r *http.Request) {
	if m.sessions != nil {
		cookie, err := r.Cookie("user_session")
		if err == nil && cookie.Value != "" {
			if session, ok := m.observeBrowserSession(r, cookie.Value, "user"); ok {
				if user, err := m.auth.GetUserByID(session.UserID); err == nil && user.IsActive() {
					http.Redirect(w, r, "/users/", http.StatusSeeOther)
					return
				}
			}
		}
	}
	m.redirectToLogin(w, r)
}

// OptionalUserSession adds regular-user identity to browser requests when a
// valid user_session cookie is present. Invalid or absent cookies remain
// anonymous so public profile pages preserve their public behavior.
func (m *Middleware) OptionalUserSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("user_session")
		if err != nil || cookie.Value == "" || m.sessions == nil {
			next.ServeHTTP(w, r)
			return
		}
		session, ok := m.observeBrowserSession(r, cookie.Value, "user")
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		user, err := m.auth.GetUserByID(session.UserID)
		if err != nil || !user.IsActive() {
			next.ServeHTTP(w, r)
			return
		}
		if !m.requireUserMFA(w, r, session.UserID) {
			return
		}
		next.ServeHTTP(w, r.WithContext(sessionContext(r.Context(), session, user.Role)))
	})
}

func (m *Middleware) browserSession(w http.ResponseWriter, r *http.Request, cookieName, userType string) (*Session, bool) {
	if m.sessions == nil {
		http.Error(w, "browser sessions are unavailable", http.StatusServiceUnavailable)
		return nil, false
	}
	cookie, err := r.Cookie(cookieName)
	if err != nil || cookie.Value == "" {
		m.redirectToLogin(w, r)
		return nil, false
	}
	session, ok := m.observeBrowserSession(r, cookie.Value, userType)
	if !ok {
		m.redirectToLogin(w, r)
		return nil, false
	}
	return session, true
}

func (m *Middleware) observeBrowserSession(r *http.Request, token, userType string) (*Session, bool) {
	session, ok, anomaly, invalidated := m.sessions.ObserveTypedSessionIP(token, userType, ClientIP(r))
	if anomaly && m.sessionAnomalyRecorder != nil {
		m.sessionAnomalyRecorder(r, session, invalidated)
	}
	return session, ok
}

func (m *Middleware) redirectToLogin(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
}

func sessionContext(ctx context.Context, session *Session, role string) context.Context {
	claims := &JWTClaims{UserID: session.UserID, Username: session.Username, Role: role}
	ctx = context.WithValue(ctx, ContextKeyUserID, session.UserID)
	ctx = context.WithValue(ctx, ContextKeyUsername, session.Username)
	ctx = context.WithValue(ctx, ContextKeyRole, role)
	ctx = context.WithValue(ctx, ContextKeyUserType, session.UserType)
	return context.WithValue(ctx, ContextKeyClaims, claims)
}

// RequirePasswordChangeSession authenticates either browser account type for
// the shared forced-password-change page.
func (m *Middleware) RequirePasswordChangeSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if m.sessions == nil {
			http.Error(w, "browser sessions are unavailable", http.StatusServiceUnavailable)
			return
		}
		for _, candidate := range []struct{ cookie, kind string }{
			{"admin_session", "admin"}, {"user_session", "user"},
		} {
			cookie, err := r.Cookie(candidate.cookie)
			if err != nil || cookie.Value == "" {
				continue
			}
			session, ok := m.observeBrowserSession(r, cookie.Value, candidate.kind)
			if !ok {
				continue
			}
			if candidate.kind == "admin" {
				if _, err := m.auth.db.GetServerAdminByID(session.UserID); err != nil {
					continue
				}
			} else if user, err := m.auth.GetUserByID(session.UserID); err != nil || !user.IsActive() {
				continue
			}
			role := session.Role
			if m.requirePasswordChange(w, r, candidate.kind, session.UserID) {
				return
			}
			next.ServeHTTP(w, r.WithContext(sessionContext(r.Context(), session, role)))
			return
		}
		m.redirectToLogin(w, r)
	})
}

// RequirePasswordChangeAuth authenticates either account type for the API
// forced-password-change endpoint.
func (m *Middleware) RequirePasswordChangeAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := m.extractToken(r)
		if token == "" {
			m.unauthorizedResponse(w, "missing authorization token")
			return
		}
		var claims *JWTClaims
		var accountKind string
		if strings.HasPrefix(token, "adm_") || strings.HasPrefix(token, "usr_") {
			accountKind = "admin"
			if strings.HasPrefix(token, "usr_") {
				accountKind = "user"
			}
			var scope string
			var tokenID int64
			var err error
			claims, scope, tokenID, err = m.validateAPIToken(token, accountKind)
			if err != nil {
				m.apiTokenUnauthorizedResponse(w, r, token, err)
				return
			}
			if m.primaryRecoveryPending != nil && m.primaryRecoveryPending(claims.UserID) {
				m.unauthorizedResponse(w, "invalid or expired token")
				return
			}
			if !tokenScopeAllows(scope, r) {
				m.forbiddenResponse(w, "token scope does not allow this request")
				return
			}
			if err := m.auth.db.MarkAPITokenUsed(tokenID); err != nil {
				m.unauthorizedResponse(w, "token validation failed")
				return
			}
		} else {
			var err error
			claims, err = m.auth.ValidateToken(token)
			if err != nil {
				if m.recordTokenAuthFailure(w, r, token) {
					return
				}
				m.unauthorizedResponse(w, "invalid or expired token")
				return
			}
			accountKind = claims.AccountKind()
		}
		if m.requirePasswordChange(w, r, accountKind, claims.UserID) {
			return
		}
		ctx := context.WithValue(r.Context(), ContextKeyUserID, claims.UserID)
		ctx = context.WithValue(ctx, ContextKeyUsername, claims.Username)
		ctx = context.WithValue(ctx, ContextKeyRole, claims.Role)
		ctx = context.WithValue(ctx, ContextKeyClaims, claims)
		ctx = context.WithValue(ctx, ContextKeyUserType, accountKind)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (m *Middleware) requirePasswordChange(w http.ResponseWriter, r *http.Request, accountKind, accountID string) bool {
	expired, err := m.auth.PasswordExpired(accountKind, accountID, time.Now().UTC())
	if err != nil {
		http.Error(w, "password status is unavailable", http.StatusServiceUnavailable)
		return true
	}
	if !expired || allowedDuringPasswordChange(r) {
		return false
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		m.forbiddenResponse(w, "PASSWORD_CHANGE_REQUIRED")
		return true
	}
	http.Redirect(w, r, "/server/auth/password/change-required", http.StatusSeeOther)
	return true
}

func allowedDuringPasswordChange(r *http.Request) bool {
	path := strings.TrimSuffix(r.URL.Path, "/")
	if strings.HasSuffix(path, "/server/auth/password/change-required") {
		return r.Method == http.MethodGet || r.Method == http.MethodPost
	}
	if strings.HasSuffix(path, "/server/auth/logout") {
		return r.Method == http.MethodPost
	}
	return false
}

// IsSecureRequest reports whether a browser request arrived over TLS or over
// a trusted proxy that explicitly forwarded an HTTPS scheme. Proxy headers
// from untrusted peers are ignored.
func IsSecureRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if !isTrustedPeer(r.RemoteAddr) {
		return false
	}
	if value := forwardedSchemeValue(r.Header.Get("X-Forwarded-Proto")); value != "" {
		return strings.EqualFold(value, "https")
	}
	if value := forwardedSchemeValue(r.Header.Get("X-Forwarded-Ssl")); value != "" {
		return strings.EqualFold(value, "on")
	}
	if value := forwardedSchemeValue(r.Header.Get("X-Url-Scheme")); value != "" {
		return strings.EqualFold(value, "https")
	}
	return false
}

func forwardedSchemeValue(value string) string {
	return strings.TrimSpace(strings.Split(value, ",")[0])
}

// RequireAuth is middleware that requires authentication
func (m *Middleware) RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Extract token from Authorization header
		token := m.extractToken(r)
		if token == "" {
			m.unauthorizedResponse(w, "missing authorization token")
			return
		}

		if strings.HasPrefix(token, "usr_") {
			claims, scope, tokenID, err := m.validateAPIToken(token, "user")
			if err != nil {
				m.apiTokenUnauthorizedResponse(w, r, token, err)
				return
			}
			if !tokenScopeAllows(scope, r) {
				m.forbiddenResponse(w, "token scope does not allow this request")
				return
			}
			if err := m.auth.db.MarkAPITokenUsed(tokenID); err != nil {
				m.unauthorizedResponse(w, "token validation failed")
				return
			}
			ctx := context.WithValue(r.Context(), ContextKeyUserID, claims.UserID)
			ctx = context.WithValue(ctx, ContextKeyUsername, claims.Username)
			ctx = context.WithValue(ctx, ContextKeyRole, claims.Role)
			ctx = context.WithValue(ctx, ContextKeyClaims, claims)
			ctx = context.WithValue(ctx, ContextKeyTokenScope, scope)
			ctx = context.WithValue(ctx, ContextKeyUserType, "user")
			if m.requirePasswordChange(w, r, "user", claims.UserID) {
				return
			}
			if !m.requireUserMFA(w, r, claims.UserID) {
				return
			}
			m.recordUserAPIRequest(r, claims.UserID)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		// Validate a legacy login credential.
		claims, err := m.auth.ValidateToken(token)
		if err != nil {
			if m.recordTokenAuthFailure(w, r, token) {
				return
			}
			m.unauthorizedResponse(w, "invalid or expired token")
			return
		}
		if claims.AccountKind() == "admin" {
			m.forbiddenResponse(w, "regular user authentication required")
			return
		}
		if m.requirePasswordChange(w, r, "user", claims.UserID) {
			return
		}
		if !m.requireUserMFA(w, r, claims.UserID) {
			return
		}

		// Add claims to context
		ctx := context.WithValue(r.Context(), ContextKeyUserID, claims.UserID)
		ctx = context.WithValue(ctx, ContextKeyUsername, claims.Username)
		ctx = context.WithValue(ctx, ContextKeyRole, claims.Role)
		ctx = context.WithValue(ctx, ContextKeyClaims, claims)
		ctx = context.WithValue(ctx, ContextKeyUserType, "user")

		// Call next handler with enriched context
		m.recordUserAPIRequest(r, claims.UserID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (m *Middleware) recordUserAPIRequest(r *http.Request, userID string) {
	if !strings.HasPrefix(r.URL.Path, "/api/") || userID == "" {
		return
	}
	_ = m.auth.db.RecordUserActivity(userID, "api_request", "success", time.Now().UTC())
}

// RequireRole is middleware that requires a specific role
func (m *Middleware) RequireRole(role string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// First, ensure user is authenticated
			userRole, ok := r.Context().Value(ContextKeyRole).(string)
			if !ok {
				m.unauthorizedResponse(w, "authentication required")
				return
			}

			// Check if user has required role
			if userRole != role {
				m.forbiddenResponse(w, "insufficient permissions")
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RequireAdmin requires an identity in the separate Server Admin store.
func (m *Middleware) RequireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			m.unauthorizedResponse(w, "missing authorization token")
			return
		}
		token := m.extractToken(r)
		if token == "" {
			m.unauthorizedResponse(w, "missing authorization token")
			return
		}
		if strings.HasPrefix(token, "usr_") {
			if _, _, tokenID, err := m.validateAPIToken(token, "user"); err == nil {
				revoked, revokeErr := m.auth.db.DeleteAPITokenByID(tokenID)
				if m.privilegeEscalationRecorder != nil {
					m.privilegeEscalationRecorder(r, revokeErr == nil && revoked)
				}
				m.forbiddenResponse(w, "insufficient permissions")
				return
			}
		}
		if strings.HasPrefix(token, "adm_") {
			claims, scope, tokenID, err := m.validateAPIToken(token, "admin")
			if err != nil {
				m.apiTokenUnauthorizedResponse(w, r, token, err)
				return
			}
			if m.primaryRecoveryPending != nil && m.primaryRecoveryPending(claims.UserID) {
				m.unauthorizedResponse(w, "invalid or expired token")
				return
			}
			if !tokenScopeAllows(scope, r) {
				m.forbiddenResponse(w, "token scope does not allow this request")
				return
			}
			if err := m.auth.db.MarkAPITokenUsed(tokenID); err != nil {
				m.unauthorizedResponse(w, "token validation failed")
				return
			}
			ctx := context.WithValue(r.Context(), ContextKeyUserID, claims.UserID)
			ctx = context.WithValue(ctx, ContextKeyUsername, claims.Username)
			ctx = context.WithValue(ctx, ContextKeyRole, claims.Role)
			ctx = context.WithValue(ctx, ContextKeyClaims, claims)
			ctx = context.WithValue(ctx, ContextKeyTokenScope, scope)
			ctx = context.WithValue(ctx, ContextKeyUserType, "admin")
			if m.requirePasswordChange(w, r, "admin", claims.UserID) {
				return
			}
			if !m.requireAdminMFA(w, r, claims.UserID, claims.Username) {
				return
			}
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		claims, err := m.auth.ValidateToken(token)
		if err != nil {
			if m.recordTokenAuthFailure(w, r, token) {
				return
			}
			m.unauthorizedResponse(w, "invalid or expired token")
			return
		}
		if claims.AccountKind() != "admin" {
			m.forbiddenResponse(w, "insufficient permissions")
			return
		}
		if m.primaryRecoveryPending != nil && m.primaryRecoveryPending(claims.UserID) {
			m.unauthorizedResponse(w, "invalid or expired token")
			return
		}
		if m.requirePasswordChange(w, r, "admin", claims.UserID) {
			return
		}
		if !m.requireAdminMFA(w, r, claims.UserID, claims.Username) {
			return
		}
		ctx := context.WithValue(r.Context(), ContextKeyUserID, claims.UserID)
		ctx = context.WithValue(ctx, ContextKeyUsername, claims.Username)
		ctx = context.WithValue(ctx, ContextKeyRole, claims.Role)
		ctx = context.WithValue(ctx, ContextKeyClaims, claims)
		ctx = context.WithValue(ctx, ContextKeyUserType, "admin")
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RequireActiveUser is middleware that ensures the user is active
func (m *Middleware) RequireActiveUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Get user ID from context
		userID, ok := r.Context().Value(ContextKeyUserID).(string)
		if !ok {
			m.unauthorizedResponse(w, "authentication required")
			return
		}

		// Get user from database
		user, err := m.auth.GetUserByID(userID)
		if err != nil {
			m.unauthorizedResponse(w, "user not found")
			return
		}

		// Check if user is active
		if !user.IsActive() {
			m.forbiddenResponse(w, "user account is not active")
			return
		}

		next.ServeHTTP(w, r)
	})
}

// OptionalAuth is middleware that optionally authenticates if token is present
func (m *Middleware) OptionalAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Extract token from Authorization header
		token := m.extractToken(r)
		if token == "" {
			// No token, continue without authentication
			next.ServeHTTP(w, r)
			return
		}

		if strings.HasPrefix(token, "usr_") {
			claims, scope, tokenID, err := m.validateAPIToken(token, "user")
			if err == nil && tokenScopeAllows(scope, r) {
				if m.auth.db.MarkAPITokenUsed(tokenID) != nil {
					next.ServeHTTP(w, r)
					return
				}
				ctx := context.WithValue(r.Context(), ContextKeyUserID, claims.UserID)
				ctx = context.WithValue(ctx, ContextKeyUsername, claims.Username)
				ctx = context.WithValue(ctx, ContextKeyRole, claims.Role)
				ctx = context.WithValue(ctx, ContextKeyClaims, claims)
				ctx = context.WithValue(ctx, ContextKeyTokenScope, scope)
				r = r.WithContext(ctx)
				if !m.requireUserMFA(w, r, claims.UserID) {
					return
				}
			}
			next.ServeHTTP(w, r)
			return
		}

		// Validate a legacy login credential.
		claims, err := m.auth.ValidateToken(token)
		if err != nil {
			// Invalid token, continue without authentication
			next.ServeHTTP(w, r)
			return
		}

		// Add claims to context
		ctx := context.WithValue(r.Context(), ContextKeyUserID, claims.UserID)
		ctx = context.WithValue(ctx, ContextKeyUsername, claims.Username)
		ctx = context.WithValue(ctx, ContextKeyRole, claims.Role)
		ctx = context.WithValue(ctx, ContextKeyClaims, claims)
		if claims.AccountKind() == "user" && !m.requireUserMFA(w, r.WithContext(ctx), claims.UserID) {
			return
		}

		// Call next handler with enriched context
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (m *Middleware) validateAPIToken(raw, ownerType string) (*JWTClaims, string, int64, error) {
	if m.auth == nil || m.auth.db == nil {
		return nil, "", 0, ErrInvalidToken
	}
	var expectedPrefix string
	switch ownerType {
	case "user":
		expectedPrefix = "usr_"
	case "admin":
		expectedPrefix = "adm_"
	default:
		return nil, "", 0, ErrInvalidToken
	}
	if !strings.HasPrefix(raw, expectedPrefix) || len(raw) != len(expectedPrefix)+32 {
		return nil, "", 0, ErrInvalidToken
	}
	digest := sha256.Sum256([]byte(raw))
	record, err := m.auth.db.LookupAPIToken(hex.EncodeToString(digest[:]))
	if errors.Is(err, store.ErrAPITokenRevoked) || errors.Is(err, store.ErrAPITokenExpired) {
		return nil, "", 0, err
	}
	if err != nil || record.OwnerType != ownerType || record.OwnerID == "" || record.TokenPrefix != raw[:8] {
		return nil, "", 0, ErrInvalidToken
	}
	claims := &JWTClaims{UserID: record.OwnerID, Role: ownerType}
	if ownerType == "user" {
		user, err := m.auth.GetUserByID(record.OwnerID)
		if err != nil || !user.IsActive() {
			return nil, "", 0, ErrInvalidToken
		}
		claims.Username = user.Username
		claims.Role = user.Role
	} else {
		admin, err := m.auth.db.GetServerAdminByID(record.OwnerID)
		if err != nil || m.auth.pendingSetupAdmin(record.OwnerID) {
			return nil, "", 0, ErrInvalidToken
		}
		claims.Username = admin.Username
		claims.Role = "admin"
	}
	return claims, record.Scope, record.ID, nil
}

func (m *Middleware) apiTokenUnauthorizedResponse(w http.ResponseWriter, r *http.Request, token string, err error) {
	if m.recordTokenAuthFailure(w, r, token) {
		return
	}
	if errors.Is(err, store.ErrAPITokenRevoked) {
		if m.logger != nil && strings.HasPrefix(r.UserAgent(), "cassocial-cli/") {
			prefix := token
			if len(prefix) > 8 {
				prefix = prefix[:8]
			}
			m.logger.LogAudit("", "cli.token_revoked_detected", "api_token", map[string]interface{}{
				"token_prefix": prefix,
				"user_agent":   r.UserAgent(),
				"ip":           ClientIP(r),
			})
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"TOKEN_REVOKED","message":"API token was revoked"}`))
		return
	}
	if errors.Is(err, store.ErrAPITokenExpired) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"TOKEN_EXPIRED","message":"API token has expired"}`))
		return
	}
	m.unauthorizedResponse(w, "invalid API token")
}

func (m *Middleware) recordAuthFailure(r *http.Request) {
	if m.authFailureRecorder != nil {
		m.authFailureRecorder(ClientIP(r))
	}
}

func (m *Middleware) recordTokenAuthFailure(w http.ResponseWriter, r *http.Request, token string) bool {
	m.recordAuthFailure(r)
	if m.tokenFailureRecorder == nil {
		return false
	}
	blocked, resetAt := m.tokenFailureRecorder(token)
	if !blocked {
		return false
	}
	seconds := int(time.Until(resetAt).Seconds()) + 1
	if seconds < 1 {
		seconds = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = w.Write([]byte(`{"ok":false,"error":"RATE_LIMITED","message":"Too many requests"}`))
	return true
}

func tokenScopeAllows(scope string, r *http.Request) bool {
	safeMethod := r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions
	switch scope {
	case "global":
		return true
	case "read":
		return safeMethod
	case "read-write":
		if r.Method == http.MethodDelete {
			return false
		}
		if !safeMethod && (pathWithin(r.URL.Path, "/server") || strings.Contains(r.URL.Path, "/server/")) {
			return false
		}
		return true
	case "agent":
		if !strings.Contains(r.URL.Path, "/agents/") {
			return false
		}
		return r.Method == http.MethodPost || safeMethod
	default:
		return false
	}
}

// RateLimitByUser is middleware that applies rate limiting per user
func (m *Middleware) RateLimitByUser(limiter *RateLimiter) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Get user ID from context (may be empty for unauthenticated requests)
			userID, _ := r.Context().Value(ContextKeyUserID).(string)
			if userID == "" {
				// Use IP address for unauthenticated users
				userID = getIPAddress(r)
			}

			// Check rate limit
			if !limiter.Allow(userID) {
				m.rateLimitResponse(w, "rate limit exceeded")
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// CORS is middleware that handles CORS headers
func (m *Middleware) CORS(allowedOrigins []string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")

			// Check if origin is allowed
			allowed := false
			for _, allowedOrigin := range allowedOrigins {
				if allowedOrigin == "*" || allowedOrigin == origin {
					allowed = true
					break
				}
			}

			if allowed {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
				w.Header().Set("Access-Control-Allow-Credentials", "true")
				w.Header().Set("Access-Control-Max-Age", "3600")
			}

			// Handle preflight requests
			if r.Method == "OPTIONS" {
				w.WriteHeader(http.StatusOK)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// SecurityHeaders is middleware that adds security headers
func (m *Middleware) SecurityHeaders(next http.Handler) http.Handler {
	return m.SecurityHeadersWithPolicy(next, nil)
}

// SecurityHeadersWithPolicy allows the router to add its request-specific CSP
// connect sources while keeping the shared security headers centralized.
func (m *Middleware) SecurityHeadersWithPolicy(next http.Handler, contentSecurityPolicy func(*http.Request) string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Security headers as per SPEC
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-XSS-Protection", "1; mode=block")
		webConfig := config.WebConfig{CSP: config.WebCSPConfig{Enabled: true}, HSTS: config.WebHSTSConfig{Enabled: true, MaxAgeSeconds: 31536000}}
		if m.securityHeaderConfig != nil {
			webConfig = m.securityHeaderConfig()
		}
		if webConfig.HSTS.Enabled && webConfig.HSTS.MaxAgeSeconds > 0 {
			w.Header().Set("Strict-Transport-Security", fmt.Sprintf("max-age=%d", webConfig.HSTS.MaxAgeSeconds))
		}
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		policy := "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' data:;"
		if !webConfig.CSP.Enabled {
			policy = ""
		} else if contentSecurityPolicy != nil {
			if dynamicPolicy := contentSecurityPolicy(r); dynamicPolicy != "" {
				policy = dynamicPolicy
			}
		}
		if policy != "" {
			w.Header().Set("Content-Security-Policy", policy)
		}

		next.ServeHTTP(w, r)
	})
}

// ExtractToken extracts a bearer token from the Authorization header.
// Browser sessions use separate typed session cookies and are handled by the
// session middleware methods.
func (m *Middleware) ExtractToken(r *http.Request) string {
	return m.extractToken(r)
}

// extractToken extracts the JWT token from the Authorization header
func (m *Middleware) extractToken(r *http.Request) string {
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		return ""
	}

	// Expected format: "Bearer <token>"
	parts := strings.Split(authHeader, " ")
	if len(parts) != 2 || parts[0] != "Bearer" {
		return ""
	}

	return parts[1]
}

// unauthorizedResponse sends a 401 Unauthorized response
func (m *Middleware) unauthorizedResponse(w http.ResponseWriter, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"error":"` + message + `"}`))
}

// forbiddenResponse sends a 403 Forbidden response
func (m *Middleware) forbiddenResponse(w http.ResponseWriter, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(`{"error":"` + message + `"}`))
}

// rateLimitResponse sends a 429 Too Many Requests response
func (m *Middleware) rateLimitResponse(w http.ResponseWriter, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = w.Write([]byte(`{"error":"` + message + `"}`))
}

// getIPAddress extracts the real IP address from the request
func getIPAddress(r *http.Request) string {
	return ClientIP(r)
}

// GetUserIDFromContext extracts the user ID from request context
func GetUserIDFromContext(ctx context.Context) (string, bool) {
	userID, ok := ctx.Value(ContextKeyUserID).(string)
	return userID, ok
}

// GetUsernameFromContext extracts the username from request context
func GetUsernameFromContext(ctx context.Context) (string, bool) {
	username, ok := ctx.Value(ContextKeyUsername).(string)
	return username, ok
}

// GetRoleFromContext extracts the role from request context
func GetRoleFromContext(ctx context.Context) (string, bool) {
	role, ok := ctx.Value(ContextKeyRole).(string)
	return role, ok
}

// GetClaimsFromContext extracts the full JWT claims from request context
func GetClaimsFromContext(ctx context.Context) (*JWTClaims, bool) {
	claims, ok := ctx.Value(ContextKeyClaims).(*JWTClaims)
	return claims, ok
}

// IsAdmin checks if the user in context is an admin
func IsAdmin(ctx context.Context) bool {
	role, ok := GetRoleFromContext(ctx)
	return ok && role == "admin"
}
