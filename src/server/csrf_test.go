package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
)

func newTestCSRFProtection(t *testing.T) *csrfProtection {
	t.Helper()
	auth := newTestAuth(t)
	protection, err := NewCSRFProtection(auth.db, config.WebCSRFConfig{
		Enabled: true, TokenLength: 32, CookieName: "csrf_token", HeaderName: "X-CSRF-Token", Secure: "auto",
	}, "administration", "")
	if err != nil {
		t.Fatalf("NewCSRFProtection: %v", err)
	}
	return protection
}

func TestCSRFProtectionIssuesCookieAndTemplateToken(t *testing.T) {
	protection := newTestCSRFProtection(t)
	var templateToken string
	handler := protection.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		templateToken = CSRFTokenFromContext(r)
		w.WriteHeader(http.StatusOK)
	}))
	request := httptest.NewRequest(http.MethodGet, "https://cassocial.invalid/users", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	cookie := response.Result().Cookies()
	if len(cookie) != 1 || cookie[0].Name != "csrf_token" {
		t.Fatalf("CSRF cookies = %#v, want one csrf_token cookie", cookie)
	}
	if cookie[0].HttpOnly || cookie[0].SameSite != http.SameSiteStrictMode || !cookie[0].Secure {
		t.Errorf("CSRF cookie posture = %#v, want non-HttpOnly, Secure, SameSite=Strict", cookie[0])
	}
	if templateToken == "" || templateToken != cookie[0].Value {
		t.Fatalf("template token %q does not match cookie value %q", templateToken, cookie[0].Value)
	}
	if !protection.validToken(templateToken, "") {
		t.Fatal("issued token does not have a valid HMAC")
	}
}

func TestCSRFSecretRotationKeepsPreviousSecretForOneHour(t *testing.T) {
	protection := newTestCSRFProtection(t)
	oldToken := protection.newToken("admin_session:admin-id")
	if err := protection.RotateSecret(); err != nil {
		t.Fatalf("RotateSecret: %v", err)
	}
	if !protection.validToken(oldToken, "admin_session:admin-id") {
		t.Fatal("token signed by previous secret was rejected during overlap")
	}
	newToken := protection.newToken("admin_session:admin-id")
	if newToken == oldToken || !protection.validToken(newToken, "admin_session:admin-id") {
		t.Fatal("token signed by current secret is invalid")
	}
	protection.mu.Lock()
	protection.previousEnd = time.Now().Add(-time.Second)
	protection.mu.Unlock()
	if protection.validToken(oldToken, "admin_session:admin-id") {
		t.Fatal("token signed by expired previous secret remains valid")
	}
}

func TestCSRFSecretRotatesAfter180Days(t *testing.T) {
	protection := newTestCSRFProtection(t)
	oldToken := protection.newToken("admin_session:admin-id")
	now := time.Now().UTC()
	stale := now.Add(-180*24*time.Hour - time.Minute).Format(time.RFC3339Nano)
	if _, err := protection.db.ExecR(`UPDATE app_secrets SET updated_at = ? WHERE name = ?`, stale, "csrf_token_secret"); err != nil {
		t.Fatalf("age CSRF secret: %v", err)
	}
	if err := protection.RotateSecretIfDue(now); err != nil {
		t.Fatalf("RotateSecretIfDue: %v", err)
	}
	if !protection.validToken(oldToken, "admin_session:admin-id") {
		t.Fatal("old token was rejected during periodic-rotation overlap")
	}
	if newToken := protection.newToken("admin_session:admin-id"); newToken == oldToken {
		t.Fatal("periodic rotation retained the old signing key")
	}
}

func TestCSRFProtectionParsesSharedSecureBooleanVocabulary(t *testing.T) {
	auth := newTestAuth(t)
	protection, err := NewCSRFProtection(auth.db, config.WebCSRFConfig{
		Enabled: true, TokenLength: 32, CookieName: "csrf_token", HeaderName: "X-CSRF-Token", Secure: "oui",
	}, "administration", "")
	if err != nil {
		t.Fatalf("NewCSRFProtection: %v", err)
	}
	if protection.config.Secure != "true" {
		t.Fatalf("normalized secure setting = %q, want true", protection.config.Secure)
	}
}

func TestCSRFProtectionRejectsCrossSiteSessionMutation(t *testing.T) {
	protection := newTestCSRFProtection(t)
	called := false
	handler := protection.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	request := httptest.NewRequest(http.MethodPost, "https://cassocial.invalid/users/settings", strings.NewReader("name=value"))
	request.Header.Set("Origin", "https://attacker.invalid")
	request.AddCookie(&http.Cookie{Name: "user_session", Value: "session-id"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if called {
		t.Fatal("cross-site mutation reached the handler without a CSRF token")
	}
	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.Code)
	}
	if got := strings.TrimSpace(response.Body.String()); got != `{"ok": false, "error": "CSRF_FAILED", "message": "CSRF token validation failed"}` {
		t.Fatalf("body = %s, want canonical CSRF failure body", got)
	}
}

func TestCSRFFailureLogUsesResolvedClientIP(t *testing.T) {
	logDir := t.TempDir()
	auth := newTestAuth(t)
	protection, err := NewCSRFProtection(auth.db, config.WebCSRFConfig{
		Enabled: true, TokenLength: 32, CookieName: "csrf_token", HeaderName: "X-CSRF-Token", Secure: "auto",
	}, "administration", logDir)
	if err != nil {
		t.Fatalf("NewCSRFProtection: %v", err)
	}
	ConfigureTrustedProxies(config.TrustedProxiesConfig{Additional: []string{"198.51.100.0/24"}}, "0.0.0.0")
	t.Cleanup(func() { ConfigureTrustedProxies(config.TrustedProxiesConfig{}, "0.0.0.0") })
	request := httptest.NewRequest(http.MethodPost, "https://cassocial.invalid/users/settings", nil)
	request.RemoteAddr = "198.51.100.15:443"
	request.Header.Set("Origin", "https://attacker.invalid")
	request.Header.Set("X-Forwarded-For", "203.0.113.8, 198.51.100.9")
	request.AddCookie(&http.Cookie{Name: "user_session", Value: "session-id"})
	protection.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(httptest.NewRecorder(), request)
	logData, err := os.ReadFile(filepath.Join(logDir, "security.log"))
	if err != nil {
		t.Fatalf("read security log: %v", err)
	}
	var entry map[string]string
	if err := json.Unmarshal(logData, &entry); err != nil {
		t.Fatalf("decode security log entry: %v", err)
	}
	if entry["event"] != "security.csrf_failure" || entry["ip"] != "203.0.113.8" {
		t.Fatalf("CSRF failure log entry = %#v, want resolved client IP 203.0.113.8", entry)
	}
}

func TestCSRFProtectionAcceptsMatchingCrossSiteFormToken(t *testing.T) {
	protection := newTestCSRFProtection(t)
	tokenRequest := httptest.NewRequest(http.MethodGet, "https://cassocial.invalid/users", nil)
	tokenRequest.AddCookie(&http.Cookie{Name: "user_session", Value: "session-id"})
	token := protection.tokenForRequest(tokenRequest)
	called := false
	handler := protection.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	request := httptest.NewRequest(http.MethodPost, "https://cassocial.invalid/users/settings", strings.NewReader("csrf_token="+token))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://attacker.invalid")
	request.AddCookie(&http.Cookie{Name: "user_session", Value: "session-id"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: token})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if !called {
		t.Fatalf("valid token rejected: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestCSRFProtectionBypassesBackendAndBearerRequests(t *testing.T) {
	protection := newTestCSRFProtection(t)
	for _, test := range []struct {
		path   string
		bearer bool
	}{{path: "/api/v1/users/settings"}, {path: "/server/auth/register", bearer: true}, {path: "/mcp"}} {
		path := test.path
		t.Run(path, func(t *testing.T) {
			called := false
			handler := protection.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
			request := httptest.NewRequest(http.MethodPost, "https://cassocial.invalid"+path, nil)
			request.Header.Set("Origin", "https://attacker.invalid")
			if test.bearer {
				request.Header.Set("Authorization", "Bearer API-token")
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if !called {
				t.Fatalf("backend or Bearer route was rejected: status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
}

func TestCSRFProtectionRequiresTokenOnPublicFrontendForms(t *testing.T) {
	protection := newTestCSRFProtection(t)
	handler := protection.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	request := httptest.NewRequest(http.MethodPost, "https://cassocial.invalid/server/auth/register", strings.NewReader("username=new-user"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://attacker.invalid")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("public frontend form status = %d, want 403", response.Code)
	}
}

func TestCSRFProtectionAcceptsTokenOnPublicFrontendForms(t *testing.T) {
	protection := newTestCSRFProtection(t)
	token := protection.tokenForRequest(httptest.NewRequest(http.MethodGet, "https://cassocial.invalid/server/auth/register", nil))
	called := false
	handler := protection.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	request := httptest.NewRequest(http.MethodPost, "https://cassocial.invalid/server/auth/register", strings.NewReader("csrf_token="+token))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://attacker.invalid")
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: token})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if !called {
		t.Fatalf("valid public frontend token rejected: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestCSRFProtectionBypassesSameOriginStrictSession(t *testing.T) {
	protection := newTestCSRFProtection(t)
	called := false
	handler := protection.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	request := httptest.NewRequest(http.MethodPost, "https://cassocial.invalid/users/settings", nil)
	request.Header.Set("Origin", "https://cassocial.invalid")
	request.AddCookie(&http.Cookie{Name: "user_session", Value: "session-id"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if !called {
		t.Fatalf("same-origin Strict session was rejected: status=%d", response.Code)
	}
}

func TestCSRFSecretPersistsAcrossProtectionInstances(t *testing.T) {
	auth := newTestAuth(t)
	first, err := loadOrCreateCSRFSecret(auth.db)
	if err != nil {
		t.Fatalf("first secret initialization: %v", err)
	}
	second, err := loadOrCreateCSRFSecret(auth.db)
	if err != nil {
		t.Fatalf("second secret initialization: %v", err)
	}
	if string(first) != string(second) {
		t.Fatal("CSRF secret changed across protection initialization")
	}
}

func TestCSRFTokenRotatesAfterLogin(t *testing.T) {
	protection := newTestCSRFProtection(t)
	oldToken := protection.tokenForRequest(httptest.NewRequest(http.MethodGet, "https://cassocial.invalid/server/auth/login", nil))
	handler := protection.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "user_session", Value: "new-session", Path: "/", SameSite: http.SameSiteStrictMode})
		http.Redirect(w, r, "/users", http.StatusSeeOther)
	}))
	request := httptest.NewRequest(http.MethodPost, "https://cassocial.invalid/server/auth/login", strings.NewReader("csrf_token="+oldToken))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: oldToken})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	var newToken string
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			newToken = cookie.Value
		}
	}
	if newToken == "" || newToken == oldToken || !protection.validToken(newToken, "user_session:new-session") {
		t.Fatalf("login response did not rotate CSRF token for new session: %q", newToken)
	}
}

func TestCSRFTokenRotatesAfterAdminUserChange(t *testing.T) {
	protection := newTestCSRFProtection(t)
	request := httptest.NewRequest(http.MethodPost, "https://cassocial.invalid/server/administration/users/42", nil)
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: "admin-session"})
	oldToken := protection.tokenForRequest(request)
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: oldToken})
	request.Header.Set("Origin", "https://cassocial.invalid")
	handler := protection.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/server/administration/users", http.StatusSeeOther)
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	var newToken string
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			newToken = cookie.Value
		}
	}
	if newToken == "" || newToken == oldToken || !protection.validToken(newToken, "admin_session:admin-session") {
		t.Fatalf("admin privilege-change response did not rotate CSRF token: %q", newToken)
	}
}

func TestCSRFTokenRotatesAfterAdminPathChange(t *testing.T) {
	protection := newTestCSRFProtection(t)
	protection.SetAdminPath("secure-center")
	request := httptest.NewRequest(http.MethodPost, "https://cassocial.invalid/server/secure-center/security/password", nil)
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: "admin-session"})
	oldToken := protection.tokenForRequest(request)
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: oldToken})
	request.Header.Set("Origin", "https://cassocial.invalid")
	handler := protection.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Redirect(w, request, "/server/secure-center", http.StatusSeeOther)
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	var newToken string
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			newToken = cookie.Value
		}
	}
	if newToken == "" || newToken == oldToken || !protection.validToken(newToken, "admin_session:admin-session") {
		t.Fatalf("admin privilege-change response did not rotate CSRF token after admin path change: %q", newToken)
	}
}

func TestCSRFTokenDoesNotRotateAfterFailedPrivilegeChange(t *testing.T) {
	protection := newTestCSRFProtection(t)
	request := httptest.NewRequest(http.MethodPost, "https://cassocial.invalid/users/security", nil)
	request.AddCookie(&http.Cookie{Name: "user_session", Value: "user-session"})
	oldToken := protection.tokenForRequest(request)
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: oldToken})
	request.Header.Set("Origin", "https://cassocial.invalid")
	handler := protection.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "invalid confirmation", http.StatusBadRequest)
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			t.Fatalf("failed privilege change rotated the CSRF token: %q", cookie.Value)
		}
	}
}

func TestCSRFTokenRotationKeepsExistingCookieWhenEntropyFails(t *testing.T) {
	protection := newTestCSRFProtection(t)
	request := httptest.NewRequest(http.MethodPost, "https://cassocial.invalid/server/auth/login", nil)
	oldToken := protection.tokenForRequest(request)
	protection.randomReader = strings.NewReader("")
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: oldToken})
	request.Header.Set("Origin", "https://cassocial.invalid")
	handler := protection.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "user_session", Value: "new-session", Path: "/"})
		http.Redirect(w, r, "/users", http.StatusSeeOther)
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			t.Fatalf("CSRF rotation wrote a replacement cookie after entropy failure: %q", cookie.Value)
		}
	}
}
