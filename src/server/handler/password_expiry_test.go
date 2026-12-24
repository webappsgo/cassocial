package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
)

func TestExpiredPasswordBearerCanChangeInPlace(t *testing.T) {
	h := newTestAuthHandlers(t)
	h.auth.SetPasswordPolicy(config.PasswordPolicyConfig{MinLength: 8, MaxAgeDays: 1})
	user, err := h.auth.Register("expiredbearer", "expiredbearer@example.invalid", "OldPass123!")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if _, err := h.db.ExecR(`UPDATE users SET password_changed_at = ? WHERE id = ?`, h.db.BindTime(time.Now().Add(-48*time.Hour)), user.ID); err != nil {
		t.Fatalf("expire password: %v", err)
	}
	token, err := h.auth.GenerateToken(user)
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	blocked := httptest.NewRecorder()
	protectedBeforeChange := httptest.NewRequest(http.MethodGet, "/api/v1/users/settings", nil)
	protectedBeforeChange.Header.Set("Authorization", "Bearer "+token)
	server.NewMiddleware(h.auth).RequireAuth(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expired bearer credential reached a protected handler")
	})).ServeHTTP(blocked, protectedBeforeChange)
	if blocked.Code != http.StatusForbidden {
		t.Fatalf("expired bearer request status = %d, want %d", blocked.Code, http.StatusForbidden)
	}

	body, err := json.Marshal(map[string]string{"new_password": "NewPassword456!"})
	if err != nil {
		t.Fatalf("marshal new password: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/password/change-required", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	server.NewMiddleware(h.auth).RequirePasswordChangeAuth(http.HandlerFunc(h.ChangeRequired)).ServeHTTP(response, req)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"changed":true`) {
		t.Fatalf("change-required API response = %d %s", response.Code, response.Body.String())
	}

	called := false
	protected := httptest.NewRequest(http.MethodGet, "/api/v1/users/settings", nil)
	protected.Header.Set("Authorization", "Bearer "+token)
	server.NewMiddleware(h.auth).RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	})).ServeHTTP(httptest.NewRecorder(), protected)
	if !called {
		t.Fatal("the same bearer credential remained restricted after changing its password")
	}
}

func TestPasswordExpiryTreatsUndatedRowsAsExpiredOnlyWhenEnabled(t *testing.T) {
	h := newTestAuthHandlers(t)
	user, err := h.auth.Register("undatedpassword", "undatedpassword@example.invalid", "OldPass123!")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if _, err := h.db.ExecR(`UPDATE users SET password_changed_at = NULL WHERE id = ?`, user.ID); err != nil {
		t.Fatalf("clear password timestamp: %v", err)
	}
	expired, err := h.auth.PasswordExpired("user", user.ID, time.Now().UTC())
	if err != nil || expired {
		t.Fatalf("expiry with no max_age_days = %v, %v; want false", expired, err)
	}
	h.auth.SetPasswordPolicy(config.PasswordPolicyConfig{MinLength: 8, MaxAgeDays: 1})
	expired, err = h.auth.PasswordExpired("user", user.ID, time.Now().UTC())
	if err != nil || !expired {
		t.Fatalf("expiry for undated password = %v, %v; want true", expired, err)
	}
}

func TestPasswordChangeRequiredPageUsesTranslations(t *testing.T) {
	if err := initTemplates(); err != nil {
		t.Fatalf("initTemplates: %v", err)
	}
	translations := map[string]string{
		"auth.password_change_required.title":       "Cambio de contraseña requerido",
		"auth.password_change_required.description": "Establece una contraseña nueva para continuar.",
		"auth.new_password":                         "Contraseña nueva",
		"auth.password_change_required.submit":      "Cambiar contraseña",
		"auth.logout":                               "Cerrar sesión",
	}
	data := BaseTemplateData{
		SiteName:  "Cassocial",
		Lang:      "es",
		Direction: "ltr",
		T: func(key string) string {
			if value, ok := translations[key]; ok {
				return value
			}
			return key
		},
	}
	request := httptest.NewRequest(http.MethodGet, "/server/auth/password/change-required", nil)
	response := httptest.NewRecorder()
	renderTemplateStatusRequest(response, request, "password_change_required", data, http.StatusOK)
	for _, translated := range translations {
		if !strings.Contains(response.Body.String(), translated) {
			t.Errorf("rendered page is missing translated text %q", translated)
		}
	}
	if strings.Contains(response.Body.String(), "{{t") {
		t.Fatal("rendered page contains an unexpanded translation call")
	}
}

func TestExpiredBrowserSessionIsRestrictedAndRotated(t *testing.T) {
	h := newTestAuthHandlers(t)
	h.auth.SetPasswordPolicy(config.PasswordPolicyConfig{MinLength: 8, MaxAgeDays: 1})
	user, err := h.auth.Register("expiredbrowser", "expiredbrowser@example.invalid", "OldPass123!")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if _, err := h.db.ExecR(`UPDATE users SET password_changed_at = ? WHERE id = ?`, h.db.BindTime(time.Now().Add(-48*time.Hour)), user.ID); err != nil {
		t.Fatalf("expire password: %v", err)
	}
	sessions := server.NewSessionManager(60)
	t.Cleanup(func() { _ = sessions.Close() })
	h.sessions = sessions
	session, err := sessions.CreateSession(user.ID, user.Username, user.Role, "192.0.2.1", "test")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	middleware := server.NewMiddleware(h.auth)
	middleware.SetSessionManager(sessions)
	protected := httptest.NewRequest(http.MethodGet, "/users/settings", nil)
	protected.AddCookie(&http.Cookie{Name: "user_session", Value: session.CookieToken})
	response := httptest.NewRecorder()
	middleware.RequireUserSession(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expired browser session reached a protected handler")
	})).ServeHTTP(response, protected)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/password/change-required" {
		t.Fatalf("expired browser request = %d, location %q", response.Code, response.Header().Get("Location"))
	}

	form := url.Values{"csrf_token": {"test-csrf-token"}, "new_password": {"UpdatedPassword789!"}}
	change := httptest.NewRequest(http.MethodPost, "/server/auth/password/change-required", strings.NewReader(form.Encode()))
	change.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	change.AddCookie(&http.Cookie{Name: "user_session", Value: session.CookieToken})
	ctx := context.WithValue(change.Context(), server.ContextKeyUserID, user.ID)
	ctx = context.WithValue(ctx, server.ContextKeyUserType, "user")
	response = httptest.NewRecorder()
	h.ChangeRequired(response, change.WithContext(ctx))
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/users/" {
		t.Fatalf("browser password change = %d, location %q, body %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	var replacement *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "user_session" {
			replacement = cookie
		}
	}
	if replacement == nil || replacement.Value == session.CookieToken {
		t.Fatal("password change did not rotate the browser session ID")
	}
	if _, ok := sessions.ValidateTypedSession(session.CookieToken, "user"); ok {
		t.Fatal("old browser session remained valid after rotation")
	}
}
