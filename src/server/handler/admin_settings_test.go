package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAdminSettingsSavesAccountPolicyToAccountsArea(t *testing.T) {
	router := newTestRouter(t)
	form := url.Values{
		"site_name":                  {"Cassocial"},
		"site_description":           {"Social profiles"},
		"users_enabled":              {"on"},
		"registration_mode":          {"private"},
		"email_verification_enabled": {"on"},
		"password_reset_ttl":         {"30m"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/settings", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	router.saveAdminSettingsPage(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("save status = %d, body = %s", response.Code, response.Body.String())
	}
	if !router.cfg.Server.Users.Enabled || router.cfg.Server.Users.Registration.Mode != "private" {
		t.Fatalf("account settings = %+v, want enabled/private", router.cfg.Server.Users)
	}
	if router.cfg.Server.Auth.PasswordResetTTL != "30m" || router.authHandlers.auth.PasswordResetTTL() != 30*time.Minute {
		t.Fatalf("password reset lifetime = %q / %s, want 30m", router.cfg.Server.Auth.PasswordResetTTL, router.authHandlers.auth.PasswordResetTTL())
	}
	if router.authHandlers.publicRegistrationEnabled() {
		t.Fatal("private registration mode still permits public registration")
	}
	data, err := os.ReadFile(filepath.Join(router.cfg.ConfigDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "enabled: true") || !strings.Contains(string(data), "mode: private") {
		t.Fatalf("server.yml does not contain saved settings: %s", data)
	}
	if !strings.Contains(string(data), "require_email_verification: true") {
		t.Fatalf("server.yml does not contain saved email verification policy: %s", data)
	}
	if !strings.Contains(string(data), "password_reset_ttl: 30m") {
		t.Fatalf("server.yml does not contain the canonical password reset lifetime: %s", data)
	}
}

func TestAdminSettingsKeepsExternallyConfiguredAccountsReadOnly(t *testing.T) {
	router := newTestRouter(t)
	configPath := filepath.Join(router.cfg.ConfigDir, "server.d", "zz-local.yml")
	if err := os.MkdirAll(filepath.Dir(configPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("server:\n  users:\n    registration:\n      mode: private\nuser:\n  password_reset_ttl: 45m\n"), 0600); err != nil {
		t.Fatal(err)
	}
	modeOwner, err := router.cfg.UserRegistrationModeOwner()
	if err != nil || modeOwner != "server.d/zz-local.yml" {
		t.Fatalf("registration mode owner = %q, err = %v", modeOwner, err)
	}
	resetOwner, err := router.cfg.ConfigPathOwner([]string{"user", "password_reset_ttl"})
	if err != nil || resetOwner != "server.d/zz-local.yml" {
		t.Fatalf("password reset lifetime owner = %q, err = %v", resetOwner, err)
	}

	form := url.Values{
		"site_name":         {"Cassocial"},
		"site_description":  {"Social profiles"},
		"users_enabled":     {"on"},
		"registration_mode": {"open"},
		"password_reset_ttl": {"30m"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/settings", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	router.saveAdminSettingsPage(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("save status = %d, want 403", response.Code)
	}
	if router.cfg.Server.Users.Registration.Mode == "open" {
		t.Fatal("admin settings changed a value owned by another config file")
	}
}

func TestAdminSettingsRejectsInvalidPasswordResetLifetimeWithoutChangingConfig(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.Server.Auth.PasswordResetTTL = "1h"
	page := httptest.NewRecorder()
	router.serveAdminSettingsPage(page, httptest.NewRequest(http.MethodGet, "/server/administration/settings", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="password_reset_ttl"`) || !strings.Contains(page.Body.String(), `value="1h"`) {
		t.Fatalf("settings page status=%d missing current password reset lifetime: %s", page.Code, page.Body.String())
	}
	form := url.Values{
		"site_name":          {"Cassocial"},
		"site_description":   {"Social profiles"},
		"users_enabled":      {"on"},
		"registration_mode":  {"open"},
		"password_reset_ttl": {"0s"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/settings", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	router.saveAdminSettingsPage(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("save status = %d, want 400: %s", response.Code, response.Body.String())
	}
	if router.cfg.Server.Auth.PasswordResetTTL != "1h" || router.authHandlers.auth.PasswordResetTTL() != time.Hour {
		t.Fatalf("invalid lifetime changed active config: config=%q runtime=%s", router.cfg.Server.Auth.PasswordResetTTL, router.authHandlers.auth.PasswordResetTTL())
	}
}

func TestPrivateRegistrationIsNotPubliclyReachable(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.Server.Users.Enabled = true
	router.cfg.Server.Users.Registration.Mode = "private"
	router.authHandlers.ConfigureUserAccounts(true, "private")

	page := httptest.NewRecorder()
	router.serveRegisterPage(page, httptest.NewRequest(http.MethodGet, "/server/auth/register", nil))
	if page.Code != http.StatusNotFound {
		t.Fatalf("registration page status = %d, want 404", page.Code)
	}

	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/register", strings.NewReader(`{"username":"privateuser","email":"privateuser@example.invalid","password":"ValidPass1"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.authHandlers.Register(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("registration API status = %d, want 404", response.Code)
	}
}
