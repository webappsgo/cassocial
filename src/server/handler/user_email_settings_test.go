package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/server"
)

func TestUserEmailSettingsPageAndImmediateChanges(t *testing.T) {
	rt := newTestRouter(t)
	userID := createTestUser(t, rt.db, "email-settings-user", "email-settings@example.invalid")
	password := "Email settings password 123!"
	passwordHash, err := server.HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if _, err := rt.db.ExecR(`UPDATE users SET password_hash = ? WHERE id = ?`, passwordHash, userID); err != nil {
		t.Fatalf("set test password: %v", err)
	}
	rt.authHandlers.auth.SetEmailVerificationRequired(false)

	get := withUserID(httptest.NewRequest(http.MethodGet, "/users/settings/email", nil), userID)
	getResponse := httptest.NewRecorder()
	rt.serveUserEmailSettingsPage(getResponse, get)
	if getResponse.Code != http.StatusOK || getResponse.Header().Get("Cache-Control") != "no-store, private" {
		t.Fatalf("GET status=%d headers=%v body=%s", getResponse.Code, getResponse.Header(), getResponse.Body.String())
	}
	for _, expected := range []string{`action="/users/settings/email/account"`, `action="/users/settings/email/notification"`, `name="current_password"`, `name="csrf_token"`} {
		if !strings.Contains(getResponse.Body.String(), expected) {
			t.Fatalf("email settings page missing %q: %s", expected, getResponse.Body.String())
		}
	}

	accountForm := url.Values{"csrf_token": {"csrf-test"}, "email": {"new-account@example.invalid"}, "current_password": {password}}
	accountRequest := withUserID(httptest.NewRequest(http.MethodPost, "/users/settings/email/account", strings.NewReader(accountForm.Encode())), userID)
	accountRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	accountResponse := httptest.NewRecorder()
	rt.changeUserAccountEmail(accountResponse, accountRequest)
	if accountResponse.Code != http.StatusSeeOther {
		t.Fatalf("account email change status=%d body=%s", accountResponse.Code, accountResponse.Body.String())
	}
	user, err := rt.db.GetUserByID(userID)
	if err != nil || user.Email != "new-account@example.invalid" || !user.EmailVerified {
		t.Fatalf("account email after change=%+v err=%v", user, err)
	}

	notificationForm := url.Values{"csrf_token": {"csrf-test"}, "email": {"notices@example.invalid"}, "current_password": {password}}
	notificationRequest := withUserID(httptest.NewRequest(http.MethodPost, "/users/settings/email/notification", strings.NewReader(notificationForm.Encode())), userID)
	notificationRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	notificationResponse := httptest.NewRecorder()
	rt.changeUserNotificationEmail(notificationResponse, notificationRequest)
	if notificationResponse.Code != http.StatusSeeOther {
		t.Fatalf("notification email change status=%d body=%s", notificationResponse.Code, notificationResponse.Body.String())
	}
	settings, err := rt.db.GetUserEmailSettings(userID)
	if err != nil || !settings.NotificationEmail.Valid || settings.NotificationEmail.String != "notices@example.invalid" || !settings.NotificationEmailVerified {
		t.Fatalf("notification email after change=%+v err=%v", settings, err)
	}
	useAccountForm := url.Values{"csrf_token": {"csrf-test"}, "use_account_email": {"on"}}
	useAccountRequest := withUserID(httptest.NewRequest(http.MethodPost, "/users/settings/email/use-account", strings.NewReader(useAccountForm.Encode())), userID)
	useAccountRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	useAccountResponse := httptest.NewRecorder()
	rt.useAccountEmailForNotifications(useAccountResponse, useAccountRequest)
	if useAccountResponse.Code != http.StatusSeeOther {
		t.Fatalf("use account email status=%d body=%s", useAccountResponse.Code, useAccountResponse.Body.String())
	}
	settings, err = rt.db.GetUserEmailSettings(userID)
	if err != nil || settings.NotificationEmail.Valid {
		t.Fatalf("use-account mode settings=%+v err=%v", settings, err)
	}
}

func TestUserEmailAccountChangeRequiresTOTPWhenEnrolled(t *testing.T) {
	rt := newTestRouter(t)
	userID := createTestUser(t, rt.db, "email-settings-mfa", "email-settings-mfa@example.invalid")
	password := "Email settings password 123!"
	passwordHash, err := server.HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if _, err := rt.db.ExecR(`UPDATE users SET password_hash = ? WHERE id = ?`, passwordHash, userID); err != nil {
		t.Fatalf("set test password: %v", err)
	}
	if _, err := rt.db.StoreTOTPSecret("user", userID, "JBSWY3DPEHPK3PXP", "active", nil, rt.cfg.Server.Security.EncryptionKey, time.Now().UTC()); err != nil {
		t.Fatalf("store test TOTP: %v", err)
	}
	form := url.Values{"csrf_token": {"csrf-test"}, "email": {"new-mfa@example.invalid"}, "current_password": {password}}
	request := withUserID(httptest.NewRequest(http.MethodPost, "/users/settings/email/account", strings.NewReader(form.Encode())), userID)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	rt.changeUserAccountEmail(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("missing TOTP status=%d body=%s, want 401", response.Code, response.Body.String())
	}
	user, err := rt.db.GetUserByID(userID)
	if err != nil || user.Email != "email-settings-mfa@example.invalid" {
		t.Fatalf("account email changed without TOTP: user=%+v err=%v", user, err)
	}
}

func TestUserEmailVerificationIsPendingUntilSingleUseConfirmation(t *testing.T) {
	rt := newTestRouter(t)
	userID := createTestUser(t, rt.db, "email-verification-user", "email-verification@example.invalid")
	token := "opaque-email-verification-token"
	hash := sha256.Sum256([]byte(token))
	tokenHash := hex.EncodeToString(hash[:])
	now := time.Now().UTC()
	if err := rt.db.SaveUserEmailVerification(userID, "pending@example.invalid", "account", tokenHash, now.Add(time.Hour)); err != nil {
		t.Fatalf("save verification: %v", err)
	}
	settings, err := rt.db.GetUserEmailSettings(userID)
	if err != nil || settings.AccountEmail != "email-verification@example.invalid" || settings.PendingAccountEmail != "pending@example.invalid" {
		t.Fatalf("pending email settings=%+v err=%v", settings, err)
	}
	valid, err := rt.db.UserEmailVerificationValid(tokenHash, now)
	if err != nil || !valid {
		t.Fatalf("verification valid=%v err=%v", valid, err)
	}
	get := httptest.NewRequest(http.MethodGet, "/server/auth/verify/"+token, nil)
	get.SetPathValue("code", token)
	getResponse := httptest.NewRecorder()
	rt.verifyUserEmailChange(getResponse, get)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), `action="/server/auth/verify/`+token+`"`) || strings.Contains(getResponse.Body.String(), `name="token"`) {
		t.Fatalf("verification GET status=%d body=%s", getResponse.Code, getResponse.Body.String())
	}
	confirm := httptest.NewRequest(http.MethodPost, "/server/auth/verify/"+token, strings.NewReader("csrf_token=csrf-test"))
	confirm.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	confirm.SetPathValue("code", token)
	confirmResponse := httptest.NewRecorder()
	rt.confirmUserEmailChange(confirmResponse, confirm)
	if confirmResponse.Code != http.StatusSeeOther {
		t.Fatalf("verification POST status=%d body=%s", confirmResponse.Code, confirmResponse.Body.String())
	}
	user, err := rt.db.GetUserByID(userID)
	if err != nil || user.Email != "pending@example.invalid" || !user.EmailVerified {
		t.Fatalf("confirmed account email=%+v err=%v", user, err)
	}
	replayRequest := httptest.NewRequest(http.MethodPost, "/server/auth/verify/"+token, strings.NewReader("csrf_token=csrf-test"))
	replayRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	replayRequest.SetPathValue("code", token)
	replay := httptest.NewRecorder()
	rt.confirmUserEmailChange(replay, replayRequest)
	if replay.Code != http.StatusNotFound {
		t.Fatalf("replayed verification status=%d, want 404", replay.Code)
	}
}
