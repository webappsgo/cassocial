package handler

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestAdminProfileAPIScopesAccessAndUpdatesOwnIdentity(t *testing.T) {
	rt := newTestRouter(t)
	rt.authHandlers.auth.SetEmailVerificationRequired(false)
	passwordHash, err := server.HashPassword("Correct horse battery staple 42!")
	if err != nil {
		t.Fatal(err)
	}
	admin := &store.ServerAdmin{ID: "profile-admin-id", Username: "profileadmin", Email: "profileadmin@cassocial.invalid", EmailVerified: true, PasswordHash: passwordHash}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	if err := rt.db.UpdateAdminEmailImmediately(admin.ID, "alerts@cassocial.invalid", "notification", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	requestFor := func(username, body string) *http.Request {
		request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/profileadmin/profile", bytes.NewBufferString(body))
		request.SetPathValue("admin_username", "profileadmin")
		ctx := context.WithValue(request.Context(), server.ContextKeyUserID, admin.ID)
		ctx = context.WithValue(ctx, server.ContextKeyUsername, username)
		return request.WithContext(ctx)
	}

	response := httptest.NewRecorder()
	rt.getAdminProfileAPI(response, requestFor("differentadmin", ""))
	if response.Code != http.StatusNotFound {
		t.Fatalf("cross-admin profile status = %d, want %d", response.Code, http.StatusNotFound)
	}
	for _, body := range []string{"null", `{} {}`} {
		request := requestFor("profileadmin", body)
		response = httptest.NewRecorder()
		rt.updateAdminProfileAPI(response, request)
		if response.Code != http.StatusBadRequest {
			t.Errorf("invalid profile JSON %q status = %d, want %d", body, response.Code, http.StatusBadRequest)
		}
	}

	request := requestFor("profileadmin", `{"username":"profile-renamed","email":"profileadmin@cassocial.invalid","notification_email":null,"current_password":"Correct horse battery staple 42!"}`)
	response = httptest.NewRecorder()
	rt.updateAdminProfileAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("profile update status = %d: %s", response.Code, response.Body.String())
	}
	updated, err := rt.db.GetServerAdminByID(admin.ID)
	if err != nil || updated.Username != "profile-renamed" {
		t.Fatalf("updated admin = %+v, err=%v", updated, err)
	}
	emails, err := rt.db.GetAdminEmailSettings(admin.ID)
	if err != nil || emails.NotificationEmail.Valid || emails.NotificationEmailVerified {
		t.Fatalf("notification email settings = %+v, err=%v", emails, err)
	}
	notifications, err := rt.db.ListAdminNotifications(admin.ID, false, 10)
	if err != nil || len(notifications) != 1 || notifications[0].Type != "info" || !strings.Contains(notifications[0].Link, "/profile-renamed/profile") {
		t.Fatalf("profile update notifications = %+v, err=%v", notifications, err)
	}
}

func TestAdminProfileAPIRequiresPasswordForEmailChange(t *testing.T) {
	rt := newTestRouter(t)
	admin := &store.ServerAdmin{ID: "profile-password-admin-id", Username: "profilepassword", Email: "profilepassword@cassocial.invalid", PasswordHash: "invalid-hash"}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/profilepassword/profile", bytes.NewBufferString(`{"email":"new-profile@cassocial.invalid"}`))
	request.SetPathValue("admin_username", admin.Username)
	ctx := context.WithValue(request.Context(), server.ContextKeyUserID, admin.ID)
	ctx = context.WithValue(ctx, server.ContextKeyUsername, admin.Username)
	response := httptest.NewRecorder()
	rt.updateAdminProfileAPI(response, request.WithContext(ctx))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("email change without password status = %d, want %d", response.Code, http.StatusUnauthorized)
	}
	emails, err := rt.db.GetAdminEmailSettings(admin.ID)
	if err != nil || emails.AccountEmail != admin.Email {
		t.Fatalf("email after rejected update = %+v, err=%v", emails, err)
	}
}

func TestAdminProfilePasswordChangeRevokesOtherSessions(t *testing.T) {
	rt := newTestRouter(t)
	rt.authHandlers.auth.SetPasswordPolicy(config.PasswordPolicyConfig{MinLength: 8, HistoryCount: 2})
	oldPassword := "Old-admin-password-42!"
	oldHash, err := server.HashPassword(oldPassword)
	if err != nil {
		t.Fatal(err)
	}
	admin := &store.ServerAdmin{Username: "passwordprofile", Email: "passwordprofile@cassocial.invalid", PasswordHash: oldHash}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	if rt.authHandlers.sessions == nil {
		t.Fatal("persistent session manager was not initialized")
	}
	current, err := rt.authHandlers.sessions.CreateAdminSession(admin.ID, admin.Username, "admin", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	other, err := rt.authHandlers.sessions.CreateAdminSession(admin.ID, admin.Username, "admin", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/passwordprofile/profile/password", bytes.NewBufferString(`{"current_password":"Old-admin-password-42!","new_password":"New-admin-password-43!","confirm_password":"New-admin-password-43!"}`))
	request.SetPathValue("admin_username", admin.Username)
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: current.CookieToken})
	ctx := context.WithValue(request.Context(), server.ContextKeyUserID, admin.ID)
	ctx = context.WithValue(ctx, server.ContextKeyUsername, admin.Username)
	response := httptest.NewRecorder()
	rt.changeAdminProfilePasswordAPI(response, request.WithContext(ctx))
	if response.Code != http.StatusNoContent {
		t.Fatalf("password change status = %d: %s", response.Code, response.Body.String())
	}
	if _, err := rt.authHandlers.sessions.GetTypedSession(current.CookieToken, "admin"); err != nil {
		t.Fatalf("current session was revoked: %v", err)
	}
	if _, err := rt.authHandlers.sessions.GetTypedSession(other.CookieToken, "admin"); err == nil {
		t.Fatal("other admin session remains active")
	}
	if _, _, err := rt.authHandlers.auth.Login(admin.Username, oldPassword); err == nil {
		t.Fatal("old password still authenticates")
	}
	if _, _, err := rt.authHandlers.auth.Login(admin.Username, "New-admin-password-43!"); err != nil {
		t.Fatalf("new password does not authenticate: %v", err)
	}
	notifications, err := rt.db.ListAdminNotifications(admin.ID, false, 10)
	if err != nil || len(notifications) != 1 || !strings.Contains(notifications[0].Title, "Password changed") {
		t.Fatalf("password-change notifications = %+v, err=%v", notifications, err)
	}
	if err := rt.authHandlers.auth.ChangeAccountPassword("admin", admin.ID, "New-admin-password-43!", oldPassword, time.Now()); !errors.Is(err, server.ErrPasswordRecentlyUsed) {
		t.Fatalf("recent password reuse error = %v, want %q", err, server.ErrPasswordRecentlyUsed)
	}
}

func TestAdminProfilePasswordChangeSessionCleanupFailureFailsClosed(t *testing.T) {
	rt := newTestRouter(t)
	oldHash, err := server.HashPassword("Old-admin-password-42!")
	if err != nil {
		t.Fatal(err)
	}
	admin := &store.ServerAdmin{Username: "passwordrollback", Email: "passwordrollback@cassocial.invalid", PasswordHash: oldHash}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	oldSession, err := rt.authHandlers.sessions.CreateAdminSession(admin.ID, admin.Username, "admin", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	otherSession, err := rt.authHandlers.sessions.CreateAdminSession(admin.ID, admin.Username, "admin", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.db.ExecR(`CREATE TRIGGER reject_other_admin_session_delete BEFORE DELETE ON admin_sessions
		WHEN OLD.id = '` + otherSession.ID + `' BEGIN SELECT RAISE(ABORT, 'session cleanup unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/passwordrollback/profile/password", bytes.NewBufferString(`{"current_password":"Old-admin-password-42!","new_password":"New-admin-password-43!","confirm_password":"New-admin-password-43!"}`))
	request.SetPathValue("admin_username", admin.Username)
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: oldSession.CookieToken})
	ctx := context.WithValue(request.Context(), server.ContextKeyUserID, admin.ID)
	ctx = context.WithValue(ctx, server.ContextKeyUsername, admin.Username)
	response := httptest.NewRecorder()
	rt.changeAdminProfilePasswordAPI(response, request.WithContext(ctx))
	if response.Code != http.StatusInternalServerError {
		t.Fatalf("password change status = %d, want %d: %s", response.Code, http.StatusInternalServerError, response.Body.String())
	}
	if _, err := rt.authHandlers.sessions.GetTypedSession(oldSession.CookieToken, "admin"); err == nil {
		t.Fatal("pre-change admin session remained active after session cleanup failure")
	}
	if _, _, err := rt.authHandlers.auth.Login(admin.Username, "New-admin-password-43!"); err != nil {
		t.Fatalf("password was not committed before session cleanup failure: %v", err)
	}
}

func TestAdoptAdminProfileTokenPreservesCredentialAndDoesNotEchoIt(t *testing.T) {
	rt := newTestRouter(t)
	hash, err := server.HashPassword("Correct horse battery staple 42!")
	if err != nil {
		t.Fatal(err)
	}
	admin := &store.ServerAdmin{ID: "profile-adopt-admin", Username: "profileadopt", Email: "profileadopt@cassocial.invalid", PasswordHash: hash}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	oldRaw, candidateRaw := "adm_oldprofile_0123456789ABCDEFG", "adm_candidate_0123456789ABCDEFG"
	old := &store.UserAPIToken{Name: "profile", TokenPrefix: oldRaw[:8], TokenLast4: oldRaw[len(oldRaw)-4:], Scope: "global"}
	if err := rt.db.CreateAdminAPIToken(old, server.HashToken(oldRaw), admin.ID); err != nil {
		t.Fatal(err)
	}
	expires := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second)
	candidate := &store.UserAPIToken{Name: "automation", TokenPrefix: candidateRaw[:8], TokenLast4: candidateRaw[len(candidateRaw)-4:], Scope: "read", ExpiresAt: &expires}
	if err := rt.db.CreateAdminAPIToken(candidate, server.HashToken(candidateRaw), admin.ID); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"csrf_token": {"test-csrf"}, "existing_token": {candidateRaw}, "current_password": {"Correct horse battery staple 42!"}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/profileadopt/profile/token/existing", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetPathValue("admin_username", admin.Username)
	ctx := context.WithValue(request.Context(), server.ContextKeyUserID, admin.ID)
	ctx = context.WithValue(ctx, server.ContextKeyUsername, admin.Username)
	response := httptest.NewRecorder()
	rt.adoptAdminProfileTokenForm(response, request.WithContext(ctx))
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), candidateRaw) {
		t.Fatalf("adoption response = %d %s; secret must not be echoed", response.Code, response.Body.String())
	}
	profile, err := rt.db.GetAdminAPITokenByName(admin.ID, "profile")
	if err != nil || profile.ID != candidate.ID || profile.Scope != candidate.Scope || profile.TokenLast4 != candidateRaw[len(candidateRaw)-4:] || profile.ExpiresAt == nil || !profile.ExpiresAt.Equal(expires) {
		t.Fatalf("adopted profile token = %+v, %v", profile, err)
	}
	if _, err := rt.db.LookupAPIToken(server.HashToken(oldRaw)); err == nil {
		t.Fatal("replaced profile token remained active")
	}
	if _, err := rt.db.LookupAPIToken(server.HashToken(candidateRaw)); err != nil {
		t.Fatalf("adopted token stopped working: %v", err)
	}
}

func TestAdminProfileTokenCreateAndRegenerate(t *testing.T) {
	rt := newTestRouter(t)
	hash, err := server.HashPassword("Correct horse battery staple 42!")
	if err != nil {
		t.Fatal(err)
	}
	admin := &store.ServerAdmin{ID: "profile-token-admin", Username: "profiletoken", Email: "profiletoken@cassocial.invalid", PasswordHash: hash}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	requestFor := func(method, body string) *http.Request {
		request := httptest.NewRequest(method, "/api/v1/server/administration/profiletoken/profile/token", strings.NewReader(body))
		request.SetPathValue("admin_username", admin.Username)
		ctx := context.WithValue(request.Context(), server.ContextKeyUserID, admin.ID)
		ctx = context.WithValue(ctx, server.ContextKeyUsername, admin.Username)
		return request.WithContext(ctx)
	}
	response := httptest.NewRecorder()
	rt.getAdminProfileTokenAPI(response, requestFor(http.MethodGet, ""))
	if response.Code != http.StatusNotFound {
		t.Fatalf("missing profile token status = %d", response.Code)
	}
	body := `{"current_password":"Correct horse battery staple 42!"}`
	response = httptest.NewRecorder()
	rt.createAdminProfileTokenAPI(response, requestFor(http.MethodPost, body))
	if response.Code != http.StatusCreated {
		t.Fatalf("create profile token status = %d: %s", response.Code, response.Body.String())
	}
	first := regexp.MustCompile(`adm_[A-Za-z0-9]{32}`).FindString(response.Body.String())
	if first == "" {
		t.Fatalf("create response omitted one-time token: %s", response.Body.String())
	}
	metadata, err := rt.db.GetAdminAPITokenByName(admin.ID, "profile")
	if err != nil || metadata.Scope != "global" || metadata.TokenLast4 != first[len(first)-4:] || metadata.ExpiresAt != nil {
		t.Fatalf("created profile metadata = %+v, %v", metadata, err)
	}
	expires := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second)
	if _, err := rt.db.ExecR(`UPDATE tokens SET scope = ?, expires_at = ? WHERE owner_type = 'admin' AND owner_id = ? AND id = ?`, "read", rt.db.BindTime(expires), admin.ID, metadata.ID); err != nil {
		t.Fatalf("set profile token policy for regeneration test: %v", err)
	}
	response = httptest.NewRecorder()
	rt.createAdminProfileTokenAPI(response, requestFor(http.MethodPost, body))
	if response.Code != http.StatusOK {
		t.Fatalf("regenerate profile token status = %d: %s", response.Code, response.Body.String())
	}
	second := regexp.MustCompile(`adm_[A-Za-z0-9]{32}`).FindString(response.Body.String())
	if second == "" || second == first {
		t.Fatalf("regenerate response token = %q, first token = %q", second, first)
	}
	updated, err := rt.db.GetAdminAPITokenByName(admin.ID, "profile")
	if err != nil || updated.Scope != "read" || updated.TokenLast4 != second[len(second)-4:] || updated.ExpiresAt == nil || !updated.ExpiresAt.Equal(expires) {
		t.Fatalf("regenerated profile token changed policy: %+v, %v", updated, err)
	}
	if _, err := rt.db.LookupAPIToken(server.HashToken(first)); err == nil {
		t.Fatal("previous profile token remained active after regeneration")
	}
	if _, err := rt.db.LookupAPIToken(server.HashToken(second)); err != nil {
		t.Fatalf("new profile token is not active: %v", err)
	}
}

func TestAdminProfileEmailChangeAppliesImmediatelyWhenSMTPIsUnavailable(t *testing.T) {
	rt := newTestRouter(t)
	rt.authHandlers.mailer = nil
	rt.authHandlers.auth.SetEmailVerificationRequired(true)
	passwordHash, err := server.HashPassword("Correct horse battery staple 42!")
	if err != nil {
		t.Fatal(err)
	}
	admin := &store.ServerAdmin{ID: "profile-smtp-admin-id", Username: "profilesmtp", Email: "profilesmtp@cassocial.invalid", PasswordHash: passwordHash}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/profilesmtp/profile", bytes.NewBufferString(`{"email":"new-profilesmtp@cassocial.invalid","current_password":"Correct horse battery staple 42!"}`))
	request.SetPathValue("admin_username", admin.Username)
	ctx := context.WithValue(request.Context(), server.ContextKeyUserID, admin.ID)
	ctx = context.WithValue(ctx, server.ContextKeyUsername, admin.Username)
	response := httptest.NewRecorder()
	rt.updateAdminProfileAPI(response, request.WithContext(ctx))
	if response.Code != http.StatusOK {
		t.Fatalf("email change without SMTP status = %d: %s", response.Code, response.Body.String())
	}
	emails, err := rt.db.GetAdminEmailSettings(admin.ID)
	if err != nil || emails.AccountEmail != "new-profilesmtp@cassocial.invalid" || !emails.AccountEmailVerified {
		t.Fatalf("account email after immediate update = %+v, err=%v", emails, err)
	}
}
