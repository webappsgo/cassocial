package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestAdminProfileTOTPEnrollmentAcknowledgesRecoveryKeys(t *testing.T) {
	rt := newTestRouter(t)
	password := "Admin passkey test password 42!"
	passwordHash, err := server.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	admin := &store.ServerAdmin{ID: "admin-profile-totp", Username: "profiletotp", Email: "profiletotp@example.invalid", EmailVerified: true, PasswordHash: passwordHash}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	adminRequest := func(method, path, body string) *http.Request {
		request := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		request.Header.Set("Content-Type", "application/json")
		request.SetPathValue("admin_username", admin.Username)
		ctx := context.WithValue(request.Context(), server.ContextKeyUserID, admin.ID)
		ctx = context.WithValue(ctx, server.ContextKeyUsername, admin.Username)
		return request.WithContext(ctx)
	}
	pageResponse := httptest.NewRecorder()
	rt.serveAdminProfileSecurity(pageResponse, adminRequest(http.MethodGet, "/server/administration/profiletotp/profile/security", ""))
	if pageResponse.Code != http.StatusOK || !bytes.Contains(pageResponse.Body.Bytes(), []byte("Authenticator app")) {
		t.Fatalf("Admin security page status=%d body=%q", pageResponse.Code, pageResponse.Body.String())
	}

	response := httptest.NewRecorder()
	rt.startAdminProfileTOTP(response, adminRequest(http.MethodPost, "/api/v1/server/administration/profiletotp/profile/security/totp/setup", `{"current_password":"`+password+`"}`))
	if response.Code != http.StatusOK {
		t.Fatalf("TOTP setup status = %d: %s", response.Code, response.Body.String())
	}
	credential, err := rt.db.GetTOTPSecretForOwner("admin", admin.ID, []string{"pending_setup"}, rt.cfg.Server.Security.EncryptionKey)
	if err != nil || credential == nil {
		t.Fatalf("pending TOTP credential = %#v, %v", credential, err)
	}
	code, err := totp.GenerateCode(credential.Secret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	response = httptest.NewRecorder()
	rt.verifyAdminProfileTOTPSetup(response, adminRequest(http.MethodPost, "/api/v1/server/administration/profiletotp/profile/security/totp/verify", `{"code":"`+code+`"}`))
	if response.Code != http.StatusOK {
		t.Fatalf("TOTP verification status = %d: %s", response.Code, response.Body.String())
	}
	var verification struct {
		Data struct {
			AcknowledgementID string   `json:"acknowledgement_id"`
			RecoveryKeys      []string `json:"recovery_keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &verification); err != nil || verification.Data.AcknowledgementID == "" || len(verification.Data.RecoveryKeys) != 10 {
		t.Fatalf("TOTP verification payload = %#v, decode error = %v", verification, err)
	}
	body, err := json.Marshal(map[string]any{"acknowledgement_id": verification.Data.AcknowledgementID, "acknowledged": true})
	if err != nil {
		t.Fatal(err)
	}
	response = httptest.NewRecorder()
	rt.acknowledgeAdminProfilePasskey(response, adminRequest(http.MethodPost, "/api/v1/server/administration/profiletotp/profile/security/recovery-keys/ack", string(body)))
	if response.Code != http.StatusOK {
		t.Fatalf("recovery acknowledgement status = %d: %s", response.Code, response.Body.String())
	}
	credential, err = rt.db.GetTOTPSecretForOwner("admin", admin.ID, []string{"active"}, rt.cfg.Server.Security.EncryptionKey)
	if err != nil || credential == nil {
		t.Fatalf("active TOTP credential = %#v, %v", credential, err)
	}
	remaining, configured, err := rt.db.RecoveryKeyStatus("admin", admin.ID)
	if err != nil || !configured || remaining != 10 {
		t.Fatalf("recovery-key state = (%d, %v), %v; want (10, true)", remaining, configured, err)
	}
	rt.cfg.Server.Security.MFA.Enabled = true
	disableRequest := adminRequest(http.MethodPost, "/api/v1/server/administration/profiletotp/profile/security/totp/disable", `{"current_password":"`+password+`","recovery_key":"`+verification.Data.RecoveryKeys[0]+`"}`)
	response = httptest.NewRecorder()
	rt.disableAdminProfileTOTP(response, disableRequest)
	if response.Code != http.StatusConflict {
		t.Fatalf("required MFA last-factor disable status=%d body=%s", response.Code, response.Body.String())
	}
	remaining, configured, err = rt.db.RecoveryKeyStatus("admin", admin.ID)
	if err != nil || !configured || remaining != 10 {
		t.Fatalf("rejected disable consumed recovery key: remaining=%d configured=%v err=%v", remaining, configured, err)
	}
	rt.cfg.Server.Security.MFA.Enabled = false
	code, err = totp.GenerateCode(credential.Secret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	recoveryRequest := adminRequest(http.MethodPost, "/api/v1/server/administration/profiletotp/profile/security/totp/recovery-keys", `{"current_password":"`+password+`","totp_code":"`+code+`"}`)
	response = httptest.NewRecorder()
	rt.regenerateAdminRecoveryKeys(response, recoveryRequest)
	var regenerated struct {
		Data struct {
			RecoveryKeys []string `json:"recovery_keys"`
		} `json:"data"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &regenerated) != nil || len(regenerated.Data.RecoveryKeys) != 10 {
		t.Fatalf("recovery-key regeneration status=%d body=%s", response.Code, response.Body.String())
	}
	_, consumed, err := rt.db.ConsumeRecoveryKey("admin", admin.ID, verification.Data.RecoveryKeys[0], time.Now().UTC())
	if err != nil || consumed {
		t.Fatalf("old recovery key remained valid after regeneration: consumed=%v err=%v", consumed, err)
	}
	code, err = totp.GenerateCode(credential.Secret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	disableRequest = adminRequest(http.MethodPost, "/api/v1/server/administration/profiletotp/profile/security/totp/disable", `{"current_password":"`+password+`","totp_code":"`+code+`"}`)
	response = httptest.NewRecorder()
	rt.disableAdminProfileTOTP(response, disableRequest)
	if response.Code != http.StatusOK {
		t.Fatalf("TOTP disable status=%d body=%s", response.Code, response.Body.String())
	}
	if _, err := rt.db.GetTOTPSecretForOwner("admin", admin.ID, []string{"active"}, rt.cfg.Server.Security.EncryptionKey); err == nil {
		t.Fatal("TOTP remains enabled after disable")
	}
}

func TestAdminProfileSecurityRoutesRequireAdminAuthentication(t *testing.T) {
	rt := newTestRouter(t)
	apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/profiletotp/profile/security", nil)
	apiResponse := httptest.NewRecorder()
	rt.Handler().ServeHTTP(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated Admin security API status = %d, want %d", apiResponse.Code, http.StatusUnauthorized)
	}
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/administration/profiletotp/profile/security", nil)
	pageResponse := httptest.NewRecorder()
	rt.Handler().ServeHTTP(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusSeeOther || pageResponse.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("unauthenticated Admin security page status=%d location=%q", pageResponse.Code, pageResponse.Header().Get("Location"))
	}
}

func TestRequiredAdminMFAAllowsOnlyEnrollmentUntilFactorExists(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.Security.MFA.Enabled = true
	admin := &store.ServerAdmin{ID: "required-mfa-admin", Username: "requiredmfa", Email: "requiredmfa@example.invalid", EmailVerified: true, PasswordHash: "hash"}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	session, err := rt.authHandlers.sessions.CreateAdminSession(admin.ID, admin.Username, "admin", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	request := func(path string) *http.Request {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "127.0.0.1:1234"
		req.AddCookie(&http.Cookie{Name: "admin_session", Value: session.CookieToken})
		return req
	}
	response := httptest.NewRecorder()
	rt.Handler().ServeHTTP(response, request(rt.adminBasePath()+"/settings"))
	securityURL := rt.adminBasePath() + "/" + admin.Username + "/profile/security"
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != securityURL {
		t.Fatalf("unenrolled Admin settings response=%d location=%q", response.Code, response.Header().Get("Location"))
	}
	response = httptest.NewRecorder()
	rt.Handler().ServeHTTP(response, request(securityURL))
	if response.Code != http.StatusOK {
		t.Fatalf("unenrolled Admin security page response=%d body=%q", response.Code, response.Body.String())
	}
	if _, err := rt.db.ExecR(`INSERT INTO passkeys (id, credential_id, user_type, user_id, name, public_key, transports, aaguid, credential_json, state) VALUES (?, ?, 'admin', ?, ?, ?, ?, ?, ?, 'active')`, "required-mfa-passkey", "required-mfa-credential", admin.ID, "Security key", "public-key", "[]", "test-aaguid", `{}`); err != nil {
		t.Fatal(err)
	}
	response = httptest.NewRecorder()
	rt.Handler().ServeHTTP(response, request(rt.adminBasePath()+"/settings"))
	if response.Code != http.StatusOK {
		t.Fatalf("enrolled Admin settings response=%d body=%q", response.Code, response.Body.String())
	}
}

func TestRequiredAdminMFARejectsRemovalOfLastPasskey(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.Security.MFA = config.MFAConfig{Enabled: true, Methods: []string{"passkey"}}
	passwordHash, err := server.HashPassword("Required passkey password 57!")
	if err != nil {
		t.Fatal(err)
	}
	admin := &store.ServerAdmin{ID: "required-passkey-admin", Username: "requiredpasskey", Email: "requiredpasskey@example.invalid", PasswordHash: passwordHash}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.db.ExecR(`INSERT INTO passkeys (id, credential_id, user_type, user_id, name, public_key, transports, aaguid, credential_json, state, created_at) VALUES (?, ?, 'admin', ?, ?, ?, ?, ?, ?, 'active', ?)`, "required-last-passkey", "required-last-credential", admin.ID, "Security key", "public-key", "[]", "test-aaguid", `{}`, time.Now().UTC().Unix()); err != nil {
		t.Fatal(err)
	}
	request := func(body string) *http.Request {
		req := httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/requiredpasskey/profile/security/passkey/required-last-passkey", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.SetPathValue("admin_username", admin.Username)
		req.SetPathValue("id", "required-last-passkey")
		ctx := context.WithValue(req.Context(), server.ContextKeyUserID, admin.ID)
		ctx = context.WithValue(ctx, server.ContextKeyUsername, admin.Username)
		return req.WithContext(ctx)
	}
	for _, body := range []string{`{}`, `{"current_password":"wrong password"}`} {
		response := httptest.NewRecorder()
		rt.revokeAdminProfilePasskey(response, request(body))
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("passkey revoke without valid current password status=%d body=%s", response.Code, response.Body.String())
		}
	}
	response := httptest.NewRecorder()
	rt.revokeAdminProfilePasskey(response, request(`{"current_password":"Required passkey password 57!"}`))
	if response.Code != http.StatusConflict {
		t.Fatalf("last passkey revoke status=%d body=%s", response.Code, response.Body.String())
	}
	passkeys, err := rt.db.ListPasskeys("admin", admin.ID)
	if err != nil || len(passkeys) != 1 {
		t.Fatalf("last passkey after rejected revoke = %d, err=%v", len(passkeys), err)
	}
}

func TestAdminPasskeyRevocationRequiresPasswordAndRemovesOwnedCredential(t *testing.T) {
	rt := newTestRouter(t)
	const password = "Admin revoke password 86!"
	passwordHash, err := server.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	admin := &store.ServerAdmin{ID: "revoke-passkey-admin", Username: "revokepasskey", Email: "revokepasskey@example.invalid", PasswordHash: passwordHash}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.db.ExecR(`INSERT INTO passkeys (id, credential_id, user_type, user_id, name, public_key, transports, aaguid, credential_json, state) VALUES (?, ?, 'admin', ?, ?, ?, ?, ?, ?, 'active')`, "revocable-passkey", "revocable-credential", admin.ID, "Security key", "public-key", "[]", "test-aaguid", `{}`); err != nil {
		t.Fatal(err)
	}
	request := func(body string) *http.Request {
		req := httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/revokepasskey/profile/security/passkey/revocable-passkey", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.SetPathValue("admin_username", admin.Username)
		req.SetPathValue("id", "revocable-passkey")
		ctx := context.WithValue(req.Context(), server.ContextKeyUserID, admin.ID)
		ctx = context.WithValue(ctx, server.ContextKeyUsername, admin.Username)
		return req.WithContext(ctx)
	}
	response := httptest.NewRecorder()
	rt.revokeAdminProfilePasskey(response, request(`{"current_password":"`+password+`"}`))
	if response.Code != http.StatusNoContent {
		t.Fatalf("passkey revoke status=%d body=%s", response.Code, response.Body.String())
	}
	passkeys, err := rt.db.ListPasskeys("admin", admin.ID)
	if err != nil || len(passkeys) != 0 {
		t.Fatalf("passkeys after successful revoke = %d, err=%v", len(passkeys), err)
	}
}
