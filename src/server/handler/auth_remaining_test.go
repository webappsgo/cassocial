package handler

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

// computeTOTP generates the current TOTP code for a given base32-encoded secret.
// This mirrors the logic in server.Auth.verifyTOTP / generateTOTP.
func computeTOTP(secret string) string {
	// Add padding if needed.
	if len(secret)%8 != 0 {
		secret += "========"[:8-len(secret)%8]
	}
	decoded, err := base32.StdEncoding.DecodeString(secret)
	if err != nil {
		return "000000"
	}
	counter := time.Now().Unix() / 30
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, uint64(counter))
	h := hmac.New(sha1.New, decoded)
	h.Write(buf)
	hash := h.Sum(nil)
	offset := hash[len(hash)-1] & 0x0F
	truncatedHash := binary.BigEndian.Uint32(hash[offset:offset+4]) & 0x7FFFFFFF
	otp := truncatedHash % uint32(math.Pow10(6))
	return fmt.Sprintf("%06d", otp)
}

func TestAuthHandlers_Logout(t *testing.T) {
	h := newTestAuthHandlers(t)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	rr := httptest.NewRecorder()
	h.Logout(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("Logout returned status %d, want %d; body: %s", rr.Code, http.StatusOK, rr.Body.String())
	}
}

func TestAuthHandlers_APILogoutRevokesBearerToken(t *testing.T) {
	h := newTestAuthHandlers(t)
	user, err := h.auth.Register("logoutuser", "logoutuser@cassocial.invalid", "ValidPass1")
	if err != nil {
		t.Fatalf("register user: %v", err)
	}
	rawToken, err := generateUserAPIToken()
	if err != nil {
		t.Fatalf("generate API token: %v", err)
	}
	metadata := &store.UserAPIToken{
		Name:        "login-1234abcd",
		TokenPrefix: rawToken[:8],
		TokenLast4:  rawToken[len(rawToken)-4:],
		Scope:       "global",
		CreatedAt:   time.Now().UTC(),
	}
	if err := h.db.CreateUserAPIToken(metadata, server.HashToken(rawToken), user.ID); err != nil {
		t.Fatalf("store API token: %v", err)
	}

	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/logout", nil)
	request.Header.Set("Authorization", "Bearer "+rawToken)
	response := httptest.NewRecorder()
	h.Logout(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("API logout returned %d: %s", response.Code, response.Body.String())
	}
	if _, err := h.db.LookupAPIToken(server.HashToken(rawToken)); !errors.Is(err, store.ErrAPITokenRevoked) {
		t.Fatalf("logged-out token lookup error = %v, want revoked", err)
	}
}

func TestAuthHandlers_APILogoutRevokesAdminBearerToken(t *testing.T) {
	h := newTestAuthHandlers(t)
	admin := &store.ServerAdmin{ID: "logout-admin", Username: "logoutadmin", Email: "logoutadmin@cassocial.invalid", PasswordHash: "hash", IsPrimary: true}
	if err := h.db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	rawToken, err := server.GenerateAdminAPIToken()
	if err != nil {
		t.Fatalf("generate API token: %v", err)
	}
	metadata := &store.UserAPIToken{
		Name:        "login-9876fedc",
		TokenPrefix: rawToken[:8],
		TokenLast4:  rawToken[len(rawToken)-4:],
		Scope:       "global",
		CreatedAt:   time.Now().UTC(),
	}
	if err := h.db.CreateAdminAPIToken(metadata, server.HashToken(rawToken), admin.ID); err != nil {
		t.Fatalf("store API token: %v", err)
	}

	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/logout", nil)
	request.Header.Set("Authorization", "Bearer "+rawToken)
	response := httptest.NewRecorder()
	h.Logout(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("API logout returned %d: %s", response.Code, response.Body.String())
	}
	if _, err := h.db.LookupAPIToken(server.HashToken(rawToken)); !errors.Is(err, store.ErrAPITokenRevoked) {
		t.Fatalf("logged-out token lookup error = %v, want revoked", err)
	}
}

func TestAuthHandlers_LoginWith2FA_InvalidBody(t *testing.T) {
	h := newTestAuthHandlers(t)

	rr := postJSON(t, h.LoginWith2FA, "/api/auth/2fa", "not a struct")
	// The JSON decoder will decode a bare string successfully and produce a zero-value
	// Login2FARequest which fails 2FA verification — we just check it does not panic.
	if rr.Code == 0 {
		t.Fatal("LoginWith2FA returned zero status code")
	}
}

func TestAuthHandlers_LoginWith2FA_BadJSON(t *testing.T) {
	h := newTestAuthHandlers(t)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/2fa", nil)
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.LoginWith2FA(rr, req)

	// nil body produces EOF — should return 400 Bad Request.
	if rr.Code != http.StatusBadRequest {
		t.Errorf("LoginWith2FA with nil body returned status %d, want %d; body: %s",
			rr.Code, http.StatusBadRequest, rr.Body.String())
	}
}

func TestAuthHandlers_LoginWith2FA_InvalidCode(t *testing.T) {
	h := newTestAuthHandlers(t)

	rr := postJSON(t, h.LoginWith2FA, "/api/auth/2fa", map[string]string{
		"partial_token": "unknown-partial-token",
		"code":          "000000",
	})

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("LoginWith2FA with invalid code returned status %d, want %d; body: %s",
			rr.Code, http.StatusUnauthorized, rr.Body.String())
	}
}

func TestLoginWith2FA_Success(t *testing.T) {
	h := newTestAuthHandlers(t)

	h.auth.SetEmailVerificationRequired(false)

	// Register a user with a properly hashed password.
	user, err := h.auth.Register("loginwith2fauser", "loginwith2fa@cassocial.invalid", "ValidPass1")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	const testSecret = "JBSWY3DPEHPK3PXP"

	// Enable 2FA with a known secret.
	storeActiveTestTOTP(t, h, user.ID, testSecret)
	if _, err := h.db.Exec(`UPDATE users SET email_verified = 1 WHERE id = ?`, user.ID); err != nil {
		t.Fatalf("verify 2FA test account: %v", err)
	}

	// Compute the live TOTP code.
	loginResponse := postJSON(t, h.Login, "/api/v1/server/auth/login", map[string]string{
		"username": user.Username,
		"password": "ValidPass1",
	})
	var challenge struct {
		Requires2FA  bool   `json:"requires_2fa"`
		PartialToken string `json:"partial_token"`
		UserID       string `json:"user_id"`
	}
	if err := jsonDecode(loginResponse.Body.Bytes(), &challenge); err != nil {
		t.Fatalf("decode login challenge: %v", err)
	}
	if !challenge.Requires2FA || challenge.PartialToken == "" || challenge.UserID != "" {
		t.Fatalf("login challenge = %+v; want opaque partial token and no user ID", challenge)
	}
	invalidResponse := postJSON(t, h.LoginWith2FA, "/api/v1/server/auth/2fa", map[string]string{
		"partial_token": challenge.PartialToken,
		"code":          "000000",
	})
	if invalidResponse.Code != http.StatusUnauthorized {
		t.Fatalf("wrong second factor returned %d: %s", invalidResponse.Code, invalidResponse.Body.String())
	}
	if _, err := h.db.GetPartialSession(challenge.PartialToken, time.Now().UTC()); err != nil {
		t.Fatalf("wrong code consumed partial session: %v", err)
	}
	code := computeTOTP(testSecret)

	rr := postJSON(t, h.LoginWith2FA, "/api/auth/2fa", map[string]string{
		"partial_token": challenge.PartialToken,
		"code":          code,
	})

	if rr.Code != http.StatusOK {
		t.Errorf("LoginWith2FA success returned %d, want %d; body: %s",
			rr.Code, http.StatusOK, rr.Body.String())
	}
	var response struct {
		Token string `json:"token"`
	}
	if err := jsonDecode(rr.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode second-factor login response: %v", err)
	}
	if !strings.HasPrefix(response.Token, "usr_") {
		t.Fatalf("second-factor API login token prefix = %q, want usr_", response.Token)
	}
	if _, err := h.db.LookupAPIToken(server.HashToken(response.Token)); err != nil {
		t.Fatalf("second-factor API login token was not persisted: %v", err)
	}
}

func TestLoginWith2FA_ServerAdminIssuesAdminToken(t *testing.T) {
	h := newTestAuthHandlers(t)
	passwordHash, err := server.HashPassword("ValidPass1")
	if err != nil {
		t.Fatalf("hash admin password: %v", err)
	}
	admin := &store.ServerAdmin{
		ID: "mfa-admin", Username: "mfaadmin", Email: "mfaadmin@cassocial.invalid",
		PasswordHash: passwordHash, IsPrimary: true,
	}
	if err := h.db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	const secret = "JBSWY3DPEHPK3PXP"
	if _, err := h.db.StoreTOTPSecret("admin", admin.ID, secret, "active", nil, []byte(strings.Repeat("k", 32)), time.Now().UTC()); err != nil {
		t.Fatalf("store admin TOTP credential: %v", err)
	}
	challengeResponse := postJSON(t, h.Login, "/api/v1/server/auth/login", map[string]string{
		"username": admin.Username,
		"password": "ValidPass1",
	})
	var challenge struct {
		Requires2FA  bool   `json:"requires_2fa"`
		PartialToken string `json:"partial_token"`
		UserID       string `json:"user_id"`
	}
	if err := jsonDecode(challengeResponse.Body.Bytes(), &challenge); err != nil {
		t.Fatalf("decode admin login challenge: %v", err)
	}
	if !challenge.Requires2FA || challenge.PartialToken == "" || challenge.UserID != "" {
		t.Fatalf("admin login challenge = %+v; want opaque partial token and no user ID", challenge)
	}
	response := postJSON(t, h.LoginWith2FA, "/api/v1/server/auth/2fa", map[string]string{
		"partial_token": challenge.PartialToken,
		"code":          computeTOTP(secret),
	})
	if response.Code != http.StatusOK {
		t.Fatalf("admin second-factor login returned %d: %s", response.Code, response.Body.String())
	}
	var body struct {
		Token string `json:"token"`
	}
	if err := jsonDecode(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode admin login response: %v", err)
	}
	if !strings.HasPrefix(body.Token, "adm_") {
		t.Fatalf("admin second-factor token = %q, want adm_ prefix", body.Token)
	}
	if _, err := h.db.LookupAPIToken(server.HashToken(body.Token)); err != nil {
		t.Fatalf("admin second-factor API token was not persisted: %v", err)
	}
}

func TestLoginWith2FA_BrowserUsesProtectedPartialSessionCookie(t *testing.T) {
	if err := initTemplates(); err != nil {
		t.Fatalf("initialize templates: %v", err)
	}
	h := newTestAuthHandlers(t)
	h.auth.SetEmailVerificationRequired(false)
	user, err := h.auth.Register("browserpartialuser", "browserpartial@cassocial.invalid", "ValidPass1")
	if err != nil {
		t.Fatalf("register user: %v", err)
	}
	storeActiveTestTOTP(t, h, user.ID, "JBSWY3DPEHPK3PXP")
	if _, err := h.db.Exec(`UPDATE users SET email_verified = 1 WHERE id = ?`, user.ID); err != nil {
		t.Fatalf("verify test user email: %v", err)
	}
	form := url.Values{"username": {user.Username}, "password": {"ValidPass1"}}
	request := httptest.NewRequest(http.MethodPost, "https://cassocial.invalid/server/auth/login", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	h.Login(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("browser password challenge returned %d: %s", response.Code, response.Body.String())
	}
	var partialCookie *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "partial_session" {
			partialCookie = cookie
		}
		if cookie.Name == "user_session" || cookie.Name == "admin_session" {
			t.Fatalf("password challenge issued a full session cookie: %#v", cookie)
		}
	}
	if partialCookie == nil || !partialCookie.HttpOnly || !partialCookie.Secure || partialCookie.SameSite != http.SameSiteStrictMode || partialCookie.Path != "/server/auth" || partialCookie.MaxAge != 300 {
		t.Fatalf("partial-session cookie = %#v", partialCookie)
	}
	if strings.Contains(response.Body.String(), "name=\"user_id\"") || !strings.Contains(response.Body.String(), "name=\"partial_token\"") {
		t.Fatalf("2FA page did not use opaque partial-token continuation: %s", response.Body.String())
	}
}

func TestRecoveryUseConsumesRecoveryKeyAndPartialSession(t *testing.T) {
	h := newTestAuthHandlers(t)
	h.auth.SetEmailVerificationRequired(false)
	user, err := h.auth.Register("recoveryloginuser", "recoverylogin@cassocial.invalid", "ValidPass1")
	if err != nil {
		t.Fatalf("register user: %v", err)
	}
	storeActiveTestTOTP(t, h, user.ID, "JBSWY3DPEHPK3PXP")
	if _, err := h.db.Exec(`UPDATE users SET email_verified = 1 WHERE id = ?`, user.ID); err != nil {
		t.Fatalf("verify test user email: %v", err)
	}
	keys := []string{
		"00000000-1001", "00000000-1002", "00000000-1003", "00000000-1004", "00000000-1005",
		"00000000-1006", "00000000-1007", "00000000-1008", "00000000-1009", "00000000-1010",
	}
	if err := h.db.ReplaceRecoveryKeys("user", user.ID, keys, time.Now().UTC()); err != nil {
		t.Fatalf("store recovery keys: %v", err)
	}
	challengeResponse := postJSON(t, h.Login, "/api/v1/server/auth/login", map[string]string{
		"username": user.Username,
		"password": "ValidPass1",
	})
	var challenge struct {
		PartialToken string `json:"partial_token"`
	}
	if err := jsonDecode(challengeResponse.Body.Bytes(), &challenge); err != nil || challenge.PartialToken == "" {
		t.Fatalf("decode recovery login challenge: %+v, err=%v", challenge, err)
	}
	wrong := postJSON(t, h.RecoveryUse, "/api/v1/server/auth/recovery/use", map[string]string{
		"partial_token": challenge.PartialToken,
		"recovery_key":  "00000000-1999",
	})
	if wrong.Code != http.StatusUnauthorized {
		t.Fatalf("wrong recovery key returned %d: %s", wrong.Code, wrong.Body.String())
	}
	if _, err := h.db.GetPartialSession(challenge.PartialToken, time.Now().UTC()); err != nil {
		t.Fatalf("wrong recovery key consumed partial session: %v", err)
	}
	response := postJSON(t, h.RecoveryUse, "/api/v1/server/auth/recovery/use", map[string]string{
		"partial_token": challenge.PartialToken,
		"recovery_key":  keys[0],
	})
	if response.Code != http.StatusOK {
		t.Fatalf("recovery login returned %d: %s", response.Code, response.Body.String())
	}
	var result struct {
		Token         string `json:"token"`
		RemainingKeys int    `json:"remaining_keys"`
	}
	if err := jsonDecode(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode recovery login response: %v", err)
	}
	if !strings.HasPrefix(result.Token, "usr_") || result.RemainingKeys != 9 {
		t.Fatalf("recovery login response token=%q remaining=%d", result.Token, result.RemainingKeys)
	}
	if _, err := h.db.LookupAPIToken(server.HashToken(result.Token)); err != nil {
		t.Fatalf("recovery login API token was not persisted: %v", err)
	}
}

func TestLogin_InvalidBody(t *testing.T) {
	h := newTestAuthHandlers(t)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString("not json"))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.Login(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Login with invalid JSON returned %d, want %d; body: %s",
			rr.Code, http.StatusBadRequest, rr.Body.String())
	}
}

func TestDisable2FA_Success(t *testing.T) {
	h := newTestAuthHandlers(t)

	// Register a user.
	user, err := h.auth.Register("disable2fasuccessuser", "disable2fasuccess@cassocial.invalid", "ValidPass1")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	// Use a well-known base32 secret (16 chars = valid base32 with padding).
	const testSecret = "JBSWY3DPEHPK3PXP"

	// Enable 2FA directly in the DB.
	storeActiveTestTOTP(t, h, user.ID, testSecret)

	// Compute the live TOTP code for this secret.
	code := computeTOTP(testSecret)

	rr := postJSON(t, func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(context.WithValue(r.Context(), server.ContextKeyUserID, user.ID))
		h.Disable2FA(w, r)
	}, "/api/auth/2fa/disable", map[string]string{
		"code": code,
	})

	if rr.Code != http.StatusOK {
		t.Errorf("Disable2FA success returned %d, want %d; body: %s",
			rr.Code, http.StatusOK, rr.Body.String())
	}
}
