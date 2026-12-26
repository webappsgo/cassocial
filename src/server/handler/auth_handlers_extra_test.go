package handler

// Tests for the zero-coverage auth handler paths:
// RefreshToken, ForgotPassword, ResetPassword, VerifyEmail,
// Enable2FA, Verify2FA, Disable2FA.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/model"
	"github.com/webappsgo/cassocial/src/server/store"
	"github.com/webappsgo/cassocial/src/service"
)

// newTestMailer returns a disabled Mailer suitable for tests that don't
// exercise SMTP behavior directly.
func newTestMailer(t *testing.T) *service.Mailer {
	t.Helper()
	mailer, err := service.NewMailer(nil, "Test App", "https://test.example")
	if err != nil {
		t.Fatalf("service.NewMailer returned error: %v", err)
	}
	return mailer
}

// newEnabledTestMailer returns a Mailer with a syntactically-valid SMTP
// config so IsEnabled() reports true — used by tests that exercise the
// SMTP-configured code path (e.g. ForgotPassword enumeration-safety
// behavior) without requiring a live SMTP server; SendPasswordReset send
// errors are logged and swallowed by the handler, never asserted here.
func newEnabledTestMailer(t *testing.T) *service.Mailer {
	t.Helper()
	cfg := &model.SMTPConfig{
		Host:        "smtp.test.example",
		Port:        587,
		FromAddress: "no-reply@test.example",
		Enabled:     true,
	}
	mailer, err := service.NewMailer(cfg, "Test App", "https://test.example")
	if err != nil {
		t.Fatalf("service.NewMailer returned error: %v", err)
	}
	if !mailer.IsEnabled() {
		t.Fatal("expected test mailer to report IsEnabled() == true")
	}
	return mailer
}

// hashTestToken returns the SHA-256 hex of a raw token string for test injection.
func hashTestToken(raw string) string {
	h := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(h[:])
}

func TestAuthHandlersRequestPublicURLUsesRequestResolver(t *testing.T) {
	h := newTestAuthHandlers(t)
	req := httptest.NewRequest(http.MethodPost, "/server/auth/forgot-password", nil)
	h.publicURL = func(got *http.Request, route string) string {
		if got != req {
			t.Fatal("request URL resolver did not receive the current request")
		}
		if route != "/server/auth/password/reset" {
			t.Fatalf("request URL resolver received route %q", route)
		}
		return "https://public.example" + route
	}

	if got, want := h.requestPublicURL(req, "/server/auth/password/reset"), "https://public.example/server/auth/password/reset"; got != want {
		t.Fatalf("requestPublicURL() = %q, want %q", got, want)
	}
}

func TestAuthHandlersRequestPublicURLDoesNotUseStartupFallback(t *testing.T) {
	h := newTestAuthHandlers(t)
	h.siteURL = "https://startup.example"

	if got := h.requestPublicURL(httptest.NewRequest(http.MethodPost, "/", nil), "/verify"); got != "" {
		t.Fatalf("requestPublicURL() = %q, want empty when no request resolver exists", got)
	}
}

// ---- RefreshToken ----

func TestRefreshToken_MissingHeader(t *testing.T) {
	h := newTestAuthHandlers(t)
	attachTestSessionManager(t, h)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/refresh", nil)
	rr := httptest.NewRecorder()
	h.RefreshToken(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("RefreshToken with no Authorization header returned %d, want %d; body: %s",
			rr.Code, http.StatusUnauthorized, rr.Body.String())
	}
}

func TestRefreshToken_TooShortHeader(t *testing.T) {
	// Header present but shorter than 8 chars (i.e. no real token after "Bearer ")
	h := newTestAuthHandlers(t)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/refresh", nil)
	req.Header.Set("Authorization", "Bearer")
	rr := httptest.NewRecorder()
	h.RefreshToken(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("RefreshToken with short Authorization header returned %d, want %d; body: %s",
			rr.Code, http.StatusBadRequest, rr.Body.String())
	}
}

func TestRefreshToken_InvalidToken(t *testing.T) {
	h := newTestAuthHandlers(t)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/refresh", nil)
	req.Header.Set("Authorization", "Bearer totally.invalid.jwt")
	rr := httptest.NewRecorder()
	h.RefreshToken(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("RefreshToken with bearer token returned %d, want %d; body: %s",
			rr.Code, http.StatusBadRequest, rr.Body.String())
	}
}

func TestRefreshToken_ValidBearerTokenRejected(t *testing.T) {
	h := newTestAuthHandlers(t)

	// Disable email verification so login works.
	h.auth.SetEmailVerificationRequired(false)

	// Register and login to get a real token.
	rr := postJSON(t, h.Register, "/api/auth/register", map[string]string{
		"username": "refreshuser",
		"email":    "refreshuser@cassocial.invalid",
		"password": "ValidPass1",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("Register returned %d; body: %s", rr.Code, rr.Body.String())
	}

	rr = postJSON(t, h.Login, "/api/auth/login", map[string]string{
		"username": "refreshuser",
		"password": "ValidPass1",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("Login returned %d; body: %s", rr.Code, rr.Body.String())
	}

	var loginResp map[string]interface{}
	if err := jsonDecode(rr.Body.Bytes(), &loginResp); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	token, _ := loginResp["token"].(string)
	if token == "" {
		t.Fatal("login response missing token")
	}

	req := httptest.NewRequest(http.MethodPost, "/api/auth/refresh", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rr = httptest.NewRecorder()
	h.RefreshToken(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("RefreshToken with valid bearer token returned %d, want %d; body: %s",
			rr.Code, http.StatusBadRequest, rr.Body.String())
	}
}

// ---- ForgotPassword ----

func TestForgotPassword_InvalidBody(t *testing.T) {
	h := newTestAuthHandlers(t)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/forgot-password", bytes.NewBufferString("not json"))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.ForgotPassword(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("ForgotPassword with invalid JSON returned %d, want %d; body: %s",
			rr.Code, http.StatusBadRequest, rr.Body.String())
	}
}

func TestForgotPassword_UnknownEmail(t *testing.T) {
	// Unknown email must still return 200 (enumeration mitigation).
	h := newTestAuthHandlersEnabled(t)

	rr := postJSON(t, h.ForgotPassword, "/api/auth/forgot-password", map[string]string{
		"email": "nobody@nowhere.example",
	})

	if rr.Code != http.StatusOK {
		t.Errorf("ForgotPassword unknown email returned %d, want %d; body: %s",
			rr.Code, http.StatusOK, rr.Body.String())
	}
}

func TestForgotPassword_KnownEmail(t *testing.T) {
	h := newTestAuthHandlersEnabled(t)

	// Register a user so the email is known.
	rr := postJSON(t, h.Register, "/api/auth/register", map[string]string{
		"username": "forgotuser",
		"email":    "forgot@cassocial.invalid",
		"password": "ValidPass1",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("Register returned %d; body: %s", rr.Code, rr.Body.String())
	}

	rr = postJSON(t, h.ForgotPassword, "/api/auth/forgot-password", map[string]string{
		"email": "forgot@cassocial.invalid",
	})

	// Whether email exists or not, the status must be 200 (no enumeration).
	if rr.Code != http.StatusOK {
		t.Errorf("ForgotPassword known email returned %d, want %d; body: %s",
			rr.Code, http.StatusOK, rr.Body.String())
	}
}

func TestForgotUsernameReturnsSameAcceptedResponse(t *testing.T) {
	h := newTestAuthHandlers(t)
	user, err := h.auth.Register("reminduser", "verified@cassocial.invalid", "Strong-password-123!")
	if err != nil {
		t.Fatalf("register reminder test user: %v", err)
	}
	if _, err := h.db.ExecR(`UPDATE users SET email_verified = 1 WHERE id = ?`, user.ID); err != nil {
		t.Fatalf("verify reminder test user: %v", err)
	}
	request := func(email string) *httptest.ResponseRecorder {
		t.Helper()
		started := time.Now()
		rr := postJSON(t, withResponseTimeFloor(http.HandlerFunc(h.ForgotUsername)).ServeHTTP, "/api/v1/server/auth/username/forgot", map[string]string{"email": email})
		if rr.Code != http.StatusAccepted {
			t.Fatalf("ForgotUsername(%q) status = %d, want 202", email, rr.Code)
		}
		if elapsed := time.Since(started); elapsed < 100*time.Millisecond {
			t.Fatalf("ForgotUsername(%q) completed in %s, want response floor", email, elapsed)
		}
		return rr
	}
	known := request("verified@cassocial.invalid")
	unknown := request("missing@cassocial.invalid")
	if known.Body.String() != unknown.Body.String() {
		t.Fatalf("responses reveal whether email exists: known=%q unknown=%q", known.Body.String(), unknown.Body.String())
	}
}

func TestForgotUsernameResponseTimeFloorParity(t *testing.T) {
	h := newTestAuthHandlers(t)
	user, err := h.auth.Register("timinguser", "timing@cassocial.invalid", "Strong-password-123!")
	if err != nil {
		t.Fatalf("register timing test user: %v", err)
	}
	if _, err := h.db.ExecR(`UPDATE users SET email_verified = 1 WHERE id = ?`, user.ID); err != nil {
		t.Fatalf("verify timing test user: %v", err)
	}
	type outcome struct {
		name      string
		email     string
		latencies []time.Duration
	}
	outcomes := []outcome{
		{name: "known account", email: "timing@cassocial.invalid", latencies: make([]time.Duration, 0, 200)},
		{name: "unknown account", email: "missing-timing@cassocial.invalid", latencies: make([]time.Duration, 0, 200)},
	}
	for i := 0; i < 200; i++ {
		for index := range outcomes {
			started := time.Now()
			response := postJSON(t, withResponseTimeFloor(http.HandlerFunc(h.ForgotUsername)).ServeHTTP,
				"/api/v1/server/auth/username/forgot", map[string]string{"email": outcomes[index].email})
			outcomes[index].latencies = append(outcomes[index].latencies, time.Since(started))
			if response.Code != http.StatusAccepted {
				t.Fatalf("%s username recovery status = %d, want %d", outcomes[index].name, response.Code, http.StatusAccepted)
			}
		}
	}
	medians := make([]time.Duration, len(outcomes))
	for index := range outcomes {
		sort.Slice(outcomes[index].latencies, func(left, right int) bool {
			return outcomes[index].latencies[left] < outcomes[index].latencies[right]
		})
		medians[index] = (outcomes[index].latencies[99] + outcomes[index].latencies[100]) / 2
		if medians[index] < responseTimeFloor {
			t.Errorf("%s median latency = %s, want at least %s", outcomes[index].name, medians[index], responseTimeFloor)
		}
	}
	difference := medians[0] - medians[1]
	if difference < 0 {
		difference = -difference
	}
	if difference > 25*time.Millisecond {
		t.Errorf("username recovery outcome medians differ by %s, want at most 25ms (known=%s, unknown=%s)", difference, medians[0], medians[1])
	}
}

// ---- ResetPassword ----

func TestResetPassword_InvalidBody(t *testing.T) {
	h := newTestAuthHandlers(t)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/reset-password", bytes.NewBufferString("not json"))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.ResetPassword(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("ResetPassword with invalid JSON returned %d, want %d; body: %s",
			rr.Code, http.StatusBadRequest, rr.Body.String())
	}
}

func TestResetPassword_InvalidToken(t *testing.T) {
	h := newTestAuthHandlers(t)

	rr := postJSON(t, h.ResetPassword, "/api/auth/reset-password", map[string]string{
		"token":    "completely-bogus-token",
		"password": "NewValidPass1",
	})

	if rr.Code != http.StatusBadRequest {
		t.Errorf("ResetPassword with invalid token returned %d, want %d; body: %s",
			rr.Code, http.StatusBadRequest, rr.Body.String())
	}
}

func TestResetPassword_WeakPassword(t *testing.T) {
	// Even with a plausible token format, a weak password must be rejected.
	h := newTestAuthHandlers(t)

	rr := postJSON(t, h.ResetPassword, "/api/auth/reset-password", map[string]string{
		"token":    "bogus-token",
		"password": "weak",
	})

	// Must fail — either bad token (400) or weak password (400).
	if rr.Code == http.StatusOK {
		t.Errorf("ResetPassword with weak password returned 200, want 4xx; body: %s", rr.Body.String())
	}
}

// ---- VerifyEmail ----

func TestVerifyEmail_MissingToken(t *testing.T) {
	h := newTestAuthHandlers(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/verify", bytes.NewBufferString(`{}`))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.VerifyEmail(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("VerifyEmail with missing token returned %d, want %d; body: %s",
			rr.Code, http.StatusBadRequest, rr.Body.String())
	}
}

func TestVerifyEmail_InvalidToken(t *testing.T) {
	h := newTestAuthHandlers(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/verify", bytes.NewBufferString(`{"token":"bogus-invalid-token"}`))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.VerifyEmail(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("VerifyEmail with invalid token returned %d, want %d; body: %s",
			rr.Code, http.StatusBadRequest, rr.Body.String())
	}
	if !bytes.Contains(rr.Body.Bytes(), []byte(`"error":"INVALID_VERIFICATION_TOKEN"`)) {
		t.Errorf("VerifyEmail invalid token returned a non-canonical error: %s", rr.Body.String())
	}
}

// ---- Enable2FA ----

func TestEnable2FA_Unauthenticated(t *testing.T) {
	h := newTestAuthHandlers(t)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/2fa/enable", nil)
	rr := httptest.NewRecorder()
	h.Enable2FA(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("Enable2FA unauthenticated returned %d, want %d; body: %s",
			rr.Code, http.StatusUnauthorized, rr.Body.String())
	}
}

func TestEnable2FA_UserNotFound(t *testing.T) {
	h := newTestAuthHandlers(t)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/2fa/enable", nil)
	req = req.WithContext(context.WithValue(req.Context(), server.ContextKeyUserID, "nonexistent-user-id"))
	rr := httptest.NewRecorder()
	h.Enable2FA(rr, req)

	if rr.Code != http.StatusNotFound {
		t.Errorf("Enable2FA with nonexistent user returned %d, want %d; body: %s",
			rr.Code, http.StatusNotFound, rr.Body.String())
	}
}

func TestEnable2FA_AlreadyEnabled(t *testing.T) {
	h := newTestAuthHandlers(t)

	// Create a user with 2FA already enabled.
	userID := createTestStoreUser(t, h.db, "twofa_already", "twofa_already@cassocial.invalid", "argon2id-placeholder", "active", true)
	storeActiveTestTOTP(t, h, userID, "SOMESECRET")

	req := httptest.NewRequest(http.MethodPost, "/api/auth/2fa/enable", nil)
	req = req.WithContext(context.WithValue(req.Context(), server.ContextKeyUserID, userID))
	rr := httptest.NewRecorder()
	h.Enable2FA(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Enable2FA when already enabled returned %d, want %d; body: %s",
			rr.Code, http.StatusBadRequest, rr.Body.String())
	}
}

func TestEnable2FA_Success(t *testing.T) {
	h := newTestAuthHandlers(t)

	userID := createTestStoreUser(t, h.db, "twofa_new", "twofa_new@cassocial.invalid", "argon2id-placeholder", "active", true)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/2fa/enable", nil)
	req = req.WithContext(context.WithValue(req.Context(), server.ContextKeyUserID, userID))
	rr := httptest.NewRecorder()
	h.Enable2FA(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("Enable2FA success returned %d, want %d; body: %s",
			rr.Code, http.StatusOK, rr.Body.String())
	}
}

// ---- Verify2FA ----

func TestVerify2FA_Unauthenticated(t *testing.T) {
	h := newTestAuthHandlers(t)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/2fa/verify", nil)
	rr := httptest.NewRecorder()
	h.Verify2FA(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("Verify2FA unauthenticated returned %d, want %d; body: %s",
			rr.Code, http.StatusUnauthorized, rr.Body.String())
	}
}

func TestVerify2FA_InvalidBody(t *testing.T) {
	h := newTestAuthHandlers(t)

	userID := createTestStoreUser(t, h.db, "v2fa_badjson", "v2fa_badjson@cassocial.invalid", "argon2id-placeholder", "active", true)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/2fa/verify", bytes.NewBufferString("not json"))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(context.WithValue(req.Context(), server.ContextKeyUserID, userID))
	rr := httptest.NewRecorder()
	h.Verify2FA(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Verify2FA with invalid JSON returned %d, want %d; body: %s",
			rr.Code, http.StatusBadRequest, rr.Body.String())
	}
}

func TestVerify2FA_InvalidCode(t *testing.T) {
	h := newTestAuthHandlers(t)

	userID := createTestStoreUser(t, h.db, "v2fa_badcode", "v2fa_badcode@cassocial.invalid", "argon2id-placeholder", "active", true)

	rr := postJSON(t, func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(context.WithValue(r.Context(), server.ContextKeyUserID, userID))
		h.Verify2FA(w, r)
	}, "/api/auth/2fa/verify", map[string]string{
		"code":   "000000",
		"secret": "INVALIDSECRET",
	})

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Verify2FA with invalid code returned %d, want %d; body: %s",
			rr.Code, http.StatusBadRequest, rr.Body.String())
	}
}

// ---- Disable2FA ----

func TestDisable2FA_Unauthenticated(t *testing.T) {
	h := newTestAuthHandlers(t)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/2fa/disable", nil)
	rr := httptest.NewRecorder()
	h.Disable2FA(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("Disable2FA unauthenticated returned %d, want %d; body: %s",
			rr.Code, http.StatusUnauthorized, rr.Body.String())
	}
}

func TestDisable2FA_InvalidBody(t *testing.T) {
	h := newTestAuthHandlers(t)

	userID := generateUUID()
	_, _ = h.db.Exec(
		`INSERT INTO users (id, username, email, password_hash, role, status, email_verified, created_at, updated_at)
		 VALUES (?, ?, ?, ?, 'user', 'active', 1, datetime('now'), datetime('now'))`,
		userID, "d2fa_badjson", "d2fa_badjson@cassocial.invalid", "argon2id-placeholder",
	)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/2fa/disable", bytes.NewBufferString("not json"))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(context.WithValue(req.Context(), server.ContextKeyUserID, userID))
	rr := httptest.NewRecorder()
	h.Disable2FA(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Disable2FA with invalid JSON returned %d, want %d; body: %s",
			rr.Code, http.StatusBadRequest, rr.Body.String())
	}
}

func TestDisable2FA_UserNotFound(t *testing.T) {
	h := newTestAuthHandlers(t)

	rr := postJSON(t, func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(context.WithValue(r.Context(), server.ContextKeyUserID, "nonexistent-id"))
		h.Disable2FA(w, r)
	}, "/api/auth/2fa/disable", map[string]string{
		"code": "000000",
	})

	if rr.Code != http.StatusNotFound {
		t.Errorf("Disable2FA user not found returned %d, want %d; body: %s",
			rr.Code, http.StatusNotFound, rr.Body.String())
	}
}

func TestDisable2FA_InvalidCode(t *testing.T) {
	h := newTestAuthHandlers(t)

	// Insert a user with 2FA enabled so the handler reaches Verify2FACode.
	userID := createTestStoreUser(t, h.db, "d2fa_badcode", "d2fa_badcode@cassocial.invalid", "argon2id-placeholder", "active", true)
	storeActiveTestTOTP(t, h, userID, "INVALIDSECRET")

	rr := postJSON(t, func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(context.WithValue(r.Context(), server.ContextKeyUserID, userID))
		h.Disable2FA(w, r)
	}, "/api/auth/2fa/disable", map[string]string{
		"code": "000000",
	})

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Disable2FA with invalid code returned %d, want %d; body: %s",
			rr.Code, http.StatusBadRequest, rr.Body.String())
	}
}

// ---- Register additional branches ----

func TestRegister_RegistrationDisabled(t *testing.T) {
	h := newTestAuthHandlers(t)

	h.ConfigureUserAccounts(true, "private")

	rr := postJSON(t, h.Register, "/api/auth/register", map[string]string{
		"username": "shouldnotexist",
		"email":    "shouldnotexist@cassocial.invalid",
		"password": "ValidPass1",
	})

	if rr.Code != http.StatusNotFound {
		t.Errorf("Register with private registration returned %d, want %d; body: %s",
			rr.Code, http.StatusNotFound, rr.Body.String())
	}
}

func TestRegister_DuplicateUsername(t *testing.T) {
	h := newTestAuthHandlers(t)

	rr := postJSON(t, h.Register, "/api/auth/register", map[string]string{
		"username": "dupuser",
		"email":    "dupuser1@cassocial.invalid",
		"password": "ValidPass1",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("first Register returned %d; body: %s", rr.Code, rr.Body.String())
	}

	rr = postJSON(t, h.Register, "/api/auth/register", map[string]string{
		"username": "dupuser",
		"email":    "dupuser2@cassocial.invalid",
		"password": "ValidPass1",
	})
	if rr.Code != http.StatusUnprocessableEntity || !strings.Contains(rr.Body.String(), "Unable to complete registration.") {
		t.Errorf("Register with duplicate username returned %d, want generic 422 registration failure", rr.Code)
	}
}

func TestRegister_DuplicateEmail(t *testing.T) {
	h := newTestAuthHandlers(t)

	rr := postJSON(t, h.Register, "/api/auth/register", map[string]string{
		"username": "dupemailuser1",
		"email":    "dupemail@cassocial.invalid",
		"password": "ValidPass1",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("first Register returned %d; body: %s", rr.Code, rr.Body.String())
	}

	rr = postJSON(t, h.Register, "/api/auth/register", map[string]string{
		"username": "dupemailuser2",
		"email":    "dupemail@cassocial.invalid",
		"password": "ValidPass1",
	})
	if rr.Code != http.StatusUnprocessableEntity || !strings.Contains(rr.Body.String(), "Unable to complete registration.") {
		t.Errorf("Register with duplicate email returned %d, want generic 422 registration failure", rr.Code)
	}
}

// ---- Login additional branches ----

func TestLogin_Success(t *testing.T) {
	h := newTestAuthHandlers(t)

	// Disable email verification so login works.
	h.auth.SetEmailVerificationRequired(false)

	rr := postJSON(t, h.Register, "/api/auth/register", map[string]string{
		"username": "loginuser",
		"email":    "loginuser@cassocial.invalid",
		"password": "ValidPass1",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("Register returned %d; body: %s", rr.Code, rr.Body.String())
	}

	rr = postJSON(t, h.Login, "/api/auth/login", map[string]string{
		"username": "loginuser",
		"password": "ValidPass1",
	})
	if rr.Code != http.StatusOK {
		t.Errorf("Login returned %d, want %d; body: %s", rr.Code, http.StatusOK, rr.Body.String())
	}

	var resp map[string]interface{}
	if err := jsonDecode(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	token, _ := resp["token"].(string)
	if token == "" {
		t.Error("Login response missing token field")
	}
	if len(token) != len("usr_")+32 || token[:4] != "usr_" {
		t.Fatalf("Login returned token with unexpected format: %q", token)
	}
	user, err := h.auth.GetUserByUsernameOrEmail("loginuser")
	if err != nil {
		t.Fatalf("find logged-in user: %v", err)
	}
	tokens, err := h.db.ListUserAPITokens(user.ID)
	if err != nil {
		t.Fatalf("list login tokens: %v", err)
	}
	if len(tokens) != 1 {
		t.Fatalf("stored %d login tokens, want 1", len(tokens))
	}
	if len(tokens[0].Name) != len("login-")+8 || tokens[0].Name[:6] != "login-" {
		t.Errorf("stored login token name %q does not match login-{8 hex}", tokens[0].Name)
	} else if _, err := hex.DecodeString(tokens[0].Name[6:]); err != nil {
		t.Errorf("stored login token suffix is not hexadecimal: %q", tokens[0].Name)
	}
	if tokens[0].Scope != "global" {
		t.Errorf("login token scope = %q, want global", tokens[0].Scope)
	}
	if tokens[0].ExpiresAt == nil {
		t.Error("login token expiry is missing")
	} else if remaining := time.Until(*tokens[0].ExpiresAt); remaining < 23*time.Hour || remaining > 25*time.Hour {
		t.Errorf("login token expiry has unexpected remaining lifetime: %v", remaining)
	}
	if tokens[0].TokenPrefix != token[:8] || tokens[0].TokenLast4 != token[len(token)-4:] {
		t.Errorf("stored login token metadata does not match issued token")
	}
}

func TestLogin_Success_ServerAdminIssuesAdminToken(t *testing.T) {
	h := newTestAuthHandlers(t)
	h.auth.SetEmailVerificationRequired(false)
	passwordHash, err := server.HashPassword("ValidPass1")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	admin := &store.ServerAdmin{
		ID:           "api-login-admin",
		Username:     "apiloginadmin",
		Email:        "apiloginadmin@cassocial.invalid",
		PasswordHash: passwordHash,
		IsPrimary:    true,
	}
	if err := h.db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	response := postJSON(t, h.Login, "/api/v1/server/auth/login", map[string]string{
		"username": admin.Username,
		"password": "ValidPass1",
	})
	if response.Code != http.StatusOK {
		t.Fatalf("admin login returned %d: %s", response.Code, response.Body.String())
	}
	var body map[string]any
	if err := jsonDecode(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	token, _ := body["token"].(string)
	if len(token) != len("adm_")+32 || !strings.HasPrefix(token, "adm_") {
		t.Fatalf("admin login token = %q, want adm_ plus 32 characters", token)
	}
	tokens, err := h.db.ListAdminAPITokens(admin.ID)
	if err != nil || len(tokens) != 1 {
		t.Fatalf("admin login token inventory count=%d err=%v", len(tokens), err)
	}
	if len(tokens[0].Name) != len("login-")+8 || !strings.HasPrefix(tokens[0].Name, "login-") || tokens[0].TokenPrefix != token[:8] {
		t.Fatalf("admin login token metadata does not match issued token: %+v", tokens[0])
	}
}

func TestLogin_UserNotActive(t *testing.T) {
	h := newTestAuthHandlers(t)

	// Insert a suspended user directly.
	createTestStoreUser(t, h.db, "suspendeduser", "suspended@cassocial.invalid", "argon2id-placeholder", "suspended", true)

	rr := postJSON(t, h.Login, "/api/auth/login", map[string]string{
		"username": "suspendeduser",
		"password": "anything",
	})
	// Suspended user or wrong password both return 401; we just verify it is not 200.
	if rr.Code == http.StatusOK {
		t.Errorf("Login for suspended user returned 200, want 4xx; body: %s", rr.Body.String())
	}
}

func TestLogin_EmailNotVerified(t *testing.T) {
	h := newTestAuthHandlers(t)
	h.publicURL = func(*http.Request, string) string { return "https://cassocial.invalid/server/auth/verify/" }

	// Enable email verification requirement.
	h.auth.SetEmailVerificationRequired(true)

	// Register a user (email_verified defaults to 0 when verification required).
	rr := postJSON(t, h.Register, "/api/auth/register", map[string]string{
		"username": "unverifuser",
		"email":    "unverif@cassocial.invalid",
		"password": "ValidPass1",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("Register returned %d; body: %s", rr.Code, rr.Body.String())
	}

	// Make sure the user's email is not marked verified.
	if _, err := h.db.Exec(`UPDATE users SET email_verified = 0 WHERE username = 'unverifuser'`); err != nil {
		t.Fatalf("clearing email_verified: %v", err)
	}

	rr = postJSON(t, h.Login, "/api/auth/login", map[string]string{
		"username": "unverifuser",
		"password": "ValidPass1",
	})
	if rr.Code != http.StatusForbidden {
		t.Errorf("Login for unverified email returned %d, want %d; body: %s",
			rr.Code, http.StatusForbidden, rr.Body.String())
	}
}

func TestLogin_2FARequired(t *testing.T) {
	h := newTestAuthHandlers(t)

	// Disable email verification.
	h.auth.SetEmailVerificationRequired(false)

	// We can't verify the password with a placeholder hash, so test the
	// 2FA-required path via direct DB setup with a real hashed password instead.
	// Register the user properly then enable 2FA.
	user, err := h.auth.Register("twofaloginuser", "twofalogin@cassocial.invalid", "ValidPass1")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	storeActiveTestTOTP(t, h, user.ID, "AAAAAAAAAAAAAAAA")
	if _, err := h.db.Exec(`UPDATE users SET email_verified = 1 WHERE id = ?`, user.ID); err != nil {
		t.Fatalf("verify 2FA test account: %v", err)
	}

	// Disable email verification so the unverified check is bypassed.
	rr := postJSON(t, h.Login, "/api/auth/login", map[string]string{
		"username": "twofaloginuser",
		"password": "ValidPass1",
	})
	if rr.Code != http.StatusOK {
		t.Errorf("Login with 2FA enabled returned %d, want %d; body: %s",
			rr.Code, http.StatusOK, rr.Body.String())
	}

	var resp map[string]interface{}
	if err := jsonDecode(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if v, _ := resp["requires_2fa"].(bool); !v {
		t.Errorf("Login with 2FA enabled: expected requires_2fa=true, got %v", resp)
	}
}

// ---- ResetPassword success path ----

func TestResetPassword_Success(t *testing.T) {
	h := newTestAuthHandlers(t)

	// Register a user.
	rr := postJSON(t, h.Register, "/api/auth/register", map[string]string{
		"username": "resetsuccessuser",
		"email":    "resetsuccess@cassocial.invalid",
		"password": "ValidPass1",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("Register returned %d; body: %s", rr.Code, rr.Body.String())
	}

	// Obtain a real reset token via the auth service.
	token, err := h.auth.RequestPasswordReset("resetsuccess@cassocial.invalid")
	if err != nil {
		t.Fatalf("RequestPasswordReset: %v", err)
	}
	if token == "" {
		t.Fatal("RequestPasswordReset returned empty token")
	}

	rr = postJSON(t, h.ResetPassword, "/api/auth/reset-password", map[string]string{
		"token":    token,
		"password": "NewValidPass1",
	})
	if rr.Code != http.StatusOK {
		t.Errorf("ResetPassword with valid token returned %d, want %d; body: %s",
			rr.Code, http.StatusOK, rr.Body.String())
	}
}

// ---- VerifyEmail success path ----

func TestVerifyEmail_Success(t *testing.T) {
	h := newTestAuthHandlers(t)

	// Register a user.
	rr := postJSON(t, h.Register, "/api/auth/register", map[string]string{
		"username": "verifyemailuser",
		"email":    "verifyemail@cassocial.invalid",
		"password": "ValidPass1",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("Register returned %d; body: %s", rr.Code, rr.Body.String())
	}

	// Inject a verification token directly into the canonical email_verifications table.
	// Store the SHA-256 hash — never the raw token.
	rawToken := "testverifytoken123"
	tokenHash := hashTestToken(rawToken)
	expiry := "2099-01-01 00:00:00"

	// Retrieve the user ID to link the token.
	var userID string
	if err := h.db.QueryRow(`SELECT id FROM users WHERE username = 'verifyemailuser'`).Scan(&userID); err != nil {
		t.Fatalf("get user id: %v", err)
	}
	if _, err := h.db.Exec(
		`INSERT INTO email_verifications (id, user_type, user_id, email, purpose, token_hash, created_at, expires_at) VALUES (?, 'user', ?, ?, 'account', ?, ?, ?)`,
		store.NewUUID(), userID, "verifyemail@cassocial.invalid", tokenHash, time.Now(), expiry,
	); err != nil {
		t.Fatalf("inject verification token: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/verify", bytes.NewBufferString(`{"token":"`+rawToken+`"}`))
	req.Header.Set("Content-Type", "application/json")
	rr = httptest.NewRecorder()
	h.VerifyEmail(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("VerifyEmail with valid token returned %d, want %d; body: %s",
			rr.Code, http.StatusOK, rr.Body.String())
	}

	// Confirm email is now marked verified.
	var verified bool
	if err := h.db.QueryRow(`SELECT email_verified FROM users WHERE username = 'verifyemailuser'`).Scan(&verified); err != nil {
		t.Fatalf("query email_verified: %v", err)
	}
	if !verified {
		t.Error("email_verified should be true after VerifyEmail success")
	}
}

func TestVerifyEmailWebGetShowsConfirmationWithoutConsumingToken(t *testing.T) {
	h := newTestAuthHandlers(t)
	user, err := h.auth.Register("verifywebuser", "verifyweb@cassocial.invalid", "ValidPass1")
	if err != nil {
		t.Fatal(err)
	}
	token, err := h.auth.GenerateEmailVerificationToken(user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := initTemplates(); err != nil {
		t.Fatal(err)
	}
	h.templateData = func(*http.Request) BaseTemplateData {
		return BaseTemplateData{SiteName: "Cassocial", AuthBase: "/server/auth", CSRFToken: "csrf-test", T: func(key string) string { return key }}
	}
	request := httptest.NewRequest(http.MethodGet, "/server/auth/verify/"+token, nil)
	request.SetPathValue("code", token)
	response := httptest.NewRecorder()
	h.VerifyEmail(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("confirmation page returned %d: %s", response.Code, response.Body.String())
	}
	if !bytes.Contains(response.Body.Bytes(), []byte(`action="/server/auth/verify/`+token+`"`)) ||
		!bytes.Contains(response.Body.Bytes(), []byte(`name="csrf_token"`)) || bytes.Contains(response.Body.Bytes(), []byte(`name="token"`)) {
		t.Fatalf("confirmation page does not keep the one-shot token in the action path: %s", response.Body.String())
	}
	if response.Header().Get("Cache-Control") != "no-store, private" || response.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("confirmation page security headers missing: %v", response.Header())
	}
	valid, err := h.auth.EmailVerificationTokenValid(token)
	if err != nil || !valid {
		t.Fatalf("GET consumed the verification token: valid=%v err=%v", valid, err)
	}
	invalidRequest := httptest.NewRequest(http.MethodGet, "/server/auth/verify/not-a-valid-token", nil)
	invalidRequest.SetPathValue("code", "not-a-valid-token")
	invalidResponse := httptest.NewRecorder()
	h.VerifyEmail(invalidResponse, invalidRequest)
	if invalidResponse.Code != http.StatusNotFound {
		t.Fatalf("invalid verification link returned %d, want 404", invalidResponse.Code)
	}
}

// TestForgotPassword_DBError verifies that when RequestPasswordReset returns a non-ErrUserNotFound
// error (triggered here by closing the DB), ForgotPassword returns 200 with a safe message
// (no enumeration) rather than exposing the error.
func TestForgotPassword_DBError(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("store.Connect: %v", err)
	}
	if err := db.EnsureSchema(); err != nil {
		_ = db.Close()
		t.Fatalf("EnsureSchema: %v", err)
	}

	authSvc := server.NewAuth(db, "test-jwt-secret-for-tests")

	// Insert a user so GetUserByEmail finds it (before we close the DB).
	user, err := authSvc.Register("dberroruser", "dberror@cassocial.invalid", "ValidPass1")
	if err != nil {
		_ = db.Close()
		t.Fatalf("Register: %v", err)
	}
	_ = user

	h := NewAuthHandlers(authSvc, db, newEnabledTestMailer(t), "https://test.example")

	// Close the DB — GetUserByEmail will now return a DB error (not ErrUserNotFound),
	// causing RequestPasswordReset to propagate a non-nil error.
	_ = db.Close()

	rr := postJSON(t, h.ForgotPassword, "/api/auth/forgot-password", map[string]string{
		"email": "dberror@cassocial.invalid",
	})

	// The handler must return 200 regardless (no enumeration).
	if rr.Code != http.StatusOK {
		t.Errorf("ForgotPassword (DB error) returned %d, want %d; body: %s",
			rr.Code, http.StatusOK, rr.Body.String())
	}
}

// TestResetPassword_DBError triggers the default error branch in ResetPassword by
// closing the DB so that auth.ResetPassword returns an unexpected error.
func TestResetPassword_DBError(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("store.Connect: %v", err)
	}
	if err := db.EnsureSchema(); err != nil {
		_ = db.Close()
		t.Fatalf("EnsureSchema: %v", err)
	}

	authSvc := server.NewAuth(db, "test-jwt-secret-for-tests")

	// Register a user and get a valid reset token.
	if _, err := authSvc.Register("resetdberroruser", "resetdberror@cassocial.invalid", "ValidPass1"); err != nil {
		_ = db.Close()
		t.Fatalf("Register: %v", err)
	}
	token, err := authSvc.RequestPasswordReset("resetdberror@cassocial.invalid")
	if err != nil || token == "" {
		_ = db.Close()
		t.Fatalf("RequestPasswordReset: err=%v token=%q", err, token)
	}

	h := NewAuthHandlers(authSvc, db, newTestMailer(t), "https://test.example")

	// Close the DB so that the UPDATE inside auth.ResetPassword fails.
	_ = db.Close()

	rr := postJSON(t, h.ResetPassword, "/api/auth/reset-password", map[string]string{
		"token":    token,
		"password": "NewValidPass1",
	})

	// Expect 500 Internal Server Error (the default case in the switch).
	if rr.Code != http.StatusInternalServerError {
		t.Errorf("ResetPassword (DB error) returned %d, want %d; body: %s",
			rr.Code, http.StatusInternalServerError, rr.Body.String())
	}
}

// jsonDecode decodes a JSON byte slice into v.
func jsonDecode(data []byte, v interface{}) error {
	return json.NewDecoder(bytes.NewReader(data)).Decode(v)
}
