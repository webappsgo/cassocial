package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
	"github.com/webappsgo/cassocial/src/service"
)

// newTestAuthHandlers creates an AuthHandlers backed by an in-memory SQLite database.
func newTestAuthHandlers(t *testing.T) *AuthHandlers {
	t.Helper()

	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("store.Connect returned error: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema returned error: %v", err)
	}

	authService := server.NewAuth(db, "test-jwt-secret-for-tests")
	authService.SetEncryptionKey([]byte(strings.Repeat("k", 32)))
	mailer, err := service.NewMailer(nil, "Test App", "https://test.example")
	if err != nil {
		t.Fatalf("service.NewMailer returned error: %v", err)
	}
	return NewAuthHandlers(authService, db, mailer, "https://test.example")
}

func storeActiveTestTOTP(t *testing.T, h *AuthHandlers, userID, secret string) {
	t.Helper()
	key := []byte(strings.Repeat("k", 32))
	if _, err := h.db.StoreTOTPSecret("user", userID, secret, "active", nil, key, time.Now().UTC()); err != nil {
		t.Fatalf("store active TOTP credential: %v", err)
	}
}

// newTestAuthHandlersEnabled creates an AuthHandlers backed by an in-memory
// SQLite database, with a Mailer that reports IsEnabled() == true — for
// tests exercising the SMTP-configured code path (see newEnabledTestMailer).
func newTestAuthHandlersEnabled(t *testing.T) *AuthHandlers {
	t.Helper()

	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("store.Connect returned error: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema returned error: %v", err)
	}

	authService := server.NewAuth(db, "test-jwt-secret-for-tests")
	authService.SetEncryptionKey([]byte(strings.Repeat("k", 32)))
	return NewAuthHandlers(authService, db, newEnabledTestMailer(t), "https://test.example")
}

// postJSON fires a POST request with a JSON body and returns the recorder.
func postJSON(t *testing.T, h http.HandlerFunc, path string, body interface{}) *httptest.ResponseRecorder {
	t.Helper()

	data, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("json.Marshal returned error: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(data))
	req.Header.Set("Content-Type", "application/json")

	rr := httptest.NewRecorder()
	h(rr, req)
	return rr
}

func TestRegisterValidUser(t *testing.T) {
	h := newTestAuthHandlers(t)

	rr := postJSON(t, h.Register, "/api/auth/register", map[string]string{
		"username": "newuser",
		"email":    "newuser@cassocial.invalid",
		"password": "ValidPass1",
	})

	if rr.Code != http.StatusCreated {
		t.Errorf("Register with valid body returned %d, want %d; body: %s",
			rr.Code, http.StatusCreated, rr.Body.String())
		return
	}
	var response map[string]string
	if err := json.NewDecoder(rr.Body).Decode(&response); err != nil {
		t.Fatalf("decode registration response: %v", err)
	}
	if len(response) != 1 || response["status"] != "active" {
		t.Fatalf("registration response = %#v; want only status active", response)
	}
}

func TestRegisterURLFormCreatesUserSession(t *testing.T) {
	h := newTestAuthHandlers(t)
	attachTestSessionManager(t, h)
	req := httptest.NewRequest(http.MethodPost, "/server/auth/register", strings.NewReader("username=formuser&email=formuser%40cassocial.invalid&password=ValidPass1&password_confirm=ValidPass1"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	h.Register(response, req)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("form registration returned %d, want %d: %s", response.Code, http.StatusSeeOther, response.Body.String())
	}
	if response.Header().Get("Location") != "/users/" {
		t.Errorf("registration redirect = %q, want user dashboard after SMTP-disabled auto-verification", response.Header().Get("Location"))
	}
	cookie := response.Result().Cookies()
	if len(cookie) != 1 {
		t.Errorf("SMTP-disabled auto-verified registration should create one session cookie, got %#v", cookie)
	}
	user, err := h.auth.GetUserByUsername("formuser")
	if err != nil {
		t.Fatalf("load browser-registered user: %v", err)
	}
	tokens, err := h.db.ListUserAPITokens(user.ID)
	if err != nil || len(tokens) != 0 {
		t.Fatalf("browser registration created API tokens: count=%d err=%v", len(tokens), err)
	}
}

func TestAdminURLFormCreatesAdminOnlySessionCookie(t *testing.T) {
	h := newTestAuthHandlers(t)
	attachTestSessionManager(t, h)
	h.adminBase = "/server/manage"
	hash, err := server.HashPassword("ValidPass1")
	if err != nil {
		t.Fatal(err)
	}
	admin := &store.ServerAdmin{ID: "admin-form-test", Username: "formadmin", Email: "formadmin@cassocial.invalid", PasswordHash: hash, IsPrimary: true}
	if err := h.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/server/auth/login", strings.NewReader("username=formadmin&password=ValidPass1"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	h.Login(response, req)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("admin form login returned %d, want %d: %s", response.Code, http.StatusSeeOther, response.Body.String())
	}
	if response.Header().Get("Location") != "/server/manage/" {
		t.Errorf("admin redirect = %q, want /server/manage/", response.Header().Get("Location"))
	}
	cookie := response.Result().Cookies()
	if len(cookie) != 1 || cookie[0].Name != "admin_session" || cookie[0].Path != "/" {
		t.Errorf("admin login cookies = %#v, want admin_session scoped to /", cookie)
	}
}

func attachTestSessionManager(t *testing.T, h *AuthHandlers) {
	t.Helper()
	sessions, err := server.NewPersistentSessionManager(0, h.db)
	if err != nil {
		t.Fatalf("NewPersistentSessionManager: %v", err)
	}
	t.Cleanup(func() { _ = sessions.Close() })
	h.sessions = sessions
}

func TestScopedLogoutDestroysOnlyMatchingSessionType(t *testing.T) {
	h := newTestAuthHandlers(t)
	attachTestSessionManager(t, h)
	h.adminBase = "/server/manage"
	passwordHash, err := server.HashPassword("Correct horse battery staple 42!")
	if err != nil {
		t.Fatal(err)
	}
	admin := &store.ServerAdmin{ID: "admin-logout", Username: "operator", Email: "operator@cassocial.invalid", PasswordHash: passwordHash}
	if err := h.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	userSession, err := h.sessions.CreateSession("user-logout", "regular", "user", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	adminSession, err := h.sessions.CreateAdminSession(admin.ID, "operator", "admin", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/users/logout", nil)
	req.AddCookie(&http.Cookie{Name: "user_session", Value: userSession.CookieToken, Path: "/"})
	req.AddCookie(&http.Cookie{Name: "admin_session", Value: adminSession.CookieToken, Path: "/"})
	response := httptest.NewRecorder()
	h.Logout(response, req)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("scoped logout returned %d, want %d", response.Code, http.StatusSeeOther)
	}
	if _, err := h.sessions.GetTypedSession(userSession.CookieToken, "user"); err == nil {
		t.Error("user session remains after user logout")
	}
	if _, err := h.sessions.GetTypedSession(adminSession.CookieToken, "admin"); err != nil {
		t.Errorf("admin session was affected by user logout: %v", err)
	}
}

func TestRefreshTokenRotatesBrowserSession(t *testing.T) {
	h := newTestAuthHandlers(t)
	attachTestSessionManager(t, h)
	session, err := h.sessions.CreateSession("refresh-user", "regular", "user", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/refresh", nil)
	request.AddCookie(&http.Cookie{Name: "user_session", Value: session.CookieToken})
	response := httptest.NewRecorder()
	h.RefreshToken(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("refresh status = %d, want %d: %s", response.Code, http.StatusOK, response.Body.String())
	}
	if _, err := h.sessions.GetTypedSession(session.CookieToken, "user"); err == nil {
		t.Fatal("old session remains valid after refresh")
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "user_session" || cookies[0].Value == session.CookieToken {
		t.Fatalf("refresh cookies = %#v, want one rotated user_session", cookies)
	}
	if _, err := h.sessions.GetTypedSession(cookies[0].Value, "user"); err != nil {
		t.Fatalf("rotated session is not valid: %v", err)
	}
	var body map[string]time.Time
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		t.Fatalf("decode refresh response: %v", err)
	}
	if body["expires_at"].IsZero() {
		t.Fatal("refresh response omitted expires_at")
	}
}

func TestRefreshTokenRejectsBearerAndAmbiguousCookies(t *testing.T) {
	h := newTestAuthHandlers(t)
	attachTestSessionManager(t, h)
	bearer := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/refresh", nil)
	bearer.Header.Set("Authorization", "Bearer token")
	bearerResponse := httptest.NewRecorder()
	h.RefreshToken(bearerResponse, bearer)
	if bearerResponse.Code != http.StatusBadRequest {
		t.Fatalf("bearer refresh status = %d, want %d", bearerResponse.Code, http.StatusBadRequest)
	}

	ambiguous := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/refresh", nil)
	ambiguous.AddCookie(&http.Cookie{Name: "admin_session", Value: "admin-id"})
	ambiguous.AddCookie(&http.Cookie{Name: "user_session", Value: "user-id"})
	ambiguousResponse := httptest.NewRecorder()
	h.RefreshToken(ambiguousResponse, ambiguous)
	if ambiguousResponse.Code != http.StatusBadRequest {
		t.Fatalf("ambiguous refresh status = %d, want %d", ambiguousResponse.Code, http.StatusBadRequest)
	}
}

func TestSharedLogoutRevokesBothTypedSessions(t *testing.T) {
	h := newTestAuthHandlers(t)
	attachTestSessionManager(t, h)
	userSession, err := h.sessions.CreateSession("shared-user", "regular", "user", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	adminSession, err := h.sessions.CreateAdminSession("shared-admin", "operator", "admin", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/server/auth/logout", nil)
	req.AddCookie(&http.Cookie{Name: "user_session", Value: userSession.CookieToken, Path: "/"})
	req.AddCookie(&http.Cookie{Name: "admin_session", Value: adminSession.CookieToken, Path: "/"})
	response := httptest.NewRecorder()
	h.Logout(response, req)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("shared logout returned %d, want %d", response.Code, http.StatusSeeOther)
	}
	if _, err := h.sessions.GetTypedSession(userSession.CookieToken, "user"); err == nil {
		t.Error("user session remains after shared logout")
	}
	if _, err := h.sessions.GetTypedSession(adminSession.CookieToken, "admin"); err == nil {
		t.Error("admin session remains after shared logout")
	}
	cookies := response.Result().Cookies()
	cleared := map[string]bool{}
	for _, cookie := range cookies {
		if (cookie.Name == "admin_session" || cookie.Name == "user_session") && cookie.Path == "/" && cookie.MaxAge < 0 {
			cleared[cookie.Name] = true
		}
	}
	if !cleared["admin_session"] || !cleared["user_session"] {
		t.Errorf("shared logout did not clear both root-scoped cookies: %#v", cookies)
	}
}

func TestRegisterMissingFields(t *testing.T) {
	tests := []struct {
		name string
		body map[string]string
	}{
		{
			name: "empty username",
			body: map[string]string{"username": "", "email": "a@b.com", "password": "ValidPass1"},
		},
		{
			name: "empty email",
			body: map[string]string{"username": "validname", "email": "", "password": "ValidPass1"},
		},
		{
			name: "empty password",
			body: map[string]string{"username": "validname", "email": "a@b.com", "password": ""},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newTestAuthHandlers(t)

			rr := postJSON(t, h.Register, "/api/auth/register", tt.body)

			// Registration with missing/empty required fields must not succeed.
			if rr.Code == http.StatusCreated {
				t.Errorf("Register with %s returned %d (created), want a non-2xx status; body: %s",
					tt.name, rr.Code, rr.Body.String())
			}
		})
	}
}

func TestRegisterInvalidBody(t *testing.T) {
	h := newTestAuthHandlers(t)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/register", bytes.NewBufferString("not json"))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	h.Register(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Register with invalid JSON returned %d, want %d; body: %s",
			rr.Code, http.StatusBadRequest, rr.Body.String())
	}
}

func TestRegisterDuplicateUsername(t *testing.T) {
	h := newTestAuthHandlers(t)

	body := map[string]string{
		"username": "dupuser",
		"email":    "dup@cassocial.invalid",
		"password": "ValidPass1",
	}

	// First registration must succeed.
	rr1 := postJSON(t, h.Register, "/api/auth/register", body)
	if rr1.Code != http.StatusCreated {
		t.Fatalf("first Register returned %d, want %d; body: %s",
			rr1.Code, http.StatusCreated, rr1.Body.String())
	}

	// A duplicate registration must use the generic response.
	body["email"] = "different@cassocial.invalid"
	rr2 := postJSON(t, h.Register, "/api/auth/register", body)

	if rr2.Code != http.StatusUnprocessableEntity || !strings.Contains(rr2.Body.String(), "Unable to complete registration.") {
		t.Errorf("duplicate username Register returned %d, want generic 422; body: %s",
			rr2.Code, rr2.Body.String())
	}
}

func TestRegisterVerificationRequiresOriginBeforeCreatingAccount(t *testing.T) {
	h := newTestAuthHandlers(t)
	h.auth.SetEmailVerificationRequired(true)
	h.publicURL = func(*http.Request, string) string { return "" }
	response := postJSON(t, h.Register, "/api/auth/register", map[string]string{
		"username": "nooriginuser", "email": "noorigin@cassocial.invalid", "password": "ValidPass1",
	})
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("registration without verification origin returned %d, want 503", response.Code)
	}
	if _, err := h.auth.GetUserByUsername("nooriginuser"); err == nil {
		t.Fatal("registration created an account without an origin")
	}
}

func TestRegisterVerificationReturnsPendingStatus(t *testing.T) {
	h := newTestAuthHandlersEnabled(t)
	h.ConfigureEmailVerification(true)
	h.publicURL = func(*http.Request, string) string { return "https://cassocial.invalid/server/auth/verify/" }
	response := postJSON(t, h.Register, "/api/auth/register", map[string]string{
		"username": "pendinguser", "email": "pending@cassocial.invalid", "password": "ValidPass1",
	})
	if response.Code != http.StatusCreated || !strings.Contains(response.Body.String(), `"status":"pending_verification"`) {
		t.Fatalf("verification registration returned %d; want pending status", response.Code)
	}
	if strings.Contains(response.Body.String(), `"token"`) || strings.Contains(response.Body.String(), `"user"`) {
		t.Fatal("registration response disclosed an account or credential")
	}
}

func TestRegisterVerificationDoesNotEnumerateDuplicateAccounts(t *testing.T) {
	h := newTestAuthHandlers(t)
	if _, err := h.auth.Register("enumreguser", "enumreg@cassocial.invalid", "ValidPass1"); err != nil {
		t.Fatalf("create existing registration: %v", err)
	}
	h.auth.SetEmailVerificationRequired(true)
	h.publicURL = func(*http.Request, string) string { return "https://cassocial.invalid/server/auth/verify/" }
	response := postJSON(t, h.Register, "/api/auth/register", map[string]string{
		"username": "enumreguser", "email": "different@cassocial.invalid", "password": "ValidPass1",
	})
	if response.Code != http.StatusCreated || !strings.Contains(response.Body.String(), `"status":"pending_verification"`) {
		t.Fatalf("duplicate registration returned %d; want generic pending status", response.Code)
	}
	if strings.Contains(response.Body.String(), "enumreguser") || strings.Contains(response.Body.String(), "different@cassocial.invalid") {
		t.Fatal("duplicate registration response exposed account details")
	}
}

func TestLoginCorrectCredentials(t *testing.T) {
	h := newTestAuthHandlers(t)

	// Disable email verification so registered users can log in immediately.
	h.auth.SetEmailVerificationRequired(false)

	const username = "loginuser"
	const password = "ValidPass1"

	// Register the user.
	rr := postJSON(t, h.Register, "/api/auth/register", map[string]string{
		"username": username,
		"email":    "loginuser@cassocial.invalid",
		"password": password,
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("Register returned %d, want %d; body: %s",
			rr.Code, http.StatusCreated, rr.Body.String())
	}

	// Now log in.
	rr = postJSON(t, h.Login, "/api/auth/login", map[string]string{
		"username": username,
		"password": password,
	})

	if rr.Code != http.StatusOK {
		t.Errorf("Login with correct credentials returned %d, want %d; body: %s",
			rr.Code, http.StatusOK, rr.Body.String())
		return
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode login response: %v", err)
	}

	token, ok := resp["token"].(string)
	if !ok || token == "" {
		t.Errorf("login response missing non-empty token field; got %v", resp)
	}
}

func TestLoginWrongPassword(t *testing.T) {
	h := newTestAuthHandlers(t)

	// Disable email verification so the login attempt reaches the password check.
	h.auth.SetEmailVerificationRequired(false)

	// Register a user.
	rr := postJSON(t, h.Register, "/api/auth/register", map[string]string{
		"username": "wrongpassuser",
		"email":    "wrongpass@cassocial.invalid",
		"password": "ValidPass1",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("Register returned %d, want %d; body: %s",
			rr.Code, http.StatusCreated, rr.Body.String())
	}

	// Attempt login with the wrong password.
	rr = postJSON(t, h.Login, "/api/auth/login", map[string]string{
		"username": "wrongpassuser",
		"password": "WrongPass999",
	})

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("Login with wrong password returned %d, want %d; body: %s",
			rr.Code, http.StatusUnauthorized, rr.Body.String())
	}
}
