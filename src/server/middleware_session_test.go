package server

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/model"
	"github.com/webappsgo/cassocial/src/server/store"
)

func persistentMiddlewareForTest(t *testing.T) (*Middleware, *Auth) {
	t.Helper()
	auth := newTestAuth(t)
	sessions, err := NewPersistentSessionManager(0, auth.db)
	if err != nil {
		t.Fatalf("NewPersistentSessionManager: %v", err)
	}
	t.Cleanup(func() { _ = sessions.Close() })
	middleware := NewMiddleware(auth)
	middleware.SetSessionManager(sessions)
	return middleware, auth
}

func TestIsSecureRequestTrustsOnlyTLSOrPrivateProxy(t *testing.T) {
	for _, test := range []struct {
		name       string
		remoteAddr string
		header     string
		value      string
		tls        bool
		want       bool
	}{
		{name: "direct TLS", remoteAddr: "203.0.113.10:443", tls: true, want: true},
		{name: "private proxy forwarded proto", remoteAddr: "10.0.0.2:8080", header: "X-Forwarded-Proto", value: "https", want: true},
		{name: "loopback proxy forwarded ssl", remoteAddr: "127.0.0.1:8080", header: "X-Forwarded-Ssl", value: "on", want: true},
		{name: "public peer cannot forge scheme", remoteAddr: "203.0.113.10:8080", header: "X-Forwarded-Proto", value: "https", want: false},
		{name: "plain request", remoteAddr: "10.0.0.2:8080", header: "X-Forwarded-Proto", value: "http", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.RemoteAddr = test.remoteAddr
			if test.header != "" {
				request.Header.Set(test.header, test.value)
			}
			if test.tls {
				request.TLS = &tls.ConnectionState{}
			}
			if got := IsSecureRequest(request); got != test.want {
				t.Errorf("IsSecureRequest() = %v, want %v", got, test.want)
			}
		})
	}

	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "10.0.0.2:8080"
	request.Header.Set("X-Forwarded-Proto", "http")
	request.Header.Set("X-Forwarded-Ssl", "on")
	if IsSecureRequest(request) {
		t.Fatal("higher-priority X-Forwarded-Proto=http must override X-Forwarded-Ssl=on")
	}
}

func TestIsSecureRequestTrustsConfiguredPublicProxyCIDR(t *testing.T) {
	ConfigureTrustedProxies(config.TrustedProxiesConfig{Additional: []string{"198.51.100.0/24"}}, "0.0.0.0")
	t.Cleanup(func() { ConfigureTrustedProxies(config.TrustedProxiesConfig{}, "0.0.0.0") })
	request := httptest.NewRequest(http.MethodGet, "http://app.internal/", nil)
	request.RemoteAddr = "198.51.100.15:8443"
	request.Header.Set("X-Forwarded-Proto", "https")
	if !IsSecureRequest(request) {
		t.Fatal("configured public proxy CIDR with forwarded HTTPS scheme must be secure")
	}
}

func TestRequireUserSessionUsesOnlyUserSession(t *testing.T) {
	middleware, auth := persistentMiddlewareForTest(t)
	user := registerTestUser(t, auth, "browser-user", "browser@cassocial.invalid", "ValidPass1!")
	session, err := middleware.sessions.CreateSession(user.ID, user.Username, user.Role, "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		got, ok := GetUserIDFromContext(r.Context())
		if !ok || got != user.ID {
			t.Errorf("context user ID = %q, want %q", got, user.ID)
		}
	})
	request := httptest.NewRequest(http.MethodGet, "/users", nil)
	request.RemoteAddr = "127.0.0.1:1234"
	request.AddCookie(&http.Cookie{Name: "user_session", Value: session.CookieToken})
	response := httptest.NewRecorder()
	middleware.RequireUserSession(next).ServeHTTP(response, request)
	if !called || response.Code != http.StatusOK {
		t.Fatalf("user session request: called=%v status=%d", called, response.Code)
	}

	request = httptest.NewRequest(http.MethodGet, "/users", nil)
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: session.CookieToken})
	response = httptest.NewRecorder()
	middleware.RequireUserSession(next).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("admin cookie on user route status=%d, want %d", response.Code, http.StatusSeeOther)
	}
}

func TestRequireUserSessionInvalidatesAndReportsChangedIP(t *testing.T) {
	middleware, auth := persistentMiddlewareForTest(t)
	user := registerTestUser(t, auth, "browser-ip-change", "browser-ip-change@cassocial.invalid", "ValidPass1!")
	session, err := middleware.sessions.CreateSession(user.ID, user.Username, user.Role, "192.0.2.10", "test")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	var reported *Session
	middleware.SetSessionAnomalyRecorder(func(_ *http.Request, detected *Session, invalidated bool) {
		reported = detected
		if !invalidated {
			t.Error("session anomaly was reported without a successful invalidation")
		}
	})
	request := httptest.NewRequest(http.MethodGet, "/users", nil)
	request.RemoteAddr = "192.0.2.11:4321"
	request.AddCookie(&http.Cookie{Name: "user_session", Value: session.CookieToken})
	response := httptest.NewRecorder()
	called := false
	middleware.RequireUserSession(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })).ServeHTTP(response, request)
	if called || response.Code != http.StatusSeeOther || reported == nil || reported.ID != session.ID {
		t.Fatalf("changed IP request: called=%t status=%d reported=%#v", called, response.Code, reported)
	}
	if _, ok := middleware.sessions.ValidateTypedSession(session.CookieToken, "user"); ok {
		t.Fatal("session remains valid after changed IP")
	}
}

func TestRequirePasswordChangeSessionReportsChangedIP(t *testing.T) {
	middleware, auth := persistentMiddlewareForTest(t)
	user := registerTestUser(t, auth, "password-change-ip", "password-change-ip@cassocial.invalid", "ValidPass1!")
	session, err := middleware.sessions.CreateSession(user.ID, user.Username, user.Role, "192.0.2.10", "test")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	reported := false
	middleware.SetSessionAnomalyRecorder(func(_ *http.Request, detected *Session, invalidated bool) {
		reported = detected != nil && detected.ID == session.ID && invalidated
	})
	request := httptest.NewRequest(http.MethodGet, "/server/auth/password/change-required", nil)
	request.RemoteAddr = "192.0.2.11:4321"
	request.AddCookie(&http.Cookie{Name: "user_session", Value: session.CookieToken})
	response := httptest.NewRecorder()
	middleware.RequirePasswordChangeSession(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("changed-IP session reached the password-change handler")
	})).ServeHTTP(response, request)
	if !reported || response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("changed-IP password-change request: reported=%t status=%d location=%q", reported, response.Code, response.Header().Get("Location"))
	}
}

func TestRequireAdminSessionUsesOnlyAdminSession(t *testing.T) {
	middleware, auth := persistentMiddlewareForTest(t)
	admin := &store.ServerAdmin{ID: "browser-admin-id", Username: "browser-admin"}
	if err := auth.db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("CreateServerAdmin: %v", err)
	}
	session, err := middleware.sessions.CreateAdminSession(admin.ID, admin.Username, "admin", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("CreateAdminSession: %v", err)
	}
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if role, ok := GetRoleFromContext(r.Context()); !ok || role != "admin" {
			t.Errorf("context role = %q, want admin", role)
		}
	})
	request := httptest.NewRequest(http.MethodGet, "/server/admin", nil)
	request.RemoteAddr = "127.0.0.1:1234"
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: session.CookieToken})
	response := httptest.NewRecorder()
	middleware.RequireAdminSession(next).ServeHTTP(response, request)
	if !called || response.Code != http.StatusOK {
		t.Fatalf("admin session request: called=%v status=%d", called, response.Code)
	}

	user := registerTestUser(t, auth, "cookie-regular-claim", "claim@cassocial.invalid", "ValidPass1!")
	user.Role = model.RoleAdmin
	userSession, err := middleware.sessions.CreateSession(user.ID, user.Username, user.Role, "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	request = httptest.NewRequest(http.MethodGet, "/server/admin", nil)
	request.RemoteAddr = "127.0.0.1:1234"
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: userSession.CookieToken})
	response = httptest.NewRecorder()
	middleware.RequireAdminSession(next).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("user cookie on admin route status=%d, want %d", response.Code, http.StatusSeeOther)
	}
}

func TestRequireAdminSessionRedirectsRegularUserToDashboard(t *testing.T) {
	middleware, auth := persistentMiddlewareForTest(t)
	user := registerTestUser(t, auth, "redirect-user", "redirect-user@cassocial.invalid", "ValidPass1!")
	session, err := middleware.sessions.CreateSession(user.ID, user.Username, user.Role, "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/admin/users", nil)
	request.RemoteAddr = "127.0.0.1:1234"
	request.AddCookie(&http.Cookie{Name: "user_session", Value: session.CookieToken, Path: "/"})
	response := httptest.NewRecorder()
	middleware.RequireAdminSession(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("regular user reached the admin handler")
	})).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/users/" {
		t.Fatalf("regular user admin redirect = status %d location %q, want 303 /users/", response.Code, response.Header().Get("Location"))
	}
}

func TestOptionalUserSessionKeepsAnonymousAndAddsOwner(t *testing.T) {
	middleware, auth := persistentMiddlewareForTest(t)
	user := registerTestUser(t, auth, "optional-user", "optional@cassocial.invalid", "ValidPass1!")
	session, err := middleware.sessions.CreateSession(user.ID, user.Username, user.Role, "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	for _, test := range []struct {
		name       string
		cookie     *http.Cookie
		wantUserID string
	}{
		{name: "anonymous"},
		{name: "owner", cookie: &http.Cookie{Name: "user_session", Value: session.CookieToken}, wantUserID: user.ID},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/profile", nil)
			request.RemoteAddr = "127.0.0.1:1234"
			if test.cookie != nil {
				request.AddCookie(test.cookie)
			}
			called := false
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called = true
				got, _ := GetUserIDFromContext(r.Context())
				if got != test.wantUserID {
					t.Errorf("context user ID = %q, want %q", got, test.wantUserID)
				}
			})
			response := httptest.NewRecorder()
			middleware.OptionalUserSession(next).ServeHTTP(response, request)
			if !called || response.Code != http.StatusOK {
				t.Fatalf("optional request: called=%v status=%d", called, response.Code)
			}
		})
	}
}

func TestOptionalUserSessionEnforcesRequiredMFAOnPublicPages(t *testing.T) {
	middleware, auth := persistentMiddlewareForTest(t)
	middleware.SetUserMFAPolicy(func() bool { return true }, func() []string { return []string{"totp", "passkey"} })
	user := registerTestUser(t, auth, "optional-mfa-user", "optional-mfa@cassocial.invalid", "ValidPass1!")
	session, err := middleware.sessions.CreateSession(user.ID, user.Username, user.Role, "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/profile", nil)
	request.RemoteAddr = "127.0.0.1:1234"
	request.AddCookie(&http.Cookie{Name: "user_session", Value: session.CookieToken})
	called := false
	response := httptest.NewRecorder()
	middleware.OptionalUserSession(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })).ServeHTTP(response, request)
	if called || response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/users/security" {
		t.Fatalf("public session request called=%v status=%d location=%q", called, response.Code, response.Header().Get("Location"))
	}
}

func TestDestroyTypedSessionKeepsOtherAccountType(t *testing.T) {
	middleware, _ := persistentMiddlewareForTest(t)
	adminSession, err := middleware.sessions.CreateAdminSession("admin-id", "admin", "admin", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("CreateAdminSession: %v", err)
	}
	userSession, err := middleware.sessions.CreateSession("user-id", "user", "user", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if err := middleware.sessions.DestroyTypedSession(adminSession.CookieToken, "admin"); err != nil {
		t.Fatalf("DestroyTypedSession: %v", err)
	}
	if _, ok := middleware.sessions.ValidateTypedSession(adminSession.CookieToken, "admin"); ok {
		t.Fatal("admin session remained after typed revocation")
	}
	if _, ok := middleware.sessions.ValidateTypedSession(userSession.CookieToken, "user"); !ok {
		t.Fatal("revoking admin session removed unrelated user session")
	}
}
