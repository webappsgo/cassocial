package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestCreateAdminUserRequiresPublicOriginBeforeWriting(t *testing.T) {
	router := newTestRouter(t)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/manage/users", strings.NewReader(`{"username":"valid-user","email":"user@example.com"}`))
	response := httptest.NewRecorder()
	router.createAdminUserAPI(response, request)
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), "PUBLIC_ORIGIN_REQUIRED") {
		t.Fatalf("response = %d %s", response.Code, response.Body.String())
	}
	var count int
	if err := router.db.QueryRowR(`SELECT COUNT(*) FROM users WHERE username = ?`, "valid-user").Scan(&count); err != nil {
		t.Fatalf("check user side effect: %v", err)
	}
	if count != 0 {
		t.Fatalf("user rows created without public origin = %d", count)
	}
}

func TestCreateAdminUserReturnsMaskedPendingActivation(t *testing.T) {
	router := newTestRouter(t)
	router.SetRuntimeURLConfig("https://public.example.com", router.cfg.Server.URLDetection)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/manage/users", strings.NewReader(`{"username":"valid-user","email":"User.Name@example.com"}`))
	request.Host = "attacker.example"
	response := httptest.NewRecorder()
	router.createAdminUserAPI(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("response = %d %s", response.Code, response.Body.String())
	}
	var payload struct {
		ID            any     `json:"id"`
		Username      string  `json:"username"`
		Email         string  `json:"email"`
		Status        string  `json:"status"`
		ActivationURL *string `json:"activation_url"`
		Delivery      string  `json:"delivery"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if _, ok := payload.ID.(float64); !ok || payload.Username != "valid-user" || payload.Email != "u*******e@example.com" || payload.Status != "pending_activation" || payload.Delivery != "unavailable" || payload.ActivationURL == nil {
		t.Fatalf("response payload = %#v", payload)
	}
	if strings.Contains(*payload.ActivationURL, "attacker.example") || !strings.HasPrefix(*payload.ActivationURL, "https://public.example.com/server/auth/activate/") {
		t.Fatalf("activation URL = %q", *payload.ActivationURL)
	}
	var accountStatus, passwordHash string
	if err := router.db.QueryRowR(`SELECT account_status, COALESCE(password_hash, '') FROM users WHERE id = ?`, payload.ID).Scan(&accountStatus, &passwordHash); err != nil {
		t.Fatalf("read pending account: %v", err)
	}
	if accountStatus != "pending_activation" || passwordHash != "" {
		t.Fatalf("pending account = (%q, %q)", accountStatus, passwordHash)
	}
}

func TestValidateAdminCreatedUsernameAndEmail(t *testing.T) {
	for _, username := range []string{"Admin", "name--bad", "bad.name", "x", "a" + strings.Repeat("b", 39), "myadminname"} {
		if _, ok := validateAdminCreatedUsername(username); ok {
			t.Errorf("validateAdminCreatedUsername(%q) succeeded", username)
		}
	}
	if got, ok := validateAdminCreatedUsername("  @Valid-Name "); !ok || got != "valid-name" {
		t.Errorf("normalize username = %q, %t", got, ok)
	}
	if got, ok := normalizeAdminCreatedEmail(" User@Example.COM "); !ok || got != "user@example.com" {
		t.Errorf("normalize email = %q, %t", got, ok)
	}
	if _, ok := normalizeAdminCreatedEmail("Name <user@example.com>"); ok {
		t.Error("email display name was accepted")
	}
}

func TestConfiguredPublicOriginSeedsRouterActivationFlow(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.Server = config.ServerConfig{PublicOrigin: "https://public.example.com"}
	router.SetRuntimeURLConfig(router.cfg.Server.PublicOrigin, router.cfg.Server.URLDetection)
	if got, ok := router.userActivationURL(httptest.NewRequest(http.MethodPost, "http://host.invalid", nil), "token"); !ok || got != "https://public.example.com/server/auth/activate/token" {
		t.Fatalf("activation URL = %q, %t", got, ok)
	}
}

func TestUserActivationPageGETDoesNotConsumeAndPOSTActivates(t *testing.T) {
	router := newTestRouter(t)
	user := &store.User{Username: "pageuser", Email: "page@example.invalid", Role: "user", Status: "active"}
	if err := router.db.CreatePendingUserActivation(user, "page-token", time.Now().UTC()); err != nil {
		t.Fatalf("create pending user: %v", err)
	}
	get := httptest.NewRequest(http.MethodGet, "/server/auth/activate/page-token", nil)
	get.SetPathValue("token", "page-token")
	getResponse := httptest.NewRecorder()
	router.serveUserActivationPage(getResponse, get)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), "name=\"password\"") {
		t.Fatalf("GET response = %d %s", getResponse.Code, getResponse.Body.String())
	}
	if err := router.db.ValidateUserActivationToken("page-token", time.Now().UTC()); err != nil {
		t.Fatalf("GET consumed activation token: %v", err)
	}
	post := httptest.NewRequest(http.MethodPost, "/server/auth/activate/page-token", strings.NewReader("csrf_token=valid&password=StrongPass123%21&password_confirm=StrongPass123%21"))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.SetPathValue("token", "page-token")
	postResponse := httptest.NewRecorder()
	router.activateUserForm(postResponse, post)
	if postResponse.Code != http.StatusSeeOther {
		t.Fatalf("POST response = %d %s", postResponse.Code, postResponse.Body.String())
	}
	var status, passwordHash string
	if err := router.db.QueryRowR(`SELECT account_status, password_hash FROM users WHERE id = ?`, user.ID).Scan(&status, &passwordHash); err != nil {
		t.Fatalf("read activated user: %v", err)
	}
	if status != "active" || passwordHash == "" {
		t.Fatalf("activated state = (%q, password hash length %d)", status, len(passwordHash))
	}
}

func TestPendingUserLoginMatchesGenericInvalidCredentials(t *testing.T) {
	router := newTestRouter(t)
	if err := router.db.CreatePendingUserActivation(&store.User{ID: "pending-login", Username: "pendinglogin", Email: "pending-login@example.invalid", Role: "user", Status: "pending"}, "pending-login-token", time.Now().UTC()); err != nil {
		t.Fatalf("create pending user: %v", err)
	}
	login := func(username string) (int, string) {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login", strings.NewReader(`{"username":"`+username+`","password":"StrongPass123!"}`))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.authHandlers.Login(response, request)
		return response.Code, strings.TrimSpace(response.Body.String())
	}
	pendingStatus, pendingBody := login("pendinglogin")
	invalidStatus, invalidBody := login("missing-user")
	if pendingStatus != http.StatusUnauthorized || pendingStatus != invalidStatus || pendingBody != invalidBody || !strings.Contains(pendingBody, "INVALID_CREDENTIALS") {
		t.Fatalf("pending login=(%d,%s), invalid login=(%d,%s)", pendingStatus, pendingBody, invalidStatus, invalidBody)
	}
}
