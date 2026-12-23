package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestServeAdminTokensListsMetadataWithoutSecrets(t *testing.T) {
	router := newTestRouter(t)
	admin := &store.ServerAdmin{ID: "tokens-page-admin", Username: "tokenspage", Email: "tokenspage@cassocial.invalid", PasswordHash: "hash", IsPrimary: true}
	if err := router.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	rawToken, err := server.GenerateAdminAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	metadata := &store.UserAPIToken{Name: "page-test", TokenPrefix: rawToken[:8], Scope: "read"}
	if err := router.db.CreateAdminAPIToken(metadata, server.HashToken(rawToken), admin.ID); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/security/tokens", nil)
	request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, admin.ID))
	response := httptest.NewRecorder()
	router.serveAdminTokens(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", response.Code, response.Body.String())
	}
	for _, expected := range []string{"API Token Management", "page-test", metadata.TokenPrefix, "Token values and hashes are never listed"} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("token page is missing %q", expected)
		}
	}
	if strings.Contains(response.Body.String(), rawToken) || strings.Contains(response.Body.String(), server.HashToken(rawToken)) {
		t.Fatal("token list exposed a secret or token hash")
	}
}

func TestCreateAdminTokenStoresHashAndShowsSecretOnce(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.Server.AdminPath = "manage"
	admin := &store.ServerAdmin{ID: "tokens-create-admin", Username: "tokenscreate", Email: "tokenscreate@cassocial.invalid", PasswordHash: "hash", IsPrimary: true}
	if err := router.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"name": {"automation"}, "scope": {"read-write"}, "expires": {"30d"}}
	request := httptest.NewRequest(http.MethodPost, "/server/manage/security/tokens", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, admin.ID))
	response := httptest.NewRecorder()
	router.createAdminToken(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("status = %d body=%s", response.Code, response.Body.String())
	}
	tokens, err := router.db.ListAllAPITokens()
	if err != nil || len(tokens) != 1 {
		t.Fatalf("ListAllAPITokens = %d, %v", len(tokens), err)
	}
	if tokens[0].OwnerType != "admin" || tokens[0].OwnerID != admin.ID || tokens[0].Scope != "read-write" || tokens[0].ExpiresAt == nil {
		t.Fatalf("created token metadata = %+v", tokens[0])
	}
	match := regexp.MustCompile(`adm_[A-Za-z0-9]{32}`).FindString(response.Body.String())
	if match == "" || strings.Contains(response.Body.String(), server.HashToken(match)) {
		t.Fatal("new token secret was not shown in the one-time response")
	}
	if _, err := router.db.LookupAPIToken(server.HashToken(match)); err != nil {
		t.Fatalf("displayed token was not stored: %v", err)
	}
}

func TestCreateAdminTokenRejectsReservedLoginNames(t *testing.T) {
	router := newTestRouter(t)
	admin := &store.ServerAdmin{ID: "tokens-reserved-admin", Username: "tokensreserved", Email: "tokensreserved@cassocial.invalid", PasswordHash: "hash", IsPrimary: true}
	if err := router.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"login", "login-1234abcd"} {
		form := url.Values{"name": {name}, "scope": {"read"}, "expires": {"never"}}
		request := httptest.NewRequest(http.MethodPost, "/server/administration/security/tokens", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, admin.ID))
		response := httptest.NewRecorder()
		router.createAdminToken(response, request)
		if response.Code != http.StatusBadRequest {
			t.Errorf("create admin token with name %q returned %d, want 400", name, response.Code)
		}
	}
	tokens, err := router.db.ListAdminAPITokens(admin.ID)
	if err != nil || len(tokens) != 0 {
		t.Fatalf("reserved login names created tokens: count=%d err=%v", len(tokens), err)
	}
}

func TestAdminTokenRotationAndRevocation(t *testing.T) {
	router := newTestRouter(t)
	admin := &store.ServerAdmin{ID: "tokens-action-admin", Username: "tokensaction", Email: "tokensaction@cassocial.invalid", PasswordHash: "hash", IsPrimary: true}
	if err := router.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	oldToken, err := server.GenerateAdminAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	metadata := &store.UserAPIToken{Name: "rotate-test", TokenPrefix: oldToken[:8], Scope: "global"}
	if err := router.db.CreateAdminAPIToken(metadata, server.HashToken(oldToken), admin.ID); err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(metadata.ID, 10)
	rotateRequest := httptest.NewRequest(http.MethodPost, "/server/administration/security/tokens/"+id+"/rotate", nil)
	rotateRequest.SetPathValue("id", id)
	rotateRequest = rotateRequest.WithContext(context.WithValue(rotateRequest.Context(), server.ContextKeyUserID, admin.ID))
	rotateResponse := httptest.NewRecorder()
	router.rotateAdminToken(rotateResponse, rotateRequest)
	if rotateResponse.Code != http.StatusOK || !strings.Contains(rotateResponse.Body.String(), "adm_") {
		t.Fatalf("rotate response = %d %s", rotateResponse.Code, rotateResponse.Body.String())
	}
	updated, err := router.db.GetAPITokenByID(metadata.ID)
	if err != nil || updated.TokenPrefix == oldToken[:8] {
		t.Fatalf("rotated metadata = %+v, %v", updated, err)
	}
	deleteRequest := httptest.NewRequest(http.MethodPost, "/server/administration/security/tokens/"+id+"/delete", nil)
	deleteRequest.SetPathValue("id", id)
	deleteRequest = deleteRequest.WithContext(context.WithValue(deleteRequest.Context(), server.ContextKeyUserID, admin.ID))
	deleteResponse := httptest.NewRecorder()
	router.revokeAdminToken(deleteResponse, deleteRequest)
	if deleteResponse.Code != http.StatusSeeOther {
		t.Fatalf("revoke response = %d %s", deleteResponse.Code, deleteResponse.Body.String())
	}
	if _, err := router.db.GetAPITokenByID(metadata.ID); err == nil {
		t.Fatal("token metadata remained after revocation")
	}
}

func TestAdminTokenAPIIsMountedAndReturnsMetadataOnly(t *testing.T) {
	router := newTestRouter(t)
	admin := &store.ServerAdmin{ID: "tokens-api-admin", Username: "tokensapi", Email: "tokensapi@cassocial.invalid", PasswordHash: "hash", IsPrimary: true}
	if err := router.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	rawToken, err := server.GenerateAdminAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	metadata := &store.UserAPIToken{Name: "api-inventory", TokenPrefix: rawToken[:8], Scope: "read"}
	if err := router.db.CreateAdminAPIToken(metadata, server.HashToken(rawToken), admin.ID); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/security/tokens", nil)
	request.Header.Set("Authorization", "Bearer "+rawToken)
	if got, owner := router.rateLimitIdentity(request, "192.0.2.10", http.MethodGet, request.URL.Path); got != "token:"+strconv.FormatInt(metadata.ID, 10) || owner != "owner:admin:"+admin.ID {
		t.Fatalf("valid bearer rate-limit identities = %q, %q", got, owner)
	}
	response := httptest.NewRecorder()
	router.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "api-inventory") {
		t.Fatalf("API list response = %d %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), rawToken) || strings.Contains(response.Body.String(), server.HashToken(rawToken)) {
		t.Fatal("admin token API exposed a token secret or hash")
	}
}

func TestFailedBearerTokensLockOutSubsequentValidRequests(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.RateLimit.AuthFailures = config.RateLimitRule{Requests: 2, Window: 900}
	admin := &store.ServerAdmin{ID: "tokens-lockout-admin", Username: "tokenslockout", Email: "tokenslockout@cassocial.invalid", PasswordHash: "hash", IsPrimary: true}
	if err := router.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	validToken, err := server.GenerateAdminAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	metadata := &store.UserAPIToken{Name: "lockout-test", TokenPrefix: validToken[:8], Scope: "global"}
	if err := router.db.CreateAdminAPIToken(metadata, server.HashToken(validToken), admin.ID); err != nil {
		t.Fatal(err)
	}
	invalidToken, err := server.GenerateAdminAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	requestURL := "/api/v1/server/administration/security/tokens"
	for attempt, failedToken := range []string{invalidToken, "not-a-valid-token"} {
		request := httptest.NewRequest(http.MethodGet, requestURL, nil)
		request.Header.Set("Authorization", "Bearer "+failedToken)
		response := httptest.NewRecorder()
		router.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("invalid bearer attempt %d status = %d, want 401", attempt+1, response.Code)
		}
	}
	request := httptest.NewRequest(http.MethodGet, requestURL, nil)
	request.Header.Set("Authorization", "Bearer "+validToken)
	response := httptest.NewRecorder()
	router.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" || !strings.Contains(response.Body.String(), `"RATE_LIMITED"`) {
		t.Fatalf("valid request after auth failures = %d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
}

func TestParseAdminTokenExpirySupportsCustomBoundedDate(t *testing.T) {
	custom := time.Now().UTC().AddDate(0, 6, 0).Format("2006-01-02")
	expires, err := parseAdminTokenExpiry("custom", custom)
	if err != nil || expires == nil || expires.Format("2006-01-02") != custom {
		t.Fatalf("custom expiry = %v, %v; want %s", expires, err, custom)
	}
	tooFar := time.Now().UTC().AddDate(1, 0, 2).Format("2006-01-02")
	if _, err := parseAdminTokenExpiry("custom", tooFar); err == nil {
		t.Fatal("custom expiry beyond one year was accepted")
	}
}
