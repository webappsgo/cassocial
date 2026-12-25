package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
)

func TestAdminSecuritySettingsAPIRoundTripAndValidation(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.ConfigDir = t.TempDir()
	router.cfg.Server.AdminPath = "administration"
	router.cfg.Web.CORS = "*"
	router.cfg.Web.CSP.Enabled = true
	router.cfg.Web.HSTS.Enabled = true
	router.cfg.Web.HSTS.MaxAgeSeconds = 63072000
	router.cfg.Server.Security.IPBlock = config.IPBlockConfig{Enabled: true, Escalation: true, FirstDuration: "1h", MaxDuration: "168h"}
	router.cfg.RateLimit = config.RateLimitConfig{
		Read: config.RateLimitRule{Requests: 120, Window: 60}, Write: config.RateLimitRule{Requests: 10, Window: 60},
		Health: config.RateLimitRule{Requests: 120, Window: 60}, Strict: config.RateLimitRule{Requests: 10, Window: 900},
		AuthFailures: config.RateLimitRule{Requests: 5, Window: 900, PrefixRequests: 20, GlobalRequests: 1000},
		FileUpload:   config.RateLimitRule{Requests: 10, Window: 3600}, GlobalBurst: 240,
		Auth: config.RateLimitAuthConfig{Login: config.RateLimitRule{Requests: 5, Window: 900}, PasswordReset: config.RateLimitRule{Requests: 3, Window: 3600}, Registration: config.RateLimitRule{Requests: 5, Window: 3600}},
	}

	get := httptest.NewRecorder()
	router.getAdminSecuritySettingsAPI(get, httptest.NewRequest(http.MethodGet, "/", nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `"settings"`) || !strings.Contains(get.Body.String(), `"prefix_requests":20`) {
		t.Fatalf("GET settings = %d %s", get.Code, get.Body.String())
	}

	patch := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"limit":{"read":{"requests":240}},"security":{"account_lockout":{"soft_lock_duration":1200}},"web":{"hsts":{"enabled":false}}}`))
	patch.Header.Set("Content-Type", "application/json")
	updated := httptest.NewRecorder()
	router.patchAdminSecuritySettingsAPI(updated, patch)
	if updated.Code != http.StatusOK || router.rateLimitConfig().Read.Requests != 240 || router.cfg.Server.Security.AccountLockout.SoftLockDuration != "20m0s" || router.cfg.Web.HSTS.Enabled {
		t.Fatalf("PATCH settings = %d %s; config=%+v", updated.Code, updated.Body.String(), router.cfg.Server.Security)
	}

	before := router.rateLimitConfig()
	unknown := httptest.NewRecorder()
	router.patchAdminSecuritySettingsAPI(unknown, httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"limit":{"read":{"unknown":1}}}`)))
	if unknown.Code != http.StatusBadRequest || router.rateLimitConfig() != before {
		t.Fatalf("unknown setting response = %d %s", unknown.Code, unknown.Body.String())
	}

	invalid := httptest.NewRecorder()
	router.patchAdminSecuritySettingsAPI(invalid, httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"limit":{"read":{"window":86401}}}`)))
	if invalid.Code != http.StatusUnprocessableEntity || router.rateLimitConfig() != before {
		t.Fatalf("invalid setting response = %d %s", invalid.Code, invalid.Body.String())
	}
}

func TestAdminPathChangeRoutesNewPathAndRetiresRegisteredPath(t *testing.T) {
	router := newTestRouter(t)
	handler := router.Handler()
	router.cfg.Server.AdminPath = "secure-center"

	newPath := httptest.NewRecorder()
	handler.ServeHTTP(newPath, httptest.NewRequest(http.MethodGet, "/server/secure-center/security/settings", nil))
	if newPath.Code == http.StatusNotFound {
		t.Fatalf("new admin path was not routed: status=%d body=%s", newPath.Code, newPath.Body.String())
	}
	oldPath := httptest.NewRecorder()
	handler.ServeHTTP(oldPath, httptest.NewRequest(http.MethodGet, "/server/administration/security/settings", nil))
	if oldPath.Code != http.StatusNotFound {
		t.Fatalf("old admin path remained available: status=%d body=%s", oldPath.Code, oldPath.Body.String())
	}

	preflight := httptest.NewRecorder()
	preflightRequest := httptest.NewRequest(http.MethodOptions, "/server/secure-center/security/settings", nil)
	preflightRequest.Header.Set("Origin", "https://client.example")
	handler.ServeHTTP(preflight, preflightRequest)
	if preflight.Code != http.StatusNoContent {
		t.Fatalf("new admin path CORS preflight = %d %s", preflight.Code, preflight.Body.String())
	}

	newAPI := httptest.NewRecorder()
	handler.ServeHTTP(newAPI, httptest.NewRequest(http.MethodGet, "/api/v1/server/secure-center/security/settings", nil))
	if newAPI.Code == http.StatusNotFound {
		t.Fatalf("new admin API path was not routed: status=%d body=%s", newAPI.Code, newAPI.Body.String())
	}
	jsonPageRequest := httptest.NewRequest(http.MethodGet, "/server/secure-center/security/settings", nil)
	jsonPageRequest.Header.Set("Accept", "application/json")
	jsonPage := httptest.NewRecorder()
	handler.ServeHTTP(jsonPage, jsonPageRequest)
	if jsonPage.Code == http.StatusNotFound || jsonPage.Code == http.StatusNotAcceptable {
		t.Fatalf("new admin path JSON negotiation = %d %s", jsonPage.Code, jsonPage.Body.String())
	}
	oldAPI := httptest.NewRecorder()
	handler.ServeHTTP(oldAPI, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/security/settings", nil))
	if oldAPI.Code != http.StatusNotFound {
		t.Fatalf("old admin API path remained available: status=%d body=%s", oldAPI.Code, oldAPI.Body.String())
	}

	activeAdminRoute := false
	oldAdminRoute := false
	for _, route := range router.activeRouteList() {
		if route.Path == "/api/v1/server/secure-center/security/settings" {
			activeAdminRoute = true
		}
		if route.Path == "/api/v1/server/administration/security/settings" {
			oldAdminRoute = true
		}
	}
	if !activeAdminRoute || oldAdminRoute {
		t.Fatalf("active route inventory has new=%v old=%v", activeAdminRoute, oldAdminRoute)
	}

	generatedSpec := router.OpenAPISpecForGeneration()
	if _, ok := generatedSpec.Paths["/server/{admin_path}/security/settings"]; !ok {
		t.Fatal("generated OpenAPI inventory is missing the canonical security settings path")
	}
	if _, ok := generatedSpec.Paths["/server/administration/security/settings"]; ok {
		t.Fatal("generated OpenAPI inventory exposes the retired admin path")
	}

	specResponse := httptest.NewRecorder()
	handler.ServeHTTP(specResponse, httptest.NewRequest(http.MethodGet, "/api/v1/server/swagger", nil))
	var servedSpec struct {
		Paths map[string]json.RawMessage `json:"paths"`
	}
	if specResponse.Code != http.StatusOK || json.Unmarshal(specResponse.Body.Bytes(), &servedSpec) != nil {
		t.Fatalf("served OpenAPI response = %d %s", specResponse.Code, specResponse.Body.String())
	}
	if _, ok := servedSpec.Paths["/server/{admin_path}/security/settings"]; !ok {
		t.Fatal("served OpenAPI inventory is missing the canonical security settings path")
	}
	graphql := httptest.NewRecorder()
	handler.ServeHTTP(graphql, httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"{ autodiscover { name } }"}`)))
	if graphql.Code != http.StatusOK || strings.Contains(graphql.Body.String(), `"errors"`) {
		t.Fatalf("GraphQL route inventory request = %d %s", graphql.Code, graphql.Body.String())
	}
}

func TestAdminSecuritySettingsUpdateCSRFAdminPath(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.Server.AdminPath = "secure-center"
	var updatedPath string
	router.setCSRFAdminPath = func(path string) { updatedPath = path }

	router.applyAdminSecuritySettings(router.rateLimitConfig(), router.cfg.Server.Security.IPBlock)
	if updatedPath != "secure-center" {
		t.Fatalf("CSRF admin path = %q, want secure-center", updatedPath)
	}
}
