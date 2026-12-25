package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestServeAdminRateLimitRendersConfiguredRules(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.Server.AdminPath = "admin"
	response := httptest.NewRecorder()
	router.serveAdminRateLimit(response, httptest.NewRequest(http.MethodGet, "/server/admin/security/ratelimit", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d", response.Code)
	}
	for _, expected := range []string{"Rate Limiting", "global_burst", "strict_requests", "auth_failures_requests", "auth_failures_prefix_requests", "auth_failures_global_requests", "file_upload_window_unit"} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("page is missing %q", expected)
		}
	}
	if strings.Contains(response.Body.String(), `name="enabled"`) {
		t.Fatal("rate-limit page must not expose an enable toggle")
	}
}

func TestSaveAdminRateLimitPersistsAllConfiguredRules(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.ConfigDir = t.TempDir()
	form := url.Values{
		"global_burst":  {"500"},
		"read_requests": {"101"}, "read_window": {"61"}, "read_window_unit": {"seconds"},
		"write_requests": {"11"}, "write_window": {"62"}, "write_window_unit": {"seconds"},
		"health_requests": {"121"}, "health_window": {"63"}, "health_window_unit": {"seconds"},
		"strict_requests": {"12"}, "strict_window": {"20"}, "strict_window_unit": {"minutes"},
		"auth_failures_requests": {"6"}, "auth_failures_window": {"20"}, "auth_failures_window_unit": {"minutes"},
		"auth_failures_prefix_requests": {"21"}, "auth_failures_global_requests": {"1001"},
		"file_upload_requests": {"10"}, "file_upload_window": {"60"}, "file_upload_window_unit": {"minutes"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/security/ratelimit", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	router.saveAdminRateLimit(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("status = %d body=%s", response.Code, response.Body.String())
	}
	limits := router.cfg.RateLimit
	if limits.GlobalBurst != 500 || limits.Read.Requests != 101 || limits.Read.Window != 61 || limits.Write.Requests != 11 || limits.Health.Window != 63 || limits.Strict.Requests != 12 || limits.Strict.Window != 1200 || limits.AuthFailures.Requests != 6 || limits.AuthFailures.Window != 1200 || limits.AuthFailures.PrefixRequests != 21 || limits.AuthFailures.GlobalRequests != 1001 || limits.FileUpload.Requests != 10 || limits.FileUpload.Window != 3600 {
		t.Fatalf("saved rate limits = %#v", limits)
	}
	info, err := os.Stat(filepath.Join(router.cfg.ConfigDir, "server.yml"))
	if err != nil {
		t.Fatalf("configuration was not persisted: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("config permissions = %04o, want 0600", info.Mode().Perm())
	}
}

func TestSaveAdminRateLimitRejectsInvalidValuesWithoutChangingConfig(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.ConfigDir = t.TempDir()
	before := router.cfg.RateLimit
	form := url.Values{"global_burst": {"0"}}
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	router.saveAdminRateLimit(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body=%s, want 400", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), "global_burst must be between 1 and 1000000") {
		t.Error("invalid value was not shown as an inline page error")
	}
	if router.cfg.RateLimit != before {
		t.Fatalf("invalid form changed settings from %#v to %#v", before, router.cfg.RateLimit)
	}
}

func TestSaveAdminRateLimitAppliesUpdatedRulesImmediately(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.ConfigDir = t.TempDir()
	router.cfg.RateLimit.GlobalBurst = 100
	router.cfg.RateLimit.Read.Requests = 1
	router.cfg.RateLimit.Read.Window = 60
	if !router.allowRequest(http.MethodGet, "/profiles", "192.0.2.10") || router.allowRequest(http.MethodGet, "/profiles", "192.0.2.10") {
		t.Fatal("initial rate limit was not active")
	}
	form := url.Values{
		"global_burst":  {"100"},
		"read_requests": {"3"}, "read_window": {"60"}, "read_window_unit": {"seconds"},
		"write_requests": {"10"}, "write_window": {"60"}, "write_window_unit": {"seconds"},
		"health_requests": {"120"}, "health_window": {"60"}, "health_window_unit": {"seconds"},
		"strict_requests": {"10"}, "strict_window": {"15"}, "strict_window_unit": {"minutes"},
		"auth_failures_requests": {"5"}, "auth_failures_window": {"15"}, "auth_failures_window_unit": {"minutes"},
		"auth_failures_prefix_requests": {"20"}, "auth_failures_global_requests": {"1000"},
		"file_upload_requests": {"10"}, "file_upload_window": {"1"}, "file_upload_window_unit": {"hours"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/security/ratelimit", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	router.saveAdminRateLimit(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("status = %d body=%s", response.Code, response.Body.String())
	}
	for i := 0; i < 1; i++ {
		if !router.allowRequest(http.MethodGet, "/profiles", "192.0.2.10") {
			t.Fatalf("updated rate limit rejected request %d before its new limit", i+1)
		}
	}
	if router.allowRequest(http.MethodGet, "/profiles", "192.0.2.10") {
		t.Fatal("updated rate limit did not preserve the prior request in its new budget")
	}
}

func TestRateLimitDurationConversion(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("window=90&window_unit=minutes"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := request.ParseForm(); err != nil {
		t.Fatal(err)
	}
	seconds, err := rateLimitDurationValue(request, "window")
	if err != nil || seconds != 5400 {
		t.Fatalf("duration conversion = %d, %v; want 5400 seconds", seconds, err)
	}
	request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader("window=366&window_unit=days"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := request.ParseForm(); err != nil {
		t.Fatal(err)
	}
	if _, err := rateLimitDurationValue(request, "window"); err == nil {
		t.Fatal("duration above one year was accepted")
	}
}

func TestAdminRateLimitAPIReadsAndUpdatesValidatedSettings(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.ConfigDir = t.TempDir()
	router.cfg.RateLimit = config.RateLimitConfig{
		Read: config.RateLimitRule{Requests: 120, Window: 60}, Write: config.RateLimitRule{Requests: 10, Window: 60},
		Health: config.RateLimitRule{Requests: 120, Window: 60}, Strict: config.RateLimitRule{Requests: 10, Window: 900},
		AuthFailures: config.RateLimitRule{Requests: 5, Window: 900, PrefixRequests: 20, GlobalRequests: 1000},
		FileUpload:   config.RateLimitRule{Requests: 10, Window: 3600}, GlobalBurst: 240,
		Auth: config.RateLimitAuthConfig{Login: config.RateLimitRule{Requests: 5, Window: 900}, PasswordReset: config.RateLimitRule{Requests: 3, Window: 3600}, Registration: config.RateLimitRule{Requests: 5, Window: 3600}},
	}
	admin := &store.ServerAdmin{ID: "rate-api-admin", Username: "rateapi", Email: "rateapi@cassocial.invalid", PasswordHash: "hash", IsPrimary: true}
	if err := router.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	token, err := server.GenerateAdminAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	metadata := &store.UserAPIToken{Name: "rate-api", TokenPrefix: token[:8], Scope: "global"}
	if err := router.db.CreateAdminAPIToken(metadata, server.HashToken(token), admin.ID); err != nil {
		t.Fatal(err)
	}
	baseURL := "/api/v1/server/administration/security/ratelimit"
	unauthorized := httptest.NewRecorder()
	router.Handler().ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, baseURL, nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET status = %d, want 401", unauthorized.Code)
	}
	getRequest := httptest.NewRequest(http.MethodGet, baseURL, nil)
	getRequest.Header.Set("Authorization", "Bearer "+token)
	getResponse := httptest.NewRecorder()
	router.Handler().ServeHTTP(getResponse, getRequest)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), `"limit"`) || !strings.Contains(getResponse.Body.String(), `"file_upload"`) {
		t.Fatalf("GET rate-limit settings = %d %s", getResponse.Code, getResponse.Body.String())
	}
	updated := config.RateLimitConfig{
		Read: config.RateLimitRule{Requests: 80, Window: 60}, Write: config.RateLimitRule{Requests: 20, Window: 60},
		Health: config.RateLimitRule{Requests: 90, Window: 60}, Strict: config.RateLimitRule{Requests: 12, Window: 900},
		AuthFailures: config.RateLimitRule{Requests: 6, Window: 900, PrefixRequests: 20, GlobalRequests: 1000}, FileUpload: config.RateLimitRule{Requests: 10, Window: 3600}, GlobalBurst: 300,
		Auth: config.RateLimitAuthConfig{Login: config.RateLimitRule{Requests: 8, Window: 900}, PasswordReset: config.RateLimitRule{Requests: 4, Window: 3600}, Registration: config.RateLimitRule{Requests: 7, Window: 3600}},
	}
	body, err := json.Marshal(map[string]any{"limit": map[string]any{
		"read": updated.Read, "write": updated.Write, "health": updated.Health, "strict": updated.Strict,
		"auth_failures": updated.AuthFailures, "file_upload": updated.FileUpload, "global_burst": updated.GlobalBurst,
	}})
	if err != nil {
		t.Fatal(err)
	}
	patchRequest := httptest.NewRequest(http.MethodPatch, baseURL, strings.NewReader(string(body)))
	patchRequest.Header.Set("Content-Type", "application/json")
	patchRequest.Header.Set("Authorization", "Bearer "+token)
	patchResponse := httptest.NewRecorder()
	router.Handler().ServeHTTP(patchResponse, patchRequest)
	if patchResponse.Code != http.StatusOK || router.rateLimitConfig().Read != updated.Read || router.rateLimitConfig().AuthFailures != updated.AuthFailures || router.rateLimitConfig().FileUpload != updated.FileUpload {
		t.Fatalf("PATCH rate-limit settings = %d %s; config=%+v", patchResponse.Code, patchResponse.Body.String(), router.rateLimitConfig())
	}
}
