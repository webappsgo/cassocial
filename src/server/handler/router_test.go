package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	commonI18n "github.com/webappsgo/cassocial/src/common/i18n"

	"github.com/webappsgo/cassocial/src/config"
	graphqlapi "github.com/webappsgo/cassocial/src/graphql"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
	swaggerdoc "github.com/webappsgo/cassocial/src/swagger"
)

// newTestRouter creates a Router backed by an in-memory SQLite database.
func newTestRouter(t *testing.T) *Router {
	t.Helper()

	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("store.Connect returned error: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema returned error: %v", err)
	}

	authSvc := server.NewAuth(db, "test-jwt-secret-router")
	cfg := &config.Config{
		ConfigDir: t.TempDir(), DataDir: t.TempDir(), LogDir: t.TempDir(),
		Server: config.ServerConfig{
			Privacy:  config.PrivacyConfig{Cookies: config.PrivacyCookieConfig{PreferencesEnabled: true, AnalyticsEnabled: true}},
			Security: config.SecurityConfig{EncryptionKey: []byte(strings.Repeat("t", 32)), EncryptionKeyVersion: 1},
			Notifications: config.NotificationsConfig{Email: config.EmailNotificationsConfig{
				SMTP: config.SMTPConfig{Host: "127.0.0.1", Port: 1, TLS: "none"},
			}},
			URLDetection: config.URLDetectionConfig{Learning: true, MinSamples: 3, SampleWindow: "5m", LogChanges: true, LiveReload: true},
		},
	}
	router := NewRouter(db, authSvc, cfg, "")
	t.Cleanup(func() {
		if err := router.Close(); err != nil {
			t.Errorf("close test router workers: %v", err)
		}
	})
	return router
}

func TestNewTestRouterDisablesEmailWithoutProbingAutoDetectCandidates(t *testing.T) {
	rt := newTestRouter(t)
	if rt.cfg.Server.Notifications.Email.SMTP.Host != "127.0.0.1" || rt.cfg.Server.Notifications.Email.SMTP.Port != 1 {
		t.Fatalf("test SMTP endpoint = %q:%d, want loopback port 1", rt.cfg.Server.Notifications.Email.SMTP.Host, rt.cfg.Server.Notifications.Email.SMTP.Port)
	}
	if rt.authHandlers.mailer == nil || rt.authHandlers.mailer.IsEnabled() {
		t.Fatal("test router unexpectedly enabled outbound email")
	}
}

func TestNewRouter_NotNil(t *testing.T) {
	rt := newTestRouter(t)
	if rt == nil {
		t.Fatal("NewRouter returned nil")
	}
}

func TestRouterMetadataRequiresAbsoluteSitemapOrigin(t *testing.T) {
	t.Setenv("DOMAIN", "")
	rt := newTestRouter(t)
	rt.SetRuntimeURLConfig("", rt.cfg.Server.URLDetection)
	rt.cfg.Server.FQDN = ""
	request := httptest.NewRequest(http.MethodGet, "/sitemap.xml", nil)
	request.Host = "invalid host"

	sitemap := httptest.NewRecorder()
	rt.sitemapXML(sitemap, request)
	if sitemap.Code != http.StatusServiceUnavailable || strings.Contains(sitemap.Body.String(), "<loc>") {
		t.Fatalf("sitemap without a safe origin = (%d, %q), want 503 without URLs", sitemap.Code, sitemap.Body.String())
	}

	robots := httptest.NewRecorder()
	rt.robotsTxt(robots, request)
	if robots.Code != http.StatusOK || strings.Contains(robots.Body.String(), "Sitemap:") {
		t.Fatalf("robots.txt without a safe origin = (%d, %q), want 200 without Sitemap line", robots.Code, robots.Body.String())
	}
}

func TestPasskeySignInPageIsMounted(t *testing.T) {
	rt := newTestRouter(t)
	response := httptest.NewRecorder()
	rt.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/auth/passkey", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("passkey sign-in page status = %d, want %d; body: %s", response.Code, http.StatusOK, response.Body.String())
	}
	for _, expected := range []string{"data-passkey-login", "data-passkey-login-button", "data-csrf-token="} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("passkey sign-in page does not contain %q", expected)
		}
	}
}

func TestGraphQLSchemaMatchesEmbeddedSnapshot(t *testing.T) {
	router := newTestRouter(t)
	router.SetupRoutes()
	actual, err := router.GraphQLSchemaSDL()
	if err != nil {
		t.Fatalf("GraphQLSchemaSDL(): %v", err)
	}
	if actual != graphqlapi.EmbeddedSchemaSDL() {
		t.Fatal("runtime GraphQL schema differs from the embedded schema snapshot")
	}
}

func TestNewRouterDoesNotGenerateSAMLSecretsWhenSecretsAreUnreadable(t *testing.T) {
	db, err := store.Connect("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("store.Connect returned error: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema returned error: %v", err)
	}
	configDir := t.TempDir()
	secretsPath := filepath.Join(configDir, "secrets.yml")
	secrets := []byte("invalid: [\n")
	if err := os.WriteFile(secretsPath, secrets, 0600); err != nil {
		t.Fatalf("write malformed secrets.yml: %v", err)
	}
	cfg := &config.Config{
		ConfigDir:         configDir,
		DataDir:           t.TempDir(),
		LogDir:            t.TempDir(),
		SecretsUnreadable: true,
		Server: config.ServerConfig{
			Security: config.SecurityConfig{EncryptionKey: []byte(strings.Repeat("t", 32)), EncryptionKeyVersion: 1},
			Auth:     config.AuthConfig{SAML: config.SAMLFamilyConfig{Enabled: true, Providers: config.SAMLProviders{{Name: "test", Enabled: true, AutoGenerateCert: true}}}},
		},
	}
	router := NewRouter(db, server.NewAuth(db, "test-jwt-secret-router"), cfg, "")
	t.Cleanup(func() {
		if router.logger != nil {
			_ = router.logger.Close()
		}
	})
	got, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatalf("read secrets.yml after router startup: %v", err)
	}
	if string(got) != string(secrets) {
		t.Fatalf("router startup modified unreadable secrets.yml: %q", got)
	}
}

func TestAdminRestartAndSAMLServiceCertificateAPIRoutesAreRegistered(t *testing.T) {
	router := newTestRouter(t)
	handler := router.Handler()
	for _, path := range []string{
		"/api/v1/server/administration/restart",
		"/api/v1/server/administration/security/auth/saml/providers/test-idp/certificate",
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`)))
		if response.Code == http.StatusNotFound || response.Code == http.StatusMethodNotAllowed {
			t.Errorf("admin API route %s returned %d", path, response.Code)
		}
	}
}

func TestRouterSecurityTxtPreferredLanguages(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.I18N.DefaultLanguage = "fr"
	rt.cfg.Server.I18N.AvailableLanguages = []string{"en", "fr", "es"}

	for _, test := range []struct {
		host string
		want string
	}{
		{host: "cassocial.example", want: "Preferred-Languages: fr, en, es\n"},
		{host: "abc.onion", want: ""},
		{host: "abc.b32.i2p", want: ""},
	} {
		t.Run(test.host, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/.well-known/security.txt", nil)
			request.Host = test.host
			response := httptest.NewRecorder()
			rt.securityTxt(response, request)
			if got := strings.Contains(response.Body.String(), "Preferred-Languages:"); got != (test.want != "") {
				t.Fatalf("Preferred-Languages present = %t, want %t; body: %s", got, test.want != "", response.Body.String())
			}
			if test.want != "" && !strings.Contains(response.Body.String(), test.want) {
				t.Errorf("security.txt missing %q; body: %s", test.want, response.Body.String())
			}
		})
	}

	rt.cfg.Server.I18N.AvailableLanguages = []string{"fr"}
	request := httptest.NewRequest(http.MethodGet, "/.well-known/security.txt", nil)
	request.Host = "cassocial.example"
	response := httptest.NewRecorder()
	rt.securityTxt(response, request)
	if strings.Contains(response.Body.String(), "Preferred-Languages:") {
		t.Errorf("single-language security.txt includes Preferred-Languages: %s", response.Body.String())
	}
}

func TestRouterSecurityTxtHEADHasHeadersWithoutBody(t *testing.T) {
	rt := newTestRouter(t)
	handler := rt.Handler()
	request := httptest.NewRequest(http.MethodHead, "https://cassocial.example/.well-known/security.txt", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.Len() != 0 || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("security.txt HEAD response = %d, body length %d, content type %q", response.Code, response.Body.Len(), response.Header().Get("Content-Type"))
	}
}

func TestRouterSecurityURLsUseValidatedPublicOrigin(t *testing.T) {
	rt := newTestRouter(t)
	t.Setenv("DOMAIN", "cassocial.example")
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/security", nil)
	request.Host = "attacker.invalid"
	response := httptest.NewRecorder()
	rt.securityAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("security API status = %d, want 200", response.Code)
	}
	if !strings.Contains(response.Body.String(), "http://cassocial.example/server/security/policy") || strings.Contains(response.Body.String(), "attacker.invalid") {
		t.Fatalf("security API did not use the configured public origin: %s", response.Body.String())
	}

	t.Setenv("DOMAIN", "")
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/security", nil)
	request.Host = "attacker.invalid/evil"
	response = httptest.NewRecorder()
	rt.securityAPI(response, request)
	if strings.Contains(response.Body.String(), "attacker.invalid") || strings.Contains(response.Body.String(), "http:///") {
		t.Fatalf("security API reflected an invalid host: %s", response.Body.String())
	}
	if policy := rt.securityPolicyText(request); strings.Contains(policy, "attacker.invalid") {
		t.Fatalf("security policy reflected an invalid host: %s", policy)
	}
}

func TestRouterSecurityTxtOmitsURLsWhenPublicOriginIsUnresolved(t *testing.T) {
	rt := newTestRouter(t)
	t.Setenv("DOMAIN", "")
	request := httptest.NewRequest(http.MethodGet, "/.well-known/security.txt", nil)
	request.Host = "attacker.invalid/evil"
	response := httptest.NewRecorder()
	rt.securityTxt(response, request)
	body := response.Body.String()
	if strings.Contains(body, "attacker.invalid") || strings.Contains(body, "Canonical:") || strings.Contains(body, "Policy:") {
		t.Fatalf("security.txt emitted a URL for an invalid host: %s", body)
	}
}

func TestRouterProfileViewStoresOptionalGeoIPCountry(t *testing.T) {
	rt := newTestRouter(t)
	userID := createTestUser(t, rt.db, "router-geoip", "router-geoip@cassocial.invalid")
	profileID := createTestProfile(t, rt.profileHandlers, userID, "router-geoip")
	rt.publicHandlers.geoIPCountryCode = func(ip string) (string, error) {
		if ip != "8.8.8.8" {
			t.Fatalf("GeoIP lookup address = %q, want public client address", ip)
		}
		return "US", nil
	}
	request := httptest.NewRequest(http.MethodGet, "/router-geoip", nil)
	request.RemoteAddr = "8.8.8.8:4321"
	rt.trackProfileView(request, profileID)

	var country, ipHash string
	if err := rt.db.QueryRow(`SELECT country, ip_hash FROM analytics WHERE profile_id = ? AND event_type = 'view'`, profileID).Scan(&country, &ipHash); err != nil {
		t.Fatalf("read profile analytics: %v", err)
	}
	if country != "US" || ipHash == "8.8.8.8" {
		t.Fatalf("tracked country/address hash = %q/%q, want US and hashed address", country, ipHash)
	}
}

func TestRouter_Handler_NotNil(t *testing.T) {
	rt := newTestRouter(t)
	h := rt.Handler()
	if h == nil {
		t.Fatal("Router.Handler() returned nil")
	}
}

func TestCanonicalGraphQLRoutesAndRemovedAliases(t *testing.T) {
	rt := newTestRouter(t)
	h := rt.Handler()
	for _, route := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/server/docs/graphql"},
		{http.MethodGet, "/api/v1/server/graphql"},
		{http.MethodPost, "/api/v1/server/graphql"},
		{http.MethodGet, "/api/graphql"},
		{http.MethodPost, "/api/graphql"},
	} {
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			request := httptest.NewRequest(route.method, route.path, nil)
			response := httptest.NewRecorder()
			h.ServeHTTP(response, request)
			if response.Code == http.StatusNotFound || response.Code == http.StatusMethodNotAllowed {
				t.Fatalf("canonical GraphQL route returned %d", response.Code)
			}
		})
	}
	for _, path := range []string{"/graphql", "/openapi.json"} {
		t.Run("removed "+path, func(t *testing.T) {
			response := httptest.NewRecorder()
			h.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
			if response.Code != http.StatusNotFound {
				t.Fatalf("removed route %s returned %d, want 404", path, response.Code)
			}
		})
	}
}

func TestAPIDocumentationPagesUseSharedShellAndNoScriptLinks(t *testing.T) {
	rt := newTestRouter(t)
	handler := rt.Handler()
	tests := []struct {
		path         string
		endpoint     string
		toolID       string
		startupAsset string
	}{
		{path: "/server/docs/graphql", endpoint: "/api/v1/server/graphql", toolID: "graphiql", startupAsset: "/static/js/docs-graphql.js"},
		{path: "/server/docs/swagger", endpoint: "/api/v1/server/swagger", toolID: "swagger-docs", startupAsset: "/static/js/docs-swagger.js"},
	}
	for _, test := range tests {
		t.Run(test.path, func(t *testing.T) {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
			body := response.Body.String()
			for _, expected := range []string{
				"<header class=\"site-header\" role=\"banner\">", "<footer class=\"site-footer\" role=\"contentinfo\">", "class=\"skip-link\"",
				"id=\"main-content\"", "class=\"page-header\"", "class=\"page-title\"", "class=\"page-lead\"",
				"class=\"section-card\"", "aria-labelledby=", "<noscript>", test.endpoint, test.toolID, test.startupAsset,
			} {
				if !strings.Contains(body, expected) {
					t.Errorf("documentation page missing %q", expected)
				}
			}
			if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/html; charset=utf-8" {
				t.Fatalf("page response = %d %q", response.Code, response.Header().Get("Content-Type"))
			}
			if strings.Contains(body, "https://cdn.") || strings.Contains(body, "<script>") {
				t.Fatal("documentation page loads remote assets or contains inline startup code")
			}
		})
	}
}

func TestMaintenanceModeAllowsReadsBlocksWritesAndReportsHealth(t *testing.T) {
	rt := newTestRouter(t)
	rt.maintenanceActive.Store(true)
	nextCalls := 0
	wrapped := rt.maintenanceMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalls++
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, path := range []string{"/", "/server/administration"} {
		response := httptest.NewRecorder()
		wrapped.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusNoContent {
			t.Errorf("maintenance GET %s returned %d, want read-only access", path, response.Code)
		}
	}
	response := httptest.NewRecorder()
	wrapped.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/v1/server/users/profiles", nil))
	if response.Code != http.StatusServiceUnavailable || response.Header().Get("X-Maintenance-Mode") != "true" || response.Header().Get("Retry-After") != "30" {
		t.Fatalf("maintenance write response = %d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
	status, code, document := rt.healthDocument()
	if status != "maintenance" || code != http.StatusServiceUnavailable || document.Maintenance == nil {
		t.Fatalf("maintenance health = status %q code %d maintenance %#v", status, code, document.Maintenance)
	}
	if nextCalls != 2 {
		t.Fatalf("read handlers called %d times, want 2", nextCalls)
	}
}

func TestDatabaseAnomalyEntersReadOnlyMaintenanceAndReportsSafeHealth(t *testing.T) {
	rt := newTestRouter(t)
	rt.SetDatabaseAnomaly(store.DatabaseAnomaly{Database: "users", Signal: "driver_error", Code: "sqlite:11"})
	nextCalls := 0
	wrapped := rt.maintenanceMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalls++
		w.WriteHeader(http.StatusNoContent)
	}))
	read := httptest.NewRecorder()
	wrapped.ServeHTTP(read, httptest.NewRequest(http.MethodGet, "/", nil))
	if read.Code != http.StatusNoContent {
		t.Fatalf("database-anomaly GET returned %d, want read-only access", read.Code)
	}
	write := httptest.NewRecorder()
	wrapped.ServeHTTP(write, httptest.NewRequest(http.MethodPost, "/api/v1/users/settings", nil))
	if write.Code != http.StatusServiceUnavailable || write.Header().Get("X-Maintenance-Reason") != "database_anomaly" {
		t.Fatalf("database-anomaly write returned %d headers=%v body=%s", write.Code, write.Header(), write.Body.String())
	}
	status, code, document := rt.healthDocumentForLanguage("fr")
	if status != "maintenance" || code != http.StatusServiceUnavailable || document.Maintenance == nil {
		t.Fatalf("database-anomaly health = %q / %d / %#v", status, code, document.Maintenance)
	}
	if document.Maintenance.Reason != "database_anomaly" || document.Maintenance.Message != commonI18n.Translate("fr", "health.maintenance.database_anomaly") {
		t.Fatalf("database-anomaly public health leaked or missed translated values: %#v", document.Maintenance)
	}
	if strings.Contains(document.Maintenance.Message, "users") || strings.Contains(document.Maintenance.Message, "sqlite:11") {
		t.Fatalf("database-anomaly public message contains operational details: %q", document.Maintenance.Message)
	}
	if nextCalls != 1 {
		t.Fatalf("read handler called %d times, want 1", nextCalls)
	}
}

func TestHealthStatusPrecedenceMaintenanceAndShutdown(t *testing.T) {
	rt := newTestRouter(t)
	probe := server.NewHealthProbe(rt.db, rt.cfg.DataDir, nil)
	rt.SetHealthProbe(probe)
	if err := rt.db.Close(); err != nil {
		t.Fatalf("close database: %v", err)
	}
	probe.Refresh(t.Context())
	rt.maintenanceActive.Store(true)
	status, code, document := rt.healthDocument()
	if status != "maintenance" || code != http.StatusServiceUnavailable || document.Maintenance == nil {
		t.Fatalf("maintenance over unhealthy precedence = %q / %d / %#v", status, code, document.Maintenance)
	}
	probe.SetShuttingDown()
	status, code, document = rt.healthDocument()
	if status != "shutting_down" || code != http.StatusServiceUnavailable || document.Maintenance == nil {
		t.Fatalf("shutdown over maintenance precedence = %q / %d / %#v", status, code, document.Maintenance)
	}
}

func TestCriticalDatasetFailureMakesHealthUnhealthy(t *testing.T) {
	rt := newTestRouter(t)
	probe := server.NewHealthProbe(rt.db, rt.cfg.DataDir, nil)
	rt.SetHealthProbe(probe)
	if err := probe.ReplaceDatasetChecks([]server.DatasetHealthCheck{{Key: "required_rules", Critical: true, Probe: func() string { return "error" }}}); err != nil {
		t.Fatalf("register critical dataset check: %v", err)
	}
	probe.Refresh(t.Context())
	status, code, _ := rt.healthDocument()
	if status != "unhealthy" || code != http.StatusServiceUnavailable {
		t.Fatalf("critical dataset health = %q / %d, want unhealthy / 503", status, code)
	}
}

func TestUnversionedAPIAliasesMatchVersionedResponses(t *testing.T) {
	handler := newTestRouter(t).Handler()
	tests := []struct {
		name      string
		method    string
		versioned string
		alias     string
		body      string
	}{
		{name: "GraphQL GET usage", method: http.MethodGet, versioned: "/api/v1/server/graphql", alias: "/api/graphql"},
		{name: "GraphQL POST", method: http.MethodPost, versioned: "/api/v1/server/graphql", alias: "/api/graphql", body: `{"query":"{ unknownField }"}`},
		{name: "Swagger spec", method: http.MethodGet, versioned: "/api/v1/server/swagger", alias: "/api/swagger"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			versioned := httptest.NewRecorder()
			alias := httptest.NewRecorder()
			handler.ServeHTTP(versioned, httptest.NewRequest(test.method, test.versioned, strings.NewReader(test.body)))
			handler.ServeHTTP(alias, httptest.NewRequest(test.method, test.alias, strings.NewReader(test.body)))
			if versioned.Code != alias.Code || !reflect.DeepEqual(versioned.Header(), alias.Header()) || versioned.Body.String() != alias.Body.String() {
				t.Fatalf("alias response differs: versioned=(%d,%v,%q), alias=(%d,%v,%q)", versioned.Code, versioned.Header(), versioned.Body.String(), alias.Code, alias.Header(), alias.Body.String())
			}
		})
	}
}

func TestEveryAnonymousGraphQLReadHasASelectableResultType(t *testing.T) {
	rt := newTestRouter(t)
	_ = rt.Handler()
	apiBase := "/api/" + routeSegment(rt.cfg.Server.APIVersion, "v1")
	spec := swaggerdoc.NewHandlerWithServerURL(apiBase)
	spec.AddRouterRoutes(rt.routes, apiBase, routeSegment(rt.cfg.Server.AdminPath, "administration"))
	for _, operation := range graphqlReadOperations(spec.Spec()) {
		if !operation.Binary && operation.OutputType == nil && operation.OutputSchema == nil && !operation.PlainText {
			t.Errorf("anonymous GraphQL operation %s (%s) uses an unselectable JSON scalar result", operation.ID, operation.Path)
		}
	}
}

func TestGraphQLReadOperationsExcludeNonDataRoutes(t *testing.T) {
	spec := &swaggerdoc.OpenAPISpec{Paths: map[string]swaggerdoc.PathItem{
		"/": {Get: &swaggerdoc.Operation{
			OperationID: "apiRoot",
			Responses:   map[string]swaggerdoc.Response{"302": {Description: "Redirect"}},
		}},
		"/public": {Get: &swaggerdoc.Operation{
			OperationID: "getPublic",
			Responses: map[string]swaggerdoc.Response{
				"200": {Description: "Public data"},
				"302": {Description: "Optional redirect"},
			},
		}},
		"/server/swagger": {Get: &swaggerdoc.Operation{
			OperationID: "getOpenAPISpec",
			Responses:   map[string]swaggerdoc.Response{"200": {Description: "OpenAPI document"}},
		}},
		"/api/v1/server/swagger": {Get: &swaggerdoc.Operation{
			OperationID: "getVersionedOpenAPISpec",
			Responses:   map[string]swaggerdoc.Response{"200": {Description: "OpenAPI document"}},
		}},
		"/server/contact": {Get: &swaggerdoc.Operation{
			OperationID: "getContactForm",
			Responses:   map[string]swaggerdoc.Response{"200": {Description: "One-use form token and CAPTCHA"}},
		}},
		"/server/auth/invite/user/{code}": {Get: &swaggerdoc.Operation{
			OperationID: "getUserInviteAcceptance",
			Responses:   map[string]swaggerdoc.Response{"200": {Description: "Invite validity and username"}},
		}},
		"/api/v1/server/auth/invite/server/{code}": {Get: &swaggerdoc.Operation{
			OperationID: "getServerInviteAcceptance",
			Responses:   map[string]swaggerdoc.Response{"200": {Description: "Invite validity"}},
		}},
		"/api/v1/server/contact": {Get: &swaggerdoc.Operation{
			OperationID: "getVersionedContactForm",
			Responses:   map[string]swaggerdoc.Response{"200": {Description: "One-use form token and CAPTCHA"}},
		}},
		"/server/preferences": {Get: &swaggerdoc.Operation{
			OperationID: "getPreferences",
			Responses:   map[string]swaggerdoc.Response{"200": {Description: "Visitor preferences"}},
		}},
		"/server/preferences/sync": {Get: &swaggerdoc.Operation{
			OperationID: "getPreferenceSync",
			Responses:   map[string]swaggerdoc.Response{"200": {Description: "Visitor preference sync"}},
		}},
		"/server/preferences/sync/import": {Get: &swaggerdoc.Operation{
			OperationID: "getPreferenceImport",
			Responses:   map[string]swaggerdoc.Response{"200": {Description: "Import preference cookie"}},
		}},
	}}
	operations := graphqlReadOperations(spec)
	if len(operations) != 1 || operations[0].ID != "getPublic" {
		t.Fatalf("GraphQL reads = %#v, want only the successful public read", operations)
	}
}

func TestGraphQLReadOperationsExposeOneCanonicalHealthField(t *testing.T) {
	health := func(id string) *swaggerdoc.Operation {
		return &swaggerdoc.Operation{
			OperationID: id,
			Responses:   map[string]swaggerdoc.Response{"200": {Description: "Health status"}},
		}
	}
	spec := &swaggerdoc.OpenAPISpec{Paths: map[string]swaggerdoc.PathItem{
		"/healthz":               {Get: health("getRootHealth")},
		"/server/healthz":        {Get: health("getServerHealth")},
		"/api/v1/server/healthz": {Get: health("getVersionedHealth")},
	}}
	operations := graphqlReadOperations(spec)
	if len(operations) != 1 || operations[0].ID != "healthCheck" || operations[0].Path != "/api/v1/server/healthz" {
		t.Fatalf("GraphQL health reads = %#v, want one canonical versioned health field", operations)
	}
}

func TestStaticHandlerServesCSSWithExactTypeAndBuildCachePolicy(t *testing.T) {
	SetAppVersion("test-version")
	server.BuildCommitID = "test-commit"
	t.Cleanup(func() {
		SetAppVersion("dev")
		server.BuildCommitID = "unknown"
	})

	request := httptest.NewRequest(http.MethodGet, "/static/css/common.css", nil)
	response := httptest.NewRecorder()
	staticHandler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
	if got := response.Header().Get("Content-Type"); got != "text/css; charset=utf-8" {
		t.Fatalf("Content-Type = %q, want text/css; charset=utf-8", got)
	}
	if got := response.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := response.Header().Get("Cache-Control"); got != "no-cache" {
		t.Fatalf("Cache-Control = %q, want no-cache without build stamp", got)
	}
	if got := response.Header().Get("ETag"); got != `"test-version-test-commit:css/common.css"` {
		t.Fatalf("ETag = %q, want asset build stamp", got)
	}

	stampedRequest := httptest.NewRequest(http.MethodGet, "/static/css/common.css?v=test-version-test-commit", nil)
	stampedResponse := httptest.NewRecorder()
	staticHandler().ServeHTTP(stampedResponse, stampedRequest)
	if got := stampedResponse.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Fatalf("stamped Cache-Control = %q, want immutable build cache", got)
	}

	missing := httptest.NewRequest(http.MethodGet, "/static/css/missing.css", nil)
	missing.Header.Set("If-None-Match", `"test-version-test-commit:css/missing.css"`)
	missingResponse := httptest.NewRecorder()
	staticHandler().ServeHTTP(missingResponse, missing)
	if missingResponse.Code != http.StatusNotFound {
		t.Fatalf("missing asset status = %d, want 404", missingResponse.Code)
	}
}

func TestStaticRouteServesEmbeddedStylesheet(t *testing.T) {
	response := httptest.NewRecorder()
	newTestRouter(t).Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/static/css/common.css", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", response.Code, response.Body.String())
	}
	if got := response.Header().Get("Content-Type"); got != "text/css; charset=utf-8" {
		t.Fatalf("Content-Type = %q, want text/css; charset=utf-8", got)
	}
}

func TestRuntimeStylesheetTracksWebUIConfiguration(t *testing.T) {
	settings := config.WebUINotificationsConfig{Position: "bottom-left", Duration: 0, WarningDuration: 7}
	content, stamp := runtimeStylesheet(settings, "")
	for _, expected := range []string{
		"@layer tokens",
		"--toast-duration: 0s",
		"--toast-duration-warning: 7s",
		"--toast-inset-block-start: auto",
		"--toast-inset-block-end: 1rem",
		"--toast-inset-inline-start: 1rem",
		"--toast-inset-inline-end: auto",
	} {
		if !strings.Contains(string(content), expected) {
			t.Errorf("runtime stylesheet is missing %q", expected)
		}
	}
	if _, changedStamp := runtimeStylesheet(config.WebUINotificationsConfig{Position: "bottom-left", Duration: 1, WarningDuration: 7}, ""); changedStamp == stamp {
		t.Fatal("runtime stylesheet stamp did not change when its configuration changed")
	}

	rt := newTestRouter(t)
	rt.cfg.Server.Notifications.WebUI = settings
	request := httptest.NewRequest(http.MethodGet, runtimeStylesheetURL(settings, ""), nil)
	response := httptest.NewRecorder()
	rt.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/css; charset=utf-8" {
		t.Fatalf("runtime stylesheet response = %d %q", response.Code, response.Header().Get("Content-Type"))
	}
	if response.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatalf("runtime stylesheet cache policy = %q", response.Header().Get("Cache-Control"))
	}
}

func TestRuntimeStylesheetDerivesAccessibleThemeAccents(t *testing.T) {
	content, _ := runtimeStylesheet(config.WebUINotificationsConfig{}, "#bd93f9")
	for _, expected := range []string{
		"--color-primary:",
		"--color-primary-bg: rgba(",
		"html.theme-light",
		"html.theme-auto",
		"@media (prefers-color-scheme: light)",
	} {
		if !strings.Contains(string(content), expected) {
			t.Errorf("runtime stylesheet is missing accent rule %q", expected)
		}
	}
	dark, light := adjustAccent(189, 147, 249, 0.0238, true), adjustAccent(189, 147, 249, 1, false)
	if contrastRatio([3]int{dark.r, dark.g, dark.b}, 0.0238) < 4.5 {
		t.Errorf("dark accent %s does not meet 4.5:1 contrast", dark.hex)
	}
	if contrastRatio([3]int{light.r, light.g, light.b}, 1) < 4.5 {
		t.Errorf("light accent %s does not meet 4.5:1 contrast", light.hex)
	}
	invalid, _ := runtimeStylesheet(config.WebUINotificationsConfig{}, "purple")
	if strings.Contains(string(invalid), "--color-primary:") {
		t.Fatal("invalid accent should leave the built-in color in effect")
	}
	_, changedAccentStamp := runtimeStylesheet(config.WebUINotificationsConfig{}, "#0969da")
	_, originalAccentStamp := runtimeStylesheet(config.WebUINotificationsConfig{}, "#bd93f9")
	if changedAccentStamp == originalAccentStamp {
		t.Fatal("runtime stylesheet stamp did not change when the accent changed")
	}
}

func TestRouter_SetupRoutes_NotNil(t *testing.T) {
	rt := newTestRouter(t)
	h := rt.SetupRoutes()
	if h == nil {
		t.Fatal("Router.SetupRoutes() returned nil")
	}
}

func TestAdminRootUsesCanonicalNoSlashPath(t *testing.T) {
	rt := newTestRouter(t)
	handler := rt.Handler()
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/administration", nil))
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/setup" {
		t.Fatalf("admin root response = %d %q, want setup redirect", response.Code, response.Header().Get("Location"))
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/administration/", nil))
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration" {
		t.Fatalf("trailing slash response = %d %q, want canonical root redirect", response.Code, response.Header().Get("Location"))
	}
}

func TestAdminRateLimitPageRequiresAdminSession(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.AdminPath = "manage"
	response := httptest.NewRecorder()
	rt.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/manage/security/ratelimit", nil))
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("unauthenticated rate limit page response = %d %q, want redirect to shared login", response.Code, response.Header().Get("Location"))
	}
}

func TestAdminTokensPageRequiresAdminSession(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.AdminPath = "manage"
	response := httptest.NewRecorder()
	rt.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/manage/security/tokens", nil))
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("unauthenticated token page response = %d %q, want redirect to shared login", response.Code, response.Header().Get("Location"))
	}
}

func TestAdminLogoutIsScopedToAuthenticatedAdminUsername(t *testing.T) {
	rt := newTestRouter(t)
	admin := &store.ServerAdmin{ID: "logout-admin-id", Username: "logoutadmin", Email: "logout@cassocial.invalid", PasswordHash: "hash", IsPrimary: true}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	sessions, err := server.NewPersistentSessionManager(0, rt.db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sessions.Close() })
	rt.middleware.SetSessionManager(sessions)
	rt.authHandlers.sessions = sessions
	rt.authHandlers.adminBase = "/server/administration"
	session, err := sessions.CreateAdminSession(admin.ID, admin.Username, "admin", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	rt.SetupRoutes()

	request := httptest.NewRequest(http.MethodPost, "/server/administration/otheradmin/logout", nil)
	request.RemoteAddr = "127.0.0.1:1234"
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: session.CookieToken, Path: "/"})
	response := httptest.NewRecorder()
	rt.mux.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("logout for another admin username returned %d, want %d", response.Code, http.StatusNotFound)
	}
	if _, err := sessions.GetTypedSession(session.CookieToken, "admin"); err != nil {
		t.Fatalf("mismatched username revoked the authenticated admin session: %v", err)
	}

	request = httptest.NewRequest(http.MethodPost, "/server/administration/logoutadmin/logout", nil)
	request.RemoteAddr = "127.0.0.1:1234"
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: session.CookieToken, Path: "/"})
	response = httptest.NewRecorder()
	rt.mux.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("matching admin logout returned %d, want %d: %s", response.Code, http.StatusSeeOther, response.Body.String())
	}
	if _, err := sessions.GetTypedSession(session.CookieToken, "admin"); err == nil {
		t.Fatal("matching admin logout did not revoke the admin session")
	}
}

func TestSetupRoutesDoNotMountLegacyAliases(t *testing.T) {
	rt := newTestRouter(t)
	handler := rt.SetupRoutes()

	for _, path := range []string{
		"/api/v1/server/administration/setup/status",
		"/api/v1/server/administration/setup/welcome",
		"/api/v1/server/administration/setup/basic",
		"/api/v1/server/administration/setup/domain",
		"/api/v1/server/administration/setup/email",
		"/api/v1/server/administration/setup/features",
		"/api/v1/server/administration/setup/database",
	} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusNotFound {
			t.Errorf("legacy setup route %s returned %d, want 404", path, response.Code)
		}
	}
}

func TestPublicUserProfileRoutes(t *testing.T) {
	rt := newTestRouter(t)
	createTestUser(t, rt.db, "routedpublicuser", "routed@cassocial.invalid")
	handler := rt.Handler()
	for _, path := range []string{
		"/api/v1/users/routedpublicuser", "/api/v1/users/routedpublicuser.txt",
		"/users/routedpublicuser", "/users/routedpublicuser.txt",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if response.Code != http.StatusOK {
			t.Errorf("GET %s returned %d: %s", path, response.Code, response.Body.String())
		}
		if strings.HasSuffix(path, ".txt") && !strings.HasPrefix(response.Header().Get("Content-Type"), "text/plain") {
			t.Errorf("GET %s returned Content-Type %q, want text/plain", path, response.Header().Get("Content-Type"))
		}
	}
}

// healthCheck must return 200 with status "ok".
func TestRouter_HealthCheck(t *testing.T) {
	rt := newTestRouter(t)
	probe := server.NewHealthProbe(rt.db, rt.cfg.DataDir, nil)
	rt.SetHealthProbe(probe)
	req := httptest.NewRequest(http.MethodGet, "/api/healthz", nil)
	rr := httptest.NewRecorder()
	rt.healthzJSON(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("healthCheck returned %d, want %d", rr.Code, http.StatusOK)
	}

	var body map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatalf("failed to decode healthCheck response: %v", err)
	}

	if body["status"] != "degraded" {
		t.Errorf("healthzJSON status = %v, want \"degraded\" while required vulnerability data is unavailable", body["status"])
	}
}

// readinessCheck must return 200 with status "ready".
func TestRouter_ReadinessCheck(t *testing.T) {
	rt := newTestRouter(t)
	req := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	rr := httptest.NewRecorder()
	rt.readinessCheck(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("readinessCheck returned %d, want %d", rr.Code, http.StatusOK)
	}

	var body map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatalf("failed to decode readinessCheck response: %v", err)
	}

	if body["status"] != "ready" {
		t.Errorf("readinessCheck status = %v, want \"ready\"", body["status"])
	}
}

// livenessCheck must return 200 with status "alive".
func TestRouter_LivenessCheck(t *testing.T) {
	rt := newTestRouter(t)
	req := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	rr := httptest.NewRecorder()
	rt.livenessCheck(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("livenessCheck returned %d, want %d", rr.Code, http.StatusOK)
	}

	var body map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatalf("failed to decode livenessCheck response: %v", err)
	}

	if body["status"] != "alive" {
		t.Errorf("livenessCheck status = %v, want \"alive\"", body["status"])
	}
}

// Health endpoints through the full mux must honour the method pattern.
func TestRouter_HealthEndpoints_ViaHandler(t *testing.T) {
	rt := newTestRouter(t)
	h := rt.Handler()

	endpoints := []struct {
		path       string
		wantStatus string
	}{
		{"/api/healthz", "healthy"},
		{"/api/v1/server/healthz", "healthy"},
	}

	for _, ep := range endpoints {
		req := httptest.NewRequest(http.MethodGet, ep.path, nil)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Errorf("GET %s returned %d, want %d", ep.path, rr.Code, http.StatusOK)
			continue
		}

		var body map[string]interface{}
		if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
			t.Fatalf("failed to decode response for %s: %v", ep.path, err)
		}

		if body["status"] != ep.wantStatus {
			t.Errorf("GET %s status = %v, want %q", ep.path, body["status"], ep.wantStatus)
		}
	}
}

func TestRouter_OptionalRootHealthAlias(t *testing.T) {
	disabled := newTestRouter(t)
	response := httptest.NewRecorder()
	disabled.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("disabled /healthz alias status=%d, want 404", response.Code)
	}

	enabled := newTestRouter(t)
	enabled.cfg.Server.Healthz.Root.Enabled = true
	response = httptest.NewRecorder()
	enabled.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if response.Code != http.StatusOK || !strings.HasPrefix(response.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("enabled /healthz alias status=%d content-type=%q", response.Code, response.Header().Get("Content-Type"))
	}
}

func TestRouter_HealthContractAndFormats(t *testing.T) {
	rt := newTestRouter(t)
	rt.geoip = server.NewGeoIP(t.TempDir())
	request := httptest.NewRequest(http.MethodGet, "/api/healthz", nil)
	response := httptest.NewRecorder()
	rt.healthzJSON(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("degraded health status=%d, want HTTP 200", response.Code)
	}
	body := response.Body.String()
	keys := []string{`"project"`, `"status"`, `"version"`, `"go_version"`, `"build"`, `"uptime"`, `"mode"`, `"timestamp"`, `"cluster"`, `"features"`, `"checks"`, `"stats"`}
	previous := -1
	for _, key := range keys {
		position := strings.Index(body, key)
		if position <= previous {
			t.Fatalf("health JSON key %s is missing or out of order: %s", key, body)
		}
		previous = position
	}
	var parsed healthDocument
	if err := json.Unmarshal(response.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("decode health JSON: %v", err)
	}
	if parsed.Status != "healthy" || parsed.Features.Tor.Status != "disabled" || parsed.Features.I2P.Provider != "none" {
		t.Fatalf("unexpected health contract: status=%s tor=%+v i2p=%+v", parsed.Status, parsed.Features.Tor, parsed.Features.I2P)
	}
	if parsed.Features.MultiUser != rt.cfg.Server.Users.Enabled || parsed.Features.Organizations {
		t.Fatalf("health feature flags do not reflect enabled project features: %+v", parsed.Features)
	}
	var cacheFeature struct {
		Features struct {
			Cache *struct {
				Fallback *bool `json:"fallback"`
			} `json:"cache"`
		} `json:"features"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &cacheFeature); err != nil {
		t.Fatalf("decode cache health feature: %v", err)
	}
	if cacheFeature.Features.Cache == nil || cacheFeature.Features.Cache.Fallback == nil || *cacheFeature.Features.Cache.Fallback {
		t.Fatalf("cache fallback health feature = %+v, want an explicit false value without an external cache", cacheFeature.Features.Cache)
	}
	if _, err := time.Parse(time.RFC3339, parsed.Timestamp); err != nil {
		t.Errorf("timestamp %q is not RFC3339: %v", parsed.Timestamp, err)
	}
	if _, err := time.Parse(time.RFC3339, parsed.Build.Date); err != nil {
		t.Errorf("build date %q is not RFC3339: %v", parsed.Build.Date, err)
	}
	if parsed.Stats.RequestsTotal < 0 || parsed.Stats.Requests24h < 0 || parsed.Stats.ActiveConnections < 1 {
		t.Errorf("invalid public health stats: %+v", parsed.Stats)
	}

	response = httptest.NewRecorder()
	rt.healthzHTML(response, httptest.NewRequest(http.MethodGet, "/server/healthz", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("frontend health status=%d", response.Code)
	}
	for _, section := range []string{"Version", "Runtime", "Cluster", "Features", "Component Status", "Server Statistics"} {
		if !strings.Contains(response.Body.String(), section) {
			t.Errorf("frontend HTML is missing %q section", section)
		}
	}
	textResponse := httptest.NewRecorder()
	textRequest := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	textRequest.Header.Set("Accept", "text/plain")
	rt.healthzHTML(textResponse, textRequest)
	if !strings.Contains(textResponse.Body.String(), "Status:") || strings.Contains(textResponse.Body.String(), "project.name:") {
		t.Errorf("frontend text format is not human-readable: %q", textResponse.Body.String())
	}
	apiText := httptest.NewRecorder()
	apiRequest := httptest.NewRequest(http.MethodGet, "/api/healthz", nil)
	apiRequest.Header.Set("Accept", "text/plain")
	rt.healthzJSON(apiText, apiRequest)
	if !strings.Contains(apiText.Body.String(), "project.name:") || !strings.Contains(apiText.Body.String(), "checks.database:") || !strings.Contains(apiText.Body.String(), "features.multi_user: false") || !strings.Contains(apiText.Body.String(), "features.organizations: false") {
		t.Errorf("API text format is missing dotted fields: %q", apiText.Body.String())
	}
	rt.cfg.Server.Users.Enabled = true
	_, _, enabledFeatures := rt.healthDocument()
	if !enabledFeatures.Features.MultiUser || enabledFeatures.Features.Organizations {
		t.Fatalf("health feature flags do not reflect enabled user accounts: %+v", enabledFeatures.Features)
	}
	enabledText := httptest.NewRecorder()
	enabledTextRequest := httptest.NewRequest(http.MethodGet, "/api/healthz", nil)
	enabledTextRequest.Header.Set("Accept", "text/plain")
	rt.healthzJSON(enabledText, enabledTextRequest)
	if !strings.Contains(enabledText.Body.String(), "features.multi_user: true") {
		t.Errorf("enabled Multi-User flag is missing from API text: %q", enabledText.Body.String())
	}
}

type failingCacheHealthProvider struct{}

func (failingCacheHealthProvider) Health(context.Context) error {
	return errors.New("cache unavailable")
}
func (failingCacheHealthProvider) Fallback() bool { return true }

func TestHealthDocumentReportsOptionalCacheFallback(t *testing.T) {
	rt := newTestRouter(t)
	probe := server.NewHealthProbe(rt.db, rt.cfg.DataDir, nil)
	probe.SetCacheHealthProvider(failingCacheHealthProvider{})
	probe.Refresh(context.Background())
	rt.SetHealthProbe(probe)
	status, code, document := rt.healthDocument()
	if status != "degraded" || code != http.StatusOK {
		t.Fatalf("health status = %q/%d, want degraded/200", status, code)
	}
	if document.Checks.Cache != "error" || !document.Features.Cache.Fallback {
		t.Fatalf("cache health = %q, fallback = %t; want error and true", document.Checks.Cache, document.Features.Cache.Fallback)
	}
}

func TestHealthTimestampUsesLocaleAndConfiguredZone(t *testing.T) {
	zone, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	base := BaseTemplateData{Lang: "en", DateTimeZone: zone.String(), UserDateFormat: "auto", UserTimeFormat: "auto"}
	got := formatHealthTimestamp("2024-12-31T14:30:05-05:00", base)
	if got != "December 31, 2024 at 14:30:05 EST" {
		t.Fatalf("health timestamp = %q, want configured New York display", got)
	}
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	base = BaseTemplateData{Lang: "de", DateTimeZone: berlin.String(), UserDateFormat: "auto", UserTimeFormat: "auto", T: func(key string) string { return commonI18n.Translate("de", key) }}
	got = formatHealthTimestamp("2024-12-31T14:30:05-05:00", base)
	if got != "31.12.2024 20:30:05 CET" {
		t.Fatalf("localized health timestamp = %q, want German Berlin display", got)
	}
}

func TestHealthContentNegotiationUsesExactAcceptTypes(t *testing.T) {
	rt := newTestRouter(t)

	frontend := httptest.NewRecorder()
	frontendRequest := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	frontendRequest.Header.Set("User-Agent", "Mozilla/5.0")
	frontendRequest.Header.Set("Accept", "application/jsonp, application/json;q=0, text/html;q=1")
	rt.healthzHTML(frontend, frontendRequest)
	if frontend.Code != http.StatusOK || !strings.HasPrefix(frontend.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("frontend response for unsupported/zero-quality JSON = %d %q, want HTML", frontend.Code, frontend.Header().Get("Content-Type"))
	}

	api := httptest.NewRecorder()
	apiRequest := httptest.NewRequest(http.MethodGet, "/api/healthz", nil)
	apiRequest.Header.Set("Accept", "application/jsonp")
	apiRequest.Header.Set("User-Agent", "")
	rt.healthzJSON(api, apiRequest)
	if api.Code != http.StatusOK || !strings.HasPrefix(api.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("API response for application/jsonp = %d %q, want JSON default", api.Code, api.Header().Get("Content-Type"))
	}
}

func TestHealthDurationUsesLocalePluralForms(t *testing.T) {
	rt := newTestRouter(t)
	translate := func(key string) string { return rt.i18n.Translate(key, "de") }
	if got := formatHealthDuration(26*time.Hour, "de", translate); got != "1 Tag 2 Stunden" {
		t.Fatalf("German health duration = %q, want translated day and hour forms", got)
	}
	translate = func(key string) string { return rt.i18n.Translate(key, "ar") }
	if got := formatHealthDuration(48*time.Hour, "ar", translate); !strings.Contains(got, "يومان") {
		t.Fatalf("Arabic health duration = %q, want the dual day form", got)
	}
}

func TestHealthHTMLUsesSharedLocalizedPageTemplate(t *testing.T) {
	t.Setenv("TZ", "Europe/Berlin")
	rt := newTestRouter(t)
	request := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	request.Header.Set("Accept-Language", "de")
	response := httptest.NewRecorder()
	rt.healthzHTML(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK {
		t.Fatalf("health HTML status=%d, want 200", response.Code)
	}
	for _, required := range []string{
		`<html lang="de" dir="ltr"`,
		`<main id="main-content" class="site-main">`,
		`class="container"`,
		`class="page-header"`,
		`class="page-title"`,
		`class="status-banner status-ok"`,
		`class="feature-enabled"`,
		`class="feature-disabled"`,
		`datetime="`,
		` CET`,
		`Komponentenstatus`,
		`Serverstatistiken`,
	} {
		if !strings.Contains(body, required) {
			t.Errorf("health HTML is missing %q", required)
		}
	}
	if strings.Contains(body, "<style") {
		t.Fatal("health HTML must use shared stylesheets without inline style blocks")
	}
	if strings.Contains(response.Body.String(), "submit_id") {
		t.Error("health page contains an undocumented replay field")
	}
}

func TestHealthTextFlattensTheHealthJSONDocument(t *testing.T) {
	rt := newTestRouter(t)
	for _, path := range []string{"/api/healthz.txt", "/api/v1/server/healthz.txt"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		rt.Handler().ServeHTTP(response, request)
		if response.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
			t.Fatalf("%s content type = %q", path, response.Header().Get("Content-Type"))
		}
		actual := make(map[string]string)
		for _, line := range strings.Split(strings.TrimSpace(response.Body.String()), "\n") {
			key, value, ok := strings.Cut(line, ": ")
			if !ok {
				t.Fatalf("%s line is not key/value: %q", path, line)
			}
			actual[key] = value
		}

		jsonResponse := httptest.NewRecorder()
		rt.healthzJSON(jsonResponse, httptest.NewRequest(http.MethodGet, "/api/healthz", nil))
		var document map[string]any
		decoder := json.NewDecoder(strings.NewReader(jsonResponse.Body.String()))
		decoder.UseNumber()
		if err := decoder.Decode(&document); err != nil {
			t.Fatal(err)
		}
		expected := make(map[string]string)
		flattenHealthText("", document, expected)
		if len(actual) != len(expected) {
			t.Fatalf("%s fields = %d, JSON fields = %d; text=%q", path, len(actual), len(expected), response.Body.String())
		}
		for key, value := range expected {
			if key == "timestamp" || key == "uptime" {
				continue
			}
			if actual[key] != value {
				t.Errorf("%s %q = %q, JSON value = %q", path, key, actual[key], value)
			}
		}
	}
}

// ServeHTTP must delegate correctly (smoke test via a health route).
func TestRouter_ServeHTTP(t *testing.T) {
	rt := newTestRouter(t)
	req := httptest.NewRequest(http.MethodGet, "/api/healthz", nil)
	rr := httptest.NewRecorder()
	rt.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("ServeHTTP /api/healthz returned %d, want %d", rr.Code, http.StatusOK)
	}
}

// Response must include Content-Type application/json for health endpoints.
func TestRouter_HealthCheck_ContentType(t *testing.T) {
	rt := newTestRouter(t)
	req := httptest.NewRequest(http.MethodGet, "/api/healthz", nil)
	rr := httptest.NewRecorder()
	rt.healthzJSON(rr, req)

	ct := rr.Header().Get("Content-Type")
	if ct == "" {
		t.Error("healthCheck did not set Content-Type header")
	}
}

func TestRouter_UsesConfiguredAPIVersionAndAdminPath(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.APIVersion = "v2"
	rt.cfg.Server.AdminPath = "manage"
	rt.Handler()

	want := map[string]bool{
		"GET /api/v2/server/manage/users":               false,
		"GET /api/v2/users":                             false,
		"GET /api/v2/users/settings":                    false,
		"PATCH /api/v2/users/settings":                  false,
		"GET /api/v2/users/settings/privacy":            false,
		"PATCH /api/v2/users/settings/privacy":          false,
		"GET /api/v2/users/settings/appearance":         false,
		"PATCH /api/v2/users/settings/appearance":       false,
		"GET /api/v2/users/notifications/preferences":   false,
		"PATCH /api/v2/users/notifications/preferences": false,
		"GET /api/v2/users/consents":                    false,
		"PATCH /api/v2/users/consents":                  false,
		"POST /api/v2/users/consents/import":            false,
		"GET /api/v2/users/tokens":                      false,
		"POST /api/v2/users/tokens":                     false,
		"GET /api/v2/users/tokens/{token_id}":           false,
		"DELETE /api/v2/users/tokens/{token_id}":        false,
		"GET /server/manage":                            false,
		"GET /users/settings/privacy":                   false,
		"POST /users/settings/privacy":                  false,
		"GET /users/consents":                           false,
		"POST /users/consents":                          false,
		"GET /users/tokens":                             false,
		"POST /users/tokens/{token_id}/delete":          false,
		"GET /server/healthz":                           false,
	}
	for _, route := range rt.routes {
		if _, exists := want[route]; exists {
			want[route] = true
		}
	}
	for route, found := range want {
		if !found {
			t.Errorf("registered routes do not include expected route %q", route)
		}
	}
}

func TestRouter_UserSettingsAndTokenRoutesRequireAuthentication(t *testing.T) {
	rt := newTestRouter(t)
	handler := rt.Handler()
	for _, route := range []struct {
		method string
		path   string
		want   int
	}{
		{http.MethodGet, "/users/settings", http.StatusSeeOther},
		{http.MethodGet, "/users/settings/privacy", http.StatusSeeOther},
		{http.MethodGet, "/users/consents", http.StatusSeeOther},
		{http.MethodGet, "/users/tokens", http.StatusSeeOther},
		{http.MethodGet, "/api/v1/users/settings", http.StatusUnauthorized},
		{http.MethodGet, "/api/v1/users/settings/privacy", http.StatusUnauthorized},
		{http.MethodGet, "/api/v1/users/settings/appearance", http.StatusUnauthorized},
		{http.MethodGet, "/api/v1/users/notifications/preferences", http.StatusUnauthorized},
		{http.MethodGet, "/api/v1/users/consents", http.StatusUnauthorized},
		{http.MethodGet, "/api/v1/users/tokens", http.StatusUnauthorized},
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(route.method, route.path, nil))
		if response.Code != route.want {
			t.Errorf("%s %s returned %d, want %d", route.method, route.path, response.Code, route.want)
		}
	}
}

func TestRouter_LoginFormUsesCanonicalBrowserRoute(t *testing.T) {
	rt := newTestRouter(t)
	response := httptest.NewRecorder()
	rt.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/auth/login", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("GET /server/auth/login returned %d", response.Code)
	}
	if !strings.Contains(response.Body.String(), `method="POST" action="/server/auth/login"`) {
		t.Error("login form does not post to the canonical browser authentication route")
	}
	if strings.Contains(response.Body.String(), "submit_id") {
		t.Error("login page contains an undocumented replay field")
	}
}

func TestRouterPasswordResetUsesOneShotPathToken(t *testing.T) {
	rt := newTestRouter(t)
	token := "invalid-reset-token"
	response := httptest.NewRecorder()
	rt.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/auth/password/reset/"+token, nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("GET reset link returned %d, want 404", response.Code)
	}
	if response.Header().Get("Referrer-Policy") != "no-referrer" || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("reset link security headers = %v", response.Header())
	}
	if strings.Contains(response.Body.String(), token) {
		t.Fatal("invalid reset token was reflected in the response")
	}

	api := httptest.NewRecorder()
	rt.Handler().ServeHTTP(api, httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/password/reset", strings.NewReader(`{"token":"invalid-reset-token","password":"ValidPassword1!"}`)))
	if api.Code != http.StatusBadRequest {
		t.Fatalf("POST API reset returned %d, want 400 for the invalid body token", api.Code)
	}
}

func TestRouter_SetupFormUsesInitialTokenEntryRoute(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.AdminPath = "manage"
	response := httptest.NewRecorder()
	rt.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/manage/setup", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("GET /server/manage/setup returned %d", response.Code)
	}
	if !strings.Contains(response.Body.String(), `method="POST" action="/server/manage/setup"`) || !strings.Contains(response.Body.String(), `name="setup_token"`) {
		t.Error("setup form does not post the entered token to the initial setup route")
	}
	body := response.Body.String()
	formStart := strings.Index(body, `method="POST" action="/server/manage/setup"`)
	if formStart < 0 {
		t.Fatal("initial setup-token form is missing")
	}
	formEnd := strings.Index(body[formStart:], `</form>`)
	if formEnd < 0 {
		t.Fatal("initial setup-token form is not closed")
	}
	if strings.Contains(body[formStart:formStart+formEnd], `name="csrf_token"`) {
		t.Errorf("initial setup-token form unexpectedly requires a prior CSRF token: %s", body[formStart:formStart+formEnd])
	}
	assertPageConformance(t, rt, conformanceDocument(t, body), "/server/manage/setup", "", false)
}

func TestRouter_InvalidSetupTokenRendersHTMLValidationPage(t *testing.T) {
	rt := newTestRouter(t)
	request := httptest.NewRequest(http.MethodPost, "/server/administration/setup", strings.NewReader("setup_token=invalid-token"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	rt.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || !strings.Contains(response.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("invalid setup token response = %d %q", response.Code, response.Header().Get("Content-Type"))
	}
	if !strings.Contains(response.Body.String(), "Invalid setup token") || !strings.Contains(response.Body.String(), `name="setup_token"`) {
		t.Fatalf("invalid setup token response did not render the setup form and error: %s", response.Body.String())
	}
}

func TestRouter_BrowserRestoreVerificationRecordsAuditAndRemovesMarker(t *testing.T) {
	rt := newTestRouter(t)
	if err := rt.db.SetSetting("initialized", "true"); err != nil {
		t.Fatal(err)
	}
	tokenStore, _, err := server.EnsureSetupToken(rt.cfg.ConfigDir)
	if err != nil {
		t.Fatal(err)
	}
	token, err := tokenStore.BeginRecovery("restore")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/setup", strings.NewReader("setup_token="+token))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	rt.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("restore verification response = %d %q %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if _, _, _, pending := tokenStore.RecoveryState(); pending {
		t.Fatal("restore marker remains after browser verification")
	}
	audit, err := os.ReadFile(filepath.Join(rt.cfg.LogDir, "audit.log"))
	if err != nil || !strings.Contains(string(audit), "admin.restore_verified on primary_admin") {
		t.Fatalf("restore audit event is missing: err=%v audit=%s", err, audit)
	}
}

func TestRouter_SetupWizardFormActionsMatchRegisteredRoutes(t *testing.T) {
	t.Setenv("TZ", "Pacific/Honolulu")
	rt := newTestRouter(t)
	_, setupToken, err := server.EnsureSetupToken(rt.cfg.ConfigDir)
	if err != nil {
		t.Fatal(err)
	}
	handler := rt.Handler()
	registered := make(map[string]bool, len(rt.routes))
	for _, route := range rt.routes {
		registered[route] = true
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/setup?step=3", strings.NewReader("setup_token="+setupToken))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("setup token POST returned %d: %s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `name="setup_token"`) {
		t.Error("verified setup page does not carry the token in the next form")
	}
	if !registered["POST /server/administration/setup/account"] {
		t.Error("setup account form route is not registered")
	}
	if !strings.Contains(response.Body.String(), `id="timezone" value="Pacific/Honolulu" readonly`) {
		t.Error("setup page must display the process timezone read-only")
	}
	if strings.Contains(response.Body.String(), `name="timezone"`) {
		t.Error("setup page must not submit a timezone setting")
	}
	for _, step := range []string{"1", "2", "3", "4", "5", "6"} {
		stepRequest := httptest.NewRequest(http.MethodPost, "/server/administration/setup?step="+step, strings.NewReader("setup_token="+setupToken))
		stepRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		stepResponse := httptest.NewRecorder()
		handler.ServeHTTP(stepResponse, stepRequest)
		if stepResponse.Code != http.StatusOK {
			t.Fatalf("setup step %s returned %d: %s", step, stepResponse.Code, stepResponse.Body.String())
		}
		assertPageConformance(t, rt, conformanceDocument(t, stepResponse.Body.String()), "/server/administration/setup", "", false)
	}
}

func TestVersionedAPIRootMatchesAutodiscoverAndGraphQL(t *testing.T) {
	t.Setenv("DOMAIN", "cassocial.example.com")
	rt := newTestRouter(t)
	handler := rt.Handler()
	getJSON := func(path string) map[string]interface{} {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, body = %s", path, response.Code, response.Body.String())
		}
		var result map[string]interface{}
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatalf("decode GET %s: %v", path, err)
		}
		return result
	}
	root := getJSON("/api/v1")
	autodiscover := getJSON("/api/autodiscover")
	if !reflect.DeepEqual(root, autodiscover) {
		t.Fatalf("API root response differs from autodiscover: root=%#v autodiscover=%#v", root, autodiscover)
	}
	if urls, ok := root["data"].(map[string]interface{})["urls"].([]interface{}); !ok || len(urls) == 0 {
		t.Fatalf("API root data.urls = %#v, want public origin array", root["data"])
	}
	internalRoot := httptest.NewRecorder()
	rt.mux.ServeHTTP(internalRoot, httptest.NewRequest(http.MethodGet, "/api/v1", nil))
	if internalRoot.Code != http.StatusOK {
		t.Fatalf("internal API root response = %d %s", internalRoot.Code, internalRoot.Body.String())
	}

	redirect := httptest.NewRecorder()
	handler.ServeHTTP(redirect, httptest.NewRequest(http.MethodGet, "/api/v1/", nil))
	if redirect.Code != http.StatusMovedPermanently || redirect.Header().Get("Location") != "/api/v1" {
		t.Fatalf("trailing API root response = %d %q", redirect.Code, redirect.Header().Get("Location"))
	}

	query := `{"query":"{ apiRoot { name version } autodiscover { name } }"}`
	graphqlResponse := httptest.NewRecorder()
	graphqlRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(query))
	graphqlRequest.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(graphqlResponse, graphqlRequest)
	if graphqlResponse.Code != http.StatusOK || !strings.Contains(graphqlResponse.Body.String(), `"apiRoot":{"name":"cassocial"`) {
		t.Fatalf("GraphQL API root response = %d %s", graphqlResponse.Code, graphqlResponse.Body.String())
	}
}

func TestPWAInstallInstructionsAppearOnlyOnHelpPage(t *testing.T) {
	rt := newTestRouter(t)
	handler := rt.Handler()
	help := httptest.NewRecorder()
	handler.ServeHTTP(help, httptest.NewRequest(http.MethodGet, "/server/help", nil))
	body := help.Body.String()
	for _, expected := range []string{"id=\"install\"", "data-install-action hidden", "Chrome or Edge", "Safari on iPhone or iPad", "Safari on macOS", "Firefox on Android", "Firefox desktop"} {
		if !strings.Contains(body, expected) {
			t.Errorf("Help install section missing %q", expected)
		}
	}
	for _, path := range []string{"/", "/server/about", "/server/privacy"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if strings.Contains(response.Body.String(), `id="install"`) || strings.Contains(response.Body.String(), "data-install-action") {
			t.Errorf("install control unexpectedly appeared on %s", path)
		}
	}
}

func TestRouter_ServiceWorkerAndManifestAreRevalidated(t *testing.T) {
	rt := newTestRouter(t)
	handler := rt.Handler()
	for _, path := range []string{"/sw.js", "/manifest.json"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-cache" || response.Header().Get("ETag") == "" {
			t.Fatalf("GET %s response = %d, cache-control=%q etag=%q", path, response.Code, response.Header().Get("Cache-Control"), response.Header().Get("ETag"))
		}
		if path == "/sw.js" && (!strings.Contains(response.Body.String(), "cassocial-cache-") || !strings.Contains(response.Body.String(), "OFFLINE_VARIANT") || !strings.Contains(response.Body.String(), "self.navigator.onLine === false") || !strings.Contains(response.Body.String(), `http-equiv="refresh" content="10"`)) {
			t.Fatal("/sw.js did not serve the build-stamped offline worker")
		}
		conditional := httptest.NewRequest(http.MethodGet, path, nil)
		conditional.Header.Set("If-None-Match", response.Header().Get("ETag"))
		conditionalResponse := httptest.NewRecorder()
		handler.ServeHTTP(conditionalResponse, conditional)
		wantStatus := http.StatusNotModified
		if path == "/sw.js" {
			wantStatus = http.StatusOK
			if conditionalResponse.Body.String() != response.Body.String() {
				t.Errorf("conditional GET /sw.js body differs from current worker")
			}
		}
		if conditionalResponse.Code != wantStatus {
			t.Errorf("conditional GET %s status = %d, want %d", path, conditionalResponse.Code, wantStatus)
		}
	}
	legacyAlias := httptest.NewRecorder()
	handler.ServeHTTP(legacyAlias, httptest.NewRequest(http.MethodGet, "/service-worker.js", nil))
	if legacyAlias.Code != http.StatusNotFound {
		t.Fatalf("legacy service-worker alias status = %d, want 404", legacyAlias.Code)
	}
}
