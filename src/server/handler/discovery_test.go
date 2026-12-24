package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
)

func TestAutodiscoverPublishesVerifiedCLIBinaryAndPublicOrigins(t *testing.T) {
	t.Setenv("DOMAIN", "cassocial.example")
	rt := newTestRouter(t)
	rt.cfg.Server.APIVersion = "v7"
	rt.cfg.Server.Update.CLIMinVersion = "1.2.0"
	filename := "cassocial-cli-linux-amd64"
	binary := []byte("verified-cli-binary")
	writeCLIRelease(t, rt.cfg.DataDir, filename, "1.2.3", binary)

	request := httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil)
	request.Host = "cassocial.example"
	response := httptest.NewRecorder()
	rt.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("autodiscover status=%d body=%s", response.Code, response.Body.String())
	}
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			API struct {
				CurrentVersion string `json:"current_version"`
			} `json:"api"`
			URLs          []string                    `json:"urls"`
			CLIVersions   map[string]cliBinaryVersion `json:"cli_versions"`
			CLIMinVersion string                      `json:"cli_min_version"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode autodiscover response: %v", err)
	}
	if !envelope.OK || envelope.Data.API.CurrentVersion != "v7" || envelope.Data.CLIMinVersion != "1.2.0" {
		t.Fatalf("autodiscover data missing configured metadata: %#v", envelope)
	}
	if !reflect.DeepEqual(envelope.Data.URLs, []string{"http://cassocial.example"}) {
		t.Fatalf("autodiscover URLs = %#v", envelope.Data.URLs)
	}
	wantHash := sha256.Sum256(binary)
	metadata, ok := envelope.Data.CLIVersions["linux-amd64"]
	if !ok || metadata.Version != "1.2.3" || metadata.SHA256 != hex.EncodeToString(wantHash[:]) {
		t.Fatalf("published CLI metadata = %#v", metadata)
	}

	download := httptest.NewRecorder()
	rt.Handler().ServeHTTP(download, httptest.NewRequest(http.MethodGet, "/cli/binaries/"+filename, nil))
	if download.Code != http.StatusOK || download.Body.String() != string(binary) {
		t.Fatalf("binary download status=%d body=%q", download.Code, download.Body.String())
	}
}

func TestAutodiscoverOmitsChecksumMismatchedBinary(t *testing.T) {
	rt := newTestRouter(t)
	filename := "cassocial-cli-linux-amd64"
	writeCLIRelease(t, rt.cfg.DataDir, filename, "1.2.3", []byte("original"))
	if err := os.WriteFile(filepath.Join(rt.cfg.DataDir, "cli", filename), []byte("modified"), 0600); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	rt.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil))
	var envelope struct {
		Data struct {
			CLIVersions map[string]cliBinaryVersion `json:"cli_versions"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if len(envelope.Data.CLIVersions) != 0 {
		t.Fatalf("checksum-mismatched binaries were published: %#v", envelope.Data.CLIVersions)
	}
	response = httptest.NewRecorder()
	rt.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/cli/binaries/"+filename, nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("checksum-mismatched binary status=%d, want 404", response.Code)
	}
}

func TestCLIBinaryDownloadCanRequireAuthentication(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.CLI.BinaryDownload.RequireAuth = true
	filename := "cassocial-cli-linux-amd64"
	writeCLIRelease(t, rt.cfg.DataDir, filename, "1.2.3", []byte("binary"))
	response := httptest.NewRecorder()
	rt.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/cli/binaries/"+filename, nil))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated binary download status=%d, want 401", response.Code)
	}
}

func TestPublicRequestOriginsRequiresAnInferredWildcardForSingleDomain(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://sub.cassocial.example/", nil)
	request.Host = "sub.cassocial.example"
	t.Setenv("DOMAIN", "cassocial.example,other.example")
	if got := publicRequestOrigins(request); !reflect.DeepEqual(got, []string{"http://cassocial.example", "http://other.example"}) {
		t.Fatalf("multi-domain origins = %#v", got)
	}
	t.Setenv("DOMAIN", "cassocial.example")
	if got := publicRequestOrigins(request); !reflect.DeepEqual(got, []string{"http://cassocial.example"}) {
		t.Fatalf("untrusted subdomain origins = %#v", got)
	}
	if got := publicRequestOriginsWithLearnedAndWildcard(request, nil, "*.cassocial.example"); !reflect.DeepEqual(got, []string{"http://sub.cassocial.example", "http://cassocial.example"}) {
		t.Fatalf("inferred wildcard origins = %#v", got)
	}
}

func TestPublicRequestOriginsDoesNotTrustUnconfiguredHost(t *testing.T) {
	t.Setenv("DOMAIN", "")
	request := httptest.NewRequest(http.MethodGet, "http://host-header-attacker.example/", nil)
	request.Host = "host-header-attacker.example"
	for _, origin := range publicRequestOrigins(request) {
		if strings.Contains(origin, "host-header-attacker.example") {
			t.Fatalf("unconfigured request Host was used as a public origin: %#v", publicRequestOrigins(request))
		}
	}
}

func TestPublicRequestOriginsIgnoresForwardedHostFromUntrustedPeer(t *testing.T) {
	t.Setenv("DOMAIN", "cassocial.example")
	server.ConfigureTrustedProxies(config.TrustedProxiesConfig{}, "0.0.0.0")
	t.Cleanup(func() { server.ConfigureTrustedProxies(config.TrustedProxiesConfig{}, "0.0.0.0") })
	request := httptest.NewRequest(http.MethodGet, "http://attacker.invalid/", nil)
	request.Host = "attacker.invalid"
	request.RemoteAddr = "203.0.113.8:1234"
	request.Header.Set("X-Forwarded-Host", "cassocial.example")
	if got := publicRequestOrigins(request); !reflect.DeepEqual(got, []string{"http://cassocial.example"}) {
		t.Fatalf("untrusted forwarded host origins = %#v", got)
	}
}

func TestPublicRequestOriginsRejectsExitOverlayDomain(t *testing.T) {
	t.Setenv("DOMAIN", "service.exit")
	request := httptest.NewRequest(http.MethodGet, "http://service.exit/", nil)
	request.Host = "service.exit"
	if got := publicRequestOrigins(request); len(got) != 0 {
		t.Fatalf("public origins include an app-managed exit host: %#v", got)
	}
}

func TestLearnedOriginsRequireTrustedProxyAndArePublished(t *testing.T) {
	rt := newTestRouter(t)
	server.ConfigureTrustedProxies(config.TrustedProxiesConfig{Additional: []string{"203.0.113.8/32"}}, "198.51.100.10")
	t.Cleanup(func() { server.ConfigureTrustedProxies(config.TrustedProxiesConfig{}, "198.51.100.10") })
	request := httptest.NewRequest(http.MethodGet, "https://origin.example/api/autodiscover", nil)
	request.Host = "origin.example"
	request.RemoteAddr = "203.0.113.8:443"
	request.Header.Set("X-Forwarded-Host", "Proxy.Example:443, ignored.example")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Forwarded-Port", "8443, 8080")
	response := httptest.NewRecorder()
	rt.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("autodiscover status=%d body=%s", response.Code, response.Body.String())
	}
	var envelope struct {
		Data struct {
			URLs []string `json:"urls"`
		} `json:"data"`
	}
	if err := json.NewDecoder(response.Body).Decode(&envelope); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(envelope.Data.URLs, []string{"https://proxy.example:8443"}) {
		t.Fatalf("discovered URLs = %#v, want learned public origin", envelope.Data.URLs)
	}

	request = httptest.NewRequest(http.MethodGet, "https://origin.example/api/autodiscover", nil)
	request.Host = "origin.example"
	request.RemoteAddr = "192.0.2.9:443"
	request.Header.Set("X-Forwarded-Host", "poison.example")
	response = httptest.NewRecorder()
	rt.Handler().ServeHTTP(response, request)
	if hosts, err := rt.db.ListLearnedOrigins(time.Now()); err != nil || !reflect.DeepEqual(hosts, []string{"proxy.example:8443"}) {
		t.Fatalf("learned origins after untrusted request = %v, err=%v", hosts, err)
	}

	request = httptest.NewRequest(http.MethodGet, "https://origin.example/api/autodiscover", nil)
	request.RemoteAddr = "203.0.113.8:443"
	request.Header.Set("X-Forwarded-Host", "127.0.0.1:8080")
	response = httptest.NewRecorder()
	rt.Handler().ServeHTTP(response, request)
	if hosts, err := rt.db.ListLearnedOrigins(time.Now()); err != nil || !reflect.DeepEqual(hosts, []string{"proxy.example:8443"}) {
		t.Fatalf("learned origins after IP literal = %v, err=%v", hosts, err)
	}
}

func TestInferredWildcardWaitsForConfiguredSampleCount(t *testing.T) {
	router := newTestRouter(t)
	router.SetRuntimeURLConfig(router.cfg.Server.PublicOrigin, config.URLDetectionConfig{Learning: true, MinSamples: 3, SampleWindow: "5m", LogChanges: true, LiveReload: true})
	t.Setenv("DOMAIN", "example.com")
	now := time.Now()
	if err := router.db.RecordLearnedOriginSample("www.example.com", now.Add(-time.Minute), 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	if got := router.inferredWildcardDomain(now); got != "" {
		t.Fatalf("wildcard before sample threshold = %q, want empty", got)
	}
	for index := 0; index < 2; index++ {
		if err := router.db.RecordLearnedOriginSample("www.example.com", now, 5*time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	if got := router.inferredWildcardDomain(now); got != "*.example.com" {
		t.Fatalf("inferred wildcard = %q, want *.example.com", got)
	}
	if !domainAllowed("api.example.com", []string{"example.com"}, "*.example.com") {
		t.Fatal("domain allowlist rejected a learned wildcard hostname")
	}
	if domainAllowed("attacker.example.net", []string{"example.com"}, "*.example.com") {
		t.Fatal("domain allowlist accepted a hostname outside the inferred wildcard")
	}
}

func TestBuildURLUsesInferredWildcardRequestHost(t *testing.T) {
	router := newTestRouter(t)
	router.SetRuntimeURLConfig(router.cfg.Server.PublicOrigin, config.URLDetectionConfig{Learning: true, MinSamples: 3, SampleWindow: "5m", LiveReload: true})
	t.Setenv("DOMAIN", "example.com")
	now := time.Now()
	for index := 0; index < 3; index++ {
		if err := router.db.RecordLearnedOriginSample("www.example.com", now.Add(time.Duration(index)*time.Second), 5*time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	request := httptest.NewRequest(http.MethodGet, "http://www.example.com/server/help", nil)
	request.Host = "www.example.com"
	if got := router.buildURL(request, "/server/help"); got != "http://www.example.com/server/help" {
		t.Fatalf("buildURL() = %q, want the validated inferred-wildcard request host", got)
	}
}

func TestURLDetectionLiveReloadControlsLearnedHostRefresh(t *testing.T) {
	router := newTestRouter(t)
	router.SetRuntimeURLConfig(router.cfg.Server.PublicOrigin, config.URLDetectionConfig{Learning: true, MinSamples: 3, SampleWindow: "5m", LiveReload: false})
	now := time.Now().Truncate(time.Second)
	if err := router.db.RecordLearnedOrigin("www.example.com", "https", now); err != nil {
		t.Fatal(err)
	}
	if err := router.db.RecordLearnedOriginSample("www.example.com", now, 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	hosts, samples := router.learnedURLData(now)
	if !reflect.DeepEqual(hosts, []string{"www.example.com"}) || !reflect.DeepEqual(samples, []string{"www.example.com"}) {
		t.Fatalf("initial learned URL data = %v, %v", hosts, samples)
	}
	if err := router.db.RecordLearnedOrigin("api.example.com", "https", now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := router.db.RecordLearnedOriginSample("api.example.com", now.Add(time.Second), 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	hosts, samples = router.learnedURLData(now.Add(time.Second))
	if !reflect.DeepEqual(hosts, []string{"www.example.com"}) || !reflect.DeepEqual(samples, []string{"www.example.com"}) {
		t.Fatalf("disabled live reload exposed new learned URL data = %v, %v", hosts, samples)
	}
	router.SetRuntimeURLConfig(router.cfg.Server.PublicOrigin, config.URLDetectionConfig{Learning: true, MinSamples: 3, SampleWindow: "5m", LiveReload: true})
	hosts, samples = router.learnedURLData(now.Add(time.Second))
	if !reflect.DeepEqual(hosts, []string{"api.example.com", "www.example.com"}) || !reflect.DeepEqual(samples, []string{"api.example.com", "www.example.com"}) {
		t.Fatalf("enabled live reload did not expose new learned URL data = %v, %v", hosts, samples)
	}
	router.SetRuntimeURLConfig(router.cfg.Server.PublicOrigin, config.URLDetectionConfig{Learning: true, MinSamples: 3, SampleWindow: "5m", LiveReload: false})
	_, samples = router.learnedURLData(now.Add(10 * time.Minute))
	if len(samples) != 0 {
		t.Fatalf("expired cached samples remained active: %v", samples)
	}
}

func TestApplyForwardedPort(t *testing.T) {
	tests := []struct {
		name string
		host string
		port string
		want string
	}{
		{name: "port overrides host port", host: "proxy.example:443", port: "8443, 8080", want: "proxy.example:8443"},
		{name: "IPv6 host", host: "2001:db8::1", port: "8443", want: "[2001:db8::1]:8443"},
		{name: "invalid port ignored", host: "proxy.example:443", port: "65536", want: "proxy.example:443"},
		{name: "missing port", host: "proxy.example", want: "proxy.example"},
		{name: "empty host", port: "8443", want: ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := applyForwardedPort(test.host, test.port); got != test.want {
				t.Fatalf("applyForwardedPort(%q, %q) = %q, want %q", test.host, test.port, got, test.want)
			}
		})
	}
}

func TestCORSAndCSPUseResolvedOrigins(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Web.CSP.Enabled = true
	t.Setenv("DOMAIN", "domain.example,other.example")
	rt.cfg.Web.CORS = "*"
	now := time.Now()
	if err := rt.db.RecordLearnedOrigin("proxy.example", "https", now); err != nil {
		t.Fatal(err)
	}
	origins, credentials, disabled := rt.resolvedCORSOrigins(now)
	if !reflect.DeepEqual(origins, []string{"*"}) || credentials || disabled {
		t.Fatalf("resolved CORS origins = %v, credentials=%t, disabled=%t", origins, credentials, disabled)
	}
	policy := rt.contentSecurityPolicy(httptest.NewRequest(http.MethodGet, "https://cassocial.example", nil))
	for _, origin := range []string{"https://domain.example", "https://other.example", "https://proxy.example"} {
		if !strings.Contains(policy, origin) {
			t.Fatalf("CSP policy %q does not include auto-detected origin %q", policy, origin)
		}
	}
	for _, directive := range []string{"media-src 'self' blob:", "worker-src 'self' blob:", "manifest-src 'self'", "frame-src 'self'", "frame-ancestors 'self'", "base-uri 'self'", "form-action 'self'", "object-src 'none'", "upgrade-insecure-requests"} {
		if !strings.Contains(policy, directive) {
			t.Fatalf("CSP policy %q is missing directive %q", policy, directive)
		}
	}
	plainPolicy := rt.contentSecurityPolicy(httptest.NewRequest(http.MethodGet, "http://cassocial.example", nil))
	if strings.Contains(plainPolicy, "upgrade-insecure-requests") {
		t.Fatalf("plain HTTP CSP policy unexpectedly upgrades requests: %q", plainPolicy)
	}
	overlayRequest := httptest.NewRequest(http.MethodGet, "https://cassocial.i2p", nil)
	overlayRequest = overlayRequest.WithContext(server.WithI2PRequest(overlayRequest.Context()))
	if overlayPolicy := rt.contentSecurityPolicy(overlayRequest); strings.Contains(overlayPolicy, "upgrade-insecure-requests") {
		t.Fatalf("overlay CSP policy unexpectedly upgrades requests: %q", overlayPolicy)
	}

	rt.cfg.Web.CORS = "fqdn"
	origins, credentials, disabled = rt.resolvedCORSOrigins(now)
	want := []string{"https://domain.example", "https://other.example", "https://proxy.example"}
	if !reflect.DeepEqual(origins, want) || !credentials || disabled {
		t.Fatalf("listed CORS origins = %v, credentials=%t, disabled=%t", origins, credentials, disabled)
	}
	t.Setenv("DOMAIN", "")
	t.Setenv("HOSTNAME", "resolved.example.org")
	fqdnRouter := newTestRouter(t)
	fqdnRouter.cfg.Web.CORS = "fqdn"
	origins, credentials, disabled = fqdnRouter.resolvedCORSOrigins(now)
	if !reflect.DeepEqual(origins, []string{"https://resolved.example.org"}) || !credentials || disabled {
		t.Fatalf("fqdn CORS origins = %v, credentials=%t, disabled=%t", origins, credentials, disabled)
	}
	fqdnRouter.cfg.Web.CORS = "invalid-origin"
	origins, credentials, disabled = fqdnRouter.resolvedCORSOrigins(now)
	if len(origins) != 0 || !credentials || disabled {
		t.Fatalf("invalid CORS list = %v, credentials=%t, disabled=%t", origins, credentials, disabled)
	}
	t.Setenv("DOMAIN", "domain.example,other.example")
	policy = rt.contentSecurityPolicy(httptest.NewRequest(http.MethodGet, "https://cassocial.example", nil))
	for _, origin := range want {
		if !strings.Contains(policy, origin) {
			t.Fatalf("CSP %q does not include %q", policy, origin)
		}
	}

	rt.cfg.Web.CORS = "https://app.example"
	rt.SetupRoutes()
	request := httptest.NewRequest(http.MethodOptions, "/api/healthz", nil)
	request.Header.Set("Origin", "https://app.example")
	response := httptest.NewRecorder()
	rt.corsMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })).ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || response.Header().Get("Access-Control-Allow-Origin") != "https://app.example" || response.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("explicit CORS preflight = %d headers=%v", response.Code, response.Header())
	}
	if response.Header().Get("Access-Control-Allow-Headers") != "Content-Type, Accept, X-Requested-With, Authorization, X-CSRF-Token, X-XSRF-Token, MCP-Protocol-Version, Mcp-Method, Mcp-Name" || response.Header().Get("Access-Control-Max-Age") != "86400" {
		t.Fatalf("CORS preflight headers = %v", response.Header())
	}

	rt.cfg.Web.CORS = "*"
	t.Setenv("DOMAIN", "")
	wildcardRouter := newTestRouter(t)
	wildcardRouter.cfg.Web.CORS = "*"
	wildcardRouter.SetupRoutes()
	request = httptest.NewRequest(http.MethodOptions, "/api/healthz", nil)
	request.Header.Set("Origin", "https://any.example")
	response = httptest.NewRecorder()
	wildcardRouter.corsMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })).ServeHTTP(response, request)
	if response.Header().Get("Access-Control-Allow-Origin") != "*" || response.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("wildcard CORS headers = %v", response.Header())
	}
	request = httptest.NewRequest(http.MethodOptions, "/not/a/registered/route", nil)
	request.Header.Set("Origin", "https://any.example")
	response = httptest.NewRecorder()
	wildcardRouter.corsMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })).ServeHTTP(response, request)
	if response.Code != http.StatusNotFound || response.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("unknown-route CORS preflight = %d headers=%v", response.Code, response.Header())
	}
	request = httptest.NewRequest(http.MethodPost, "https://origin.example/server/administration/settings", strings.NewReader("setting=value"))
	request.Header.Set("Origin", "https://attacker.example")
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: "session-id"})
	response = httptest.NewRecorder()
	rt.Handler().ServeHTTP(response, request)
	policy = response.Header().Get("Content-Security-Policy")
	if response.Code != http.StatusForbidden || response.Header().Get("X-Frame-Options") != "DENY" || !strings.Contains(policy, "https://proxy.example") {
		t.Fatalf("CSRF rejection status=%d headers=%v", response.Code, response.Header())
	}
}

func writeCLIRelease(t *testing.T, dataDir, filename, version string, binary []byte) {
	t.Helper()
	directory := filepath.Join(dataDir, "cli")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, filename), binary, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "version.txt"), []byte(version+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(binary)
	manifest := fmt.Sprintf("%s  %s\n", hex.EncodeToString(digest[:]), filename)
	if err := os.WriteFile(filepath.Join(directory, "sha256.txt"), []byte(manifest), 0600); err != nil {
		t.Fatal(err)
	}
}
