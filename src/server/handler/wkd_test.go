package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/server/service"
)

func TestOpenPGPWKDServesOnlySecurityContactAtMatchingHost(t *testing.T) {
	t.Setenv("DOMAIN", "cassocial.com")
	rt := newTestRouter(t)
	rt.cfg.Cassocial.SiteName = "Cassocial"
	rt.cfg.Server.Contact.Security.Email = "Security+Alerts@cassocial.com"
	secret, err := rt.db.GetOrCreatePublicSecret("installation_secret")
	if err != nil {
		t.Fatal(err)
	}
	defer zeroPGPBytes(secret)
	if _, err := service.GeneratePGPKeypair(rt.cfg.ConfigDir, rt.cfg.Cassocial.SiteName, rt.cfg.Server.Contact.Security.Email, secret, rt.db, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	router := rt.SetupRoutes()
	hash := openPGPWKDHash("security+alerts")
	request := httptest.NewRequest(http.MethodGet, "https://cassocial.com/.well-known/openpgpkey/hu/"+hash+"?l=ignored@example.invalid", nil)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/octet-stream" || !strings.Contains(response.Body.String(), "BEGIN PGP PUBLIC KEY BLOCK") {
		t.Fatalf("WKD key response = %d, %q, %q", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
	for _, test := range []struct {
		name string
		host string
		path string
	}{
		{name: "other address", host: "cassocial.example", path: "/.well-known/openpgpkey/hu/" + openPGPWKDHash("security")},
		{name: "other host", host: "other.com", path: "/.well-known/openpgpkey/hu/" + hash},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "https://"+test.host+test.path, nil)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusNotFound || response.Body.Len() == 0 {
				t.Fatalf("WKD rejection = %d, %q", response.Code, response.Body.String())
			}
		})
	}
	policy := httptest.NewRecorder()
	router.ServeHTTP(policy, httptest.NewRequest(http.MethodGet, "https://cassocial.com/.well-known/openpgpkey/policy", nil))
	if policy.Code != http.StatusOK || policy.Body.Len() != 0 {
		t.Fatalf("WKD policy response = %d with %d bytes", policy.Code, policy.Body.Len())
	}
}

func TestOpenPGPWKDHashLowercasesOnlyASCII(t *testing.T) {
	if openPGPWKDHash("ALIce+Tag") != openPGPWKDHash("alice+tag") {
		t.Fatal("ASCII local-part letters were not lowercased")
	}
	if openPGPWKDHash("Ä") == openPGPWKDHash("ä") {
		t.Fatal("non-ASCII local-part bytes were changed")
	}
	if len(openPGPWKDHash("alice")) != 32 {
		t.Fatalf("WKD hash length = %d, want 32", len(openPGPWKDHash("alice")))
	}
}

func TestRouterRegistersOpenPGPWKDMethods(t *testing.T) {
	rt := newTestRouter(t)
	rt.SetupRoutes()
	registered := make(map[string]bool)
	for _, pattern := range rt.routeRegistry.Patterns() {
		registered[pattern] = true
	}
	for _, pattern := range []string{
		"GET /.well-known/openpgpkey/hu/{hash}",
		"HEAD /.well-known/openpgpkey/hu/{hash}",
		"GET /.well-known/openpgpkey/policy",
		"HEAD /.well-known/openpgpkey/policy",
	} {
		if !registered[pattern] {
			t.Errorf("missing Web Key Directory route %q", pattern)
		}
	}
}
