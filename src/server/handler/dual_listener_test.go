package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/cassocial/src/server"
)

func TestDualListenerRedirectUsesAllowedHostAndPreservesRequest(t *testing.T) {
	t.Setenv("DOMAIN", "canonical.example.com,alias.example.com")
	router := newTestRouter(t)
	router.cfg.Server.FQDN = "untrusted-configured-fqdn.example.com"
	handler := router.HTTPRedirectHandler(8443)
	request := httptest.NewRequest(http.MethodPost, "http://alias.example.com/path?mode=save", nil)
	request.RemoteAddr = "203.0.113.10:12345"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusPermanentRedirect {
		t.Fatalf("dual-port response status = %d, want %d", response.Code, http.StatusPermanentRedirect)
	}
	if got := response.Header().Get("Location"); got != "https://alias.example.com:8443/path?mode=save" {
		t.Fatalf("redirect Location = %q", got)
	}

	request = httptest.NewRequest(http.MethodGet, "http://attacker.example/path", nil)
	request.RemoteAddr = "203.0.113.10:12345"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if got := response.Header().Get("Location"); got != "https://canonical.example.com:8443/path" {
		t.Fatalf("forged-host redirect Location = %q", got)
	}
}

func TestDualListenerServesHTTPExceptionsWithoutRedirect(t *testing.T) {
	t.Setenv("DOMAIN", "canonical.example.com")
	router := newTestRouter(t)
	router.cfg.Server.FQDN = "canonical.example.com"
	handler := router.HTTPRedirectHandler(8443)
	for _, test := range []struct {
		name       string
		target     string
		remoteAddr string
		context    bool
	}{
		{name: "ACME challenge", target: "http://canonical.example.com/.well-known/acme-challenge/token", remoteAddr: "203.0.113.10:12345"},
		{name: "loopback health", target: "http://canonical.example.com/server/healthz", remoteAddr: "127.0.0.1:12345"},
		{name: "Tor host", target: "http://service.onion/path", remoteAddr: "203.0.113.10:12345"},
		{name: "I2P request", target: "http://canonical.example.com/path", remoteAddr: "203.0.113.10:12345", context: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.target, nil)
			request.RemoteAddr = test.remoteAddr
			if test.context {
				request = request.WithContext(server.WithI2PRequest(request.Context()))
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code == http.StatusPermanentRedirect {
				t.Fatalf("exception request redirected to %q", response.Header().Get("Location"))
			}
		})
	}
}
