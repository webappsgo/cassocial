package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
)

func TestUserActivationURLUsesConfiguredOriginAndBasePath(t *testing.T) {
	server.ConfigureTrustedProxies(config.TrustedProxiesConfig{}, "0.0.0.0")
	t.Cleanup(func() { server.ConfigureTrustedProxies(config.TrustedProxiesConfig{}, "0.0.0.0") })
	router := &Router{cfg: &config.Config{Server: config.ServerConfig{PublicOrigin: "https://public.example.com", BaseURL: "/social"}}}
	request := httptest.NewRequest("POST", "http://attacker.example/server/admin/users", nil)
	got, ok := router.userActivationURL(request, "one-time-token")
	if !ok || got != "https://public.example.com/social/server/auth/activate/one-time-token" {
		t.Fatalf("userActivationURL() = %q, %t", got, ok)
	}
}

func TestUserActivationURLUsesFirstValidDomainAndIgnoresUntrustedScheme(t *testing.T) {
	t.Setenv("DOMAIN", "invalid..example,primary.example.com,secondary.example.com")
	server.ConfigureTrustedProxies(config.TrustedProxiesConfig{}, "0.0.0.0")
	t.Cleanup(func() { server.ConfigureTrustedProxies(config.TrustedProxiesConfig{}, "0.0.0.0") })
	router := &Router{cfg: &config.Config{Server: config.ServerConfig{BaseURL: "/"}}}
	request := httptest.NewRequest("POST", "http://attacker.example/server/admin/users", nil)
	request.RemoteAddr = "203.0.113.40:12345"
	request.Header.Set("X-Forwarded-Proto", "http")
	got, ok := router.userActivationURL(request, "token")
	if !ok || got != "http://primary.example.com/server/auth/activate/token" {
		t.Fatalf("userActivationURL() = %q, %t", got, ok)
	}
}

func TestUserActivationURLUsesTrustedProxyScheme(t *testing.T) {
	t.Setenv("DOMAIN", "primary.example.com")
	server.ConfigureTrustedProxies(config.TrustedProxiesConfig{Additional: []string{"192.0.2.0/24"}}, "0.0.0.0")
	t.Cleanup(func() { server.ConfigureTrustedProxies(config.TrustedProxiesConfig{}, "0.0.0.0") })
	router := &Router{cfg: &config.Config{Server: config.ServerConfig{BaseURL: "/"}}}
	request := httptest.NewRequest("POST", "http://attacker.example/server/admin/users", nil)
	request.RemoteAddr = "192.0.2.4:12345"
	request.Header.Set("X-Forwarded-Proto", "https")
	if got, ok := router.userActivationURL(request, "token"); !ok || got != "https://primary.example.com/server/auth/activate/token" {
		t.Fatalf("trusted HTTPS userActivationURL() = %q, %t", got, ok)
	}
	request.Header.Set("X-Forwarded-Proto", "http")
	if got, ok := router.userActivationURL(request, "token"); !ok || got != "http://primary.example.com/server/auth/activate/token" {
		t.Fatalf("trusted HTTP userActivationURL() = %q, %t", got, ok)
	}
}

func TestUserActivationURLWithoutRequestUsesListenerScheme(t *testing.T) {
	t.Setenv("DOMAIN", "primary.example.com")
	router := &Router{cfg: &config.Config{Server: config.ServerConfig{Port: 8080, PortPair: true, HTTPSPort: 8443}}}
	if got, ok := router.userActivationURL(nil, "token"); !ok || got != "https://primary.example.com:8443/server/auth/activate/token" {
		t.Fatalf("dual-listener activation URL = %q, %t", got, ok)
	}
	router.cfg.Server = config.ServerConfig{Port: 8080}
	if got, ok := router.userActivationURL(nil, "token"); !ok || got != "http://primary.example.com:8080/server/auth/activate/token" {
		t.Fatalf("plain listener activation URL = %q, %t", got, ok)
	}
}

func TestTrustedProxySchemePersistsForLinksWithoutRequest(t *testing.T) {
	t.Setenv("DOMAIN", "primary.example.com")
	config.SetRememberedProxyScheme("")
	t.Cleanup(func() { config.SetRememberedProxyScheme("") })
	router := newTestRouter(t)
	server.ConfigureTrustedProxies(config.TrustedProxiesConfig{Additional: []string{"192.0.2.0/24"}}, "0.0.0.0")
	t.Cleanup(func() { server.ConfigureTrustedProxies(config.TrustedProxiesConfig{}, "0.0.0.0") })
	request := httptest.NewRequest("GET", "http://internal/health", nil)
	request.RemoteAddr = "192.0.2.4:12345"
	request.Header.Set("X-Forwarded-Host", "primary.example.com")
	request.Header.Set("X-Forwarded-Proto", "https")
	router.learnedOriginsMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(httptest.NewRecorder(), request)
	if got, ok := router.userActivationURL(nil, "token"); !ok || got != "https://primary.example.com/server/auth/activate/token" {
		t.Fatalf("activation URL after trusted scheme learning = %q, %t", got, ok)
	}
}
