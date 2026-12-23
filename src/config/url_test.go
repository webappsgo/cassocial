package config

import "testing"

func TestBuildStartupURL(t *testing.T) {
	settings := ServerConfig{Port: 8080, BaseURL: "/social", SSL: ServerSSLConfig{Enabled: true}}
	if got, ok := buildStartupURL(settings, "primary.example.com", "/verify?token=one-time"); !ok || got != "https://primary.example.com:8080/social/verify?token=one-time" {
		t.Fatalf("buildStartupURL() = %q, %t", got, ok)
	}

	settings.Port = 80
	settings.PortPair = true
	settings.HTTPSPort = 443
	if got, ok := buildStartupURL(settings, "primary.example.com", "/status"); !ok || got != "https://primary.example.com/social/status" {
		t.Fatalf("buildStartupURL() with paired ports = %q, %t", got, ok)
	}

	settings.PortPair = false
	settings.Port = 8443
	if got, ok := buildStartupURL(settings, "2001:4860:4860::8888", ""); !ok || got != "https://[2001:4860:4860::8888]:8443/social" {
		t.Fatalf("buildStartupURL() with IPv6 = %q, %t", got, ok)
	}
}

func TestBuildStartupURLRejectsUnresolvedHostAndUnsafePath(t *testing.T) {
	settings := ServerConfig{Port: 8080}
	if got, ok := buildStartupURL(settings, "", "/status"); ok || got != "" {
		t.Fatalf("buildStartupURL() without a host = %q, %t; want empty, false", got, ok)
	}
	for _, route := range []string{"https://other.example/path", "//other.example/path", "/../admin", "/safe#fragment"} {
		if got, ok := buildStartupURL(settings, "primary.example.com", route); ok || got != "" {
			t.Errorf("buildStartupURL() with route %q = %q, %t; want empty, false", route, got, ok)
		}
	}
}

func TestBuildStartupURLUsesDOMAIN(t *testing.T) {
	SetRememberedProxyScheme("")
	t.Cleanup(func() { SetRememberedProxyScheme("") })
	t.Setenv("DOMAIN", "primary.example.com,secondary.example.com")
	cfg := &Config{Server: ServerConfig{Port: 443, SSL: ServerSSLConfig{Enabled: true}}}
	if got, ok := BuildStartupURL(cfg, "/server/healthz"); !ok || got != "https://primary.example.com/server/healthz" {
		t.Fatalf("BuildStartupURL() = %q, %t", got, ok)
	}
}

func TestBuildStartupURLUsesRememberedTrustedProxyScheme(t *testing.T) {
	SetRememberedProxyScheme("https")
	t.Cleanup(func() { SetRememberedProxyScheme("") })
	settings := ServerConfig{Port: 8080}
	if got, ok := buildStartupURL(settings, "primary.example.com", ""); !ok || got != "https://primary.example.com:8080" {
		t.Fatalf("remembered trusted-proxy URL = %q, %t", got, ok)
	}
	settings.PublicOrigin = "http://127.0.0.1"
	if got, ok := buildStartupURL(settings, "primary.example.com", ""); !ok || got != "http://primary.example.com:8080" {
		t.Fatalf("public-origin scheme resolution URL = %q, %t", got, ok)
	}
}
