package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
)

func TestBaseURLMiddlewareStripsPrefixAndRewritesHTML(t *testing.T) {
	router := &Router{cfg: &config.Config{Server: config.ServerConfig{BaseURL: "/myproject"}}}
	handler := router.baseURLMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/settings" {
			t.Errorf("handler path = %q, want /settings", r.URL.Path)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<a href="/server/auth/login">Sign in</a><img src='/static/app.css'><a href="//cdn.example/app.css">CDN</a>`))
	}))

	req := httptest.NewRequest(http.MethodGet, "/myproject/settings", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)

	body := response.Body.String()
	for _, want := range []string{`href="/myproject/server/auth/login"`, `src='/myproject/static/app.css'`, `href="//cdn.example/app.css"`} {
		if !strings.Contains(body, want) {
			t.Errorf("response body does not contain %q: %s", want, body)
		}
	}
}

func TestBaseURLMiddlewarePrefixesRedirects(t *testing.T) {
	router := &Router{cfg: &config.Config{Server: config.ServerConfig{BaseURL: "/cassocial"}}}
	handler := router.baseURLMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/users/", http.StatusSeeOther)
	}))

	req := httptest.NewRequest(http.MethodGet, "/cassocial/users", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if got := response.Header().Get("Location"); got != "/cassocial/users/" {
		t.Fatalf("Location = %q, want /cassocial/users/", got)
	}
}

func TestRequestBaseURLUsesTrustedForwardedPrefix(t *testing.T) {
	router := &Router{cfg: &config.Config{Server: config.ServerConfig{BaseURL: "/configured"}}}
	req := httptest.NewRequest(http.MethodGet, "http://cassocial.invalid/healthz", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("X-Forwarded-Prefix", "/proxy-prefix/")
	if got := router.requestBaseURL(req); got != "/proxy-prefix" {
		t.Fatalf("requestBaseURL() = %q, want /proxy-prefix", got)
	}
}

func TestBuildPublicURLUsesConfiguredDomainInsteadOfMismatchedHost(t *testing.T) {
	t.Setenv("DOMAIN", "cassocial.example")
	request := httptest.NewRequest(http.MethodGet, "http://attacker.invalid/healthz", nil)
	request.Host = "attacker.invalid"
	if got := buildPublicURL(request, "/configured", "/server/help"); got != "http://cassocial.example/configured/server/help" {
		t.Fatalf("buildPublicURL() = %q, want configured public origin and prefix", got)
	}
}

func TestNormalizeRequestPrefix(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"", ""},
		{"/", ""},
		{"/app//v1/", "/app/v1"},
		{"relative", ""},
		{"/../outside", ""},
		{"/app?x=1", ""},
	}
	for _, test := range tests {
		if got := normalizeRequestPrefix(test.input); got != test.want {
			t.Errorf("normalizeRequestPrefix(%q) = %q, want %q", test.input, got, test.want)
		}
	}
}

func TestRewriteResponseRootPathsForPWAAndStylesheets(t *testing.T) {
	manifest := rewriteResponseRootPaths(`{"start_url":"/","src":"/static/icons/icon.png"}`, "/cassocial", "application/manifest+json")
	if manifest != `{"start_url":"/cassocial/","src":"/cassocial/static/icons/icon.png"}` {
		t.Fatalf("manifest paths = %s", manifest)
	}
	worker := rewriteResponseRootPaths("const urls = ['/','/static/js/app.js'];", "/cassocial", "application/javascript")
	if !strings.Contains(worker, "'/cassocial/'") || !strings.Contains(worker, "'/cassocial/static/js/app.js'") {
		t.Fatalf("service worker paths were not prefixed: %s", worker)
	}
	stylesheet := rewriteResponseRootPaths(`.icon { background: url('/static/icons/icon.png'); }`, "/cassocial", "text/css")
	if !strings.Contains(stylesheet, "url('/cassocial/static/icons/icon.png')") {
		t.Fatalf("stylesheet path was not prefixed: %s", stylesheet)
	}
}
