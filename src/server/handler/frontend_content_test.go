package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFrontendContentNegotiationUsesPairedAPI(t *testing.T) {
	routes := []Route{
		{Method: http.MethodGet, Kind: routeKindPage, Path: "/server/about"},
		{Method: http.MethodGet, Kind: routeKindAPI, Path: "/api/v2/server/about"},
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/server/about" {
			t.Errorf("request path = %q, want paired API route", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte("{\"ok\":true,\"data\":{\"name\":\"Cassocial\"}}\n"))
	})
	request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	frontendContentNegotiationMiddleware(routes, "v2", next).ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/json; charset=utf-8" || !strings.Contains(response.Body.String(), "Cassocial") {
		t.Fatalf("response = %d %q %q", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
}

func TestPairedFrontendAPIPathMapsShortlinkRedirectToMetadata(t *testing.T) {
	routes := []Route{
		{Method: http.MethodGet, Kind: routeKindPage, Path: "/s/{code}"},
		{Method: http.MethodGet, Kind: routeKindAPI, Path: "/api/v2/shortlinks/{code}"},
	}
	if got := pairedFrontendAPIPath(routes, "/s/example", "v2"); got != "/api/v2/shortlinks/example" {
		t.Fatalf("pairedFrontendAPIPath() = %q, want public short-link API route", got)
	}
}

func TestPairedFrontendAPIPathMapsHomepageToAPIRoot(t *testing.T) {
	routes := []Route{
		{Method: http.MethodGet, Kind: routeKindPage, Path: "/"},
		{Method: http.MethodGet, Kind: routeKindAPI, Path: "/api/v2"},
	}
	if got := pairedFrontendAPIPath(routes, "/", "v2"); got != "/api/v2" {
		t.Fatalf("pairedFrontendAPIPath() = %q, want API root", got)
	}
}

func TestPairedFrontendAPIPathMapsInteractiveDocumentationPages(t *testing.T) {
	routes := []Route{
		{Method: http.MethodGet, Kind: routeKindPage, Path: "/server/docs/swagger"},
		{Method: http.MethodGet, Kind: routeKindPage, Path: "/server/docs/graphql"},
		{Method: http.MethodGet, Kind: routeKindAPI, Path: "/api/v2/server/swagger"},
		{Method: http.MethodGet, Kind: routeKindAPI, Path: "/api/v2/server/graphql"},
	}
	for page, want := range map[string]string{
		"/server/docs/swagger": "/api/v2/server/swagger",
		"/server/docs/graphql": "/api/v2/server/graphql",
	} {
		if got := pairedFrontendAPIPath(routes, page, "v2"); got != want {
			t.Errorf("pairedFrontendAPIPath(%q) = %q, want %q", page, got, want)
		}
	}
}

func TestFrontendContentNegotiationForwardsOperatorPageJSON(t *testing.T) {
	routes := []Route{
		{Method: http.MethodGet, Kind: routeKindPage, Path: "/server/admin/settings", Auth: "operator"},
		{Method: http.MethodGet, Kind: routeKindAPI, Path: "/api/v1/server/admin/settings"},
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/server/admin/settings" {
			t.Errorf("request path = %q, want paired admin API route", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{}}`))
	})
	request := httptest.NewRequest(http.MethodGet, "/server/admin/settings", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	frontendContentNegotiationMiddleware(routes, "v1", next).ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"ok":true`) {
		t.Fatalf("response = %d %q", response.Code, response.Body.String())
	}
}

func TestFrontendContentNegotiationTextConvertsHTML(t *testing.T) {
	routes := []Route{{Method: http.MethodGet, Kind: routeKindPage, Path: "/about"}}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<!doctype html><html><head><title>About</title><script>secret()</script></head><body><main><h1>About</h1><p>Welcome to <strong>Cassocial</strong>.</p><a href=\"https://example.test/docs\">Docs</a></main></body></html>"))
	})
	request := httptest.NewRequest(http.MethodGet, "/about", nil)
	request.Header.Set("User-Agent", "curl/8.0")
	response := httptest.NewRecorder()
	frontendContentNegotiationMiddleware(routes, "v1", next).ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" || !strings.Contains(body, "About") || !strings.Contains(body, "Welcome to Cassocial.") || !strings.Contains(body, "https://example.test/docs") || strings.Contains(body, "secret()") {
		t.Fatalf("response = %d %q %q", response.Code, response.Header().Get("Content-Type"), body)
	}
}

func TestFrontendContentNegotiationRejectsUnpairedJSON(t *testing.T) {
	routes := []Route{{Method: http.MethodGet, Kind: routeKindPage, Path: "/private-form"}}
	called := false
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })
	request := httptest.NewRequest(http.MethodGet, "/private-form", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	frontendContentNegotiationMiddleware(routes, "v1", next).ServeHTTP(response, request)
	if called || response.Code != http.StatusNotAcceptable || !strings.Contains(response.Body.String(), "NOT_ACCEPTABLE") {
		t.Fatalf("called=%t response=%d %q", called, response.Code, response.Body.String())
	}
}

func TestFrontendContentNegotiationPreservesBinaryPage(t *testing.T) {
	routes := []Route{{Method: http.MethodGet, Kind: routeKindPage, Path: "/profile/qr", Binary: "image/png"}}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write([]byte{0x89, 'P', 'N', 'G'})
	})
	request := httptest.NewRequest(http.MethodGet, "/profile/qr", nil)
	request.Header.Set("Accept", "text/plain")
	response := httptest.NewRecorder()
	frontendContentNegotiationMiddleware(routes, "v1", next).ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "image/png" || !strings.HasPrefix(response.Body.String(), "\x89PNG") {
		t.Fatalf("response = %d %q %v", response.Code, response.Header().Get("Content-Type"), response.Body.Bytes())
	}
}

func TestFrontendContentNegotiationStripsUnregisteredTextSuffix(t *testing.T) {
	routes := []Route{{Method: http.MethodGet, Kind: routeKindPage, Path: "/about"}}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/about" {
			t.Errorf("request path = %q, want stripped path", r.URL.Path)
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<main><h1>About</h1></main>"))
	})
	request := httptest.NewRequest(http.MethodGet, "/about.txt", nil)
	response := httptest.NewRecorder()
	frontendContentNegotiationMiddleware(routes, "v1", next).ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" || !strings.Contains(response.Body.String(), "About") {
		t.Fatalf("response = %d %q %q", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
}

func TestRouterNegotiatesPublicInformationPage(t *testing.T) {
	router := newTestRouter(t)
	handler := router.Handler()
	for _, test := range []struct {
		name        string
		accept      string
		contentType string
		want        string
		forbid      string
	}{
		{name: "JSON API pair", accept: "application/json", contentType: "application/json", want: `"ok":true`, forbid: "<html"},
		{name: "plain text conversion", accept: "text/plain", contentType: "text/plain", want: "About Cassocial", forbid: "<html"},
		{name: "HTML page", accept: "text/html", contentType: "text/html", want: "<html", forbid: "application/json"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
			request.Header.Set("Accept", test.accept)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusOK || !strings.HasPrefix(response.Header().Get("Content-Type"), test.contentType) || !strings.Contains(response.Body.String(), test.want) || strings.Contains(strings.ToLower(response.Body.String()), test.forbid) {
				t.Fatalf("response = %d %q %q", response.Code, response.Header().Get("Content-Type"), response.Body.String())
			}
		})
	}
}

func TestRouterNegotiatesHomepageToAPIRoot(t *testing.T) {
	router := newTestRouter(t)
	handler := router.Handler()
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/json" || !strings.Contains(response.Body.String(), `"urls"`) {
		t.Fatalf("homepage JSON response = %d %q %q", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
}
