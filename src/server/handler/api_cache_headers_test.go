package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAPICacheControlMiddlewareDefaultsToPrivateAndAllowsThirtySecondPublicCache(t *testing.T) {
	tests := []struct {
		name          string
		path          string
		method        string
		cache         string
		status        int
		authorization string
		cookie        string
		setCookie     string
		wantCache     string
	}{
		{name: "unset API response", path: "/api/v1/items", wantCache: "private, no-store"},
		{name: "bare no-store API response", path: "/api/v1/items", cache: "no-store", wantCache: "private, no-store"},
		{name: "other public TTL is rejected", path: "/api/autodiscover", cache: "public, max-age=300", wantCache: "private, no-store"},
		{name: "approved public TTL", path: "/api/v1/items", cache: "public, max-age=30", wantCache: "public, max-age=30"},
		{name: "approved HEAD response", path: "/api/v1/items", method: http.MethodHead, cache: "public, max-age=30", wantCache: "public, max-age=30"},
		{name: "non-success response", path: "/api/v1/items", cache: "public, max-age=30", status: http.StatusNotFound, wantCache: "private, no-store"},
		{name: "write request", path: "/api/v1/items", method: http.MethodPost, cache: "public, max-age=30", wantCache: "private, no-store"},
		{name: "authorization header", path: "/api/v1/items", cache: "public, max-age=30", authorization: "Bearer token", wantCache: "private, no-store"},
		{name: "visitor cookie", path: "/api/v1/items", cache: "public, max-age=30", cookie: "visitor=1", wantCache: "private, no-store"},
		{name: "response cookie", path: "/api/v1/items", cache: "public, max-age=30", setCookie: "session=1", wantCache: "private, no-store"},
		{name: "root MCP alias", path: "/mcp", wantCache: "private, no-store"},
		{name: "web page is outside API policy", path: "/server/help", wantCache: ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler := (&Router{}).apiCacheControlMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if test.cache != "" {
					w.Header().Set("Cache-Control", test.cache)
				}
				if test.setCookie != "" {
					w.Header().Add("Set-Cookie", test.setCookie)
				}
				status := test.status
				if status == 0 {
					status = http.StatusOK
				}
				w.WriteHeader(status)
			}))
			response := httptest.NewRecorder()
			method := test.method
			if method == "" {
				method = http.MethodGet
			}
			request := httptest.NewRequest(method, test.path, nil)
			if test.authorization != "" {
				request.Header.Set("Authorization", test.authorization)
			}
			if test.cookie != "" {
				request.Header.Set("Cookie", test.cookie)
			}
			handler.ServeHTTP(response, request)
			if got := response.Header().Get("Cache-Control"); got != test.wantCache {
				t.Fatalf("Cache-Control = %q, want %q", got, test.wantCache)
			}
		})
	}
}

func TestRouterAppliesPrivateCachePolicyToHealthAndOpenAPI(t *testing.T) {
	router := newTestRouter(t)
	for _, path := range []string{"/api/v1/server/healthz", "/api/v1/server/swagger"} {
		response := httptest.NewRecorder()
		router.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if got := response.Header().Get("Cache-Control"); got != "private, no-store" {
			t.Errorf("GET %s Cache-Control = %q, want private, no-store", path, got)
		}
	}
}
