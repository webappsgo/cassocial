package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/server"
)

func TestBuildStampMiddlewareAddsBuildHeaderToEveryResponse(t *testing.T) {
	handler := buildStampMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
	if response.Header().Get("X-Build") != assetStamp() {
		t.Fatalf("X-Build = %q, want %q", response.Header().Get("X-Build"), assetStamp())
	}
	if response.Header().Get("Set-Cookie") != "" {
		t.Fatalf("API response unexpectedly set a build cookie: %q", response.Header().Get("Set-Cookie"))
	}
}

func TestBuildStampResponseWriterPreservesAutomaticContentType(t *testing.T) {
	handler := buildStampMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("plain response"))
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
	if got := response.Header().Get("Content-Type"); got != "text/plain; charset=utf-8" {
		t.Fatalf("automatic content type = %q, want text/plain; charset=utf-8", got)
	}
}

func TestBuildStampMiddlewarePurgesOnlySuccessfulTopLevelHTMLNavigation(t *testing.T) {
	tests := []struct {
		name          string
		method        string
		path          string
		status        int
		fetchDest     string
		fetchMode     string
		oldBuild      bool
		matchingBuild bool
		wantCookie    bool
		wantPurge     bool
		wantNoStore   bool
	}{
		{name: "first visit", method: http.MethodGet, path: "/", status: http.StatusOK, fetchDest: "document", fetchMode: "navigate", wantCookie: true, wantNoStore: true},
		{name: "old browser", method: http.MethodGet, path: "/server/help", status: http.StatusOK, wantCookie: true, wantNoStore: true},
		{name: "stale build", method: http.MethodGet, path: "/", status: http.StatusOK, fetchDest: "document", fetchMode: "navigate", oldBuild: true, wantCookie: true, wantPurge: true, wantNoStore: true},
		{name: "matching build", method: http.MethodGet, path: "/", status: http.StatusOK, fetchDest: "document", fetchMode: "navigate", matchingBuild: true, wantCookie: true, wantNoStore: true},
		{name: "redirect", method: http.MethodGet, path: "/", status: http.StatusSeeOther, fetchDest: "document", fetchMode: "navigate", oldBuild: true},
		{name: "error", method: http.MethodGet, path: "/missing", status: http.StatusNotFound, fetchDest: "document", fetchMode: "navigate", oldBuild: true},
		{name: "head", method: http.MethodHead, path: "/", status: http.StatusOK, fetchDest: "document", fetchMode: "navigate", oldBuild: true},
		{name: "iframe", method: http.MethodGet, path: "/", status: http.StatusOK, fetchDest: "iframe", fetchMode: "navigate", oldBuild: true},
		{name: "fetch", method: http.MethodGet, path: "/", status: http.StatusOK, fetchDest: "empty", fetchMode: "cors", oldBuild: true},
		{name: "static", method: http.MethodGet, path: "/static/css/common.css", status: http.StatusOK, fetchDest: "document", fetchMode: "navigate", oldBuild: true},
		{name: "service worker", method: http.MethodGet, path: "/sw.js", status: http.StatusOK, fetchDest: "document", fetchMode: "navigate", oldBuild: true},
		{name: "manifest", method: http.MethodGet, path: "/manifest.json", status: http.StatusOK, fetchDest: "document", fetchMode: "navigate", oldBuild: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler := buildStampMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(test.status)
			}))
			request := httptest.NewRequest(test.method, test.path, nil)
			if test.fetchDest != "" {
				request.Header.Set("Sec-Fetch-Dest", test.fetchDest)
			}
			if test.fetchMode != "" {
				request.Header.Set("Sec-Fetch-Mode", test.fetchMode)
			}
			if test.oldBuild {
				request.AddCookie(&http.Cookie{Name: buildStampCookieName, Value: "old-stamp"})
			} else if test.matchingBuild {
				request.AddCookie(&http.Cookie{Name: buildStampCookieName, Value: assetStamp()})
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Header().Get("X-Build") != assetStamp() {
				t.Errorf("X-Build = %q, want %q", response.Header().Get("X-Build"), assetStamp())
			}
			cookies := response.Result().Cookies()
			if got := len(cookies) != 0; got != test.wantCookie {
				t.Errorf("build cookie present = %t, want %t", got, test.wantCookie)
			}
			if test.wantCookie {
				cookie := cookies[0]
				if cookie.Name != buildStampCookieName || cookie.Value != assetStamp() || cookie.Path != "/" || cookie.MaxAge != 31536000 || cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode {
					t.Errorf("build cookie does not match contract: %#v", cookie)
				}
			}
			purge := response.Header().Get("Clear-Site-Data")
			if got := purge == `"cache", "storage"`; got != test.wantPurge {
				t.Errorf("Clear-Site-Data = %q, want purge %t", purge, test.wantPurge)
			}
			if strings.Contains(strings.ToLower(purge), "cookies") {
				t.Errorf("Clear-Site-Data must not clear cookies: %q", purge)
			}
			if response.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("HTML Cache-Control = %q, want no-store", response.Header().Get("Cache-Control"))
			}
			if response.Header().Get("ETag") != `"`+assetStamp()+`"` {
				t.Errorf("HTML ETag = %q", response.Header().Get("ETag"))
			}
		})
	}
}

func TestBuildStampCookieSecurePolicy(t *testing.T) {
	handler := buildStampMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
	}))
	for _, test := range []struct {
		name       string
		request    *http.Request
		wantSecure bool
	}{
		{name: "TLS", request: httptest.NewRequest(http.MethodGet, "https://cassocial.example/", nil), wantSecure: true},
		{name: "I2P", request: httptest.NewRequest(http.MethodGet, "https://cassocial.i2p/", nil).WithContext(server.WithI2PRequest(httptest.NewRequest(http.MethodGet, "https://cassocial.i2p/", nil).Context()))},
	} {
		t.Run(test.name, func(t *testing.T) {
			test.request.Header.Set("Sec-Fetch-Dest", "document")
			test.request.Header.Set("Sec-Fetch-Mode", "navigate")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, test.request)
			cookies := response.Result().Cookies()
			if len(cookies) != 1 || cookies[0].Secure != test.wantSecure {
				t.Fatalf("build cookie = %#v, want Secure=%t", cookies, test.wantSecure)
			}
		})
	}
}
