package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAcceptsExplicitMatchesExactMediaTypes(t *testing.T) {
	for _, test := range []struct {
		accept string
		media  string
		want   bool
	}{
		{accept: "application/json", media: "application/json", want: true},
		{accept: "Application/JSON; charset=utf-8", media: "application/json", want: true},
		{accept: "application/json;q=0", media: "application/json"},
		{accept: "application/jsonp", media: "application/json"},
		{accept: "application/json-seq", media: "application/json"},
		{accept: "*/*", media: "application/json"},
		{accept: "text/*", media: "text/plain"},
	} {
		if got := acceptsExplicit(test.accept, test.media); got != test.want {
			t.Errorf("acceptsExplicit(%q, %q) = %t, want %t", test.accept, test.media, got, test.want)
		}
	}
}

func TestGetAPIResponseFormatPriority(t *testing.T) {
	for _, test := range []struct {
		name      string
		path      string
		accept    string
		userAgent string
		want      string
	}{
		{name: "default", path: "/api/v1/items", want: "json"},
		{name: "HTTP tool", path: "/api/v1/items", userAgent: "curl/8.0", want: "text"},
		{name: "libcurl tool", path: "/api/v1/items", userAgent: "libcurl/8.0", want: "text"},
		{name: "explicit JSON overrides tool", path: "/api/v1/items", accept: "application/json", userAgent: "curl/8.0", want: "json"},
		{name: "explicit text", path: "/api/v1/items", accept: "text/plain", want: "text"},
		{name: "txt overrides JSON", path: "/api/v1/items.txt", accept: "application/json", want: "text"},
		{name: "empty user agent is not a tool", path: "/api/v1/items", userAgent: "", want: "json"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			request.Header.Set("Accept", test.accept)
			request.Header.Set("User-Agent", test.userAgent)
			if got := getAPIResponseFormat(request); got != test.want {
				t.Fatalf("response format = %q, want %q", got, test.want)
			}
		})
	}
}

func TestClientTypeDetectionMatchesNegotiationRoles(t *testing.T) {
	for _, test := range []struct {
		name         string
		userAgent    string
		wantCLI      bool
		wantHTTPTool bool
		wantText     bool
	}{
		{name: "project CLI", userAgent: "cassocial-cli/1.2.3", wantCLI: true},
		{name: "curl", userAgent: "curl/8.0", wantHTTPTool: true},
		{name: "libcurl", userAgent: "libcurl/8.0", wantHTTPTool: true},
		{name: "wget", userAgent: "Wget/1.21", wantHTTPTool: true},
		{name: "httpie", userAgent: "HTTPie/3.2", wantHTTPTool: true},
		{name: "lynx", userAgent: "Lynx/2.9", wantText: true},
		{name: "w3m", userAgent: "w3m/0.5", wantText: true},
		{name: "links", userAgent: "Links (2.29)", wantText: true},
		{name: "elinks", userAgent: "ELinks/0.17", wantText: true},
		{name: "empty user agent", userAgent: ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.Header.Set("User-Agent", test.userAgent)
			if got := isOurCliClient(test.userAgent); got != test.wantCLI {
				t.Errorf("isOurCliClient() = %t, want %t", got, test.wantCLI)
			}
			if got := isHttpTool(test.userAgent); got != test.wantHTTPTool {
				t.Errorf("isHttpTool() = %t, want %t", got, test.wantHTTPTool)
			}
			if got := isNonInteractiveClient(request); got != test.wantHTTPTool {
				t.Errorf("isNonInteractiveClient() = %t, want %t", got, test.wantHTTPTool)
			}
			if got := isTextBrowser(test.userAgent); got != test.wantText {
				t.Errorf("isTextBrowser() = %t, want %t", got, test.wantText)
			}
		})
	}
}

func TestSerializeAPIResponseTextKeepsFieldOrderAndFlattensObjects(t *testing.T) {
	response := []byte(`{"ok":true,"data":{"name":"Ada","stats":{"views":2},"tags":["go","web"]}}`)
	got, ok := serializeAPIResponseText(response, http.StatusOK, &Route{Message: "Retrieved successfully"})
	if !ok {
		t.Fatal("serializeAPIResponseText rejected a valid JSON response")
	}
	want := "OK: Retrieved successfully\nname: Ada\nstats.views: 2\ntags: go, web\n"
	if string(got) != want {
		t.Fatalf("text response = %q, want %q", got, want)
	}
}

func TestSerializeAPIResponseTextFormatsErrorsAndLists(t *testing.T) {
	errorBody := []byte(`{"ok":false,"error":"NOT_FOUND","message":"item not found"}`)
	got, ok := serializeAPIResponseText(errorBody, http.StatusNotFound, nil)
	if !ok || string(got) != "ERROR: NOT_FOUND: item not found\n" {
		t.Fatalf("text error response = (%q, %t)", got, ok)
	}
	listBody := []byte(`{"ok":true,"data":["one","two"]}`)
	got, ok = serializeAPIResponseText(listBody, http.StatusOK, nil)
	if !ok || string(got) != "OK: 2 items found\n"+"one\n"+"two\n" {
		t.Fatalf("text list response = (%q, %t)", got, ok)
	}
}

func TestAPIContentNegotiationRewritesTxtAndPreservesJSONChoice(t *testing.T) {
	router := &Router{}
	if err := router.routeRegistry.Add(Route{Method: http.MethodGet, Path: "/api/v1/items/{id}", Message: "Retrieved successfully"}); err != nil {
		t.Fatalf("register route: %v", err)
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/items/42" {
			t.Errorf("handler path = %q, want suffix removed", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"id":42}}`))
	})
	handler := router.apiContentNegotiationMiddleware(next)

	textRequest := httptest.NewRequest(http.MethodGet, "/api/v1/items/42.txt", nil)
	textRequest.Header.Set("Accept", "application/json")
	textResponse := httptest.NewRecorder()
	handler.ServeHTTP(textResponse, textRequest)
	if textResponse.Code != http.StatusOK || !strings.HasPrefix(textResponse.Header().Get("Content-Type"), "text/plain") || !strings.Contains(textResponse.Body.String(), "id: 42") {
		t.Fatalf(".txt response = %d %q %q", textResponse.Code, textResponse.Header().Get("Content-Type"), textResponse.Body.String())
	}

	jsonRequest := httptest.NewRequest(http.MethodGet, "/api/v1/items/42", nil)
	jsonRequest.Header.Set("Accept", "application/json")
	jsonRequest.Header.Set("User-Agent", "curl/8.0")
	jsonResponse := httptest.NewRecorder()
	handler.ServeHTTP(jsonResponse, jsonRequest)
	if jsonResponse.Header().Get("Content-Type") != "application/json" || !strings.Contains(jsonResponse.Body.String(), `"id":42`) {
		t.Fatalf("explicit JSON response = %d %q %q", jsonResponse.Code, jsonResponse.Header().Get("Content-Type"), jsonResponse.Body.String())
	}
}

func TestAPIContentNegotiationRejectsTxtForBinaryRoute(t *testing.T) {
	router := &Router{}
	if err := router.routeRegistry.Add(Route{Method: http.MethodGet, Path: "/api/v1/files/{id}", Binary: "application/octet-stream"}); err != nil {
		t.Fatalf("register route: %v", err)
	}
	handler := router.apiContentNegotiationMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("binary handler ran for a .txt request")
	}))
	request := httptest.NewRequest(http.MethodGet, "/api/v1/files/1.txt", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound || !strings.HasPrefix(response.Header().Get("Content-Type"), "text/plain") || !strings.HasPrefix(response.Body.String(), "ERROR: NOT_FOUND:") {
		t.Fatalf("binary .txt response = %d %q %q", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
}

func TestAPIContentNegotiationLeavesInternalRouteUntouched(t *testing.T) {
	router := &Router{}
	if err := router.routeRegistry.Add(Route{Method: http.MethodGet, Path: "/api/v1/server/metrics"}); err != nil {
		t.Fatalf("register internal route: %v", err)
	}
	handler := router.apiContentNegotiationMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"value":1}`))
	}))
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/metrics", nil)
	request.Header.Set("Accept", "text/plain")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Header().Get("Content-Type") != "application/json" || response.Body.String() != `{"value":1}` {
		t.Fatalf("internal API route was negotiated: %q %q", response.Header().Get("Content-Type"), response.Body.String())
	}
}

func TestAPIContentNegotiationDetectsHTTPTools(t *testing.T) {
	router := &Router{}
	if err := router.routeRegistry.Add(Route{Method: http.MethodGet, Path: "/api/v1/items", Message: "Retrieved successfully"}); err != nil {
		t.Fatalf("register route: %v", err)
	}
	handler := router.apiContentNegotiationMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"value":42}}`))
	}))
	request := httptest.NewRequest(http.MethodGet, "/api/v1/items", nil)
	request.Header.Set("User-Agent", "curl/8.0")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if !strings.HasPrefix(response.Header().Get("Content-Type"), "text/plain") || response.Body.String() != "OK: Retrieved successfully\nvalue: 42\n" {
		t.Fatalf("curl API response = %q %q", response.Header().Get("Content-Type"), response.Body.String())
	}
}

func TestRouterNegotiatesAPITextForRealRoute(t *testing.T) {
	router := newTestRouter(t)
	handler := router.SetupRoutes()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/about.txt", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.HasPrefix(response.Header().Get("Content-Type"), "text/plain") || !strings.Contains(response.Body.String(), "title:") || !strings.Contains(response.Body.String(), "format: markdown") {
		t.Fatalf("real API .txt response = %d %q %q", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
}
