package httputil

import (
	"net/http/httptest"
	"testing"
)

func TestAcceptsExplicit(t *testing.T) {
	tests := []struct {
		name      string
		accept    string
		mediaType string
		want      bool
	}{
		{name: "exact", accept: "application/json", mediaType: "application/json", want: true},
		{name: "case insensitive", accept: "Application/JSON; charset=utf-8", mediaType: "application/json", want: true},
		{name: "positive quality", accept: "text/plain;q=0.25", mediaType: "text/plain", want: true},
		{name: "multiple ranges", accept: "text/html, application/json", mediaType: "application/json", want: true},
		{name: "zero quality", accept: "application/json;q=0", mediaType: "application/json"},
		{name: "invalid quality", accept: "application/json;q=invalid", mediaType: "application/json"},
		{name: "quality above one", accept: "application/json;q=1.1", mediaType: "application/json"},
		{name: "not a numeric quality", accept: "application/json;q=NaN", mediaType: "application/json"},
		{name: "subtype lookalike", accept: "application/jsonp", mediaType: "application/json"},
		{name: "structured suffix lookalike", accept: "application/json-seq", mediaType: "application/json"},
		{name: "wildcard", accept: "*/*", mediaType: "application/json"},
		{name: "type wildcard", accept: "text/*", mediaType: "text/plain"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := AcceptsExplicit(test.accept, test.mediaType); got != test.want {
				t.Errorf("AcceptsExplicit(%q, %q) = %v, want %v", test.accept, test.mediaType, got, test.want)
			}
		})
	}
}

func TestClientDetectionAndNegotiation(t *testing.T) {
	tests := []struct {
		name, path, accept, userAgent, wantAPI, wantFrontend string
	}{
		{name: "default browser", path: "/api/v1/users/alice", userAgent: "Mozilla/5.0", wantAPI: "json", wantFrontend: "html"},
		{name: "unknown user agent", path: "/api/v1/users/alice", userAgent: "custom-client", wantAPI: "json", wantFrontend: "html"},
		{name: "empty user agent", path: "/api/v1/users/alice", wantAPI: "json", wantFrontend: "html"},
		{name: "HTTP tool", path: "/api/v1/users/alice", userAgent: "curl/8.0.0", wantAPI: "text", wantFrontend: "text"},
		{name: "text browser", path: "/api/v1/users/alice", userAgent: "Lynx/2.9", wantAPI: "text", wantFrontend: "html"},
		{name: "Cassocial CLI", path: "/users/alice", userAgent: "cassocial-cli/1.0.0", wantAPI: "json", wantFrontend: "json"},
		{name: "explicit JSON beats curl", path: "/api/v1/users/alice", accept: "application/json", userAgent: "curl/8.0.0", wantAPI: "json", wantFrontend: "json"},
		{name: "explicit text", path: "/api/v1/users/alice", accept: "text/plain", userAgent: "Mozilla/5.0", wantAPI: "text", wantFrontend: "text"},
		{name: "explicit HTML beats curl", path: "/api/v1/users/alice", accept: "text/html", userAgent: "curl/8.0.0", wantAPI: "text", wantFrontend: "html"},
		{name: "zero quality is absent", path: "/api/v1/users/alice", accept: "text/plain;q=0", userAgent: "Mozilla/5.0", wantAPI: "json", wantFrontend: "html"},
		{name: "API text extension has priority", path: "/api/v1/users/alice.txt", accept: "application/json", userAgent: "Mozilla/5.0", wantAPI: "text", wantFrontend: "text"},
		{name: "frontend text extension", path: "/users/alice.txt", accept: "application/json", userAgent: "Mozilla/5.0", wantAPI: "text", wantFrontend: "text"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest("GET", test.path, nil)
			request.Header.Set("Accept", test.accept)
			request.Header.Set("User-Agent", test.userAgent)
			if got := APIResponseFormat(request); got != test.wantAPI {
				t.Errorf("APIResponseFormat() = %q, want %q", got, test.wantAPI)
			}
			if got := FrontendResponseFormat(request); got != test.wantFrontend {
				t.Errorf("FrontendResponseFormat() = %q, want %q", got, test.wantFrontend)
			}
		})
	}
}

func TestResponseFormatCombinesRepeatedAcceptHeaders(t *testing.T) {
	apiRequest := httptest.NewRequest("GET", "/api/v1/users/alice", nil)
	apiRequest.Header.Add("Accept", "text/html")
	apiRequest.Header.Add("Accept", "text/plain; charset=utf-8")
	if got := APIResponseFormat(apiRequest); got != "text" {
		t.Errorf("APIResponseFormat() with repeated Accept fields = %q, want text", got)
	}

	frontendRequest := httptest.NewRequest("GET", "/users/alice", nil)
	frontendRequest.Header.Add("Accept", "text/plain")
	frontendRequest.Header.Add("Accept", "application/json")
	if got := FrontendResponseFormat(frontendRequest); got != "json" {
		t.Errorf("FrontendResponseFormat() with repeated Accept fields = %q, want json", got)
	}
}

func TestClientClassification(t *testing.T) {
	for _, test := range []struct {
		userAgent      string
		cli            bool
		browser        bool
		httpTool       bool
		nonInteractive bool
	}{
		{userAgent: "cassocial-cli/1.2.3", cli: true},
		{userAgent: "w3m/0.5", browser: true},
		{userAgent: "curl/8.0", httpTool: true, nonInteractive: true},
		{userAgent: "python-requests/2.0", httpTool: true, nonInteractive: true},
		{userAgent: "Mozilla/5.0"},
		{userAgent: ""},
	} {
		t.Run(test.userAgent, func(t *testing.T) {
			request := httptest.NewRequest("GET", "/", nil)
			request.Header.Set("User-Agent", test.userAgent)
			if got := IsOurCLIClient(request); got != test.cli {
				t.Errorf("IsOurCLIClient() = %v, want %v", got, test.cli)
			}
			if got := IsTextBrowser(request); got != test.browser {
				t.Errorf("IsTextBrowser() = %v, want %v", got, test.browser)
			}
			if got := IsHTTPTool(request); got != test.httpTool {
				t.Errorf("IsHTTPTool() = %v, want %v", got, test.httpTool)
			}
			if got := IsNonInteractiveClient(request); got != test.nonInteractive {
				t.Errorf("IsNonInteractiveClient() = %v, want %v", got, test.nonInteractive)
			}
		})
	}
}
