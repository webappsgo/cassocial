package handler

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
)

func TestLLMSDiscoveryAliasesExposeGeneratedPublicRoutes(t *testing.T) {
	t.Setenv("DOMAIN", "cassocial.example.com")
	rt := newTestRouter(t)
	rt.cfg.Cassocial.SiteName = "Cassocial"
	rt.cfg.Cassocial.SiteDescription = "Self-hosted social profiles"
	rt.cfg.Web.LLMS.IncludeEndpoints = true
	handler := rt.SetupRoutes()
	responses := make([]*httptest.ResponseRecorder, 0, 2)
	for _, path := range []string{"/.well-known/llms.txt", "/llms.txt"} {
		request := httptest.NewRequest("GET", "https://cassocial.example.com"+path, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		responses = append(responses, response)
		if response.Code != 200 || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
			t.Fatalf("GET %s returned %d with content type %q", path, response.Code, response.Header().Get("Content-Type"))
		}
		body := response.Body.String()
		for _, required := range []string{"# Cassocial", "Self-hosted social profiles", "Base URL: https://cassocial.example.com/api/v1", "GET /server/healthz", "POST /api/{api_version}/server/mcp", "GET /api/{api_version}/profiles/{slug}"} {
			if !strings.Contains(body, required) {
				t.Errorf("GET %s document is missing %q", path, required)
			}
		}
		for _, forbidden := range []string{"/server/administration", "/api/v1/server/administration", "/api/{api_version}/mcp", "/metrics"} {
			if strings.Contains(body, forbidden) {
				t.Errorf("GET %s document exposes excluded route %q", path, forbidden)
			}
		}
	}
	if responses[0].Body.String() != responses[1].Body.String() {
		t.Fatal("llms.txt aliases returned different documents")
	}
}

func TestLocalizedBrandingUsesRequestLanguageAcrossDiscoveryOutputs(t *testing.T) {
	t.Setenv("DOMAIN", "cassocial.example.com")
	rt := newTestRouter(t)
	rt.cfg.Server.Branding.Tagline = config.LocalizedText{Values: map[string]string{"en": "English tagline", "fr": "Slogan français"}, Order: []string{"en", "fr"}}
	rt.cfg.Server.Branding.Description = config.LocalizedText{Values: map[string]string{"en": "English description", "fr": "Description française"}, Order: []string{"en", "fr"}}
	handler := rt.SetupRoutes()
	request := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "https://cassocial.example.com"+path, nil)
		req.Header.Set("Accept-Language", "fr")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	about := request("/server/about")
	if !strings.Contains(about.Body.String(), `content="Description française"`) || !strings.Contains(about.Body.String(), "Slogan français") {
		t.Fatalf("localized About metadata/tagline missing: %s", about.Body.String())
	}
	health := request("/api/healthz")
	if !strings.Contains(health.Body.String(), `"tagline":"Slogan français"`) || !strings.Contains(health.Body.String(), `"description":"Description française"`) {
		t.Fatalf("localized health branding missing: %s", health.Body.String())
	}
	llms := request("/llms.txt")
	if !strings.Contains(llms.Body.String(), "> Description française\n") {
		t.Fatalf("localized llms description missing: %s", llms.Body.String())
	}
	manifest := request("/manifest.json")
	if !strings.Contains(manifest.Body.String(), `"description":"Description française"`) {
		t.Fatalf("localized manifest description missing: %s", manifest.Body.String())
	}
}

func TestSafeLLMSMarkdownEscapesHTMLAndRejectsUnsafeLinks(t *testing.T) {
	got := safeLLMSMarkdown(`<script>alert(1)</script> [bad](javascript:alert(1)) [good](https://docs.example/path)`)
	for _, required := range []string{`&lt;script&gt;`, "[bad]", "[good](https://docs.example/path)"} {
		if !strings.Contains(got, required) {
			t.Errorf("safeLLMSMarkdown() = %q, missing %q", got, required)
		}
	}
	if strings.Contains(got, "javascript:") || strings.Contains(got, "<script>") {
		t.Fatalf("unsafe custom Markdown survived sanitization: %q", got)
	}
}

func TestLLMSFileOverrideSupportsHEADAndConditionalGET(t *testing.T) {
	dataDir := t.TempDir()
	wellKnownDir := filepath.Join(dataDir, "web", ".well-known")
	if err := os.MkdirAll(wellKnownDir, 0700); err != nil {
		t.Fatalf("create well-known override directory: %v", err)
	}
	content := []byte("# Operator supplied discovery\n")
	if err := os.WriteFile(filepath.Join(wellKnownDir, "llms.txt"), content, 0600); err != nil {
		t.Fatalf("write llms.txt override: %v", err)
	}
	rt := newTestRouter(t)
	rt.cfg.DataDir = dataDir
	handler := rt.SetupRoutes()
	request := httptest.NewRequest(http.MethodGet, "https://cassocial.example/.well-known/llms.txt", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != string(content) {
		t.Fatalf("override response = %d %q", response.Code, response.Body.String())
	}
	etag := response.Header().Get("ETag")
	if etag == "" || response.Header().Get("Last-Modified") == "" {
		t.Fatalf("override response headers missing validators: ETag=%q Last-Modified=%q", etag, response.Header().Get("Last-Modified"))
	}
	conditional := httptest.NewRequest(http.MethodGet, "https://cassocial.example/llms.txt", nil)
	conditional.Header.Set("If-None-Match", etag)
	conditionalResponse := httptest.NewRecorder()
	handler.ServeHTTP(conditionalResponse, conditional)
	if conditionalResponse.Code != http.StatusNotModified || conditionalResponse.Body.Len() != 0 {
		t.Fatalf("conditional response = %d %q, want 304 without a body", conditionalResponse.Code, conditionalResponse.Body.String())
	}
	head := httptest.NewRequest(http.MethodHead, "https://cassocial.example/llms.txt", nil)
	headResponse := httptest.NewRecorder()
	handler.ServeHTTP(headResponse, head)
	if headResponse.Code != http.StatusOK || headResponse.Body.Len() != 0 || headResponse.Header().Get("ETag") != etag {
		t.Fatalf("HEAD response = %d, body length %d, ETag %q", headResponse.Code, headResponse.Body.Len(), headResponse.Header().Get("ETag"))
	}
}
