package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
)

func TestSanitizeFooterHTMLRemovesActiveContentAndUnsafeLinks(t *testing.T) {
	input := `<h1>Title</h1><p style="color:red">Safe <strong>text</strong></p><script><b>hidden</b></script><a href="javascript:alert(1)">bad link</a><a href="https://example.com" target="_blank">external</a><a href="/server/contact">contact form</a>`
	got, changed := sanitizeFooterHTML(input)
	for _, want := range []string{"<h3>Title</h3>", "<strong>text</strong>", `href="https://example.com"`, `rel="noopener noreferrer"`} {
		if !strings.Contains(got, want) {
			t.Errorf("sanitized footer %q does not contain %q", got, want)
		}
	}
	for _, forbidden := range []string{"<script", "hidden", "style=", "javascript:", "/server/contact"} {
		if strings.Contains(got, forbidden) {
			t.Errorf("sanitized footer %q contains forbidden value %q", got, forbidden)
		}
	}
	if !changed {
		t.Fatal("sanitizer did not report removed or rewritten content")
	}
}

func TestSanitizeFooterHTMLRecursivelySanitizesUnrecognizedElements(t *testing.T) {
	got, _ := sanitizeFooterHTML(`<custom-wrapper><script>alert(1)</script><p>safe</p></custom-wrapper>`)
	if strings.Contains(got, "script") || strings.Contains(got, "alert") || !strings.Contains(got, "<p>safe</p>") {
		t.Fatalf("sanitized nested content = %q", got)
	}
}

func TestLocalizedFooterBodyUsesLanguageThenDefault(t *testing.T) {
	body := map[string]any{"fr": "Bonjour", "default": "Hello"}
	if got, ok := localizedFooterBody(body, "fr"); !ok || got != "Bonjour" {
		t.Fatalf("localized body = %q, %v; want Bonjour, true", got, ok)
	}
	if got, ok := localizedFooterBody(body, "de"); !ok || got != "Hello" {
		t.Fatalf("fallback body = %q, %v; want Hello, true", got, ok)
	}
}

func TestFooterBuildDateNeverFallsBackToCurrentTime(t *testing.T) {
	previous := server.BuildDate
	server.BuildDate = "unknown"
	t.Cleanup(func() { server.BuildDate = previous })
	router := newTestRouter(t)
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	if got := router.footerVariables(request)["build_datetime"]; got != "" {
		t.Fatalf("build_datetime = %q for an unknown build date, want empty", got)
	}
}

func TestUpdatingLocalizedFooterPreservesOtherLanguageBodies(t *testing.T) {
	current := map[string]any{"default": "Default", "fr": "Bonjour"}
	updated, ok := updateLocalizedFooterBody(current, "de", "Guten Tag").(map[string]any)
	if !ok || updated["default"] != "Default" || updated["fr"] != "Bonjour" || updated["de"] != "Guten Tag" {
		t.Fatalf("localized footer update = %#v", updated)
	}
}

func TestAdminFooterAPIUpdatesAndResetsCustomHTML(t *testing.T) {
	router := newTestRouter(t)
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/footer", strings.NewReader(`{"html":"<p>Powered by Cassocial</p>"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.patchAdminFooterAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("PATCH footer status = %d body=%s", response.Code, response.Body.String())
	}
	if router.cfg.Server.Branding.Content.Footer.Format != "html" || router.cfg.Server.Branding.Content.Footer.Body != "<p>Powered by Cassocial</p>" {
		t.Fatalf("saved footer = %+v", router.cfg.Server.Branding.Content.Footer)
	}

	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/footer", strings.NewReader(`{"html":""}`))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	router.patchAdminFooterAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("reset footer status = %d body=%s", response.Code, response.Body.String())
	}
	if router.cfg.Server.Branding.Content.Footer.Format != "" || router.cfg.Server.Branding.Content.Footer.Body != nil {
		t.Fatalf("reset footer = %+v", router.cfg.Server.Branding.Content.Footer)
	}
}

func TestAdminFooterAPIRejectsNonStringHTML(t *testing.T) {
	router := newTestRouter(t)
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/footer", strings.NewReader(`{"html":false}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.patchAdminFooterAPI(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("PATCH footer status = %d, want %d", response.Code, http.StatusUnprocessableEntity)
	}
}

func TestFooterEditorAndAPIEndpointsAreMounted(t *testing.T) {
	router := newTestRouter(t)
	router.SetupRoutes()
	registered := map[string]bool{}
	for _, pattern := range router.routeRegistry.Patterns() {
		registered[pattern] = true
	}
	for _, pattern := range []string{
		"GET /server/administration/footer",
		"POST /server/administration/footer",
		"GET /api/v1/server/administration/footer",
		"PATCH /api/v1/server/administration/footer",
	} {
		if !registered[pattern] {
			t.Errorf("footer route %q is not registered", pattern)
		}
	}
}

func TestPublicFooterRendersSanitizedCustomBlockOnlyWhenPresent(t *testing.T) {
	router := newTestRouter(t)
	if err := router.db.SetSetting("initialized", "true"); err != nil {
		t.Fatal(err)
	}
	router.cfg.Server.Branding.Content.Footer = config.FooterContentConfig{Format: "html", Body: "  "}
	response := httptest.NewRecorder()
	router.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if strings.Contains(response.Body.String(), `class="custom-footer-brand"`) {
		t.Fatal("empty custom footer rendered an empty branding block")
	}

	router.cfg.Server.Branding.Content.Footer.Body = `<p>Powered by Cassocial</p><script>bad()</script>`
	response = httptest.NewRecorder()
	router.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	body := response.Body.String()
	customIndex := strings.Index(body, `class="custom-footer-brand"`)
	footerIndex := strings.Index(body, `<footer class="site-footer"`)
	if customIndex < 0 || footerIndex < 0 || customIndex > footerIndex {
		t.Fatalf("custom footer block order or rendering is invalid: %s", body)
	}
	if strings.Contains(body, "<script>bad()</script>") || !strings.Contains(body, "Powered by Cassocial") {
		t.Fatalf("custom footer sanitizer output is invalid: %s", body)
	}
	if !strings.Contains(body, `href="`+config.ProjectDocsURL+`"`) || !strings.Contains(body, `>Docs</a>`) {
		t.Fatalf("public footer does not link to canonical documentation: %s", body)
	}
}
