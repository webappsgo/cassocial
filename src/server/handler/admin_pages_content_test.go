package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAdminPageContentAPIUpdatesPreviewsAndResets(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.ConfigDir = t.TempDir()
	payload, err := json.Marshal(map[string]string{"content": "# About\n\n<script>bad()</script>\n\nSafe text"})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/pages/about", strings.NewReader(string(payload)))
	request.Header.Set("Content-Type", "application/json")
	request.SetPathValue("page", "about")
	response := httptest.NewRecorder()
	rt.patchAdminPageContentAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("PATCH status = %d body=%s", response.Code, response.Body.String())
	}
	if rt.cfg.Server.Branding.Content.About.Format != "md" {
		t.Fatalf("saved format = %q, want md", rt.cfg.Server.Branding.Content.About.Format)
	}

	payload, err = json.Marshal(map[string]string{"content": "# Preview\n\n<script>bad()</script>\n\nSafe"})
	if err != nil {
		t.Fatal(err)
	}
	previewRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/pages/about/preview", strings.NewReader(string(payload)))
	previewRequest.Header.Set("Content-Type", "application/json")
	previewRequest.SetPathValue("page", "about")
	previewResponse := httptest.NewRecorder()
	rt.previewAdminPageContentAPI(previewResponse, previewRequest)
	var previewPayload map[string]any
	if err := json.Unmarshal(previewResponse.Body.Bytes(), &previewPayload); err != nil {
		t.Fatal(err)
	}
	previewData := previewPayload["data"].(map[string]any)
	previewHTML := previewData["html"].(string)
	if previewResponse.Code != http.StatusOK || strings.Contains(previewHTML, "<script") || !strings.Contains(previewHTML, "<h3>") {
		t.Fatalf("preview response = %d %s", previewResponse.Code, previewResponse.Body.String())
	}

	resetRequest := httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/pages/about", nil)
	resetRequest.SetPathValue("page", "about")
	resetResponse := httptest.NewRecorder()
	rt.deleteAdminPageContentAPI(resetResponse, resetRequest)
	if resetResponse.Code != http.StatusOK || rt.cfg.Server.Branding.Content.About.Body != nil {
		t.Fatalf("reset response = %d config=%+v body=%s", resetResponse.Code, rt.cfg.Server.Branding.Content.About, resetResponse.Body.String())
	}
}

func TestPageContentValidationAcceptsLocalizedDocumentsAndRejectsInvalidValues(t *testing.T) {
	entry, err := validatePageContent(map[string]any{"default": "Default", "fr": "Français"}, "md")
	if err != nil {
		t.Fatalf("localized content rejected: %v", err)
	}
	if entry.Format != "md" {
		t.Fatalf("format = %q, want md", entry.Format)
	}
	for _, test := range []struct {
		body   any
		format string
	}{
		{body: "text", format: "unknown"},
		{body: 12, format: "md"},
		{body: strings.Repeat("a", 256*1024+1), format: "txt"},
	} {
		if _, err := validatePageContent(test.body, test.format); err == nil {
			t.Errorf("accepted invalid body=%T format=%q", test.body, test.format)
		}
	}
}

func TestGetAdminPagesAPIReportsCanonicalContentSettings(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.Branding.Content.Terms.Format = "html"
	rt.cfg.Server.Branding.Content.Terms.Body = "<p>Terms</p>"
	response := httptest.NewRecorder()
	rt.getAdminPagesAPI(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/pages", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("GET status = %d body=%s", response.Code, response.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	data := payload["data"].(map[string]any)
	pages := data["pages"].(map[string]any)
	terms := pages["terms"].(map[string]any)
	if terms["format"] != "html" || terms["content"] != "<p>Terms</p>" {
		t.Fatalf("terms settings = %#v", terms)
	}
}

func TestAdminPageContentFormsRenderAndPreviewWithoutJavaScript(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.ConfigDir = t.TempDir()
	request := httptest.NewRequest(http.MethodGet, "/server/administration/pages/about", nil)
	request.SetPathValue("page", "about")
	response := httptest.NewRecorder()
	rt.serveAdminPageContent(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "name=\"csrf_token\"") || !strings.Contains(response.Body.String(), "value=\"preview\"") {
		t.Fatalf("editor response = %d %s", response.Code, response.Body.String())
	}

	form := strings.NewReader("action=preview&content=+%20%20&csrf_token=test")
	previewRequest := httptest.NewRequest(http.MethodPost, "/server/administration/pages/about", form)
	previewRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	previewRequest.SetPathValue("page", "about")
	previewResponse := httptest.NewRecorder()
	rt.updateAdminPageContent(previewResponse, previewRequest)
	if previewResponse.Code != http.StatusOK || !strings.Contains(previewResponse.Body.String(), "preview_empty") && !strings.Contains(previewResponse.Body.String(), "There is no operator content") {
		t.Fatalf("empty preview response = %d %s", previewResponse.Code, previewResponse.Body.String())
	}
}

func TestHelpPageContentUsesOwningConfigAndPublicAPI(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.ConfigDir = t.TempDir()
	payload, err := json.Marshal(map[string]string{"content": "# Operator help"})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/pages/help", strings.NewReader(string(payload)))
	request.Header.Set("Content-Type", "application/json")
	request.SetPathValue("page", "help")
	response := httptest.NewRecorder()
	rt.patchAdminPageContentAPI(response, request)
	if response.Code != http.StatusOK || rt.cfg.Server.Pages.Help.Content != "# Operator help" {
		t.Fatalf("help update = %d config=%q body=%s", response.Code, rt.cfg.Server.Pages.Help.Content, response.Body.String())
	}
	if _, err := os.Stat(filepath.Join(rt.cfg.ConfigDir, "server.yml")); err != nil {
		t.Fatalf("help editor did not persist its owning configuration: %v", err)
	}

	publicResponse := httptest.NewRecorder()
	rt.helpAPI(publicResponse, httptest.NewRequest(http.MethodGet, "/api/v1/server/help", nil))
	if publicResponse.Code != http.StatusOK || !strings.Contains(publicResponse.Body.String(), "# Operator help") {
		t.Fatalf("public help API = %d %s", publicResponse.Code, publicResponse.Body.String())
	}

	invalidPayload, err := json.Marshal(map[string]string{"content": "<p>Help</p>", "format": "html"})
	if err != nil {
		t.Fatal(err)
	}
	invalidRequest := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/pages/help", strings.NewReader(string(invalidPayload)))
	invalidRequest.Header.Set("Content-Type", "application/json")
	invalidRequest.SetPathValue("page", "help")
	invalidResponse := httptest.NewRecorder()
	rt.patchAdminPageContentAPI(invalidResponse, invalidRequest)
	if invalidResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("HTML help content status = %d body=%s", invalidResponse.Code, invalidResponse.Body.String())
	}
}
