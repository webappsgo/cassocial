package handler

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAdminURLSettingsPageRendersAccessibleNoScriptForm(t *testing.T) {
	router := newTestRouter(t)
	t.Setenv("DOMAIN", "example.com")
	request := httptest.NewRequest(http.MethodGet, "/server/administration/url", nil)
	response := httptest.NewRecorder()
	router.serveAdminURLSettings(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("URL settings page status = %d, body = %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, expected := range []string{
		`aria-labelledby="url-detection-heading"`,
		`method="post" action="/server/administration/url"`,
		`name="csrf_token"`,
		`id="public_origin"`,
		`id="min_samples"`,
		`id="sample_window"`,
		`aria-labelledby="detected-domains-heading"`,
		`class="long-string"`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("URL settings page is missing %q", expected)
		}
	}
	if strings.Contains(body, "onsubmit=") || strings.Contains(body, "onclick=") {
		t.Fatal("URL settings page requires an inline JavaScript handler")
	}
}

func TestAdminURLSettingsAPIValidatesAndPersistsOrigin(t *testing.T) {
	router := newTestRouter(t)
	current := httptest.NewRecorder()
	router.getAdminURLSettingsAPI(current, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/url/settings", nil))
	if current.Code != http.StatusOK || !strings.Contains(current.Body.String(), `"settings"`) || !strings.Contains(current.Body.String(), `"url_detection"`) || !strings.Contains(current.Body.String(), `"detected_domains"`) {
		t.Fatalf("URL settings GET response = %d %s", current.Code, current.Body.String())
	}
	invalid := httptest.NewRecorder()
	invalidRequest := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/url/settings", strings.NewReader(`{"settings":{"public_origin":"http://public.example.com"}}`))
	invalidRequest.Header.Set("Content-Type", "application/json")
	router.updateAdminURLSettingsAPI(invalid, invalidRequest)
	if invalid.Code != http.StatusUnprocessableEntity || !strings.Contains(invalid.Body.String(), "server.public_origin") {
		t.Fatalf("invalid-origin response = %d %s", invalid.Code, invalid.Body.String())
	}
	invalidDetection := httptest.NewRecorder()
	invalidDetectionRequest := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/url/settings", strings.NewReader(`{"settings":{"public_origin":"https://social.example.com","url_detection":{"min_samples":0}}}`))
	invalidDetectionRequest.Header.Set("Content-Type", "application/json")
	router.updateAdminURLSettingsAPI(invalidDetection, invalidDetectionRequest)
	if invalidDetection.Code != http.StatusUnprocessableEntity || router.cfg.Server.PublicOrigin != "" {
		t.Fatalf("invalid URL detection update partially saved origin: response=%d origin=%q", invalidDetection.Code, router.cfg.Server.PublicOrigin)
	}
	invalidType := httptest.NewRecorder()
	invalidTypeRequest := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/url/settings", strings.NewReader(`{"settings":{"url_detection":{"learning":"yes"}}}`))
	router.updateAdminURLSettingsAPI(invalidType, invalidTypeRequest)
	if invalidType.Code != http.StatusUnprocessableEntity || !strings.Contains(invalidType.Body.String(), "url_detection.learning") {
		t.Fatalf("invalid URL setting type response = %d %s", invalidType.Code, invalidType.Body.String())
	}

	valid := httptest.NewRecorder()
	validRequest := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/url/settings", strings.NewReader(`{"settings":{"public_origin":"https://social.example.com"}}`))
	validRequest.Header.Set("Content-Type", "application/json")
	router.updateAdminURLSettingsAPI(valid, validRequest)
	if valid.Code != http.StatusOK || router.cfg.Server.PublicOrigin != "https://social.example.com" {
		t.Fatalf("valid-origin response = %d %s; config origin=%q", valid.Code, valid.Body.String(), router.cfg.Server.PublicOrigin)
	}
	if !strings.Contains(valid.Body.String(), `"settings"`) || !strings.Contains(valid.Body.String(), `"url_detection"`) {
		t.Fatalf("successful URL settings response is not nested: %s", valid.Body.String())
	}
	unknown := httptest.NewRecorder()
	unknownRequest := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/url/settings", strings.NewReader(`{"settings":{"detected_domains":[]}}`))
	router.updateAdminURLSettingsAPI(unknown, unknownRequest)
	if unknown.Code != http.StatusBadRequest {
		t.Fatalf("readonly URL setting status = %d, want %d", unknown.Code, http.StatusBadRequest)
	}
	data, err := os.ReadFile(filepath.Join(router.cfg.ConfigDir, "server.yml"))
	if err != nil || !strings.Contains(string(data), "public_origin: https://social.example.com") {
		t.Fatalf("saved server.yml did not contain public origin: err=%v data=%s", err, data)
	}
}
