package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
)

func TestAdminTrackingPageRendersProviderControlsAndPreview(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.Tracking = config.TrackingConfig{Type: "google", ID: "G-ABC123"}
	response := httptest.NewRecorder()
	rt.serveAdminTracking(response, httptest.NewRequest(http.MethodGet, "/server/administration/tracking", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", response.Code, response.Body.String())
	}
	for _, expected := range []string{"Analytics tracking", "value=\"google\" selected", "G-ABC123", "tracking.js", "csrf_token"} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("tracking page missing %q", expected)
		}
	}
	for _, forbidden := range []string{"onclick=", "style=", "<style"} {
		if strings.Contains(strings.ToLower(response.Body.String()), forbidden) {
			t.Errorf("tracking page contains forbidden inline markup %q", forbidden)
		}
	}
}

func TestAdminTrackingSavePersistsBaseConfiguration(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.ConfigDir = t.TempDir()
	form := url.Values{"action": {"save"}, "type": {"matomo"}, "id": {"7"}, "url": {"https://analytics.example.test"}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/tracking", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	rt.updateAdminTracking(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/tracking?saved=1" {
		t.Fatalf("save response = %d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if rt.cfg.Server.Tracking != (config.TrackingConfig{Type: "matomo", ID: "7", URL: "https://analytics.example.test"}) {
		t.Fatalf("tracking config = %#v", rt.cfg.Server.Tracking)
	}
	configFile := filepath.Join(rt.cfg.ConfigDir, "server.yml")
	data, err := os.ReadFile(configFile)
	if err != nil || !strings.Contains(string(data), "analytics.example.test") {
		t.Fatalf("server config = %q err=%v", data, err)
	}
}

func TestAdminTrackingOverrideIsReadOnly(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.Tracking = config.TrackingConfig{Type: "google", ID: "G-OVERRIDE"}
	dropInDir := filepath.Join(rt.cfg.ConfigDir, "server.d")
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "zz-local.yml"), []byte("server:\n  tracking:\n    type: google\n    id: G-OVERRIDE\n"), 0600); err != nil {
		t.Fatal(err)
	}
	page := httptest.NewRecorder()
	rt.serveAdminTracking(page, httptest.NewRequest(http.MethodGet, "/server/administration/tracking", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "server.d/zz-local.yml") || strings.Contains(page.Body.String(), `action="/server/administration/tracking"`) {
		t.Fatalf("override page = %d %s", page.Code, page.Body.String())
	}
	form := url.Values{"action": {"save"}, "type": {"google"}, "id": {"G-NEW"}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/tracking", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	rt.updateAdminTracking(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "server.d/zz-local.yml") {
		t.Fatalf("override update = %d %s", response.Code, response.Body.String())
	}
	if rt.cfg.Server.Tracking.ID != "G-OVERRIDE" {
		t.Fatalf("tracking changed despite external owner: %#v", rt.cfg.Server.Tracking)
	}
}

func TestAdminTrackingRejectsInvalidProviderAndTestsConnection(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.ConfigDir = t.TempDir()
	invalid := url.Values{"action": {"save"}, "type": {"umami"}, "id": {"invalid"}, "url": {"https://analytics.example.test"}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/tracking", strings.NewReader(invalid.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	rt.updateAdminTracking(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "valid UUID") {
		t.Fatalf("invalid provider response = %d %s", response.Code, response.Body.String())
	}

	for _, endpoint := range []string{
		"http://198.51.100.20/",
		"https://127.0.0.1/",
		"https://100.64.0.1/",
		"https://[::1]/",
	} {
		if status, err := testTrackingEndpoint(httptest.NewRequest(http.MethodPost, "/", nil), endpoint); err == nil {
			t.Errorf("unsafe tracking endpoint %q accepted with status %d", endpoint, status)
		}
	}
}

func TestAdminTrackingRouteRequiresAdminSession(t *testing.T) {
	rt := newTestRouter(t)
	response := httptest.NewRecorder()
	rt.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/administration/tracking", nil))
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("unauthenticated tracking page = %d %q", response.Code, response.Header().Get("Location"))
	}
}
