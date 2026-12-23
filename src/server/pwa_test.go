package server

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewPWA(t *testing.T) {
	p := NewPWA("My Site", "A great social site")
	if p == nil {
		t.Fatal("NewPWA returned nil")
	}
	if p.manifest == nil {
		t.Fatal("manifest is nil")
	}
	if p.manifest.Name != "My Site" {
		t.Errorf("Name = %q, want %q", p.manifest.Name, "My Site")
	}
	if p.manifest.Description != "A great social site" {
		t.Errorf("Description = %q, want %q", p.manifest.Description, "A great social site")
	}
}

func TestNewPWA_DefaultFields(t *testing.T) {
	p := NewPWA("Test", "Desc")
	if p.manifest.Display != "standalone" {
		t.Errorf("Display = %q, want standalone", p.manifest.Display)
	}
	if p.manifest.StartURL != "/?source=pwa" {
		t.Errorf("StartURL = %q, want /?source=pwa", p.manifest.StartURL)
	}
	if p.manifest.Scope != "/" || p.manifest.Orientation != "any" {
		t.Errorf("manifest scope/orientation = %q/%q", p.manifest.Scope, p.manifest.Orientation)
	}
	if len(p.manifest.Icons) != 10 || len(p.manifest.Shortcuts) != 1 {
		t.Errorf("manifest assets = %d icons, %d shortcuts", len(p.manifest.Icons), len(p.manifest.Shortcuts))
	}
}

func TestServeManifest(t *testing.T) {
	p := NewPWA("Cassocial", "Social profiles")
	p.SetBuildStamp("1.2.3-abc123")
	req := httptest.NewRequest("GET", "/manifest.json", nil)
	rr := httptest.NewRecorder()
	p.ServeManifest(rr, req)

	if rr.Code != 200 {
		t.Errorf("status = %d, want 200", rr.Code)
	}
	ct := rr.Header().Get("Content-Type")
	if !strings.Contains(ct, "manifest") {
		t.Errorf("Content-Type = %q, want application/manifest+json", ct)
	}
	if rr.Header().Get("Cache-Control") != "no-cache" || rr.Header().Get("ETag") != `"1.2.3-abc123"` {
		t.Errorf("manifest cache headers = %q / %q", rr.Header().Get("Cache-Control"), rr.Header().Get("ETag"))
	}

	var manifest WebAppManifest
	if err := json.NewDecoder(rr.Body).Decode(&manifest); err != nil {
		t.Fatalf("response is not valid JSON: %v", err)
	}
	if manifest.Name != "Cassocial" {
		t.Errorf("manifest name = %q, want %q", manifest.Name, "Cassocial")
	}

	conditional := httptest.NewRequest("GET", "/manifest.json", nil)
	conditional.Header.Set("If-None-Match", `"1.2.3-abc123"`)
	conditionalResponse := httptest.NewRecorder()
	p.ServeManifest(conditionalResponse, conditional)
	if conditionalResponse.Code != http.StatusNotModified || conditionalResponse.Body.Len() != 0 {
		t.Errorf("conditional manifest response = %d %q, want 304 with no body", conditionalResponse.Code, conditionalResponse.Body.String())
	}
}

func TestServeServiceWorker(t *testing.T) {
	p := NewPWA("Cassocial", "Social profiles")
	p.SetBuildStamp("1.2.3-abc123")
	req := httptest.NewRequest("GET", "/sw.js", nil)
	rr := httptest.NewRecorder()
	p.ServeServiceWorker(rr, req)

	if rr.Code != 200 {
		t.Errorf("status = %d, want 200", rr.Code)
	}
	ct := rr.Header().Get("Content-Type")
	if !strings.Contains(ct, "javascript") {
		t.Errorf("Content-Type = %q, want application/javascript", ct)
	}
	if swa := rr.Header().Get("Service-Worker-Allowed"); swa != "/" {
		t.Errorf("Service-Worker-Allowed = %q, want /", swa)
	}
	if rr.Header().Get("Cache-Control") != "no-cache" || rr.Header().Get("ETag") != `"1.2.3-abc123"` {
		t.Errorf("service worker cache headers = %q / %q", rr.Header().Get("Cache-Control"), rr.Header().Get("ETag"))
	}
	body := rr.Body.String()
	for _, expected := range []string{"CACHE_VERSION = '1.2.3-abc123'", "cassocial-cache-${CACHE_VERSION}", "X-Offline-Cache", "X-Offline-Variant", "OFFLINE_VARIANT", "VARIANT_KEY", "validVariant", "offlineKey(variant, url)", "deleteOfflineCopies", "currentVariant", "NAV_TIMEOUT_MS = 8000", "NavigationTimeoutError", "if (error && error.name === 'NavigationTimeoutError') throw error", "status: 503", "status: 504", "id=\"main-content\" class=\"site-main\"", "url.pathname.startsWith('/api/')"} {
		if !strings.Contains(body, expected) {
			t.Errorf("service worker body missing %q", expected)
		}
	}
	if strings.Contains(body, "cassocial-v1") || strings.Contains(body, "ignoreVary") {
		t.Error("service worker contains obsolete cache or Vary matching behavior")
	}

	req = httptest.NewRequest("GET", "/sw.js", nil)
	req.Header.Set("If-None-Match", `"1.2.3-abc123"`)
	rr = httptest.NewRecorder()
	p.ServeServiceWorker(rr, req)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "CACHE_VERSION = '1.2.3-abc123'") {
		t.Errorf("conditional service worker response = %d %q, want current worker with status 200", rr.Code, rr.Body.String())
	}
}

func TestServiceWorkerRegistrationRefreshesAndActivatesUpdates(t *testing.T) {
	app, err := fs.ReadFile(StaticFS, "static/js/app.js")
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	for _, expected := range []string{
		"updateViaCache: 'none'",
		"document.addEventListener('visibilitychange'",
		"window.addEventListener('online', checkForUpdate)",
		"registration.update()",
		"activateWaitingWorker(registration)",
	} {
		if !strings.Contains(string(app), expected) {
			t.Errorf("app.js service worker registration missing %q", expected)
		}
	}
}

func TestServiceWorkerIsRestrictedToInstalledApps(t *testing.T) {
	app, err := fs.ReadFile(StaticFS, "static/js/app.js")
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	for _, expected := range []string{
		"var workerAllowed = isInstalledApp() || workerRequired;",
		"if (workerAllowed && 'caches' in window)",
		"if (!workerAllowed) {",
		"removeServiceWorkers();",
		"name.startsWith('cassocial-')",
	} {
		if !strings.Contains(string(app), expected) {
			t.Errorf("app.js service worker policy missing %q", expected)
		}
	}
}

func TestManifestIconAndShortcutAssetsExist(t *testing.T) {
	p := NewPWA("Cassocial", "Social profiles")
	for _, icon := range p.manifest.Icons {
		if _, err := fs.Stat(StaticFS, strings.TrimPrefix(icon.Src, "/")); err != nil {
			t.Errorf("manifest icon %q is missing: %v", icon.Src, err)
		}
	}
	for _, shortcut := range p.manifest.Shortcuts {
		for _, icon := range shortcut.Icons {
			if _, err := fs.Stat(StaticFS, strings.TrimPrefix(icon.Src, "/")); err != nil {
				t.Errorf("shortcut icon %q is missing: %v", icon.Src, err)
			}
		}
	}
}
