package handler

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAdminGeoIPPageShowsSettingsAndDatabaseState(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.Server.AdminPath = "admin"
	router.cfg.Server.GeoIP.DenyCountries = []string{"CN"}
	recorder := httptest.NewRecorder()
	router.serveAdminGeoIP(recorder, httptest.NewRequest(http.MethodGet, "/server/admin/network/geoip", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d", recorder.Code)
	}
	for _, expected := range []string{"CN", "No successful update has been recorded", "weekly, Sunday at 03:00", "origin-asn.mmdb", "user-country.mmdb", "dbip-city-ipv4.mmdb", "dbip-city-ipv6.mmdb", "Size (bytes)"} {
		if !strings.Contains(recorder.Body.String(), expected) {
			t.Errorf("GeoIP page is missing %q", expected)
		}
	}
	if strings.Contains(recorder.Body.String(), `name="enabled"`) {
		t.Fatal("always-active GeoIP page must not expose an enable toggle")
	}
}

func TestSaveAdminGeoIPPersistsSettingsAndPresets(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.ConfigDir = t.TempDir()
	form := "action=save_preset&deny_countries=cn%2C+RU&allow_countries=&preset_name=example&preset_scope=deny"
	request := httptest.NewRequest(http.MethodPost, "/server/admin/network/geoip", strings.NewReader(form))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder := httptest.NewRecorder()
	router.saveAdminGeoIP(recorder, request)
	if recorder.Code != http.StatusSeeOther {
		t.Fatalf("status = %d body=%s", recorder.Code, recorder.Body.String())
	}
	if strings.Join(router.cfg.Server.GeoIP.DenyCountries, ",") != "CN,RU" || strings.Join(router.cfg.Server.GeoIP.Presets["example"], ",") != "CN,RU" {
		t.Fatalf("saved GeoIP settings = %#v", router.cfg.Server.GeoIP)
	}
	if _, err := os.Stat(filepath.Join(router.cfg.ConfigDir, "server.yml")); err != nil {
		t.Fatalf("configuration was not persisted: %v", err)
	}
}

func TestSaveAdminGeoIPRejectsInvalidCountryAndUnknownPreset(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.ConfigDir = t.TempDir()
	for _, form := range []string{
		"action=save&deny_countries=USA",
		"action=apply_preset&apply_preset=missing&preset_scope=deny",
	} {
		request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		recorder := httptest.NewRecorder()
		router.saveAdminGeoIP(recorder, request)
		if recorder.Code != http.StatusBadRequest {
			t.Errorf("form %q returned %d, want 400", form, recorder.Code)
		}
	}
}
