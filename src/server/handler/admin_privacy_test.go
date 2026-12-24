package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAdminPrivacyPageRendersControlsAndSoldPreview(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.Privacy.Data.Sold = true
	rt.cfg.Server.Privacy.ThirdParty.Services = nil
	response := httptest.NewRecorder()
	rt.serveAdminPrivacy(response, httptest.NewRequest(http.MethodGet, "/server/administration/privacy?preview=not-sold", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, expected := range []string{"Privacy settings", "name=\"data.sold\"", "name=\"consent.message_if_sold\"", "name=\"services[0].data_sent\"", "preview=sold", "csrf_token"} {
		if !strings.Contains(body, expected) {
			t.Errorf("privacy page missing %q", expected)
		}
	}
	if strings.Contains(body, "onclick=") || strings.Contains(body, "<script>") || strings.Contains(body, "<style") {
		t.Fatal("privacy page requires JavaScript or inline style")
	}
}

func TestAdminPrivacyAPIUpdatesAndReturnsSettings(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.ConfigDir = t.TempDir()
	privacy := rt.cfg.Server.Privacy
	privacy.Data.Sold = true
	privacy.Consent.Policy.Version = "v1"
	privacy.Consent.Policy.URL = "/server/privacy"
	payload, err := json.Marshal(map[string]any{"privacy": privacy})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/privacy", strings.NewReader(string(payload)))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	rt.updateAdminPrivacy(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"sold":true`) {
		t.Fatalf("API update response = %d %s", response.Code, response.Body.String())
	}
	for _, generated := range enabledAutomaticPrivacyServices(rt.cfg.Data.Trivy.Enabled, rt.cfg.Server.SSL.LetsEncrypt.Enabled) {
		if strings.Count(response.Body.String(), generated.Name) != 1 {
			t.Errorf("API update response must contain generated disclosure %q once: %s", generated.Name, response.Body.String())
		}
		for _, service := range rt.cfg.Server.Privacy.ThirdParty.Services {
			if service.Name == generated.Name {
				t.Errorf("generated disclosure %q was persisted as an operator-managed entry", generated.Name)
			}
		}
	}
	get := httptest.NewRecorder()
	rt.getAdminPrivacyAPI(get, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/privacy", nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), "\"privacy\"") {
		t.Fatalf("API get response = %d %s", get.Code, get.Body.String())
	}
	for _, generated := range enabledAutomaticPrivacyServices(rt.cfg.Data.Trivy.Enabled, rt.cfg.Server.SSL.LetsEncrypt.Enabled) {
		if strings.Count(get.Body.String(), generated.Name) != 1 {
			t.Errorf("API get response must contain generated disclosure %q once: %s", generated.Name, get.Body.String())
		}
	}
}

func TestAdminPrivacySaveValidatesAndPersistsAreaFiles(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.ConfigDir = t.TempDir()
	form := url.Values{
		"data.sold":                  {"on"},
		"retention.export_available": {"on"}, "retention.deletion_available": {"on"},
		"consent.show_until_acknowledged": {"on"}, "consent.show_preferences": {"on"},
		"consent.message": {"Visitor consent message"}, "consent.message_if_sold": {"Sold data message"},
		"consent.policy.text": {"Privacy Policy"}, "consent.policy.url": {"/server/privacy"}, "consent.policy.version": {"2"},
		"consent.buttons.accept": {"Accept"}, "consent.buttons.decline": {"Decline"}, "consent.preferences_text": {"Manage Preferences"},
		"retention.period":            {"Retain while active."},
		"cookies.preferences_enabled": {"on"}, "cookies.analytics_enabled": {"on"},
		"sharing[0].condition": {"analytics"}, "sharing[0].when": {"when consent is granted"}, "sharing[0].data": {"page views"},
		"services[0].name": {"Analytics"}, "services[0].purpose": {"Usage analytics"}, "services[0].data_sent": {"Page views"}, "services[0].policy_url": {"https://analytics.example.test/privacy"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/privacy", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	rt.updateAdminPrivacy(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/privacy?saved=1" {
		t.Fatalf("save response = %d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if !rt.cfg.Server.Privacy.Data.Sold || rt.cfg.Server.Privacy.ThirdParty.Services[0].DataSent != "Page views" {
		t.Fatalf("privacy config was not updated: %#v", rt.cfg.Server.Privacy)
	}
	privacyFile := filepath.Join(rt.cfg.ConfigDir, "server.yml")
	privacyData, err := os.ReadFile(privacyFile)
	if err != nil || !strings.Contains(string(privacyData), "policy_version") && !strings.Contains(string(privacyData), "sold") {
		t.Fatalf("privacy config = %q err=%v", privacyData, err)
	}
	if info, err := os.Stat(privacyFile); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("privacy.yml mode = %v, err=%v; want 0600", info, err)
	}
}

func TestAdminPrivacyAPIRejectsWrongScalarTypeWithValidationKey(t *testing.T) {
	rt := newTestRouter(t)
	before := rt.cfg.Server.Privacy
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/privacy", strings.NewReader(`{"privacy":{"cookies":{"analytics_enabled":"yes"}}}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	rt.updateAdminPrivacy(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), `"error":"VALIDATION_FAILED"`) || !strings.Contains(response.Body.String(), "server.privacy.cookies.analytics_enabled") {
		t.Fatalf("wrong scalar type response = %d %s", response.Code, response.Body.String())
	}
	if rt.cfg.Server.Privacy.Cookies != before.Cookies {
		t.Fatal("invalid privacy scalar changed live configuration")
	}
}

func TestAdminPrivacyRejectsInvalidPolicyURLWithoutWriting(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.ConfigDir = t.TempDir()
	before := rt.cfg.Server.Privacy
	form := url.Values{"consent.policy.url": {"javascript:alert(1)"}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/privacy", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	rt.updateAdminPrivacy(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "consent.policy.url") {
		t.Fatalf("invalid policy URL response = %d %s", response.Code, response.Body.String())
	}
	if rt.cfg.Server.Privacy.Consent.Policy.URL != before.Consent.Policy.URL {
		t.Fatal("invalid policy URL changed active privacy settings")
	}
	if _, err := os.Stat(filepath.Join(rt.cfg.ConfigDir, "server.yml")); !os.IsNotExist(err) {
		t.Fatalf("invalid settings wrote privacy file: %v", err)
	}
}
