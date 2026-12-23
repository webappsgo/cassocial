package handler

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAdminContactSettingsAPIValidatesAndPersistsCanonicalValues(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.ConfigDir = t.TempDir()
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/pages/contact", strings.NewReader(`{"enabled":false,"recipient_email":"support@example.invalid","captcha":"simple","success_message":"Received"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	rt.patchAdminContactSettingsAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("PATCH status = %d body=%s", response.Code, response.Body.String())
	}
	if rt.cfg.Server.Pages.Contact.Enabled || rt.cfg.Server.Contact.General.Email != "support@example.invalid" || rt.cfg.Server.Pages.Contact.Captcha != "simple" || rt.cfg.Server.Pages.Contact.SuccessMessage != "Received" {
		t.Fatalf("contact settings were not applied: %#v %#v", rt.cfg.Server.Pages.Contact, rt.cfg.Server.Contact)
	}
	data, err := os.ReadFile(filepath.Join(rt.cfg.ConfigDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"enabled: false", "support@example.invalid", "captcha: simple", "success_message: Received"} {
		if !strings.Contains(string(data), expected) {
			t.Errorf("saved config missing %q:\n%s", expected, data)
		}
	}
}

func TestAdminContactSettingsAPIRejectsInvalidEmailWithoutMutation(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.ConfigDir = t.TempDir()
	rt.cfg.Server.Contact.General.Email = "before@example.invalid"
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/pages/contact", strings.NewReader(`{"recipient_email":"not-an-email"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	rt.patchAdminContactSettingsAPI(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("PATCH status = %d body=%s", response.Code, response.Body.String())
	}
	if rt.cfg.Server.Contact.General.Email != "before@example.invalid" {
		t.Fatalf("invalid recipient mutated config: %q", rt.cfg.Server.Contact.General.Email)
	}
}
