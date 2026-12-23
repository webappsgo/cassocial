package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	appservice "github.com/webappsgo/cassocial/src/service"
)

func TestAdminEmailTemplateEditorListsEmbeddedTemplates(t *testing.T) {
	rt := newTestRouter(t)
	request := httptest.NewRequest(http.MethodGet, "/server/administration/email/templates", nil)
	data, err := rt.adminEmailTemplatesData(request, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(data.Templates) != 4 {
		t.Fatalf("template count = %d, want 4", len(data.Templates))
	}
	response := httptest.NewRecorder()
	rt.serveAdminEmailTemplates(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("editor status = %d, want %d", response.Code, http.StatusOK)
	}
	for _, name := range []string{"maintenance_entered", "self_healing_exhausted", "maintenance_recovered", "username_reminder"} {
		if !strings.Contains(response.Body.String(), name) {
			t.Errorf("editor response omits %s", name)
		}
	}
}

func TestUsernameReminderTemplateSupportsConfiguredOverride(t *testing.T) {
	rt := newTestRouter(t)
	if err := rt.saveEmailTemplate("username_reminder", "Account {username} on {app_name}"); err != nil {
		t.Fatalf("save username reminder template: %v", err)
	}
	body, err := rt.customEmailTemplateText("username_reminder")
	if err != nil || body != "Account {username} on {app_name}" {
		t.Fatalf("custom template = %q, %v", body, err)
	}
	reset := httptest.NewRequest(http.MethodPost, "/", nil)
	reset.SetPathValue("name", "username_reminder")
	response := httptest.NewRecorder()
	rt.resetAdminEmailTemplate(response, reset)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("reset status = %d, want %d", response.Code, http.StatusSeeOther)
	}
	if body, err := rt.customEmailTemplateText("username_reminder"); err != nil || body != "" {
		t.Fatalf("custom template after reset = %q, %v; want empty override", body, err)
	}
}

func TestMaintenanceEmailSubjectUsesConfiguredLocale(t *testing.T) {
	if got, want := maintenanceEmailSubject("maintenance_recovered", "Cassocial", "es"), "Mantenimiento recuperado - Cassocial"; got != want {
		t.Fatalf("Spanish recovery subject = %q, want %q", got, want)
	}
}

func TestAdminEmailTemplateSaveValidatesAndResetsOverride(t *testing.T) {
	rt := newTestRouter(t)
	path, err := rt.emailTemplatePath("self_healing_exhausted")
	if err != nil {
		t.Fatal(err)
	}
	content := "{app_name}: {reason}, {attempts}, {since}"
	request := httptest.NewRequest(http.MethodPost, "/server/administration/email/templates/self_healing_exhausted", strings.NewReader(url.Values{"content": {content}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetPathValue("name", "self_healing_exhausted")
	response := httptest.NewRecorder()
	rt.saveAdminEmailTemplate(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("save status = %d, want %d: %s", response.Code, http.StatusSeeOther, response.Body.String())
	}
	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(stored) != content {
		t.Fatalf("stored content = %q, want %q", stored, content)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("override permissions = %o, want 600", info.Mode().Perm())
		}
	}
	rendered, err := appservice.RenderEmailText(string(stored), map[string]string{"app_name": "Cassocial", "reason": "database_connection", "attempts": "2", "since": "now"})
	if err != nil || rendered != "Cassocial: database_connection, 2, now" {
		t.Fatalf("fallback renderer = %q, %v", rendered, err)
	}
	reset := httptest.NewRequest(http.MethodPost, "/server/administration/email/templates/self_healing_exhausted/reset", nil)
	reset.SetPathValue("name", "self_healing_exhausted")
	resetResponse := httptest.NewRecorder()
	rt.resetAdminEmailTemplate(resetResponse, reset)
	if resetResponse.Code != http.StatusSeeOther {
		t.Fatalf("reset status = %d, want %d", resetResponse.Code, http.StatusSeeOther)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("override still exists after reset: %v", err)
	}
	defaultText, err := rt.currentEmailTemplateText("self_healing_exhausted")
	if err != nil || !strings.Contains(defaultText, "{attempts}") {
		t.Fatalf("reset did not restore embedded default: %q, %v", defaultText, err)
	}
}

func TestAdminEmailTemplateRecoveryRejectsUnlistedVariables(t *testing.T) {
	rt := newTestRouter(t)
	for _, content := range []string{"{cause}: {recovered_at}: {status}: {reason}", "{cause}: {recovered_at}: {status}: {duration}"} {
		if err := rt.saveEmailTemplate("maintenance_recovered", content); err == nil {
			t.Errorf("accepted unlisted variable in %q", content)
		}
	}
}

func TestAdminEmailTemplateRejectsUnknownMalformedAndTraversal(t *testing.T) {
	rt := newTestRouter(t)
	for _, content := range []string{"{unknown}", "{reason", "reason}"} {
		request := httptest.NewRequest(http.MethodPost, "/server/administration/email/templates/self_healing_exhausted", strings.NewReader(url.Values{"content": {content}}.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.SetPathValue("name", "self_healing_exhausted")
		response := httptest.NewRecorder()
		rt.saveAdminEmailTemplate(response, request)
		if response.Code != http.StatusBadRequest {
			t.Errorf("invalid template %q returned %d, want %d", content, response.Code, http.StatusBadRequest)
		}
	}
	traversal := httptest.NewRequest(http.MethodPost, "/server/administration/email/templates/../server.yml", strings.NewReader("content=bad"))
	traversal.SetPathValue("name", "../server.yml")
	response := httptest.NewRecorder()
	rt.saveAdminEmailTemplate(response, traversal)
	if response.Code != http.StatusNotFound {
		t.Fatalf("traversal name status = %d, want %d", response.Code, http.StatusNotFound)
	}
	if _, err := os.Stat(filepath.Join(rt.cfg.ConfigDir, "server.yml")); !os.IsNotExist(err) {
		t.Fatalf("traversal modified server.yml: %v", err)
	}
}
