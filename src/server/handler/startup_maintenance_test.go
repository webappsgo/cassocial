package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
)

func TestStartupMaintenanceDashboardUsesSessionlessAdminShell(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.I18N.DefaultLanguage = "en"
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/administration", nil)
	since := time.Date(2026, time.December, 21, 12, 0, 0, 0, time.UTC)
	NewStartupMaintenanceDashboard(cfg)(recorder, request, server.StartupMaintenanceDashboardData{
		Reason: "database_connection", Message: "Database connection failed.", Since: since,
		Attempts: 3, Retrying: true,
	})
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("dashboard status = %d, want %d", recorder.Code, http.StatusServiceUnavailable)
	}
	body := recorder.Body.String()
	if strings.Count(body, "<h1") != 1 {
		t.Fatalf("dashboard has %d h1 elements, want one", strings.Count(body, "<h1"))
	}
	for _, required := range []string{"id=\"main-content\"", "class=\"page-title\"", "database_connection", "Database connection failed.", "2026-12-21T12:00:00Z", "Automatic recovery is retrying."} {
		if !strings.Contains(body, required) {
			t.Errorf("dashboard is missing %q", required)
		}
	}
	for _, forbidden := range []string{"id=\"navigation\"", "csrf_token", "<form", "Logout", "profile-dropdown", "user_session"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("sessionless dashboard contains %q: %s", forbidden, body)
		}
	}
}

func TestStartupMaintenanceDashboardTranslatesMessageAndMissingContactNotice(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/administration", nil)
	request.Header.Set("Accept-Language", "fr-CA,fr;q=0.9")
	NewStartupMaintenanceDashboard(cfg)(recorder, request, server.StartupMaintenanceDashboardData{
		Reason: "database_connection", Since: time.Now().UTC(), Attempts: 2,
		Exhausted: true, ContactMissing: true,
	})
	if !strings.Contains(recorder.Body.String(), "La connexion à la base de données a échoué.") {
		t.Fatal("dashboard message did not use the requested language")
	}
	if !strings.Contains(recorder.Body.String(), "Aucun contact administrateur n’est configuré.") {
		t.Fatal("dashboard did not show the fixed missing-contact notice")
	}
}
