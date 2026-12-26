package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestAdminInfoPageRequiresAdminSessionAndRendersRuntimeDetails(t *testing.T) {
	rt := newTestRouter(t)
	route := "/server/administration/info"
	handler := rt.Handler()

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, route, nil))
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("unauthenticated info request = %d location=%q", response.Code, response.Header().Get("Location"))
	}

	admin := &store.ServerAdmin{ID: "info-admin-id", Username: "infoadmin", Email: "info@cassocial.invalid", PasswordHash: "hash", IsPrimary: true}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	if err := rt.db.SaveUpdateCheckState(store.UpdateCheckState{
		Channel: "stable", CurrentVersion: "1.2.3", LatestVersion: "1.2.4", Available: true, CheckedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	updateNotificationID := "update-1.2.4-" + admin.ID
	if err := rt.db.AddAdminNotification(admin.ID, &store.WebNotification{
		ID: updateNotificationID, Type: "warning", Title: "Update available", Message: "Cassocial 1.2.4 is available.",
		Link: "/server/administration/info",
	}); err != nil {
		t.Fatal(err)
	}
	storedState, err := rt.db.GetUpdateCheckState()
	if err != nil || !storedState.Available || storedState.LatestVersion != "1.2.4" {
		t.Fatalf("stored update state = %#v, err=%v", storedState, err)
	}
	storedNotifications, err := rt.db.ListAdminNotifications(admin.ID, true, 100)
	if err != nil || len(storedNotifications) != 1 || storedNotifications[0].ID != updateNotificationID {
		t.Fatalf("stored update notifications = %#v, err=%v", storedNotifications, err)
	}
	sessions, err := server.NewPersistentSessionManager(0, rt.db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sessions.Close() })
	rt.middleware.SetSessionManager(sessions)
	session, err := sessions.CreateAdminSession(admin.ID, admin.Username, "admin", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, route, nil)
	request.RemoteAddr = "127.0.0.1:1234"
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: session.CookieToken, Path: "/"})
	response = httptest.NewRecorder()
	rt.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("authenticated info request = %d: %s", response.Code, response.Body.String())
	}
	for _, expected := range []string{"Server Information", "Build", "Environment", "Runtime dependencies", "Database driver", "/server/administration/info", `href="` + config.ProjectDocsURL + `"`} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("admin info page does not contain %q", expected)
		}
	}
	if !strings.Contains(response.Body.String(), `data-update-version="`+updateNotificationID+`"`) || !strings.Contains(response.Body.String(), "/notifications/"+updateNotificationID+"/read") {
		t.Fatalf("admin page did not show the dismissible update notification for its persisted release: %s", response.Body.String())
	}
}
