package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func notificationRequest(method, path, role, ownerID, username string) *http.Request {
	request := httptest.NewRequest(method, path, nil)
	request.SetPathValue("admin_username", username)
	ctx := context.WithValue(request.Context(), server.ContextKeyUserID, ownerID)
	ctx = context.WithValue(ctx, server.ContextKeyRole, role)
	ctx = context.WithValue(ctx, server.ContextKeyUsername, username)
	return request.WithContext(ctx)
}

func TestUserNotificationCenterRendersHistoryAndNoJavaScriptActions(t *testing.T) {
	rt := newTestRouter(t)
	userID := createTestUser(t, rt.db, "notify-user", "notify-user@example.invalid")
	item := &store.WebNotification{Type: "info", Title: "Profile updated", Message: "Your profile was saved", Link: "/users/"}
	if err := rt.db.AddUserNotification(userID, item); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	rt.serveUserNotificationCenter(response, notificationRequest(http.MethodGet, "/users/notifications", "user", userID, "notify-user"))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Profile updated") || !strings.Contains(response.Body.String(), "/users/notifications/"+item.ID+"/read") {
		t.Fatalf("notification center response = %d: %s", response.Code, response.Body.String())
	}
}

func TestUserNotificationReadFormIsOwnerScopedAndUsesSafeRedirect(t *testing.T) {
	rt := newTestRouter(t)
	ownerID := createTestUser(t, rt.db, "notify-owner", "notify-owner@example.invalid")
	otherID := createTestUser(t, rt.db, "notify-other", "notify-other@example.invalid")
	item := &store.WebNotification{Type: "info", Title: "Owned", Message: "Private"}
	if err := rt.db.AddUserNotification(ownerID, item); err != nil {
		t.Fatal(err)
	}
	if err := rt.db.AddUserNotification(otherID, &store.WebNotification{Type: "info", Title: "Other", Message: "Private"}); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"csrf_token": {"test"}, "redirect": {"//outside.example"}}
	request := httptest.NewRequest(http.MethodPost, "/users/notifications/"+item.ID+"/read", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetPathValue("id", item.ID)
	ctx := context.WithValue(request.Context(), server.ContextKeyUserID, otherID)
	ctx = context.WithValue(ctx, server.ContextKeyRole, "user")
	response := httptest.NewRecorder()
	rt.markUserNotificationRead(response, request.WithContext(ctx))
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/users/notifications" {
		t.Fatalf("cross-owner form status/location = %d/%q", response.Code, response.Header().Get("Location"))
	}
	count, err := rt.db.CountUnreadUserNotifications(ownerID)
	if err != nil || count != 1 {
		t.Fatalf("owner unread count = %d, err = %v; cross-account read must not change it", count, err)
	}
}

func TestAdminNotificationHistoryAPIEnforcesUsernameScope(t *testing.T) {
	rt := newTestRouter(t)
	admin := &store.ServerAdmin{ID: "notification-admin", Username: "notification-admin", Email: "notification-admin@example.invalid", PasswordHash: "hash"}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	if err := rt.db.AddAdminNotification(admin.ID, &store.WebNotification{Type: "success", Title: "Backup", Message: "Complete"}); err != nil {
		t.Fatal(err)
	}
	request := notificationRequest(http.MethodGet, "/api/v1/server/administration/notification-admin/notifications", "admin", admin.ID, "someone-else")
	request.SetPathValue("admin_username", admin.Username)
	response := httptest.NewRecorder()
	rt.listAdminNotificationHistory(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("cross-account history status = %d, want 404", response.Code)
	}
	request = notificationRequest(http.MethodGet, "/api/v1/server/administration/notification-admin/notifications?unread=true", "admin", admin.ID, admin.Username)
	response = httptest.NewRecorder()
	rt.listAdminNotificationHistory(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Backup") {
		t.Fatalf("history response = %d: %s", response.Code, response.Body.String())
	}
	request = notificationRequest(http.MethodGet, "/api/v1/server/administration/notification-admin/notifications?unread=maybe", "admin", admin.ID, admin.Username)
	response = httptest.NewRecorder()
	rt.listAdminNotificationHistory(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid unread boolean status = %d, want %d", response.Code, http.StatusBadRequest)
	}
}
