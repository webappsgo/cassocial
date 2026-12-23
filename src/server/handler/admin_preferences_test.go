package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestAdminPreferencesAPIIsUsernameScopedAndValidatesValues(t *testing.T) {
	rt := newTestRouter(t)
	admin := &store.ServerAdmin{ID: "prefs-admin-id", Username: "prefsadmin", Email: "prefsadmin@cassocial.invalid", PasswordHash: "hash"}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	withAdmin := func(username string) *http.Request {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/prefsadmin/preferences", nil)
		request.SetPathValue("admin_username", "prefsadmin")
		ctx := context.WithValue(request.Context(), server.ContextKeyUserID, admin.ID)
		ctx = context.WithValue(ctx, server.ContextKeyUsername, username)
		return request.WithContext(ctx)
	}

	response := httptest.NewRecorder()
	rt.getAdminPreferencesAPI(response, withAdmin("anotheradmin"))
	if response.Code != http.StatusNotFound {
		t.Fatalf("cross-account preference read status = %d, want %d", response.Code, http.StatusNotFound)
	}

	response = httptest.NewRecorder()
	rt.updateAdminPreferencesAPI(response, withAdmin("prefsadmin"))
	if response.Code != http.StatusBadRequest {
		t.Fatalf("empty preference patch status = %d, want %d", response.Code, http.StatusBadRequest)
	}

	request := withAdmin("prefsadmin")
	request.Method = http.MethodPatch
	request.Body = io.NopCloser(bytes.NewBufferString(`{"theme":"inherit"}`))
	response = httptest.NewRecorder()
	rt.updateAdminPreferencesAPI(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid theme patch status = %d, want %d", response.Code, http.StatusBadRequest)
	}

	request = withAdmin("prefsadmin")
	request.Method = http.MethodPatch
	request.Body = io.NopCloser(bytes.NewBufferString(`{"theme":"dark","reduce_motion":"oui"}`))
	response = httptest.NewRecorder()
	rt.updateAdminPreferencesAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("recognized boolean patch status = %d: %s", response.Code, response.Body.String())
	}
	prefs, err := rt.db.GetAdminPreferences(admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !prefs.ReduceMotion {
		t.Fatal("recognized boolean patch did not enable reduce motion")
	}
	request = withAdmin("prefsadmin")
	request.Method = http.MethodPatch
	request.Body = io.NopCloser(bytes.NewBufferString(`{"date_format":"auto","time_format":"auto"}`))
	response = httptest.NewRecorder()
	rt.updateAdminPreferencesAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("auto date/time preference patch status = %d: %s", response.Code, response.Body.String())
	}
	prefs, err = rt.db.GetAdminPreferences(admin.ID)
	if err != nil || prefs.DateFormat != "auto" || prefs.TimeFormat != "auto" {
		t.Fatalf("auto date/time preferences = %+v, err=%v", prefs, err)
	}
}

func TestAdminNotificationsFormPersistsOnlyOwnPreferences(t *testing.T) {
	rt := newTestRouter(t)
	admin := &store.ServerAdmin{ID: "notifications-admin-id", Username: "notifyadmin", Email: "notifyadmin@cassocial.invalid", PasswordHash: "hash"}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/notifyadmin/notifications/preferences", nil)
	request.SetPathValue("admin_username", admin.Username)
	ctx := context.WithValue(request.Context(), server.ContextKeyUserID, admin.ID)
	ctx = context.WithValue(ctx, server.ContextKeyUsername, admin.Username)
	request = request.WithContext(ctx)
	response := httptest.NewRecorder()
	rt.serveAdminNotifications(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Notification Preferences") {
		t.Fatalf("notification page response = %d: %s", response.Code, response.Body.String())
	}

	values := url.Values{"webui_backup_failed": {"on"}, "email_backup_failed": {"on"}}
	request = httptest.NewRequest(http.MethodPost, "/server/administration/notifyadmin/notifications/preferences", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetPathValue("admin_username", admin.Username)
	ctx = context.WithValue(request.Context(), server.ContextKeyUserID, admin.ID)
	ctx = context.WithValue(ctx, server.ContextKeyUsername, admin.Username)
	request = request.WithContext(ctx)
	response = httptest.NewRecorder()
	rt.saveAdminNotifications(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("save notification preferences status = %d: %s", response.Code, response.Body.String())
	}

	prefs, err := rt.db.GetAdminPreferences(admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Notifications map[string]map[string]bool `json:"notifications"`
	}
	if err := json.Unmarshal([]byte(prefs.Notifications), &document); err != nil {
		t.Fatal(err)
	}
	if !document.Notifications["webui"]["backup_failed"] || !document.Notifications["email"]["backup_failed"] {
		t.Fatalf("backup failure preferences = %+v", document.Notifications)
	}
	if document.Notifications["webui"]["backup_complete"] || document.Notifications["email"]["backup_complete"] {
		t.Fatalf("unchecked backup complete preferences should be off: %+v", document.Notifications)
	}
}

func TestAdminAppearanceFormUsesSharedBooleanVocabulary(t *testing.T) {
	rt := newTestRouter(t)
	admin := &store.ServerAdmin{ID: "boolean-admin-id", Username: "booleanadmin", Email: "booleanadmin@cassocial.invalid", PasswordHash: "hash"}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	requestFor := func(value string) *http.Request {
		values := url.Values{"theme": {"dark"}, "font_size": {"medium"}, "reduce_motion": {value}, "date_format": {"YYYY-MM-DD"}, "time_format": {"24h"}}
		request := httptest.NewRequest(http.MethodPost, "/server/administration/booleanadmin/preferences", strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.SetPathValue("admin_username", admin.Username)
		ctx := context.WithValue(request.Context(), server.ContextKeyUserID, admin.ID)
		ctx = context.WithValue(ctx, server.ContextKeyUsername, admin.Username)
		return request.WithContext(ctx)
	}

	response := httptest.NewRecorder()
	rt.saveAdminPreferences(response, requestFor("oui"))
	if response.Code != http.StatusSeeOther {
		t.Fatalf("recognized truthy form value status = %d: %s", response.Code, response.Body.String())
	}
	prefs, err := rt.db.GetAdminPreferences(admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !prefs.ReduceMotion {
		t.Fatal("recognized truthy form value did not enable reduce motion")
	}

	response = httptest.NewRecorder()
	rt.saveAdminPreferences(response, requestFor("maybe"))
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid form boolean status = %d, want %d", response.Code, http.StatusBadRequest)
	}
}
