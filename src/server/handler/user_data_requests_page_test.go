package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestUserDataRequestsPageProvidesNoJavaScriptFormsAndOneTimeCapability(t *testing.T) {
	rt := newTestRouter(t)
	userID := createTestUser(t, rt.db, "privacy-page-user", "privacy-page@cassocial.invalid")
	password := "Privacy page password 123!"
	passwordHash, err := server.HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if _, err := rt.db.ExecR(`UPDATE users SET password_hash = ? WHERE id = ?`, passwordHash, userID); err != nil {
		t.Fatalf("set account password: %v", err)
	}

	get := httptest.NewRequest(http.MethodGet, "/users/data/export", nil)
	get = withUserID(get, userID)
	getResponse := httptest.NewRecorder()
	rt.serveUserDataRequestsPage(getResponse, get)
	if getResponse.Code != http.StatusOK || getResponse.Header().Get("Cache-Control") != "no-store, private" {
		t.Fatalf("GET status=%d headers=%v body=%s", getResponse.Code, getResponse.Header(), getResponse.Body.String())
	}
	for _, expected := range []string{`action="/users/data/export"`, `action="/users/data/delete"`, `name="current_password"`, `name="confirm"`} {
		if !strings.Contains(getResponse.Body.String(), expected) {
			t.Fatalf("page missing %q: %s", expected, getResponse.Body.String())
		}
	}

	cookie := &http.Cookie{Name: "user_session", Value: "privacy-page-session"}
	exportForm := url.Values{"csrf_token": {"csrf-test"}, "current_password": {password}}
	exportRequest := httptest.NewRequest(http.MethodPost, "/users/data/export", strings.NewReader(exportForm.Encode()))
	exportRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	exportRequest.AddCookie(cookie)
	exportRequest = withUserID(exportRequest, userID)
	exportResponse := httptest.NewRecorder()
	rt.requestUserDataExportPage(exportResponse, exportRequest)
	if exportResponse.Code != http.StatusSeeOther || exportResponse.Header().Get("Location") != "/users/data/export?requested=1" {
		t.Fatalf("export POST status=%d location=%q body=%s", exportResponse.Code, exportResponse.Header().Get("Location"), exportResponse.Body.String())
	}

	deleteForm := url.Values{"csrf_token": {"csrf-test"}, "current_password": {password}, "confirm": {"true"}}
	deleteRequest := httptest.NewRequest(http.MethodPost, "/users/data/delete", strings.NewReader(deleteForm.Encode()))
	deleteRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	deleteRequest.AddCookie(cookie)
	deleteRequest = withUserID(deleteRequest, userID)
	deleteResponse := httptest.NewRecorder()
	rt.requestUserDataDeletionPage(deleteResponse, deleteRequest)
	if deleteResponse.Code != http.StatusOK || !strings.Contains(deleteResponse.Body.String(), "Save this one-time status capability") || strings.Contains(deleteResponse.Header().Get("Location"), "capability") {
		t.Fatalf("deletion POST status=%d location=%q body=%s", deleteResponse.Code, deleteResponse.Header().Get("Location"), deleteResponse.Body.String())
	}
	requests, err := rt.db.ListUserDataRequests(userID)
	kinds := make(map[string]int, len(requests))
	for _, request := range requests {
		kinds[request.Kind]++
	}
	if err != nil || len(requests) != 2 || kinds[store.UserDataRequestDeletion] != 1 || kinds[store.UserDataRequestExport] != 1 {
		t.Fatalf("stored privacy requests=%+v err=%v", requests, err)
	}
}
