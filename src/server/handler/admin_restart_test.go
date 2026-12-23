package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/server"
)

func TestRestartServerAPIRequiresConfirmationAndSupervisor(t *testing.T) {
	router := newTestRouter(t)
	request := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/restart", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r = r.WithContext(context.WithValue(r.Context(), server.ContextKeyUserID, "admin-id"))
		response := httptest.NewRecorder()
		router.restartServerAPI(response, r)
		return response
	}

	if response := request(`{"confirm":"STOP"}`); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid confirmation status = %d, want 422", response.Code)
	}
	if response := request(`{"confirm":"RESTART","extra":true}`); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown field status = %d, want 422", response.Code)
	}
	if response := request(`{"confirm":"RESTART"}`); response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), `"error":"NO_SUPERVISOR"`) {
		t.Fatalf("unsupported supervisor response = %d %s", response.Code, response.Body.String())
	}
}

func TestRestartServerAPIQueuesAfterAcceptedResponse(t *testing.T) {
	router := newTestRouter(t)
	called := false
	router.SetRestartRequester(func() error {
		called = true
		return nil
	}, true)
	r := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/restart", strings.NewReader(`{"confirm":"RESTART"}`))
	r.Header.Set("Content-Type", "application/json")
	r = r.WithContext(context.WithValue(r.Context(), server.ContextKeyUserID, "admin-id"))
	response := httptest.NewRecorder()
	router.restartServerAPI(response, r)
	if response.Code != http.StatusAccepted || !strings.Contains(response.Body.String(), `"restarting":true`) {
		t.Fatalf("restart response = %d %s", response.Code, response.Body.String())
	}
	if !called {
		t.Fatal("restart requester was not called after the accepted response")
	}
}

func TestAdminRestartPageRequiresExactConfirmation(t *testing.T) {
	router := newTestRouter(t)
	request := httptest.NewRequest(http.MethodPost, "/server/administration/restart", strings.NewReader("confirm=RESTART+NOW"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	router.restartServerPage(response, request)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "restart=invalid") {
		t.Fatalf("invalid confirmation redirect = %d %q", response.Code, response.Header().Get("Location"))
	}
}

func TestAdminSettingsOffersNoJavaScriptRestartFormWhenSupported(t *testing.T) {
	router := newTestRouter(t)
	router.restartSupported = true
	response := httptest.NewRecorder()
	router.serveAdminSettingsPage(response, httptest.NewRequest(http.MethodGet, "/server/administration/settings", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("settings status = %d", response.Code)
	}
	for _, expected := range []string{
		`action="/server/administration/restart"`,
		`name="csrf_token"`,
		`name="confirm"`,
		`name="confirm" required`,
	} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("settings page missing %q", expected)
		}
	}
}
