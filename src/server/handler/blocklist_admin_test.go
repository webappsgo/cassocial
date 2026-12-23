package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestAdminBlocklistPageRendersWithoutJavaScript(t *testing.T) {
	rt := newTestRouter(t)
	response := httptest.NewRecorder()
	rt.serveAdminBlocklists(response, httptest.NewRequest("GET", "/", nil))
	if response.Code != 200 {
		t.Fatalf("GET admin blocklists status=%d body=%s", response.Code, response.Body.String())
	}
	for _, text := range []string{"Blocklists", "Enable blocklists", "Add a source", "Update now", "method=\"post\""} {
		if !strings.Contains(response.Body.String(), text) {
			t.Errorf("server-rendered blocklist page missing %q", text)
		}
	}
}

func TestSaveAdminBlocklistsRejectsInvalidBooleanFormValue(t *testing.T) {
	rt := newTestRouter(t)
	form := url.Values{"enabled": {"maybe"}}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/network/blocklists", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	rt.saveAdminBlocklistSettings(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid boolean status = %d, want %d", response.Code, http.StatusBadRequest)
	}
}
