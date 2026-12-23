package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAnnouncementSaveAndDismissFlow(t *testing.T) {
	rt := newTestRouter(t)
	start := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
	end := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	body := `{"web":{"announcements":{"enabled":true,"messages":[{"id":"maintenance","type":"warning","title":"Maintenance","message":"Service interruption","start":"` + start + `","end":"` + end + `","dismissible":true}]}}}`
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/announcements", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	rt.updateAdminAnnouncements(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("save status = %d, want 200: %s", response.Code, response.Body.String())
	}
	if !rt.cfg.Web.Announcements.Enabled || len(rt.cfg.Web.Announcements.Messages) != 1 {
		t.Fatal("announcement config was not updated")
	}

	dismiss := httptest.NewRequest(http.MethodPost, "/server/announcements/dismiss", strings.NewReader("id=maintenance"))
	dismiss.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	dismiss.Header.Set("Referer", "https://attacker.example/redirect")
	dismissResponse := httptest.NewRecorder()
	rt.dismissAnnouncement(dismissResponse, dismiss)
	if dismissResponse.Code != http.StatusSeeOther || dismissResponse.Header().Get("Location") != "/" {
		t.Fatalf("dismiss redirect = %d %q", dismissResponse.Code, dismissResponse.Header().Get("Location"))
	}
	cookie := dismissResponse.Result().Cookies()[0]
	if cookie.Name != "dismissed_announcements" || cookie.Value != "maintenance" || !cookie.HttpOnly {
		t.Fatalf("dismissal cookie = %#v", cookie)
	}
	page := httptest.NewRequest(http.MethodGet, "/", nil)
	page.AddCookie(cookie)
	if got := newBaseData(rt, page).ActiveAnnouncements; len(got) != 0 {
		t.Fatalf("dismissed announcements still render: %#v", got)
	}
}

func TestAnnouncementAPIRequiresCompleteConfiguration(t *testing.T) {
	rt := newTestRouter(t)
	start := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
	end := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	validMessage := `{"id":"maintenance","type":"warning","title":"Maintenance","message":"Service interruption","start":"` + start + `","end":"` + end + `","dismissible":true}`
	for _, test := range []struct {
		name string
		body string
	}{
		{name: "missing announcements", body: `{"web":{}}`},
		{name: "missing enabled", body: `{"web":{"announcements":{"messages":[]}}}`},
		{name: "missing messages", body: `{"web":{"announcements":{"enabled":true}}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			previous := rt.cfg.Web.Announcements
			request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/announcements", strings.NewReader(test.body))
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			rt.updateAdminAnnouncements(response, request)
			if response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d, want 422: %s", response.Code, response.Body.String())
			}
			if rt.cfg.Web.Announcements.Enabled != previous.Enabled || len(rt.cfg.Web.Announcements.Messages) != len(previous.Messages) {
				t.Fatal("incomplete request changed announcement configuration")
			}
		})
	}

	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/announcements", strings.NewReader(`{"web":{"announcements":{"enabled":true,"messages":[`+validMessage+`]}}}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	rt.updateAdminAnnouncements(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("complete request status = %d, want 200: %s", response.Code, response.Body.String())
	}
	previous := rt.cfg.Web.Announcements
	trailing := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/announcements", strings.NewReader(`{"web":{"announcements":{"enabled":false,"messages":[]}}} {}`))
	trailing.Header.Set("Content-Type", "application/json")
	trailingResponse := httptest.NewRecorder()
	rt.updateAdminAnnouncements(trailingResponse, trailing)
	if trailingResponse.Code != http.StatusBadRequest {
		t.Fatalf("trailing JSON status = %d, want 400: %s", trailingResponse.Code, trailingResponse.Body.String())
	}
	if !rt.cfg.Web.Announcements.Enabled || len(rt.cfg.Web.Announcements.Messages) != len(previous.Messages) {
		t.Fatal("trailing JSON changed announcement configuration")
	}
}
