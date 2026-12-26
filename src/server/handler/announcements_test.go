package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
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
	active := newBaseData(rt, httptest.NewRequest(http.MethodGet, "/", nil)).ActiveAnnouncements
	if len(active) != 1 || active[0].ID != "maintenance" {
		t.Fatalf("active announcement list = %#v", active)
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

	for _, invalidMessage := range []string{
		`{"type":"warning","title":"Maintenance","message":"Service interruption","start":"` + start + `","end":"` + end + `","dismissible":true}`,
		`{"id":"bad_ID","type":"warning","title":"Maintenance","message":"Service interruption","start":"` + start + `","end":"` + end + `","dismissible":true}`,
		`{"id":"maintenance","type":"urgent","title":"Maintenance","message":"Service interruption","start":"` + start + `","end":"` + end + `","dismissible":true}`,
		`{"id":"maintenance","type":"warning","title":"Maintenance","message":"Service interruption","start":"not-a-date","end":"` + end + `","dismissible":true}`,
		`{"id":"maintenance","type":"warning","title":"Maintenance","message":"Service interruption","start":"` + end + `","end":"` + start + `","dismissible":true}`,
		validMessage + "," + validMessage,
	} {
		previous = rt.cfg.Web.Announcements
		invalid := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/announcements", strings.NewReader(`{"web":{"announcements":{"enabled":true,"messages":[`+invalidMessage+`]}}}`))
		invalid.Header.Set("Content-Type", "application/json")
		invalidResponse := httptest.NewRecorder()
		rt.updateAdminAnnouncements(invalidResponse, invalid)
		if invalidResponse.Code != http.StatusUnprocessableEntity || !strings.Contains(invalidResponse.Body.String(), `"error":"VALIDATION_FAILED"`) {
			t.Fatalf("invalid announcement response = %d %s", invalidResponse.Code, invalidResponse.Body.String())
		}
		if !rt.cfg.Web.Announcements.Enabled || len(rt.cfg.Web.Announcements.Messages) != len(previous.Messages) {
			t.Fatal("invalid announcement changed live configuration")
		}
	}
}

func TestAnnouncementFormRejectsMissingIDAndSupportsNoJavaScriptAdd(t *testing.T) {
	rt := newTestRouter(t)
	missingID := httptest.NewRequest(http.MethodPost, "/server/admin/announcements", strings.NewReader("enabled=on&messages%5B0%5D.title=Maintenance&messages%5B0%5D.message=Service+interruption&messages%5B0%5D.start=2026-12-03T12%3A00&messages%5B0%5D.end=2026-12-03T13%3A00"))
	missingID.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	missingIDResponse := httptest.NewRecorder()
	rt.updateAdminAnnouncements(missingIDResponse, missingID)
	if missingIDResponse.Code != http.StatusUnprocessableEntity || !strings.Contains(missingIDResponse.Body.String(), "messages[0].id") {
		t.Fatalf("missing announcement ID response = %d %s", missingIDResponse.Code, missingIDResponse.Body.String())
	}
	if rt.cfg.Web.Announcements.Enabled || len(rt.cfg.Web.Announcements.Messages) != 0 {
		t.Fatal("form validation failure changed live announcement configuration")
	}

	add := httptest.NewRequest(http.MethodPost, "/server/admin/announcements", strings.NewReader("enabled=on&action=add"))
	add.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	addResponse := httptest.NewRecorder()
	rt.updateAdminAnnouncements(addResponse, add)
	wantLocation := adminPageBase(rt) + "/announcements?add=1&saved=1"
	if addResponse.Code != http.StatusSeeOther || addResponse.Header().Get("Location") != wantLocation {
		t.Fatalf("add announcement response = %d %q", addResponse.Code, addResponse.Header().Get("Location"))
	}
	page := httptest.NewRequest(http.MethodGet, wantLocation, nil)
	pageResponse := httptest.NewRecorder()
	rt.serveAdminAnnouncements(pageResponse, page)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), `name="action" value="add"`) || !strings.Contains(pageResponse.Body.String(), `name="messages[0].id"`) {
		t.Fatalf("add announcement page = %d; action or no-JavaScript row missing", pageResponse.Code)
	}
}

func TestAnnouncementFormRejectsClearedExistingRowWithoutDeletingIt(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Web.Announcements = config.AnnouncementConfig{Enabled: true, Messages: []config.AnnouncementMessage{{
		ID: "maintenance", Type: "info", Title: "Maintenance", Message: "Scheduled work",
		Start: "2026-12-03T12:00:00Z", End: "2026-12-03T13:00:00Z",
	}}}
	form := url.Values{
		"enabled":              {"on"},
		"messages[0].existing": {"true"},
		"messages[0].type":     {"info"},
		"messages[0].id":       {""},
		"messages[0].title":    {""},
		"messages[0].message":  {""},
		"messages[0].start":    {""},
		"messages[0].end":      {""},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/announcements", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	rt.updateAdminAnnouncements(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "messages[0].id") {
		t.Fatalf("cleared existing announcement response = %d %s", response.Code, response.Body.String())
	}
	if len(rt.cfg.Web.Announcements.Messages) != 1 || rt.cfg.Web.Announcements.Messages[0].ID != "maintenance" {
		t.Fatal("cleared existing announcement changed live configuration")
	}
}

func TestInvalidHandEditedAnnouncementIDIsNotRendered(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Web.Announcements = config.AnnouncementConfig{Enabled: true, Messages: []config.AnnouncementMessage{{
		ID: "legacy_id", Type: "warning", Title: "Maintenance", Message: "Service interruption",
		Start: time.Now().UTC().Add(-time.Minute).Format(time.RFC3339), End: time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
	}}}
	data := newBaseData(rt, httptest.NewRequest(http.MethodGet, "/", nil))
	if len(data.ActiveAnnouncements) != 0 {
		t.Fatalf("invalid hand-edited announcement ID was rendered: %#v", data.ActiveAnnouncements)
	}
}

func TestAnnouncementFormReadsEverySubmittedMessageIndex(t *testing.T) {
	indices := announcementFormIndices(url.Values{
		"messages[120].id": {"late-entry"},
		"messages[3].id":   {"early-entry"},
	})
	if len(indices) != 2 || indices[0] != 3 || indices[1] != 120 {
		t.Fatalf("announcement form indices = %v", indices)
	}
}
