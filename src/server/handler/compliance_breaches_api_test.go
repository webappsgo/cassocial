package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestBreachAPIUsesAggregateAffectedResponseAndForwardOnlyLifecycle(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.Compliance.GDPR = true
	actor := "admin-compliance-test"
	admin := &store.ServerAdmin{ID: actor, Username: "breachadmin", Email: "breach-admin@example.invalid", PasswordHash: "test-hash", IsPrimary: true}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	payload := `{"severity":"high","type":"data_exposure","summary":"Unexpected access","description":"Internal investigation details","occurred_at":"2026-01-01T00:00:00Z","discovered_at":"2026-01-01T01:00:00Z","detection_method":"manual","affected_data":["email"],"affected_count":3}`
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(payload))
	request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, actor))
	created := httptest.NewRecorder()
	rt.createBreachAPI(created, request)
	if created.Code != http.StatusCreated {
		t.Fatalf("create breach status = %d, body=%s", created.Code, created.Body.String())
	}
	var response struct {
		Data struct {
			ID             string    `json:"id"`
			NotifyDeadline time.Time `json:"notify_deadline"`
		} `json:"data"`
	}
	if err := json.NewDecoder(created.Body).Decode(&response); err != nil {
		t.Fatalf("decode created breach: %v", err)
	}
	if response.Data.ID == "" || !response.Data.NotifyDeadline.Equal(time.Date(2026, 1, 2, 1, 0, 0, 0, time.UTC)) {
		t.Fatalf("created breach metadata = %#v", response.Data)
	}
	notifications, err := rt.db.ListAdminNotifications(admin.ID, false, 10)
	if err != nil || len(notifications) != 1 || !strings.Contains(notifications[0].Message, "manual") {
		t.Fatalf("breach admin alert = %#v, %v", notifications, err)
	}
	breach, err := rt.db.GetBreach(response.Data.ID)
	if err != nil {
		t.Fatalf("load created breach: %v", err)
	}
	reportRequest := httptest.NewRequest(http.MethodGet, "/?authority=gdpr&format=json", nil)
	reportRequest.SetPathValue("breach_id", breach.ID)
	reportRequest = reportRequest.WithContext(context.WithValue(reportRequest.Context(), server.ContextKeyUserID, actor))
	reportResponse := httptest.NewRecorder()
	rt.breachAuthorityReportAPI(reportResponse, reportRequest)
	if reportResponse.Code != http.StatusOK || !strings.Contains(reportResponse.Body.String(), `"standard":"gdpr"`) {
		t.Fatalf("authority report response = %d, body=%s", reportResponse.Code, reportResponse.Body.String())
	}
	advance := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"status":"contained"}`))
	advance.SetPathValue("breach_id", breach.ID)
	advance = advance.WithContext(context.WithValue(advance.Context(), server.ContextKeyUserID, actor))
	advanceResponse := httptest.NewRecorder()
	rt.updateBreachAPI(advanceResponse, advance)
	if advanceResponse.Code != http.StatusOK {
		t.Fatalf("forward transition status = %d, body=%s", advanceResponse.Code, advanceResponse.Body.String())
	}
	backward := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"status":"investigating"}`))
	backward.SetPathValue("breach_id", breach.ID)
	backward = backward.WithContext(context.WithValue(backward.Context(), server.ContextKeyUserID, actor))
	backwardResponse := httptest.NewRecorder()
	rt.updateBreachAPI(backwardResponse, backward)
	if backwardResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("backward transition status = %d", backwardResponse.Code)
	}
	affected := httptest.NewRequest(http.MethodGet, "/", nil)
	affected.SetPathValue("breach_id", breach.ID)
	affectedResponse := httptest.NewRecorder()
	rt.breachAffectedAPI(affectedResponse, affected)
	if affectedResponse.Code != http.StatusOK {
		t.Fatalf("affected summary status = %d", affectedResponse.Code)
	}
	if strings.Contains(affectedResponse.Body.String(), actor) || strings.Contains(affectedResponse.Body.String(), "user_id") {
		t.Fatalf("affected summary exposed an identity: %s", affectedResponse.Body.String())
	}
}

func TestBreachAPIAndAuthorityReportRoutesAreRegistered(t *testing.T) {
	rt := newTestRouter(t)
	rt.SetupRoutes()
	want := map[string]bool{
		"GET /api/v1/server/administration/compliance/breaches":                          false,
		"POST /api/v1/server/administration/compliance/breaches":                         false,
		"PATCH /api/v1/server/administration/compliance/breaches/{breach_id}":            false,
		"GET /api/v1/server/administration/compliance/breaches/{breach_id}":              false,
		"POST /api/v1/server/administration/compliance/breaches/{breach_id}/investigate": false,
		"POST /api/v1/server/administration/compliance/breaches/{breach_id}/contain":     false,
		"POST /api/v1/server/administration/compliance/breaches/{breach_id}/notify":      false,
		"POST /api/v1/server/administration/compliance/breaches/{breach_id}/resolve":     false,
		"GET /api/v1/server/administration/compliance/breaches/{breach_id}/affected":     false,
		"GET /api/v1/server/administration/compliance/breaches/{breach_id}/timeline":     false,
		"GET /api/v1/server/administration/compliance/breaches/{breach_id}/report":       false,
		"GET /server/administration/compliance/breaches":                                 false,
		"POST /server/administration/compliance/breaches":                                false,
		"GET /server/administration/compliance/breaches/{breach_id}":                     false,
		"GET /server/administration/compliance/breaches/{breach_id}/investigate":         false,
		"GET /server/administration/compliance/breaches/{breach_id}/report":              false,
	}
	for _, route := range rt.routeRegistry.List() {
		key := route.Method + " " + route.Path
		if _, ok := want[key]; ok {
			want[key] = true
		}
	}
	for route, registered := range want {
		if !registered {
			t.Errorf("route %s is not registered", route)
		}
	}
}

func TestAutomatedBreachRequiresAndUsesDetectorID(t *testing.T) {
	rt := newTestRouter(t)
	admin := &store.ServerAdmin{ID: "admin-detector-test", Username: "detectoradmin", Email: "detector@example.invalid", PasswordHash: "test-hash", IsPrimary: true}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	base := `"severity":"high","type":"unauthorized_access","summary":"Credential attack","description":"Internal investigation details","occurred_at":"2026-01-01T00:00:00Z","discovered_at":"2026-01-01T01:00:00Z","detection_method":"automated","affected_data":["email"]`
	for _, test := range []struct {
		name    string
		trigger string
		want    int
	}{
		{name: "missing trigger", trigger: "", want: http.StatusUnprocessableEntity},
		{name: "invalid trigger", trigger: `,"trigger":"invalid_detector"`, want: http.StatusUnprocessableEntity},
		{name: "log-only invalid config change", trigger: `,"trigger":"config_tampering"`, want: http.StatusUnprocessableEntity},
		{name: "known detector", trigger: `,"trigger":"brute_force"`, want: http.StatusCreated},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("{"+base+test.trigger+"}"))
			request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, admin.ID))
			response := httptest.NewRecorder()
			rt.createBreachAPI(response, request)
			if response.Code != test.want {
				t.Fatalf("create response = %d, body=%s; want %d", response.Code, response.Body.String(), test.want)
			}
			if test.want != http.StatusCreated {
				return
			}
			breaches, err := rt.db.ListBreaches(store.BreachListFilter{Limit: 10})
			if err != nil || len(breaches) != 1 {
				t.Fatalf("automated breach list = %#v, %v", breaches, err)
			}
			breach, err := rt.db.GetBreach(breaches[0].ID)
			if err != nil || len(breach.Timeline) != 1 || breach.Timeline[0].Details["trigger"] != "brute_force" {
				t.Fatalf("automated breach trigger timeline = %#v, %v", breach, err)
			}
			notifications, err := rt.db.ListAdminNotifications(admin.ID, false, 10)
			if err != nil || len(notifications) != 1 || !strings.Contains(notifications[0].Message, "brute_force") {
				t.Fatalf("detector admin alert = %#v, %v", notifications, err)
			}
		})
	}
}

func TestBreachAdminAlertContentIncludesRequiredFieldsAndAbsoluteActions(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	breach := &store.Breach{
		ID: "breach-alert-email-test", Status: store.BreachDetected, Severity: store.SeverityHigh,
		Type: "data_exposure", Summary: "Unexpected access", AffectedData: []string{"email"},
		AffectedCount: 3, DetectionMethod: "automated", Compliance: []string{"gdpr"}, NotifyDeadline: now.Add(24 * time.Hour),
	}
	subject, body := breachAdminAlertContent("en", "Cassocial", "https://cassocial.invalid", "/server/admin", breach, "brute_force", now)
	if !strings.Contains(subject, "[HIGH]") || !strings.Contains(subject, "Cassocial") {
		t.Fatalf("breach admin email subject = %q", subject)
	}
	for _, expected := range []string{
		"https://cassocial.invalid", "breach-alert-email-test", "Detection trigger: brute_force",
		"Affected data categories: email", "gdpr", "https://cassocial.invalid/server/admin/compliance/breaches/breach-alert-email-test",
		"https://cassocial.invalid/server/admin/compliance/breaches/breach-alert-email-test/investigate",
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("breach admin email does not contain %q: %s", expected, body)
		}
	}
	if strings.Contains(body, "%!") {
		t.Fatalf("breach admin email has a formatting error: %s", body)
	}
}
