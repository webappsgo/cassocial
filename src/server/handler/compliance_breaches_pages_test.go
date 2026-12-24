package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestAdminBreachPagesRenderFormsAndAggregateDetails(t *testing.T) {
	rt := newTestRouter(t)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	deadline, err := store.CalculateBreachNotifyDeadline(now, store.SeverityHigh, nil)
	if err != nil {
		t.Fatal(err)
	}
	breach, err := rt.db.CreateBreach(context.Background(), store.CreateBreachInput{
		ID: "page-breach-test", Severity: store.SeverityHigh, Type: "data_exposure", Summary: "Page rendering test",
		Description: "Internal description", OccurredAt: now.Add(-time.Hour), DiscoveredAt: now,
		DetectedBy: "admin-test", DetectionMethod: "manual", AffectedData: []string{"email"}, AffectedCount: 4,
		Compliance: []string{"gdpr"}, NotifyDeadline: deadline, Actor: "admin-test", At: now,
	})
	if err != nil {
		t.Fatalf("create breach: %v", err)
	}
	list := httptest.NewRecorder()
	rt.serveAdminBreaches(list, httptest.NewRequest(http.MethodGet, "/", nil))
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), `name="affected_data"`) || !strings.Contains(list.Body.String(), breach.ID) || !strings.Contains(list.Body.String(), `value="automated"`) || !strings.Contains(list.Body.String(), `name="trigger"`) {
		t.Fatalf("breach list page = %d, body=%s", list.Code, list.Body.String())
	}
	detailRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	detailRequest.SetPathValue("breach_id", breach.ID)
	detail := httptest.NewRecorder()
	rt.serveAdminBreach(detail, detailRequest)
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), "Page rendering test") || !strings.Contains(detail.Body.String(), "Affected summary") || !strings.Contains(detail.Body.String(), "Eligible for notification: 0") || !strings.Contains(detail.Body.String(), "Detected") || !strings.Contains(detail.Body.String(), "High") {
		t.Fatalf("breach detail page = %d, body=%s", detail.Code, detail.Body.String())
	}
}

func TestAdminBreachFormRequiresAndUsesAutomatedDetectorID(t *testing.T) {
	rt := newTestRouter(t)
	actor := "admin-breach-form-test"
	form := url.Values{
		"severity": {"high"}, "type": {"unauthorized_access"}, "summary": {"Detector report"},
		"description": {"Internal details"}, "occurred_at": {"2026-12-24T10:00"}, "discovered_at": {"2026-12-24T11:00"},
		"affected_data": {"email"}, "detection_method": {"automated"}, "trigger": {"brute_force"},
	}
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, actor))
	response := httptest.NewRecorder()
	rt.createAdminBreachForm(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("automated breach form response = %d, body=%s", response.Code, response.Body.String())
	}
	breaches, err := rt.db.ListBreaches(store.BreachListFilter{Limit: 10})
	if err != nil || len(breaches) != 1 || breaches[0].DetectionMethod != "automated" {
		t.Fatalf("automated breach form record = %#v, %v", breaches, err)
	}
	breach, err := rt.db.GetBreach(breaches[0].ID)
	if err != nil || len(breach.Timeline) != 1 || breach.Timeline[0].Details["trigger"] != "brute_force" {
		t.Fatalf("automated breach form trigger = %#v, %v", breach, err)
	}
	form.Set("trigger", "invalid_detector")
	request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, actor))
	response = httptest.NewRecorder()
	rt.createAdminBreachForm(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid automated detector response = %d, want 422", response.Code)
	}
}
