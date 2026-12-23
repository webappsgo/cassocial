package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/server/service"
)

func seedAdminSecurityReport(t *testing.T, rt *Router, id string) {
	t.Helper()
	if err := rt.db.EnsurePublicSecuritySchema(); err != nil {
		t.Fatalf("ensure public security schema: %v", err)
	}
	if err := rt.db.StoreSecurityReport(id, 1, "high", "api", "aes-256-gcm", []byte("ciphertext"), nil, "en", "no", "", false, strings.Repeat("a", 64), time.Now().UTC()); err != nil {
		t.Fatalf("seed security report: %v", err)
	}
}

func TestUpdateAdminSecurityReportAPIUsesSharedUpdateContract(t *testing.T) {
	rt := newTestRouter(t)
	seedAdminSecurityReport(t, rt, "sec_1234567890abcdef")
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/security/reports/sec_1234567890abcdef", strings.NewReader(`{"status":"triaged","researcher_comment":"Reviewed"}`))
	request.SetPathValue("tracking_id", "sec_1234567890abcdef")
	response := httptest.NewRecorder()
	rt.updateAdminSecurityReportAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("PATCH status = %d, body %s", response.Code, response.Body.String())
	}
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Status            string `json:"status"`
			Severity          string `json:"severity"`
			ResearcherComment string `json:"researcher_comment"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode PATCH response: %v", err)
	}
	if !envelope.OK || envelope.Data.Status != "triaged" || envelope.Data.Severity != "high" || envelope.Data.ResearcherComment != "Reviewed" {
		t.Fatalf("PATCH response data = %#v", envelope)
	}
	report, err := rt.db.GetAdminSecurityReport("sec_1234567890abcdef")
	if err != nil {
		t.Fatalf("read updated report: %v", err)
	}
	if report.Status != "triaged" || report.ResearcherComment != "Reviewed" || report.Severity != "high" {
		t.Fatalf("stored report after PATCH = %#v", report)
	}
}

func TestListAdminSecurityReportsAPIUsesSpecPaginationWithoutBodies(t *testing.T) {
	rt := newTestRouter(t)
	for _, id := range []string{"sec_0000000000000001", "sec_0000000000000002", "sec_0000000000000003"} {
		seedAdminSecurityReport(t, rt, id)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/security/reports?page=2&limit=1", nil)
	response := httptest.NewRecorder()
	rt.listAdminSecurityReportsAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("list status = %d, body %s", response.Code, response.Body.String())
	}
	var envelope struct {
		OK         bool             `json:"ok"`
		Data       []map[string]any `json:"data"`
		Pagination struct {
			Page  int `json:"page"`
			Limit int `json:"limit"`
			Total int `json:"total"`
			Pages int `json:"pages"`
		} `json:"pagination"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode list response: %v", err)
	}
	if !envelope.OK || len(envelope.Data) != 1 || envelope.Pagination.Page != 2 || envelope.Pagination.Limit != 1 || envelope.Pagination.Total != 3 || envelope.Pagination.Pages != 3 {
		t.Fatalf("list response = %#v", envelope)
	}
	if strings.Contains(response.Body.String(), "ciphertext") || strings.Contains(response.Body.String(), "body_enc") {
		t.Fatalf("list response exposed encrypted report content: %s", response.Body.String())
	}
	for _, forbidden := range []string{"body_encrypted", "contact_encrypted", "researcher_comment", "researcher_language", "credit_name"} {
		if strings.Contains(response.Body.String(), forbidden) {
			t.Errorf("list response contains detail field %q: %s", forbidden, response.Body.String())
		}
	}
}

func TestGetAdminSecurityReportAPIDecryptsOnlyAuthorizedReportBody(t *testing.T) {
	rt := newTestRouter(t)
	secret, err := rt.db.GetOrCreatePublicSecret("installation_secret")
	if err != nil {
		t.Fatalf("get installation secret: %v", err)
	}
	defer wipeContactBytes(secret)
	plain := []byte(`{"summary":"Safe summary","details":"Sensitive vulnerability details"}`)
	ciphertext, algorithm, err := service.EncryptSecurityReportBody(rt.cfg.ConfigDir, secret, rt.cfg.Server.Security.EncryptionKey, plain)
	if err != nil {
		t.Fatalf("encrypt test report: %v", err)
	}
	if err := rt.db.EnsurePublicSecuritySchema(); err != nil {
		t.Fatalf("ensure public security schema: %v", err)
	}
	if err := rt.db.StoreSecurityReport("sec_1234567890abcdef", 1, "high", "api", algorithm, ciphertext, nil, "en", "no", "", false, strings.Repeat("a", 64), time.Now().UTC()); err != nil {
		t.Fatalf("store test report: %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/security/reports/sec_1234567890abcdef", nil)
	request.SetPathValue("tracking_id", "sec_1234567890abcdef")
	response := httptest.NewRecorder()
	rt.getAdminSecurityReportAPI(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Sensitive vulnerability details") {
		t.Fatalf("detail response status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestSecurityReportAPIIsRegisteredAndProtected(t *testing.T) {
	rt := newTestRouter(t)
	base := rt.authHandlers.apiBase + "/server/" + routeSegment(rt.cfg.Server.AdminPath, "administration") + "/security/reports"
	handler := rt.Handler()
	for _, test := range []struct {
		method string
		path   string
	}{
		{method: http.MethodGet, path: base},
		{method: http.MethodGet, path: base + "/sec_1234567890abcdef"},
		{method: http.MethodPatch, path: base + "/sec_1234567890abcdef"},
	} {
		request := httptest.NewRequest(test.method, test.path, strings.NewReader(`{"status":"triaged"}`))
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Errorf("unauthenticated %s %s status = %d, want 401; body %s", test.method, test.path, response.Code, response.Body.String())
		}
	}
}

func TestUpdateAdminSecurityReportAPIRejectsUnknownFieldsAndInvalidCVE(t *testing.T) {
	for _, test := range []struct {
		name string
		body string
		want int
	}{
		{name: "unknown field", body: `{"status":"triaged","body":"secret"}`, want: http.StatusBadRequest},
		{name: "invalid cve", body: `{"cve_id":"not-a-cve"}`, want: http.StatusUnprocessableEntity},
	} {
		t.Run(test.name, func(t *testing.T) {
			rt := newTestRouter(t)
			seedAdminSecurityReport(t, rt, "sec_1234567890abcdef")
			request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/security/reports/sec_1234567890abcdef", strings.NewReader(test.body))
			request.SetPathValue("tracking_id", "sec_1234567890abcdef")
			response := httptest.NewRecorder()
			rt.updateAdminSecurityReportAPI(response, request)
			if response.Code != test.want {
				t.Fatalf("PATCH status = %d, want %d; body %s", response.Code, test.want, response.Body.String())
			}
		})
	}
}
