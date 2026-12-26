package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestComplianceReportRoutesAreRegistered(t *testing.T) {
	rt := newTestRouter(t)
	rt.SetupRoutes()
	want := map[string]bool{
		"GET /api/v1/server/administration/compliance":                    false,
		"GET /api/v1/server/administration/compliance/standards":          false,
		"PATCH /api/v1/server/administration/compliance/standards":        false,
		"POST /api/v1/server/administration/compliance/report":            false,
		"GET /api/v1/server/administration/compliance/report/{report_id}": false,
	}
	for _, route := range rt.routeRegistry.List() {
		if _, ok := want[route.Method+" "+route.Path]; ok {
			want[route.Method+" "+route.Path] = true
			if route.Auth != "operator" {
				t.Errorf("route %s %s auth = %q, want operator", route.Method, route.Path, route.Auth)
			}
		}
	}
	for route, registered := range want {
		if !registered {
			t.Errorf("route %s is not registered", route)
		}
	}
}

func TestComplianceReportQueuesProcessesAndReturnsImmutableSnapshot(t *testing.T) {
	rt := newTestRouter(t)
	rt.SetupRoutes()
	rt.cfg.Server.Compliance.GDPR = true
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"standard":"gdpr"}`))
	request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, "report-admin"))
	queued := httptest.NewRecorder()
	rt.createComplianceReportAPI(queued, request)
	if queued.Code != http.StatusAccepted {
		t.Fatalf("queue report status = %d, body=%s", queued.Code, queued.Body.String())
	}
	var accepted struct {
		Data struct {
			ReportID string `json:"report_id"`
		} `json:"data"`
	}
	if err := json.NewDecoder(queued.Body).Decode(&accepted); err != nil || accepted.Data.ReportID == "" {
		t.Fatalf("queued report response = %#v, err=%v", accepted, err)
	}
	conflict := httptest.NewRecorder()
	conflictRequest := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"standard":"hipaa"}`))
	conflictRequest = conflictRequest.WithContext(context.WithValue(conflictRequest.Context(), server.ContextKeyUserID, "report-admin"))
	rt.createComplianceReportAPI(conflict, conflictRequest)
	if conflict.Code != http.StatusConflict {
		t.Fatalf("concurrent report status = %d, body=%s", conflict.Code, conflict.Body.String())
	}
	pending := httptest.NewRecorder()
	pendingRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	pendingRequest.SetPathValue("report_id", accepted.Data.ReportID)
	rt.getComplianceReportAPI(pending, pendingRequest)
	if pending.Code != http.StatusAccepted {
		t.Fatalf("queued report status response = %d, body=%s", pending.Code, pending.Body.String())
	}
	if err := rt.ProcessComplianceReports(); err != nil {
		t.Fatalf("process compliance report: %v", err)
	}
	ready := httptest.NewRecorder()
	rt.getComplianceReportAPI(ready, pendingRequest)
	if ready.Code != http.StatusOK || !strings.Contains(ready.Body.String(), `"generated_at"`) || !strings.Contains(ready.Body.String(), `"gdpr":`) {
		t.Fatalf("ready report response = %d, body=%s", ready.Code, ready.Body.String())
	}
	report, err := rt.db.GetComplianceReport(context.Background(), accepted.Data.ReportID)
	if err != nil || report.State != store.ComplianceReportReady || report.SHA256 == "" || report.AuditPending {
		t.Fatalf("persisted report = %#v, err=%v", report, err)
	}
	if _, err := rt.db.CompleteComplianceReport(context.Background(), report.ID, []byte(`{"changed":true}`), report.ReadyAt.Add(time.Second)); !errors.Is(err, store.ErrComplianceReportConflict) {
		t.Fatalf("second snapshot write error = %v", err)
	}
}

func TestComplianceReportDisabledStandardHasNullScoreAndNoFindings(t *testing.T) {
	rt := newTestRouter(t)
	rt.SetupRoutes()
	snapshot := rt.evaluateComplianceReport("report-disabled", "gdpr", time.Now().UTC())
	if len(snapshot.Standards) != 1 || snapshot.Standards[0] != "gdpr" || snapshot.Scores["gdpr"].Score != nil || snapshot.Scores["gdpr"].Pass != 0 || len(snapshot.Findings) != 0 {
		t.Fatalf("disabled standard report = %#v", snapshot)
	}
}

func TestComplianceEncryptionControlDoesNotInferRecordEncryptionFromKey(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.Security.EncryptionKey = make([]byte, 32)
	status, evidence := rt.assessComplianceControl(complianceControlDefinition{check: "encryption"})
	if status != "partial" || !strings.Contains(evidence, "encrypted_records=not_runtime_checked") {
		t.Fatalf("encryption assessment = %q, %q", status, evidence)
	}
}

func TestComplianceVulnerabilityControlRequiresCVEAndTrivyData(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.DataDir = t.TempDir()
	rt.cfg.Server.Scheduler.Tasks = map[string]config.SchedulerTaskConfig{"cve_update": {Enabled: true}}
	markerPath := filepath.Join(rt.cfg.DataDir, "security", "cve", ".last_updated")
	if err := os.MkdirAll(filepath.Dir(markerPath), 0700); err != nil {
		t.Fatalf("create CVE data directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(markerPath), "nvd.json"), []byte("{}"), 0600); err != nil {
		t.Fatalf("write CVE data file: %v", err)
	}
	if err := os.WriteFile(markerPath, []byte(time.Now().UTC().Format(time.RFC3339)), 0600); err != nil {
		t.Fatalf("write CVE update marker: %v", err)
	}
	status, evidence := rt.assessComplianceControl(complianceControlDefinition{check: "cve"})
	if status != "fail" || evidence != "data.trivy.enabled=false" {
		t.Fatalf("CVE control without Trivy = %q, %q", status, evidence)
	}
}

func TestComplianceStandardsAPIAndNoJavaScriptForm(t *testing.T) {
	rt := newTestRouter(t)
	rt.SetupRoutes()
	request := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"standard":"gdpr","enabled":true}`))
	request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, "report-admin"))
	response := httptest.NewRecorder()
	rt.patchComplianceStandardAPI(response, request)
	if response.Code != http.StatusOK || !rt.cfg.Server.Compliance.GDPR {
		t.Fatalf("enable standard status=%d enabled=%t body=%s", response.Code, rt.cfg.Server.Compliance.GDPR, response.Body.String())
	}
	form := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("standard=gdpr&enabled=false"))
	form.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	form = form.WithContext(context.WithValue(form.Context(), server.ContextKeyUserID, "report-admin"))
	formResponse := httptest.NewRecorder()
	rt.updateAdminComplianceStandardForm(formResponse, form)
	if formResponse.Code != http.StatusSeeOther || rt.cfg.Server.Compliance.GDPR {
		t.Fatalf("disable standard form status=%d enabled=%t body=%s", formResponse.Code, rt.cfg.Server.Compliance.GDPR, formResponse.Body.String())
	}
	invalid := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("standard=unknown&enabled=true"))
	invalid.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	invalidResponse := httptest.NewRecorder()
	rt.updateAdminComplianceStandardForm(invalidResponse, invalid)
	if invalidResponse.Code != http.StatusSeeOther || invalidResponse.Header().Get("Location") != "/server/administration/compliance?error=standard" {
		t.Fatalf("invalid standard form status=%d location=%q", invalidResponse.Code, invalidResponse.Header().Get("Location"))
	}
}

func TestAdminComplianceDashboardRendersAllSectionsWithoutJavaScript(t *testing.T) {
	rt := newTestRouter(t)
	rt.SetupRoutes()
	rt.cfg.Server.Compliance.GDPR = true
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	rt.serveAdminComplianceDashboard(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("dashboard status=%d body=%s", response.Code, response.Body.String())
	}
	for _, expected := range []string{"Compliance dashboard", "Enabled standards", "Compliance score", "Issues", "Pending data requests", "Breach log", "Reports", "Upcoming", `method="post"`} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("dashboard is missing %q", expected)
		}
	}
}

func TestAdminComplianceReportConflictShowsLocalizedMessage(t *testing.T) {
	rt := newTestRouter(t)
	if _, err := rt.db.CreateComplianceReport(context.Background(), "gdpr", "report-admin", time.Now().UTC()); err != nil {
		t.Fatalf("create active report: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("standard=gdpr"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, "report-admin"))
	response := httptest.NewRecorder()
	rt.createAdminComplianceReportForm(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "A compliance report is already being generated") {
		t.Fatalf("report conflict response=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAdminComplianceReportDownloadHeadersAndPendingRetry(t *testing.T) {
	rt := newTestRouter(t)
	queued, err := rt.db.CreateComplianceReport(context.Background(), "gdpr", "report-admin", time.Now().UTC())
	if err != nil {
		t.Fatalf("create report: %v", err)
	}
	pendingRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	pendingRequest.SetPathValue("report_id", queued.ID)
	pending := httptest.NewRecorder()
	rt.downloadAdminComplianceReport(pending, pendingRequest)
	if pending.Code != http.StatusAccepted || pending.Header().Get("Retry-After") == "" || pending.Body.Len() != 0 {
		t.Fatalf("pending download status=%d headers=%v body=%s", pending.Code, pending.Header(), pending.Body.String())
	}
	if err := rt.ProcessComplianceReports(); err != nil {
		t.Fatalf("process report: %v", err)
	}
	ready := httptest.NewRecorder()
	rt.downloadAdminComplianceReport(ready, pendingRequest)
	if ready.Code != http.StatusOK || ready.Header().Get("Content-Type") != "application/json" || ready.Header().Get("Cache-Control") != "no-store" || !strings.Contains(ready.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("ready download status=%d headers=%v body=%s", ready.Code, ready.Header(), ready.Body.String())
	}
}

func TestComplianceReportControlIDsAndScoreRounding(t *testing.T) {
	if got := complianceControlID("pci_dss", "Password policy"); got != "pci_dss/password-policy" {
		t.Fatalf("control ID = %q", got)
	}
	for _, test := range []struct {
		name        string
		counts      map[string]int
		denominator int
		want        int
	}{
		{name: "half rounds up", counts: map[string]int{"pass": 1, "partial": 1}, denominator: 2, want: 75},
		{name: "one half rounds up", counts: map[string]int{"partial": 1}, denominator: 1, want: 50},
	} {
		got := (100*(2*test.counts["pass"]+test.counts["partial"]) + test.denominator) / (2 * test.denominator)
		if got != test.want {
			t.Errorf("%s score = %d, want %d", test.name, got, test.want)
		}
	}
	if got := complianceEvidenceSource(complianceControlRows[0]); got != "Compliance-Specific Behaviors" {
		t.Fatalf("control evidence source = %q", got)
	}
	breach := complianceControlDefinition{kind: "server_operator", detail: `72-hour alert system; the server supplies breach records; the notification of the regulator remains the operator's`}
	if got := complianceEvidenceSource(breach); got != "Breach Management" {
		t.Fatalf("breach evidence source = %q", got)
	}
	if got := complianceRemediation(complianceControlDefinition{label: "Breach notification", kind: "server_operator", detail: breach.detail}); strings.Contains(got, "notification of the regulator") {
		t.Fatalf("breach remediation includes operator text: %q", got)
	}
}
