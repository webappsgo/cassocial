package handler

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBrowserReportsContracts(t *testing.T) {
	rt := newTestRouter(t)
	for name, media := range map[string]string{
		"csp": "application/csp-report", "nel": "application/reports+json", "deprecation": "application/reports+json",
		"intervention": "application/reports+json", "crash": "application/reports+json", "default": "application/reports+json", "error": "application/json",
	} {
		t.Run(name, func(t *testing.T) {
			body := `{}`
			if name == "csp" {
				body = `{"csp-report":{"blocked-uri":"https://cdn.example/a?token=bad","violated-directive":"script-src"}}`
			}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/"+name, strings.NewReader(body))
			req.Header.Set("Content-Type", media)
			req.RemoteAddr = "192.0.2." + map[string]string{"csp": "11", "nel": "12", "deprecation": "13", "intervention": "14", "crash": "15", "default": "16", "error": "17"}[name] + ":1234"
			rr := httptest.NewRecorder()
			rt.handleBrowserReport(rr, req)
			if rr.Code != http.StatusNoContent || rr.Body.Len() != 0 {
				t.Fatalf("report response = %d %q, want empty 204", rr.Code, rr.Body.String())
			}
		})
	}
	for _, test := range []struct {
		path, media string
		want        int
	}{
		{"unknown", "application/json", http.StatusNotFound}, {"error", "text/plain", http.StatusUnsupportedMediaType},
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/"+test.path, strings.NewReader(`{}`))
		req.Header.Set("Content-Type", test.media)
		rr := httptest.NewRecorder()
		rt.handleBrowserReport(rr, req)
		if rr.Code != test.want {
			t.Errorf("%s status=%d, want %d", test.path, rr.Code, test.want)
		}
	}
}

func TestBrowserReportCSPLogSanitizesAndRetainsIP(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Web.CSP.ReportsEnabled = true
	rt.cfg.Web.CSP.ReportsSampleRate = 1
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/csp", strings.NewReader(`{"csp-report":{"blocked-uri":"https://cdn.example/a?token=private","violated-directive":"script-src","unknown":"drop"}}`))
	request.Header.Set("Content-Type", "application/csp-report")
	request.RemoteAddr = "198.51.100.33:4444"
	rr := httptest.NewRecorder()
	rt.handleBrowserReport(rr, request)
	data, err := os.ReadFile(filepath.Join(rt.cfg.LogDir, "security.log"))
	if err != nil {
		t.Fatal(err)
	}
	logText := string(data)
	for _, forbidden := range []string{"private", "token=", "unknown"} {
		if strings.Contains(logText, forbidden) {
			t.Errorf("security log contains %q: %s", forbidden, logText)
		}
	}
	if !strings.Contains(logText, "198.51.100.33") {
		t.Errorf("security log did not retain the client IP: %s", logText)
	}
	if !strings.Contains(logText, "security.csp_violation") || !strings.Contains(logText, "blocked-uri") {
		t.Errorf("CSP event missing from security log: %s", logText)
	}
}

func TestBrowserReportTokenBucketRefillsAndLimits(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Web.Reports.RateLimitPerIPBurst = 2
	rt.cfg.Web.Reports.RateLimitPerMinute = 60
	now := time.Now()
	ip := "203.0.113.201"
	first := rt.allowBrowserReport(ip, now)
	second := rt.allowBrowserReport(ip, now)
	third := rt.allowBrowserReport(ip, now)
	if !first || !second || third {
		t.Fatal("bucket did not enforce its burst capacity")
	}
	if !rt.allowBrowserReport(ip, now.Add(2*time.Second)) {
		t.Fatal("bucket did not refill continuously")
	}
}
