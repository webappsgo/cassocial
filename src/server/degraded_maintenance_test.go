package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
)

func TestDegradedMaintenanceHandlerReturnsNoStore503(t *testing.T) {
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/anything", nil)
	DegradedMaintenanceHandler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusServiceUnavailable)
	}
	if recorder.Header().Get("Cache-Control") != "no-store" || recorder.Header().Get("Retry-After") != "60" {
		t.Fatalf("maintenance response headers = %#v", recorder.Header())
	}
	if recorder.Header().Get("Content-Security-Policy") == "" || recorder.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("security headers missing: %#v", recorder.Header())
	}
}

func TestStartupMaintenanceEmailTemplateUsesSafeFallback(t *testing.T) {
	configDir := t.TempDir()
	templateDir := filepath.Join(configDir, "template", "email")
	if err := os.MkdirAll(templateDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{ConfigDir: configDir}
	values := map[string]string{"reason": "database_connection", "attempts": "2"}
	fallback := "Default {reason} after {attempts}"
	if got := startupMaintenanceEmailBody(cfg, "self_healing_exhausted", fallback, values); got != fallback {
		t.Fatalf("missing override = %q, want fallback", got)
	}
	path := filepath.Join(templateDir, "self_healing_exhausted.txt")
	if err := os.WriteFile(path, []byte("Custom {reason}: {attempts}"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := startupMaintenanceEmailBody(cfg, "self_healing_exhausted", fallback, values); got != "Custom database_connection: 2" {
		t.Fatalf("custom override = %q", got)
	}
	if err := os.WriteFile(path, []byte("Invalid {unknown}"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := startupMaintenanceEmailBody(cfg, "self_healing_exhausted", fallback, values); got != fallback {
		t.Fatalf("invalid override = %q, want fallback", got)
	}
}

func TestStartupMaintenanceTimestampUsesLocaleAndConfiguredServerTimezone(t *testing.T) {
	t.Setenv("TZ", "Europe/Berlin")
	value := time.Date(2026, time.December, 21, 15, 4, 5, 0, time.UTC)
	if got, want := startupMaintenanceTimestamp(value, "en"), "December 21, 2026 at 16:04:05 CET"; got != want {
		t.Fatalf("English maintenance timestamp = %q, want %q", got, want)
	}
	if got, want := startupMaintenanceTimestamp(value, "de"), "21.12.2026 16:04:05 CET"; got != want {
		t.Fatalf("German maintenance timestamp = %q, want %q", got, want)
	}
}

func TestStartupMaintenanceEventsAreAuditedWhenExitEmailIsDisabled(t *testing.T) {
	logDir := t.TempDir()
	dataDir := t.TempDir()
	emailsSent := 0
	server := &Server{
		config: &config.Config{LogDir: logDir, DataDir: dataDir},
		startupMaintenanceSend: func([]string, string, string) error {
			emailsSent++
			return nil
		},
		startupMaintenance: &startupMaintenanceState{
			reason: "database_connection", since: time.Date(2026, time.December, 21, 15, 0, 0, 0, time.UTC),
		},
	}
	server.recordStartupMaintenanceEntered()
	server.recordStartupMaintenanceEntered()
	server.config.Server.Maintenance.Notify.OnExit = false
	server.recordStartupMaintenanceExited("self_healing", "healthy")
	server.recordStartupMaintenanceExited("self_healing", "healthy")
	audit, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(audit), "server.maintenance_entered") || !strings.Contains(string(audit), "server.maintenance_exited") {
		t.Fatalf("maintenance audit events missing: %s", audit)
	}
	if entered, exited := strings.Count(string(audit), "server.maintenance_entered"), strings.Count(string(audit), "server.maintenance_exited"); entered != 1 || exited != 1 {
		t.Fatalf("maintenance event counts = entered:%d exited:%d, want one each", entered, exited)
	}
	if emailsSent != 0 {
		t.Fatalf("recovery emails sent with notify.on_exit disabled = %d, want zero", emailsSent)
	}
}

func TestStartupMaintenanceEnteredEmailUsesOnlyAdminRecipientOnce(t *testing.T) {
	logDir, dataDir := t.TempDir(), t.TempDir()
	recipient := "admin@example.com"
	server := &Server{
		config: &config.Config{
			LogDir: logDir, DataDir: dataDir,
			Server: config.ServerConfig{
				Contact:     config.ContactConfig{Admin: config.ContactRoleConfig{Email: recipient}},
				Maintenance: config.MaintenanceConfig{Notify: config.MaintenanceNotifyConfig{OnEnter: true}},
			},
		},
		startupMaintenance: &startupMaintenanceState{
			reason: "database_connection", since: time.Now().UTC(),
		},
	}
	var deliveries [][]string
	server.startupMaintenanceSend = func(recipients []string, _, _ string) error {
		deliveries = append(deliveries, append([]string(nil), recipients...))
		return nil
	}
	server.recordStartupMaintenanceEntered()
	server.recordStartupMaintenanceEntered()
	if len(deliveries) != 1 || len(deliveries[0]) != 1 || deliveries[0][0] != recipient {
		t.Fatalf("maintenance email recipients = %#v, want only %q once", deliveries, recipient)
	}
	audit, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if count := strings.Count(string(audit), "server.maintenance_entered"); count != 1 {
		t.Fatalf("entry audit count = %d, want one", count)
	}
}

func TestOperatorRestartPersistsMaintenanceExitOnceWithDurationAndCause(t *testing.T) {
	logDir, dataDir := t.TempDir(), t.TempDir()
	since := time.Now().UTC().Add(-3 * time.Minute).Truncate(time.Second)
	cfg := &config.Config{LogDir: logDir, DataDir: dataDir}
	server := &Server{config: cfg, startupMaintenance: &startupMaintenanceState{
		reason: "database_connection", since: since, entered: true,
	}}
	if err := persistStartupMaintenanceState(cfg, server.startupMaintenance); err != nil {
		t.Fatal(err)
	}
	server.recordStartupMaintenanceExited("operator_restart", "healthy")
	server.recordStartupMaintenanceExited("operator_restart", "healthy")

	persisted, err := loadStartupMaintenanceState(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if persisted == nil || !persisted.exited || persisted.reason != "database_connection" || !persisted.since.Equal(since) {
		t.Fatalf("persisted maintenance state = %#v", persisted)
	}
	audit, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(audit); strings.Count(got, "server.maintenance_exited") != 1 || !strings.Contains(got, `"cause":"operator_restart"`) || !strings.Contains(got, `"reason":"database_connection"`) || !strings.Contains(got, `"duration":"`) {
		t.Fatalf("operator restart exit audit = %s", got)
	}
}

func TestOperatorRestartRecoveryEmailUsesOnlyAdminRecipientOnce(t *testing.T) {
	logDir, dataDir := t.TempDir(), t.TempDir()
	recipient := "admin@example.com"
	server := &Server{
		config: &config.Config{
			LogDir: logDir, DataDir: dataDir,
			Server: config.ServerConfig{
				Contact:     config.ContactConfig{Admin: config.ContactRoleConfig{Email: recipient}},
				Maintenance: config.MaintenanceConfig{Notify: config.MaintenanceNotifyConfig{OnExit: true}},
			},
		},
		startupMaintenance: &startupMaintenanceState{
			reason: "database_connection", since: time.Now().UTC().Add(-2 * time.Minute), entered: true,
		},
	}
	var deliveries [][]string
	var bodies []string
	server.startupMaintenanceSend = func(recipients []string, _, body string) error {
		deliveries = append(deliveries, append([]string(nil), recipients...))
		bodies = append(bodies, body)
		return nil
	}
	server.recordStartupMaintenanceExited("operator_restart", "healthy")
	server.recordStartupMaintenanceExited("operator_restart", "healthy")
	if len(deliveries) != 1 || len(deliveries[0]) != 1 || deliveries[0][0] != recipient {
		t.Fatalf("maintenance email recipients = %#v, want only %q once", deliveries, recipient)
	}
	if !strings.Contains(bodies[0], "operator_restart") || !strings.Contains(bodies[0], "Recovered at") {
		t.Fatalf("maintenance recovery email omitted event data: %q", bodies[0])
	}
	audit, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if count := strings.Count(string(audit), "server.maintenance_exited"); count != 1 {
		t.Fatalf("exit audit count = %d, want one", count)
	}
}

func TestStartupRecoveryExhaustedEmailUsesAdminRecipientOnceAndLocalizedSince(t *testing.T) {
	t.Setenv("TZ", "UTC")
	logDir, dataDir := t.TempDir(), t.TempDir()
	recipient := "admin@example.com"
	since := time.Date(2026, time.December, 21, 15, 4, 5, 0, time.UTC)
	server := &Server{
		config: &config.Config{
			LogDir: logDir, DataDir: dataDir,
			Server: config.ServerConfig{Contact: config.ContactConfig{Admin: config.ContactRoleConfig{Email: recipient}}},
		},
		startupMaintenance: &startupMaintenanceState{
			reason: "database_connection", since: since, attempts: 1, maxAttempt: 1,
		},
	}
	var deliveries [][]string
	var bodies []string
	server.startupMaintenanceSend = func(recipients []string, _, body string) error {
		deliveries = append(deliveries, append([]string(nil), recipients...))
		bodies = append(bodies, body)
		return nil
	}
	server.recordStartupRecoveryFailure()
	server.recordStartupRecoveryFailure()
	if len(deliveries) != 1 || len(deliveries[0]) != 1 || deliveries[0][0] != recipient {
		t.Fatalf("maintenance email recipients = %#v, want only %q once", deliveries, recipient)
	}
	if !strings.Contains(bodies[0], "December 21, 2026 at 15:04:05 UTC") {
		t.Fatalf("self-healing email did not use localized since timestamp: %q", bodies[0])
	}
	audit, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if count := strings.Count(string(audit), "server.self_healing_exhausted"); count != 1 {
		t.Fatalf("exhaustion audit count = %d, want one", count)
	}
}

func TestStartupMaintenanceHealthReportsRetryState(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	server := &Server{
		config: &config.Config{}, version: "test", startTime: now,
		startupMaintenance: &startupMaintenanceState{
			reason: "database_connection", since: now, interval: 30 * time.Second,
			attempts: 2, last: &now,
		},
	}
	recorder := httptest.NewRecorder()
	server.serveStartupMaintenance(recorder, httptest.NewRequest(http.MethodGet, "/server/healthz", nil))
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusServiceUnavailable)
	}
	if recorder.Header().Get("X-Maintenance-Reason") != "database_connection" || recorder.Header().Get("Retry-After") != "30" {
		t.Fatalf("maintenance headers = %#v", recorder.Header())
	}
	var body struct {
		Status      string            `json:"status"`
		Checks      map[string]string `json:"checks"`
		Maintenance struct {
			Reason      string `json:"reason"`
			SelfHealing struct {
				Enabled  bool `json:"enabled"`
				Attempts int  `json:"attempts"`
			} `json:"self_healing"`
		} `json:"maintenance"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode health response: %v", err)
	}
	if body.Status != "maintenance" || body.Checks["database"] != "error" || body.Maintenance.Reason != "database_connection" {
		t.Fatalf("health response = %#v", body)
	}
	if !body.Maintenance.SelfHealing.Enabled || body.Maintenance.SelfHealing.Attempts != 2 {
		t.Fatalf("self-healing state = %#v", body.Maintenance.SelfHealing)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(recorder.Body.Bytes(), &fields); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"project", "status", "version", "mode", "uptime", "maintenance", "checks"} {
		if _, ok := fields[key]; !ok {
			t.Errorf("health response is missing %q", key)
		}
	}
	for _, key := range []string{"go_version", "build", "cluster", "features", "stats", "timestamp"} {
		if _, ok := fields[key]; ok {
			t.Errorf("health response has undocumented field %q", key)
		}
	}
}

func TestStartupMaintenanceDispatchesAdminDashboardWithPublicSafeState(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	server := &Server{
		config: &config.Config{},
		startupMaintenance: &startupMaintenanceState{
			reason: "database_connection", since: now, interval: time.Second,
			attempts: 4, exhausted: true,
		},
		startupDashboard: func(w http.ResponseWriter, _ *http.Request, state StartupMaintenanceDashboardData) {
			if state.Reason != "database_connection" || state.Attempts != 4 || !state.Exhausted || !state.ContactMissing {
				t.Errorf("maintenance dashboard state = %#v", state)
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		},
	}
	server.config.Server.AdminPath = "administration"
	recorder := httptest.NewRecorder()
	server.serveStartupMaintenance(recorder, httptest.NewRequest(http.MethodGet, "/server/administration", nil))
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("maintenance dashboard status = %d, want %d", recorder.Code, http.StatusServiceUnavailable)
	}
	if recorder.Header().Get("X-Maintenance-Mode") != "true" || recorder.Header().Get("X-Maintenance-Reason") != "database_connection" {
		t.Fatalf("maintenance dashboard headers = %#v", recorder.Header())
	}
}

func TestStartupMaintenanceRecoveryStopsAfterConfiguredAttempts(t *testing.T) {
	server := &Server{
		config:             &config.Config{LogDir: t.TempDir()},
		startupMaintenance: &startupMaintenanceState{reason: "database_connection", interval: time.Second, maxAttempt: 1},
	}
	server.recordStartupRecoveryAttempt()
	server.recordStartupRecoveryFailure()
	server.recordStartupRecoveryFailure()
	if !server.startupAttemptLimitReached() {
		t.Fatal("retry limit was not marked exhausted")
	}
	server.startupMaintenance.mu.RLock()
	defer server.startupMaintenance.mu.RUnlock()
	if server.startupMaintenance.next != nil {
		t.Fatalf("next retry = %v, want nil after exhaustion", server.startupMaintenance.next)
	}
	audit, err := os.ReadFile(filepath.Join(server.config.LogDir, "audit.log"))
	if err != nil {
		t.Fatalf("read exhaustion audit log: %v", err)
	}
	if !strings.Contains(string(audit), "server.self_healing_exhausted") || !strings.Contains(string(audit), `"attempts":1`) || !strings.Contains(string(audit), `"reason":"database_connection"`) {
		t.Fatalf("self-healing exhaustion audit entry = %s", audit)
	}
	if count := strings.Count(string(audit), "server.self_healing_exhausted"); count != 1 {
		t.Fatalf("self-healing exhaustion audit events = %d, want 1", count)
	}
}

func TestStartupMaintenanceRetriesAndResumesAfterRecovery(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{
		httpServer:          &http.Server{Addr: listener.Addr().String(), Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })},
		degradedMaintenance: true,
		startupMaintenance:  &startupMaintenanceState{interval: time.Millisecond},
	}
	var attempts int
	recovered, err := server.StartStartupMaintenance(listener, nil, nil, func(context.Context) error {
		attempts++
		if attempts == 1 {
			return errors.New("database is still unavailable")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("startup maintenance: %v", err)
	}
	if !recovered || attempts != 2 {
		t.Fatalf("recovered = %v, attempts = %d; want true and 2", recovered, attempts)
	}
}

func TestDegradedMaintenanceServerServesRestrictedHandlerWithoutScheduler(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{
		httpServer:          &http.Server{Addr: listener.Addr().String(), Handler: DegradedMaintenanceHandler()},
		degradedMaintenance: true,
	}
	serviceSignals := make(chan os.Signal)
	done := make(chan error, 1)
	go func() { done <- server.StartWithListenersAndSignals(listener, nil, serviceSignals) }()
	response, err := http.Get("http://" + listener.Addr().String() + "/anything")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("degraded server status = %d, want %d", response.StatusCode, http.StatusServiceUnavailable)
	}
	serviceSignals <- syscall.SIGTERM
	if err := <-done; err != nil {
		t.Fatalf("degraded server shutdown: %v", err)
	}
}
