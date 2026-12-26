package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTestLogger(t *testing.T) *Logger {
	t.Helper()
	dir := t.TempDir()
	lg, err := NewLogger(dir, "text")
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	return lg
}

func TestNewLogger_Text(t *testing.T) {
	dir := t.TempDir()
	lg, err := NewLogger(dir, "text")
	if err != nil {
		t.Fatalf("NewLogger(text): %v", err)
	}
	if lg == nil {
		t.Fatal("NewLogger returned nil")
	}
}

func TestNewLogger_JSON(t *testing.T) {
	dir := t.TempDir()
	lg, err := NewLogger(dir, "json")
	if err != nil {
		t.Fatalf("NewLogger(json): %v", err)
	}
	if lg == nil {
		t.Fatal("NewLogger returned nil")
	}
}

func TestLogAuditSyncPersistsEvent(t *testing.T) {
	dir := t.TempDir()
	logger, err := NewLogger(dir, "json")
	if err != nil {
		t.Fatal(err)
	}
	if err := logger.LogAuditSync("root", "admin.restore_verified", "primary_admin", "server", map[string]interface{}{"recovery_ref": "0123456789ab"}); err != nil {
		t.Fatalf("LogAuditSync: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"admin.restore_verified on primary_admin"`) || !strings.Contains(string(data), `"recovery_ref":"0123456789ab"`) {
		t.Fatalf("audit log does not contain the recovery event: %s", data)
	}
}

func TestLogAuditSourceOnceDeduplicatesRequestCompletion(t *testing.T) {
	dir := t.TempDir()
	logger, err := NewLogger(dir, "json")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	details := map[string]interface{}{"request_id": "request-123", "subject_id": "subject-456", "status": "completed"}
	for range 2 {
		if err := logger.LogAuditSourceOnce("subject-456", "compliance.data_deletion_completed", "user_data_request", "scheduler", "request-123", details); err != nil {
			t.Fatalf("append idempotent deletion audit: %v", err)
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if count := strings.Count(string(data), `"request_id":"request-123"`); count != 1 {
		t.Fatalf("request completion audit count = %d, want one: %s", count, data)
	}
}

func TestLogAuditSourceOnceSurvivesAuditRotation(t *testing.T) {
	dir := t.TempDir()
	logger, err := NewLogger(dir, "json")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	details := map[string]interface{}{"request_id": "request-rotation-123", "subject_id": "subject-456", "status": "completed"}
	if err := logger.LogAuditSourceOnce("subject-456", "compliance.data_deletion_completed", "user_data_request", "scheduler", "request-rotation-123", details); err != nil {
		t.Fatalf("append deletion audit: %v", err)
	}
	if err := logger.RotateLogs(time.Date(2026, time.December, 26, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("rotate audit log: %v", err)
	}
	if err := logger.LogAuditSourceOnce("subject-456", "compliance.data_deletion_completed", "user_data_request", "scheduler", "request-rotation-123", details); err != nil {
		t.Fatalf("retry deletion audit after rotation: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "request-rotation-123") {
		t.Fatalf("rotation retry appended a duplicate audit event: %s", data)
	}
	index, err := os.ReadFile(filepath.Join(dir, "audit.log.ids"))
	if err != nil || !strings.Contains(string(index), "request-rotation-123") {
		t.Fatalf("rotated request ID missing from idempotency index: %s, err=%v", index, err)
	}
}

func TestRotateLogsUsesDailyWeeklyAndMonthlyDefaults(t *testing.T) {
	logger := newTestLogger(t)
	t.Cleanup(func() { _ = logger.Close() })
	logger.LogAccess("GET", "/", 200, time.Millisecond, "127.0.0.1", "test")
	logger.LogInfo("test", "server")
	logger.LogError("test", "error", nil)
	logger.LogAudit("admin", "test", "resource", nil)
	logger.LogSecurity("test", "security", "127.0.0.1", nil)

	if err := logger.RotateLogs(time.Date(2026, time.December, 6, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("RotateLogs() error = %v", err)
	}
	for _, name := range []string{"server.log", "error.log", "audit.log", "security.log"} {
		info, err := os.Stat(filepath.Join(logger.logDir, name))
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if info.Size() != 0 {
			t.Errorf("%s size = %d after scheduled rotation, want 0", name, info.Size())
		}
	}
	accessInfo, err := os.Stat(filepath.Join(logger.logDir, "access.log"))
	if err != nil {
		t.Fatalf("stat access.log: %v", err)
	}
	if accessInfo.Size() == 0 {
		t.Error("access.log rotated outside its monthly schedule")
	}
}

func TestNewLogger_CreatesDirectory(t *testing.T) {
	base := t.TempDir()
	dir := base + "/subdir/logs"
	_, err := NewLogger(dir, "text")
	if err != nil {
		t.Fatalf("NewLogger with nested dir: %v", err)
	}
}

func TestLogAccess_NoPanic(t *testing.T) {
	lg := newTestLogger(t)
	lg.LogAccess("GET", "/test", 200, 10*time.Millisecond, "127.0.0.1", "test-agent")
}

func TestLogAccessIncludesTorCircuitIdentity(t *testing.T) {
	logger := newTestLogger(t)
	t.Cleanup(func() { _ = logger.Close() })
	logger.LogAccess("GET", "/", 200, time.Millisecond, "127.0.0.1", "test-agent", 42)
	content, err := os.ReadFile(filepath.Join(logger.logDir, "access.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "tor:42") {
		t.Fatalf("access log did not include Tor circuit identity: %s", content)
	}
}

func TestRedactOneShotTokenPath(t *testing.T) {
	tests := map[string]string{
		"/server/auth/verify/secret-token":                "/server/auth/verify/[redacted]",
		"/server/auth/verify-admin/secret-token":          "/server/auth/verify-admin/[redacted]",
		"/api/v1/server/auth/password/reset/secret-token": "/api/v1/server/auth/password/reset/[redacted]",
		"/server/auth/invite/user/secret-token":           "/server/auth/invite/user/[redacted]",
		"/server/auth/login":                              "/server/auth/login",
		"/users/public-profile":                           "/users/public-profile",
	}
	for input, expected := range tests {
		if got := redactOneShotTokenPath(input); got != expected {
			t.Errorf("redactOneShotTokenPath(%q) = %q, want %q", input, got, expected)
		}
	}
}

func TestLogError_NilError(t *testing.T) {
	lg := newTestLogger(t)
	lg.LogError("component", "some error message", nil)
}

func TestLogError_WithError(t *testing.T) {
	lg := newTestLogger(t)
	lg.LogError("component", "something failed", errors.New("disk full"))
}

func TestLogWarnWritesWarningToServerLog(t *testing.T) {
	dir := t.TempDir()
	lg, err := NewLogger(dir, "text")
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	lg.LogWarn("scheduler", "scheduled task failed")
	if err := lg.Close(); err != nil {
		t.Fatalf("Close logger: %v", err)
	}
	content, err := os.ReadFile(filepath.Join(dir, "server.log"))
	if err != nil {
		t.Fatalf("read server log: %v", err)
	}
	if !strings.Contains(string(content), "[warn] [scheduler] scheduled task failed") {
		t.Fatalf("server log did not contain warning entry: %s", content)
	}
}

func TestLogAudit_NoPanic(t *testing.T) {
	lg := newTestLogger(t)
	lg.LogAudit("user-1", "delete", "post/42", map[string]interface{}{"reason": "spam"})
}

func TestLogAudit_NilDetails(t *testing.T) {
	lg := newTestLogger(t)
	lg.LogAudit("user-1", "login", "session", nil)
}

func TestLogSecurity_NoPanic(t *testing.T) {
	lg := newTestLogger(t)
	lg.LogSecurity("brute-force", "too many login attempts", "1.2.3.4", map[string]interface{}{"attempts": 5})
}

func TestLogSecurity_NilDetails(t *testing.T) {
	lg := newTestLogger(t)
	lg.LogSecurity("csrf", "csrf token mismatch", "::1", nil)
}

func TestLogInfo_NoPanic(t *testing.T) {
	lg := newTestLogger(t)
	lg.LogInfo("server", "server started")
}

func TestLogDebug_NoPanic(t *testing.T) {
	lg := newTestLogger(t)
	lg.LogDebug("router", "request matched", map[string]interface{}{"route": "/api/v1/users"})
}

func TestLogDebug_NilDetails(t *testing.T) {
	lg := newTestLogger(t)
	lg.LogDebug("router", "request matched", nil)
}

func TestWriteLog_JSONFormat(t *testing.T) {
	dir := t.TempDir()
	lg, err := NewLogger(dir, "json")
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	// Exercises the json branch in writeLog
	lg.LogInfo("test", "json log entry")
	lg.LogError("test", "json error entry", errors.New("err"))
}

func TestWriteLog_TextFormatWithComponent(t *testing.T) {
	lg := newTestLogger(t)
	// Component present path
	lg.LogInfo("mycomponent", "hello")
}

func TestWriteLog_TextFormatNoComponent(t *testing.T) {
	lg := newTestLogger(t)
	entry := LogEntry{
		Level:   "info",
		Message: "no component",
	}
	lg.writeLog(lg.serverLog, entry)
}

func TestLoggingMiddleware_200(t *testing.T) {
	lg := newTestLogger(t)
	handler := LoggingMiddleware(lg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/test", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rr.Code)
	}
}

func TestLoggingMiddleware_404(t *testing.T) {
	lg := newTestLogger(t)
	handler := LoggingMiddleware(lg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))

	req := httptest.NewRequest("GET", "/missing", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rr.Code)
	}
}

func TestLoggingMiddleware_XForwardedFor(t *testing.T) {
	lg := newTestLogger(t)
	var capturedReq *http.Request
	handler := LoggingMiddleware(lg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedReq = r
	}))

	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("X-Forwarded-For", "10.0.0.1")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	_ = capturedReq
}

func TestLoggingMiddleware_XRealIP(t *testing.T) {
	lg := newTestLogger(t)
	handler := LoggingMiddleware(lg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))

	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("X-Real-IP", "192.168.1.100")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
}

func TestNewLogger_InvalidDir(t *testing.T) {
	// A path that cannot be created (parent is a file, not a dir)
	base := t.TempDir()
	// Create a file where the log subdir should go
	if err := os.WriteFile(base+"/blocker", []byte("x"), 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	// logDir is base/blocker/logs — blocker is a file, MkdirAll will fail
	_, err := NewLogger(base+"/blocker/logs", "text")
	if err == nil {
		t.Error("NewLogger should fail when log directory cannot be created")
	}
}

func TestOpenLogFile_Failure(t *testing.T) {
	// Pass a path whose parent directory does not exist
	_, err := openLogFile("/nonexistent/path/that/cannot/exist/file.log")
	if err == nil {
		t.Error("openLogFile should fail when parent directory does not exist")
	}
}

func TestGetClientIPFromRequest_NoHeader(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	// RemoteAddr has host:port form — SplitHostPort should succeed and strip port
	req.RemoteAddr = "10.0.0.1:9999"
	ip := getClientIPFromRequest(req)
	if ip != "10.0.0.1" {
		t.Errorf("getClientIPFromRequest = %q, want 10.0.0.1", ip)
	}
}

func TestGetClientIPFromRequest_BareAddr(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	// No port — SplitHostPort fails, should return raw addr
	req.RemoteAddr = "10.0.0.2"
	ip := getClientIPFromRequest(req)
	if ip != "10.0.0.2" {
		t.Errorf("getClientIPFromRequest bare = %q, want 10.0.0.2", ip)
	}
}

func TestResponseWriter_WriteHeader(t *testing.T) {
	rr := httptest.NewRecorder()
	rw := &responseWriter{ResponseWriter: rr, statusCode: http.StatusOK}
	rw.WriteHeader(http.StatusTeapot)
	if rw.statusCode != http.StatusTeapot {
		t.Errorf("statusCode = %d, want %d", rw.statusCode, http.StatusTeapot)
	}
	if rr.Code != http.StatusTeapot {
		t.Errorf("recorder code = %d, want %d", rr.Code, http.StatusTeapot)
	}
}

// TestNewLogger_AccessLogBlocked exercises the branch where access.log cannot be opened.
func TestNewLogger_AccessLogBlocked(t *testing.T) {
	base := t.TempDir()
	// Create access.log as a directory so os.OpenFile fails.
	if err := os.MkdirAll(base+"/access.log", 0755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	_, err := NewLogger(base, "text")
	if err == nil {
		t.Error("NewLogger should fail when access.log cannot be opened")
	}
}

// TestNewLogger_ServerLogBlocked exercises the branch where server.log cannot be opened.
func TestNewLogger_ServerLogBlocked(t *testing.T) {
	base := t.TempDir()
	// Create server.log as a directory so os.OpenFile fails.
	if err := os.MkdirAll(base+"/server.log", 0755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	_, err := NewLogger(base, "text")
	if err == nil {
		t.Error("NewLogger should fail when server.log cannot be opened")
	}
}

// TestNewLogger_ErrorLogBlocked exercises the branch where error.log cannot be opened.
func TestNewLogger_ErrorLogBlocked(t *testing.T) {
	base := t.TempDir()
	// Create error.log as a directory so os.OpenFile fails.
	if err := os.MkdirAll(base+"/error.log", 0755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	_, err := NewLogger(base, "text")
	if err == nil {
		t.Error("NewLogger should fail when error.log cannot be opened")
	}
}

// TestNewLogger_AuditLogBlocked exercises the branch where audit.log cannot be opened.
func TestNewLogger_AuditLogBlocked(t *testing.T) {
	base := t.TempDir()
	// Create audit.log as a directory so os.OpenFile fails.
	if err := os.MkdirAll(base+"/audit.log", 0755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	_, err := NewLogger(base, "text")
	if err == nil {
		t.Error("NewLogger should fail when audit.log cannot be opened")
	}
}

// TestNewLogger_SecurityLogBlocked exercises the branch where security.log cannot be opened.
func TestNewLogger_SecurityLogBlocked(t *testing.T) {
	base := t.TempDir()
	// Create security.log as a directory so os.OpenFile fails.
	if err := os.MkdirAll(base+"/security.log", 0755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	_, err := NewLogger(base, "text")
	if err == nil {
		t.Error("NewLogger should fail when security.log cannot be opened")
	}
}
