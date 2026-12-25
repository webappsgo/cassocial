package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Logger provides structured logging capabilities
type Logger struct {
	rotateMu     sync.Mutex
	accessLog    *log.Logger
	serverLog    *log.Logger
	errorLog     *log.Logger
	auditLog     *log.Logger
	securityLog  *log.Logger
	format       string // text or json
	logDir       string
	files        []*os.File
	lastRotation map[string]string
}

// LogEntry represents a structured log entry
type LogEntry struct {
	Timestamp string                 `json:"timestamp"`
	Level     string                 `json:"level"`
	Component string                 `json:"component,omitempty"`
	Message   string                 `json:"message"`
	Error     string                 `json:"error,omitempty"`
	RequestID string                 `json:"request_id,omitempty"`
	UserID    string                 `json:"user_id,omitempty"`
	Source    string                 `json:"source,omitempty"`
	IP        string                 `json:"ip,omitempty"`
	Method    string                 `json:"method,omitempty"`
	Path      string                 `json:"path,omitempty"`
	Status    int                    `json:"status,omitempty"`
	Duration  int64                  `json:"duration_ms,omitempty"`
	Extra     map[string]interface{} `json:"extra,omitempty"`
}

// NewLogger creates a new logger instance
func NewLogger(logDir string, format string) (*Logger, error) {
	// Ensure log directory exists
	if err := os.MkdirAll(logDir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create log directory: %w", err)
	}

	// Open log files
	accessFile, err := openLogFile(filepath.Join(logDir, "access.log"))
	if err != nil {
		return nil, err
	}

	serverFile, err := openLogFile(filepath.Join(logDir, "server.log"))
	if err != nil {
		return nil, err
	}

	errorFile, err := openLogFile(filepath.Join(logDir, "error.log"))
	if err != nil {
		return nil, err
	}

	auditFile, err := openLogFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		return nil, err
	}

	securityFile, err := openLogFile(filepath.Join(logDir, "security.log"))
	if err != nil {
		return nil, err
	}

	return &Logger{
		accessLog:    log.New(accessFile, "", 0),
		serverLog:    log.New(serverFile, "", 0),
		errorLog:     log.New(errorFile, "", 0),
		auditLog:     log.New(auditFile, "", 0),
		securityLog:  log.New(securityFile, "", 0),
		format:       format,
		logDir:       logDir,
		files:        []*os.File{accessFile, serverFile, errorFile, auditFile, securityFile},
		lastRotation: make(map[string]string),
	}, nil
}

// RotateLogs applies the built-in default rotation schedule and size limit.
func (l *Logger) RotateLogs(now time.Time) error {
	l.rotateMu.Lock()
	defer l.rotateMu.Unlock()
	weekYear, weekNumber := now.ISOWeek()
	week := fmt.Sprintf("%04d-W%02d", weekYear, weekNumber)

	targets := []struct {
		name   string
		logger *log.Logger
		period string
	}{
		{"access", l.accessLog, now.Format("2006-01")},
		{"server", l.serverLog, week},
		{"error", l.errorLog, week},
		{"audit", l.auditLog, now.Format("2006-01-02")},
		{"security", l.securityLog, week},
	}
	var rotationErrors []error
	for index, target := range targets {
		path := filepath.Join(l.logDir, target.name+".log")
		current, err := l.files[index].Stat()
		if err != nil {
			rotationErrors = append(rotationErrors, fmt.Errorf("stat %s log: %w", target.name, err))
			continue
		}
		boundary := false
		switch target.name {
		case "access":
			boundary = now.Day() == 1 || now.Sub(current.ModTime()) >= 30*24*time.Hour
		case "audit":
			boundary = true
		default:
			boundary = now.Weekday() == time.Sunday || now.Sub(current.ModTime()) >= 7*24*time.Hour
		}
		rotate := current.Size() >= 50*1024*1024 || boundary && l.lastRotation[target.name] != target.period
		if !rotate {
			continue
		}
		if err := l.rotateLogFile(target.name, path, target.logger, index, now); err != nil {
			rotationErrors = append(rotationErrors, err)
			continue
		}
		l.lastRotation[target.name] = target.period
	}
	return errors.Join(rotationErrors...)
}

func (l *Logger) rotateLogFile(name, path string, target *log.Logger, index int, now time.Time) error {
	rotatedPath := fmt.Sprintf("%s.%s.%09d", path, now.UTC().Format("20060102T150405"), now.Nanosecond())
	if err := os.Rename(path, rotatedPath); err != nil {
		return fmt.Errorf("rotate %s log: %w", name, err)
	}
	newFile, err := openLogFile(path)
	if err != nil {
		if restoreErr := os.Rename(rotatedPath, path); restoreErr != nil {
			return errors.Join(fmt.Errorf("open replacement %s log: %w", name, err), fmt.Errorf("restore active %s log: %w", name, restoreErr))
		}
		return fmt.Errorf("open replacement %s log: %w", name, err)
	}
	oldFile := l.files[index]
	target.SetOutput(newFile)
	l.files[index] = newFile
	closeErr := oldFile.Close()
	removeErr := os.Remove(rotatedPath)
	return errors.Join(closeErr, removeErr)
}

// Close releases the log files opened by NewLogger.
func (l *Logger) Close() error {
	var firstErr error
	for _, file := range l.files {
		if err := file.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	l.files = nil
	return firstErr
}

// LogAccess logs an HTTP access
func (l *Logger) LogAccess(method, path string, status int, duration time.Duration, ip, userAgent string, torCircuitID ...uint32) {
	path = redactOneShotTokenPath(path)
	message := fmt.Sprintf("%s %s", method, path)
	source := ""
	if len(torCircuitID) > 0 {
		source = fmt.Sprintf("tor:%d", torCircuitID[0])
		message += " via " + source
	}
	entry := LogEntry{
		Timestamp: time.Now().Format(time.RFC3339),
		Level:     "info",
		Component: "http",
		Message:   message,
		Source:    source,
		IP:        ip,
		Method:    method,
		Path:      path,
		Status:    status,
		Duration:  duration.Milliseconds(),
	}

	l.writeLog(l.accessLog, entry)
}

func redactOneShotTokenPath(path string) string {
	segments := strings.Split(path, "/")
	routes := [][]string{
		{"server", "auth", "verify"},
		{"server", "auth", "verify-admin"},
		{"server", "auth", "password", "reset"},
		{"server", "auth", "activate"},
		{"server", "auth", "invite", "user"},
		{"server", "auth", "invite", "server"},
	}
	for index := range segments {
		for _, route := range routes {
			if index+len(route) >= len(segments) {
				continue
			}
			matched := true
			for offset, segment := range route {
				if segments[index+offset] != segment {
					matched = false
					break
				}
			}
			if matched && segments[index+len(route)] != "" {
				segments[index+len(route)] = "[redacted]"
				return strings.Join(segments, "/")
			}
		}
	}
	return path
}

// LogError logs an error
func (l *Logger) LogError(component, message string, err error) {
	entry := LogEntry{
		Timestamp: time.Now().Format(time.RFC3339),
		Level:     "error",
		Component: component,
		Message:   message,
	}

	if err != nil {
		entry.Error = err.Error()
	}

	l.writeLog(l.errorLog, entry)
}

// LogAudit logs an audit event
func (l *Logger) LogAudit(userID, action, resource string, details map[string]interface{}) {
	l.logAudit(userID, action, resource, "", details)
}

// LogAuditSource records an audit event with its ingress source as a top-level field.
func (l *Logger) LogAuditSource(userID, action, resource, source string, details map[string]interface{}) {
	l.logAudit(userID, action, resource, source, details)
}

// LogAuditSync appends and syncs one audit event before returning.
func (l *Logger) LogAuditSync(userID, action, resource, source string, details map[string]interface{}) error {
	if l == nil || l.auditLog == nil {
		return errors.New("audit logger is unavailable")
	}
	entry := LogEntry{
		Timestamp: time.Now().Format(time.RFC3339),
		Level:     "audit",
		UserID:    userID,
		Source:    source,
		Message:   fmt.Sprintf("%s on %s", action, resource),
		Extra:     details,
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("encode audit event: %w", err)
	}
	l.rotateMu.Lock()
	defer l.rotateMu.Unlock()
	if err := l.auditLog.Output(0, string(data)); err != nil {
		return fmt.Errorf("append audit event: %w", err)
	}
	file, ok := l.auditLog.Writer().(*os.File)
	if !ok {
		return errors.New("audit log writer does not support durable sync")
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync audit event: %w", err)
	}
	return nil
}

func (l *Logger) logAudit(userID, action, resource, source string, details map[string]interface{}) {
	entry := LogEntry{
		Timestamp: time.Now().Format(time.RFC3339),
		Level:     "audit",
		UserID:    userID,
		Source:    source,
		Message:   fmt.Sprintf("%s on %s", action, resource),
		Extra:     details,
	}

	// Audit log is ALWAYS JSON format
	if data, err := json.Marshal(entry); err == nil {
		l.auditLog.Println(string(data))
	}
}

// LogSecurity logs a security event
func (l *Logger) LogSecurity(eventType, message, ip string, details map[string]interface{}) {
	entry := LogEntry{
		Timestamp: time.Now().Format(time.RFC3339),
		Level:     "security",
		Component: eventType,
		Message:   message,
		IP:        ip,
		Extra:     details,
	}

	l.writeLog(l.securityLog, entry)
}

// LogInfo logs an informational message
func (l *Logger) LogInfo(component, message string) {
	entry := LogEntry{
		Timestamp: time.Now().Format(time.RFC3339),
		Level:     "info",
		Component: component,
		Message:   message,
	}

	l.writeLog(l.serverLog, entry)
}

// LogWarn logs a recoverable operational warning.
func (l *Logger) LogWarn(component, message string) {
	entry := LogEntry{
		Timestamp: time.Now().Format(time.RFC3339),
		Level:     "warn",
		Component: component,
		Message:   message,
	}

	l.writeLog(l.serverLog, entry)
}

// LogDebug logs a debug message
func (l *Logger) LogDebug(component, message string, details map[string]interface{}) {
	entry := LogEntry{
		Timestamp: time.Now().Format(time.RFC3339),
		Level:     "debug",
		Component: component,
		Message:   message,
		Extra:     details,
	}

	l.writeLog(l.serverLog, entry)
}

// writeLog writes a log entry in the configured format
func (l *Logger) writeLog(logger *log.Logger, entry LogEntry) {
	if l.format == "json" {
		// JSON format
		if data, err := json.Marshal(entry); err == nil {
			logger.Println(string(data))
		}
	} else {
		// Text format
		msg := fmt.Sprintf("[%s] %s", entry.Level, entry.Message)
		if entry.Component != "" {
			msg = fmt.Sprintf("[%s] [%s] %s", entry.Level, entry.Component, entry.Message)
		}
		if entry.Error != "" {
			msg += fmt.Sprintf(" - error: %s", entry.Error)
		}
		logger.Println(msg)
	}
}

// openLogFile opens a log file for appending
func openLogFile(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return nil, fmt.Errorf("failed to open log file %s: %w", path, err)
	}
	return file, nil
}

// LoggingMiddleware is middleware that logs all requests
func LoggingMiddleware(logger *Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()

			// Wrap response writer to capture status code
			wrapped := &responseWriter{ResponseWriter: w, statusCode: http.StatusOK}

			// Call next handler
			next.ServeHTTP(wrapped, r)

			// Log request
			duration := time.Since(start)
			ip := getClientIPFromRequest(r)

			if circuitID, ok := TorCircuitID(r.Context()); ok {
				logger.LogAccess(r.Method, redactOneShotTokenPath(r.URL.Path), wrapped.statusCode, duration, ip, r.UserAgent(), circuitID)
			} else {
				logger.LogAccess(r.Method, redactOneShotTokenPath(r.URL.Path), wrapped.statusCode, duration, ip, r.UserAgent())
			}
		})
	}
}

// responseWriter wraps http.ResponseWriter to capture status code
type responseWriter struct {
	http.ResponseWriter
	statusCode int
}

func (rw *responseWriter) WriteHeader(code int) {
	rw.statusCode = code
	rw.ResponseWriter.WriteHeader(code)
}

func getClientIPFromRequest(r *http.Request) string {
	return ClientIP(r)
}
