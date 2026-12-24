package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	pathpkg "path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/store"
)

type csrfContextKey struct{}

// CSRFTokenFromContext returns the token that server-rendered forms must submit.
func CSRFTokenFromContext(r *http.Request) string {
	token, _ := r.Context().Value(csrfContextKey{}).(string)
	return token
}

type csrfProtection struct {
	db           *store.DB
	mu           sync.RWMutex
	secret       []byte
	previous     []byte
	previousEnd  time.Time
	config       config.WebCSRFConfig
	adminPath    string
	securityLog  *log.Logger
	randomReader io.Reader
}

// NewCSRFProtection creates frontend CSRF protection and initializes its
// persistent HMAC secret in the server database.
func NewCSRFProtection(db *store.DB, cfg config.WebCSRFConfig, adminPath, logDir string) (*csrfProtection, error) {
	if db == nil {
		return nil, errors.New("CSRF protection requires a database")
	}
	if cfg.TokenLength == 0 && cfg.CookieName == "" && cfg.HeaderName == "" && cfg.Secure == "" && !cfg.Enabled && len(cfg.ExemptPaths) == 0 {
		cfg.Enabled = true
	}
	if cfg.TokenLength == 0 {
		cfg.TokenLength = 32
	}
	if cfg.TokenLength < 16 || cfg.TokenLength > 128 {
		return nil, fmt.Errorf("web.csrf.token_length must be between 16 and 128 bytes")
	}
	if cfg.CookieName == "" {
		cfg.CookieName = "csrf_token"
	}
	if cfg.HeaderName == "" {
		cfg.HeaderName = "X-CSRF-Token"
	}
	if cfg.Secure == "" {
		cfg.Secure = "auto"
	}
	cfg.Secure = strings.ToLower(strings.TrimSpace(cfg.Secure))
	if cfg.Secure != "auto" {
		secure, err := config.ParseBool(cfg.Secure, false)
		if err != nil {
			return nil, fmt.Errorf("web.csrf.secure must be auto or a valid boolean: %w", err)
		}
		if secure {
			cfg.Secure = "true"
		} else {
			cfg.Secure = "false"
		}
	}
	if adminPath == "" {
		adminPath = "administration"
	}
	secret, err := loadOrCreateCSRFSecret(db)
	if err != nil {
		return nil, err
	}
	previous, previousEnd, err := loadPreviousCSRFSecret(db)
	if err != nil {
		return nil, err
	}
	var securityLog *log.Logger
	if logDir != "" {
		if err := os.MkdirAll(logDir, 0755); err != nil {
			return nil, fmt.Errorf("create security log directory: %w", err)
		}
		file, err := os.OpenFile(filepath.Join(logDir, "security.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			return nil, fmt.Errorf("open security log: %w", err)
		}
		securityLog = log.New(file, "", 0)
	}
	protection := &csrfProtection{db: db, secret: secret, previous: previous, previousEnd: previousEnd, config: cfg, adminPath: adminPath, securityLog: securityLog, randomReader: rand.Reader}
	if err := protection.RotateSecretIfDue(time.Now().UTC()); err != nil {
		return nil, err
	}
	return protection, nil
}

func loadPreviousCSRFSecret(db *store.DB) ([]byte, time.Time, error) {
	var value, expires string
	err := db.QueryRowR(`SELECT value FROM app_secrets WHERE name = ?`, "csrf_token_secret_previous").Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, time.Time{}, nil
	}
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("load previous CSRF secret: %w", err)
	}
	if err := db.QueryRowR(`SELECT value FROM app_secrets WHERE name = ?`, "csrf_token_secret_previous_until").Scan(&expires); err != nil {
		return nil, time.Time{}, fmt.Errorf("load previous CSRF secret expiry: %w", err)
	}
	secret, decodeErr := base64.StdEncoding.DecodeString(value)
	until, timeErr := time.Parse(time.RFC3339Nano, expires)
	if decodeErr != nil || len(secret) != 32 || timeErr != nil {
		return nil, time.Time{}, errors.New("stored previous CSRF secret is invalid")
	}
	if !time.Now().Before(until) {
		return nil, time.Time{}, nil
	}
	return secret, until, nil
}

// RotateSecret persists a new CSRF signing key and keeps the previous key
// valid for one hour so existing forms can complete.
func (p *csrfProtection) RotateSecret() error {
	if p == nil || p.db == nil {
		return errors.New("CSRF protection is unavailable")
	}
	newSecret := make([]byte, 32)
	if _, err := rand.Read(newSecret); err != nil {
		return fmt.Errorf("generate replacement CSRF secret: %w", err)
	}
	now := time.Now().UTC()
	updatedAt := now.Format(time.RFC3339Nano)
	p.mu.Lock()
	defer p.mu.Unlock()
	oldSecret := append([]byte(nil), p.secret...)
	write := func(tx *sql.Tx) error {
		if _, err := tx.Exec(p.db.Rebind(`DELETE FROM app_secrets WHERE name IN (?, ?)`), "csrf_token_secret_previous", "csrf_token_secret_previous_until"); err != nil {
			return err
		}
		result, err := tx.Exec(p.db.Rebind(`UPDATE app_secrets SET value = ?, version = version + 1, updated_at = ? WHERE name = ?`), base64.StdEncoding.EncodeToString(newSecret), updatedAt, "csrf_token_secret")
		if err != nil {
			return err
		}
		if changed, err := result.RowsAffected(); err != nil || changed != 1 {
			if err != nil {
				return err
			}
			return errors.New("current CSRF secret row is missing")
		}
		insert := `INSERT INTO app_secrets (name, value, updated_at) VALUES (?, ?, ?)`
		if _, err := tx.Exec(p.db.Rebind(insert), "csrf_token_secret_previous", base64.StdEncoding.EncodeToString(oldSecret), updatedAt); err != nil {
			return err
		}
		_, err = tx.Exec(p.db.Rebind(insert), "csrf_token_secret_previous_until", now.Add(time.Hour).Format(time.RFC3339Nano), updatedAt)
		return err
	}
	if err := p.db.Write(context.Background(), write); err != nil {
		return fmt.Errorf("persist CSRF secret rotation: %w", err)
	}
	p.previous = oldSecret
	p.previousEnd = now.Add(time.Hour)
	p.secret = newSecret
	return nil
}

// RotateSecretIfDue rotates the signing secret every 180 days.
func (p *csrfProtection) RotateSecretIfDue(now time.Time) error {
	var updatedAt string
	if err := p.db.QueryRowR(`SELECT updated_at FROM app_secrets WHERE name = ?`, "csrf_token_secret").Scan(&updatedAt); err != nil {
		return fmt.Errorf("read CSRF secret age: %w", err)
	}
	updated, err := time.Parse(time.RFC3339Nano, updatedAt)
	if err != nil {
		return fmt.Errorf("parse CSRF secret age: %w", err)
	}
	if now.Sub(updated) >= 180*24*time.Hour {
		return p.RotateSecret()
	}
	return nil
}

func loadOrCreateCSRFSecret(db *store.DB) ([]byte, error) {
	if err := db.EnsureAppSecretsTable(); err != nil {
		return nil, fmt.Errorf("initialize app_secrets table: %w", err)
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("generate CSRF secret: %w", err)
	}
	value := base64.StdEncoding.EncodeToString(raw)
	insert := `INSERT INTO app_secrets (name, value, updated_at) VALUES (?, ?, ?)`
	if db.Driver == "mysql" {
		insert = strings.Replace(insert, "INSERT INTO", "INSERT IGNORE INTO", 1)
	} else {
		insert += ` ON CONFLICT(name) DO NOTHING`
	}
	var stored string
	err := db.Write(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.Exec(db.Rebind(insert), "csrf_token_secret", value, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			return fmt.Errorf("store CSRF secret: %w", err)
		}
		if err := tx.QueryRow(db.Rebind(`SELECT value FROM app_secrets WHERE name = ?`), "csrf_token_secret").Scan(&stored); err != nil {
			return fmt.Errorf("read CSRF secret: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("initialize CSRF secret transaction: %w", err)
	}
	secret, err := base64.StdEncoding.DecodeString(stored)
	if err != nil || len(secret) != 32 {
		return nil, errors.New("stored csrf_token_secret must be base64-encoded 32-byte data")
	}
	return secret, nil
}

func (p *csrfProtection) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !p.config.Enabled || isCSRFBackendPath(r.URL.Path) || isWebSocketRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		if isCSRFMutation(r.Method) && isCSRFFrontendPage(r.URL.Path) && !hasBearerAuthorization(r) {
			if !p.isExempt(r.URL.Path) {
				if p.requiresSession(r.URL.Path) && hasSessionCookie(r) && requestSameOrigin(r) && sessionCookiesStrict {
					// Same-origin POSTs cannot carry Strict session cookies cross-site.
				} else if err := p.validateRequest(r); err != nil {
					p.logFailure(r, err.Error())
					writeCSRFFailure(w)
					return
				}
			}
		}

		if isCSRFFrontendPage(r.URL.Path) {
			if methodCanRenderPage(r.Method) {
				token := p.ensureCookie(w, r)
				if token == "" {
					http.Error(w, "CSRF token generation failed", http.StatusServiceUnavailable)
					return
				}
				r = r.WithContext(contextWithCSRFToken(r, token))
			} else if cookie, err := r.Cookie(p.config.CookieName); err == nil && p.validToken(cookie.Value, sessionCookieValue(r)) {
				r = r.WithContext(contextWithCSRFToken(r, cookie.Value))
			} else if p.requiresSession(r.URL.Path) && hasSessionCookie(r) {
				token := p.tokenForRequest(r)
				if token == "" {
					http.Error(w, "CSRF token generation failed", http.StatusServiceUnavailable)
					return
				}
				p.setCookie(w, r, token, 0)
				r = r.WithContext(contextWithCSRFToken(r, token))
			}
		}
		if isAuthTokenRotationRequest(r) || isPrivilegeChangeRequest(r, p.currentAdminPath()) {
			next.ServeHTTP(&csrfRotationWriter{ResponseWriter: w, protection: p, request: r}, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// sessionCookiesStrict reflects the mandatory PART 16 cookie posture for the
// admin_session and user_session cookies.
const sessionCookiesStrict = true

func contextWithCSRFToken(r *http.Request, token string) context.Context {
	return context.WithValue(r.Context(), csrfContextKey{}, token)
}

func (p *csrfProtection) requiresSession(path string) bool {
	return pathWithin(path, "/users") || pathWithin(path, "/server/"+p.currentAdminPath()) || path == "/server/auth/logout"
}

func (p *csrfProtection) isExempt(path string) bool {
	if path == "/server/"+p.currentAdminPath()+"/setup" {
		return true
	}
	for _, pattern := range p.config.ExemptPaths {
		if pattern == path {
			return true
		}
		if strings.HasSuffix(pattern, "/**") && strings.HasPrefix(path, strings.TrimSuffix(pattern, "**")) {
			return true
		}
		if matched, _ := pathpkg.Match(pattern, path); matched {
			return true
		}
	}
	return false
}

func (p *csrfProtection) currentAdminPath() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.adminPath
}

func (p *csrfProtection) SetAdminPath(path string) {
	p.mu.Lock()
	p.adminPath = path
	p.mu.Unlock()
}

func (p *csrfProtection) validateRequest(r *http.Request) error {
	cookie, err := r.Cookie(p.config.CookieName)
	if err != nil || cookie.Value == "" {
		return errors.New("token cookie absent")
	}
	submitted := r.Header.Get(p.config.HeaderName)
	if submitted == "" {
		submitted = r.FormValue("csrf_token")
	}
	if submitted == "" {
		return errors.New("token absent")
	}
	if subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(submitted)) != 1 {
		return errors.New("token mismatch")
	}
	if !p.validToken(cookie.Value, sessionCookieValue(r)) {
		return errors.New("token signature mismatch")
	}
	return nil
}

func (p *csrfProtection) ensureCookie(w http.ResponseWriter, r *http.Request) string {
	cookie, err := r.Cookie(p.config.CookieName)
	if err == nil && p.validToken(cookie.Value, sessionCookieValue(r)) {
		return cookie.Value
	}
	value := p.tokenForRequest(r)
	if value == "" {
		return ""
	}
	p.setCookie(w, r, value, 0)
	return value
}

func (p *csrfProtection) tokenForRequest(r *http.Request) string {
	if cookie, err := r.Cookie(p.config.CookieName); err == nil && p.validToken(cookie.Value, sessionCookieValue(r)) {
		return cookie.Value
	}
	return p.newToken(sessionCookieValue(r))
}

func (p *csrfProtection) newToken(session string) string {
	random := make([]byte, p.config.TokenLength)
	reader := p.randomReader
	if reader == nil {
		reader = rand.Reader
	}
	if _, err := io.ReadFull(reader, random); err != nil {
		return ""
	}
	nonce := base64.RawURLEncoding.EncodeToString(random)
	p.mu.RLock()
	secret := append([]byte(nil), p.secret...)
	p.mu.RUnlock()
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(nonce))
	mac.Write([]byte{0})
	mac.Write([]byte(session))
	return nonce + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (p *csrfProtection) validToken(token, session string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return false
	}
	nonce, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(nonce) != p.config.TokenLength {
		return false
	}
	provided, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	p.mu.RLock()
	current := append([]byte(nil), p.secret...)
	previous := append([]byte(nil), p.previous...)
	previousEnd := p.previousEnd
	p.mu.RUnlock()
	currentMAC := hmac.New(sha256.New, current)
	currentMAC.Write([]byte(parts[0]))
	currentMAC.Write([]byte{0})
	currentMAC.Write([]byte(session))
	valid := subtle.ConstantTimeCompare(provided, currentMAC.Sum(nil))
	if len(previous) > 0 && time.Now().Before(previousEnd) {
		previousMAC := hmac.New(sha256.New, previous)
		previousMAC.Write([]byte(parts[0]))
		previousMAC.Write([]byte{0})
		previousMAC.Write([]byte(session))
		valid |= subtle.ConstantTimeCompare(provided, previousMAC.Sum(nil))
	}
	return valid == 1
}

func (p *csrfProtection) setCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	secure := p.config.Secure == "true" || (p.config.Secure == "auto" && IsSecureRequest(r))
	p.setCookieSecure(w, value, maxAge, secure)
}

func (p *csrfProtection) setCookieSecure(w http.ResponseWriter, value string, maxAge int, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name: p.config.CookieName, Value: value, Path: "/", HttpOnly: false,
		Secure: secure, SameSite: http.SameSiteStrictMode, MaxAge: maxAge,
	})
}

type csrfRotationWriter struct {
	http.ResponseWriter
	protection *csrfProtection
	request    *http.Request
	rotated    bool
	status     int
}

func (w *csrfRotationWriter) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
	if !w.rotated && status >= 200 && status < 400 {
		w.rotate()
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *csrfRotationWriter) Write(body []byte) (int, error) {
	if !w.rotated && (w.status == 0 || w.status >= 200 && w.status < 400) {
		w.rotate()
	}
	return w.ResponseWriter.Write(body)
}

func (w *csrfRotationWriter) rotate() {
	w.rotated = true
	session := sessionCookieValue(w.request)
	response := &http.Response{Header: w.Header()}
	for _, cookie := range response.Cookies() {
		if cookie.Name != "admin_session" && cookie.Name != "user_session" {
			continue
		}
		if cookie.MaxAge < 0 || cookie.Value == "" {
			session = ""
		} else {
			session = cookie.Name + ":" + cookie.Value
		}
	}
	token := w.protection.newToken(session)
	if token == "" {
		w.protection.logFailure(w.request, "token rotation entropy unavailable")
		return
	}
	secure := w.protection.config.Secure == "true" || (w.protection.config.Secure == "auto" && IsSecureRequest(w.request))
	w.protection.setCookieSecure(w.ResponseWriter, token, 0, secure)
}

func (p *csrfProtection) logFailure(r *http.Request, reason string) {
	if p.securityLog == nil {
		return
	}
	entry := map[string]string{
		"timestamp": time.Now().UTC().Format(time.RFC3339Nano),
		"event":     "security.csrf_failure",
		"ip":        ClientIP(r),
		"endpoint":  r.URL.Path,
		"reason":    reason,
	}
	if data, err := json.Marshal(entry); err == nil {
		p.securityLog.Println(string(data))
	}
}

func requestSameOrigin(r *http.Request) bool {
	value := r.Header.Get("Origin")
	if value == "" {
		value = r.Header.Get("Referer")
	}
	if value == "" || strings.EqualFold(value, "null") {
		return false
	}
	origin, err := url.Parse(value)
	if err != nil || origin.Host == "" || (origin.Scheme != "http" && origin.Scheme != "https") {
		return false
	}
	requestHost := r.Host
	if requestHost == "" {
		requestHost = r.URL.Host
	}
	if !strings.EqualFold(origin.Host, requestHost) {
		return false
	}
	if IsSecureRequest(r) {
		return origin.Scheme == "https"
	}
	return origin.Scheme == "http"
}

func isCSRFMutation(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func methodCanRenderPage(method string) bool {
	return method == http.MethodGet || method == http.MethodHead
}

func isCSRFBackendPath(path string) bool {
	return path == "/mcp" || path == "/api" || strings.HasPrefix(path, "/api/")
}

func isCSRFFrontendPage(path string) bool {
	for _, prefix := range []string{
		"/static", "/metrics", "/server/healthz", "/api/healthz", "/server/docs",
		"/robots.txt", "/sitemap.xml", "/manifest.json",
		"/s", "/.well-known",
	} {
		if pathWithin(path, prefix) {
			return false
		}
	}
	return !strings.Contains(pathpkg.Base(path), ".")
}

func isWebSocketRequest(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}

func hasBearerAuthorization(r *http.Request) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Authorization"))), "bearer ")
}

func hasSessionCookie(r *http.Request) bool {
	return sessionCookieValue(r) != ""
}

func sessionCookieValue(r *http.Request) string {
	for _, name := range []string{"admin_session", "user_session"} {
		if cookie, err := r.Cookie(name); err == nil && cookie.Value != "" {
			return name + ":" + cookie.Value
		}
	}
	return ""
}

func pathWithin(path, prefix string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

func isAuthTokenRotationRequest(r *http.Request) bool {
	if !isCSRFMutation(r.Method) {
		return false
	}
	return r.URL.Path == "/server/auth/login" || r.URL.Path == "/server/auth/2fa" || r.URL.Path == "/server/auth/recovery/use" ||
		r.URL.Path == "/server/auth/register" || strings.HasSuffix(r.URL.Path, "/logout")
}

func isPrivilegeChangeRequest(r *http.Request, adminPath string) bool {
	if !isCSRFMutation(r.Method) {
		return false
	}
	adminUsers := "/server/" + adminPath + "/users"
	adminAccounts := "/server/" + adminPath + "/admins"
	return pathWithin(r.URL.Path, adminUsers) || pathWithin(r.URL.Path, adminAccounts) ||
		pathWithin(r.URL.Path, "/server/"+adminPath+"/security") ||
		pathWithin(r.URL.Path, "/users/security") || pathWithin(r.URL.Path, "/users/settings/security") ||
		pathWithin(r.URL.Path, "/users/settings/password") || strings.HasSuffix(r.URL.Path, "/profile/password")
}

func writeCSRFFailure(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(`{"ok": false, "error": "CSRF_FAILED", "message": "CSRF token validation failed"}`))
}
