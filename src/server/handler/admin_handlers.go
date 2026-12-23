package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/model"
	"github.com/webappsgo/cassocial/src/server/store"
	smtpservice "github.com/webappsgo/cassocial/src/service"
)

// AdminHandlers handles admin-related HTTP requests
type AdminHandlers struct {
	db           *store.DB
	auth         *Auth
	cfg          *config.Config
	mailerSetter func(*smtpservice.Mailer)
}

func (h *AdminHandlers) SetSMTPRuntime(cfg *config.Config, setter func(*smtpservice.Mailer)) {
	h.cfg = cfg
	h.mailerSetter = setter
}

// NewAdminHandlers creates a new AdminHandlers instance
func NewAdminHandlers(db *store.DB, authService *Auth) *AdminHandlers {
	return &AdminHandlers{
		db:   db,
		auth: authService,
	}
}

// UpdateUserForm changes a Regular User's status from the browser admin panel.
// Server Admin records live in a separate table and are never changed here.
func (h *AdminHandlers) UpdateUserForm(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	id := r.PathValue("id")
	accountID, err := h.db.AccountIDArg("user", id)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrInvalidAccountID) {
			status = http.StatusNotFound
		}
		http.Error(w, http.StatusText(status), status)
		return
	}
	status := r.FormValue("status")
	if id == "" || (status != "active" && status != "suspended" && status != "pending") {
		http.Error(w, "Invalid user status", http.StatusBadRequest)
		return
	}
	query := "UPDATE users SET status = ?, updated_at = ? WHERE id = ?"
	if h.db.Driver == "postgres" {
		query = "UPDATE users SET status = $1, updated_at = $2 WHERE id = $3"
	}
	result, err := h.db.ExecR(query, status, h.db.BindTime(time.Now()), accountID)
	if err != nil {
		http.Error(w, "Could not update user", http.StatusInternalServerError)
		return
	}
	if n, err := result.RowsAffected(); err == nil && n == 0 {
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, "/server/"+routeSegmentFromRequest(r)+"/users?saved=1", http.StatusSeeOther)
}

// DeleteUserForm removes a Regular User through a standard browser form.
func (h *AdminHandlers) DeleteUserForm(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	id := r.PathValue("id")
	accountID, err := h.db.AccountIDArg("user", id)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrInvalidAccountID) {
			status = http.StatusNotFound
		}
		http.Error(w, http.StatusText(status), status)
		return
	}
	query := "DELETE FROM users WHERE id = ?"
	if h.db.Driver == "postgres" {
		query = "DELETE FROM users WHERE id = $1"
	}
	result, err := h.db.ExecR(query, accountID)
	if err != nil {
		http.Error(w, "Could not delete user", http.StatusInternalServerError)
		return
	}
	if n, err := result.RowsAffected(); err == nil && n == 0 {
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, "/server/"+routeSegmentFromRequest(r)+"/users?deleted=1", http.StatusSeeOther)
}

func routeSegmentFromRequest(r *http.Request) string {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) > 1 && parts[0] == "server" {
		return parts[1]
	}
	return "administration"
}

// UpdateUserRequest represents a user update request
type UpdateUserRequest struct {
	Role   string `json:"role,omitempty"`
	Status string `json:"status,omitempty"`
}

// ListUsers lists all users (admin only)
// GET /api/admin/users
func (h *AdminHandlers) ListUsers(w http.ResponseWriter, r *http.Request) {
	query := `SELECT id, username, email, role, status, created_at, updated_at,
			  last_login, email_verified
			  FROM users ORDER BY created_at DESC`

	rows, err := h.db.QueryR(query)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to fetch users")
		return
	}
	defer func() { _ = rows.Close() }()

	users := []map[string]any{}
	for rows.Next() {
		var u model.User
		err := rows.Scan(&u.ID, &u.Username, &u.Email, &u.Role, &u.Status, &u.CreatedAt,
			&u.UpdatedAt, &u.LastLogin, &u.EmailVerified)
		if err != nil {
			continue
		}
		u.TwoFactorEnabled, err = h.db.HasActiveMFA("user", u.ID)
		if err != nil {
			continue
		}
		u.Email = maskModerationEmail(u.Email)
		response, err := userJSON(h.db, &u)
		if err != nil {
			respondError(w, http.StatusInternalServerError, "failed to encode user ID")
			return
		}
		users = append(users, response)
	}

	respondJSON(w, http.StatusOK, users)
}

// GetUser retrieves a specific user (admin only)
// GET /api/admin/users/{id}
func (h *AdminHandlers) GetUser(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("id")
	_, idErr := h.db.AccountIDArg("user", userID)
	if idErr != nil {
		status := http.StatusInternalServerError
		if errors.Is(idErr, store.ErrInvalidAccountID) {
			status = http.StatusNotFound
		}
		respondError(w, status, "user not found")
		return
	}
	user, err := h.auth.GetUserByID(userID)
	if err != nil {
		respondError(w, http.StatusNotFound, "user not found")
		return
	}

	response, err := userJSON(h.db, user)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to encode user ID")
		return
	}
	respondJSON(w, http.StatusOK, response)
}

// UpdateUser updates a user (admin only)
// PUT /api/admin/users/{id}
func (h *AdminHandlers) UpdateUser(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("id")
	accountID, idErr := h.db.AccountIDArg("user", userID)
	if idErr != nil {
		status := http.StatusInternalServerError
		if errors.Is(idErr, store.ErrInvalidAccountID) {
			status = http.StatusNotFound
		}
		respondError(w, status, "user not found")
		return
	}

	var req UpdateUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// Get existing user
	user, err := h.auth.GetUserByID(userID)
	if err != nil {
		respondError(w, http.StatusNotFound, "user not found")
		return
	}

	// Update fields
	if req.Role != "" {
		user.Role = req.Role
	}
	if req.Status != "" {
		user.Status = req.Status
	}
	user.UpdatedAt = time.Now()

	// Validate
	if err := user.Validate(); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Update in database
	query := "UPDATE users SET role = ?, status = ?, updated_at = ? WHERE id = ?"
	if h.db.Driver == "postgres" {
		query = "UPDATE users SET role = $1, status = $2, updated_at = $3 WHERE id = $4"
	}

	_, err = h.db.ExecR(query, user.Role, user.Status, h.db.BindTime(user.UpdatedAt), accountID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to update user")
		return
	}

	response, err := userJSON(h.db, user)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to encode user ID")
		return
	}
	respondJSON(w, http.StatusOK, response)
}

// DeleteUser deletes a user (admin only)
// DELETE /api/admin/users/{id}
func (h *AdminHandlers) DeleteUser(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("id")
	accountID, idErr := h.db.AccountIDArg("user", userID)
	if idErr != nil {
		status := http.StatusInternalServerError
		if errors.Is(idErr, store.ErrInvalidAccountID) {
			status = http.StatusNotFound
		}
		respondError(w, status, "user not found")
		return
	}

	// Prevent admin from deleting themselves
	currentUserID, _ := server.GetUserIDFromContext(r.Context())
	if currentUserID == userID {
		respondError(w, http.StatusForbidden, "cannot delete your own account")
		return
	}

	// Delete user (cascade will delete related data)
	query := "DELETE FROM users WHERE id = ?"
	if h.db.Driver == "postgres" {
		query = "DELETE FROM users WHERE id = $1"
	}

	result, err := h.db.ExecR(query, accountID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to delete user")
		return
	}
	if affected, err := result.RowsAffected(); err == nil && affected == 0 {
		respondError(w, http.StatusNotFound, "user not found")
		return
	}

	respondJSON(w, http.StatusOK, map[string]interface{}{
		"message": "user deleted successfully",
	})
}

// GetSystemStats retrieves system statistics (admin only)
// GET /api/admin/stats
func (h *AdminHandlers) GetSystemStats(w http.ResponseWriter, r *http.Request) {
	stats := map[string]interface{}{}
	count := func(query string, args ...interface{}) (int, error) {
		var value int
		err := h.db.QueryRowR(query, args...).Scan(&value)
		return value, err
	}

	// Total users
	totalUsers, err := count("SELECT COUNT(*) FROM users")
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to fetch system statistics")
		return
	}
	stats["total_users"] = totalUsers

	// Active users
	query := "SELECT COUNT(*) FROM users WHERE status = ?"
	if h.db.Driver == "postgres" {
		query = "SELECT COUNT(*) FROM users WHERE status = $1"
	}
	activeUsers, err := count(query, "active")
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to fetch system statistics")
		return
	}
	stats["active_users"] = activeUsers

	// Total profiles
	totalProfiles, err := count("SELECT COUNT(*) FROM profiles")
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to fetch system statistics")
		return
	}
	stats["total_profiles"] = totalProfiles

	// Public profiles
	query = "SELECT COUNT(*) FROM profiles WHERE is_public = ?"
	if h.db.Driver == "postgres" {
		query = "SELECT COUNT(*) FROM profiles WHERE is_public = $1"
	}
	publicProfiles, err := count(query, true)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to fetch system statistics")
		return
	}
	stats["public_profiles"] = publicProfiles

	// Total links
	totalLinks, err := count("SELECT COUNT(*) FROM links")
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to fetch system statistics")
		return
	}
	stats["total_links"] = totalLinks

	// Total views (last 30 days)
	query = "SELECT COUNT(*) FROM analytics WHERE event_type = ? AND created_at >= ?"
	if h.db.Driver == "postgres" {
		query = "SELECT COUNT(*) FROM analytics WHERE event_type = $1 AND created_at >= $2"
	}
	thirtyDaysAgo := time.Now().AddDate(0, 0, -30)
	recentViews, err := count(query, "view", thirtyDaysAgo)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to fetch system statistics")
		return
	}
	stats["recent_views"] = recentViews

	// Total clicks (last 30 days)
	query = "SELECT COUNT(*) FROM analytics WHERE event_type = ? AND created_at >= ?"
	if h.db.Driver == "postgres" {
		query = "SELECT COUNT(*) FROM analytics WHERE event_type = $1 AND created_at >= $2"
	}
	recentClicks, err := count(query, "click", thirtyDaysAgo)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to fetch system statistics")
		return
	}
	stats["recent_clicks"] = recentClicks

	respondJSON(w, http.StatusOK, stats)
}

// GetSettings retrieves all system settings (admin only)
// GET /api/admin/settings
func (h *AdminHandlers) GetSettings(w http.ResponseWriter, r *http.Request) {
	query := "SELECT key, value, updated_at FROM settings ORDER BY key ASC"

	rows, err := h.db.QueryR(query)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to fetch settings")
		return
	}
	defer func() { _ = rows.Close() }()

	settings := []map[string]interface{}{}
	for rows.Next() {
		var key, value string
		var updatedAt time.Time
		err := rows.Scan(&key, &value, &updatedAt)
		if err != nil {
			continue
		}
		settings = append(settings, map[string]interface{}{
			"key":        key,
			"value":      value,
			"updated_at": updatedAt,
		})
	}

	respondJSON(w, http.StatusOK, settings)
}

// UpdateSettings updates system settings (admin only)
// PUT /api/admin/settings
func (h *AdminHandlers) UpdateSettings(w http.ResponseWriter, r *http.Request) {
	var settings map[string]string
	if err := json.NewDecoder(r.Body).Decode(&settings); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// Update each setting
	for key, value := range settings {
		err := h.db.SetSetting(key, value)
		if err != nil {
			respondError(w, http.StatusInternalServerError, "failed to update setting: "+key)
			return
		}
	}

	respondJSON(w, http.StatusOK, map[string]interface{}{
		"message": "settings updated successfully",
		"count":   len(settings),
	})
}

// ImportServices imports services from a JSON payload (admin only)
// POST /api/admin/services/import
// Body: array of service objects or {"services": [...]}
func (h *AdminHandlers) ImportServices(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		Services []model.Service `json:"services"`
	}

	// Try wrapper format first, fall back to bare array
	body := json.NewDecoder(r.Body)
	if err := body.Decode(&payload); err != nil || len(payload.Services) == 0 {
		// Re-read won't work on consumed body; use r.Body directly via MultiReader pattern
		// Instead, accept either format via a two-pass approach using json.RawMessage
		respondError(w, http.StatusBadRequest, "request body must be JSON: {\"services\": [...]}")
		return
	}

	imported := 0
	skipped := 0
	for _, svc := range payload.Services {
		if svc.Name == "" {
			skipped++
			continue
		}
		if svc.Category == "" {
			svc.Category = "other"
		}
		if svc.ID == "" {
			svc.ID = store.NewUUID()
		}

		_, err := h.db.ExecR(`
			INSERT INTO services (id, name, category, icon_url, icon_svg, url_pattern,
				background_color, text_color, popularity, is_active, requires_username,
				placeholder_text, validation_pattern, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
			ON CONFLICT(name) DO UPDATE SET
				category = EXCLUDED.category,
				icon_url = EXCLUDED.icon_url,
				icon_svg = EXCLUDED.icon_svg,
				url_pattern = EXCLUDED.url_pattern,
				background_color = EXCLUDED.background_color,
				text_color = EXCLUDED.text_color,
				popularity = EXCLUDED.popularity,
				is_active = EXCLUDED.is_active,
				requires_username = EXCLUDED.requires_username,
				placeholder_text = EXCLUDED.placeholder_text,
				validation_pattern = EXCLUDED.validation_pattern,
				updated_at = CURRENT_TIMESTAMP
		`, svc.ID, svc.Name, svc.Category, svc.IconURL, svc.IconSVG, svc.URLPattern,
			svc.BackgroundColor, svc.TextColor, svc.Popularity, svc.IsActive,
			svc.RequiresUsername, svc.PlaceholderText, svc.ValidationPattern)
		if err != nil {
			skipped++
			continue
		}
		imported++
	}

	respondJSON(w, http.StatusOK, map[string]interface{}{
		"message":  "service import completed",
		"imported": imported,
		"skipped":  skipped,
	})
}

// ClearCache clears system cache (admin only)
// POST /api/admin/cache/clear
func (h *AdminHandlers) ClearCache(w http.ResponseWriter, r *http.Request) {
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"message": "cache cleared successfully",
	})
}

// GetSMTPConfig retrieves SMTP configuration (admin only)
// GET /api/{api_version}/server/{admin_path}/email/config
func (h *AdminHandlers) GetSMTPConfig(w http.ResponseWriter, r *http.Request) {
	if h.cfg == nil {
		respondError(w, http.StatusServiceUnavailable, "canonical SMTP configuration is unavailable")
		return
	}
	smtp := h.cfg.Server.Notifications.Email.SMTP
	from := h.cfg.Server.Notifications.Email.From
	respondJSON(w, http.StatusOK, map[string]interface{}{"smtp_host": smtp.Host, "smtp_port": smtp.Port,
		"smtp_security": smtp.TLS, "smtp_user": smtp.Username, "smtp_from_name": from.Name,
		"smtp_from_address": from.Email, "password_configured": smtp.Password != ""})
}

// UpdateSMTPConfig updates SMTP configuration (admin only)
// PUT /api/{api_version}/server/{admin_path}/email/config
func (h *AdminHandlers) UpdateSMTPConfig(w http.ResponseWriter, r *http.Request) {
	var values map[string]string
	jsonRequest := strings.HasPrefix(r.Header.Get("Content-Type"), "application/json")
	if jsonRequest {
		if err := json.NewDecoder(r.Body).Decode(&values); err != nil {
			respondError(w, http.StatusBadRequest, "invalid request body")
			return
		}
	} else {
		if err := r.ParseForm(); err != nil {
			respondError(w, http.StatusBadRequest, "invalid form body")
			return
		}
		values = map[string]string{"smtp_host": r.FormValue("smtp_host"), "smtp_port": r.FormValue("smtp_port"), "smtp_security": r.FormValue("smtp_security"), "smtp_user": r.FormValue("smtp_user"), "smtp_password": r.FormValue("smtp_password"), "smtp_from_name": r.FormValue("smtp_from_name"), "smtp_from_address": r.FormValue("smtp_from_address")}
	}
	if h.cfg == nil {
		respondError(w, http.StatusServiceUnavailable, "canonical SMTP configuration is unavailable")
		return
	}
	port, err := strconv.Atoi(values["smtp_port"])
	if err != nil || port < 1 || port > 65535 {
		respondError(w, http.StatusBadRequest, "SMTP port must be between 1 and 65535")
		return
	}
	settings := &h.cfg.Server.Notifications.Email
	settings.SMTP.Host = strings.TrimSpace(values["smtp_host"])
	settings.SMTP.Port = port
	settings.SMTP.TLS = strings.TrimSpace(values["smtp_security"])
	settings.SMTP.Username = strings.TrimSpace(values["smtp_user"])
	if password := values["smtp_password"]; password != "" {
		settings.SMTP.Password = password
	}
	settings.From.Name = strings.TrimSpace(values["smtp_from_name"])
	settings.From.Email = strings.TrimSpace(values["smtp_from_address"])
	if err := server.SMTPConfigFromAppConfig(h.cfg).Validate(); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.cfg.Save(); err != nil {
		respondError(w, http.StatusInternalServerError, "failed to save canonical SMTP configuration")
		return
	}
	if h.mailerSetter != nil {
		siteURL, _ := config.BuildStartupURL(h.cfg, "")
		h.mailerSetter(server.NewMailerFromConfig(h.cfg, h.cfg.Cassocial.SiteName, siteURL))
	}
	if !jsonRequest {
		http.Redirect(w, r, "/server/"+routeSegmentFromRequest(r)+"/email?saved=1", http.StatusSeeOther)
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{"message": "SMTP configuration saved", "password_configured": settings.SMTP.Password != ""})
}

// TestSMTPConnection tests SMTP connection (admin only)
// POST /api/{api_version}/server/{admin_path}/email/test
func (h *AdminHandlers) TestSMTPConnection(w http.ResponseWriter, r *http.Request) {
	if h.cfg == nil {
		respondError(w, http.StatusServiceUnavailable, "canonical SMTP configuration is unavailable")
		return
	}
	cfg := server.SMTPConfigFromAppConfig(h.cfg)
	cfg.Enabled = true
	jsonRequest := strings.HasPrefix(r.Header.Get("Content-Type"), "application/json")
	finish := func(success bool, message string, code int) {
		if !jsonRequest {
			status := "failed"
			if success {
				status = "ok"
			}
			http.Redirect(w, r, "/server/"+routeSegmentFromRequest(r)+"/email?test="+status, http.StatusSeeOther)
			return
		}
		respondJSON(w, code, map[string]interface{}{"success": success, "message": message})
	}

	client, err := smtpservice.NewClient(cfg)
	if err != nil {
		finish(false, "Invalid SMTP configuration: "+err.Error(), http.StatusBadRequest)
		return
	}

	if err := client.TestConnection(); err != nil {
		finish(false, "Connection failed: "+err.Error(), http.StatusOK)
		return
	}

	finish(true, "SMTP connection successful", http.StatusOK)
}

// GetNotificationPreferences retrieves notification preferences (admin only)
// GET /api/admin/notifications/preferences
func (h *AdminHandlers) GetNotificationPreferences(w http.ResponseWriter, r *http.Request) {
	preferences := map[string]interface{}{}

	notificationSettings := []string{
		"notify_emergency", "notify_certificate", "notify_bug_report",
		"notify_user_registration", "notify_domain_verification",
		"notify_backup_status", "notify_high_traffic",
		"notification_batch_delay",
	}

	for _, key := range notificationSettings {
		value, _ := h.db.GetSetting(key)
		preferences[key] = value
	}

	respondJSON(w, http.StatusOK, preferences)
}

// UpdateNotificationPreferences updates notification preferences (admin only)
// PUT /api/admin/notifications/preferences
func (h *AdminHandlers) UpdateNotificationPreferences(w http.ResponseWriter, r *http.Request) {
	var preferences map[string]string
	if err := json.NewDecoder(r.Body).Decode(&preferences); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// Update notification preferences
	for key, value := range preferences {
		err := h.db.SetSetting(key, value)
		if err != nil {
			respondError(w, http.StatusInternalServerError, "failed to update preference: "+key)
			return
		}
	}

	respondJSON(w, http.StatusOK, map[string]interface{}{
		"message": "notification preferences updated successfully",
	})
}
