package handler

import (
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/model"
	"github.com/webappsgo/cassocial/src/server/store"
)

// ShortlinkHandler handles shortlink operations
type ShortlinkHandler struct {
	config *config.Config
	db     *store.DB
}

// NewShortlinkHandler creates a new shortlink handler
func NewShortlinkHandler(cfg *config.Config, db *store.DB) *ShortlinkHandler {
	return &ShortlinkHandler{
		config: cfg,
		db:     db,
	}
}

// Shortlink represents a short URL
type Shortlink struct {
	ID        string `json:"id"`
	Code      string `json:"code"`
	URL       string `json:"url"`
	UserID    string `json:"user_id"`
	Clicks    int    `json:"clicks"`
	ExpiresAt string `json:"expires_at,omitempty"`
	CreatedAt string `json:"created_at"`
}

// CreateShortlinkRequest represents a shortlink creation request
type CreateShortlinkRequest struct {
	ProfileID  string `json:"profile_id"`
	URL        string `json:"url"`
	CustomCode string `json:"custom_code,omitempty"` // Optional custom short code
	ExpiresIn  int    `json:"expires_in,omitempty"`  // Optional expiry in hours
}

// HandleCreateShortlink creates a new shortlink
func (h *ShortlinkHandler) HandleCreateShortlink(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		h.renderError(w, http.StatusUnauthorized, "Authentication required")
		return
	}

	var req CreateShortlinkRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.renderError(w, http.StatusBadRequest, "Invalid request")
		return
	}

	if err := (&model.Shortlink{TargetURL: req.URL}).Validate(); err != nil {
		h.renderError(w, http.StatusBadRequest, "A public HTTP or HTTPS URL is required")
		return
	}
	if strings.TrimSpace(req.ProfileID) == "" {
		h.renderError(w, http.StatusBadRequest, "Profile ID is required")
		return
	}
	profile, err := h.db.GetProfileByID(req.ProfileID)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && profile.UserID != userID) {
		h.renderError(w, http.StatusNotFound, "Profile not found")
		return
	}
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, "Failed to retrieve profile")
		return
	}

	// Generate or validate custom code
	code := req.CustomCode
	if code == "" {
		code, err = h.generateShortCode()
		if err != nil {
			h.renderError(w, http.StatusInternalServerError, "Could not generate short code")
			return
		}
	} else {
		if !isValidShortCode(code) {
			h.renderError(w, http.StatusBadRequest, "Invalid custom code. Use 3-20 alphanumeric characters.")
			return
		}

		if existing, err := h.db.GetShortlinkByCode(code); err == nil && existing != nil {
			h.renderError(w, http.StatusConflict, "Short code already in use")
			return
		} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
			h.renderError(w, http.StatusInternalServerError, "Failed to check short code")
			return
		}
	}

	// Calculate expiry
	var expiresAt *time.Time
	var expiresAtStr string
	if req.ExpiresIn > 0 {
		expiry := time.Now().Add(time.Duration(req.ExpiresIn) * time.Hour)
		expiresAt = &expiry
		expiresAtStr = expiry.Format(time.RFC3339)
	}

	shortlink := &store.Shortlink{
		ID:        generateUUID(),
		ShortCode: code,
		TargetURL: req.URL,
		ProfileID: req.ProfileID,
		ExpiresAt: expiresAt,
		CreatedAt: time.Now(),
	}

	if err := h.db.CreateShortlink(shortlink); err != nil {
		h.renderError(w, http.StatusInternalServerError, "Failed to create shortlink")
		return
	}

	// Build short URL
	shortURL := h.publicURL(r, "/s/"+url.PathEscape(code))

	h.renderJSON(w, http.StatusCreated, map[string]interface{}{
		"status":     "success",
		"message":    "Shortlink created successfully",
		"code":       code,
		"short_url":  shortURL,
		"target_url": req.URL,
		"expires_at": expiresAtStr,
	})
}

// HandleRedirectShortlink redirects a shortlink and tracks click
func (h *ShortlinkHandler) HandleRedirectShortlink(w http.ResponseWriter, r *http.Request) {
	code := r.PathValue("code")
	if code == "" {
		code = strings.TrimPrefix(r.URL.Path, "/s/")
	}
	if code == "" {
		http.NotFound(w, r)
		return
	}

	shortlink, err := h.db.GetShortlinkByCode(code)
	if err != nil || shortlink == nil {
		http.NotFound(w, r)
		return
	}

	if shortlink.ExpiresAt != nil && time.Now().After(*shortlink.ExpiresAt) {
		http.Error(w, "This link has expired", http.StatusGone)
		return
	}

	if err := h.db.IncrementShortlinkClickCount(shortlink.ID); err != nil {
		log.Printf("ERROR: failed to increment click count for shortlink %q: %v", shortlink.ID, err)
	}

	http.Redirect(w, r, shortlink.TargetURL, http.StatusTemporaryRedirect)
}

// HandleGetShortlink returns shortlink information
func (h *ShortlinkHandler) HandleGetShortlink(w http.ResponseWriter, r *http.Request) {
	code := r.PathValue("code")
	if code == "" {
		h.renderError(w, http.StatusBadRequest, "Shortlink code required")
		return
	}

	sl, err := h.db.GetShortlinkByCode(code)
	if err != nil || sl == nil {
		h.renderError(w, http.StatusNotFound, "Shortlink not found")
		return
	}

	h.renderJSON(w, http.StatusOK, map[string]interface{}{
		"code":       sl.ShortCode,
		"url":        sl.TargetURL,
		"clicks":     sl.ClickCount,
		"created_at": sl.CreatedAt.Format(time.RFC3339),
	})
}

// HandleListShortlinks lists user's shortlinks
func (h *ShortlinkHandler) HandleListShortlinks(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		h.renderError(w, http.StatusUnauthorized, "Authentication required")
		return
	}

	profiles, err := h.db.GetProfilesByUserID(userID)
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, "Failed to retrieve shortlinks")
		return
	}

	result := make([]map[string]interface{}, 0)
	for _, profile := range profiles {
		rows, err := h.db.GetShortlinksByProfileID(profile.ID)
		if err != nil {
			h.renderError(w, http.StatusInternalServerError, "Failed to retrieve shortlinks")
			return
		}
		for _, sl := range rows {
			entry := map[string]interface{}{
				"id":         sl.ID,
				"profile_id": sl.ProfileID,
				"code":       sl.ShortCode,
				"url":        sl.TargetURL,
				"clicks":     sl.ClickCount,
				"created_at": sl.CreatedAt.Format(time.RFC3339),
			}
			if sl.ExpiresAt != nil {
				entry["expires_at"] = sl.ExpiresAt.Format(time.RFC3339)
			}
			result = append(result, entry)
		}
	}

	h.renderJSON(w, http.StatusOK, map[string]interface{}{
		"shortlinks": result,
		"total":      len(result),
	})
}

// HandleDeleteShortlink deletes a shortlink
func (h *ShortlinkHandler) HandleDeleteShortlink(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		h.renderError(w, http.StatusUnauthorized, "Authentication required")
		return
	}

	code := r.PathValue("code")
	if code == "" {
		h.renderError(w, http.StatusBadRequest, "Shortlink code required")
		return
	}

	sl, err := h.db.GetShortlinkByCode(code)
	if err != nil || sl == nil {
		h.renderError(w, http.StatusNotFound, "Shortlink not found")
		return
	}

	owned, err := h.profileOwnedByUser(sl.ProfileID, userID)
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, "Failed to verify shortlink ownership")
		return
	}
	if !owned {
		h.renderError(w, http.StatusForbidden, "You do not own this shortlink")
		return
	}

	if err := h.db.DeleteShortlink(sl.ID); err != nil {
		h.renderError(w, http.StatusInternalServerError, "Failed to delete shortlink")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// HandleShortlinkAnalytics returns analytics for a shortlink
func (h *ShortlinkHandler) HandleShortlinkAnalytics(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		h.renderError(w, http.StatusUnauthorized, "Authentication required")
		return
	}

	code := r.URL.Query().Get("code")
	if code == "" {
		h.renderError(w, http.StatusBadRequest, "Shortlink code required")
		return
	}

	sl, err := h.db.GetShortlinkByCode(code)
	if err != nil || sl == nil {
		h.renderError(w, http.StatusNotFound, "Shortlink not found")
		return
	}

	owned, err := h.profileOwnedByUser(sl.ProfileID, userID)
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, "Failed to verify shortlink ownership")
		return
	}
	if !owned {
		h.renderError(w, http.StatusForbidden, "You do not own this shortlink")
		return
	}

	h.renderJSON(w, http.StatusOK, map[string]interface{}{
		"code":          sl.ShortCode,
		"total_clicks":  sl.ClickCount,
		"clicks_by_day": []interface{}{},
		"top_referers":  []interface{}{},
		"top_countries": []interface{}{},
	})
}

func (h *ShortlinkHandler) profileOwnedByUser(profileID, userID string) (bool, error) {
	profile, err := h.db.GetProfileByID(profileID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return profile.UserID == userID, nil
}

// HandleShortlinkQR generates QR code for a shortlink
func (h *ShortlinkHandler) HandleShortlinkQR(w http.ResponseWriter, r *http.Request) {
	code := r.URL.Query().Get("code")
	if code == "" {
		h.renderError(w, http.StatusBadRequest, "Shortlink code required")
		return
	}

	// Build short URL
	shortURL := h.publicURL(r, "/s/"+url.PathEscape(code))
	if shortURL == "" {
		h.renderError(w, http.StatusServiceUnavailable, "Public URL is unavailable")
		return
	}

	// Redirect to QR handler
	http.Redirect(w, r, "/api/v1/qr?url="+url.QueryEscape(shortURL), http.StatusTemporaryRedirect)
}

func (h *ShortlinkHandler) publicURL(r *http.Request, route string) string {
	configuredBase := ""
	if h.config != nil {
		configuredBase = h.config.Server.BaseURL
	}
	return buildPublicURL(r, configuredBase, route)
}

// Helper functions

// generateShortCode generates a random short code
func (h *ShortlinkHandler) generateShortCode() (string, error) {
	return generateShortCodeFrom(rand.Reader)
}

func generateShortCodeFrom(reader io.Reader) (string, error) {
	// Generate 6-character alphanumeric code
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	const length = 6
	code := make([]byte, length)
	limit := big.NewInt(int64(len(chars)))
	for index := range code {
		value, err := rand.Int(reader, limit)
		if err != nil {
			return "", err
		}
		code[index] = chars[value.Int64()]
	}
	return string(code), nil
}

// isValidShortCode validates a custom short code
func isValidShortCode(code string) bool {
	if len(code) < 3 || len(code) > 20 {
		return false
	}

	// Only alphanumeric characters
	for _, c := range code {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return false
		}
	}

	return true
}

// renderJSON renders a JSON response
func (h *ShortlinkHandler) renderJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

// renderError renders an error response
func (h *ShortlinkHandler) renderError(w http.ResponseWriter, status int, message string) {
	h.renderJSON(w, status, map[string]string{
		"error": message,
	})
}
