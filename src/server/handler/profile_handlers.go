package handler

import (
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/model"
	"github.com/webappsgo/cassocial/src/server/store"
)

// ProfileHandlers handles profile-related HTTP requests
type ProfileHandlers struct {
	db             *store.DB
	baseURL        string
	learnedOrigins func() []string
}

var lookupCustomDomainTXT = net.LookupTXT

// NewProfileHandlers creates a new ProfileHandlers instance
func NewProfileHandlers(db *store.DB, baseURL ...string) *ProfileHandlers {
	handlers := &ProfileHandlers{db: db}
	if len(baseURL) > 0 {
		handlers.baseURL = baseURL[0]
	}
	return handlers
}

// CreateProfileRequest represents a profile creation request
type CreateProfileRequest struct {
	Slug            string  `json:"slug"`
	DisplayName     string  `json:"display_name"`
	Bio             string  `json:"bio,omitempty"`
	AvatarURL       string  `json:"avatar_url,omitempty"`
	HeaderImageURL  string  `json:"header_image_url,omitempty"`
	ShowUsernames   bool    `json:"show_usernames"`
	Visibility      *string `json:"visibility,omitempty"`
	IsPublic        *bool   `json:"is_public,omitempty"`
	MetaTitle       string  `json:"meta_title,omitempty"`
	MetaDescription string  `json:"meta_description,omitempty"`
}

// UpdateProfileRequest represents a profile update request
type UpdateProfileRequest struct {
	DisplayName      string  `json:"display_name,omitempty"`
	Bio              string  `json:"bio,omitempty"`
	AvatarURL        string  `json:"avatar_url,omitempty"`
	HeaderImageURL   string  `json:"header_image_url,omitempty"`
	ShowUsernames    *bool   `json:"show_usernames,omitempty"`
	Visibility       *string `json:"visibility,omitempty"`
	IsPublic         *bool   `json:"is_public,omitempty"`
	AnalyticsEnabled *bool   `json:"analytics_enabled,omitempty"`
	QRCodeEnabled    *bool   `json:"qr_code_enabled,omitempty"`
	MetaTitle        string  `json:"meta_title,omitempty"`
	MetaDescription  string  `json:"meta_description,omitempty"`
	OgImageURL       string  `json:"og_image_url,omitempty"`
	CustomCSS        string  `json:"custom_css,omitempty"`
}

// ListProfiles lists all profiles for the authenticated user
// GET /api/profiles
func (h *ProfileHandlers) ListProfiles(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	accountID, err := h.db.AccountIDArg("user", userID)
	if err != nil {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	query := `SELECT id, user_id, slug, COALESCE(display_name,''), COALESCE(bio,''), COALESCE(avatar_url,''),
			  COALESCE(header_image_url,''), COALESCE(theme_id,''), COALESCE(custom_css,''),
			  show_usernames, is_public,
			  COALESCE(custom_domain,''), domain_verified, analytics_enabled,
			  COALESCE(meta_title,''), COALESCE(meta_description,''), COALESCE(og_image_url,''),
			  view_count, qr_code_enabled, created_at, updated_at
			  FROM profiles WHERE user_id = ? ORDER BY created_at DESC`

	if h.db.Driver == "postgres" {
		query = replaceQuestionMarks(query, 1)
	}

	rows, err := h.db.QueryR(query, accountID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to fetch profiles")
		return
	}
	defer func() { _ = rows.Close() }()

	profiles := []model.Profile{}
	for rows.Next() {
		var p model.Profile
		err := rows.Scan(&p.ID, &p.UserID, &p.Slug, &p.DisplayName, &p.Bio, &p.AvatarURL,
			&p.HeaderImageURL, &p.ThemeID, &p.CustomCSS, &p.ShowUsernames, &p.IsPublic,
			&p.CustomDomain, &p.DomainVerified, &p.AnalyticsEnabled,
			&p.MetaTitle, &p.MetaDescription, &p.OgImageURL, &p.ViewCount, &p.QRCodeEnabled,
			&p.CreatedAt, &p.UpdatedAt)
		if err != nil {
			continue
		}
		profiles = append(profiles, p)
	}

	items := make([]map[string]any, 0, len(profiles))
	for i := range profiles {
		item, err := profileJSON(h.db, &profiles[i])
		if err != nil {
			respondError(w, http.StatusInternalServerError, "failed to encode profile owner ID")
			return
		}
		items = append(items, item)
	}
	respondJSON(w, http.StatusOK, items)
}

func (h *ProfileHandlers) CreateProfileFormDescriptor(w http.ResponseWriter, r *http.Request) {
	respondJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"data": map[string]any{
			"method": http.MethodPost,
			"action": strings.TrimSuffix(r.URL.Path, "/new"),
			"fields": []map[string]any{
				{"name": "slug", "type": "string", "required": true, "min_length": 3, "max_length": 50, "pattern": `^[A-Za-z0-9_-]+$`},
				{"name": "display_name", "type": "string", "required": false, "max_length": 100},
				{"name": "bio", "type": "string", "required": false, "max_length": 500},
				{"name": "avatar_url", "type": "url", "required": false},
				{"name": "header_image_url", "type": "url", "required": false},
				{"name": "meta_title", "type": "string", "required": false, "max_length": 60},
				{"name": "meta_description", "type": "string", "required": false, "max_length": 160},
				{"name": "visibility", "type": "string", "required": false, "enum": []string{"public", "private"}},
				{"name": "show_usernames", "type": "boolean", "required": false},
			},
		},
	})
}

// GetProfile retrieves a specific profile
// GET /api/profiles/{id}
func (h *ProfileHandlers) GetProfile(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	profileID := r.PathValue("id")
	if profileID == "" {
		respondError(w, http.StatusBadRequest, "profile ID required")
		return
	}

	profile, err := h.getProfileByID(profileID)
	if err != nil {
		respondError(w, http.StatusNotFound, "profile not found")
		return
	}

	// Ensure user owns this profile
	if profile.UserID != userID {
		respondError(w, http.StatusForbidden, "access denied")
		return
	}

	response, err := profileJSON(h.db, profile)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to encode profile owner ID")
		return
	}
	respondJSON(w, http.StatusOK, response)
}

// CreateProfile creates a new profile
// POST /api/profiles
func (h *ProfileHandlers) CreateProfile(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var req CreateProfileRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	isPublic, err := requestedProfileVisibility(req.Visibility, req.IsPublic, false)
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Check max profiles per user
	maxProfiles, err := h.maxProfilesPerUser()
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to read profile limit")
		return
	}

	currentCount, err := h.getProfileCount(userID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to count profiles")
		return
	}
	if currentCount >= maxProfiles {
		respondError(w, http.StatusForbidden, "maximum number of profiles reached")
		return
	}

	// Check if slug exists
	slugExists, err := h.slugExists(req.Slug)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to check profile slug")
		return
	}
	if slugExists {
		respondError(w, http.StatusConflict, "slug already exists")
		return
	}

	// Create profile
	profile := &model.Profile{
		UserID:           userID,
		Slug:             req.Slug,
		DisplayName:      req.DisplayName,
		Bio:              req.Bio,
		AvatarURL:        req.AvatarURL,
		HeaderImageURL:   req.HeaderImageURL,
		ThemeID:          "00000000-0000-0000-0000-000000000001",
		ShowUsernames:    req.ShowUsernames,
		IsPublic:         isPublic,
		AnalyticsEnabled: true,
		QRCodeEnabled:    true,
		MetaTitle:        req.MetaTitle,
		MetaDescription:  req.MetaDescription,
		CreatedAt:        time.Now(),
		UpdatedAt:        time.Now(),
	}

	// Validate profile
	if err := profile.Validate(); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Insert profile
	query := `INSERT INTO profiles (id, user_id, slug, display_name, bio, avatar_url,
			  header_image_url, theme_id, show_usernames, is_public, analytics_enabled,
			  qr_code_enabled, meta_title, meta_description, created_at, updated_at)
			  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	if h.db.Driver == "postgres" {
		query = `INSERT INTO profiles (user_id, slug, display_name, bio, avatar_url,
				 header_image_url, theme_id, show_usernames, is_public, analytics_enabled,
				 qr_code_enabled, meta_title, meta_description, created_at, updated_at)
				 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
				 RETURNING id`
		err := h.db.QueryRowR(query, profile.UserID, profile.Slug, profile.DisplayName,
			profile.Bio, profile.AvatarURL, profile.HeaderImageURL, profile.ThemeID,
			profile.ShowUsernames, profile.IsPublic, profile.AnalyticsEnabled,
			profile.QRCodeEnabled, profile.MetaTitle, profile.MetaDescription,
			h.db.BindTime(profile.CreatedAt), h.db.BindTime(profile.UpdatedAt)).Scan(&profile.ID)
		if err != nil {
			respondError(w, http.StatusInternalServerError, "failed to create profile")
			return
		}
	} else {
		profile.ID = generateUUID()
		_, err := h.db.ExecR(query, profile.ID, profile.UserID, profile.Slug,
			profile.DisplayName, profile.Bio, profile.AvatarURL, profile.HeaderImageURL,
			profile.ThemeID, profile.ShowUsernames, profile.IsPublic, profile.AnalyticsEnabled,
			profile.QRCodeEnabled, profile.MetaTitle, profile.MetaDescription,
			h.db.BindTime(profile.CreatedAt), h.db.BindTime(profile.UpdatedAt))
		if err != nil {
			respondError(w, http.StatusInternalServerError, "failed to create profile")
			return
		}
	}

	response, err := profileJSON(h.db, profile)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to encode profile owner ID")
		return
	}
	respondJSON(w, http.StatusCreated, response)
}

// UpdateProfile updates an existing profile
// PUT /api/profiles/{id}
func (h *ProfileHandlers) UpdateProfile(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	profileID := r.PathValue("id")
	if profileID == "" {
		respondError(w, http.StatusBadRequest, "profile ID required")
		return
	}

	// Get existing profile
	profile, err := h.getProfileByID(profileID)
	if err != nil {
		respondError(w, http.StatusNotFound, "profile not found")
		return
	}

	// Ensure user owns this profile
	if profile.UserID != userID {
		respondError(w, http.StatusForbidden, "access denied")
		return
	}

	var req UpdateProfileRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	isPublic, err := requestedProfileVisibility(req.Visibility, req.IsPublic, profile.IsPublic)
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Update fields
	if req.DisplayName != "" {
		profile.DisplayName = req.DisplayName
	}
	if req.Bio != "" {
		profile.Bio = req.Bio
	}
	if req.AvatarURL != "" {
		profile.AvatarURL = req.AvatarURL
	}
	if req.HeaderImageURL != "" {
		profile.HeaderImageURL = req.HeaderImageURL
	}
	if req.ShowUsernames != nil {
		profile.ShowUsernames = *req.ShowUsernames
	}
	profile.IsPublic = isPublic
	if req.AnalyticsEnabled != nil {
		profile.AnalyticsEnabled = *req.AnalyticsEnabled
	}
	if req.QRCodeEnabled != nil {
		profile.QRCodeEnabled = *req.QRCodeEnabled
	}
	if req.MetaTitle != "" {
		profile.MetaTitle = req.MetaTitle
	}
	if req.MetaDescription != "" {
		profile.MetaDescription = req.MetaDescription
	}
	if req.OgImageURL != "" {
		profile.OgImageURL = req.OgImageURL
	}
	if req.CustomCSS != "" {
		profile.CustomCSS = req.CustomCSS
	}

	profile.UpdatedAt = time.Now()

	// Validate profile
	if err := profile.Validate(); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Update in database
	query := `UPDATE profiles SET display_name = ?, bio = ?, avatar_url = ?,
			  header_image_url = ?, show_usernames = ?, is_public = ?,
			  analytics_enabled = ?,
			  qr_code_enabled = ?, meta_title = ?, meta_description = ?, og_image_url = ?,
			  custom_css = ?, updated_at = ? WHERE id = ?`

	if h.db.Driver == "postgres" {
		query = replaceQuestionMarks(query, 14)
	}

	_, err = h.db.ExecR(query, profile.DisplayName, profile.Bio, profile.AvatarURL,
		profile.HeaderImageURL, profile.ShowUsernames, profile.IsPublic,
		profile.AnalyticsEnabled,
		profile.QRCodeEnabled, profile.MetaTitle, profile.MetaDescription, profile.OgImageURL,
		profile.CustomCSS, h.db.BindTime(profile.UpdatedAt), profileID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to update profile")
		return
	}

	response, err := profileJSON(h.db, profile)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to encode profile owner ID")
		return
	}
	respondJSON(w, http.StatusOK, response)
}

func requestedProfileVisibility(visibility *string, legacyIsPublic *bool, current bool) (bool, error) {
	if visibility != nil {
		var isPublic bool
		switch *visibility {
		case "public":
			isPublic = true
		case "private":
			isPublic = false
		default:
			return false, fmt.Errorf("visibility must be public or private")
		}
		if legacyIsPublic != nil && *legacyIsPublic != isPublic {
			return false, fmt.Errorf("visibility conflicts with is_public")
		}
		return isPublic, nil
	}
	if legacyIsPublic != nil {
		return *legacyIsPublic, nil
	}
	return current, nil
}

// DeleteProfile deletes a profile
// DELETE /api/profiles/{id}
func (h *ProfileHandlers) DeleteProfile(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	profileID := r.PathValue("id")
	if profileID == "" {
		respondError(w, http.StatusBadRequest, "profile ID required")
		return
	}

	// Get profile
	profile, err := h.getProfileByID(profileID)
	if err != nil {
		respondError(w, http.StatusNotFound, "profile not found")
		return
	}

	// Ensure user owns this profile
	if profile.UserID != userID {
		respondError(w, http.StatusForbidden, "access denied")
		return
	}

	// Delete profile (cascade will delete related data)
	query := "DELETE FROM profiles WHERE id = ?"
	if h.db.Driver == "postgres" {
		query = "DELETE FROM profiles WHERE id = $1"
	}

	_, err = h.db.ExecR(query, profileID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to delete profile")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// DuplicateProfile duplicates an existing profile
// POST /api/profiles/{id}/duplicate
func (h *ProfileHandlers) DuplicateProfile(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	profileID := r.PathValue("id")
	if profileID == "" {
		respondError(w, http.StatusBadRequest, "profile ID required")
		return
	}

	// Get original profile
	original, err := h.getProfileByID(profileID)
	if err != nil {
		respondError(w, http.StatusNotFound, "profile not found")
		return
	}

	// Ensure user owns this profile
	if original.UserID != userID {
		respondError(w, http.StatusForbidden, "access denied")
		return
	}

	// Check max profiles limit
	maxProfiles, err := h.maxProfilesPerUser()
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to read profile limit")
		return
	}

	currentCount, err := h.getProfileCount(userID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to count profiles")
		return
	}
	if currentCount >= maxProfiles {
		respondError(w, http.StatusForbidden, "maximum number of profiles reached")
		return
	}

	// Create new slug
	newSlug := original.Slug + "-copy"
	counter := 1
	for {
		exists, err := h.slugExists(newSlug)
		if err != nil {
			respondError(w, http.StatusInternalServerError, "failed to check profile slug")
			return
		}
		if !exists {
			break
		}
		newSlug = original.Slug + "-copy-" + strconv.Itoa(counter)
		counter++
	}

	// Create duplicate profile
	duplicate := *original
	duplicate.Slug = newSlug
	duplicate.CreatedAt = time.Now()
	duplicate.UpdatedAt = time.Now()
	duplicate.ViewCount = 0

	// Insert duplicate
	query := `INSERT INTO profiles (id, user_id, slug, display_name, bio, avatar_url,
			  header_image_url, theme_id, custom_css, show_usernames, is_public,
			  analytics_enabled, qr_code_enabled, meta_title, meta_description, og_image_url,
			  created_at, updated_at)
			  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	if h.db.Driver == "postgres" {
		query = `INSERT INTO profiles (user_id, slug, display_name, bio, avatar_url,
				 header_image_url, theme_id, custom_css, show_usernames, is_public,
				 analytics_enabled, qr_code_enabled, meta_title, meta_description, og_image_url,
				 created_at, updated_at)
				 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
				 RETURNING id`
		err = h.db.QueryRowR(query, duplicate.UserID, duplicate.Slug, duplicate.DisplayName,
			duplicate.Bio, duplicate.AvatarURL, duplicate.HeaderImageURL, duplicate.ThemeID,
			duplicate.CustomCSS, duplicate.ShowUsernames, duplicate.IsPublic,
			duplicate.AnalyticsEnabled, duplicate.QRCodeEnabled, duplicate.MetaTitle,
			duplicate.MetaDescription, duplicate.OgImageURL, h.db.BindTime(duplicate.CreatedAt),
			h.db.BindTime(duplicate.UpdatedAt)).Scan(&duplicate.ID)
	} else {
		duplicate.ID = generateUUID()
		_, err = h.db.ExecR(query, duplicate.ID, duplicate.UserID, duplicate.Slug,
			duplicate.DisplayName, duplicate.Bio, duplicate.AvatarURL, duplicate.HeaderImageURL,
			duplicate.ThemeID, duplicate.CustomCSS, duplicate.ShowUsernames, duplicate.IsPublic,
			duplicate.AnalyticsEnabled, duplicate.QRCodeEnabled, duplicate.MetaTitle,
			duplicate.MetaDescription, duplicate.OgImageURL, h.db.BindTime(duplicate.CreatedAt),
			h.db.BindTime(duplicate.UpdatedAt))
	}

	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to duplicate profile")
		return
	}

	respondJSON(w, http.StatusCreated, duplicate)
}

// GenerateQRCode generates a QR code for the profile
// GET /api/profiles/{id}/qr
func (h *ProfileHandlers) GenerateQRCode(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	profileID := r.PathValue("id")
	if profileID == "" {
		respondError(w, http.StatusBadRequest, "profile ID required")
		return
	}

	// Get profile
	profile, err := h.getProfileByID(profileID)
	if err != nil {
		respondError(w, http.StatusNotFound, "profile not found")
		return
	}

	// Ensure user owns this profile
	if profile.UserID != userID {
		respondError(w, http.StatusForbidden, "access denied")
		return
	}

	profileURL := h.profilePublicURL(r, profile.Slug, profile.CustomDomain, profile.DomainVerified)
	if profileURL == "" {
		respondError(w, http.StatusServiceUnavailable, "public profile URL could not be resolved")
		return
	}
	serveProfileQRCode(w, r, profileURL)
}

// VerifyDomain verifies a custom domain for the profile
// POST /api/profiles/{id}/verify-domain
func (h *ProfileHandlers) VerifyDomain(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.GetUserIDFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	profileID := r.PathValue("id")
	if profileID == "" {
		respondError(w, http.StatusBadRequest, "profile ID required")
		return
	}

	// Get profile
	profile, err := h.getProfileByID(profileID)
	if err != nil {
		respondError(w, http.StatusNotFound, "profile not found")
		return
	}

	// Ensure user owns this profile
	if profile.UserID != userID {
		respondError(w, http.StatusForbidden, "access denied")
		return
	}

	if profile.CustomDomain == "" {
		respondError(w, http.StatusBadRequest, "no custom domain set for this profile")
		return
	}

	domain := profile.CustomDomain

	// Expected TXT record: cassocial-verify={profileID}
	expectedRecord := fmt.Sprintf("cassocial-verify=%s", profileID)

	verificationName := "_verify." + domain
	txtRecords, err := lookupCustomDomainTXT(verificationName)
	if err != nil {
		respondError(w, http.StatusBadRequest, "TXT record lookup failed")
		return
	}

	verified := false
	for _, record := range txtRecords {
		if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(record)), []byte(expectedRecord)) == 1 {
			verified = true
			break
		}
	}

	if !verified {
		respondJSON(w, http.StatusOK, map[string]interface{}{
			"verified":        false,
			"required_record": expectedRecord,
			"message":         fmt.Sprintf("TXT record not found. Add TXT record \"%s\" to your DNS for domain %s", expectedRecord, verificationName),
		})
		return
	}

	// Mark domain as verified in DB
	_, err = h.db.ExecR(
		"UPDATE profiles SET domain_verified = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
		true, profileID,
	)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to update domain verification status")
		return
	}

	respondJSON(w, http.StatusOK, map[string]interface{}{
		"verified": true,
		"domain":   domain,
		"message":  "Domain verified successfully",
	})
}

// Helper functions

func (h *ProfileHandlers) getProfileByID(id string) (*model.Profile, error) {
	profile := &model.Profile{}
	query := `SELECT id, user_id, slug, COALESCE(display_name,''), COALESCE(bio,''), COALESCE(avatar_url,''),
			  COALESCE(header_image_url,''), COALESCE(theme_id,''), COALESCE(custom_css,''),
			  show_usernames, is_public,
			  COALESCE(custom_domain,''), domain_verified,
			  analytics_enabled, COALESCE(meta_title,''), COALESCE(meta_description,''),
			  COALESCE(og_image_url,''), view_count, qr_code_enabled,
			  created_at, updated_at FROM profiles WHERE id = ?`

	if h.db.Driver == "postgres" {
		query = replaceQuestionMarks(query, 1)
	}

	err := h.db.QueryRowR(query, id).Scan(&profile.ID, &profile.UserID, &profile.Slug,
		&profile.DisplayName, &profile.Bio, &profile.AvatarURL, &profile.HeaderImageURL,
		&profile.ThemeID, &profile.CustomCSS, &profile.ShowUsernames, &profile.IsPublic,
		&profile.CustomDomain,
		&profile.DomainVerified, &profile.AnalyticsEnabled, &profile.MetaTitle,
		&profile.MetaDescription, &profile.OgImageURL, &profile.ViewCount, &profile.QRCodeEnabled,
		&profile.CreatedAt, &profile.UpdatedAt)

	return profile, err
}

func (h *ProfileHandlers) getProfileCount(userID string) (int, error) {
	accountID, err := h.db.AccountIDArg("user", userID)
	if err != nil {
		return 0, err
	}
	var count int
	query := "SELECT COUNT(*) FROM profiles WHERE user_id = ?"
	if h.db.Driver == "postgres" {
		query = "SELECT COUNT(*) FROM profiles WHERE user_id = $1"
	}
	err = h.db.QueryRowR(query, accountID).Scan(&count)
	return count, err
}

func (h *ProfileHandlers) maxProfilesPerUser() (int, error) {
	value, err := h.db.GetSetting("max_profiles_per_user")
	if errors.Is(err, sql.ErrNoRows) {
		return 5, nil
	}
	if err != nil {
		return 0, err
	}
	limit, err := strconv.Atoi(value)
	if err != nil || limit == 0 {
		return 5, nil
	}
	return limit, nil
}

func (h *ProfileHandlers) slugExists(slug string) (bool, error) {
	var count int
	query := "SELECT COUNT(*) FROM profiles WHERE slug = ?"
	if h.db.Driver == "postgres" {
		query = "SELECT COUNT(*) FROM profiles WHERE slug = $1"
	}
	if err := h.db.QueryRowR(query, slug).Scan(&count); err != nil {
		return false, err
	}
	return count > 0, nil
}
