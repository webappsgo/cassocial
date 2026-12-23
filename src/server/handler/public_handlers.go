package handler

import (
	"log"
	"net/http"

	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/model"
	"github.com/webappsgo/cassocial/src/server/store"
)

// PublicHandlers handles public API requests (no authentication required)
type PublicHandlers struct {
	db               *store.DB
	baseURL          string
	learnedOrigins   func() []string
	geoIPCountryCode func(string) (string, error)
}

// NewPublicHandlers creates a new PublicHandlers instance
func NewPublicHandlers(db *store.DB, baseURL ...string) *PublicHandlers {
	handlers := &PublicHandlers{db: db}
	if len(baseURL) > 0 {
		handlers.baseURL = baseURL[0]
	}
	return handlers
}

func (h *PublicHandlers) setGeoIP(geoip *server.GeoIP) {
	if geoip == nil {
		h.geoIPCountryCode = nil
		return
	}
	h.geoIPCountryCode = geoip.LookupCountry
}

func (h *PublicHandlers) analyticsCountry(ip string) string {
	if h.geoIPCountryCode == nil {
		return ""
	}
	country, err := h.geoIPCountryCode(ip)
	if err != nil {
		return ""
	}
	return country
}

// GetPublicProfile retrieves public profile data by username/slug
// GET /api/v1/profiles/{username}
func (h *PublicHandlers) GetPublicProfile(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	if username == "" {
		respondError(w, http.StatusBadRequest, "username required")
		return
	}

	// Get profile by slug
	profile := &model.Profile{}
	query := `SELECT id, user_id, slug, COALESCE(display_name,''), COALESCE(bio,''),
			  COALESCE(avatar_url,''), COALESCE(header_image_url,''), COALESCE(theme_id,''),
			  show_usernames, is_public, COALESCE(custom_domain,''),
			  domain_verified, COALESCE(meta_title,''), COALESCE(meta_description,''),
			  COALESCE(og_image_url,''), view_count, qr_code_enabled, created_at, updated_at
			  FROM profiles WHERE slug = ?`

	if h.db.Driver == "postgres" {
		query = replaceQuestionMarks(query, 1)
	}

	err := h.db.QueryRowR(query, username).Scan(&profile.ID, &profile.UserID, &profile.Slug,
		&profile.DisplayName, &profile.Bio, &profile.AvatarURL, &profile.HeaderImageURL,
		&profile.ThemeID, &profile.ShowUsernames, &profile.IsPublic,
		&profile.CustomDomain, &profile.DomainVerified, &profile.MetaTitle,
		&profile.MetaDescription, &profile.OgImageURL, &profile.ViewCount, &profile.QRCodeEnabled,
		&profile.CreatedAt, &profile.UpdatedAt)

	if err != nil {
		respondError(w, http.StatusNotFound, "profile not found")
		return
	}

	// Account privacy also hides otherwise-public link profiles.
	allowed, visibilityErr := h.canViewPublicProfile(r, profile.UserID, profile.IsPublic)
	if visibilityErr != nil {
		respondError(w, http.StatusInternalServerError, "unable to check profile visibility")
		return
	}
	if !allowed {
		http.NotFound(w, r)
		return
	}

	// Increment view count
	h.incrementViewCount(profile.ID)

	// Track analytics
	h.trackView(r, profile.ID)

	respondJSON(w, http.StatusOK, profile.PublicView())
}

// GetPublicProfileLinks retrieves links for a public profile
// GET /api/v1/profiles/{username}/links
func (h *PublicHandlers) GetPublicProfileLinks(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	if username == "" {
		respondError(w, http.StatusBadRequest, "username required")
		return
	}

	// Get profile by slug
	var profileID string
	var isPublic bool
	query := "SELECT id, user_id, is_public FROM profiles WHERE slug = ?"
	if h.db.Driver == "postgres" {
		query = "SELECT id, user_id, is_public FROM profiles WHERE slug = $1"
	}

	var profileOwnerID string
	err := h.db.QueryRowR(query, username).Scan(&profileID, &profileOwnerID, &isPublic)
	if err != nil {
		respondError(w, http.StatusNotFound, "profile not found")
		return
	}

	allowed, visibilityErr := h.canViewPublicProfile(r, profileOwnerID, isPublic)
	if visibilityErr != nil {
		respondError(w, http.StatusInternalServerError, "unable to check profile visibility")
		return
	}
	if !allowed {
		http.NotFound(w, r)
		return
	}

	// Get active links
	query = `SELECT COALESCE(title,''), COALESCE(username,''), COALESCE(url,''),
			 COALESCE(icon_url,''), COALESCE(background_color,''), COALESCE(text_color,''),
			 position
			 FROM links WHERE profile_id = ? AND is_active = ?
			 ORDER BY position ASC`

	if h.db.Driver == "postgres" {
		query = replaceQuestionMarks(query, 2)
	}

	rows, err := h.db.QueryR(query, profileID, true)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to fetch links")
		return
	}
	defer func() { _ = rows.Close() }()

	links := []model.PublicLink{}
	for rows.Next() {
		var link model.PublicLink
		err := rows.Scan(&link.Title, &link.Username, &link.URL, &link.IconURL,
			&link.BackgroundColor, &link.TextColor, &link.Position)
		if err != nil {
			continue
		}
		links = append(links, link)
	}

	respondJSON(w, http.StatusOK, links)
}

// GetPublicProfileQR generates QR code for a public profile
// GET /api/v1/profiles/{username}/qr
func (h *PublicHandlers) GetPublicProfileQR(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	if username == "" {
		respondError(w, http.StatusBadRequest, "username required")
		return
	}

	// Get profile by slug
	var profileID string
	var isPublic, qrEnabled bool
	var customDomain string
	var domainVerified bool
	query := "SELECT id, user_id, is_public, qr_code_enabled, COALESCE(custom_domain, ''), domain_verified FROM profiles WHERE slug = ?"
	if h.db.Driver == "postgres" {
		query = "SELECT id, user_id, is_public, qr_code_enabled, COALESCE(custom_domain, ''), domain_verified FROM profiles WHERE slug = $1"
	}

	var profileOwnerID string
	err := h.db.QueryRowR(query, username).Scan(&profileID, &profileOwnerID, &isPublic, &qrEnabled, &customDomain, &domainVerified)
	if err != nil {
		respondError(w, http.StatusNotFound, "profile not found")
		return
	}

	allowed, visibilityErr := h.canViewPublicProfile(r, profileOwnerID, isPublic)
	if visibilityErr != nil {
		respondError(w, http.StatusInternalServerError, "unable to check profile visibility")
		return
	}
	if !allowed {
		http.NotFound(w, r)
		return
	}

	if !qrEnabled {
		respondError(w, http.StatusForbidden, "QR code is disabled for this profile")
		return
	}

	profileURL := h.profilePublicURL(r, username, customDomain, domainVerified)
	if profileURL == "" {
		respondError(w, http.StatusServiceUnavailable, "public profile URL could not be resolved")
		return
	}
	serveProfileQRCode(w, r, profileURL)
}

// TrackLinkClick tracks a link click and redirects
// GET /api/v1/link/{id}/click
func (h *PublicHandlers) TrackLinkClick(w http.ResponseWriter, r *http.Request) {
	linkID := r.PathValue("id")
	if linkID == "" {
		respondError(w, http.StatusBadRequest, "link ID required")
		return
	}

	// Get link
	var link model.Link
	var profileOwnerID string
	var profileIsPublic bool
	query := `SELECT links.id, links.profile_id, links.url, links.is_active, profiles.user_id, profiles.is_public
			  FROM links JOIN profiles ON profiles.id = links.profile_id WHERE links.id = ?`
	if h.db.Driver == "postgres" {
		query = `SELECT links.id, links.profile_id, links.url, links.is_active, profiles.user_id, profiles.is_public
				  FROM links JOIN profiles ON profiles.id = links.profile_id WHERE links.id = $1`
	}

	err := h.db.QueryRowR(query, linkID).Scan(&link.ID, &link.ProfileID, &link.URL, &link.IsActive, &profileOwnerID, &profileIsPublic)
	if err != nil {
		respondError(w, http.StatusNotFound, "link not found")
		return
	}
	allowed, visibilityErr := h.canViewPublicProfile(r, profileOwnerID, profileIsPublic)
	if visibilityErr != nil {
		respondError(w, http.StatusInternalServerError, "unable to check profile visibility")
		return
	}
	if !allowed {
		http.NotFound(w, r)
		return
	}

	// Check if link is active
	if !link.IsActive {
		respondError(w, http.StatusForbidden, "link is inactive")
		return
	}

	// Increment click count
	h.incrementClickCount(linkID)

	// Track analytics
	h.trackClick(r, link.ProfileID, linkID)

	// Redirect to URL
	http.Redirect(w, r, link.URL, http.StatusTemporaryRedirect)
}

func canViewPrivateProfile(r *http.Request, profileOwnerID string) bool {
	requestUserID, ok := server.GetUserIDFromContext(r.Context())
	return ok && requestUserID == profileOwnerID
}

func (h *PublicHandlers) canViewPublicProfile(r *http.Request, ownerID string, profileIsPublic bool) (bool, error) {
	if !profileIsPublic && !canViewPrivateProfile(r, ownerID) {
		return false, nil
	}
	visibility, err := h.db.GetUserVisibility(ownerID)
	if err != nil {
		return false, err
	}
	if visibility == "private" && !canViewPrivateProfile(r, ownerID) {
		return false, nil
	}
	return true, nil
}

// Helper functions

func (h *PublicHandlers) incrementViewCount(profileID string) {
	query := "UPDATE profiles SET view_count = view_count + 1 WHERE id = ?"
	if h.db.Driver == "postgres" {
		query = "UPDATE profiles SET view_count = view_count + 1 WHERE id = $1"
	}
	if _, err := h.db.ExecR(query, profileID); err != nil {
		log.Printf("failed to increment profile view count: %v", err)
	}
}

func (h *PublicHandlers) incrementClickCount(linkID string) {
	query := "UPDATE links SET click_count = click_count + 1 WHERE id = ?"
	if h.db.Driver == "postgres" {
		query = "UPDATE links SET click_count = click_count + 1 WHERE id = $1"
	}
	if _, err := h.db.ExecR(query, linkID); err != nil {
		log.Printf("failed to increment link click count: %v", err)
	}
}

func (h *PublicHandlers) trackView(r *http.Request, profileID string) {
	// Get IP address
	ip := getIPAddress(r)
	ipHash := hashIP(ip)

	// Get device type
	deviceType := detectDeviceType(r.UserAgent())
	country := h.analyticsCountry(ip)

	// Insert analytics record
	query := `INSERT INTO analytics (id, profile_id, event_type, ip_hash, user_agent,
			  referrer, country, device_type, created_at)
			  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`

	if h.db.Driver == "postgres" {
		query = `INSERT INTO analytics (profile_id, event_type, ip_hash, user_agent,
				 referrer, country, device_type, created_at)
				 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`
		if _, err := h.db.ExecR(query, profileID, "view", ipHash, r.UserAgent(),
			r.Referer(), country, deviceType, h.db.BindTime(getCurrentTimestamp())); err != nil {
			log.Printf("failed to track profile view: %v", err)
		}
	} else {
		if _, err := h.db.ExecR(query, generateUUID(), profileID, "view", ipHash, r.UserAgent(),
			r.Referer(), country, deviceType, h.db.BindTime(getCurrentTimestamp())); err != nil {
			log.Printf("failed to track profile view: %v", err)
		}
	}
}

func (h *PublicHandlers) trackClick(r *http.Request, profileID, linkID string) {
	// Get IP address
	ip := getIPAddress(r)
	ipHash := hashIP(ip)

	// Get device type
	deviceType := detectDeviceType(r.UserAgent())
	country := h.analyticsCountry(ip)

	// Insert analytics record
	query := `INSERT INTO analytics (id, profile_id, link_id, event_type, ip_hash,
			  user_agent, referrer, country, device_type, created_at)
			  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	if h.db.Driver == "postgres" {
		query = `INSERT INTO analytics (profile_id, link_id, event_type, ip_hash,
				 user_agent, referrer, country, device_type, created_at)
				 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`
		if _, err := h.db.ExecR(query, profileID, linkID, "click", ipHash, r.UserAgent(),
			r.Referer(), country, deviceType, h.db.BindTime(getCurrentTimestamp())); err != nil {
			log.Printf("failed to track link click: %v", err)
		}
	} else {
		if _, err := h.db.ExecR(query, generateUUID(), profileID, linkID, "click", ipHash,
			r.UserAgent(), r.Referer(), country, deviceType, h.db.BindTime(getCurrentTimestamp())); err != nil {
			log.Printf("failed to track link click: %v", err)
		}
	}
}
