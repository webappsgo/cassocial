package handler

import (
	"encoding/json"
	"html"
	"net/http"
	"strings"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/store"
)

// PublicHandler handles public-facing pages
type PublicHandler struct {
	config *config.Config
	db     *store.DB
}

// NewPublicHandler creates a new public handler
func NewPublicHandler(cfg *config.Config, db *store.DB) *PublicHandler {
	return &PublicHandler{
		config: cfg,
		db:     db,
	}
}

// HandleHomepage handles the homepage
func (h *PublicHandler) HandleHomepage(w http.ResponseWriter, r *http.Request) {
	// If path is not root, might be a profile slug
	if r.URL.Path != "/" {
		h.HandleProfilePage(w, r)
		return
	}

	// Render homepage
	data := map[string]interface{}{
		"site_name":          h.config.Cassocial.SiteName,
		"site_description":   h.config.Cassocial.SiteDescription,
		"allow_registration": h.config.Server.Users.Enabled && h.config.Server.Users.Registration.Mode == "open",
	}

	h.renderJSON(w, http.StatusOK, data)
}

// HandleProfilePage renders a public profile page
func (h *PublicHandler) HandleProfilePage(w http.ResponseWriter, r *http.Request) {
	// Extract slug from URL path
	slug := strings.TrimPrefix(r.URL.Path, "/")
	slug = strings.Split(slug, "/")[0] // Get first part of path

	if slug == "" || slug == "api" || slug == "admin" || slug == "healthz" {
		http.NotFound(w, r)
		return
	}

	// Get client info for analytics
	_ = getIPAddress(r)
	_ = r.UserAgent()
	_ = r.Referer()

	profileData := map[string]interface{}{
		"slug":        slug,
		"title":       "Profile Title",
		"description": "Profile description",
		"avatar":      "",
		"theme":       "dark",
		"links":       []interface{}{},
		"seo": map[string]string{
			"title":       "Profile Title",
			"description": "Profile description",
			"image":       "",
			"url":         r.URL.String(),
		},
	}

	h.renderJSON(w, http.StatusOK, profileData)
}

// HandleProfilePreview renders a profile preview (for editing)
func (h *PublicHandler) HandleProfilePreview(w http.ResponseWriter, r *http.Request) {
	h.renderJSON(w, http.StatusOK, map[string]string{
		"status": "preview",
	})
}

// HandleSitemap generates a sitemap.xml
func (h *PublicHandler) HandleSitemap(w http.ResponseWriter, r *http.Request) {
	sitemapURL := buildPublicURL(r, h.config.Server.BaseURL, "/")
	var entries string
	if sitemapURL != "" {
		entries = "    <url>\n        <loc>" + html.EscapeString(sitemapURL) + "</loc>\n        <changefreq>daily</changefreq>\n        <priority>1.0</priority>\n    </url>\n"
	}
	sitemap := `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
` + entries + `</urlset>`

	w.Header().Set("Content-Type", "application/xml")
	_, _ = w.Write([]byte(sitemap))
}

// HandleRobotsTxt generates robots.txt
func (h *PublicHandler) HandleRobotsTxt(w http.ResponseWriter, r *http.Request) {
	var robots strings.Builder
	robots.WriteString("User-agent: *\nAllow: /\nDisallow: /admin\nDisallow: /api\n")
	if siteURL := buildPublicURL(r, h.config.Server.BaseURL, ""); siteURL != "" {
		robots.WriteString("\nSitemap: " + siteURL + "/sitemap.xml\n")
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(robots.String()))
}

// HandleSecurityTxt generates security.txt
func (h *PublicHandler) HandleSecurityTxt(w http.ResponseWriter, r *http.Request) {
	var security strings.Builder
	security.WriteString("Contact: https://github.com/webappsgo/cassocial/security\n")
	if languages := preferredSecurityLanguages(h.config.Server.I18N.AvailableLanguages, h.config.Server.I18N.DefaultLanguage, r.Host); languages != "" {
		security.WriteString("Preferred-Languages: " + languages + "\n")
	}
	if siteURL := buildPublicURL(r, h.config.Server.BaseURL, ""); siteURL != "" {
		security.WriteString("Canonical: " + siteURL + "/.well-known/security.txt\n")
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(security.String()))
}

// renderJSON renders a JSON response
func (h *PublicHandler) renderJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}
