package server

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"strings"
)

// PWA provides Progressive Web App support
type PWA struct {
	manifest   *WebAppManifest
	buildStamp string
}

// WebAppManifest represents a PWA manifest
type WebAppManifest struct {
	Name            string       `json:"name"`
	ShortName       string       `json:"short_name"`
	Description     string       `json:"description"`
	StartURL        string       `json:"start_url"`
	Scope           string       `json:"scope"`
	Display         string       `json:"display"`
	Orientation     string       `json:"orientation"`
	BackgroundColor string       `json:"background_color"`
	ThemeColor      string       `json:"theme_color"`
	Icons           []Icon       `json:"icons"`
	Categories      []string     `json:"categories"`
	Shortcuts       []Shortcut   `json:"shortcuts,omitempty"`
	Screenshots     []Screenshot `json:"screenshots,omitempty"`
}

// Icon represents a PWA icon
type Icon struct {
	Src     string `json:"src"`
	Sizes   string `json:"sizes"`
	Type    string `json:"type"`
	Purpose string `json:"purpose,omitempty"`
}

// Screenshot represents a PWA screenshot
type Screenshot struct {
	Src        string `json:"src"`
	Sizes      string `json:"sizes"`
	Type       string `json:"type"`
	FormFactor string `json:"form_factor,omitempty"`
}

type Shortcut struct {
	Name  string `json:"name"`
	URL   string `json:"url"`
	Icons []Icon `json:"icons,omitempty"`
}

// NewPWA creates a new PWA instance
func NewPWA(siteName, siteDescription string) *PWA {
	return &PWA{
		manifest: &WebAppManifest{
			Name:            siteName,
			ShortName:       "Cassocial",
			Description:     siteDescription,
			StartURL:        "/?source=pwa",
			Scope:           "/",
			Display:         "standalone",
			Orientation:     "any",
			BackgroundColor: "#282a36",
			ThemeColor:      "#bd93f9",
			Icons: []Icon{
				{Src: "/static/icons/icon-72.png", Sizes: "72x72", Type: "image/png"},
				{Src: "/static/icons/icon-96.png", Sizes: "96x96", Type: "image/png"},
				{Src: "/static/icons/icon-128.png", Sizes: "128x128", Type: "image/png"},
				{Src: "/static/icons/icon-144.png", Sizes: "144x144", Type: "image/png"},
				{Src: "/static/icons/icon-152.png", Sizes: "152x152", Type: "image/png"},
				{Src: "/static/icons/icon-192.png", Sizes: "192x192", Type: "image/png"},
				{Src: "/static/icons/icon-384.png", Sizes: "384x384", Type: "image/png"},
				{Src: "/static/icons/icon-512.png", Sizes: "512x512", Type: "image/png"},
				{Src: "/static/icons/icon-maskable-192.png", Sizes: "192x192", Type: "image/png", Purpose: "maskable"},
				{Src: "/static/icons/icon-maskable-512.png", Sizes: "512x512", Type: "image/png", Purpose: "maskable"},
			},
			Categories: []string{"social", "productivity"},
			Shortcuts: []Shortcut{{
				Name: "Preferences",
				URL:  "/server/preferences?source=shortcut",
				Icons: []Icon{{
					Src: "/static/icons/shortcut-preferences.png", Sizes: "96x96", Type: "image/png",
				}},
			}},
		},
	}
}

// SetBuildStamp configures the cache version used by the service worker.
func (p *PWA) SetBuildStamp(stamp string) {
	if stamp != "" {
		p.buildStamp = stamp
	}
}

// ServeManifest serves the PWA manifest.json
func (p *PWA) ServeManifest(w http.ResponseWriter, r *http.Request) {
	if p.notModified(w, r) {
		return
	}
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", p.etag())
	w.Header().Set("Content-Type", "application/manifest+json")
	_ = json.NewEncoder(w).Encode(p.manifest)
}

// ServeServiceWorker serves the service worker JavaScript
func (p *PWA) ServeServiceWorker(w http.ResponseWriter, r *http.Request) {
	stamp := p.stamp()
	serviceWorker, err := fs.ReadFile(StaticFS, "static/js/sw.js")
	if err != nil {
		http.Error(w, "service worker unavailable", http.StatusInternalServerError)
		return
	}
	body := strings.NewReplacer("{asset_stamp}", stamp).Replace(string(serviceWorker))
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", p.etag())
	w.Header().Set("Content-Type", "application/javascript")
	w.Header().Set("Service-Worker-Allowed", "/")
	_, _ = w.Write([]byte(body))
}

func (p *PWA) stamp() string {
	if p.buildStamp != "" {
		return p.buildStamp
	}
	return "dev-" + BuildCommitID
}

func (p *PWA) etag() string {
	return `"` + p.stamp() + `"`
}

func (p *PWA) notModified(w http.ResponseWriter, r *http.Request) bool {
	w.Header().Set("Cache-Control", "no-cache")
	etag := p.etag()
	w.Header().Set("ETag", etag)
	for _, candidate := range strings.Split(r.Header.Get("If-None-Match"), ",") {
		candidate = strings.TrimSpace(candidate)
		if candidate == "*" || candidate == etag || strings.TrimPrefix(candidate, "W/") == etag {
			w.WriteHeader(http.StatusNotModified)
			return true
		}
	}
	return false
}
