package handler

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/skip2/go-qrcode"
	"github.com/webappsgo/cassocial/src/server/service"
	"github.com/webappsgo/cassocial/src/server/store"
)

func profilePublicURL(db *store.DB, r *http.Request, baseURL, slug, customDomain string, domainVerified bool) string {
	var learned []string
	if db != nil {
		learned, _ = db.ListLearnedOrigins(time.Now())
	}
	return profilePublicURLWithLearned(r, baseURL, slug, customDomain, domainVerified, learned)
}

func profilePublicURLWithLearned(r *http.Request, baseURL, slug, customDomain string, domainVerified bool, learned []string) string {
	if domainVerified {
		if origin, ok := publicOrigin("https", customDomain); ok {
			return origin
		}
	}
	origins := publicRequestOriginsWithLearned(r, learned)
	if len(origins) == 0 {
		return ""
	}
	return origins[0] + requestBaseURL(r, baseURL) + "/" + url.PathEscape(slug)
}

func (h *ProfileHandlers) profilePublicURL(r *http.Request, slug, customDomain string, domainVerified bool) string {
	if h.learnedOrigins != nil {
		return profilePublicURLWithLearned(r, h.baseURL, slug, customDomain, domainVerified, h.learnedOrigins())
	}
	return profilePublicURL(h.db, r, h.baseURL, slug, customDomain, domainVerified)
}

func (h *PublicHandlers) profilePublicURL(r *http.Request, slug, customDomain string, domainVerified bool) string {
	if h.learnedOrigins != nil {
		return profilePublicURLWithLearned(r, h.baseURL, slug, customDomain, domainVerified, h.learnedOrigins())
	}
	return profilePublicURL(h.db, r, h.baseURL, slug, customDomain, domainVerified)
}

func serveProfileQRCode(w http.ResponseWriter, r *http.Request, profileURL string) {
	qrService := service.NewQRService(nil)
	settings := qrService.GetDefaultSettings()

	if size := r.URL.Query().Get("size"); size != "" {
		parsed, err := strconv.Atoi(size)
		if err != nil {
			respondError(w, http.StatusBadRequest, "QR size must be 128, 256, 512, or 1024")
			return
		}
		settings.Size = parsed
	}
	if format := r.URL.Query().Get("format"); format != "" {
		settings.Format = strings.ToLower(format)
	}
	if settings.Format != "png" && settings.Format != "svg" {
		respondError(w, http.StatusBadRequest, "QR format must be png or svg")
		return
	}

	data, err := qrService.GenerateQRCode(profileURL, settings)
	if err != nil {
		respondError(w, http.StatusBadRequest, "invalid QR code settings")
		return
	}
	contentType := "image/png"
	if settings.Format == "svg" {
		contentType = "image/svg+xml"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// QRHandler handles QR code generation
type QRHandler struct{}

// NewQRHandler creates a new QR code handler
func NewQRHandler() *QRHandler {
	return &QRHandler{}
}

// HandleGenerateQR generates a QR code
func (h *QRHandler) HandleGenerateQR(w http.ResponseWriter, r *http.Request) {
	// Get URL to encode
	url := r.URL.Query().Get("url")
	if url == "" {
		http.Error(w, "URL parameter required", http.StatusBadRequest)
		return
	}

	// Get size (default 256)
	sizeStr := r.URL.Query().Get("size")
	size := 256
	if sizeStr != "" {
		if s, err := strconv.Atoi(sizeStr); err == nil && s > 0 && s <= 1024 {
			size = s
		}
	}

	// Get format (default png)
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "png"
	}

	// Generate QR code
	switch format {
	case "png":
		h.generatePNG(w, url, size)
	case "svg":
		h.generateSVG(w, url, size)
	case "base64":
		h.generateBase64(w, url, size)
	default:
		http.Error(w, "Invalid format. Use png, svg, or base64", http.StatusBadRequest)
	}
}

// HandleProfileQR generates a QR code for a profile
func (h *QRHandler) HandleProfileQR(w http.ResponseWriter, r *http.Request) {
	slug := r.URL.Query().Get("slug")
	if slug == "" {
		http.Error(w, "Slug parameter required", http.StatusBadRequest)
		return
	}

	// Build profile URL using the request host
	profileURL := buildPublicURL(r, "", "/"+url.PathEscape(slug))
	if profileURL == "" {
		http.Error(w, "Public URL is unavailable", http.StatusServiceUnavailable)
		return
	}

	// Get size (default 256)
	sizeStr := r.URL.Query().Get("size")
	size := 256
	if sizeStr != "" {
		if s, err := strconv.Atoi(sizeStr); err == nil && s > 0 && s <= 1024 {
			size = s
		}
	}

	// Generate and serve QR code as PNG
	h.generatePNG(w, profileURL, size)
}

// generatePNG generates and serves a PNG QR code
func (h *QRHandler) generatePNG(w http.ResponseWriter, content string, size int) {
	png, err := qrcode.Encode(content, qrcode.Medium, size)
	if err != nil {
		http.Error(w, "Failed to generate QR code", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(png)
}

// generateSVG generates and serves an SVG QR code
func (h *QRHandler) generateSVG(w http.ResponseWriter, content string, size int) {
	qr, err := qrcode.New(content, qrcode.Medium)
	if err != nil {
		http.Error(w, "Failed to generate QR code", http.StatusInternalServerError)
		return
	}

	bitmap := qr.Bitmap()
	numModules := len(bitmap)
	if numModules == 0 {
		http.Error(w, "Failed to generate QR code bitmap", http.StatusInternalServerError)
		return
	}

	moduleSize := size / numModules
	if moduleSize < 1 {
		moduleSize = 1
	}
	svgSize := moduleSize * numModules

	var sb strings.Builder
	fmt.Fprintf(&sb, `<?xml version="1.0" encoding="UTF-8"?>`)
	fmt.Fprintf(&sb, `<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 %d %d" width="%d" height="%d">`,
		svgSize, svgSize, svgSize, svgSize)
	fmt.Fprintf(&sb, `<rect width="%d" height="%d" fill="white"/>`, svgSize, svgSize)

	for y, row := range bitmap {
		for x, module := range row {
			if module {
				fmt.Fprintf(&sb, `<rect x="%d" y="%d" width="%d" height="%d" fill="black"/>`,
					x*moduleSize, y*moduleSize, moduleSize, moduleSize)
			}
		}
	}

	fmt.Fprintf(&sb, `</svg>`)

	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = fmt.Fprint(w, sb.String())
}

// generateBase64 generates and returns a base64-encoded QR code
func (h *QRHandler) generateBase64(w http.ResponseWriter, content string, size int) {
	png, err := qrcode.Encode(content, qrcode.Medium, size)
	if err != nil {
		http.Error(w, "Failed to generate QR code", http.StatusInternalServerError)
		return
	}

	encoded := base64.StdEncoding.EncodeToString(png)
	dataURL := fmt.Sprintf("data:image/png;base64,%s", encoded)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"qr_code": dataURL,
	})
}
