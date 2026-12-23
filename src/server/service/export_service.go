package service

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/server/model"
	"github.com/webappsgo/cassocial/src/server/store"
)

var (
	ErrUnsupportedExportFormat = errors.New("unsupported export format")
	ErrProfileAccessDenied     = errors.New("profile access denied")
)

// AnalyticsRecord holds a single analytics aggregation row.
type AnalyticsRecord struct {
	EventType string
	Count     int
	Date      string
}

// ExportService handles exporting profile data to various formats
type ExportService struct {
	db             *store.DB
	profileService *ProfileService
	linkService    *LinkService
}

// NewExportService creates a new export service
func NewExportService(db *store.DB, profileService *ProfileService, linkService *LinkService) *ExportService {
	return &ExportService{
		db:             db,
		profileService: profileService,
		linkService:    linkService,
	}
}

// ExportProfile exports a profile in the specified format
func (s *ExportService) ExportProfile(profileID, userID, format string) ([]byte, string, error) {
	return s.ExportProfileWithTimestamp(profileID, userID, format, "")
}

// ExportProfileWithTimestamp exports a profile and accepts a preformatted
// timestamp for human-readable HTML output.
func (s *ExportService) ExportProfileWithTimestamp(profileID, userID, format, exportedAt string) ([]byte, string, error) {
	// Get profile
	profile, err := s.profileService.GetByID(profileID)
	if err != nil {
		return nil, "", fmt.Errorf("failed to get profile: %w", err)
	}

	// Check ownership
	if profile.UserID != userID {
		return nil, "", ErrProfileAccessDenied
	}

	// Get links
	links, err := s.linkService.GetByProfileID(profileID)
	if err != nil {
		return nil, "", fmt.Errorf("failed to get links: %w", err)
	}

	// Export based on format
	switch format {
	case "json":
		return s.exportToJSON(profile, links)
	case "csv":
		return s.exportToCSV(profile, links)
	case "html":
		if exportedAt == "" {
			exportedAt = time.Now().UTC().Format("January 02, 2006 at 15:04:05 MST")
		}
		return s.exportToHTMLWithTimestamp(profile, links, exportedAt)
	case "pdf":
		return s.exportToPDF(profile, links)
	case "vcard":
		return s.exportToVCard(profile, links)
	default:
		return nil, "", ErrUnsupportedExportFormat
	}
}

// ExportToJSON exports profile to JSON format
func (s *ExportService) exportToJSON(profile *model.Profile, links []*model.Link) ([]byte, string, error) {
	data := map[string]interface{}{
		"profile": map[string]interface{}{
			"slug":              profile.Slug,
			"display_name":      profile.DisplayName,
			"bio":               profile.Bio,
			"avatar_url":        profile.AvatarURL,
			"header_image_url":  profile.HeaderImageURL,
			"show_usernames":    profile.ShowUsernames,
			"is_public":         profile.IsPublic,
			"analytics_enabled": profile.AnalyticsEnabled,
			"meta_title":        profile.MetaTitle,
			"meta_description":  profile.MetaDescription,
			"created_at":        profile.CreatedAt,
			"updated_at":        profile.UpdatedAt,
		},
		"links":       []map[string]interface{}{},
		"exported_at": time.Now(),
		"version":     "1.0.0",
	}

	// Add links
	linkList := make([]map[string]interface{}, 0, len(links))
	for _, link := range links {
		linkList = append(linkList, map[string]interface{}{
			"title":            link.Title,
			"username":         link.Username,
			"url":              link.URL,
			"icon_url":         link.IconURL,
			"background_color": link.BackgroundColor,
			"text_color":       link.TextColor,
			"position":         link.Position,
			"is_active":        link.IsActive,
			"click_count":      link.ClickCount,
		})
	}
	data["links"] = linkList

	// Marshal to JSON
	jsonData, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return nil, "", fmt.Errorf("failed to marshal JSON: %w", err)
	}

	filename := fmt.Sprintf("%s-export.json", profile.Slug)
	return jsonData, filename, nil
}

// ExportToCSV exports profile links to CSV format
func (s *ExportService) exportToCSV(profile *model.Profile, links []*model.Link) ([]byte, string, error) {
	var buf bytes.Buffer
	writer := csv.NewWriter(&buf)

	// Write header
	header := []string{"Title", "URL", "Username", "Position", "Active", "Click Count"}
	if err := writer.Write(header); err != nil {
		return nil, "", fmt.Errorf("failed to write CSV header: %w", err)
	}

	// Write links
	for _, link := range links {
		record := []string{
			link.Title,
			link.URL,
			link.Username,
			fmt.Sprintf("%d", link.Position),
			fmt.Sprintf("%t", link.IsActive),
			fmt.Sprintf("%d", link.ClickCount),
		}

		if err := writer.Write(record); err != nil {
			return nil, "", fmt.Errorf("failed to write CSV record: %w", err)
		}
	}

	writer.Flush()
	if err := writer.Error(); err != nil {
		return nil, "", fmt.Errorf("CSV writer error: %w", err)
	}

	filename := fmt.Sprintf("%s-links.csv", profile.Slug)
	return buf.Bytes(), filename, nil
}

// ExportToHTML exports profile to standalone HTML page
func (s *ExportService) exportToHTML(profile *model.Profile, links []*model.Link) ([]byte, string, error) {
	return s.exportToHTMLWithTimestamp(profile, links, time.Now().UTC().Format("January 02, 2006 at 15:04:05 MST"))
}

func (s *ExportService) exportToHTMLWithTimestamp(profile *model.Profile, links []*model.Link, exportedAt string) ([]byte, string, error) {
	var html strings.Builder

	// Build HTML
	html.WriteString("<!DOCTYPE html>\n")
	html.WriteString("<html lang=\"en\">\n")
	html.WriteString("<head>\n")
	html.WriteString("  <meta charset=\"UTF-8\">\n")
	html.WriteString("  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n")
	fmt.Fprintf(&html, "  <title>%s</title>\n", escapeHTML(profile.DisplayName))

	if profile.MetaDescription != "" {
		fmt.Fprintf(&html, "  <meta name=\"description\" content=\"%s\">\n", escapeHTML(profile.MetaDescription))
	}

	// Add basic styles
	html.WriteString("  <style>\n")
	html.WriteString("    * { margin: 0; padding: 0; box-sizing: border-box; }\n")
	html.WriteString("    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #282a36; color: #f8f8f2; padding: 2rem; }\n")
	html.WriteString("    .container { max-width: 680px; margin: 0 auto; }\n")
	html.WriteString("    .profile { text-align: center; margin-bottom: 2rem; }\n")
	html.WriteString("    .avatar { width: 120px; height: 120px; border-radius: 50%; margin-bottom: 1rem; }\n")
	html.WriteString("    .display-name { font-size: 2rem; font-weight: bold; margin-bottom: 0.5rem; }\n")
	html.WriteString("    .bio { color: #6272a4; margin-bottom: 2rem; }\n")
	html.WriteString("    .links { display: flex; flex-direction: column; gap: 1rem; }\n")
	html.WriteString("    .link { background: #44475a; padding: 1rem; border-radius: 12px; text-decoration: none; color: inherit; display: block; transition: transform 0.2s; }\n")
	html.WriteString("    .link:hover { transform: translateY(-2px); background: #6272a4; }\n")
	html.WriteString("    .link-title { font-weight: 500; }\n")
	html.WriteString("    .footer { text-align: center; margin-top: 2rem; color: #6272a4; font-size: 0.875rem; }\n")
	html.WriteString("  </style>\n")
	html.WriteString("</head>\n")
	html.WriteString("<body>\n")
	html.WriteString("  <div class=\"container\">\n")

	// Profile section
	html.WriteString("    <div class=\"profile\">\n")
	if profile.AvatarURL != "" {
		fmt.Fprintf(&html, "      <img src=\"%s\" alt=\"%s\" class=\"avatar\">\n", escapeHTML(profile.AvatarURL), escapeHTML(profile.DisplayName))
	}
	fmt.Fprintf(&html, "      <h1 class=\"display-name\">%s</h1>\n", escapeHTML(profile.DisplayName))
	if profile.Bio != "" {
		fmt.Fprintf(&html, "      <p class=\"bio\">%s</p>\n", escapeHTML(profile.Bio))
	}
	html.WriteString("    </div>\n")

	// Links section
	html.WriteString("    <div class=\"links\">\n")
	for _, link := range links {
		if !link.IsActive {
			continue
		}

		fmt.Fprintf(&html, "      <a href=\"%s\" class=\"link\" target=\"_blank\" rel=\"noopener noreferrer\">\n", escapeHTML(link.URL))
		fmt.Fprintf(&html, "        <div class=\"link-title\">%s</div>\n", escapeHTML(link.Title))
		html.WriteString("      </a>\n")
	}
	html.WriteString("    </div>\n")

	// Footer
	html.WriteString("    <div class=\"footer\">\n")
	fmt.Fprintf(&html, "      <p>Exported from Cassocial on %s</p>\n", escapeHTML(exportedAt))
	html.WriteString("    </div>\n")

	html.WriteString("  </div>\n")
	html.WriteString("</body>\n")
	html.WriteString("</html>\n")

	filename := fmt.Sprintf("%s.html", profile.Slug)
	return []byte(html.String()), filename, nil
}

// ExportToPDF exports profile to a real, valid PDF document (pure Go, no deps).
func (s *ExportService) exportToPDF(profile *model.Profile, links []*model.Link) ([]byte, string, error) {
	// US Letter page (612 x 792 points).
	const (
		pageWidth  = 612.0
		pageHeight = 792.0
		leftMargin = 56.0
		bottom     = 56.0
	)

	doc := newPDFDoc(pageWidth, pageHeight)
	doc.setFillColor(0, 0, 0)

	y := pageHeight - 56.0
	doc.text(leftMargin, y, 20, profile.DisplayName)
	y -= 28

	if profile.Bio != "" {
		doc.text(leftMargin, y, 11, profile.Bio)
		y -= 22
	}

	y -= 8
	doc.text(leftMargin, y, 14, "Links")
	y -= 22

	for _, link := range links {
		if !link.IsActive {
			continue
		}
		if y < bottom {
			// Single-page export; stop once the page is full.
			break
		}
		doc.text(leftMargin, y, 11, fmt.Sprintf("%s: %s", link.Title, link.URL))
		y -= 16
	}

	filename := fmt.Sprintf("%s.pdf", profile.Slug)
	return doc.render(), filename, nil
}

// ExportToVCard exports profile to vCard format (VCF)
func (s *ExportService) exportToVCard(profile *model.Profile, links []*model.Link) ([]byte, string, error) {
	var vcard strings.Builder

	// vCard 3.0 format
	vcard.WriteString("BEGIN:VCARD\n")
	vcard.WriteString("VERSION:3.0\n")

	// Full name
	fmt.Fprintf(&vcard, "FN:%s\n", profile.DisplayName)

	// Structured name (simplified)
	fmt.Fprintf(&vcard, "N:%s;;;;\n", profile.DisplayName)

	// Nickname/username
	fmt.Fprintf(&vcard, "NICKNAME:%s\n", profile.Slug)

	// Bio as note
	if profile.Bio != "" {
		fmt.Fprintf(&vcard, "NOTE:%s\n", profile.Bio)
	}

	// Avatar photo
	if profile.AvatarURL != "" {
		fmt.Fprintf(&vcard, "PHOTO;VALUE=URI:%s\n", profile.AvatarURL)
	}

	// Add URLs from links
	for _, link := range links {
		if link.IsActive {
			// Add as URL with label
			fmt.Fprintf(&vcard, "URL;TYPE=%s:%s\n", link.Title, link.URL)
		}
	}

	// Profile URL
	fmt.Fprintf(&vcard, "URL;TYPE=PROFILE:https://casjay.link/%s\n", profile.Slug)

	// Timestamp
	fmt.Fprintf(&vcard, "REV:%s\n", time.Now().Format("2006-01-02T15:04:05Z"))

	vcard.WriteString("END:VCARD\n")

	filename := fmt.Sprintf("%s.vcf", profile.Slug)
	return []byte(vcard.String()), filename, nil
}

// ExportAnalytics exports analytics data for a profile
func (s *ExportService) ExportAnalytics(profileID, userID string, startDate, endDate time.Time, format string) ([]byte, string, error) {
	// Get profile to check ownership
	profile, err := s.profileService.GetByID(profileID)
	if err != nil {
		return nil, "", fmt.Errorf("failed to get profile: %w", err)
	}

	if profile.UserID != userID {
		return nil, "", ErrProfileAccessDenied
	}

	// Query analytics data
	query := `
		SELECT event_type, COUNT(*) as count, DATE(created_at) as date
		FROM analytics
		WHERE profile_id = ? AND created_at >= ? AND created_at < ?
		GROUP BY event_type, DATE(created_at)
		ORDER BY date DESC
	`

	rows, err := s.db.QueryR(query, profileID, s.db.BindTime(startDate), s.db.BindTime(endDate))
	if err != nil {
		return nil, "", fmt.Errorf("failed to query analytics: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var records []AnalyticsRecord
	for rows.Next() {
		var record AnalyticsRecord
		if err := rows.Scan(&record.EventType, &record.Count, &record.Date); err != nil {
			continue
		}
		records = append(records, record)
	}

	// Export based on format
	switch format {
	case "json":
		return s.exportAnalyticsJSON(profile, records)
	case "csv":
		return s.exportAnalyticsCSV(profile, records)
	default:
		return nil, "", ErrUnsupportedExportFormat
	}
}

func (s *ExportService) exportAnalyticsJSON(profile *model.Profile, records []AnalyticsRecord) ([]byte, string, error) {
	data := map[string]interface{}{
		"profile_id":   profile.ID,
		"profile_slug": profile.Slug,
		"analytics":    records,
		"exported_at":  time.Now(),
	}

	jsonData, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return nil, "", fmt.Errorf("failed to marshal JSON: %w", err)
	}

	filename := fmt.Sprintf("%s-analytics.json", profile.Slug)
	return jsonData, filename, nil
}

func (s *ExportService) exportAnalyticsCSV(profile *model.Profile, records []AnalyticsRecord) ([]byte, string, error) {
	var buf bytes.Buffer
	writer := csv.NewWriter(&buf)

	// Write header
	header := []string{"Date", "Event Type", "Count"}
	if err := writer.Write(header); err != nil {
		return nil, "", fmt.Errorf("failed to write CSV header: %w", err)
	}

	for _, rec := range records {
		writer.Write([]string{rec.Date, rec.EventType, fmt.Sprintf("%d", rec.Count)}) //nolint:errcheck
	}

	writer.Flush()

	filename := fmt.Sprintf("%s-analytics.csv", profile.Slug)
	return buf.Bytes(), filename, nil
}

// Helper function to escape HTML entities
func escapeHTML(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	s = strings.ReplaceAll(s, "\"", "&quot;")
	s = strings.ReplaceAll(s, "'", "&#39;")
	return s
}
