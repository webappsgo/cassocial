package handler

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/common/netutil"
	"github.com/webappsgo/cassocial/src/config"
)

type adminTrackingPageData struct {
	BaseTemplateData
	Tracking        config.TrackingConfig
	Preview         string
	URLVisible      bool
	URLRequired     bool
	URLOptional     bool
	ReadOnlyOwner   string
	ReadOnlyMessage string
}

func (rt *Router) serveAdminTracking(w http.ResponseWriter, r *http.Request) {
	data := rt.adminTrackingPageData(r, rt.cfg.Server.Tracking)
	if r.URL.Query().Get("saved") == "1" {
		data.FlashSuccess = data.T("admin.tracking.saved")
	}
	renderTemplate(w, "admin_tracking", data)
}

func (rt *Router) updateAdminTracking(w http.ResponseWriter, r *http.Request) {
	owner, err := rt.cfg.TrackingSettingOwner()
	if err != nil || owner != "server.yml" {
		data := rt.adminTrackingPageData(r, rt.cfg.Server.Tracking)
		renderTemplateStatus(w, "admin_tracking", data, http.StatusConflict)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, rt.i18n.Translate("admin.tracking.invalid", rt.i18n.DetectLanguage(r)), http.StatusBadRequest)
		return
	}
	tracking := config.TrackingConfig{
		Type: strings.ToLower(strings.TrimSpace(r.FormValue("type"))),
		ID:   strings.TrimSpace(r.FormValue("id")),
		URL:  strings.TrimSpace(r.FormValue("url")),
	}
	if r.FormValue("action") == "select_provider" {
		renderTemplate(w, "admin_tracking", rt.adminTrackingPageData(r, tracking))
		return
	}
	if err := tracking.Validate(); err != nil {
		data := rt.adminTrackingPageData(r, tracking)
		data.FlashError = trackingValidationMessage(rt, r, tracking, err)
		renderTemplateStatus(w, "admin_tracking", data, http.StatusBadRequest)
		return
	}
	if r.FormValue("action") == "test" {
		data := rt.adminTrackingPageData(r, tracking)
		if tracking.URL == "" {
			data.FlashSuccess = data.T("admin.tracking.connection.hosted")
		} else if status, err := testTrackingEndpoint(r, tracking.URL); err != nil {
			data.FlashError = data.T("admin.tracking.connection.failed")
		} else {
			message := data.T("admin.tracking.connection.status")
			data.FlashSuccess = strings.ReplaceAll(message, "{status}", strconv.Itoa(status))
		}
		renderTemplate(w, "admin_tracking", data)
		return
	}
	if r.FormValue("action") != "save" {
		http.Error(w, rt.i18n.Translate("admin.tracking.invalid_action", rt.i18n.DetectLanguage(r)), http.StatusBadRequest)
		return
	}
	previous := rt.cfg.Server.Tracking
	rt.cfg.Server.Tracking = tracking
	if err := rt.cfg.SavePrivacyArea(); err != nil {
		rt.cfg.Server.Tracking = previous
		data := rt.adminTrackingPageData(r, tracking)
		data.FlashError = data.T("admin.tracking.save_failed")
		renderTemplateStatus(w, "admin_tracking", data, http.StatusInternalServerError)
		return
	}
	if rt.logger != nil {
		rt.logger.LogAuditSource("", "tracking.settings_updated", "server.tracking", "web", map[string]interface{}{"type": tracking.Type})
	}
	http.Redirect(w, r, adminPageBase(rt)+"/tracking?saved=1", http.StatusSeeOther)
}

func (rt *Router) adminTrackingPageData(r *http.Request, tracking config.TrackingConfig) adminTrackingPageData {
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.tracking.title")
	base.ActiveNav = "tracking"
	preview := base.T("admin.tracking.preview.disabled")
	if generated, ok := trackerFor(tracking); ok {
		preview = generated.tags
		if generated.body != "" {
			if preview != "" {
				preview += "\n"
			}
			preview += `<script async src="/server/tracking.js"></script>` + "\n" + generated.body
		}
	}
	data := adminTrackingPageData{
		BaseTemplateData: base,
		Tracking:         tracking,
		Preview:          preview,
		URLVisible:       tracking.Type == "matomo" || tracking.Type == "piwik" || tracking.Type == "owa" || tracking.Type == "umami" || tracking.Type == "fathom" || tracking.Type == "plausible",
		URLRequired:      tracking.Type == "matomo" || tracking.Type == "piwik" || tracking.Type == "owa" || tracking.Type == "umami",
		URLOptional:      tracking.Type == "fathom" || tracking.Type == "plausible",
	}
	owner, err := rt.cfg.TrackingSettingOwner()
	if err != nil {
		data.ReadOnlyOwner = "configuration files"
	} else if owner != "server.yml" {
		data.ReadOnlyOwner = owner
	}
	if data.ReadOnlyOwner != "" {
		data.ReadOnlyMessage = strings.ReplaceAll(base.T("admin.tracking.read_only"), "{file}", data.ReadOnlyOwner)
	}
	return data
}

func trackingValidationMessage(rt *Router, r *http.Request, tracking config.TrackingConfig, err error) string {
	message := err.Error()
	key := "admin.tracking.error.unknown"
	switch {
	case strings.Contains(message, "Google Analytics ID"):
		key = "admin.tracking.error.google"
	case strings.Contains(message, "ID must be an integer"):
		key = "admin.tracking.error.matomo_id"
	case strings.Contains(message, "matomo/piwik requires URL"):
		key = "admin.tracking.error.matomo_url"
	case strings.Contains(message, "owa requires"):
		key = "admin.tracking.error.owa"
	case strings.Contains(message, "fathom requires"):
		key = "admin.tracking.error.fathom"
	case strings.Contains(message, "plausible requires"):
		key = "admin.tracking.error.plausible"
	case strings.Contains(message, "umami requires"):
		key = "admin.tracking.error.umami"
	case strings.Contains(message, "cloudflare requires"):
		key = "admin.tracking.error.cloudflare"
	case strings.Contains(message, "tracking URL"):
		key = "admin.tracking.error.url"
	case strings.Contains(message, "unknown tracking type"):
		key = "admin.tracking.error.unknown"
	}
	localized := rt.i18n.Translate(key, rt.i18n.DetectLanguage(r))
	return strings.ReplaceAll(localized, "{type}", tracking.Type)
}

func testTrackingEndpoint(r *http.Request, endpoint string) (int, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return 0, errors.New("tracking endpoint must be a public HTTPS URL")
	}
	host := parsed.Hostname()
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	addresses, err := net.DefaultResolver.LookupNetIP(r.Context(), "ip", host)
	if err != nil || len(addresses) == 0 {
		return 0, errors.New("tracking endpoint could not be resolved")
	}
	for _, address := range addresses {
		if !netutil.IsPublicIP(address) {
			return 0, errors.New("tracking endpoint resolves to a restricted address")
		}
	}
	request, err := http.NewRequestWithContext(r.Context(), http.MethodGet, parsed.String(), nil)
	if err != nil {
		return 0, err
	}
	request.Header.Set("User-Agent", "Cassocial-Analytics-Connection-Test")
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			requestHost, requestPort, splitErr := net.SplitHostPort(address)
			if splitErr != nil || !strings.EqualFold(requestHost, host) || requestPort != port {
				return nil, errors.New("tracking endpoint address changed")
			}
			dialer := net.Dialer{Timeout: 5 * time.Second}
			var lastErr error
			for _, ip := range addresses {
				connection, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if dialErr == nil {
					return connection, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, err
	}
	defer func() { _ = response.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	return response.StatusCode, nil
}
