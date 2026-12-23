package handler

import (
	"net/http"
	"strings"
	"time"

	commonI18n "github.com/webappsgo/cassocial/src/common/i18n"
	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
)

func NewStartupMaintenanceDashboard(cfg *config.Config) server.StartupMaintenanceDashboard {
	if err := initTemplates(); err != nil {
		return func(w http.ResponseWriter, _ *http.Request, _ server.StartupMaintenanceDashboardData) {
			http.Error(w, "Service temporarily unavailable", http.StatusServiceUnavailable)
		}
	}
	return func(w http.ResponseWriter, r *http.Request, state server.StartupMaintenanceDashboardData) {
		language := startupMaintenanceLanguage(cfg, r)
		message := state.Message
		if message == "" {
			message = commonI18n.Translate(language, "health.maintenance.database_connection")
		}
		metadata, _ := commonI18n.LanguageFor(language)
		siteName := strings.TrimSpace(cfg.Server.Branding.Title)
		if siteName == "" {
			siteName = "Cassocial"
		}
		adminPath := routeSegment(cfg.Server.AdminPath, "administration")
		base := BaseTemplateData{
			Request:                   r,
			SiteName:                  siteName,
			Lang:                      language,
			LanguageName:              metadata.Name,
			Direction:                 metadata.Direction,
			AdminBase:                 "/server/" + adminPath,
			AdminPath:                 adminPath,
			AdminTheme:                "dark",
			AdminFontSize:             "medium",
			AdminDateFormat:           "auto",
			AdminTimeFormat:           "auto",
			MetaTitle:                 commonI18n.Translate(language, "admin.maintenance"),
			RuntimeCSSURL:             runtimeStylesheetURL(cfg.Server.Notifications.WebUI, cfg.Web.UI.Accent),
			CurrentYear:               time.Now().Year(),
			IsAdmin:                   true,
			SessionlessMaintenance:    true,
			MaintenanceReason:         state.Reason,
			MaintenanceMessage:        message,
			MaintenanceSince:          state.Since.UTC().Format(time.RFC3339),
			MaintenanceAttempts:       state.Attempts,
			MaintenanceRetrying:       state.Retrying,
			MaintenanceExhausted:      state.Exhausted,
			MaintenanceContactMissing: state.ContactMissing,
			T:                         func(key string) string { return commonI18n.Translate(language, key) },
		}
		renderTemplateStatusRequest(w, r, "admin_maintenance_dashboard", base, http.StatusServiceUnavailable)
	}
}

func startupMaintenanceLanguage(cfg *config.Config, r *http.Request) string {
	if r != nil {
		for _, candidate := range strings.Split(r.Header.Get("Accept-Language"), ",") {
			code := strings.TrimSpace(strings.SplitN(candidate, ";", 2)[0])
			code = strings.ToLower(strings.SplitN(code, "-", 2)[0])
			if _, ok := commonI18n.LanguageFor(code); ok {
				return code
			}
		}
	}
	if language := strings.ToLower(strings.TrimSpace(cfg.Server.I18N.DefaultLanguage)); language != "" {
		if _, ok := commonI18n.LanguageFor(language); ok {
			return language
		}
	}
	return "en"
}
