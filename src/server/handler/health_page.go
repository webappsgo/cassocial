package handler

import (
	"net/http"
	"strings"
	"time"

	commonformat "github.com/webappsgo/cassocial/src/common/format"
	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
)

type healthPageData struct {
	BaseTemplateData
	Body                            healthDocument
	DegradedReasons                 []string
	StatusClass                     string
	StatusIcon                      string
	StatusMessage                   string
	BuildDateDisplay                string
	CheckedDisplay                  string
	MaintenanceSinceDisplay         string
	MaintenanceReason               string
	MaintenanceMessage              string
	MaintenanceSelfHealingEnabled   string
	MaintenanceSelfHealingExhausted string
	MaintenanceAttempts             string
	MaintenanceLastAttemptDisplay   string
	MaintenanceNextAttemptDisplay   string
	MaintenanceLastAttemptISO       string
	MaintenanceNextAttemptISO       string
	UptimeDisplay                   string
	ModeDisplay                     string
	ClusterDisplay                  string
	RequestsTotal                   string
	Requests24h                     string
	ActiveConnections               string
	Components                      []healthPageCheck
	Features                        []healthPageFeature
}

type healthPageCheck struct {
	Name   string
	Status string
	Class  string
}

type healthPageFeature struct {
	Name         string
	Status       string
	Class        string
	FeatureClass string
	Hostname     string
}

func (rt *Router) healthPage(w http.ResponseWriter, r *http.Request, statusCode int, body healthDocument) {
	base := rt.healthPageBase(r, body.Project)
	translate := base.T
	statusClass, statusIcon, statusKey := healthStatusPresentation(body.Status)
	page := healthPageData{
		BaseTemplateData:        base,
		Body:                    body,
		StatusClass:             statusClass,
		StatusIcon:              statusIcon,
		StatusMessage:           translate(statusKey),
		BuildDateDisplay:        formatHealthTimestamp(body.Build.Date, base),
		CheckedDisplay:          formatHealthTimestamp(body.Timestamp, base),
		MaintenanceSinceDisplay: "",
		UptimeDisplay:           formatHealthDuration(time.Since(rt.startTime), base.Lang, translate),
		ModeDisplay:             healthModeLabel(body.Mode, translate),
		ClusterDisplay:          translate("health.cluster.disabled"),
		RequestsTotal:           formatHealthCount(body.Stats.RequestsTotal, base.Lang),
		Requests24h:             formatHealthCount(body.Stats.Requests24h, base.Lang),
		ActiveConnections:       formatHealthCount(body.Stats.ActiveConnections, base.Lang),
		Components:              healthPageChecks(body.Checks, translate),
		Features:                healthPageFeatures(body.Features, translate),
	}
	for _, reason := range body.DegradedReasons {
		page.DegradedReasons = append(page.DegradedReasons, translate("health.degraded_reason."+reason))
	}
	if body.Maintenance != nil {
		page.MaintenanceSinceDisplay = formatHealthTimestamp(body.Maintenance.Since, base)
		page.MaintenanceReason = body.Maintenance.Reason
		page.MaintenanceMessage = body.Maintenance.Message
		page.MaintenanceSelfHealingEnabled = translate(healthBooleanKey(body.Maintenance.SelfHealing.Enabled))
		page.MaintenanceSelfHealingExhausted = translate(healthExhaustedKey(body.Maintenance.SelfHealing.Exhausted))
		page.MaintenanceAttempts = formatHealthCount(int64(body.Maintenance.SelfHealing.Attempts), base.Lang)
		page.MaintenanceLastAttemptDisplay = formatHealthTimePointer(body.Maintenance.SelfHealing.LastAttempt, base)
		page.MaintenanceNextAttemptDisplay = formatHealthTimePointer(body.Maintenance.SelfHealing.NextAttempt, base)
		page.MaintenanceLastAttemptISO = formatHealthISOTimePointer(body.Maintenance.SelfHealing.LastAttempt)
		page.MaintenanceNextAttemptISO = formatHealthISOTimePointer(body.Maintenance.SelfHealing.NextAttempt)
	}
	if body.Cluster.Enabled {
		page.ClusterDisplay = translate("health.cluster.enabled")
	}
	renderTemplateStatusRequest(w, r, "health_status", page, statusCode)
}

func healthBooleanKey(value bool) string {
	if value {
		return "health.cluster.enabled"
	}
	return "health.cluster.disabled"
}

func healthExhaustedKey(value bool) string {
	if value {
		return "health.maintenance.exhausted"
	}
	return "health.maintenance.not_exhausted"
}

func formatHealthTimePointer(value *time.Time, base BaseTemplateData) string {
	if value == nil {
		return ""
	}
	return formatHealthTimestamp(value.UTC().Format(time.RFC3339), base)
}

func formatHealthISOTimePointer(value *time.Time) string {
	if value == nil {
		return ""
	}
	return value.UTC().Format(time.RFC3339)
}

func (rt *Router) healthPageBase(r *http.Request, project healthProject) BaseTemplateData {
	lang := "en"
	translate := func(key string) string { return key }
	direction := "ltr"
	if rt != nil && rt.i18n != nil {
		lang = rt.i18n.DetectLanguage(r)
		translate = func(key string) string { return rt.i18n.Translate(key, lang) }
		direction = rt.i18n.GetDirection(lang)
	}
	if project.Name == "" {
		project.Name = "Cassocial"
	}
	theme := "dark"
	consent := readCookieConsent(r)
	if consent != nil && consent.Preferences {
		if cookie, err := r.Cookie("theme"); err == nil && validGuestTheme(cookie.Value) {
			theme = cookie.Value
		}
	}
	version := appVersionString
	apiVersion := "v1"
	adminPath := "administration"
	registrationEnabled := false
	var runtimeCSS string
	var toastDuration, toastWarningDuration int
	var consentConfig = config.PrivacyConsentConfig{}
	var consentSold bool
	if rt != nil && rt.cfg != nil {
		if rt.cfg.Server.APIVersion != "" {
			apiVersion = rt.cfg.Server.APIVersion
		}
		if rt.cfg.Server.AdminPath != "" {
			adminPath = rt.cfg.Server.AdminPath
		}
		registrationEnabled = rt.cfg.Server.Users.Enabled && rt.cfg.Server.Users.Registration.Mode == "open"
		runtimeCSS = runtimeStylesheetURL(rt.cfg.Server.Notifications.WebUI, rt.cfg.Web.UI.Accent)
		toastDuration = rt.cfg.Server.Notifications.WebUI.Duration
		toastWarningDuration = rt.cfg.Server.Notifications.WebUI.WarningDuration
		consentConfig = rt.cfg.Server.Privacy.Consent
		consentSold = rt.cfg.Server.Privacy.Data.Sold
	}
	base := BaseTemplateData{
		SiteName:               project.Name,
		SiteDescription:        project.Description,
		Lang:                   lang,
		DateTimeZone:           resolveDateTimeZone(rt, r),
		UserDateFormat:         "auto",
		UserTimeFormat:         "auto",
		AdminDateFormat:        "auto",
		AdminTimeFormat:        "auto",
		Direction:              direction,
		Theme:                  theme,
		NextTheme:              nextGuestTheme(theme),
		ShowConsentBanner:      rt != nil && rt.cfg != nil && rt.cfg.Server.Privacy.Consent.ShowUntilAcknowledged && consent == nil,
		ConsentReturnURL:       r.URL.RequestURI(),
		ConsentMessage:         consentBannerMessage(config.PrivacyConfig{Consent: consentConfig, Data: config.PrivacyDataConfig{Sold: consentSold}}, translate),
		ConsentPolicyText:      consentConfigText(consentConfig.Policy.Text, "privacy.consent.policy_label", translate),
		ConsentPolicyURL:       consentConfigText(consentConfig.Policy.URL, "privacy.consent.policy_url", func(string) string { return "/server/privacy" }),
		ConsentDeclineLabel:    consentConfigText(consentConfig.Buttons.Decline, "privacy.consent.decline", translate),
		ConsentAcceptLabel:     consentConfigText(consentConfig.Buttons.Accept, "privacy.consent.accept", translate),
		ConsentPreferencesText: consentConfigText(consentConfig.PreferencesText, "privacy.consent.preferences", translate),
		ShowConsentPreferences: consentConfig.ShowPreferences,
		CurrentYear:            time.Now().Year(),
		MetaTitle:              translate("health.title"),
		MetaDescription:        project.Description,
		AppVersion:             version,
		RuntimeCSSURL:          runtimeCSS,
		ToastDuration:          toastDuration,
		ToastWarningDuration:   toastWarningDuration,
		ToastDismissLabel:      translate("action.dismiss"),
		MultiUserEnabled:       rt != nil && rt.cfg != nil && rt.cfg.Server.Users.Enabled,
		RegistrationEnabled:    registrationEnabled,
		APIBase:                "/api/" + apiVersion,
		AdminPath:              adminPath,
		AdminBase:              "/server/" + adminPath,
		AuthBase:               "/server/auth",
		UserBase:               "/users",
		LogoutURL:              "/server/auth/logout",
		CSRFToken:              server.CSRFTokenFromContext(r),
		T:                      translate,
	}
	if rt != nil && rt.db != nil {
		if userID, authenticated := server.GetUserIDFromContext(r.Context()); authenticated {
			role, _ := r.Context().Value(server.ContextKeyRole).(string)
			if role == "admin" {
				if preferences, err := rt.db.GetAdminPreferences(userID); err == nil {
					base.AdminDateFormat = preferences.DateFormat
					base.AdminTimeFormat = preferences.TimeFormat
				}
			} else if preferences, err := rt.db.GetUserSettings(userID); err == nil {
				base.UserDateFormat = preferences.Appearance.DateFormat
				base.UserTimeFormat = preferences.Appearance.TimeFormat
			}
		}
	}
	return base
}

func healthStatusPresentation(status string) (class, icon, key string) {
	switch status {
	case "healthy":
		return "status-ok", "✅", "health.status.healthy"
	case "degraded":
		return "status-warning", "⚠️", "health.status.degraded"
	case "restart_required":
		return "status-warning", "🔄", "health.status.restart_required"
	case "maintenance":
		return "status-error", "🚧", "health.status.maintenance"
	case "shutting_down":
		return "status-error", "🛑", "health.status.shutting_down"
	default:
		return "status-error", "❌", "health.status.unhealthy"
	}
}

func healthPageChecks(checks healthChecks, translate func(string) string) []healthPageCheck {
	fields := checks.Fields()
	rows := make([]healthPageCheck, 0, len(fields))
	for _, field := range fields {
		nameKey := "health.check." + field.key
		name := translate(nameKey)
		if name == nameKey {
			name = strings.ReplaceAll(translate("health.check.unknown"), "{key}", field.key)
		}
		statusKey, class := healthCheckStatus(field.value)
		rows = append(rows, healthPageCheck{Name: name, Status: translate(statusKey), Class: class})
	}
	return rows
}

func healthPageFeatures(features healthFeatures, translate func(string) string) []healthPageFeature {
	rows := []healthPageFeature{{
		Name:         translate("health.feature.tor"),
		Status:       translate(healthFeatureStatusKey(features.Tor.Status)),
		Class:        healthStatusClass(features.Tor.Status),
		FeatureClass: featureRowClass(features.Tor.Enabled),
		Hostname:     features.Tor.Hostname,
	}}
	if features.I2P.Enabled {
		rows = append(rows, healthPageFeature{
			Name:         translate("health.feature.i2p"),
			Status:       translate(healthFeatureStatusKey(features.I2P.Status)),
			Class:        healthStatusClass(features.I2P.Status),
			FeatureClass: featureRowClass(features.I2P.Enabled),
			Hostname:     features.I2P.Hostname,
		})
	}
	rows = append(rows, healthPageFeature{
		Name:         translate("health.feature.geoip"),
		Status:       translate("health.feature.active"),
		Class:        "status-ok",
		FeatureClass: featureRowClass(true),
	})
	rows = append(rows,
		healthPageFeature{
			Name:         translate("health.feature.cache_fallback"),
			Status:       translate(booleanFeatureStatusKey(features.Cache.Fallback)),
			Class:        booleanFeatureStatusClass(features.Cache.Fallback),
			FeatureClass: featureRowClass(features.Cache.Fallback),
		},
		healthPageFeature{
			Name:         translate("health.feature.multi_user"),
			Status:       translate(booleanFeatureStatusKey(features.MultiUser)),
			Class:        booleanFeatureStatusClass(features.MultiUser),
			FeatureClass: featureRowClass(features.MultiUser),
		},
		healthPageFeature{
			Name:         translate("health.feature.organizations"),
			Status:       translate(booleanFeatureStatusKey(features.Organizations)),
			Class:        booleanFeatureStatusClass(features.Organizations),
			FeatureClass: featureRowClass(features.Organizations),
		},
	)
	return rows
}

func featureRowClass(enabled bool) string {
	if enabled {
		return "feature-enabled"
	}
	return "feature-disabled"
}

func booleanFeatureStatusKey(enabled bool) string {
	if enabled {
		return "health.cluster.enabled"
	}
	return "health.cluster.disabled"
}

func booleanFeatureStatusClass(enabled bool) string {
	if enabled {
		return "status-ok"
	}
	return "status-neutral"
}

func healthCheckStatus(status string) (key, class string) {
	switch status {
	case "ok":
		return "health.check_status.ok", "status-ok"
	case "healthy":
		return "health.check_status.healthy", "status-ok"
	case "degraded", "starting":
		if status == "starting" {
			return "health.check_status.starting", "status-warning"
		}
		return "health.check_status.degraded", "status-warning"
	case "disabled":
		return "health.check_status.disabled", ""
	case "error", "critical":
		return "health.check_status.error", "status-error"
	default:
		return "health.check_status.unavailable", "status-warning"
	}
}

func healthFeatureStatusKey(status string) string {
	key, _ := healthCheckStatus(status)
	return key
}

func healthStatusClass(status string) string {
	_, class := healthCheckStatus(status)
	return class
}

func formatHealthTimestamp(value string, base BaseTemplateData) string {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return ""
	}
	dateFormat, timeFormat := base.UserDateFormat, base.UserTimeFormat
	if base.IsAdmin {
		dateFormat, timeFormat = base.AdminDateFormat, base.AdminTimeFormat
	}
	return formatLocalizedDateTime(parsed, dateFormat, timeFormat, base.Lang, templateZone(base), base.T)
}

func healthModeLabel(mode string, translate func(string) string) string {
	key := "health.mode." + mode
	value := translate(key)
	if value == key {
		return strings.ReplaceAll(translate("health.mode.unknown"), "{mode}", mode)
	}
	return value
}

func formatHealthCount(value int64, lang string) string {
	return commonformat.Count(value, lang)
}

func formatHealthDuration(duration time.Duration, lang string, translate func(string) string) string {
	return commonformat.Duration(duration, lang, commonformat.Translate(translate))
}
