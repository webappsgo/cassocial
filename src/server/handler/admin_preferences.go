package handler

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

type adminPreferencesPageData struct {
	BaseTemplateData
	Preferences *store.AdminPreferences
}

type adminNotificationEvent struct {
	Name  string
	Label string
	WebUI bool
	Email bool
}

type adminNotificationsPageData struct {
	BaseTemplateData
	Events         []adminNotificationEvent
	SMTPConfigured bool
}

var configurableAdminNotificationEvents = []struct {
	name, labelKey           string
	webDefault, emailDefault bool
}{
	{"profile_updated", "users.notifications.event.profile_updated", true, false},
	{"ssl_expiring", "admin.notifications.event.ssl_expiring", true, true},
	{"ssl_renewed", "admin.notifications.event.ssl_renewed", true, false},
	{"ssl_renewal_failed", "admin.notifications.event.ssl_renewal_failed", true, true},
	{"database_error", "admin.notifications.event.database_error", true, true},
	{"update_available", "admin.notifications.event.update_available", true, false},
	{"disk_low", "admin.notifications.event.disk_low", true, true},
	{"backup_complete", "admin.notifications.event.backup_complete", true, false},
	{"backup_failed", "admin.notifications.event.backup_failed", true, true},
	{"scheduler_error", "admin.notifications.event.scheduler_error", true, true},
	{"update_installed", "admin.notifications.event.update_installed", true, true},
	{"update_failed", "admin.notifications.event.update_failed", true, true},
	{"update_staged", "admin.notifications.event.update_staged", true, true},
}

func (rt *Router) adminPreferences(w http.ResponseWriter, r *http.Request) (*store.AdminPreferences, bool) {
	adminID, ok := server.GetUserIDFromContext(r.Context())
	username, usernameOK := server.GetUsernameFromContext(r.Context())
	if !ok || !usernameOK || username != r.PathValue("admin_username") {
		http.NotFound(w, r)
		return nil, false
	}
	prefs, err := rt.db.GetAdminPreferences(adminID)
	if err != nil {
		http.Error(w, "Could not load admin preferences", http.StatusInternalServerError)
		return nil, false
	}
	return prefs, true
}

func (rt *Router) serveAdminPreferences(w http.ResponseWriter, r *http.Request) {
	prefs, ok := rt.adminPreferences(w, r)
	if !ok {
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.preferences.title")
	base.ActiveNav = "preferences"
	if r.URL.Query().Get("saved") == "1" {
		base.FlashSuccess = "Preferences saved."
	}
	renderTemplate(w, "admin_preferences", adminPreferencesPageData{BaseTemplateData: base, Preferences: prefs})
}

func (rt *Router) serveAdminNotifications(w http.ResponseWriter, r *http.Request) {
	prefs, ok := rt.adminPreferences(w, r)
	if !ok {
		return
	}
	events := adminNotificationPreferences(prefs.Notifications, func(key string) string { return rt.i18n.Translate(key, rt.i18n.DetectLanguage(r)) })
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.notifications.preferences.title")
	base.ActiveNav = "notifications"
	if r.URL.Query().Get("saved") == "1" {
		base.FlashSuccess = base.T("admin.notifications.saved")
	}
	renderTemplate(w, "admin_notifications", adminNotificationsPageData{
		BaseTemplateData: base,
		Events:           events,
		SMTPConfigured:   strings.TrimSpace(rt.cfg.Server.Notifications.Email.SMTP.Host) != "",
	})
}

func (rt *Router) saveAdminNotifications(w http.ResponseWriter, r *http.Request) {
	prefs, ok := rt.adminPreferences(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	channels := map[string]map[string]bool{"webui": {}, "email": {}}
	for _, event := range configurableAdminNotificationEvents {
		webUI, err := config.ParseBool(r.Form.Get("webui_"+event.name), false)
		if err != nil {
			rt.renderHTTPError(w, r, http.StatusBadRequest)
			return
		}
		email, err := config.ParseBool(r.Form.Get("email_"+event.name), false)
		if err != nil {
			rt.renderHTTPError(w, r, http.StatusBadRequest)
			return
		}
		channels["webui"][event.name] = webUI
		channels["email"][event.name] = email
	}
	encoded, err := json.Marshal(map[string]any{"notifications": channels})
	if err != nil {
		http.Error(w, "Could not save notification preferences", http.StatusInternalServerError)
		return
	}
	prefs.Notifications = string(encoded)
	if err := rt.db.SaveAdminPreferences(prefs); err != nil {
		http.Error(w, "Could not save notification preferences", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
}

func (rt *Router) getAdminNotificationsAPI(w http.ResponseWriter, r *http.Request) {
	prefs, ok := rt.adminPreferences(w, r)
	if !ok {
		return
	}
	events := adminNotificationPreferences(prefs.Notifications, func(key string) string { return rt.i18n.Translate(key, rt.i18n.DetectLanguage(r)) })
	channels := map[string]map[string]bool{"webui": {}, "email": {}}
	for _, event := range events {
		channels["webui"][event.Name] = event.WebUI
		channels["email"][event.Name] = event.Email
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
		"notifications": channels,
		"security":      map[string]bool{"login_alert": true, "password_changed": true, "2fa_enabled": true, "2fa_disabled": true, "token_regenerated": true},
	}})
}

func (rt *Router) updateAdminNotificationsAPI(w http.ResponseWriter, r *http.Request) {
	prefs, ok := rt.adminPreferences(w, r)
	if !ok {
		return
	}
	var request struct {
		Notifications map[string]map[string]json.RawMessage `json:"notifications"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&request); err != nil || len(request.Notifications) == 0 {
		http.Error(w, "Invalid notification preferences", http.StatusBadRequest)
		return
	}
	channels := map[string]map[string]bool{"webui": {}, "email": {}}
	for channel, events := range request.Notifications {
		if channel != "webui" && channel != "email" {
			http.Error(w, "Invalid notification preferences", http.StatusBadRequest)
			return
		}
		for event, raw := range events {
			value, err := parseJSONBoolean(raw, false)
			if err != nil {
				http.Error(w, "Invalid notification preferences", http.StatusBadRequest)
				return
			}
			channels[channel][event] = value
		}
	}
	if !validAdminNotificationPatch(channels) {
		http.Error(w, "Invalid notification preferences", http.StatusBadRequest)
		return
	}
	encoded, err := json.Marshal(map[string]any{"notifications": channels})
	if err != nil {
		http.Error(w, "Could not save notification preferences", http.StatusInternalServerError)
		return
	}
	prefs.Notifications = string(encoded)
	if err := rt.db.SaveAdminPreferences(prefs); err != nil {
		http.Error(w, "Could not save notification preferences", http.StatusInternalServerError)
		return
	}
	rt.getAdminNotificationsAPI(w, r)
}

func validAdminNotificationPatch(channels map[string]map[string]bool) bool {
	if len(channels) == 0 {
		return false
	}
	allowed := make(map[string]bool, len(configurableAdminNotificationEvents))
	for _, event := range configurableAdminNotificationEvents {
		allowed[event.name] = true
	}
	for channel, events := range channels {
		if channel != "webui" && channel != "email" {
			return false
		}
		for event := range events {
			if !allowed[event] {
				return false
			}
		}
	}
	return true
}

func adminNotificationPreferences(raw string, translate func(string) string) []adminNotificationEvent {
	var document struct {
		Notifications map[string]map[string]bool `json:"notifications"`
	}
	_ = json.Unmarshal([]byte(raw), &document)
	events := make([]adminNotificationEvent, 0, len(configurableAdminNotificationEvents))
	for _, definition := range configurableAdminNotificationEvents {
		webUI, found := document.Notifications["webui"][definition.name]
		if !found {
			webUI = definition.webDefault
		}
		email, found := document.Notifications["email"][definition.name]
		if !found {
			email = definition.emailDefault
		}
		events = append(events, adminNotificationEvent{Name: definition.name, Label: translate(definition.labelKey), WebUI: webUI, Email: email})
	}
	return events
}

func (rt *Router) saveAdminPreferences(w http.ResponseWriter, r *http.Request) {
	prefs, ok := rt.adminPreferences(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	reduceMotion, err := config.ParseBool(r.FormValue("reduce_motion"), false)
	if err != nil {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	prefs.Theme = strings.TrimSpace(r.FormValue("theme"))
	prefs.FontSize = strings.TrimSpace(r.FormValue("font_size"))
	prefs.ReduceMotion = reduceMotion
	prefs.DateFormat = strings.TrimSpace(r.FormValue("date_format"))
	prefs.TimeFormat = strings.TrimSpace(r.FormValue("time_format"))
	if !validAdminPreference(prefs) {
		http.Error(w, "Invalid appearance preference", http.StatusBadRequest)
		return
	}
	if err := rt.db.SaveAdminPreferences(prefs); err != nil {
		http.Error(w, "Could not save admin preferences", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
}

func (rt *Router) getAdminPreferencesAPI(w http.ResponseWriter, r *http.Request) {
	prefs, ok := rt.adminPreferences(w, r)
	if !ok {
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
		"theme": prefs.Theme, "font_size": prefs.FontSize, "reduce_motion": prefs.ReduceMotion,
		"date_format": prefs.DateFormat, "time_format": prefs.TimeFormat,
	}})
}

func (rt *Router) updateAdminPreferencesAPI(w http.ResponseWriter, r *http.Request) {
	prefs, ok := rt.adminPreferences(w, r)
	if !ok {
		return
	}
	var patch struct {
		Theme        *string          `json:"theme"`
		FontSize     *string          `json:"font_size"`
		ReduceMotion *json.RawMessage `json:"reduce_motion"`
		DateFormat   *string          `json:"date_format"`
		TimeFormat   *string          `json:"time_format"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&patch); err != nil {
		http.Error(w, "Invalid preferences", http.StatusBadRequest)
		return
	}
	if patch.Theme != nil {
		prefs.Theme = strings.TrimSpace(*patch.Theme)
	}
	if patch.FontSize != nil {
		prefs.FontSize = strings.TrimSpace(*patch.FontSize)
	}
	if patch.ReduceMotion != nil {
		parsed, err := parseJSONBoolean(*patch.ReduceMotion, false)
		if err != nil {
			http.Error(w, "Invalid preferences", http.StatusBadRequest)
			return
		}
		prefs.ReduceMotion = parsed
	}
	if patch.DateFormat != nil {
		prefs.DateFormat = strings.TrimSpace(*patch.DateFormat)
	}
	if patch.TimeFormat != nil {
		prefs.TimeFormat = strings.TrimSpace(*patch.TimeFormat)
	}
	if !validAdminPreference(prefs) {
		http.Error(w, "Invalid appearance preference", http.StatusBadRequest)
		return
	}
	if err := rt.db.SaveAdminPreferences(prefs); err != nil {
		http.Error(w, "Could not save admin preferences", http.StatusInternalServerError)
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"data": map[string]any{"theme": prefs.Theme, "font_size": prefs.FontSize,
			"reduce_motion": prefs.ReduceMotion, "date_format": prefs.DateFormat, "time_format": prefs.TimeFormat},
	})
}

func validAdminPreference(prefs *store.AdminPreferences) bool {
	valid := func(value string, options ...string) bool {
		for _, option := range options {
			if value == option {
				return true
			}
		}
		return false
	}
	return valid(prefs.Theme, "dark", "light", "auto") &&
		valid(prefs.FontSize, "small", "medium", "large") &&
		valid(prefs.DateFormat, "auto", "YYYY-MM-DD", "MM/DD/YYYY", "DD/MM/YYYY") &&
		valid(prefs.TimeFormat, "auto", "12h", "24h")
}
