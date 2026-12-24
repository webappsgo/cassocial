package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
)

type adminPrivacyPageData struct {
	BaseTemplateData
	Privacy           config.PrivacyConfig
	PreviewMessage    string
	PreviewCollection string
	PreviewStorage    string
	PreviewUsage      string
	PreviewSecurity   string
	PreviewCookies    string
	PreviewRetention  string
	PreviewThirdParty string
	PreviewSold       bool
	SharingRows       []config.PrivacySharingConfig
	ServiceRows       []config.PrivacyServiceConfig
}

func (rt *Router) serveAdminPrivacy(w http.ResponseWriter, r *http.Request) {
	privacy := rt.cfg.Server.Privacy
	switch r.URL.Query().Get("preview") {
	case "sold":
		privacy.Data.Sold = true
	case "not-sold":
		privacy.Data.Sold = false
	}
	data := rt.adminPrivacyData(r, privacy)
	if r.URL.Query().Get("saved") == "1" {
		data.FlashSuccess = data.T("admin.privacy.saved")
	}
	renderTemplate(w, "admin_privacy", data)
}

func (rt *Router) updateAdminPrivacy(w http.ResponseWriter, r *http.Request) {
	next := rt.cfg.Server.Privacy
	isAPI := strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json")
	if isAPI {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		var payload struct {
			Privacy config.PrivacyConfig `json:"privacy"`
		}
		if err := decoder.Decode(&payload); err != nil {
			var typeError *json.UnmarshalTypeError
			if errors.As(err, &typeError) && typeError.Field != "" {
				respondAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", "server."+typeError.Field+" must be a "+typeError.Type.String())
				return
			}
			respondAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid privacy configuration")
			return
		}
		if decoder.Decode(new(any)) != io.EOF {
			respondAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid privacy configuration")
			return
		}
		next = payload.Privacy
		next.Data.StoredOnServer = true
	} else {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := r.ParseForm(); err != nil {
			rt.renderAdminPrivacyError(w, r, next, http.StatusBadRequest, "admin.privacy.invalid")
			return
		}
		var err error
		next, err = privacyFromForm(r, next)
		if err != nil {
			rt.renderAdminPrivacyError(w, r, next, http.StatusBadRequest, "admin.privacy.invalid")
			return
		}
	}
	normalizePrivacyInvariants(&next)
	next = withoutAutomaticPrivacyServices(next)
	if err := config.ValidatePrivacySettings(next); err != nil {
		if isAPI {
			respondAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", err.Error())
		} else {
			rt.renderAdminPrivacyError(w, r, next, http.StatusBadRequest, err.Error())
		}
		return
	}
	previous := rt.cfg.Server.Privacy
	changed := changedPrivacyKeys(previous, next)
	rt.cfg.Server.Privacy = next
	if err := rt.cfg.SavePrivacyArea(); err != nil {
		rt.cfg.Server.Privacy = previous
		if isAPI {
			respondAPIError(w, http.StatusInternalServerError, "SERVER_ERROR", "could not save privacy settings")
		} else {
			rt.renderAdminPrivacyError(w, r, next, http.StatusInternalServerError, "admin.privacy.save_failed")
		}
		return
	}
	if len(changed) > 0 && rt.logger != nil {
		adminID, _ := server.GetUserIDFromContext(r.Context())
		rt.logger.LogAuditSource(adminID, "config.updated", "server.privacy", "web", map[string]any{"keys": changed})
	}
	if isAPI {
		respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"privacy": rt.effectivePrivacyConfig()}})
		return
	}
	http.Redirect(w, r, adminPageBase(rt)+"/privacy?saved=1", http.StatusSeeOther)
}

func normalizePrivacyInvariants(privacy *config.PrivacyConfig) {
	privacy.Data.StoredOnServer = true
}

func (rt *Router) getAdminPrivacyAPI(w http.ResponseWriter, _ *http.Request) {
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"privacy": rt.effectivePrivacyConfig()}})
}

func (rt *Router) adminPrivacyData(r *http.Request, privacy config.PrivacyConfig) adminPrivacyPageData {
	privacy = withAutomaticPrivacyServices(privacy, rt.cfg.Data.Trivy.Enabled, rt.cfg.Server.SSL.LetsEncrypt.Enabled)
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.privacy.title")
	base.ActiveNav = "privacy"
	message := privacy.Consent.Message
	if privacy.Data.Sold {
		message = privacy.Consent.MessageIfSold
	}
	sharing := append([]config.PrivacySharingConfig(nil), privacy.Data.Sharing...)
	for len(sharing) < 20 {
		sharing = append(sharing, config.PrivacySharingConfig{})
	}
	services := append([]config.PrivacyServiceConfig(nil), privacy.ThirdParty.Services...)
	for len(services) < 50 {
		services = append(services, config.PrivacyServiceConfig{})
	}

	collection := "We collect only the information needed to provide the service: account identifiers, password hashes, profile content, session data, and technical request information for security and abuse prevention. We do not collect payment information, precise location data, or data from other websites or apps."
	return adminPrivacyPageData{BaseTemplateData: base, Privacy: privacy, PreviewMessage: message, PreviewCollection: collection, PreviewStorage: privacyStorageText(privacy), PreviewUsage: privacyDataUsage(privacy.Data.Sold), PreviewSecurity: privacyDataSecurity(r), PreviewCookies: privacyCookiesText(rt, r, privacy), PreviewRetention: privacyRetentionText(privacy), PreviewThirdParty: privacyThirdPartyText(privacy), PreviewSold: privacy.Data.Sold, SharingRows: sharing, ServiceRows: services}
}

func (rt *Router) renderAdminPrivacyError(w http.ResponseWriter, r *http.Request, privacy config.PrivacyConfig, status int, message string) {
	data := rt.adminPrivacyData(r, privacy)
	if strings.HasPrefix(message, "admin.privacy.") {
		data.FlashError = data.T(message)
	} else {
		data.FlashError = message
	}
	renderTemplateStatus(w, "admin_privacy", data, status)
}

func privacyFromForm(r *http.Request, current config.PrivacyConfig) (config.PrivacyConfig, error) {
	getBool := func(key string) (bool, error) {
		switch r.FormValue(key) {
		case "on", "true":
			return true, nil
		case "", "false":
			return false, nil
		default:
			return false, fmt.Errorf("server.privacy.%s must be a boolean", key)
		}
	}
	var err error
	current.Data.Sold, err = getBool("data.sold")
	if err != nil {
		return current, err
	}
	current.Retention.ExportEnabled, err = getBool("retention.export_available")
	if err != nil {
		return current, err
	}
	current.Retention.DeletionEnabled, err = getBool("retention.deletion_available")
	if err != nil {
		return current, err
	}
	current.Consent.ShowUntilAcknowledged, err = getBool("consent.show_until_acknowledged")
	if err != nil {
		return current, err
	}
	current.Consent.ShowPreferences, err = getBool("consent.show_preferences")
	if err != nil {
		return current, err
	}
	current.Cookies.PreferencesEnabled, err = getBool("cookies.preferences_enabled")
	if err != nil {
		return current, err
	}
	current.Cookies.AnalyticsEnabled, err = getBool("cookies.analytics_enabled")
	if err != nil {
		return current, err
	}
	current.Data.StoredOnServer = true
	current.Retention.Period = r.FormValue("retention.period")
	current.Consent.Message = r.FormValue("consent.message")
	if current.Data.Sold {
		current.Consent.MessageIfSold = r.FormValue("consent.message_if_sold")
	}
	current.Consent.Policy.Text = r.FormValue("consent.policy.text")
	current.Consent.Policy.URL = r.FormValue("consent.policy.url")
	current.Consent.Policy.Version = r.FormValue("consent.policy.version")
	current.Consent.Buttons.Accept = r.FormValue("consent.buttons.accept")
	current.Consent.Buttons.Decline = r.FormValue("consent.buttons.decline")
	current.Consent.PreferencesText = r.FormValue("consent.preferences_text")
	sharing := make([]config.PrivacySharingConfig, 0, 20)
	for i := 0; i < 20; i++ {
		prefix := fmt.Sprintf("sharing[%d].", i)
		item := config.PrivacySharingConfig{Condition: strings.TrimSpace(r.FormValue(prefix + "condition")), When: strings.TrimSpace(r.FormValue(prefix + "when")), Data: strings.TrimSpace(r.FormValue(prefix + "data"))}
		if item.Condition == "" && item.When == "" && item.Data == "" {
			continue
		}
		sharing = append(sharing, item)
	}
	current.Data.Sharing = sharing
	services := make([]config.PrivacyServiceConfig, 0, 50)
	for i := 0; i < 50; i++ {
		prefix := fmt.Sprintf("services[%d].", i)
		item := config.PrivacyServiceConfig{Name: strings.TrimSpace(r.FormValue(prefix + "name")), Purpose: strings.TrimSpace(r.FormValue(prefix + "purpose")), DataSent: strings.TrimSpace(r.FormValue(prefix + "data_sent")), PolicyURL: strings.TrimSpace(r.FormValue(prefix + "policy_url"))}
		if item.Name == "" && item.Purpose == "" && item.DataSent == "" && item.PolicyURL == "" {
			continue
		}
		services = append(services, item)
	}
	current.ThirdParty.Services = services
	return current, nil
}

func changedPrivacyKeys(previous, next config.PrivacyConfig) []string {
	keys := []string{}
	if previous.Data.Sold != next.Data.Sold {
		keys = append(keys, "server.privacy.data.sold")
	}
	if previous.Data.StoredOnServer != next.Data.StoredOnServer {
		keys = append(keys, "server.privacy.data.stored_on_server")
	}
	if !equalPrivacySharing(previous.Data.Sharing, next.Data.Sharing) {
		keys = append(keys, "server.privacy.data.sharing")
	}
	if previous.Retention != next.Retention {
		keys = append(keys, "server.privacy.retention")
	}
	if previous.Consent != next.Consent {
		keys = append(keys, "server.privacy.consent")
	}
	if previous.Cookies != next.Cookies {
		keys = append(keys, "server.privacy.cookies")
	}
	if !equalPrivacyServices(previous.ThirdParty.Services, next.ThirdParty.Services) {
		keys = append(keys, "server.privacy.third_party.services")
	}
	return keys
}

func equalPrivacySharing(a, b []config.PrivacySharingConfig) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalPrivacyServices(a, b []config.PrivacyServiceConfig) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
