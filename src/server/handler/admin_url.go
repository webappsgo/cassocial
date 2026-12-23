package handler

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
)

func (rt *Router) serveAdminURLSettings(w http.ResponseWriter, r *http.Request) {
	urlConfig := rt.urlConfig()
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.url.title")
	base.ActiveNav = "url"
	base.Settings["public_origin"] = urlConfig.publicOrigin
	base.Settings["url_learning"] = strconv.FormatBool(urlConfig.detection.Learning)
	base.Settings["url_min_samples"] = strconv.Itoa(urlConfig.detection.MinSamples)
	base.Settings["url_sample_window"] = urlConfig.detection.SampleWindow
	base.Settings["url_log_changes"] = strconv.FormatBool(urlConfig.detection.LogChanges)
	base.Settings["url_live_reload"] = strconv.FormatBool(urlConfig.detection.LiveReload)
	base.Settings["detected_domains"] = strings.Join(rt.detectedURLDomains(), ", ")
	base.Settings["inferred_wildcard"] = rt.inferredWildcardDomain(time.Now())
	base.Settings["public_origin_owner"] = "server.yml"
	if owner, err := rt.cfg.PublicOriginOwner(); err == nil {
		base.Settings["public_origin_owner"] = owner
	} else {
		http.Error(w, "Could not read URL setting ownership", http.StatusInternalServerError)
		return
	}
	base.Settings["http_link_notice"] = "false"
	if strings.TrimSpace(urlConfig.publicOrigin) == "" && requestOrRememberedScheme(rt, nil) == "http" {
		base.Settings["http_link_notice"] = "true"
	}
	if r.URL.Query().Get("saved") == "1" {
		base.FlashSuccess = base.T("admin.url.saved")
	}
	renderTemplate(w, "admin_url", base)
}

func (rt *Router) saveAdminURLSettings(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	updated := rt.urlConfig().detection
	var err error
	if updated.Learning, err = config.ParseBool(r.FormValue("learning"), false); err != nil {
		http.Error(w, "server.url_detection.learning must be a boolean", http.StatusUnprocessableEntity)
		return
	}
	if updated.LogChanges, err = config.ParseBool(r.FormValue("log_changes"), false); err != nil {
		http.Error(w, "server.url_detection.log_changes must be a boolean", http.StatusUnprocessableEntity)
		return
	}
	if updated.LiveReload, err = config.ParseBool(r.FormValue("live_reload"), false); err != nil {
		http.Error(w, "server.url_detection.live_reload must be a boolean", http.StatusUnprocessableEntity)
		return
	}
	if updated.MinSamples, err = strconv.Atoi(strings.TrimSpace(r.FormValue("min_samples"))); err != nil {
		http.Error(w, "server.url_detection.min_samples must be an integer", http.StatusUnprocessableEntity)
		return
	}
	updated.SampleWindow = strings.TrimSpace(r.FormValue("sample_window"))
	if err := validateURLDetection(updated); err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if err := rt.saveURLSettings(r, r.FormValue("public_origin"), updated, "web"); err != nil {
		status := http.StatusInternalServerError
		message := "Could not save URL settings"
		if err == errInvalidPublicOrigin || strings.HasPrefix(err.Error(), "server.url_detection.") {
			status = http.StatusUnprocessableEntity
			message = err.Error()
		}
		http.Error(w, message, status)
		return
	}
	http.Redirect(w, r, rt.adminBase()+"/url?saved=1", http.StatusSeeOther)
}

func (rt *Router) getAdminURLSettingsAPI(w http.ResponseWriter, r *http.Request) {
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": rt.adminURLSettings()}})
}

func (rt *Router) adminURLSettings() map[string]any {
	urlConfig := rt.urlConfig()
	return map[string]any{
		"public_origin": urlConfig.publicOrigin,
		"url_detection": map[string]any{
			"learning": urlConfig.detection.Learning, "min_samples": urlConfig.detection.MinSamples,
			"sample_window": urlConfig.detection.SampleWindow, "log_changes": urlConfig.detection.LogChanges,
			"live_reload": urlConfig.detection.LiveReload,
		},
		"detected_domains": rt.detectedURLDomains(), "inferred_wildcard": rt.inferredWildcardDomain(time.Now()),
	}
}

func (rt *Router) detectedURLDomains() []string {
	domains := configuredPublicDomains()
	if rt == nil || rt.db == nil {
		return domains
	}
	learned, _ := rt.learnedURLData(time.Now())
	seen := make(map[string]struct{}, len(domains)+len(learned))
	for _, domain := range domains {
		seen[domain] = struct{}{}
	}
	for _, domain := range learned {
		if _, exists := seen[domain]; exists {
			continue
		}
		seen[domain] = struct{}{}
		domains = append(domains, domain)
	}
	return domains
}

func (rt *Router) updateAdminURLSettingsAPI(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var envelope struct {
		Settings json.RawMessage `json:"settings"`
	}
	if err := decoder.Decode(&envelope); err != nil || len(envelope.Settings) == 0 {
		respondError(w, http.StatusBadRequest, "invalid URL settings request")
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		respondError(w, http.StatusBadRequest, "invalid URL settings request")
		return
	}
	var settings map[string]json.RawMessage
	if err := json.Unmarshal(envelope.Settings, &settings); err != nil || settings == nil {
		respondError(w, http.StatusBadRequest, "invalid URL settings request")
		return
	}
	urlConfig := rt.urlConfig()
	origin := urlConfig.publicOrigin
	if raw, ok := settings["public_origin"]; ok {
		if err := json.Unmarshal(raw, &origin); err != nil {
			respondError(w, http.StatusUnprocessableEntity, "server.public_origin must be a string origin")
			return
		}
	}
	for key := range settings {
		if key != "public_origin" && key != "url_detection" {
			respondError(w, http.StatusBadRequest, "unknown or readonly URL setting: "+key)
			return
		}
	}
	updated := urlConfig.detection
	if raw, ok := settings["url_detection"]; ok {
		var detection map[string]json.RawMessage
		if err := json.Unmarshal(raw, &detection); err != nil || detection == nil {
			respondError(w, http.StatusUnprocessableEntity, "server.url_detection must be an object")
			return
		}
		for key, value := range detection {
			switch key {
			case "learning":
				if err := json.Unmarshal(value, &updated.Learning); err != nil {
					respondError(w, http.StatusUnprocessableEntity, "server.url_detection.learning must be a boolean")
					return
				}
			case "min_samples":
				if err := json.Unmarshal(value, &updated.MinSamples); err != nil {
					respondError(w, http.StatusUnprocessableEntity, "server.url_detection.min_samples must be an integer")
					return
				}
			case "sample_window":
				if err := json.Unmarshal(value, &updated.SampleWindow); err != nil {
					respondError(w, http.StatusUnprocessableEntity, "server.url_detection.sample_window must be a duration string")
					return
				}
				updated.SampleWindow = strings.TrimSpace(updated.SampleWindow)
			case "log_changes":
				if err := json.Unmarshal(value, &updated.LogChanges); err != nil {
					respondError(w, http.StatusUnprocessableEntity, "server.url_detection.log_changes must be a boolean")
					return
				}
			case "live_reload":
				if err := json.Unmarshal(value, &updated.LiveReload); err != nil {
					respondError(w, http.StatusUnprocessableEntity, "server.url_detection.live_reload must be a boolean")
					return
				}
			default:
				respondError(w, http.StatusBadRequest, "unknown or readonly URL setting: url_detection."+key)
				return
			}
		}
	}
	if err := validateURLDetection(updated); err != nil {
		respondError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if err := rt.saveURLSettings(r, origin, updated, "api"); err != nil {
		status := http.StatusInternalServerError
		message := "could not save URL settings"
		if err == errInvalidPublicOrigin || strings.HasPrefix(err.Error(), "server.url_detection.") {
			status = http.StatusUnprocessableEntity
			message = err.Error()
		}
		respondError(w, status, message)
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": rt.adminURLSettings()}})
}

func validateURLDetection(settings config.URLDetectionConfig) error {
	if settings.MinSamples < 1 || settings.MinSamples > 10000 {
		return fmt.Errorf("server.url_detection.min_samples must be between 1 and 10000")
	}
	window, err := time.ParseDuration(settings.SampleWindow)
	if err != nil || window <= 0 {
		return fmt.Errorf("server.url_detection.sample_window must be a positive duration")
	}
	return nil
}

var errInvalidPublicOrigin = publicOriginError{}

type publicOriginError struct{}

func (publicOriginError) Error() string {
	return "server.public_origin must be a valid absolute origin"
}

func (rt *Router) saveURLSettings(r *http.Request, value string, detection config.URLDetectionConfig, source string) error {
	origin, err := config.NormalizePublicOrigin(value)
	if err != nil {
		return errInvalidPublicOrigin
	}
	if err := validateURLDetection(detection); err != nil {
		return err
	}
	previous := rt.urlConfig()
	previousOrigin := previous.publicOrigin
	previousDetection := previous.detection
	if previousOrigin == origin && previousDetection == detection {
		return nil
	}
	rt.cfg.Server.PublicOrigin = origin
	rt.cfg.Server.URLDetection = detection
	if err := rt.cfg.SaveURLArea(); err != nil {
		rt.cfg.Server.PublicOrigin = previousOrigin
		rt.cfg.Server.URLDetection = previousDetection
		return err
	}
	rt.SetRuntimeURLConfig(origin, detection)
	if rt.logger != nil {
		adminID, _ := server.GetUserIDFromContext(r.Context())
		if previousOrigin != origin {
			rt.logger.LogAuditSource(adminID, "config.updated", "server.public_origin", source, map[string]any{"key": "server.public_origin"})
		}
		if previousDetection != detection {
			rt.logger.LogAuditSource(adminID, "config.updated", "server.url_detection", source, map[string]any{"key": "server.url_detection"})
		}
	}
	return nil
}
