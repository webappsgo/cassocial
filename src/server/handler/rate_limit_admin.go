package handler

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"github.com/webappsgo/cassocial/src/config"
)

type adminRateLimitRule struct {
	Key         string
	Prefix      string
	Requests    int
	WindowValue int
	WindowUnit  string
}

type adminRateLimitPageData struct {
	BaseTemplateData
	GlobalBurst int
	Rules       []adminRateLimitRule
}

func (rt *Router) serveAdminRateLimit(w http.ResponseWriter, r *http.Request) {
	data := rt.adminRateLimitData(r)
	if r.URL.Query().Get("saved") == "1" {
		data.FlashSuccess = data.T("admin.rate_limit.saved")
	}
	renderTemplate(w, "admin_rate_limit", data)
}

func (rt *Router) adminRateLimitData(r *http.Request) adminRateLimitPageData {
	limits := rt.rateLimitConfig()
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.rate_limit.title")
	base.ActiveNav = "security/ratelimit"
	rules := []adminRateLimitRule{
		{Key: "admin.rate_limit.read", Prefix: "read", Requests: limits.Read.Requests, WindowValue: rateLimitDurationParts(limits.Read.Window)},
		{Key: "admin.rate_limit.write", Prefix: "write", Requests: limits.Write.Requests, WindowValue: rateLimitDurationParts(limits.Write.Window)},
		{Key: "admin.rate_limit.health", Prefix: "health", Requests: limits.Health.Requests, WindowValue: rateLimitDurationParts(limits.Health.Window)},
		{Key: "admin.rate_limit.strict", Prefix: "strict", Requests: limits.Strict.Requests, WindowValue: rateLimitDurationParts(limits.Strict.Window)},
		{Key: "admin.rate_limit.auth_failures", Prefix: "auth_failures", Requests: limits.AuthFailures.Requests, WindowValue: rateLimitDurationParts(limits.AuthFailures.Window)},
		{Key: "admin.rate_limit.login", Prefix: "login", Requests: limits.Auth.Login.Requests, WindowValue: rateLimitDurationParts(limits.Auth.Login.Window)},
		{Key: "admin.rate_limit.password_reset", Prefix: "password_reset", Requests: limits.Auth.PasswordReset.Requests, WindowValue: rateLimitDurationParts(limits.Auth.PasswordReset.Window)},
		{Key: "admin.rate_limit.registration", Prefix: "registration", Requests: limits.Auth.Registration.Requests, WindowValue: rateLimitDurationParts(limits.Auth.Registration.Window)},
	}
	for index, rule := range []config.RateLimitRule{limits.Read, limits.Write, limits.Health, limits.Strict, limits.AuthFailures, limits.Auth.Login, limits.Auth.PasswordReset, limits.Auth.Registration} {
		_, rules[index].WindowUnit = splitRateLimitDuration(rule.Window)
	}
	return adminRateLimitPageData{
		BaseTemplateData: base, GlobalBurst: limits.GlobalBurst, Rules: rules,
	}
}

func rateLimitDurationParts(seconds int) int {
	value, _ := splitRateLimitDuration(seconds)
	return value
}

func splitRateLimitDuration(seconds int) (int, string) {
	for _, unit := range []struct {
		name   string
		factor int
	}{{"days", 86400}, {"hours", 3600}, {"minutes", 60}} {
		if seconds >= unit.factor && seconds%unit.factor == 0 {
			return seconds / unit.factor, unit.name
		}
	}
	return seconds, "seconds"
}

func (rt *Router) renderAdminRateLimitError(w http.ResponseWriter, r *http.Request, message string) {
	w.WriteHeader(http.StatusBadRequest)
	data := rt.adminRateLimitData(r)
	data.FlashError = message
	renderTemplate(w, "admin_rate_limit", data)
}

func (rt *Router) saveAdminRateLimit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		rt.renderAdminRateLimitError(w, r, "Invalid form submission.")
		return
	}
	old := rt.rateLimitConfig()
	updated := old
	var err error
	updated.GlobalBurst, err = boundedRateLimitValue(r, "global_burst", 1, 1000000)
	if err != nil {
		rt.renderAdminRateLimitError(w, r, err.Error())
		return
	}
	for _, field := range []struct {
		prefix string
		rule   *config.RateLimitRule
	}{
		{"read", &updated.Read}, {"write", &updated.Write}, {"health", &updated.Health},
		{"strict", &updated.Strict}, {"auth_failures", &updated.AuthFailures},
		{"login", &updated.Auth.Login}, {"password_reset", &updated.Auth.PasswordReset}, {"registration", &updated.Auth.Registration},
	} {
		if field.rule.Requests, err = boundedRateLimitValue(r, field.prefix+"_requests", 1, 1000000); err != nil {
			rt.renderAdminRateLimitError(w, r, err.Error())
			return
		}
		if field.rule.Window, err = rateLimitDurationValue(r, field.prefix+"_window"); err != nil {
			rt.renderAdminRateLimitError(w, r, err.Error())
			return
		}
	}
	if err := rt.saveRateLimitConfig(updated); err != nil {
		http.Error(w, "Could not save rate limiting settings", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, adminPageBase(rt)+"/security/ratelimit?saved=1", http.StatusSeeOther)
}

func rateLimitDurationValue(r *http.Request, field string) (int, error) {
	value, err := strconv.Atoi(r.FormValue(field))
	if err != nil || value < 1 {
		return 0, fmt.Errorf("%s must be a positive duration", field)
	}
	factor := 1
	switch r.FormValue(field + "_unit") {
	case "seconds":
	case "minutes":
		factor = 60
	case "hours":
		factor = 3600
	case "days":
		factor = 86400
	default:
		return 0, fmt.Errorf("%s unit is invalid", field)
	}
	if value > 31536000/factor {
		return 0, fmt.Errorf("%s must not exceed one year", field)
	}
	return value * factor, nil
}

func boundedRateLimitValue(r *http.Request, field string, minimum, maximum int) (int, error) {
	value, err := strconv.Atoi(r.FormValue(field))
	if err != nil || value < minimum || value > maximum {
		return 0, fmt.Errorf("%s must be between %d and %d", field, minimum, maximum)
	}
	return value, nil
}

func (rt *Router) getAdminRateLimitAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": rt.rateLimitConfig()})
}

func (rt *Router) patchAdminRateLimitAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	decoder := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	var updated config.RateLimitConfig
	if err := decoder.Decode(&updated); err != nil {
		respondJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": "invalid rate limit settings"})
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		respondJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": "request must contain one JSON object"})
		return
	}
	if err := updated.Validate(); err != nil {
		respondJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": err.Error()})
		return
	}
	if err := rt.saveRateLimitConfig(updated); err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "INTERNAL_ERROR", "message": "could not save rate limit settings"})
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": updated})
}
