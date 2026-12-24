package handler

import (
	"fmt"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/config"
)

type adminSecuritySettingsPageData struct {
	BaseTemplateData
	AdminPath       string
	Limits          config.RateLimitConfig
	Lockout         config.AccountLockoutConfig
	IPBlock         config.IPBlockConfig
	CORS            string
	CSP             bool
	HSTS            bool
	HSTSMax         int
	SoftWindow      int64
	SoftDuration    int64
	HardWindow      int64
	HardDuration    int64
	PermanentWindow int64
	IPFirstDuration int64
	IPMaxDuration   int64
}

var securityAdminPathPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$`)

func (rt *Router) serveAdminSecuritySettings(w http.ResponseWriter, r *http.Request) {
	data := rt.adminSecuritySettingsData(r)
	if r.URL.Query().Get("saved") == "1" {
		data.FlashSuccess = data.T("admin.security_settings.saved")
	}
	renderTemplate(w, "admin_security_settings", data)
}

func (rt *Router) adminSecuritySettingsData(r *http.Request) adminSecuritySettingsPageData {
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.security_settings.title")
	base.ActiveNav = "security/settings"
	lockout := rt.cfg.Server.Security.AccountLockout
	ipBlock := rt.cfg.Server.Security.IPBlock
	softWindow, _ := securityDurationSeconds(lockout.SoftLockWindow)
	softDuration, _ := securityDurationSeconds(lockout.SoftLockDuration)
	hardWindow, _ := securityDurationSeconds(lockout.HardLockWindow)
	hardDuration, _ := securityDurationSeconds(lockout.HardLockDuration)
	permanentWindow, _ := securityDurationSeconds(lockout.PermanentLockWindow)
	ipFirst, _ := securityDurationSeconds(ipBlock.FirstDuration)
	ipMax, _ := securityDurationSeconds(ipBlock.MaxDuration)
	return adminSecuritySettingsPageData{
		BaseTemplateData: base,
		AdminPath:        rt.cfg.Server.AdminPath,
		Limits:           rt.rateLimitConfig(),
		Lockout:          lockout,
		IPBlock:          ipBlock,
		CORS:             rt.cfg.Web.CORS,
		CSP:              rt.cfg.Web.CSP.Enabled,
		HSTS:             rt.cfg.Web.HSTS.Enabled,
		HSTSMax:          rt.cfg.Web.HSTS.MaxAgeSeconds,
		SoftWindow:       softWindow,
		SoftDuration:     softDuration,
		HardWindow:       hardWindow,
		HardDuration:     hardDuration,
		PermanentWindow:  permanentWindow,
		IPFirstDuration:  ipFirst,
		IPMaxDuration:    ipMax,
	}
}

func (rt *Router) renderAdminSecuritySettingsError(w http.ResponseWriter, r *http.Request, message string) {
	w.WriteHeader(http.StatusUnprocessableEntity)
	data := rt.adminSecuritySettingsData(r)
	data.FlashError = message
	renderTemplate(w, "admin_security_settings", data)
}

func (rt *Router) saveAdminSecuritySettings(w http.ResponseWriter, r *http.Request) {
	var err error
	if err := r.ParseForm(); err != nil {
		rt.renderAdminSecuritySettingsError(w, r, newBaseData(rt, r).T("admin.security_settings.invalid"))
		return
	}
	adminPath := strings.TrimSpace(r.FormValue("server.admin_path"))
	if err := validateSecurityAdminPath(adminPath); err != nil {
		rt.renderAdminSecuritySettingsError(w, r, err.Error())
		return
	}
	updatedLimits := rt.rateLimitConfig()
	globalBurst, err := securitySettingsInt(r, "limit.global_burst", 1, 1000000)
	if err != nil {
		rt.renderAdminSecuritySettingsError(w, r, err.Error())
		return
	}
	updatedLimits.GlobalBurst = globalBurst
	updatedLimits.AuthFailures.PrefixRequests, err = securitySettingsInt(r, "limit.auth_failures.prefix_requests", 1, 1000000)
	if err != nil {
		rt.renderAdminSecuritySettingsError(w, r, err.Error())
		return
	}
	updatedLimits.AuthFailures.GlobalRequests, err = securitySettingsInt(r, "limit.auth_failures.global_requests", 1, 1000000)
	if err != nil {
		rt.renderAdminSecuritySettingsError(w, r, err.Error())
		return
	}
	for _, item := range []struct {
		name string
		rule *config.RateLimitRule
	}{
		{"read", &updatedLimits.Read}, {"write", &updatedLimits.Write},
		{"health", &updatedLimits.Health}, {"strict", &updatedLimits.Strict},
		{"auth_failures", &updatedLimits.AuthFailures}, {"file_upload", &updatedLimits.FileUpload},
	} {
		var err error
		item.rule.Requests, err = securitySettingsInt(r, "limit."+item.name+".requests", 1, 1000000)
		if err != nil {
			rt.renderAdminSecuritySettingsError(w, r, err.Error())
			return
		}
		item.rule.Window, err = securitySettingsInt(r, "limit."+item.name+".window", 1, 86400)
		if err != nil {
			rt.renderAdminSecuritySettingsError(w, r, err.Error())
			return
		}
	}
	if err := updatedLimits.Validate(); err != nil {
		rt.renderAdminSecuritySettingsError(w, r, err.Error())
		return
	}
	updatedLockout := rt.cfg.Server.Security.AccountLockout
	if updatedLockout.SoftLockAttempts, err = securitySettingsInt(r, "security.account_lockout.soft_lock_attempts", 1, 1000000); err != nil {
		rt.renderAdminSecuritySettingsError(w, r, err.Error())
		return
	}
	if updatedLockout.HardLockAttempts, err = securitySettingsInt(r, "security.account_lockout.hard_lock_attempts", 2, 1000000); err != nil {
		rt.renderAdminSecuritySettingsError(w, r, err.Error())
		return
	}
	if updatedLockout.PermanentLockAttempts, err = securitySettingsInt(r, "security.account_lockout.permanent_lock_attempts", 3, 1000000); err != nil {
		rt.renderAdminSecuritySettingsError(w, r, err.Error())
		return
	}
	updatedLockout.SoftLockWindow, err = securitySettingsDuration(r, "security.account_lockout.soft_lock_window")
	if err == nil {
		updatedLockout.SoftLockDuration, err = securitySettingsDuration(r, "security.account_lockout.soft_lock_duration")
	}
	if err == nil {
		updatedLockout.HardLockWindow, err = securitySettingsDuration(r, "security.account_lockout.hard_lock_window")
	}
	if err == nil {
		updatedLockout.HardLockDuration, err = securitySettingsDuration(r, "security.account_lockout.hard_lock_duration")
	}
	if err == nil {
		updatedLockout.PermanentLockWindow, err = securitySettingsDuration(r, "security.account_lockout.permanent_lock_window")
	}
	if err != nil {
		rt.renderAdminSecuritySettingsError(w, r, err.Error())
		return
	}
	if err := updatedLockout.Normalize(); err != nil {
		rt.renderAdminSecuritySettingsError(w, r, err.Error())
		return
	}
	updatedIPBlock := rt.cfg.Server.Security.IPBlock
	updatedIPBlock.Enabled, err = securitySettingsBool(r, "security.ip_block.enabled")
	if err == nil {
		updatedIPBlock.Escalation, err = securitySettingsBool(r, "security.ip_block.escalation")
	}
	if err != nil {
		rt.renderAdminSecuritySettingsError(w, r, err.Error())
		return
	}
	updatedIPBlock.FirstDuration, err = securitySettingsDuration(r, "security.ip_block.first_duration")
	if err == nil {
		updatedIPBlock.MaxDuration, err = securitySettingsDuration(r, "security.ip_block.max_duration")
	}
	if err != nil {
		rt.renderAdminSecuritySettingsError(w, r, err.Error())
		return
	}
	if err := updatedIPBlock.Normalize(); err != nil {
		rt.renderAdminSecuritySettingsError(w, r, err.Error())
		return
	}
	cors := strings.TrimSpace(r.FormValue("web.cors"))
	if err := validateSecurityCORS(cors); err != nil {
		rt.renderAdminSecuritySettingsError(w, r, err.Error())
		return
	}
	hstsMax, err := securitySettingsInt(r, "web.hsts.max_age_seconds", 0, int(^uint(0)>>1))
	if err != nil {
		rt.renderAdminSecuritySettingsError(w, r, err.Error())
		return
	}
	cspEnabled, err := securitySettingsBool(r, "web.csp.enabled")
	if err == nil {
		var hstsEnabled bool
		hstsEnabled, err = securitySettingsBool(r, "web.hsts.enabled")
		if err == nil {
			oldPath := rt.cfg.Server.AdminPath
			oldLimits := rt.rateLimitConfig()
			oldLockout := rt.cfg.Server.Security.AccountLockout
			oldIPBlock := rt.cfg.Server.Security.IPBlock
			oldCORS, oldCSP, oldHSTS := rt.cfg.Web.CORS, rt.cfg.Web.CSP.Enabled, rt.cfg.Web.HSTS
			rt.cfg.Server.AdminPath = adminPath
			rt.cfg.RateLimit = updatedLimits
			rt.cfg.Server.Security.AccountLockout = updatedLockout
			rt.cfg.Server.Security.IPBlock = updatedIPBlock
			rt.cfg.Web.CORS = cors
			rt.cfg.Web.CSP.Enabled = cspEnabled
			rt.cfg.Web.HSTS.Enabled = hstsEnabled
			rt.cfg.Web.HSTS.MaxAgeSeconds = hstsMax
			if err := rt.cfg.Save(); err != nil {
				rt.cfg.Server.AdminPath = oldPath
				rt.cfg.RateLimit = oldLimits
				rt.cfg.Server.Security.AccountLockout = oldLockout
				rt.cfg.Server.Security.IPBlock = oldIPBlock
				rt.cfg.Web.CORS = oldCORS
				rt.cfg.Web.CSP.Enabled = oldCSP
				rt.cfg.Web.HSTS = oldHSTS
				rt.renderAdminSecuritySettingsError(w, r, newBaseData(rt, r).T("admin.security_settings.save_failed"))
				return
			}
			rt.applyAdminSecuritySettings(updatedLimits, updatedIPBlock)
			if rt.authHandlers != nil && rt.authHandlers.auth != nil {
				rt.authHandlers.auth.ConfigureAccountLockout(updatedLockout)
			}
			http.Redirect(w, r, adminPageBase(rt)+"/security/settings?saved=1", http.StatusSeeOther)
			return
		}
	}
	rt.renderAdminSecuritySettingsError(w, r, err.Error())
}

func (rt *Router) applyAdminSecuritySettings(updated config.RateLimitConfig, ipBlock config.IPBlockConfig) {
	if rt.setCSRFAdminPath != nil {
		rt.setCSRFAdminPath(routeSegment(rt.cfg.Server.AdminPath, "administration"))
	}
	rt.rateLimitConfigMu.Lock()
	rt.cfg.RateLimit = updated
	rt.rateLimitConfigMu.Unlock()
	rt.limitersMu.Lock()
	for group, limiter := range rt.limiters {
		if limit, window, ok := configuredRateLimit(group, updated); ok {
			limiter.Configure(limit, window)
		}
	}
	rt.limitersMu.Unlock()
	if rt.ipBlocks != nil {
		first, _ := time.ParseDuration(ipBlock.FirstDuration)
		maximum, _ := time.ParseDuration(ipBlock.MaxDuration)
		rt.ipBlocks.Configure(ipBlock.Enabled, ipBlock.Escalation, first, maximum)
	}
}

func securitySettingsInt(r *http.Request, field string, minimum, maximum int) (int, error) {
	value, err := strconv.Atoi(r.FormValue(field))
	if err != nil || value < minimum || value > maximum {
		return 0, fmt.Errorf("%s must be between %d and %d", field, minimum, maximum)
	}
	return value, nil
}

func securitySettingsBool(r *http.Request, field string) (bool, error) {
	switch r.FormValue(field) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("%s must be true or false", field)
	}
}

func securitySettingsDuration(r *http.Request, field string) (string, error) {
	seconds, err := strconv.ParseInt(r.FormValue(field), 10, 64)
	if err != nil || seconds < 1 || seconds > math.MaxInt64/int64(time.Second) {
		return "", fmt.Errorf("%s must be a positive number of seconds", field)
	}
	return (time.Duration(seconds) * time.Second).String(), nil
}

func securityDurationSeconds(value string) (int64, error) {
	duration, err := time.ParseDuration(value)
	if err != nil {
		return 0, err
	}
	if duration <= 0 || duration%time.Second != 0 {
		return 0, fmt.Errorf("duration must be a positive whole number of seconds")
	}
	return int64(duration / time.Second), nil
}

func validateSecurityAdminPath(value string) error {
	if len(value) < 2 || len(value) > 32 || !securityAdminPathPattern.MatchString(value) {
		return fmt.Errorf("server.admin_path must be 2-32 lowercase letters, numbers, or internal hyphens")
	}
	switch value {
	case "api", "health", "healthz", "metrics", "version", "about", "privacy", "contact", "help", "terms", "preferences", "docs", "auth", "security", "static", "assets":
		return fmt.Errorf("server.admin_path conflicts with an existing server route")
	}
	return nil
}

func validateSecurityCORS(value string) error {
	if value == "" || value == "*" {
		return nil
	}
	for _, origin := range strings.Split(value, ",") {
		origin = strings.TrimSpace(origin)
		if origin == "" {
			return fmt.Errorf("web.cors must be *, empty, or a comma-separated list of origins")
		}
		parsed, err := url.Parse(origin)
		if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			return fmt.Errorf("web.cors origins must use http:// or https://")
		}
	}
	return nil
}
