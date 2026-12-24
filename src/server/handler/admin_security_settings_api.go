package handler

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/webappsgo/cassocial/src/config"
)

type securitySettingsPatch struct {
	Server struct {
		AdminPath *string `json:"admin_path"`
	} `json:"server"`
	Limit struct {
		Read         *securityLimitPatch `json:"read"`
		Write        *securityLimitPatch `json:"write"`
		Health       *securityLimitPatch `json:"health"`
		Strict       *securityLimitPatch `json:"strict"`
		AuthFailures *securityLimitPatch `json:"auth_failures"`
		FileUpload   *securityLimitPatch `json:"file_upload"`
		GlobalBurst  *int                `json:"global_burst"`
	} `json:"limit"`
	Security struct {
		AccountLockout *securityLockoutPatch `json:"account_lockout"`
		IPBlock        *securityIPBlockPatch `json:"ip_block"`
	} `json:"security"`
	Web struct {
		CORS *string `json:"cors"`
		CSP  *struct {
			Enabled *bool `json:"enabled"`
		} `json:"csp"`
		HSTS *struct {
			Enabled       *bool `json:"enabled"`
			MaxAgeSeconds *int  `json:"max_age_seconds"`
		} `json:"hsts"`
	} `json:"web"`
}

type securityLimitPatch struct {
	Requests       *int `json:"requests"`
	Window         *int `json:"window"`
	PrefixRequests *int `json:"prefix_requests"`
	GlobalRequests *int `json:"global_requests"`
}

type securityLockoutPatch struct {
	SoftLockAttempts      *int `json:"soft_lock_attempts"`
	SoftLockDuration      *int `json:"soft_lock_duration"`
	HardLockAttempts      *int `json:"hard_lock_attempts"`
	HardLockDuration      *int `json:"hard_lock_duration"`
	PermanentLockAttempts *int `json:"permanent_lock_attempts"`
	SoftLockWindow        *int `json:"soft_lock_window"`
	HardLockWindow        *int `json:"hard_lock_window"`
	PermanentLockWindow   *int `json:"permanent_lock_window"`
}

type securityIPBlockPatch struct {
	Enabled       *bool `json:"enabled"`
	Escalation    *bool `json:"escalation"`
	FirstDuration *int  `json:"first_duration"`
	MaxDuration   *int  `json:"max_duration"`
}

func (rt *Router) getAdminSecuritySettingsAPI(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": rt.securitySettingsValue()}})
}

func (rt *Router) securitySettingsValue() map[string]any {
	limits := rt.rateLimitConfig()
	lockout := rt.cfg.Server.Security.AccountLockout
	ipBlock := rt.cfg.Server.Security.IPBlock
	return map[string]any{
		"server": map[string]any{"admin_path": rt.cfg.Server.AdminPath},
		"limit": map[string]any{
			"read":          limits.Read,
			"write":         limits.Write,
			"health":        limits.Health,
			"strict":        limits.Strict,
			"auth_failures": limits.AuthFailures,
			"file_upload":   limits.FileUpload,
			"global_burst":  limits.GlobalBurst,
		},
		"security": map[string]any{
			"account_lockout": map[string]any{
				"soft_lock_attempts": lockout.SoftLockAttempts, "soft_lock_duration": durationSeconds(lockout.SoftLockDuration),
				"hard_lock_attempts": lockout.HardLockAttempts, "hard_lock_duration": durationSeconds(lockout.HardLockDuration),
				"permanent_lock_attempts": lockout.PermanentLockAttempts, "soft_lock_window": durationSeconds(lockout.SoftLockWindow),
				"hard_lock_window": durationSeconds(lockout.HardLockWindow), "permanent_lock_window": durationSeconds(lockout.PermanentLockWindow),
			},
			"ip_block": map[string]any{"enabled": ipBlock.Enabled, "escalation": ipBlock.Escalation,
				"first_duration": durationSeconds(ipBlock.FirstDuration), "max_duration": durationSeconds(ipBlock.MaxDuration)},
		},
		"web": map[string]any{"cors": rt.cfg.Web.CORS,
			"csp":  map[string]any{"enabled": rt.cfg.Web.CSP.Enabled},
			"hsts": map[string]any{"enabled": rt.cfg.Web.HSTS.Enabled, "max_age_seconds": rt.cfg.Web.HSTS.MaxAgeSeconds}},
	}
}

func durationSeconds(value string) int64 {
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 || duration%time.Second != 0 {
		return 0
	}
	return int64(duration / time.Second)
}

func (rt *Router) patchAdminSecuritySettingsAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var patch securitySettingsPatch
	if err := decoder.Decode(&patch); err != nil {
		respondAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid security settings")
		return
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		respondAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "request must contain one JSON object")
		return
	}
	for _, limit := range []*securityLimitPatch{patch.Limit.Read, patch.Limit.Write, patch.Limit.Health, patch.Limit.Strict, patch.Limit.FileUpload} {
		if limit != nil && (limit.PrefixRequests != nil || limit.GlobalRequests != nil) {
			respondAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "unknown security settings field")
			return
		}
	}
	if err := rt.applySecuritySettingsPatch(patch); err != nil {
		respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": rt.securitySettingsValue()}})
}

func (rt *Router) applySecuritySettingsPatch(patch securitySettingsPatch) error {
	adminPath := rt.cfg.Server.AdminPath
	if patch.Server.AdminPath != nil {
		adminPath = *patch.Server.AdminPath
		if err := validateSecurityAdminPath(adminPath); err != nil {
			return err
		}
	}
	limits := rt.rateLimitConfig()
	if patch.Limit.Read != nil {
		applySecurityLimitPatch(&limits.Read, *patch.Limit.Read, false)
	}
	if patch.Limit.Write != nil {
		applySecurityLimitPatch(&limits.Write, *patch.Limit.Write, false)
	}
	if patch.Limit.Health != nil {
		applySecurityLimitPatch(&limits.Health, *patch.Limit.Health, false)
	}
	if patch.Limit.Strict != nil {
		applySecurityLimitPatch(&limits.Strict, *patch.Limit.Strict, false)
	}
	if patch.Limit.AuthFailures != nil {
		applySecurityLimitPatch(&limits.AuthFailures, *patch.Limit.AuthFailures, true)
	}
	if patch.Limit.FileUpload != nil {
		applySecurityLimitPatch(&limits.FileUpload, *patch.Limit.FileUpload, false)
	}
	if patch.Limit.GlobalBurst != nil {
		limits.GlobalBurst = *patch.Limit.GlobalBurst
	}
	if err := limits.Validate(); err != nil {
		return err
	}
	lockout := rt.cfg.Server.Security.AccountLockout
	if values := patch.Security.AccountLockout; values != nil {
		for _, seconds := range []*int{values.SoftLockDuration, values.HardLockDuration, values.SoftLockWindow, values.HardLockWindow, values.PermanentLockWindow} {
			if seconds != nil && (*seconds < 1 || int64(*seconds) > int64(^uint64(0)>>1)/int64(time.Second)) {
				return fmt.Errorf("security.account_lockout durations must be positive whole seconds")
			}
		}
		setInt(values.SoftLockAttempts, &lockout.SoftLockAttempts)
		setInt(values.HardLockAttempts, &lockout.HardLockAttempts)
		setInt(values.PermanentLockAttempts, &lockout.PermanentLockAttempts)
		setSeconds(values.SoftLockDuration, &lockout.SoftLockDuration)
		setSeconds(values.HardLockDuration, &lockout.HardLockDuration)
		setSeconds(values.SoftLockWindow, &lockout.SoftLockWindow)
		setSeconds(values.HardLockWindow, &lockout.HardLockWindow)
		setSeconds(values.PermanentLockWindow, &lockout.PermanentLockWindow)
	}
	if err := lockout.Normalize(); err != nil {
		return err
	}
	ipBlock := rt.cfg.Server.Security.IPBlock
	if values := patch.Security.IPBlock; values != nil {
		for _, seconds := range []*int{values.FirstDuration, values.MaxDuration} {
			if seconds != nil && (*seconds < 1 || int64(*seconds) > int64(^uint64(0)>>1)/int64(time.Second)) {
				return fmt.Errorf("security.ip_block durations must be positive whole seconds")
			}
		}
		if values.Enabled != nil {
			ipBlock.Enabled = *values.Enabled
		}
		if values.Escalation != nil {
			ipBlock.Escalation = *values.Escalation
		}
		setSeconds(values.FirstDuration, &ipBlock.FirstDuration)
		setSeconds(values.MaxDuration, &ipBlock.MaxDuration)
	}
	if err := ipBlock.Normalize(); err != nil {
		return err
	}
	cors := rt.cfg.Web.CORS
	if patch.Web.CORS != nil {
		cors = *patch.Web.CORS
	}
	if err := validateSecurityCORS(cors); err != nil {
		return err
	}
	cspEnabled, hstsEnabled, hstsMax := rt.cfg.Web.CSP.Enabled, rt.cfg.Web.HSTS.Enabled, rt.cfg.Web.HSTS.MaxAgeSeconds
	if patch.Web.CSP != nil && patch.Web.CSP.Enabled != nil {
		cspEnabled = *patch.Web.CSP.Enabled
	}
	if patch.Web.HSTS != nil {
		if patch.Web.HSTS.Enabled != nil {
			hstsEnabled = *patch.Web.HSTS.Enabled
		}
		if patch.Web.HSTS.MaxAgeSeconds != nil {
			hstsMax = *patch.Web.HSTS.MaxAgeSeconds
		}
	}
	if hstsMax < 0 {
		return fmt.Errorf("web.hsts.max_age_seconds must be zero or greater")
	}
	oldPath, oldLimits := rt.cfg.Server.AdminPath, rt.cfg.RateLimit
	oldLockout, oldIPBlock := rt.cfg.Server.Security.AccountLockout, rt.cfg.Server.Security.IPBlock
	oldCORS, oldCSP, oldHSTS := rt.cfg.Web.CORS, rt.cfg.Web.CSP.Enabled, rt.cfg.Web.HSTS
	rt.cfg.Server.AdminPath, rt.cfg.RateLimit = adminPath, limits
	rt.cfg.Server.Security.AccountLockout, rt.cfg.Server.Security.IPBlock = lockout, ipBlock
	rt.cfg.Web.CORS, rt.cfg.Web.CSP.Enabled = cors, cspEnabled
	rt.cfg.Web.HSTS = config.WebHSTSConfig{Enabled: hstsEnabled, MaxAgeSeconds: hstsMax}
	if err := rt.cfg.Save(); err != nil {
		rt.cfg.Server.AdminPath, rt.cfg.RateLimit = oldPath, oldLimits
		rt.cfg.Server.Security.AccountLockout, rt.cfg.Server.Security.IPBlock = oldLockout, oldIPBlock
		rt.cfg.Web.CORS, rt.cfg.Web.CSP.Enabled, rt.cfg.Web.HSTS = oldCORS, oldCSP, oldHSTS
		return fmt.Errorf("could not save security settings")
	}
	rt.applyAdminSecuritySettings(limits, ipBlock)
	if rt.authHandlers != nil && rt.authHandlers.auth != nil {
		rt.authHandlers.auth.ConfigureAccountLockout(lockout)
	}
	return nil
}

func applySecurityLimitPatch(target *config.RateLimitRule, patch securityLimitPatch, authFailures bool) {
	setInt(patch.Requests, &target.Requests)
	setInt(patch.Window, &target.Window)
	if authFailures {
		setInt(patch.PrefixRequests, &target.PrefixRequests)
		setInt(patch.GlobalRequests, &target.GlobalRequests)
	}
}

func setInt(value *int, target *int) {
	if value != nil {
		*target = *value
	}
}

func setSeconds(value *int, target *string) {
	if value != nil {
		*target = (time.Duration(*value) * time.Second).String()
	}
}
