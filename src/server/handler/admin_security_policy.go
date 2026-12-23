package handler

import (
	"database/sql"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/webappsgo/cassocial/src/server"
)

const (
	securityPolicySettingKey = "web.security.policy"
	maxSecurityPolicyBytes   = 65536
)

const defaultSecurityPolicyMarkdown = `# {app_name} Security Disclosure Policy

## Scope
The application served at {fqdn} (and the other hosts in DOMAIN, the Tor address and the I2P address when published), including its API.

## Out of scope
Denial of service and volumetric testing, social engineering of operators or users, physical attacks, findings in third-party services or dependencies without an exploitable path here, automated scanner output without a demonstrated impact, and missing best-practice headers on non-sensitive pages.

## Coordinated disclosure
Please report privately through /server/security and allow 90 days from the report to publish; the window ends early once a fix is released, and may be extended by agreement.

## Safe harbor
Good-faith research that follows this policy, avoids privacy violations and service disruption, accesses only what is needed to show the issue and stops when it has done so is authorized, and no legal action will be taken for it.

## Reporting
See /server/security.`

type adminSecurityPolicyData struct {
	BaseTemplateData
	Policy    string
	IsDefault bool
}

func (rt *Router) serveAdminSecurityPolicy(w http.ResponseWriter, r *http.Request) {
	policy, isDefault, err := rt.rawSecurityPolicy()
	if err != nil {
		http.Error(w, "Could not load disclosure policy", http.StatusInternalServerError)
		return
	}
	data := adminSecurityPolicyData{BaseTemplateData: newBaseData(rt, r), Policy: policy, IsDefault: isDefault}
	data.MetaTitle = data.T("admin.security_policy.title")
	data.ActiveNav = "security/policy"
	if r.URL.Query().Get("saved") == "1" {
		data.FlashSuccess = data.T("admin.security_policy.saved")
	}
	if r.URL.Query().Get("reset") == "1" {
		data.FlashSuccess = data.T("admin.security_policy.reset")
	}
	renderTemplate(w, "admin_security_policy", data)
}

func (rt *Router) saveAdminSecurityPolicy(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	if err := r.ParseForm(); err != nil {
		rt.renderAdminSecurityPolicyError(w, r, "", http.StatusBadRequest, "admin.security_policy.invalid")
		return
	}
	policy := r.FormValue("policy")
	if err := validateSecurityPolicy(policy); err != nil {
		key := "admin.security_policy.invalid"
		if len(policy) > maxSecurityPolicyBytes {
			key = "admin.security_policy.too_large"
		} else if !utf8.ValidString(policy) {
			key = "admin.security_policy.invalid_utf8"
		}
		rt.renderAdminSecurityPolicyError(w, r, policy, http.StatusUnprocessableEntity, key)
		return
	}
	if err := rt.storeSecurityPolicy(policy); err != nil {
		rt.renderAdminSecurityPolicyError(w, r, policy, http.StatusInternalServerError, "admin.security_policy.save_failed")
		return
	}
	rt.auditSecurityPolicyChange(r, "web", len(policy))
	http.Redirect(w, r, rt.adminBase()+"/security/policy?saved=1", http.StatusSeeOther)
}

func (rt *Router) resetAdminSecurityPolicy(w http.ResponseWriter, r *http.Request) {
	if err := rt.clearSecurityPolicy(); err != nil {
		rt.renderAdminSecurityPolicyError(w, r, "", http.StatusInternalServerError, "admin.security_policy.reset_failed")
		return
	}
	rt.auditSecurityPolicyChange(r, "web", 0)
	http.Redirect(w, r, rt.adminBase()+"/security/policy?reset=1", http.StatusSeeOther)
}

func (rt *Router) renderAdminSecurityPolicyError(w http.ResponseWriter, r *http.Request, policy string, status int, key string) {
	data := adminSecurityPolicyData{BaseTemplateData: newBaseData(rt, r), Policy: policy}
	data.MetaTitle = data.T("admin.security_policy.title")
	data.ActiveNav = "security/policy"
	data.FlashError = data.T(key)
	renderTemplateStatus(w, "admin_security_policy", data, status)
}

func (rt *Router) adminSecurityPolicyAPI(w http.ResponseWriter, r *http.Request) {
	policy, isDefault, err := rt.effectiveSecurityPolicy(r)
	if err != nil {
		respondAPIError(w, http.StatusInternalServerError, "SERVER_ERROR", "could not load disclosure policy")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"policy": policy, "is_default": isDefault}})
}

func (rt *Router) updateAdminSecurityPolicyAPI(w http.ResponseWriter, r *http.Request) {
	var update struct {
		Policy *string `json:"policy"`
	}
	if err := decodePageContentJSON(w, r, &update); err != nil {
		respondAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid disclosure policy")
		return
	}
	if update.Policy == nil {
		respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "policy is required")
		return
	}
	if err := validateSecurityPolicy(*update.Policy); err != nil {
		respondAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
		return
	}
	if err := rt.storeSecurityPolicy(*update.Policy); err != nil {
		respondAPIError(w, http.StatusInternalServerError, "SERVER_ERROR", "could not save disclosure policy")
		return
	}
	rt.auditSecurityPolicyChange(r, "api", len(*update.Policy))
	rt.adminSecurityPolicyAPI(w, r)
}

func (rt *Router) resetAdminSecurityPolicyAPI(w http.ResponseWriter, r *http.Request) {
	if err := rt.clearSecurityPolicy(); err != nil {
		respondAPIError(w, http.StatusInternalServerError, "SERVER_ERROR", "could not reset disclosure policy")
		return
	}
	rt.auditSecurityPolicyChange(r, "api", 0)
	rt.adminSecurityPolicyAPI(w, r)
}

func (rt *Router) rawSecurityPolicy() (string, bool, error) {
	if rt.cfg.Web.Security.Policy != "" {
		policy := rt.cfg.Web.Security.Policy
		if strings.TrimSpace(policy) == "" {
			return defaultSecurityPolicyMarkdown, true, nil
		}
		return policy, false, nil
	}
	policy, err := rt.db.GetSetting(securityPolicySettingKey)
	if err != nil && err != sql.ErrNoRows {
		return "", false, err
	}
	if strings.TrimSpace(policy) == "" {
		return defaultSecurityPolicyMarkdown, true, nil
	}
	return policy, false, nil
}

func (rt *Router) effectiveSecurityPolicy(r *http.Request) (string, bool, error) {
	policy, isDefault, err := rt.rawSecurityPolicy()
	if err != nil {
		return "", false, err
	}
	appName := strings.TrimSpace(rt.cfg.Cassocial.SiteName)
	if appName == "" {
		appName = strings.TrimSpace(rt.cfg.Server.Branding.Title)
	}
	if appName == "" {
		appName = "Cassocial"
	}
	fqdn := ""
	if parsed, parseErr := url.Parse(rt.buildURL(r, "")); parseErr == nil && parsed.Hostname() != "" {
		fqdn = parsed.Hostname()
	}
	policy = strings.NewReplacer("{app_name}", appName, "{fqdn}", fqdn).Replace(policy)
	return policy, isDefault, nil
}

func (rt *Router) securityPolicyText(r *http.Request) string {
	policy, _, err := rt.effectiveSecurityPolicy(r)
	if err != nil {
		return ""
	}
	return policy
}

func validateSecurityPolicy(policy string) error {
	if !utf8.ValidString(policy) {
		return fmt.Errorf("policy must be valid UTF-8")
	}
	if len(policy) > maxSecurityPolicyBytes {
		return fmt.Errorf("policy must not exceed %d bytes", maxSecurityPolicyBytes)
	}
	return nil
}

func (rt *Router) storeSecurityPolicy(policy string) error {
	previousDB, dbErr := rt.db.GetSetting(securityPolicySettingKey)
	if dbErr != nil && dbErr != sql.ErrNoRows {
		return fmt.Errorf("read existing disclosure policy: %w", dbErr)
	}
	if err := rt.db.SetSetting(securityPolicySettingKey, policy); err != nil {
		return fmt.Errorf("store shared disclosure policy: %w", err)
	}
	previous := rt.cfg.Web.Security.Policy
	rt.cfg.Web.Security.Policy = policy
	if err := rt.cfg.SaveWebArea(); err != nil {
		rt.cfg.Web.Security.Policy = previous
		if dbErr == nil {
			_ = rt.db.SetSetting(securityPolicySettingKey, previousDB)
		} else {
			_ = rt.db.DeleteSetting(securityPolicySettingKey)
		}
		return fmt.Errorf("persist disclosure policy configuration: %w", err)
	}
	return nil
}

func (rt *Router) clearSecurityPolicy() error {
	previousConfig := rt.cfg.Web.Security.Policy
	previousDB, dbErr := rt.db.GetSetting(securityPolicySettingKey)
	if dbErr != nil && dbErr != sql.ErrNoRows {
		return fmt.Errorf("read existing disclosure policy: %w", dbErr)
	}
	if err := rt.db.DeleteSetting(securityPolicySettingKey); err != nil {
		return fmt.Errorf("clear shared disclosure policy: %w", err)
	}
	rt.cfg.Web.Security.Policy = ""
	if err := rt.cfg.SaveWebArea(); err != nil {
		rt.cfg.Web.Security.Policy = previousConfig
		if dbErr == nil {
			_ = rt.db.SetSetting(securityPolicySettingKey, previousDB)
		}
		return fmt.Errorf("persist disclosure policy reset: %w", err)
	}
	return nil
}

func (rt *Router) auditSecurityPolicyChange(r *http.Request, source string, byteLength int) {
	if rt.logger == nil {
		return
	}
	adminID, _ := server.GetUserIDFromContext(r.Context())
	rt.logger.LogAuditSource(adminID, "config.updated", securityPolicySettingKey, source, map[string]any{
		"key": securityPolicySettingKey, "bytes": byteLength,
	})
}

func securityPolicyHTML(source string) template.HTML {
	markdown := markdownLinkPattern.ReplaceAllStringFunc(source, func(link string) string {
		parts := markdownLinkPattern.FindStringSubmatch(link)
		if len(parts) != 3 {
			return link
		}
		target := strings.TrimSpace(parts[2])
		parsed, err := url.Parse(target)
		if err == nil && (parsed.IsAbs() || parsed.Host != "" || strings.HasPrefix(target, `\`)) {
			return parts[1]
		}
		return link
	})
	converted := string(markdownTemplate(markdown))
	sanitized, _ := sanitizeOperatorHTML(converted, true)
	return template.HTML(sanitized)
}
