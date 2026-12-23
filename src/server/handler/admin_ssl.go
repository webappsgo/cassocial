package handler

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/mail"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/go-acme/lego/v5/providers/dns"
	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
	sslservice "github.com/webappsgo/cassocial/src/ssl"
	"golang.org/x/net/idna"
)

var dnsCredentialVariablePattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
var errCertificateNotAppManaged = errors.New("certificate is not app managed")

type dnsCredentialVariable struct {
	Name string `json:"name"`
	Set  bool   `json:"set"`
}

type dnsCredentialsStatus struct {
	Provider    string                  `json:"provider"`
	Variables   []dnsCredentialVariable `json:"variables"`
	ValidatedAt *string                 `json:"validated_at"`
}

type dnsCredentialsPatch struct {
	Credentials     map[string]*string `json:"credentials"`
	Clear           bool               `json:"clear"`
	CurrentPassword string             `json:"current_password"`
}

type sslSettingsPatch struct {
	Enabled     *bool             `json:"enabled"`
	Domains     *[]string         `json:"domains"`
	LetsEncrypt *letsEncryptPatch `json:"letsencrypt"`
}

type letsEncryptPatch struct {
	Enabled     *bool   `json:"enabled"`
	Email       *string `json:"email"`
	Challenge   *string `json:"challenge"`
	DNSProvider *string `json:"dns_provider"`
}

type sslSettings struct {
	Enabled           bool     `json:"enabled"`
	Domains           []string `json:"domains"`
	LetsEncrypt       sslACME  `json:"letsencrypt"`
	CertificateSource string   `json:"certificate_source"`
	ExpiresAt         *string  `json:"expires_at"`
	LastAttemptAt     *string  `json:"last_attempt_at"`
	LastErrorCode     *string  `json:"last_error_code"`
}

type sslACME struct {
	Enabled     bool   `json:"enabled"`
	Email       string `json:"email"`
	Challenge   string `json:"challenge"`
	DNSProvider string `json:"dns_provider"`
}

type adminSSLPageData struct {
	BaseTemplateData
	SSL                config.ServerSSLConfig
	Status             sslSettings
	ExpiresAtDisplay   string
	LastAttemptDisplay string
	Providers          []string
	SelectedProvider   string
	ProviderDocsURL    string
	Variables          []string
	Configured         []string
	Challenge          string
	DNSChallenge       bool
	Saved              bool
	Renewed            bool
	RestartRequired    bool
	ExtraRows          []int
	Warnings           []string
}

var commonDNSCredentialVariables = map[string][]string{
	"cloudflare":   {"CF_DNS_API_TOKEN", "CF_API_EMAIL", "CF_API_KEY"},
	"route53":      {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_REGION"},
	"digitalocean": {"DO_AUTH_TOKEN"},
	"godaddy":      {"GODADDY_API_KEY", "GODADDY_API_SECRET"},
	"namecheap":    {"NAMECHEAP_API_USER", "NAMECHEAP_API_KEY"},
	"rfc2136":      {"DNSUPDATE_NAMESERVER", "DNSUPDATE_TSIG_KEY", "DNSUPDATE_TSIG_SECRET", "DNSUPDATE_TSIG_ALGORITHM"},
	"dnsupdate":    {"DNSUPDATE_NAMESERVER", "DNSUPDATE_TSIG_KEY", "DNSUPDATE_TSIG_SECRET", "DNSUPDATE_TSIG_ALGORITHM"},
}

func (rt *Router) serveAdminSSL(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	provider := r.URL.Query().Get("provider")
	if provider == "" {
		provider = rt.cfg.Server.SSL.LetsEncrypt.DNSProvider
	}
	if !isDNSProvider(provider) {
		provider = ""
	}
	documentationProvider := provider
	if documentationProvider == "dnsupdate" {
		documentationProvider = "rfc2136"
	}
	configured, err := config.DNSCredentialNames(rt.cfg.ConfigDir)
	if err != nil {
		http.Error(w, "Could not read DNS credential status", http.StatusInternalServerError)
		return
	}
	fields := append([]string(nil), commonDNSCredentialVariables[provider]...)
	known := make(map[string]bool, len(fields))
	for _, name := range fields {
		known[name] = true
	}
	for _, name := range configured {
		if !known[name] {
			fields = append(fields, name)
			known[name] = true
		}
	}
	sort.Strings(fields)
	providers := dnsProviderOptions()
	base := newBaseData(rt, r)
	base.MetaTitle = base.T("admin.ssl.title")
	base.ActiveNav = "ssl"
	status, err := rt.currentSSLSettings()
	if err != nil {
		http.Error(w, "Could not read SSL status", http.StatusInternalServerError)
		return
	}
	data := adminSSLPageData{
		BaseTemplateData: base,
		SSL:              rt.cfg.Server.SSL,
		Status:           status,
		Providers:        providers,
		SelectedProvider: provider,
		ProviderDocsURL:  "https://go-acme.github.io/lego/dns/" + documentationProvider + "/",
		Variables:        fields,
		Configured:       configured,
		Challenge:        rt.cfg.Server.SSL.LetsEncrypt.Challenge,
		DNSChallenge:     rt.cfg.Server.SSL.LetsEncrypt.Challenge == "dns-01",
		Saved:            r.URL.Query().Get("saved") == "1",
		Renewed:          r.URL.Query().Get("renewed") == "1",
		RestartRequired:  r.URL.Query().Get("restart_required") == "1",
		ExtraRows:        []int{1, 2, 3, 4, 5, 6, 7, 8},
		Warnings:         uniqueStrings(strings.FieldsFunc(r.URL.Query().Get("warnings"), func(character rune) bool { return character == ',' })),
	}
	data.ExpiresAtDisplay = formatAdminOptionalTimestamp(status.ExpiresAt, base)
	data.LastAttemptDisplay = formatAdminOptionalTimestamp(status.LastAttemptAt, base)
	renderTemplate(w, "admin_ssl", data)
}

func formatAdminOptionalTimestamp(value *string, base BaseTemplateData) string {
	if value == nil {
		return ""
	}
	return formatAdminTimestamp(*value, base)
}

func formatAdminTimestamp(value string, base BaseTemplateData) string {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return ""
	}
	return formatTemplateTime(parsed, base.AdminDateFormat, base.AdminTimeFormat, base.Lang, templateZone(base), base.T)
}

func (rt *Router) saveAdminDNSCredentials(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	adminID, err := rt.verifyCurrentAdminPassword(r, r.FormValue("current_password"))
	if err != nil {
		http.Error(w, "Current password is invalid", http.StatusUnauthorized)
		return
	}
	provider := strings.TrimSpace(r.FormValue("dns_provider"))
	if !isDNSProvider(provider) {
		http.Error(w, "Unknown DNS provider", http.StatusUnprocessableEntity)
		return
	}
	credentials := make(map[string]*string)
	names := r.Form["variable_name"]
	values := r.Form["variable_value"]
	if len(names) != len(values) {
		http.Error(w, "Credential variable rows do not match", http.StatusBadRequest)
		return
	}
	for index, name := range names {
		name = strings.TrimSpace(name)
		value := values[index]
		if name == "" && value == "" {
			continue
		}
		if !dnsCredentialVariablePattern.MatchString(name) || len(value) > 4096 {
			http.Error(w, "Invalid credential variable or value", http.StatusUnprocessableEntity)
			return
		}
		if value != "" {
			copyValue := value
			credentials[name] = &copyValue
		}
	}
	clear := r.FormValue("clear") == "true"
	warnings, err := rt.saveDNSCredentials(r, adminID, provider, credentials, clear)
	if err != nil {
		http.Error(w, "Could not save DNS credentials", http.StatusInternalServerError)
		return
	}
	rt.cfg.Server.SSL.LetsEncrypt.DNSProvider = provider
	rt.cfg.Server.SSL.LetsEncrypt.Challenge = "dns-01"
	if err := rt.cfg.Save(); err != nil {
		http.Error(w, "Could not save SSL settings", http.StatusInternalServerError)
		return
	}
	query := "?saved=1"
	if len(warnings) > 0 {
		query += "&warnings=" + strings.Join(warnings, ",")
	}
	http.Redirect(w, r, rt.adminBase()+"/ssl"+query, http.StatusSeeOther)
}

func (rt *Router) serveACMEChallenge(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	if token == "" || !regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`).MatchString(token) {
		http.NotFound(w, r)
		return
	}
	var data []byte
	var err error
	for _, challengeDir := range []string{
		filepath.Join(rt.cfg.ConfigDir, "ssl", "challenges"),
		filepath.Join(rt.cfg.ConfigDir, "ssl", "custom-domain-challenges", ".well-known", "acme-challenge"),
	} {
		data, err = os.ReadFile(filepath.Join(challengeDir, token))
		if err == nil {
			break
		}
	}
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (rt *Router) getAdminDNSCredentialsAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	status, err := rt.dnsCredentialsStatus()
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not read DNS credential status")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": status})
}

func (rt *Router) patchAdminDNSCredentialsAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	decoder := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	var patch dnsCredentialsPatch
	if err := decoder.Decode(&patch); err != nil {
		respondError(w, http.StatusBadRequest, "invalid DNS credential request")
		return
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		respondError(w, http.StatusBadRequest, "request must contain one JSON object")
		return
	}
	if patch.Credentials == nil {
		patch.Credentials = map[string]*string{}
	}
	adminID, err := rt.verifyCurrentAdminPassword(r, patch.CurrentPassword)
	if err != nil {
		respondError(w, http.StatusUnauthorized, "current password is invalid")
		return
	}
	provider := rt.cfg.Server.SSL.LetsEncrypt.DNSProvider
	if provider == "" {
		respondError(w, http.StatusUnprocessableEntity, "DNS provider is not configured")
		return
	}
	for name, value := range patch.Credentials {
		if !dnsCredentialVariablePattern.MatchString(name) || value != nil && len(*value) > 4096 {
			respondError(w, http.StatusUnprocessableEntity, "invalid DNS credential variable or value")
			return
		}
	}
	warnings, saveErr := rt.applyDNSCredentials(r, adminID, provider, patch.Credentials, patch.Clear)
	if saveErr != nil {
		respondError(w, http.StatusInternalServerError, "could not save DNS credentials")
		return
	}
	variables, err := rt.dnsCredentialVariables()
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not read DNS credential status")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"saved": true, "variables": variables, "warnings": warnings}})
}

func (rt *Router) saveDNSCredentials(r *http.Request, adminID, provider string, updates map[string]*string, clear bool) ([]string, error) {
	warnings, err := rt.applyDNSCredentials(r, adminID, provider, updates, clear)
	if err != nil {
		return nil, err
	}
	rt.cfg.Server.SSL.LetsEncrypt.DNSProvider = provider
	rt.cfg.Server.SSL.LetsEncrypt.Challenge = "dns-01"
	return warnings, nil
}

func (rt *Router) applyDNSCredentials(r *http.Request, adminID, provider string, updates map[string]*string, clear bool) ([]string, error) {
	if rt.cfg.Server.SSL.LetsEncrypt.DNSProvider == "" && provider == "" {
		return nil, fmt.Errorf("DNS provider is required")
	}
	current, err := config.LoadDNSCredentials(rt.cfg.ConfigDir, rt.cfg.Server.Security.EncryptionKey)
	if err != nil {
		return nil, err
	}
	merged := make(map[string]string, len(current)+len(updates))
	for name, value := range current {
		merged[name] = value
	}
	if clear {
		merged = make(map[string]string)
	}
	for name, value := range updates {
		if value == nil {
			delete(merged, name)
		} else {
			merged[name] = *value
		}
	}
	changedNames := changedDNSCredentialNames(updates, clear, current)
	providerChanged := rt.cfg.Server.SSL.LetsEncrypt.DNSProvider != provider
	warnings := validateDNSProvider(provider, merged)
	_, err = config.SaveDNSCredentials(rt.cfg.ConfigDir, rt.cfg.Server.Security.EncryptionKey, updates, clear)
	if err != nil {
		return nil, err
	}
	rt.cfg.Server.SSL.LetsEncrypt.DNSCredentials = merged
	if len(changedNames) > 0 || providerChanged {
		if err := rt.db.DeleteAppSecret("dns_validated_at"); err != nil {
			return nil, err
		}
		rt.logger.LogAuditSource(adminID, "config.updated", "server.ssl.letsencrypt.dns_credentials", "web", map[string]any{"variables": changedNames})
	}
	return warnings, nil
}

func (rt *Router) dnsCredentialsStatus() (dnsCredentialsStatus, error) {
	variables, err := rt.dnsCredentialVariables()
	if err != nil {
		return dnsCredentialsStatus{}, err
	}
	status := dnsCredentialsStatus{Provider: rt.cfg.Server.SSL.LetsEncrypt.DNSProvider, Variables: variables}
	if value, err := rt.db.GetAppSecret("dns_validated_at"); err == nil {
		if _, parseErr := time.Parse(time.RFC3339, value); parseErr == nil {
			status.ValidatedAt = &value
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return dnsCredentialsStatus{}, err
	}
	return status, nil
}

func (rt *Router) dnsCredentialVariables() ([]dnsCredentialVariable, error) {
	configured, err := config.DNSCredentialNames(rt.cfg.ConfigDir)
	if err != nil {
		return nil, err
	}
	provider := rt.cfg.Server.SSL.LetsEncrypt.DNSProvider
	if provider == "dnsupdate" {
		provider = "rfc2136"
	}
	known := append([]string(nil), commonDNSCredentialVariables[provider]...)
	set := make(map[string]bool, len(configured))
	for _, name := range configured {
		set[name] = true
	}
	known = append(known, configured...)
	sort.Strings(known)
	unique := known[:0]
	for _, name := range known {
		if len(unique) == 0 || unique[len(unique)-1] != name {
			unique = append(unique, name)
		}
	}
	variables := make([]dnsCredentialVariable, 0, len(unique))
	for _, name := range unique {
		variables = append(variables, dnsCredentialVariable{Name: name, Set: set[name]})
	}
	return variables, nil
}

func (rt *Router) verifyCurrentAdminPassword(r *http.Request, password string) (string, error) {
	adminID, ok := server.GetUserIDFromContext(r.Context())
	if !ok || strings.TrimSpace(password) == "" || strings.TrimSpace(password) != password {
		return "", errors.New("invalid current password")
	}
	admin, err := rt.db.GetServerAdminByID(adminID)
	if err != nil || !server.VerifyPassword(password, admin.PasswordHash) {
		return "", errors.New("invalid current password")
	}
	return adminID, nil
}

func isDNSProvider(name string) bool {
	if name == "rfc2136" {
		name = "dnsupdate"
	}
	for _, candidate := range dns.GetProviderCodes() {
		if candidate == name {
			return true
		}
	}
	return false
}

func dnsProviderOptions() []string {
	providers := dns.GetProviderCodes()
	seen := make(map[string]bool, len(providers))
	options := make([]string, 0, len(providers))
	for _, provider := range providers {
		if provider == "dnsupdate" {
			provider = "rfc2136"
		}
		if !seen[provider] {
			seen[provider] = true
			options = append(options, provider)
		}
	}
	sort.Strings(options)
	return options
}

func validateDNSProvider(name string, credentials map[string]string) []string {
	return sslservice.ValidateDNSProvider(name, credentials)
}

func changedDNSCredentialNames(updates map[string]*string, clear bool, before map[string]string) []string {
	changed := make(map[string]bool)
	for name, value := range updates {
		old, exists := before[name]
		if value == nil && exists || value != nil && (!exists || old != *value) {
			changed[name] = true
		}
	}
	if clear {
		for name := range before {
			changed[name] = true
		}
	}
	result := make([]string, 0, len(changed))
	for name := range changed {
		result = append(result, name)
	}
	sort.Strings(result)
	return result
}

func uniqueStrings(values []string) []string {
	result := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		if !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	return result
}

func (rt *Router) getAdminSSLSettingsAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	settings, err := rt.currentSSLSettings()
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not read SSL status")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": settings})
}

func (rt *Router) patchAdminSSLSettingsAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	decoder.DisallowUnknownFields()
	var patch sslSettingsPatch
	if err := decoder.Decode(&patch); err != nil {
		respondError(w, http.StatusBadRequest, "invalid SSL settings request")
		return
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		respondError(w, http.StatusBadRequest, "request must contain one JSON object")
		return
	}
	updated := rt.cfg.Server.SSL
	if patch.Enabled != nil {
		updated.Enabled = *patch.Enabled
	}
	if patch.Domains != nil {
		updated.Domains = append([]string(nil), (*patch.Domains)...)
	}
	if patch.LetsEncrypt != nil {
		if patch.LetsEncrypt.Enabled != nil {
			updated.LetsEncrypt.Enabled = *patch.LetsEncrypt.Enabled
		}
		if patch.LetsEncrypt.Email != nil {
			updated.LetsEncrypt.Email = strings.TrimSpace(*patch.LetsEncrypt.Email)
		}
		if patch.LetsEncrypt.Challenge != nil {
			updated.LetsEncrypt.Challenge = strings.TrimSpace(*patch.LetsEncrypt.Challenge)
		}
		if patch.LetsEncrypt.DNSProvider != nil {
			updated.LetsEncrypt.DNSProvider = strings.TrimSpace(*patch.LetsEncrypt.DNSProvider)
		}
	}
	if err := validateSSLSettings(updated); err != nil {
		respondError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	original := rt.cfg.Server.SSL
	restartRequired := sslRestartRequired(original, updated)
	rt.cfg.Server.SSL = updated
	if err := rt.cfg.SaveSSLConfig(); err != nil {
		rt.cfg.Server.SSL = original
		respondError(w, http.StatusInternalServerError, "could not save SSL settings")
		return
	}
	changed := sslChangedFields(original, updated)
	if len(changed) > 0 {
		adminID, _ := server.GetUserIDFromContext(r.Context())
		rt.logger.LogAuditSource(adminID, "config.updated", "server.ssl", "api", map[string]any{"fields": changed})
	}
	status := http.StatusOK
	if restartRequired {
		status = http.StatusAccepted
	}
	respondJSON(w, status, map[string]any{"ok": true, "data": map[string]any{"saved": true, "restart_required": restartRequired}})
}

func (rt *Router) saveAdminSSLSettings(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	updated := rt.cfg.Server.SSL
	updated.Enabled = r.FormValue("enabled") == "true"
	updated.CertFile = strings.TrimSpace(r.FormValue("cert_file"))
	updated.KeyFile = strings.TrimSpace(r.FormValue("key_file"))
	updated.MinVersion = strings.TrimSpace(r.FormValue("min_version"))
	if r.Form.Has("domains") {
		updated.Domains = nil
		for _, domain := range r.Form["domains"] {
			if domain = strings.TrimSpace(domain); domain != "" {
				updated.Domains = append(updated.Domains, domain)
			}
		}
	}
	updated.LetsEncrypt.Enabled = r.FormValue("letsencrypt_enabled") == "true"
	updated.LetsEncrypt.Email = strings.TrimSpace(r.FormValue("letsencrypt_email"))
	updated.LetsEncrypt.Challenge = strings.TrimSpace(r.FormValue("challenge"))
	updated.LetsEncrypt.Staging = r.FormValue("staging") == "true"
	updated.LetsEncrypt.DNSProvider = strings.TrimSpace(r.FormValue("dns_provider"))
	if err := validateSSLSettings(updated); err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	original := rt.cfg.Server.SSL
	restartRequired := sslRestartRequired(original, updated)
	rt.cfg.Server.SSL = updated
	if err := rt.cfg.SaveSSLConfig(); err != nil {
		rt.cfg.Server.SSL = original
		http.Error(w, "Could not save SSL settings", http.StatusInternalServerError)
		return
	}
	if fields := sslChangedFields(original, updated); len(fields) > 0 {
		adminID, _ := server.GetUserIDFromContext(r.Context())
		rt.logger.LogAuditSource(adminID, "config.updated", "server.ssl", "web", map[string]any{"fields": fields})
	}
	query := "?saved=1"
	if restartRequired {
		query += "&restart_required=1"
	}
	http.Redirect(w, r, rt.adminBase()+"/ssl"+query, http.StatusSeeOther)
}

func (rt *Router) currentSSLSettings() (sslSettings, error) {
	sslConfig := rt.cfg.Server.SSL
	settings := sslSettings{
		Enabled:     sslConfig.Enabled,
		Domains:     append([]string(nil), sslConfig.Domains...),
		LetsEncrypt: sslACME{Enabled: sslConfig.LetsEncrypt.Enabled, Email: sslConfig.LetsEncrypt.Email, Challenge: sslConfig.LetsEncrypt.Challenge, DNSProvider: sslConfig.LetsEncrypt.DNSProvider},
	}
	certPath, _ := rt.activeCertificatePaths()
	if certPath != "" {
		if _, err := os.Stat(certPath); err != nil {
			certPath = ""
		}
	}
	settings.CertificateSource = rt.certificateSource(certPath)
	if certPath != "" {
		if data, err := os.ReadFile(certPath); err == nil {
			if block, _ := pem.Decode(data); block != nil && block.Type == "CERTIFICATE" {
				if certificate, err := x509.ParseCertificate(block.Bytes); err == nil {
					expiresAt := certificate.NotAfter.UTC().Format(time.RFC3339)
					settings.ExpiresAt = &expiresAt
				}
			}
		}
	}
	if value, err := rt.db.GetAppSecret("ssl_last_attempt_at"); err == nil {
		if _, parseErr := time.Parse(time.RFC3339, value); parseErr == nil {
			settings.LastAttemptAt = &value
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return sslSettings{}, err
	}
	if value, err := rt.db.GetAppSecret("ssl_last_error_code"); err == nil && value != "" {
		settings.LastErrorCode = &value
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return sslSettings{}, err
	}
	return settings, nil
}

func (rt *Router) renewAdminSSLCertificateAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	expiresAt, err := rt.renewAppManagedCertificate(ctx)
	if errors.Is(err, errCertificateNotAppManaged) {
		certPath, _ := rt.activeCertificatePaths()
		source := rt.certificateSource(certPath)
		respondAPIError(w, http.StatusConflict, "CERTIFICATE_NOT_APP_MANAGED", "certificate source is "+source)
		return
	}
	if err != nil {
		rt.notifySSLRenewalFailure()
		respondAPIError(w, http.StatusBadGateway, "RENEWAL_FAILED", "ACME_ERROR")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"renewed": true, "expires_at": expiresAt}})
}

func (rt *Router) renewAdminSSLCertificateWeb(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	if _, err := rt.renewAppManagedCertificate(ctx); err != nil {
		if errors.Is(err, errCertificateNotAppManaged) {
			http.Error(w, "Only app-managed certificates can be renewed here", http.StatusConflict)
			return
		}
		rt.notifySSLRenewalFailure()
		http.Error(w, "Certificate renewal failed", http.StatusBadGateway)
		return
	}
	http.Redirect(w, r, rt.adminBase()+"/ssl?renewed=1", http.StatusSeeOther)
}

func (rt *Router) renewAppManagedCertificate(ctx context.Context) (string, error) {
	certPath, _ := rt.activeCertificatePaths()
	if rt.certificateSource(certPath) != "app" {
		return "", errCertificateNotAppManaged
	}
	sslConfig := rt.cfg.Server.SSL
	if err := validateSSLSettings(sslConfig); err != nil || !sslConfig.LetsEncrypt.Enabled {
		return "", fmt.Errorf("invalid app-managed ACME configuration")
	}
	attemptedAt := time.Now().UTC().Format(time.RFC3339)
	_ = rt.db.SetAppSecret("ssl_last_attempt_at", attemptedAt)
	var err error
	if rt.sslRenewer != nil {
		err = rt.sslRenewer(ctx)
	} else {
		_, err = sslservice.RenewAppCertificate(ctx, sslservice.ACMEConfig{
			ConfigDir:        rt.cfg.ConfigDir,
			Email:            sslConfig.LetsEncrypt.Email,
			Domains:          append([]string(nil), sslConfig.Domains...),
			Challenge:        sslConfig.LetsEncrypt.Challenge,
			DNSProvider:      sslConfig.LetsEncrypt.DNSProvider,
			Credentials:      copyStringMap(sslConfig.LetsEncrypt.DNSCredentials),
			Staging:          sslConfig.LetsEncrypt.Staging,
			HTTPChallengeDir: filepath.Join(rt.cfg.ConfigDir, "ssl", "challenges"),
		})
	}
	if err != nil {
		_ = rt.db.SetAppSecret("ssl_last_error_code", "ACME_ERROR")
		rt.logger.LogError("ssl", "certificate renewal failed", errors.New("ACME_ERROR"))
		return "", fmt.Errorf("certificate renewal failed")
	}
	_ = rt.db.DeleteAppSecret("ssl_last_error_code")
	if sslConfig.LetsEncrypt.Challenge == "dns-01" {
		_ = rt.db.SetAppSecret("dns_validated_at", attemptedAt)
	}
	settings, statusErr := rt.currentSSLSettings()
	if statusErr != nil || settings.ExpiresAt == nil {
		return "", fmt.Errorf("renewed certificate expiry metadata unavailable")
	}
	return *settings.ExpiresAt, nil
}

func (rt *Router) notifySSLRenewalFailure() {
	admins, err := rt.db.ListServerAdmins()
	if err != nil {
		rt.logger.LogError("ssl", "could not list admins for renewal notification", errors.New("admin lookup failed"))
		return
	}
	for _, admin := range admins {
		if err := rt.db.AddAdminNotification(admin.ID, &store.WebNotification{Type: "warning", Title: "Certificate renewal failed", Message: "The certificate renewal failed. Review SSL settings and logs.", Link: rt.adminBase() + "/ssl"}); err != nil {
			rt.logger.LogError("ssl", "could not save renewal notification", errors.New("notification storage failed"))
		}
	}
}

func copyStringMap(values map[string]string) map[string]string {
	copyOfValues := make(map[string]string, len(values))
	for name, value := range values {
		copyOfValues[name] = value
	}
	return copyOfValues
}

func (rt *Router) activeCertificatePaths() (string, string) {
	sslConfig := rt.cfg.Server.SSL
	cert, key, _ := sslservice.ResolveCertificatePaths(rt.cfg.ConfigDir, rt.cfg.Server.FQDN, sslConfig.Domains, sslConfig.CertFile, sslConfig.KeyFile, sslConfig.LetsEncrypt.Enabled)
	return cert, key
}

func (rt *Router) certificateSource(certPath string) string {
	if certPath == "" {
		return "none"
	}
	clean := filepath.Clean(certPath)
	if strings.HasPrefix(clean, filepath.Join(rt.cfg.ConfigDir, "ssl", "letsencrypt")+string(os.PathSeparator)) {
		return "app"
	}
	if strings.HasPrefix(clean, filepath.Join("/etc/letsencrypt")+string(os.PathSeparator)) {
		return "system"
	}
	return "user"
}

func validateSSLSettings(settings config.ServerSSLConfig) error {
	if settings.MinVersion != "TLS1.2" && settings.MinVersion != "TLS1.3" {
		return fmt.Errorf("min_version must be TLS1.2 or TLS1.3")
	}
	if settings.LetsEncrypt.Challenge != "http-01" && settings.LetsEncrypt.Challenge != "tls-alpn-01" && settings.LetsEncrypt.Challenge != "dns-01" {
		return fmt.Errorf("challenge must be http-01, tls-alpn-01, or dns-01")
	}
	if settings.LetsEncrypt.DNSProvider != "" && !isDNSProvider(settings.LetsEncrypt.DNSProvider) {
		return fmt.Errorf("dns provider is not supported by lego")
	}
	if settings.LetsEncrypt.Challenge == "dns-01" && settings.LetsEncrypt.DNSProvider == "" {
		return fmt.Errorf("dns provider is required for dns-01")
	}
	if settings.LetsEncrypt.Enabled && settings.LetsEncrypt.Email == "" {
		return fmt.Errorf("let's encrypt email is required")
	}
	if settings.LetsEncrypt.Enabled {
		address, err := mail.ParseAddress(settings.LetsEncrypt.Email)
		if err != nil || address.Address != settings.LetsEncrypt.Email {
			return fmt.Errorf("invalid ACME account email")
		}
	}
	if (settings.CertFile == "") != (settings.KeyFile == "") {
		return fmt.Errorf("certificate and private key paths must be configured together")
	}
	if settings.CertFile != "" {
		if _, err := tls.LoadX509KeyPair(settings.CertFile, settings.KeyFile); err != nil {
			return fmt.Errorf("configured certificate and key are invalid")
		}
	}
	domains := make(map[string]bool, len(settings.Domains))
	for _, value := range settings.Domains {
		domain := strings.TrimSpace(strings.TrimSuffix(value, "."))
		wildcard := strings.HasPrefix(domain, "*.")
		if wildcard {
			domain = strings.TrimPrefix(domain, "*.")
		}
		ascii, err := idna.Lookup.ToASCII(domain)
		if err != nil || len(ascii) == 0 || len(ascii) > 253 || net.ParseIP(ascii) != nil || strings.Contains(ascii, "_") {
			return fmt.Errorf("invalid certificate domain")
		}
		for _, label := range strings.Split(ascii, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return fmt.Errorf("invalid certificate domain")
			}
		}
		canonical := strings.ToLower(ascii)
		if wildcard {
			canonical = "*." + canonical
		}
		if domains[canonical] {
			return fmt.Errorf("certificate domains must be unique")
		}
		domains[canonical] = true
	}
	if settings.LetsEncrypt.Enabled && len(domains) == 0 {
		return fmt.Errorf("at least one certificate domain is required")
	}
	return nil
}

func sslRestartRequired(before, after config.ServerSSLConfig) bool {
	return before.Enabled != after.Enabled || before.CertFile != after.CertFile || before.KeyFile != after.KeyFile || before.MinVersion != after.MinVersion
}

func sslChangedFields(before, after config.ServerSSLConfig) []string {
	fields := make([]string, 0, 8)
	if before.Enabled != after.Enabled {
		fields = append(fields, "enabled")
	}
	if before.CertFile != after.CertFile {
		fields = append(fields, "cert")
	}
	if before.KeyFile != after.KeyFile {
		fields = append(fields, "key")
	}
	if before.MinVersion != after.MinVersion {
		fields = append(fields, "min_version")
	}
	if strings.Join(before.Domains, "\x00") != strings.Join(after.Domains, "\x00") {
		fields = append(fields, "domains")
	}
	if before.LetsEncrypt.Enabled != after.LetsEncrypt.Enabled {
		fields = append(fields, "letsencrypt.enabled")
	}
	if before.LetsEncrypt.Email != after.LetsEncrypt.Email {
		fields = append(fields, "letsencrypt.email")
	}
	if before.LetsEncrypt.Challenge != after.LetsEncrypt.Challenge {
		fields = append(fields, "letsencrypt.challenge")
	}
	if before.LetsEncrypt.DNSProvider != after.LetsEncrypt.DNSProvider {
		fields = append(fields, "letsencrypt.dns_provider")
	}
	return fields
}
