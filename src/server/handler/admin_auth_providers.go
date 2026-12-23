package handler

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/supatype/saml"
	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"gopkg.in/yaml.v3"
)

var authProviderNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

type authProviderRow struct {
	Name        string
	DisplayName string
	Enabled     bool
}

func (rt *Router) serveAdminAuthProviders(w http.ResponseWriter, r *http.Request) {
	family := r.PathValue("family")
	providerName := r.PathValue("provider")
	if providerName == "new" {
		providerName = ""
	}
	if family != "" && !validAuthProviderFamily(family) {
		rt.renderHTTPError(w, r, http.StatusNotFound)
		return
	}
	base := newBaseData(rt, r)
	base.MetaTitle = rt.i18n.Translate("admin.auth_providers.title", base.Lang)
	base.AuthProviderFamily = family
	base.AuthProviderName = providerName
	base.AuthProviderNew = strings.HasSuffix(r.URL.Path, "/new")
	base.AuthProviderExists = false
	base.AuthProviderRows = []authProviderRow{}
	if family == "" {
		base.AuthOIDCEnabled = rt.cfg.Server.Auth.OIDC.Enabled
		base.AuthLDAPEnabled = rt.cfg.Server.Auth.LDAP.Enabled
		base.AuthSAMLEnabled = rt.cfg.Server.Auth.SAML.Enabled
		base.AdminMFAEnabled = rt.cfg.Server.Security.MFA.Enabled
		base.UserMFARequired = rt.cfg.Server.Auth.Require2FA
		base.UserMFAAllowed = rt.cfg.Server.Auth.Allow2FA
		for _, method := range rt.cfg.Server.Security.MFA.Methods {
			base.AdminMFATOTPEnabled = base.AdminMFATOTPEnabled || method == "totp"
			base.AdminMFAPasskeyEnabled = base.AdminMFAPasskeyEnabled || method == "passkey"
		}
		renderTemplate(w, "admin_auth_providers", base)
		return
	}
	switch family {
	case "oidc":
		base.AuthFamilyEnabled = rt.cfg.Server.Auth.OIDC.Enabled
	case "ldap":
		base.AuthFamilyEnabled = rt.cfg.Server.Auth.LDAP.Enabled
	case "saml":
		base.AuthFamilyEnabled = rt.cfg.Server.Auth.SAML.Enabled
	}
	switch family {
	case "oidc":
		for _, provider := range rt.cfg.Server.Auth.OIDC.Providers {
			base.AuthProviderRows = append(base.AuthProviderRows, authProviderRow{Name: provider.Name, DisplayName: provider.DisplayName, Enabled: provider.Enabled})
			if provider.Name == providerName {
				base.AuthProviderExists = true
				populateAuthProviderMappings(&base, provider.AdminGroups, provider.RoleMapping)
				data, _ := yaml.Marshal(publicOIDCProviders(config.OIDCProviders{provider})[0])
				base.AuthProviderYAML = string(data)
			}
		}
	case "ldap":
		for _, provider := range rt.cfg.Server.Auth.LDAP.Providers {
			base.AuthProviderRows = append(base.AuthProviderRows, authProviderRow{Name: provider.Name, DisplayName: provider.DisplayName, Enabled: provider.Enabled})
			if provider.Name == providerName {
				base.AuthProviderExists = true
				populateAuthProviderMappings(&base, provider.AdminGroups, provider.RoleMapping)
				data, _ := yaml.Marshal(publicLDAPProviders(config.LDAPProviders{provider})[0])
				base.AuthProviderYAML = string(data)
			}
		}
	case "saml":
		for _, provider := range rt.cfg.Server.Auth.SAML.Providers {
			base.AuthProviderRows = append(base.AuthProviderRows, authProviderRow{Name: provider.Name, DisplayName: provider.DisplayName, Enabled: provider.Enabled})
			if provider.Name == providerName {
				base.AuthProviderExists = true
				populateAuthProviderMappings(&base, provider.AdminGroups, provider.RoleMapping)
				data, _ := yaml.Marshal(publicSAMLProviders(config.SAMLProviders{provider})[0])
				base.AuthProviderYAML = string(data)
				certificatePEM := []byte(provider.SPCertificatePEM)
				if provider.SPCertPath != "" {
					if data, err := readSAMLFile(rt.cfg.ConfigDir, provider.SPCertPath, false); err == nil {
						certificatePEM = data
					}
				}
				if block, _ := pem.Decode(certificatePEM); block != nil {
					if certificate, err := x509.ParseCertificate(block.Bytes); err == nil {
						base.AuthSAMLSPFingerprint = fmt.Sprintf("%X", sha256.Sum256(certificate.Raw))
						base.AuthSAMLSPExpiry = certificate.NotAfter.UTC().Format(time.RFC3339)
					}
				}
			}
		}
	}
	if providerName != "" && !base.AuthProviderExists {
		rt.renderHTTPError(w, r, http.StatusNotFound)
		return
	}
	if r.URL.Query().Get("mapping_preset") == "enterprise" {
		applyAuthProviderMappingPreset(&base, family)
	}
	renderTemplate(w, "admin_auth_providers", base)
}

func (rt *Router) saveUserMFAPolicy(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid Regular User MFA settings", http.StatusBadRequest)
		return
	}
	requiredOwner, requiredErr := rt.cfg.ConfigPathOwner([]string{"user", "auth", "require_2fa"})
	allowedOwner, allowedErr := rt.cfg.ConfigPathOwner([]string{"user", "auth", "allow_2fa"})
	if requiredErr != nil || allowedErr != nil {
		http.Error(w, "Could not read Regular User MFA settings ownership", http.StatusInternalServerError)
		return
	}
	if requiredOwner != "server.yml" || allowedOwner != "server.yml" {
		owner := requiredOwner
		if owner == "server.yml" {
			owner = allowedOwner
		}
		http.Error(w, "Regular User MFA settings are controlled by "+owner, http.StatusForbidden)
		return
	}
	required, err := config.ParseBool(r.FormValue("user_required"), false)
	if err != nil {
		http.Error(w, "Regular User MFA requirement must be a boolean", http.StatusBadRequest)
		return
	}
	allowed, err := config.ParseBool(r.FormValue("user_allowed"), false)
	if err != nil {
		http.Error(w, "Regular User MFA allowance must be a boolean", http.StatusBadRequest)
		return
	}
	if required && !allowed {
		http.Error(w, "Regular User MFA must be allowed while it is required", http.StatusUnprocessableEntity)
		return
	}
	previousRequired, previousAllowed := rt.cfg.Server.Auth.Require2FA, rt.cfg.Server.Auth.Allow2FA
	rt.cfg.Server.Auth.Require2FA, rt.cfg.Server.Auth.Allow2FA = required, allowed
	if err := rt.cfg.Save(); err != nil {
		rt.cfg.Server.Auth.Require2FA, rt.cfg.Server.Auth.Allow2FA = previousRequired, previousAllowed
		http.Error(w, "Could not save Regular User MFA settings", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, rt.adminBase()+"/security/auth?saved=1", http.StatusSeeOther)
}

func (rt *Router) getUserMFAPolicyAPI(w http.ResponseWriter, _ *http.Request) {
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"require_2fa": rt.cfg.Server.Auth.Require2FA, "allow_2fa": rt.cfg.Server.Auth.Allow2FA}})
}

func (rt *Router) patchUserMFAPolicyAPI(w http.ResponseWriter, r *http.Request) {
	var policy struct {
		Require2FA json.RawMessage `json:"require_2fa"`
		Allow2FA   json.RawMessage `json:"allow_2fa"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&policy); err != nil || len(policy.Require2FA) == 0 && len(policy.Allow2FA) == 0 {
		respondError(w, http.StatusBadRequest, "invalid Regular User MFA policy request")
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		respondError(w, http.StatusBadRequest, "invalid Regular User MFA policy request")
		return
	}
	required, allowed := rt.cfg.Server.Auth.Require2FA, rt.cfg.Server.Auth.Allow2FA
	if len(policy.Require2FA) != 0 {
		parsed, err := parseJSONBoolean(policy.Require2FA, required)
		if err != nil {
			respondError(w, http.StatusBadRequest, "require_2fa must be a boolean")
			return
		}
		required = parsed
	}
	if len(policy.Allow2FA) != 0 {
		parsed, err := parseJSONBoolean(policy.Allow2FA, allowed)
		if err != nil {
			respondError(w, http.StatusBadRequest, "allow_2fa must be a boolean")
			return
		}
		allowed = parsed
	}
	if required && !allowed {
		respondError(w, http.StatusUnprocessableEntity, "Regular User MFA must be allowed while it is required")
		return
	}
	requiredOwner, requiredErr := rt.cfg.ConfigPathOwner([]string{"user", "auth", "require_2fa"})
	allowedOwner, allowedErr := rt.cfg.ConfigPathOwner([]string{"user", "auth", "allow_2fa"})
	if requiredErr != nil || allowedErr != nil {
		respondError(w, http.StatusInternalServerError, "unable to read Regular User MFA settings ownership")
		return
	}
	if requiredOwner != "server.yml" || allowedOwner != "server.yml" {
		respondError(w, http.StatusForbidden, "Regular User MFA settings are controlled by another configuration file")
		return
	}
	previousRequired, previousAllowed := rt.cfg.Server.Auth.Require2FA, rt.cfg.Server.Auth.Allow2FA
	rt.cfg.Server.Auth.Require2FA, rt.cfg.Server.Auth.Allow2FA = required, allowed
	if err := rt.cfg.Save(); err != nil {
		rt.cfg.Server.Auth.Require2FA, rt.cfg.Server.Auth.Allow2FA = previousRequired, previousAllowed
		respondError(w, http.StatusInternalServerError, "unable to save Regular User MFA policy")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"require_2fa": required, "allow_2fa": allowed}})
}

func (rt *Router) saveAdminMFAPolicy(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid MFA settings", http.StatusBadRequest)
		return
	}
	methods := r.Form["methods"]
	if len(methods) == 0 {
		http.Error(w, "Select at least one MFA method", http.StatusUnprocessableEntity)
		return
	}
	policy := config.MFAConfig{Enabled: r.FormValue("enabled") == "true", Methods: append([]string(nil), methods...)}
	if err := policy.Normalize(); err != nil {
		http.Error(w, "Invalid MFA methods", http.StatusUnprocessableEntity)
		return
	}
	if policy.Enabled && !rt.adminHasRequiredMFA(w, r, policy.Methods) {
		return
	}
	previous := rt.cfg.Server.Security.MFA
	rt.cfg.Server.Security.MFA = policy
	if err := rt.cfg.Save(); err != nil {
		rt.cfg.Server.Security.MFA = previous
		http.Error(w, "Could not save MFA settings", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, rt.adminBase()+"/security/auth?saved=1", http.StatusSeeOther)
}

func (rt *Router) getAdminMFAPolicyAPI(w http.ResponseWriter, _ *http.Request) {
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
		"enabled": rt.cfg.Server.Security.MFA.Enabled,
		"methods": rt.cfg.Server.Security.MFA.Methods,
	}})
}

func (rt *Router) patchAdminMFAPolicyAPI(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var patch struct {
		Enabled json.RawMessage `json:"enabled"`
		Methods json.RawMessage `json:"methods"`
	}
	if err := decoder.Decode(&patch); err != nil {
		respondError(w, http.StatusBadRequest, "invalid MFA settings request")
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		respondError(w, http.StatusBadRequest, "invalid MFA settings request")
		return
	}
	policy := rt.cfg.Server.Security.MFA
	if len(patch.Enabled) > 0 {
		if err := json.Unmarshal(patch.Enabled, &policy.Enabled); err != nil {
			respondError(w, http.StatusUnprocessableEntity, "MFA enabled must be a boolean")
			return
		}
	}
	if len(patch.Methods) > 0 {
		var methods []string
		methodPayload := strings.TrimSpace(string(patch.Methods))
		if len(methodPayload) == 0 || methodPayload[0] != '[' || json.Unmarshal([]byte(methodPayload), &methods) != nil {
			respondError(w, http.StatusUnprocessableEntity, "MFA methods must be an array")
			return
		}
		policy.Methods = make([]string, len(methods))
		copy(policy.Methods, methods)
	}
	if err := policy.Normalize(); err != nil {
		respondError(w, http.StatusUnprocessableEntity, "MFA methods must contain totp or passkey")
		return
	}
	if policy.Enabled && !rt.adminHasRequiredMFA(w, r, policy.Methods) {
		return
	}
	previous := rt.cfg.Server.Security.MFA
	rt.cfg.Server.Security.MFA = policy
	if err := rt.cfg.Save(); err != nil {
		rt.cfg.Server.Security.MFA = previous
		respondError(w, http.StatusInternalServerError, "unable to save MFA settings")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"enabled": policy.Enabled, "methods": policy.Methods}})
}

func (rt *Router) adminHasRequiredMFA(w http.ResponseWriter, r *http.Request, methods []string) bool {
	adminID, ok := server.GetUserIDFromContext(r.Context())
	if !ok || adminID == "" {
		respondError(w, http.StatusConflict, "OWN_2FA_REQUIRED: enable an allowed factor on this account first")
		return false
	}
	active, err := rt.db.HasActiveMFAForMethods("admin", adminID, methods)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to verify administrator MFA status")
		return false
	}
	if !active {
		respondError(w, http.StatusConflict, "OWN_2FA_REQUIRED: enable an allowed factor on this account first")
		return false
	}
	return true
}

func applyAuthProviderMappingPreset(base *BaseTemplateData, family string) {
	if family == "ldap" {
		populateAuthProviderMappings(base,
			[]string{"cn=admins,ou=groups,dc=example,dc=com", "cn=administrators,ou=groups,dc=example,dc=com", "cn=server-admins,ou=groups,dc=example,dc=com", "cn=app-administrators,ou=groups,dc=example,dc=com", "cn=platform-admins,ou=groups,dc=example,dc=com", "cn=infra-admins,ou=groups,dc=example,dc=com"},
			map[string][]string{
				"admin":     {"cn=admins,ou=groups,dc=example,dc=com", "cn=administrators,ou=groups,dc=example,dc=com", "cn=app-admins,ou=groups,dc=example,dc=com", "cn=app-administrators,ou=groups,dc=example,dc=com"},
				"moderator": {"cn=moderators,ou=groups,dc=example,dc=com", "cn=support,ou=groups,dc=example,dc=com", "cn=support-staff,ou=groups,dc=example,dc=com", "cn=helpdesk,ou=groups,dc=example,dc=com"},
				"user":      {"cn=users,ou=groups,dc=example,dc=com", "cn=members,ou=groups,dc=example,dc=com", "cn=employees,ou=groups,dc=example,dc=com", "cn=staff,ou=groups,dc=example,dc=com", "cn=developers,ou=groups,dc=example,dc=com", "cn=engineering,ou=groups,dc=example,dc=com"},
			})
		return
	}
	populateAuthProviderMappings(base,
		[]string{"admins", "administrators", "server-admins", "app-administrators", "platform-admins"},
		map[string][]string{
			"admin":     {"admins", "administrators", "app-admins", "app-administrators", "platform-admins"},
			"moderator": {"moderators", "support", "support-staff", "helpdesk", "reviewers"},
			"user":      {"users", "members", "employees", "staff", "developers", "engineering"},
		})
}

func (rt *Router) saveAdminAuthFamily(w http.ResponseWriter, r *http.Request) {
	family := r.FormValue("family")
	if !validAuthProviderFamily(family) {
		http.Error(w, "Unknown provider family", http.StatusBadRequest)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid provider settings", http.StatusBadRequest)
		return
	}
	enabled := r.FormValue("enabled") == "true"
	switch family {
	case "oidc":
		rt.cfg.Server.Auth.OIDC.Enabled = enabled
	case "ldap":
		rt.cfg.Server.Auth.LDAP.Enabled = enabled
	case "saml":
		rt.cfg.Server.Auth.SAML.Enabled = enabled
	}
	if err := rt.cfg.SaveAccountsArea(); err != nil {
		http.Error(w, "Could not save authentication settings", http.StatusInternalServerError)
		return
	}
	rt.authHandlers.ConfigureOIDC(rt.cfg.Server.Auth.OIDC)
	rt.authHandlers.ConfigureLDAP(rt.cfg.Server.Auth.LDAP)
	if rt.authHandlers.ConfigureSAML(rt.cfg.Server.Auth.SAML) {
		if err := rt.cfg.SaveAccountsArea(); err != nil {
			http.Error(w, "Could not save generated SAML credentials", http.StatusInternalServerError)
			return
		}
		rt.authHandlers.ConfigureSAML(rt.cfg.Server.Auth.SAML)
	}
	if strings.Contains(r.URL.Path, "/api/") {
		respondJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
		return
	}
	http.Redirect(w, r, rt.adminBase()+"/security/auth/"+family, http.StatusSeeOther)
}

func (rt *Router) saveAdminAuthProvider(w http.ResponseWriter, r *http.Request) {
	family := r.PathValue("family")
	if !validAuthProviderFamily(family) {
		http.Error(w, "Unknown provider family", http.StatusNotFound)
		return
	}
	providerName := r.PathValue("provider")
	creating := providerName == "" || providerName == "new"
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid provider configuration", http.StatusBadRequest)
		return
	}
	content := r.FormValue("provider_yaml")
	if content == "" {
		http.Error(w, "Provider configuration is required", http.StatusBadRequest)
		return
	}
	var configValue map[string]any
	if err := yaml.Unmarshal([]byte(content), &configValue); err != nil {
		http.Error(w, "Invalid provider configuration", http.StatusBadRequest)
		return
	}
	configValue["admin_groups"] = splitLDAPGroupList(r.FormValue("admin_groups"))
	var providerMappings struct {
		RoleMapping map[string][]string `yaml:"role_mapping"`
	}
	if err := yaml.Unmarshal([]byte(content), &providerMappings); err != nil {
		http.Error(w, "Invalid role mapping", http.StatusBadRequest)
		return
	}
	if providerMappings.RoleMapping == nil {
		providerMappings.RoleMapping = make(map[string][]string)
	}
	providerMappings.RoleMapping["admin"] = splitLDAPGroupList(r.FormValue("role_admin"))
	providerMappings.RoleMapping["moderator"] = splitLDAPGroupList(r.FormValue("role_moderator"))
	providerMappings.RoleMapping["user"] = splitLDAPGroupList(r.FormValue("role_user"))
	configValue["role_mapping"] = providerMappings.RoleMapping
	encoded, err := yaml.Marshal(configValue)
	if err != nil {
		http.Error(w, "Invalid provider configuration", http.StatusBadRequest)
		return
	}
	content = string(encoded)
	if err := rt.saveAuthProviderConfig(family, providerName, creating, []byte(content)); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var submitted struct {
		Name string `yaml:"name"`
	}
	if err := yaml.Unmarshal([]byte(content), &submitted); err == nil && submitted.Name != "" {
		providerName = submitted.Name
	}
	http.Redirect(w, r, rt.adminBase()+"/security/auth/"+family+"/"+url.PathEscape(providerName), http.StatusSeeOther)
}

func populateAuthProviderMappings(base *BaseTemplateData, adminGroups []string, roleMapping map[string][]string) {
	base.AuthProviderAdminGroups = strings.Join(adminGroups, ", ")
	base.AuthProviderRoleAdmin = strings.Join(roleMapping["admin"], "\n")
	base.AuthProviderRoleModerator = strings.Join(roleMapping["moderator"], "\n")
	base.AuthProviderRoleUser = strings.Join(roleMapping["user"], "\n")
}

func (rt *Router) saveAuthProviderConfig(family, providerName string, creating bool, content []byte) error {
	if len(content) > 1<<20 {
		return errors.New("provider configuration exceeds 1 MiB")
	}
	if creating {
		providerName = ""
	}
	if family == "oidc" {
		var decoded config.OIDCFamilyConfig
		if err := yaml.Unmarshal(providerYAMLList(content), &decoded); err != nil {
			return fmt.Errorf("parse OIDC configuration: %w", err)
		}
		if len(decoded.Providers) != 1 {
			return errors.New("exactly one OIDC provider must be configured")
		}
		provider := decoded.Providers[0]
		if !authProviderNamePattern.MatchString(provider.Name) || (!creating && provider.Name != providerName) {
			return errors.New("provider name must be a lowercase URL-safe name and cannot change while editing")
		}
		if provider.Issuer == "" || provider.ClientID == "" {
			return errors.New("OIDC issuer and client_id are required")
		}
		providers := append(config.OIDCProviders(nil), rt.cfg.Server.Auth.OIDC.Providers...)
		index := authOIDCProviderIndex(providers, provider.Name)
		if creating && index >= 0 {
			return errors.New("provider already exists")
		}
		if !creating && index < 0 {
			return errors.New("provider no longer exists")
		}
		if index >= 0 && provider.ClientSecret == "" {
			provider.ClientSecret = providers[index].ClientSecret
		}
		if index < 0 {
			providers = append(providers, provider)
		} else {
			providers[index] = provider
		}
		old := rt.cfg.Server.Auth.OIDC.Providers
		rt.cfg.Server.Auth.OIDC.Providers = providers
		if err := rt.cfg.SaveAccountsArea(); err != nil {
			rt.cfg.Server.Auth.OIDC.Providers = old
			return err
		}
		rt.authHandlers.ConfigureOIDC(rt.cfg.Server.Auth.OIDC)
		return nil
	}
	if family == "ldap" {
		var decoded config.LDAPFamilyConfig
		if err := yaml.Unmarshal(providerYAMLList(content), &decoded); err != nil {
			return fmt.Errorf("parse LDAP configuration: %w", err)
		}
		if len(decoded.Providers) != 1 {
			return errors.New("exactly one LDAP provider must be configured")
		}
		provider := decoded.Providers[0]
		if !authProviderNamePattern.MatchString(provider.Name) || (!creating && provider.Name != providerName) {
			return errors.New("provider name must be a lowercase URL-safe name and cannot change while editing")
		}
		if provider.Server == "" || provider.BaseDN == "" || provider.UserFilter == "" {
			return errors.New("LDAP server, base_dn, and user_filter are required")
		}
		if provider.Pool.MaxConns < 1 || provider.Pool.MaxConns > 100 || provider.Pool.MaxIdle < 0 || provider.Pool.MaxIdle > provider.Pool.MaxConns {
			return errors.New("LDAP pool max_conns must be 1-100 and max_idle must be between 0 and max_conns")
		}
		if provider.PageSize < 1 || provider.PageSize > 5000 {
			return errors.New("LDAP page_size must be between 1 and 5000")
		}
		providers := append(config.LDAPProviders(nil), rt.cfg.Server.Auth.LDAP.Providers...)
		index := authLDAPProviderIndex(providers, provider.Name)
		if creating && index >= 0 {
			return errors.New("provider already exists")
		}
		if !creating && index < 0 {
			return errors.New("provider no longer exists")
		}
		if index >= 0 && provider.BindPassword == "" {
			provider.BindPassword = providers[index].BindPassword
		}
		if index < 0 {
			providers = append(providers, provider)
		} else {
			providers[index] = provider
		}
		old := rt.cfg.Server.Auth.LDAP.Providers
		rt.cfg.Server.Auth.LDAP.Providers = providers
		if err := rt.cfg.SaveAccountsArea(); err != nil {
			rt.cfg.Server.Auth.LDAP.Providers = old
			return err
		}
		rt.authHandlers.ConfigureLDAP(rt.cfg.Server.Auth.LDAP)
		return nil
	}
	var decoded config.SAMLFamilyConfig
	if err := yaml.Unmarshal(providerYAMLList(content), &decoded); err != nil {
		return fmt.Errorf("parse SAML configuration: %w", err)
	}
	if len(decoded.Providers) != 1 {
		return errors.New("exactly one SAML provider must be configured")
	}
	provider := decoded.Providers[0]
	if !authProviderNamePattern.MatchString(provider.Name) || (!creating && provider.Name != providerName) {
		return errors.New("provider name must be a lowercase URL-safe name and cannot change while editing")
	}
	if provider.IDPMetadataURL == "" && provider.IDPMetadataXML == "" {
		return errors.New("SAML IdP metadata URL or XML is required")
	}
	providers := append(config.SAMLProviders(nil), rt.cfg.Server.Auth.SAML.Providers...)
	index := authSAMLProviderIndex(providers, provider.Name)
	if creating && index >= 0 {
		return errors.New("provider already exists")
	}
	if !creating && index < 0 {
		return errors.New("provider no longer exists")
	}
	if index >= 0 && provider.SPPrivateKeyPEM == "" {
		provider.SPPrivateKeyPEM = providers[index].SPPrivateKeyPEM
	}
	if index >= 0 && provider.SPCertificatePEM == "" {
		provider.SPCertificatePEM = providers[index].SPCertificatePEM
	}
	if index < 0 {
		providers = append(providers, provider)
	} else {
		providers[index] = provider
	}
	old := rt.cfg.Server.Auth.SAML.Providers
	rt.cfg.Server.Auth.SAML.Providers = providers
	if err := rt.cfg.SaveAccountsArea(); err != nil {
		rt.cfg.Server.Auth.SAML.Providers = old
		return err
	}
	if rt.authHandlers.ConfigureSAML(rt.cfg.Server.Auth.SAML) {
		if err := rt.cfg.SaveAccountsArea(); err != nil {
			rt.cfg.Server.Auth.SAML.Providers = old
			return err
		}
		rt.authHandlers.ConfigureSAML(rt.cfg.Server.Auth.SAML)
	}
	return nil
}

func providerYAMLList(content []byte) []byte {
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	var wrapped strings.Builder
	wrapped.WriteString("providers:\n  - ")
	for index, line := range lines {
		if index > 0 {
			wrapped.WriteString("\n    ")
		}
		wrapped.WriteString(line)
	}
	return []byte(wrapped.String())
}

func (rt *Router) deleteAdminAuthProvider(w http.ResponseWriter, r *http.Request) {
	family, name := r.PathValue("family"), r.PathValue("provider")
	if !validAuthProviderFamily(family) || !authProviderNamePattern.MatchString(name) {
		http.Error(w, "Unknown provider", http.StatusNotFound)
		return
	}
	source := family + ":" + name
	oldOIDC := append(config.OIDCProviders(nil), rt.cfg.Server.Auth.OIDC.Providers...)
	oldLDAP := append(config.LDAPProviders(nil), rt.cfg.Server.Auth.LDAP.Providers...)
	oldSAML := append(config.SAMLProviders(nil), rt.cfg.Server.Auth.SAML.Providers...)
	switch family {
	case "oidc":
		providerIndex := authOIDCProviderIndex(rt.cfg.Server.Auth.OIDC.Providers, name)
		if providerIndex < 0 {
			http.NotFound(w, r)
			return
		}
		provider := rt.cfg.Server.Auth.OIDC.Providers[providerIndex]
		if provider.RevokeSessionsOnDelete {
			if err := rt.db.RevokeAllExternalSessions(source); err != nil {
				http.Error(w, "Could not revoke provider sessions", http.StatusServiceUnavailable)
				return
			}
		}
		rt.cfg.Server.Auth.OIDC.Providers = append(rt.cfg.Server.Auth.OIDC.Providers[:providerIndex], rt.cfg.Server.Auth.OIDC.Providers[providerIndex+1:]...)
	case "ldap":
		providerIndex := authLDAPProviderIndex(rt.cfg.Server.Auth.LDAP.Providers, name)
		if providerIndex < 0 {
			http.NotFound(w, r)
			return
		}
		rt.cfg.Server.Auth.LDAP.Providers = append(rt.cfg.Server.Auth.LDAP.Providers[:providerIndex], rt.cfg.Server.Auth.LDAP.Providers[providerIndex+1:]...)
	case "saml":
		providerIndex := authSAMLProviderIndex(rt.cfg.Server.Auth.SAML.Providers, name)
		if providerIndex < 0 {
			http.NotFound(w, r)
			return
		}
		provider := rt.cfg.Server.Auth.SAML.Providers[providerIndex]
		if provider.RevokeSessionsOnDelete {
			if err := rt.db.RevokeAllExternalSessions(source); err != nil {
				http.Error(w, "Could not revoke provider sessions", http.StatusServiceUnavailable)
				return
			}
		}
		rt.cfg.Server.Auth.SAML.Providers = append(rt.cfg.Server.Auth.SAML.Providers[:providerIndex], rt.cfg.Server.Auth.SAML.Providers[providerIndex+1:]...)
	}
	if err := rt.cfg.SaveAccountsArea(); err != nil {
		rt.cfg.Server.Auth.OIDC.Providers = oldOIDC
		rt.cfg.Server.Auth.LDAP.Providers = oldLDAP
		rt.cfg.Server.Auth.SAML.Providers = oldSAML
		http.Error(w, "Could not save provider settings", http.StatusInternalServerError)
		return
	}
	rt.authHandlers.ConfigureOIDC(rt.cfg.Server.Auth.OIDC)
	rt.authHandlers.ConfigureLDAP(rt.cfg.Server.Auth.LDAP)
	if rt.authHandlers.ConfigureSAML(rt.cfg.Server.Auth.SAML) {
		if err := rt.cfg.SaveAccountsArea(); err != nil {
			http.Error(w, "Could not save generated SAML credentials", http.StatusInternalServerError)
			return
		}
		rt.authHandlers.ConfigureSAML(rt.cfg.Server.Auth.SAML)
	}
	http.Redirect(w, r, rt.adminBase()+"/security/auth/"+family, http.StatusSeeOther)
}

func (rt *Router) testAdminAuthProvider(w http.ResponseWriter, r *http.Request) {
	family, name := r.PathValue("family"), r.PathValue("provider")
	if family == "saml" {
		index := authSAMLProviderIndex(rt.cfg.Server.Auth.SAML.Providers, name)
		if index < 0 {
			http.NotFound(w, r)
			return
		}
		provider := rt.cfg.Server.Auth.SAML.Providers[index]
		runtime, err := newSAMLRuntime(provider, rt.authHandlers.siteURL, rt.cfg.ConfigDir)
		if err != nil {
			respondError(w, http.StatusBadGateway, "SAML metadata or SP credentials are invalid")
			return
		}
		if _, err := runtime.sp.ServiceProvider.MakeAuthenticationRequest(runtime.sp.ServiceProvider.GetSSOBindingLocation(saml.HTTPRedirectBinding), saml.HTTPRedirectBinding, saml.HTTPPostBinding); err != nil {
			respondError(w, http.StatusBadGateway, "SAML AuthnRequest could not be generated")
			return
		}
		respondJSON(w, http.StatusOK, map[string]string{"status": "ok", "message": "Metadata, certificate, and AuthnRequest are valid"})
		return
	}
	if family == "oidc" {
		index := authOIDCProviderIndex(rt.cfg.Server.Auth.OIDC.Providers, name)
		if index < 0 {
			http.NotFound(w, r)
			return
		}
		provider := rt.cfg.Server.Auth.OIDC.Providers[index]
		if _, err := rt.authHandlers.oidcClient(r.Context(), provider, ""); err != nil {
			respondError(w, http.StatusBadGateway, "OIDC discovery failed")
			return
		}
		respondJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}
	index := authLDAPProviderIndex(rt.cfg.Server.Auth.LDAP.Providers, name)
	if index < 0 {
		http.NotFound(w, r)
		return
	}
	provider := rt.cfg.Server.Auth.LDAP.Providers[index]
	groups, err := testLDAPConnection(r, provider)
	if err != nil {
		respondError(w, http.StatusBadGateway, "LDAP connection failed")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"status": "ok", "tls_mode": provider.TLSMode, "bind": "ok", "groups": groups})
}

func (rt *Router) downloadAdminSAMLSPCertificate(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	index := authSAMLProviderIndex(rt.cfg.Server.Auth.SAML.Providers, name)
	if index < 0 {
		http.NotFound(w, r)
		return
	}
	provider := rt.cfg.Server.Auth.SAML.Providers[index]
	certificate := []byte(provider.SPCertificatePEM)
	if provider.SPCertPath != "" {
		var err error
		certificate, err = readSAMLFile(rt.cfg.ConfigDir, provider.SPCertPath, false)
		if err != nil {
			http.Error(w, "Could not read SP certificate", http.StatusInternalServerError)
			return
		}
	}
	if block, _ := pem.Decode(certificate); block == nil || block.Type != "CERTIFICATE" {
		http.Error(w, "SP certificate is unavailable", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+name+"-sp.crt\"")
	_, _ = w.Write(certificate)
}

func (rt *Router) downloadAdminSAMLMetadata(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	if authSAMLProviderIndex(rt.cfg.Server.Auth.SAML.Providers, name) < 0 {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Disposition", "attachment; filename=\""+name+"-sp-metadata.xml\"")
	rt.authHandlers.samlMetadata(w, r)
}

func (rt *Router) regenerateAdminSAMLSPCertificate(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	index := authSAMLProviderIndex(rt.cfg.Server.Auth.SAML.Providers, name)
	if index < 0 {
		http.NotFound(w, r)
		return
	}
	provider := rt.cfg.Server.Auth.SAML.Providers[index]
	certificate, privateKey, err := generateSAMLKeyPair(name, provider.CertExpiryDays)
	if err != nil {
		http.Error(w, "Could not generate SP certificate", http.StatusInternalServerError)
		return
	}
	provider.AutoGenerateCert = true
	provider.SPCertPath, provider.SPKeyPath = "", ""
	provider.SPCertificatePEM, provider.SPPrivateKeyPEM = certificate, privateKey
	if err := rt.replaceSAMLProvider(index, provider); err != nil {
		http.Error(w, "Could not save SP certificate", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, rt.adminBase()+"/security/auth/saml/"+url.PathEscape(name), http.StatusSeeOther)
}

func (rt *Router) uploadAdminSAMLSPCertificate(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	index := authSAMLProviderIndex(rt.cfg.Server.Auth.SAML.Providers, name)
	if index < 0 {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid SP certificate upload", http.StatusBadRequest)
		return
	}
	certificate, privateKey := r.FormValue("sp_certificate_pem"), r.FormValue("sp_private_key_pem")
	if len(certificate) > 1<<20 || len(privateKey) > 1<<20 {
		http.Error(w, "Certificate material exceeds the size limit", http.StatusRequestEntityTooLarge)
		return
	}
	provider := rt.cfg.Server.Auth.SAML.Providers[index]
	provider.SPCertPath, provider.SPKeyPath = "", ""
	provider.SPCertificatePEM, provider.SPPrivateKeyPEM = certificate, privateKey
	provider.AutoGenerateCert = false
	if _, err := newSAMLRuntime(provider, rt.authHandlers.siteURL, rt.cfg.ConfigDir); err != nil {
		http.Error(w, "SP certificate and private key are invalid", http.StatusBadRequest)
		return
	}
	if err := rt.replaceSAMLProvider(index, provider); err != nil {
		http.Error(w, "Could not save SP certificate", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, rt.adminBase()+"/security/auth/saml/"+url.PathEscape(name), http.StatusSeeOther)
}

func (rt *Router) replaceSAMLProvider(index int, provider config.SAMLProvider) error {
	old := rt.cfg.Server.Auth.SAML.Providers[index]
	rt.cfg.Server.Auth.SAML.Providers[index] = provider
	if err := rt.cfg.SaveAccountsArea(); err != nil {
		rt.cfg.Server.Auth.SAML.Providers[index] = old
		return err
	}
	if rt.authHandlers.ConfigureSAML(rt.cfg.Server.Auth.SAML) {
		if err := rt.cfg.SaveAccountsArea(); err != nil {
			rt.cfg.Server.Auth.SAML.Providers[index] = old
			return err
		}
		rt.authHandlers.ConfigureSAML(rt.cfg.Server.Auth.SAML)
	}
	return nil
}

func (rt *Router) testAuthGroupMapping(w http.ResponseWriter, r *http.Request) {
	var groups []string
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var request struct {
			Groups []string `json:"groups"`
		}
		if err := decodeRequest(r, &request); err != nil {
			respondError(w, http.StatusBadRequest, "groups are required")
			return
		}
		groups = request.Groups
	} else {
		if err := r.ParseForm(); err != nil {
			respondError(w, http.StatusBadRequest, "groups are required")
			return
		}
		groups = splitLDAPGroupList(r.FormValue("groups"))
	}
	family, name := r.PathValue("family"), r.PathValue("provider")
	var adminGroups []string
	var roleMapping map[string][]string
	switch family {
	case "oidc":
		index := authOIDCProviderIndex(rt.cfg.Server.Auth.OIDC.Providers, name)
		if index < 0 {
			http.NotFound(w, r)
			return
		}
		provider := rt.cfg.Server.Auth.OIDC.Providers[index]
		adminGroups, roleMapping = provider.AdminGroups, provider.RoleMapping
	case "ldap":
		index := authLDAPProviderIndex(rt.cfg.Server.Auth.LDAP.Providers, name)
		if index < 0 {
			http.NotFound(w, r)
			return
		}
		provider := rt.cfg.Server.Auth.LDAP.Providers[index]
		adminGroups, roleMapping = provider.AdminGroups, provider.RoleMapping
	case "saml":
		index := authSAMLProviderIndex(rt.cfg.Server.Auth.SAML.Providers, name)
		if index < 0 {
			http.NotFound(w, r)
			return
		}
		provider := rt.cfg.Server.Auth.SAML.Providers[index]
		adminGroups, roleMapping = provider.AdminGroups, provider.RoleMapping
	default:
		http.NotFound(w, r)
		return
	}
	result := map[string]any{"server_admin": hasAny(groups, adminGroups), "role": mappedOIDCRole(groups, roleMapping)}
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		respondJSON(w, http.StatusOK, result)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if result["server_admin"].(bool) {
		_, _ = w.Write([]byte("Server Admin access: granted\n"))
	} else {
		_, _ = w.Write([]byte("Server Admin access: not granted\n"))
	}
	_, _ = fmt.Fprintf(w, "Mapped application role: %s\n", result["role"])
}

func splitLDAPGroupList(value string) []string {
	value = strings.ReplaceAll(value, "\r", "\n")
	groups := strings.FieldsFunc(value, func(char rune) bool { return char == '\n' || char == ',' })
	result := make([]string, 0, len(groups))
	for _, group := range groups {
		if group = strings.TrimSpace(group); group != "" {
			result = append(result, group)
		}
	}
	return result
}

func (rt *Router) authProvidersAPI(w http.ResponseWriter, r *http.Request) {
	family, name := r.PathValue("family"), r.PathValue("provider")
	if r.Method == http.MethodGet {
		respondJSON(w, http.StatusOK, rt.authProviderJSON(family, name))
		return
	}
	if family == "" && name == "" && r.Method == http.MethodPatch {
		rt.patchAdminMFAPolicyAPI(w, r)
		return
	}
	if r.Method == http.MethodDelete {
		rt.deleteAdminAuthProvider(w, r)
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodPut && r.Method != http.MethodPatch {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !validAuthProviderFamily(family) {
		respondError(w, http.StatusNotFound, "unknown provider family")
		return
	}
	if name == "" && r.Method == http.MethodPatch {
		var request struct {
			Enabled *bool `json:"enabled"`
		}
		if err := decodeRequest(r, &request); err != nil || request.Enabled == nil {
			respondError(w, http.StatusBadRequest, "enabled is required")
			return
		}
		switch family {
		case "oidc":
			rt.cfg.Server.Auth.OIDC.Enabled = *request.Enabled
		case "ldap":
			rt.cfg.Server.Auth.LDAP.Enabled = *request.Enabled
		case "saml":
			rt.cfg.Server.Auth.SAML.Enabled = *request.Enabled
		}
		if err := rt.cfg.SaveAccountsArea(); err != nil {
			respondError(w, http.StatusInternalServerError, "could not save provider settings")
			return
		}
		rt.authHandlers.ConfigureOIDC(rt.cfg.Server.Auth.OIDC)
		rt.authHandlers.ConfigureLDAP(rt.cfg.Server.Auth.LDAP)
		if rt.authHandlers.ConfigureSAML(rt.cfg.Server.Auth.SAML) {
			if err := rt.cfg.SaveAccountsArea(); err != nil {
				respondError(w, http.StatusInternalServerError, "could not save generated SAML credentials")
				return
			}
			rt.authHandlers.ConfigureSAML(rt.cfg.Server.Auth.SAML)
		}
		respondJSON(w, http.StatusOK, map[string]any{"family": family, "enabled": *request.Enabled})
		return
	}
	var envelope struct {
		Provider json.RawMessage `json:"provider"`
	}
	if err := decodeRequest(r, &envelope); err != nil || len(envelope.Provider) == 0 {
		respondError(w, http.StatusBadRequest, "provider configuration is required")
		return
	}
	var providerValue any
	if err := json.Unmarshal(envelope.Provider, &providerValue); err != nil {
		respondError(w, http.StatusBadRequest, "invalid provider configuration")
		return
	}
	content, err := yaml.Marshal(providerValue)
	if err != nil {
		respondError(w, http.StatusBadRequest, "invalid provider configuration")
		return
	}
	if err := rt.saveAuthProviderConfig(family, name, r.Method == http.MethodPost && name == "", content); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	respondJSON(w, http.StatusOK, map[string]string{"status": "saved"})
}

func (rt *Router) authProviderJSON(family, name string) any {
	if family == "" {
		return map[string]any{
			"oidc":     map[string]any{"enabled": rt.cfg.Server.Auth.OIDC.Enabled, "count": len(rt.cfg.Server.Auth.OIDC.Providers)},
			"ldap":     map[string]any{"enabled": rt.cfg.Server.Auth.LDAP.Enabled, "count": len(rt.cfg.Server.Auth.LDAP.Providers)},
			"saml":     map[string]any{"enabled": rt.cfg.Server.Auth.SAML.Enabled, "count": len(rt.cfg.Server.Auth.SAML.Providers)},
			"security": map[string]any{"mfa": map[string]any{"enabled": rt.cfg.Server.Security.MFA.Enabled, "methods": rt.cfg.Server.Security.MFA.Methods}},
		}
	}
	rows := []authProviderRow{}
	configs := []any{}
	switch family {
	case "oidc":
		for _, item := range rt.cfg.Server.Auth.OIDC.Providers {
			if name == "" || item.Name == name {
				rows = append(rows, authProviderRow{Name: item.Name, DisplayName: item.DisplayName, Enabled: item.Enabled})
				configs = append(configs, publicOIDCProviders(config.OIDCProviders{item})[0])
			}
		}
	case "ldap":
		for _, item := range rt.cfg.Server.Auth.LDAP.Providers {
			if name == "" || item.Name == name {
				rows = append(rows, authProviderRow{Name: item.Name, DisplayName: item.DisplayName, Enabled: item.Enabled})
				configs = append(configs, publicLDAPProviders(config.LDAPProviders{item})[0])
			}
		}
	case "saml":
		for _, item := range rt.cfg.Server.Auth.SAML.Providers {
			if name == "" || item.Name == name {
				rows = append(rows, authProviderRow{Name: item.Name, DisplayName: item.DisplayName, Enabled: item.Enabled})
				configs = append(configs, publicSAMLProviders(config.SAMLProviders{item})[0])
			}
		}
	default:
		return map[string]string{"error": "unknown provider family"}
	}
	return map[string]any{"providers": rows, "configurations": configs}
}

func validAuthProviderFamily(family string) bool {
	return family == "oidc" || family == "ldap" || family == "saml"
}

func publicOIDCProviders(providers config.OIDCProviders) config.OIDCProviders {
	result := append(config.OIDCProviders(nil), providers...)
	for i := range result {
		result[i].ClientSecret = ""
	}
	return result
}

func publicLDAPProviders(providers config.LDAPProviders) config.LDAPProviders {
	result := append(config.LDAPProviders(nil), providers...)
	for i := range result {
		result[i].BindPassword = ""
	}
	return result
}

func publicSAMLProviders(providers config.SAMLProviders) config.SAMLProviders {
	result := append(config.SAMLProviders(nil), providers...)
	for i := range result {
		result[i].SPPrivateKeyPEM = ""
		result[i].IDPMetadataXML = ""
	}
	return result
}
func authOIDCProviderIndex(values config.OIDCProviders, name string) int {
	for i := range values {
		if values[i].Name == name {
			return i
		}
	}
	return -1
}
func authLDAPProviderIndex(values config.LDAPProviders, name string) int {
	for i := range values {
		if values[i].Name == name {
			return i
		}
	}
	return -1
}
func authSAMLProviderIndex(values config.SAMLProviders, name string) int {
	for i := range values {
		if values[i].Name == name {
			return i
		}
	}
	return -1
}
