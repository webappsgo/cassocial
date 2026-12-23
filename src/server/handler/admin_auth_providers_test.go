package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestValidAuthProviderFamily(t *testing.T) {
	for _, family := range []string{"oidc", "ldap", "saml"} {
		if !validAuthProviderFamily(family) {
			t.Errorf("validAuthProviderFamily(%q) = false", family)
		}
	}
	for _, family := range []string{"", "OIDC", "oauth", "saml/extra"} {
		if validAuthProviderFamily(family) {
			t.Errorf("validAuthProviderFamily(%q) = true, want false", family)
		}
	}
}

func TestAdminMFAPolicyAPIValidatesAndPersists(t *testing.T) {
	rt := newTestRouter(t)
	invalid := httptest.NewRecorder()
	rt.patchAdminMFAPolicyAPI(invalid, httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"enabled":true,"methods":[]}`)))
	if invalid.Code != http.StatusUnprocessableEntity || rt.cfg.Server.Security.MFA.Enabled {
		t.Fatalf("invalid policy status=%d policy=%+v", invalid.Code, rt.cfg.Server.Security.MFA)
	}
	invalidNull := httptest.NewRecorder()
	rt.patchAdminMFAPolicyAPI(invalidNull, httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"methods":null}`)))
	if invalidNull.Code != http.StatusUnprocessableEntity {
		t.Fatalf("null methods status=%d body=%s", invalidNull.Code, invalidNull.Body.String())
	}
	valid := httptest.NewRecorder()
	rt.patchAdminMFAPolicyAPI(valid, httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"enabled":false,"methods":["passkey"]}`)))
	if valid.Code != http.StatusOK || rt.cfg.Server.Security.MFA.Enabled || len(rt.cfg.Server.Security.MFA.Methods) != 1 || rt.cfg.Server.Security.MFA.Methods[0] != "passkey" {
		t.Fatalf("valid policy status=%d policy=%+v body=%s", valid.Code, rt.cfg.Server.Security.MFA, valid.Body.String())
	}
	current := httptest.NewRecorder()
	rt.getAdminMFAPolicyAPI(current, httptest.NewRequest(http.MethodGet, "/", nil))
	if current.Code != http.StatusOK || !strings.Contains(current.Body.String(), `"data"`) || !strings.Contains(current.Body.String(), `"methods":["passkey"]`) {
		t.Fatalf("MFA policy GET status=%d body=%s", current.Code, current.Body.String())
	}
	data, err := os.ReadFile(filepath.Join(rt.cfg.ConfigDir, "server.yml"))
	if err != nil || !strings.Contains(string(data), "passkey") {
		t.Fatalf("saved MFA methods missing: err=%v", err)
	}
}

func TestAdminMFARequirementNeedsActorFactor(t *testing.T) {
	rt := newTestRouter(t)
	response := httptest.NewRecorder()
	rt.patchAdminMFAPolicyAPI(response, httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"enabled":true,"methods":["totp"]}`)))
	if response.Code != http.StatusConflict || rt.cfg.Server.Security.MFA.Enabled {
		t.Fatalf("MFA requirement without actor factor status=%d policy=%+v body=%s", response.Code, rt.cfg.Server.Security.MFA, response.Body.String())
	}
}

func TestAdminMFARequirementAcceptsActorsAllowedActiveFactor(t *testing.T) {
	rt := newTestRouter(t)
	admin := &store.ServerAdmin{ID: "mfa-policy-owner", Username: "mfapolicyowner", Email: "mfa-policy@example.invalid", PasswordHash: "hash"}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.db.StoreTOTPSecret("admin", admin.ID, "JBSWY3DPEHPK3PXP", "active", nil, rt.cfg.Server.Security.EncryptionKey, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/security/auth", strings.NewReader(`{"enabled":true,"methods":["totp"]}`))
	request = request.WithContext(context.WithValue(request.Context(), server.ContextKeyUserID, admin.ID))
	response := httptest.NewRecorder()
	rt.patchAdminMFAPolicyAPI(response, request)
	if response.Code != http.StatusOK || !rt.cfg.Server.Security.MFA.Enabled || len(rt.cfg.Server.Security.MFA.Methods) != 1 || rt.cfg.Server.Security.MFA.Methods[0] != "totp" {
		t.Fatalf("MFA requirement with active factor status=%d policy=%+v body=%s", response.Code, rt.cfg.Server.Security.MFA, response.Body.String())
	}
}

func TestUserMFAPolicyAPIAndAdminForm(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.Auth.Allow2FA = true
	current := httptest.NewRecorder()
	rt.getUserMFAPolicyAPI(current, httptest.NewRequest(http.MethodGet, "/", nil))
	if current.Code != http.StatusOK || !strings.Contains(current.Body.String(), `"allow_2fa":true`) || strings.Contains(current.Body.String(), `"require_2fa":true`) {
		t.Fatalf("default Regular User MFA policy status=%d body=%s", current.Code, current.Body.String())
	}
	invalid := httptest.NewRecorder()
	rt.patchUserMFAPolicyAPI(invalid, httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"require_2fa":true,"allow_2fa":false}`)))
	if invalid.Code != http.StatusUnprocessableEntity || rt.cfg.Server.Auth.Require2FA {
		t.Fatalf("contradictory policy status=%d policy=%+v", invalid.Code, rt.cfg.Server.Auth)
	}
	api := httptest.NewRecorder()
	rt.patchUserMFAPolicyAPI(api, httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"require_2fa":true,"allow_2fa":true}`)))
	if api.Code != http.StatusOK || !rt.cfg.Server.Auth.Require2FA {
		t.Fatalf("valid policy API status=%d policy=%+v body=%s", api.Code, rt.cfg.Server.Auth, api.Body.String())
	}
	trailing := httptest.NewRecorder()
	rt.patchUserMFAPolicyAPI(trailing, httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"allow_2fa":true} {}`)))
	if trailing.Code != http.StatusBadRequest || !rt.cfg.Server.Auth.Require2FA {
		t.Fatalf("trailing JSON status=%d policy=%+v body=%s", trailing.Code, rt.cfg.Server.Auth, trailing.Body.String())
	}
	truthy := httptest.NewRecorder()
	rt.patchUserMFAPolicyAPI(truthy, httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"require_2fa":"off","allow_2fa":1}`)))
	if truthy.Code != http.StatusOK || rt.cfg.Server.Auth.Require2FA || !rt.cfg.Server.Auth.Allow2FA {
		t.Fatalf("shared boolean forms status=%d policy=%+v body=%s", truthy.Code, rt.cfg.Server.Auth, truthy.Body.String())
	}
	invalidBoolean := httptest.NewRecorder()
	rt.patchUserMFAPolicyAPI(invalidBoolean, httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"allow_2fa":"maybe"}`)))
	if invalidBoolean.Code != http.StatusBadRequest || !rt.cfg.Server.Auth.Allow2FA {
		t.Fatalf("invalid boolean status=%d policy=%+v body=%s", invalidBoolean.Code, rt.cfg.Server.Auth, invalidBoolean.Body.String())
	}
	form := url.Values{"user_required": {"false"}, "user_allowed": {"false"}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/security/auth/user-mfa", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	rt.saveUserMFAPolicy(response, request)
	if response.Code != http.StatusSeeOther || rt.cfg.Server.Auth.Require2FA || rt.cfg.Server.Auth.Allow2FA {
		t.Fatalf("admin form status=%d policy=(required %v, allowed %v) body=%s", response.Code, rt.cfg.Server.Auth.Require2FA, rt.cfg.Server.Auth.Allow2FA, response.Body.String())
	}
}

func TestPublicAuthProviderConfigsRedactSecretsWithoutMutatingInput(t *testing.T) {
	oidc := config.OIDCProviders{{Name: "oidc-one", ClientSecret: "oidc-secret"}}
	publicOIDC := publicOIDCProviders(oidc)
	if publicOIDC[0].ClientSecret != "" || oidc[0].ClientSecret != "oidc-secret" {
		t.Fatalf("OIDC redaction result=%+v original=%+v", publicOIDC[0], oidc[0])
	}

	ldap := config.LDAPProviders{{Name: "ldap-one", BindPassword: "ldap-secret"}}
	publicLDAP := publicLDAPProviders(ldap)
	if publicLDAP[0].BindPassword != "" || ldap[0].BindPassword != "ldap-secret" {
		t.Fatalf("LDAP redaction result=%+v original=%+v", publicLDAP[0], ldap[0])
	}

	saml := config.SAMLProviders{{Name: "saml-one", SPPrivateKeyPEM: "private-key-secret", IDPMetadataXML: "metadata-secret"}}
	publicSAML := publicSAMLProviders(saml)
	if publicSAML[0].SPPrivateKeyPEM != "" || publicSAML[0].IDPMetadataXML != "" || saml[0].SPPrivateKeyPEM != "private-key-secret" || saml[0].IDPMetadataXML != "metadata-secret" {
		t.Fatalf("SAML redaction result=%+v original=%+v", publicSAML[0], saml[0])
	}
}

func TestAuthProviderJSONListsAndSelectsPublicProviders(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.Auth.OIDC = config.OIDCFamilyConfig{Enabled: true, Providers: config.OIDCProviders{
		{Name: "oidc-one", DisplayName: "First OIDC", Enabled: true, Issuer: "https://issuer.example", ClientSecret: "oidc-secret"},
		{Name: "oidc-two", DisplayName: "Second OIDC", ClientSecret: "another-oidc-secret"},
	}}
	rt.cfg.Server.Auth.LDAP = config.LDAPFamilyConfig{Enabled: true, Providers: config.LDAPProviders{
		{Name: "ldap-one", DisplayName: "Directory", BindPassword: "ldap-secret"},
	}}
	rt.cfg.Server.Auth.SAML = config.SAMLFamilyConfig{Enabled: true, Providers: config.SAMLProviders{
		{Name: "saml-one", DisplayName: "SAML", SPPrivateKeyPEM: "saml-key-secret", IDPMetadataXML: "saml-metadata-secret"},
	}}

	for _, family := range []string{"oidc", "ldap", "saml"} {
		response := rt.authProviderJSON(family, "")
		encoded, err := json.Marshal(response)
		if err != nil {
			t.Fatalf("marshal %s provider listing: %v", family, err)
		}
		for _, secret := range []string{"oidc-secret", "another-oidc-secret", "ldap-secret", "saml-key-secret", "saml-metadata-secret"} {
			if strings.Contains(string(encoded), secret) {
				t.Errorf("%s provider listing exposed secret %q", family, secret)
			}
		}
	}
	selected, err := json.Marshal(rt.authProviderJSON("oidc", "oidc-two"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(selected), "oidc-two") || strings.Contains(string(selected), "oidc-one") {
		t.Errorf("selected provider JSON = %s, want only oidc-two", selected)
	}
	if got := rt.authProviderJSON("unknown", ""); !strings.Contains(mustMarshalJSON(t, got), "unknown provider family") {
		t.Errorf("unknown family result = %#v", got)
	}
}

func TestAuthProvidersAPIRejectsInvalidFamilyAndMalformedProvider(t *testing.T) {
	rt := newTestRouter(t)
	tests := []struct {
		name   string
		family string
		body   string
		want   int
	}{
		{name: "unknown family", family: "oauth", body: `{"provider":{}}`, want: http.StatusNotFound},
		{name: "missing provider object", family: "oidc", body: `{}`, want: http.StatusBadRequest},
		{name: "invalid provider JSON", family: "oidc", body: `not-json`, want: http.StatusBadRequest},
		{name: "invalid OIDC provider", family: "oidc", body: `{"provider":{"name":"Bad Name","issuer":"https://issuer.example","client_id":"client"}}`, want: http.StatusBadRequest},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := callAuthProvidersAPI(rt, http.MethodPatch, test.family, "new", test.body)
			if response.Code != test.want {
				t.Errorf("authProvidersAPI() status = %d, body=%s, want %d", response.Code, response.Body.String(), test.want)
			}
		})
	}
	if len(rt.cfg.Server.Auth.OIDC.Providers) != 0 {
		t.Fatalf("invalid provider requests changed OIDC providers: %+v", rt.cfg.Server.Auth.OIDC.Providers)
	}
}

func TestAuthProvidersAPICreatesPatchesAndListsOIDCProviderSafely(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.Auth.OIDC.Enabled = true
	create := `{"provider":{"name":"test-idp","enabled":true,"display_name":"Test identity provider","issuer":"https://issuer.example","client_id":"client-id","client_secret":"client-secret-value","admin_groups":["admins"]}}`
	response := callAuthProvidersAPI(rt, http.MethodPost, "oidc", "", create)
	if response.Code != http.StatusOK {
		t.Fatalf("create provider status = %d, body=%s", response.Code, response.Body.String())
	}
	if len(rt.cfg.Server.Auth.OIDC.Providers) != 1 || rt.cfg.Server.Auth.OIDC.Providers[0].Name != "test-idp" {
		t.Fatalf("created OIDC providers = %+v", rt.cfg.Server.Auth.OIDC.Providers)
	}

	patch := `{"provider":{"name":"test-idp","enabled":true,"display_name":"Updated identity provider","issuer":"https://issuer.example","client_id":"client-id"}}`
	response = callAuthProvidersAPI(rt, http.MethodPatch, "oidc", "test-idp", patch)
	if response.Code != http.StatusOK {
		t.Fatalf("patch provider status = %d, body=%s", response.Code, response.Body.String())
	}
	provider := rt.cfg.Server.Auth.OIDC.Providers[0]
	if provider.DisplayName != "Updated identity provider" || provider.ClientSecret != "client-secret-value" {
		t.Fatalf("patched provider = %+v; display name should update and omitted secret should be preserved", provider)
	}

	accountsFile, err := os.ReadFile(filepath.Join(rt.cfg.ConfigDir, "server.yml"))
	if err != nil {
		t.Fatalf("read saved account configuration: %v", err)
	}
	secretsFile, err := os.ReadFile(filepath.Join(rt.cfg.ConfigDir, "secrets.yml"))
	if err != nil {
		t.Fatalf("read saved secret configuration: %v", err)
	}
	if strings.Contains(string(accountsFile), "client-secret-value") || !strings.Contains(string(secretsFile), "test-idp") || !strings.Contains(string(secretsFile), "client_secret") || !strings.Contains(string(secretsFile), "client-secret-value") {
		t.Fatal("OIDC client secret was not persisted in its named secrets.yml entry")
	}

	response = callAuthProvidersAPI(rt, http.MethodGet, "oidc", "", "")
	if response.Code != http.StatusOK {
		t.Fatalf("provider listing status = %d, body=%s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), "test-idp") || !strings.Contains(response.Body.String(), "Updated identity provider") || strings.Contains(response.Body.String(), "client-secret-value") {
		t.Fatalf("provider listing is missing public fields or exposed a secret: %s", response.Body.String())
	}
}

func callAuthProvidersAPI(rt *Router, method, family, provider, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, "/", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.SetPathValue("family", family)
	request.SetPathValue("provider", provider)
	response := httptest.NewRecorder()
	rt.authProvidersAPI(response, request)
	return response
}

func mustMarshalJSON(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal JSON value: %v", err)
	}
	return string(encoded)
}
