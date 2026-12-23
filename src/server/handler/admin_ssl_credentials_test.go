package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
	"github.com/webappsgo/cassocial/src/server/store"
)

func TestIsDNSProvider(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{name: "cloudflare", want: true},
		{name: "rfc2136", want: true},
		{name: "legacy RFC 2136 alias", want: true},
		{name: "unknown provider"},
		{name: "incorrect case", want: false},
		{name: "whitespace", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			name := test.name
			switch name {
			case "legacy RFC 2136 alias":
				name = "dnsupdate"
			case "unknown provider":
				name = "made-up-provider"
			case "incorrect case":
				name = "Cloudflare"
			case "whitespace":
				name = " cloudflare "
			}
			if got := isDNSProvider(name); got != test.want {
				t.Errorf("isDNSProvider(%q) = %t, want %t", name, got, test.want)
			}
		})
	}
}

func TestValidateDNSProviderConstructsProviderWithoutDNSCalls(t *testing.T) {
	if got := validateDNSProvider("cloudflare", map[string]string{"CF_DNS_API_TOKEN": "test-token"}); len(got) != 0 {
		t.Errorf("valid provider credentials warnings = %v, want none", got)
	}
	warnings := validateDNSProvider("cloudflare", nil)
	if len(warnings) == 0 {
		t.Fatal("provider without credentials produced no validation warnings")
	}
	for _, warning := range warnings {
		if warning != strings.ToUpper(warning) {
			t.Errorf("validation warning %q is not a variable name", warning)
		}
		if strings.Contains(warning, "test-token") {
			t.Errorf("validation warning exposed a credential value: %q", warning)
		}
	}
}

func TestChangedDNSCredentialNamesReportsOnlyActualChanges(t *testing.T) {
	old := "unchanged"
	newValue := "replacement"
	got := changedDNSCredentialNames(map[string]*string{
		"UNCHANGED": &old,
		"REMOVED":   nil,
		"UPDATED":   &newValue,
		"ADDED":     &newValue,
	}, false, map[string]string{"UNCHANGED": old, "REMOVED": "old", "UPDATED": "old"})
	want := []string{"ADDED", "REMOVED", "UPDATED"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("changed credential names = %#v, want %#v", got, want)
	}
	if got := changedDNSCredentialNames(nil, true, nil); len(got) != 0 {
		t.Errorf("clearing an empty credential map changed names = %#v, want none", got)
	}
}

func TestDNSCredentialVariablesListsKnownAndConfiguredNames(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.SSL.LetsEncrypt.DNSProvider = "dnsupdate"
	zone := "example.test"
	if _, err := config.SaveDNSCredentials(rt.cfg.ConfigDir, rt.cfg.Server.Security.EncryptionKey, map[string]*string{"CUSTOM_ZONE": &zone}, false); err != nil {
		t.Fatalf("save temporary DNS credentials: %v", err)
	}
	variables, err := rt.dnsCredentialVariables()
	if err != nil {
		t.Fatalf("dnsCredentialVariables() error = %v", err)
	}
	wantNames := []string{"CUSTOM_ZONE", "DNSUPDATE_NAMESERVER", "DNSUPDATE_TSIG_ALGORITHM", "DNSUPDATE_TSIG_KEY", "DNSUPDATE_TSIG_SECRET"}
	gotNames := make([]string, 0, len(variables))
	for _, variable := range variables {
		gotNames = append(gotNames, variable.Name)
		if variable.Name == "CUSTOM_ZONE" && !variable.Set {
			t.Error("configured custom variable is not marked set")
		}
		if variable.Name == "DNSUPDATE_NAMESERVER" && variable.Set {
			t.Error("unconfigured known variable is marked set")
		}
	}
	if !reflect.DeepEqual(gotNames, wantNames) {
		t.Errorf("variable names = %#v, want %#v", gotNames, wantNames)
	}
}

func TestDNSCredentialsStatusReturnsOnlyProviderVariableNamesAndValidTimestamp(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.SSL.LetsEncrypt.DNSProvider = "cloudflare"
	token := "never-return-this-token"
	if _, err := config.SaveDNSCredentials(rt.cfg.ConfigDir, rt.cfg.Server.Security.EncryptionKey, map[string]*string{"CF_DNS_API_TOKEN": &token}, false); err != nil {
		t.Fatalf("save temporary DNS credentials: %v", err)
	}
	validatedAt := "2026-12-01T10:11:12Z"
	if err := rt.db.SetAppSecret("dns_validated_at", validatedAt); err != nil {
		t.Fatalf("set temporary validation timestamp: %v", err)
	}
	status, err := rt.dnsCredentialsStatus()
	if err != nil {
		t.Fatalf("dnsCredentialsStatus() error = %v", err)
	}
	if status.Provider != "cloudflare" || status.ValidatedAt == nil || *status.ValidatedAt != validatedAt {
		t.Fatalf("DNS credential status = %+v", status)
	}
	if strings.Contains(strings.Join(func() []string {
		names := make([]string, 0, len(status.Variables))
		for _, variable := range status.Variables {
			names = append(names, variable.Name)
		}
		return names
	}(), ","), token) {
		t.Fatal("DNS credential status exposed a credential value")
	}
	if err := rt.db.SetAppSecret("dns_validated_at", "not-a-timestamp"); err != nil {
		t.Fatalf("set invalid temporary validation timestamp: %v", err)
	}
	status, err = rt.dnsCredentialsStatus()
	if err != nil || status.ValidatedAt != nil {
		t.Errorf("status with invalid timestamp = %+v, %v; want no validation timestamp", status, err)
	}
}

func TestDNSCredentialAPIReadAndPatchValidation(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.SSL.LetsEncrypt.DNSProvider = "cloudflare"
	adminID := createDNSCredentialTestAdmin(t, rt)

	invalidRequest := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"current_password":"correct horse","credentials":{"lowercase":"value"}}`))
	invalidRequest = invalidRequest.WithContext(context.WithValue(invalidRequest.Context(), server.ContextKeyUserID, adminID))
	invalidResponse := httptest.NewRecorder()
	rt.patchAdminDNSCredentialsAPI(invalidResponse, invalidRequest)
	if invalidResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid credential patch status = %d, body=%s; want %d", invalidResponse.Code, invalidResponse.Body.String(), http.StatusUnprocessableEntity)
	}
	if names, err := config.DNSCredentialNames(rt.cfg.ConfigDir); err != nil || len(names) != 0 {
		t.Fatalf("invalid patch changed credential names = %v, %v", names, err)
	}

	validToken := "temporary-provider-token"
	validRequest := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"current_password":"correct horse","credentials":{"CF_DNS_API_TOKEN":"temporary-provider-token"}}`))
	validRequest = validRequest.WithContext(context.WithValue(validRequest.Context(), server.ContextKeyUserID, adminID))
	validResponse := httptest.NewRecorder()
	rt.patchAdminDNSCredentialsAPI(validResponse, validRequest)
	if validResponse.Code != http.StatusOK {
		t.Fatalf("valid credential patch status = %d, body=%s", validResponse.Code, validResponse.Body.String())
	}
	if err := json.Unmarshal(validResponse.Body.Bytes(), new(map[string]any)); err != nil {
		t.Fatalf("patch response is not JSON: %v", err)
	}
	secretFile, err := os.ReadFile(filepath.Join(rt.cfg.ConfigDir, "secrets.yml"))
	if err != nil {
		t.Fatalf("read temporary secrets file: %v", err)
	}
	if strings.Contains(string(secretFile), validToken) || !strings.Contains(string(secretFile), "enc:v1:") {
		t.Fatal("DNS credential was not stored only in encrypted form")
	}

	readRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	readResponse := httptest.NewRecorder()
	rt.getAdminDNSCredentialsAPI(readResponse, readRequest)
	if readResponse.Code != http.StatusOK {
		t.Fatalf("credential status API = %d, body=%s", readResponse.Code, readResponse.Body.String())
	}
	if strings.Contains(readResponse.Body.String(), validToken) || !strings.Contains(readResponse.Body.String(), "CF_DNS_API_TOKEN") {
		t.Fatalf("credential status response leaked secret or omitted variable name: %s", readResponse.Body.String())
	}
}

func TestDNSCredentialAPIRejectsMalformedAndUnknownJSON(t *testing.T) {
	rt := newTestRouter(t)
	for _, body := range []string{`{`, `{"unexpected":true}`} {
		request := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(body))
		response := httptest.NewRecorder()
		rt.patchAdminDNSCredentialsAPI(response, request)
		if response.Code != http.StatusBadRequest {
			t.Errorf("invalid request %q status = %d, want %d", body, response.Code, http.StatusBadRequest)
		}
	}
}

func createDNSCredentialTestAdmin(t *testing.T, rt *Router) string {
	t.Helper()
	passwordHash, err := server.HashPassword("correct horse")
	if err != nil {
		t.Fatalf("hash temporary admin password: %v", err)
	}
	admin := &store.ServerAdmin{ID: "dns-credentials-test-admin", Username: "dnscredentials", Email: "dnscredentials@example.invalid", PasswordHash: passwordHash, IsPrimary: true}
	if err := rt.db.CreateServerAdmin(admin); err != nil {
		t.Fatalf("create temporary server admin: %v", err)
	}
	return admin.ID
}
