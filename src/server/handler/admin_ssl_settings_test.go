package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
)

func TestPatchAdminSSLSettingsAPIReportsRestartOnlyForTLSListenerChanges(t *testing.T) {
	rt := newTestRouter(t)
	setValidTestSSLSettings(rt)

	response := callSSLSettingsAPI(rt, `{"enabled":true}`)
	if response.Code != http.StatusAccepted {
		t.Fatalf("TLS listener patch status = %d, body=%s; want %d", response.Code, response.Body.String(), http.StatusAccepted)
	}
	var result struct {
		Data struct {
			Saved           bool `json:"saved"`
			RestartRequired bool `json:"restart_required"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode TLS listener patch response: %v", err)
	}
	if !result.Data.Saved || !result.Data.RestartRequired || !rt.cfg.Server.SSL.Enabled {
		t.Fatalf("TLS listener patch result=%+v enabled=%t", result.Data, rt.cfg.Server.SSL.Enabled)
	}

	response = callSSLSettingsAPI(rt, `{"letsencrypt":{"email":"admin@example.test"}}`)
	if response.Code != http.StatusOK {
		t.Fatalf("non-listener patch status = %d, body=%s; want %d", response.Code, response.Body.String(), http.StatusOK)
	}
	if !strings.Contains(response.Body.String(), `"restart_required":false`) || rt.cfg.Server.SSL.LetsEncrypt.Email != "admin@example.test" {
		t.Fatalf("non-listener patch response or saved email is incorrect: %s", response.Body.String())
	}
}

func TestPatchAdminSSLSettingsAPIRejectsMalformedUnknownTrailingAndInvalidSettings(t *testing.T) {
	tests := []struct {
		name string
		body string
		want int
	}{
		{name: "malformed JSON", body: `{`, want: http.StatusBadRequest},
		{name: "unknown field", body: `{"certificate_source":"user"}`, want: http.StatusBadRequest},
		{name: "certificate path is web-only", body: `{"cert":"/config/ssl/cert.pem"}`, want: http.StatusBadRequest},
		{name: "key path is web-only", body: `{"key":"/config/ssl/key.pem"}`, want: http.StatusBadRequest},
		{name: "minimum TLS version is web-only", body: `{"min_version":"TLS1.3"}`, want: http.StatusBadRequest},
		{name: "trailing JSON", body: `{"enabled":false}{"enabled":true}`, want: http.StatusBadRequest},
		{name: "invalid domain", body: `{"domains":["../bad.example.test"]}`, want: http.StatusUnprocessableEntity},
		{name: "unsupported provider", body: `{"letsencrypt":{"dns_provider":"not-a-provider"}}`, want: http.StatusUnprocessableEntity},
		{name: "invalid challenge", body: `{"letsencrypt":{"challenge":"invalid"}}`, want: http.StatusUnprocessableEntity},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rt := newTestRouter(t)
			setValidTestSSLSettings(rt)
			before := rt.cfg.Server.SSL
			response := callSSLSettingsAPI(rt, test.body)
			if response.Code != test.want {
				t.Fatalf("patch status = %d, body=%s; want %d", response.Code, response.Body.String(), test.want)
			}
			if !reflect.DeepEqual(rt.cfg.Server.SSL, before) {
				t.Errorf("rejected patch changed active SSL settings: before=%+v after=%+v", before, rt.cfg.Server.SSL)
			}
		})
	}
}

func TestGetAdminSSLSettingsAPIIsPrivateAndOmitsSecrets(t *testing.T) {
	rt := newTestRouter(t)
	setValidTestSSLSettings(rt)
	rt.cfg.Server.SSL.LetsEncrypt.DNSCredentials = map[string]string{"CF_DNS_API_TOKEN": "ssl-secret-sentinel"}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	response := httptest.NewRecorder()
	rt.getAdminSSLSettingsAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("SSL settings status = %d, body=%s", response.Code, response.Body.String())
	}
	if got := response.Header().Get("Cache-Control"); got != "no-store, private" {
		t.Errorf("Cache-Control = %q, want no-store, private", got)
	}
	body := response.Body.String()
	for _, expected := range []string{`"enabled"`, `"letsencrypt"`, `"certificate_source"`, `"expires_at"`, `"last_attempt_at"`, `"last_error_code"`} {
		if !strings.Contains(body, expected) {
			t.Errorf("SSL settings response lacks metadata field %s: %s", expected, body)
		}
	}
	if strings.Contains(body, "ssl-secret-sentinel") || strings.Contains(body, "dns_credentials") || strings.Contains(body, "private_key") {
		t.Errorf("SSL settings response exposed private credential data: %s", body)
	}
}

func TestSaveAdminSSLSettingsValidatesAndPersistsTemporaryFormSettings(t *testing.T) {
	rt := newTestRouter(t)
	setValidTestSSLSettings(rt)
	invalidForm := url.Values{
		"domains":             {"../outside.example.test"},
		"challenge":           {"http-01"},
		"letsencrypt_email":   {""},
		"letsencrypt_enabled": {"false"},
		"enabled":             {"false"},
	}
	invalidRequest := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(invalidForm.Encode()))
	invalidRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	invalidResponse := httptest.NewRecorder()
	rt.saveAdminSSLSettings(invalidResponse, invalidRequest)
	if invalidResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid SSL form status = %d, body=%s", invalidResponse.Code, invalidResponse.Body.String())
	}
	if rt.cfg.Server.SSL.Domains[0] != "cassocial.example.test" {
		t.Fatalf("invalid form changed active domains: %v", rt.cfg.Server.SSL.Domains)
	}

	validForm := url.Values{
		"domains":             {"social.example.test", ""},
		"challenge":           {"tls-alpn-01"},
		"letsencrypt_email":   {" admin@example.test "},
		"letsencrypt_enabled": {"true"},
		"enabled":             {"false"},
		"staging":             {"true"},
		"min_version":         {"TLS1.3"},
	}
	validRequest := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(validForm.Encode()))
	validRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	validResponse := httptest.NewRecorder()
	rt.saveAdminSSLSettings(validResponse, validRequest)
	if validResponse.Code != http.StatusSeeOther {
		t.Fatalf("valid SSL form status = %d, body=%s", validResponse.Code, validResponse.Body.String())
	}
	if location := validResponse.Header().Get("Location"); !strings.Contains(location, "restart_required=1") {
		t.Fatalf("TLS listener change redirect = %q, want restart notice", location)
	}
	if rt.cfg.Server.SSL.MinVersion != "TLS1.3" {
		t.Fatalf("minimum TLS version = %q, want TLS1.3", rt.cfg.Server.SSL.MinVersion)
	}
	if rt.cfg.Server.SSL.LetsEncrypt.Email != "admin@example.test" || rt.cfg.Server.SSL.LetsEncrypt.Challenge != "tls-alpn-01" || !rt.cfg.Server.SSL.LetsEncrypt.Staging || !reflect.DeepEqual(rt.cfg.Server.SSL.Domains, []string{"social.example.test"}) {
		t.Fatalf("valid SSL form was not applied: %+v", rt.cfg.Server.SSL)
	}
}

func TestSSLChangedFieldsReportsChangedWritableSettings(t *testing.T) {
	before := config.ServerSSLConfig{
		Enabled:    false,
		Domains:    []string{"old.example.test"},
		MinVersion: "TLS1.2",
		LetsEncrypt: config.LetsEncryptConfig{
			Enabled:     false,
			Email:       "old@example.test",
			Challenge:   "http-01",
			DNSProvider: "",
		},
	}
	if got := sslChangedFields(before, before); len(got) != 0 {
		t.Fatalf("unchanged SSL settings fields = %v, want none", got)
	}
	after := before
	after.Enabled = true
	after.Domains = []string{"new.example.test"}
	after.LetsEncrypt.Enabled = true
	after.LetsEncrypt.Email = "new@example.test"
	after.LetsEncrypt.Challenge = "dns-01"
	after.LetsEncrypt.DNSProvider = "cloudflare"
	want := []string{"enabled", "domains", "letsencrypt.enabled", "letsencrypt.email", "letsencrypt.challenge", "letsencrypt.dns_provider"}
	if got := sslChangedFields(before, after); !reflect.DeepEqual(got, want) {
		t.Errorf("changed SSL fields = %v, want %v", got, want)
	}
}

func callSSLSettingsAPI(rt *Router, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	rt.patchAdminSSLSettingsAPI(response, request)
	return response
}

func setValidTestSSLSettings(rt *Router) {
	rt.cfg.Server.SSL = config.ServerSSLConfig{
		MinVersion: "TLS1.2",
		Domains:    []string{"cassocial.example.test"},
		LetsEncrypt: config.LetsEncryptConfig{
			Challenge: "http-01",
		},
	}
}
