package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSecurityPolicyDefaultsAndSharedSetting(t *testing.T) {
	rt := newTestRouter(t)
	t.Setenv("DOMAIN", "social.example")
	request := httptest.NewRequest("GET", "https://social.example/server/security/policy", nil)
	rt.cfg.Cassocial.SiteName = "Example Social"
	rt.cfg.Server.FQDN = "social.example"

	policy, isDefault, err := rt.effectiveSecurityPolicy(request)
	if err != nil || !isDefault {
		t.Fatalf("effectiveSecurityPolicy() = default %t, err %v", isDefault, err)
	}
	if !strings.Contains(policy, "# Example Social Security Disclosure Policy") || !strings.Contains(policy, "application served at social.example") {
		t.Fatalf("default placeholders were not filled: %q", policy)
	}
	if err := rt.db.SetSetting(securityPolicySettingKey, "database policy"); err != nil {
		t.Fatal(err)
	}
	if got, isDefault, err := rt.rawSecurityPolicy(); err != nil || isDefault || got != "database policy" {
		t.Fatalf("shared-setting policy = %q, default %t, err %v", got, isDefault, err)
	}
	rt.cfg.Web.Security.Policy = "file policy"
	if got, isDefault, err := rt.rawSecurityPolicy(); err != nil || isDefault || got != "file policy" {
		t.Fatalf("configured policy did not take precedence: %q, default %t, err %v", got, isDefault, err)
	}
	rt.cfg.Web.Security.Policy = " \t\n "
	if got, isDefault, err := rt.rawSecurityPolicy(); err != nil || !isDefault || got != defaultSecurityPolicyMarkdown {
		t.Fatalf("whitespace policy did not restore default: default %t, err %v", isDefault, err)
	}
	rt.cfg.Web.Security.Policy = ""
	if got, isDefault, err := rt.rawSecurityPolicy(); err != nil || isDefault || got != "database policy" {
		t.Fatalf("empty configuration did not fall through to shared policy: value %q default %t err %v", got, isDefault, err)
	}
	if err := rt.db.DeleteSetting(securityPolicySettingKey); err != nil {
		t.Fatal(err)
	}

	custom := "# Custom\n\nSee [external](https://outside.example)."
	if err := rt.storeSecurityPolicy(custom); err != nil {
		t.Fatalf("storeSecurityPolicy(): %v", err)
	}
	got, isDefault, err := rt.effectiveSecurityPolicy(request)
	if err != nil || isDefault || got != custom {
		t.Fatalf("custom policy = %q, default %t, err %v", got, isDefault, err)
	}
	for _, source := range []string{
		"<script>alert(1)</script>\n\n[external](https://outside.example)",
		"[external](//outside.example)",
		`[external](\\outside.example)`,
	} {
		rendered := string(securityPolicyHTML(source))
		if strings.Contains(rendered, "<script>") || strings.Contains(rendered, "outside.example") || strings.Contains(rendered, "<a") {
			t.Fatalf("unsafe policy HTML was rendered for %q: %s", source, rendered)
		}
	}
	if err := rt.clearSecurityPolicy(); err != nil {
		t.Fatalf("clearSecurityPolicy(): %v", err)
	}
	if _, isDefault, err := rt.effectiveSecurityPolicy(request); err != nil || !isDefault {
		t.Fatalf("policy after reset default = %t, err %v", isDefault, err)
	}
}

func TestPublicSecurityPolicyAPIReturnsSourceWithPlaceholders(t *testing.T) {
	rt := newTestRouter(t)
	t.Setenv("DOMAIN", "social.example")
	rt.cfg.Cassocial.SiteName = "Example Social"
	rt.cfg.Server.FQDN = "social.example"
	rt.cfg.Web.Security.Policy = "# {app_name} at {fqdn}\n\n<b>raw source</b>"
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/security/policy", nil)
	request.Host = "social.example"
	response := httptest.NewRecorder()
	rt.securityPolicyAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("securityPolicyAPI status = %d, body %s", response.Code, response.Body.String())
	}
	var payload struct {
		OK   bool `json:"ok"`
		Data struct {
			Policy string `json:"policy"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode policy response: %v", err)
	}
	if !payload.OK || payload.Data.Policy != "# Example Social at social.example\n\n<b>raw source</b>" {
		t.Fatalf("policy API returned rendered or unresolved content: %+v", payload)
	}
}

func TestSecurityPolicyDoesNotUseConfiguredFQDNAsOrigin(t *testing.T) {
	rt := newTestRouter(t)
	rt.cfg.Server.FQDN = "identity-only.invalid"
	rt.SetRuntimeURLConfig("", rt.cfg.Server.URLDetection)
	request := httptest.NewRequest(http.MethodGet, "https://untrusted.invalid/server/security/policy", nil)
	request.Host = "untrusted.invalid"

	policy, _, err := rt.effectiveSecurityPolicy(request)
	if err != nil {
		t.Fatalf("effectiveSecurityPolicy(): %v", err)
	}
	if strings.Contains(policy, "identity-only.invalid") {
		t.Fatalf("security policy used server.fqdn as an origin: %q", policy)
	}
}

func TestAdminSecurityPolicyRoutesRequireAdminAuthentication(t *testing.T) {
	rt := newTestRouter(t)
	for _, test := range []struct {
		name       string
		path       string
		wantStatus int
	}{
		{name: "api", path: "/api/v1/server/administration/security/policy", wantStatus: http.StatusUnauthorized},
		{name: "web", path: "/server/administration/security/policy", wantStatus: http.StatusSeeOther},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			rt.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
			if response.Code != test.wantStatus {
				t.Fatalf("GET %s status = %d, want %d; body: %s", test.path, response.Code, test.wantStatus, response.Body.String())
			}
		})
	}
}

func TestValidateSecurityPolicyLimitsAndUTF8(t *testing.T) {
	if err := validateSecurityPolicy(strings.Repeat("a", maxSecurityPolicyBytes)); err != nil {
		t.Fatalf("maximum-sized policy rejected: %v", err)
	}
	if err := validateSecurityPolicy(strings.Repeat("a", maxSecurityPolicyBytes+1)); err == nil {
		t.Fatal("oversized policy accepted")
	}
	if err := validateSecurityPolicy(string([]byte{0xff})); err == nil {
		t.Fatal("invalid UTF-8 policy accepted")
	}
}
