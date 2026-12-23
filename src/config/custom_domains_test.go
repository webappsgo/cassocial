package config

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestCustomDomainsConfigDefaultsAndExplicitValues(t *testing.T) {
	var cfg Config
	if err := yaml.Unmarshal([]byte("features:\n  custom_domains:\n    allow_wildcard: true\n"), &cfg); err != nil {
		t.Fatalf("decode custom domain settings: %v", err)
	}
	settings := cfg.Features.CustomDomains
	if settings.MaxDomainsPerUser != 5 || settings.MaxDomainsPerOrg != 20 || !settings.RequireSSL || !settings.AllowApex || !settings.AllowSubdomain || !settings.AllowWildcard || settings.VerificationTTL != "24h" {
		t.Fatalf("unexpected custom domain settings: %#v", settings)
	}
	if err := yaml.Unmarshal([]byte("features:\n  custom_domains:\n    max_domains_per_user: 0\n    require_ssl: false\n    reserved: []\n"), &cfg); err != nil {
		t.Fatalf("decode explicit custom domain settings: %v", err)
	}
	settings = cfg.Features.CustomDomains
	if settings.MaxDomainsPerUser != 0 || settings.RequireSSL || settings.MaxDomainsPerOrg != 20 || len(settings.Reserved) != 0 {
		t.Fatalf("explicit custom domain values were not preserved: %#v", settings)
	}
}

func TestCustomDomainsConfigRejectsInvalidSettings(t *testing.T) {
	var cfg CustomDomainsConfig
	if err := yaml.Unmarshal([]byte("verification_ttl: 0s\n"), &cfg); err != nil {
		t.Fatalf("decode invalid custom domain settings: %v", err)
	}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "verification_ttl") {
		t.Fatalf("Validate() error = %v, want invalid verification_ttl", err)
	}
	cfg = CustomDomainsConfig{VerificationTTL: "24h", BlockedPatterns: []string{"("}}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "blocked_patterns") {
		t.Fatalf("Validate() error = %v, want invalid blocked pattern", err)
	}
}
