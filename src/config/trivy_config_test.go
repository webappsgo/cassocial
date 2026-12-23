package config

import (
	"strings"
	"testing"
)

func TestTrivySourceReferenceValidation(t *testing.T) {
	for _, source := range []string{
		"ghcr.io/aquasecurity/trivy-db:2",
		"registry.example.test/security/trivy:stable",
	} {
		if !validTrivySourceReference(source) {
			t.Errorf("valid source %q was rejected", source)
		}
	}
	for _, source := range []string{
		"",
		"https://ghcr.io/aquasecurity/trivy-db:2",
		"ghcr.io/aquasecurity/trivy-db",
		"ghcr.io/aquasecurity/trivy-db:2?latest",
		"127.0.0.1/aquasecurity/trivy-db:2",
	} {
		if validTrivySourceReference(source) {
			t.Errorf("invalid source %q was accepted", source)
		}
	}
}

func TestSecurityDatabaseConfigSerializationKeepsNVDKeyOutOfConfig(t *testing.T) {
	cfg := &Config{}
	cfg.Data.CVE.Source = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	cfg.Data.CVE.APIKey = "nvd-secret-value"
	cfg.Data.Trivy = TrivyDataConfig{Enabled: true, Source: "ghcr.io/aquasecurity/trivy-db:2"}

	data, err := cfg.MarshalCommented()
	if err != nil {
		t.Fatal(err)
	}
	encoded := string(data)
	for _, expected := range []string{"data:", "filter_by_cpe:", "enabled: true", "ghcr.io/aquasecurity/trivy-db:2"} {
		if !strings.Contains(encoded, expected) {
			t.Errorf("config serialization is missing %q", expected)
		}
	}
	if strings.Contains(encoded, cfg.Data.CVE.APIKey) {
		t.Fatal("NVD API key was serialized into server.yml")
	}
}
