package config

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestPageContentConfigReadsLegacyScalarsAndLocalizedMappings(t *testing.T) {
	var cfg Config
	input := []byte("server:\n  branding:\n    content:\n      about: Legacy about text\n      privacy:\n        format: html\n        body:\n          default: '<p>Privacy</p>'\n          fr: '<p>Confidentialité</p>'\n")
	if err := yaml.Unmarshal(input, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Branding.Content.About.Format != "md" || cfg.Server.Branding.Content.About.Body != "Legacy about text" {
		t.Fatalf("legacy content = %+v", cfg.Server.Branding.Content.About)
	}
	privacy := cfg.Server.Branding.Content.Privacy
	if privacy.Format != "html" {
		t.Fatalf("privacy format = %q", privacy.Format)
	}
	body, ok := privacy.Body.(map[string]interface{})
	if !ok || body["default"] != "<p>Privacy</p>" || body["fr"] != "<p>Confidentialité</p>" {
		t.Fatalf("localized privacy body = %#v", privacy.Body)
	}
}

func TestMarshalBrandingCommentedWritesPageContentFormatAndBody(t *testing.T) {
	cfg := &Config{}
	cfg.Server.Branding.Content.About = PageContentConfig{Format: "md", Body: map[string]string{"default": "About", "fr": "À propos"}}
	cfg.Server.Branding.Content.Terms = PageContentConfig{Format: "html", Body: "<p>Terms</p>"}
	data, err := cfg.MarshalBrandingCommented()
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, required := range []string{"about:", "format: md", "default: About", "fr: À propos", "terms:", "format: html", "<p>Terms</p>"} {
		if !strings.Contains(text, required) {
			t.Errorf("branding YAML missing %q:\n%s", required, text)
		}
	}
}
